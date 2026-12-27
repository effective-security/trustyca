package backend

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// changedOcspExpiry is the validity of the OCSP responses in the settings
// that changeIssuer stores
const changedOcspExpiry = 2 * time.Hour

// heldIssuerDb is the CA DB of a service whose first read of an issuer by
// its ID waits once it has the row, so that a test changes the issuer between
// the read of a request and what the request does with the row
type heldIssuerDb struct {
	db.CaDb
	// id is the ID of the issuer, and waits is true until its read waits
	id    uint64
	waits atomic.Bool
	// read is closed when the read has the row; it returns after release is
	// closed
	read    chan struct{}
	release chan struct{}
}

func newHeldIssuerDb(caDb db.CaDb, id xdb.ID) *heldIssuerDb {
	d := &heldIssuerDb{
		CaDb:    caDb,
		id:      id.UInt64(),
		read:    make(chan struct{}),
		release: make(chan struct{}),
	}
	d.waits.Store(true)
	return d
}

// GetIssuer reads the row, and waits when it is the first read of the issuer
func (d *heldIssuerDb) GetIssuer(ctx context.Context, id uint64) (*model.Issuer, error) {
	m, err := d.CaDb.GetIssuer(ctx, id)
	if id == d.id && d.waits.CompareAndSwap(true, false) {
		close(d.read)
		<-d.release
	}
	return m, err
}

// changeIssuer stores other settings or another status of the issuer and
// invalidates the change, as the service does once it is committed
func (tca *testCA) changeIssuer(t *testing.T, id xdb.ID, status pb.IssuerStatus_Enum) *model.Issuer {
	t.Helper()
	changed := tca.rows.update(id, func(m *model.Issuer) {
		if status != pb.IssuerStatus_Unknown {
			m.Status = status
			return
		}
		cfg, err := m.GetConfig()
		require.NoError(t, err)
		cfg.OcspExpiry = changedOcspExpiry.String()
		require.NoError(t, m.SetConfig(cfg))
	})
	tca.registry.InvalidateIssuer(changed)
	return changed
}

// requireCurrentIssuer checks that the issuer that the registry finds by the
// key identifier is the one of the changed row: not one that a request built
// from the row it read before the change
func (tca *testCA) requireCurrentIssuer(t *testing.T, changed *model.Issuer) {
	t.Helper()
	issuer, found, err := tca.registry.IssuerBySKID(tca.ctx, changed.Skid)
	require.NoError(t, err)
	assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
	assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry(), "the settings of the change")
}

// TestService_SignIssuerCertificate_IssuerChanged covers a request that
// names its signing issuer by ID and has read its row when the settings of
// the issuer change, and the change is invalidated before the request builds
// the issuer. The request signs. The issuer of the row it read is not the
// one that the registry finds afterwards by the key identifier, as an OCSP
// request does.
func TestService_SignIssuerCertificate_IssuerChanged(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")
	pending := tca.newPending(t, xdb.NewID(2), xdb.ID(0), "SUB")
	storeIssuerCertificate(tca, nil)
	// no issuer is in memory: the request builds the one it names
	tca.registry.Purge()
	held := newHeldIssuerDb(tca.cadb, tca.root.ID)
	svc := New(held, tca.orgsdb, newFakeAuthorizer(), tca.registry)

	done := make(chan error, 1)
	go func() {
		_, err := svc.SignIssuerCertificate(ctx, &privpb.SignIssuerCertificateRequest{
			IssuerID: tca.root.ID.String(),
			Profile:  testCAProfile,
			Request:  pending.CsrPem,
		})
		done <- err
	}()
	select {
	case <-held.read:
	case err := <-done:
		require.FailNow(t, "the request did not read its issuer", "%v", err)
	}
	var changed *model.Issuer
	func() {
		// also when the change fails the test
		defer close(held.release)
		changed = tca.changeIssuer(t, tca.root.ID, pb.IssuerStatus_Unknown)
	}()
	require.NoError(t, <-done, "the request ran beside the change")
	tca.requireCurrentIssuer(t, changed)
}

// TestService_ResolveIssuer_Changed covers the issuer of a request that
// names it by ID (resolveIssuer: the parent of a new issuer, and the issuer
// that signs the certificate of another one) when the row was read before a
// change that is invalidated before the issuer is built: the registry builds
// the issuer of the row that the DB has, or refuses one that is not Active
// any more
func TestService_ResolveIssuer_Changed(t *testing.T) {
	t.Parallel()

	t.Run("settings", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		tca := newTestCA(t, ctrl)
		svc := tca.service()
		ctx := testCtx(orgAdminUser, "1")
		tca.registry.Purge()
		read, err := tca.rows.getIssuer(ctx, tca.root.ID.UInt64())
		require.NoError(t, err)
		changed := tca.changeIssuer(t, tca.root.ID, pb.IssuerStatus_Unknown)

		res, err := svc.resolveIssuer(ctx, read, testCAProfile)
		require.NoError(t, err)
		assert.Equal(t, changed.UpdatedAt.UnixMilli(), res.Row.UpdatedAt.UnixMilli(), "the row of the change")
		assert.Equal(t, changedOcspExpiry, res.Issuer.OcspExpiry())
		tca.requireCurrentIssuer(t, changed)
	})

	t.Run("archived", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		tca := newTestCA(t, ctrl)
		svc := tca.service()
		ctx := testCtx(orgAdminUser, "1")
		tca.registry.Purge()
		read, err := tca.rows.getIssuer(ctx, tca.root.ID.UInt64())
		require.NoError(t, err)
		changed := tca.changeIssuer(t, tca.root.ID, pb.IssuerStatus_Archived)

		_, err = svc.resolveIssuer(ctx, read, testCAProfile)
		assert.EqualError(t, err, "conflict: issuer is not active")
		_, found, err := tca.registry.IssuerBySKID(tca.ctx, changed.Skid)
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Archived, found.Status, "an archived issuer answers for its certificates")
		assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli())
	})
}

// TestService_PublishCrls_IssuerChanged covers a request that names the
// issuer of its CRL by the key identifier and has read its row when the
// issuer is destroyed, or its row is gone, and the change is invalidated
// before the CRL is signed: the registry loads the issuer that the DB has,
// so the request is refused as it is for a row with that status, and no CRL
// is signed with a key that the destruction may have left in its provider.
func TestService_PublishCrls_IssuerChanged(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// change is what happens to the issuer after the request read its
		// row
		change func(tca *testCA, t *testing.T, id xdb.ID)
		err    string
		// after is the error of the lookup by the key identifier afterwards
		after error
	}{
		{
			name: "destroyed",
			change: func(tca *testCA, t *testing.T, id xdb.ID) {
				tca.changeIssuer(t, id, pb.IssuerStatus_Destroyed)
			},
			err:   "conflict: issuer no longer publishes CRLs",
			after: core.ErrIssuerNotActive,
		},
		{
			name: "deleted",
			change: func(tca *testCA, t *testing.T, id xdb.ID) {
				gone := tca.changeIssuer(t, id, pb.IssuerStatus_Pending)
				_, err := tca.rows.deletePending(tca.ctx, gone.OrgID.UInt64(), id.UInt64())
				require.NoError(t, err)
			},
			err:   "not_found: issuer not found",
			after: core.ErrIssuerNotFound,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			tca := newTestCA(t, ctrl)
			svc := tca.service()
			archived := tca.changeIssuer(t, tca.issuer.ID, pb.IssuerStatus_Archived)
			store := newCrlStore(tca.rows)
			// the publisher reads the current CRL once the request has
			// the row of the issuer, and the issuer changes then
			tca.cadb.EXPECT().GetCrl(gomock.Any(), archived.Skid).DoAndReturn(func(ctx context.Context, ikid string) (*model.Crl, error) {
				tc.change(tca, t, archived.ID)
				return store.get(ctx, ikid)
			}).Times(1)
			store.serve(tca.cadb)

			_, err := svc.PublishCrls(testCtx(orgAdminUser, "1"), &privpb.PublishCrlsRequest{
				IKID:  archived.Skid,
				Force: true,
			})
			assert.EqualError(t, err, tc.err)
			_, err = store.get(tca.ctx, archived.Skid)
			assert.True(t, db.IsNotFound(err), "no CRL is stored: %v", err)
			_, _, err = tca.registry.IssuerBySKID(tca.ctx, archived.Skid)
			assert.ErrorIs(t, err, tc.after, "the issuer is not loaded")
		})
	}
}
