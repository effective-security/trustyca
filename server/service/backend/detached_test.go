package backend

import (
	"context"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// endsAfterCommit ends the context of the call once its write is committed,
// as a deadline that expires at that moment does, and reads nothing for a
// context that has ended
type endsAfterCommit struct {
	db.CaDb
	end context.CancelFunc
}

func (f *endsAfterCommit) WithAuthorityTx(ctx context.Context, orgID uint64, exclusive bool, run func(db.AuthorityTx) error) error {
	defer f.end()
	return f.CaDb.WithAuthorityTx(ctx, orgID, exclusive, run)
}

func (f *endsAfterCommit) DeletePendingIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error) {
	defer f.end()
	return f.CaDb.DeletePendingIssuer(ctx, orgID, id)
}

func (f *endsAfterCommit) GetCeremonyApprovals(ctx context.Context, req *query.GetCeremonyApprovalsRequest) (model.CeremonyApprovalSlice, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return f.CaDb.GetCeremonyApprovals(ctx, req)
}

// failedCommit runs the operation and then loses the answer of the commit,
// which may have succeeded
type failedCommit struct {
	db.CaDb
}

func (f *failedCommit) WithAuthorityTx(ctx context.Context, orgID uint64, exclusive bool, run func(db.AuthorityTx) error) error {
	err := f.CaDb.WithAuthorityTx(ctx, orgID, exclusive, run)
	if err != nil {
		return err
	}
	return assert.AnError
}

// TestCeremonyResultAfterCommit answers an execution with what it made,
// whatever happens to the request once the operation is committed
func TestCeremonyResultAfterCommit(t *testing.T) {
	t.Parallel()
	tca, svc := newCeremonyCA(t, gomock.NewController(t))
	ctx, cancel := context.WithCancel(testCtx(orgAdminUser, "1"))
	defer cancel()
	c, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)

	storeRootIssuer(tca, nil)
	svc.db = &endsAfterCommit{CaDb: svc.db, end: cancel}
	done, err := svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	require.Error(t, ctx.Err())
	assert.Equal(t, pb.CeremonyStatus_Executed, done.Ceremony.Status)
	assert.Equal(t, done.Issuer.ID, done.Ceremony.RefID)
	assert.Equal(t, principals(c), principals(done.Ceremony))
	assert.Equal(t, c.Request, done.Ceremony.Request)
}

// TestDestroyKeyAfterCommit removes the key of an issuer that is destroyed
// or deleted when the request ends right after the commit: nothing
// references the key anymore
func TestDestroyKeyAfterCommit(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T, req *privpb.RegisterIssuerRequest) (*testCA, *Service, *model.Issuer) {
		tca, _ := newCeremonyCA(t, gomock.NewController(t))
		tca.withKeyProviders(t)
		svc := tca.service()
		if req.Type == pb.AuthorityType_Root {
			storeRootIssuer(tca, nil)
		} else {
			storeIssuer(tca, nil)
		}
		ctx := testCtx(orgAdminUser, "1")
		issuer, err := svc.RegisterIssuer(ctx, req)
		require.NoError(t, err)
		row, err := tca.rows.getIssuer(ctx, rowID(t, issuer.ID))
		require.NoError(t, err)
		require.True(t, core.IsKeyURI(row.KeyID), "the provider keeps the key")
		return tca, svc, row
	}

	t.Run("destroyed", func(t *testing.T) {
		t.Parallel()
		tca, svc, row := setup(t, rootKey("GONE"))
		tca.rows.update(row.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Archived })
		tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, req *query.UpdateIssuerRequest) (*model.Issuer, error) {
				return tca.rows.update(row.ID, func(m *model.Issuer) { m.Status = req.Status }), nil
			})
		ctx, cancel := context.WithCancel(testCtx(orgAdminUser, "1"))
		defer cancel()
		svc.db = &endsAfterCommit{CaDb: svc.db, end: cancel}
		_, err := svc.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{ID: row.ID.String(), Status: pb.IssuerStatus_Destroyed})
		require.NoError(t, err)
		require.Error(t, ctx.Err())
		_, err = tca.keys.Signer(context.Background(), row)
		assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
	})

	t.Run("deleted", func(t *testing.T) {
		t.Parallel()
		tca, svc, row := setup(t, &privpb.RegisterIssuerRequest{
			Label:   "GIVEN-UP",
			Type:    pb.AuthorityType_Issuing,
			Subject: &pb.X509Subject{CommonName: "Given Up CA"},
		})
		tca.cadb.EXPECT().DeletePendingIssuer(gomock.Any(), uint64(1), row.ID.UInt64()).Return(row, nil)
		ctx, cancel := context.WithCancel(testCtx(orgAdminUser, "1"))
		defer cancel()
		svc.db = &endsAfterCommit{CaDb: svc.db, end: cancel}
		_, err := svc.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: row.ID.String()})
		require.NoError(t, err)
		require.Error(t, ctx.Err())
		_, err = tca.keys.Signer(context.Background(), row)
		assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
	})
}

// TestDiscardKey removes the key of an issuer that was not signed or whose
// registration rolled back, and keeps the one of a commit that failed: the row
// may be there
func TestDiscardKey(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T) (*testCA, *Service) {
		tca, _ := newCeremonyCA(t, gomock.NewController(t))
		tca.withKeyProviders(t)
		return tca, tca.service()
	}

	t.Run("rolled back", func(t *testing.T) {
		t.Parallel()
		tca, svc := setup(t)
		ctx, cancel := context.WithCancel(testCtx(orgAdminUser, "1"))
		defer cancel()
		var made *model.Issuer
		tca.cadb.EXPECT().RegisterIssuer(gomock.Any(), gomock.Any(), gomock.Not(gomock.Nil())).DoAndReturn(
			func(ctx context.Context, m *model.Issuer, _ *model.RootCertificate) (*model.Issuer, error) {
				made = m
				cancel()
				return nil, ctx.Err()
			})
		_, err := svc.RegisterIssuer(ctx, rootKey("R2"))
		require.ErrorContains(t, err, "failed to register issuer")
		require.NotNil(t, made)
		require.True(t, core.IsKeyURI(made.KeyID))
		_, err = tca.keys.Signer(context.Background(), made)
		assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
	})

	// the key is made and the parent does not sign: there is no row. What the
	// request says is refused before the key, so the request ends here once
	// its key is made, and the key of the parent signs nothing for it.
	t.Run("not signed", func(t *testing.T) {
		t.Parallel()
		r := newRenewal(t, false)
		ctx, cancel := context.WithCancel(r.ctx)
		defer cancel()
		r.prov.onExport = cancel
		before, made := r.keyCount(t), r.prov.made.Load()
		_, err := r.svc.RegisterIssuer(ctx, &privpb.RegisterIssuerRequest{
			Label:    "UNSIGNED",
			Type:     pb.AuthorityType_Issuing,
			Subject:  &pb.X509Subject{CommonName: "Unsigned CA"},
			ParentID: r.root.ID.String(),
			Profile:  testCAProfile,
		})
		require.EqualError(t, err, "timeout: failed to create issuer")
		require.Error(t, ctx.Err())
		assert.Equal(t, made+1, r.prov.made.Load(), "the key was made")
		assert.Equal(t, before, r.keyCount(t), "no key is left")
	})

	t.Run("commit failed", func(t *testing.T) {
		t.Parallel()
		tca, svc := setup(t)
		var made *model.Issuer
		storeRootIssuer(tca, func(m *model.Issuer, _ *model.RootCertificate) { made = m })
		svc.db = &failedCommit{CaDb: svc.db}
		_, err := svc.RegisterIssuer(testCtx(orgAdminUser, "1"), rootKey("R2"))
		require.ErrorContains(t, err, "failed to commit authority operation")
		require.NotNil(t, made)
		_, err = tca.keys.Signer(context.Background(), made)
		assert.NoError(t, err, "the key of an issuer that may be registered")
	})
}
