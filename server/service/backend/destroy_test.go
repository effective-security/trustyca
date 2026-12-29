package backend

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// refusingKeys destroys no key while it has an error to answer
type refusingKeys struct {
	cryptoprov.KeyManager
	mu  sync.Mutex
	err error
}

func (k *refusingKeys) refuse(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.err = err
}

func (k *refusingKeys) DestroyKey(ctx context.Context, keyID string) error {
	k.mu.Lock()
	err := k.err
	k.mu.Unlock()
	if err != nil {
		return err
	}
	return k.KeyManager.DestroyKey(ctx, keyID)
}

// keptKeys is a crypto provider that keeps its keys and removes none: it
// has no cryptoprov.KeyManager
type keptKeys struct {
	cryptoprov.Provider
}

func (p *keptKeys) Manufacturer() string {
	return "TEST-kept"
}

func (p *keptKeys) Type() cryptoprov.ProviderType {
	return cryptoprov.ProviderTypePKCS11
}

func (p *keptKeys) ExportKey(_ context.Context, keyID string) (string, []byte, error) {
	uri := fmt.Sprintf("pkcs11:manufacturer=%s;model=%s;serial=1;type=private;id=%s", p.Manufacturer(), p.Model(), keyID)
	return uri, nil, nil
}

// withRootProvider gives the CA of the tests one key provider, for every
// authority type and every org, over the crypto provider
func (tca *testCA) withRootProvider(t testing.TB, prov cryptoprov.Provider) {
	t.Helper()
	dp, err := dataprotection.NewSymmetric([]byte(testDPSeed))
	require.NoError(t, err)
	kp, err := core.NewKeyProvider("root", "the root provider", prov, nil, nil)
	require.NoError(t, err)
	tca.keys, err = core.NewKeys([]*core.KeyProvider{kp}, dp)
	require.NoError(t, err)
	tca.registry = NewTestRegistry(t, tca.cadb, tca.keys, core.Options{})
}

// TestService_DeleteIssuer_KeyLeft deletes a Pending issuer whose key the
// provider does not destroy: the row goes, nothing references the key, and
// the record says that the key is left with the provider
func TestService_DeleteIssuer_KeyLeft(t *testing.T) {
	t.Parallel()
	ctx := testCtx(orgAdminUser, "1")
	inmem := inmemcrypto.NewProvider()
	keys := &refusingKeys{KeyManager: inmem}
	tca := newTestCA(t, gomock.NewController(t))
	tca.withRootProvider(t, &uriProvider{
		Provider:     inmem,
		KeyManager:   keys,
		manufacturer: "TEST-root",
		kind:         cryptoprov.ProviderTypeAWS,
	})
	svc := tca.service()
	tca.cadb.EXPECT().DeletePendingIssuer(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(tca.rows.deletePending)
	storeIssuer(tca, nil)
	pending, err := svc.RegisterIssuer(ctx, &privpb.RegisterIssuerRequest{
		Label:   "LEFT",
		Type:    pb.AuthorityType_Issuing,
		Subject: &pb.X509Subject{CommonName: "Left CA"},
	})
	require.NoError(t, err)
	row, err := tca.rows.getIssuer(ctx, rowID(t, pending.ID))
	require.NoError(t, err)
	require.True(t, core.IsKeyURI(row.KeyID), "the provider keeps the key")

	keys.refuse(errors.New("no permission to destroy"))
	_, err = svc.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: pending.ID})
	require.NoError(t, err)
	_, err = tca.rows.getIssuer(ctx, row.ID.UInt64())
	require.Error(t, err, "the row is gone")
	_, err = tca.keys.Signer(ctx, row)
	require.NoError(t, err, "the key is still there")
	evt := tca.events.last(pb.EventType_IssuerDeleted)
	require.NotNil(t, evt)
	assert.Equal(t, row.ID.UInt64(), evt.ReferenceID.UInt64())
	assert.Equal(t, `pending issuer "LEFT" deleted; its key was not destroyed and is left in the key provider "root"`, evt.Description.String())
}

// TestService_UpdateIssuer_DestroyKeyFirst covers the destruction of an
// issuer whose key a provider keeps: the key is removed before the status
// changes. A provider that fails leaves the issuer Archived, with its key,
// and the next request completes; a key that is not there any more counts as
// removed; a provider that removes no keys does not stop the destruction,
// and the event says that the key is left with it.
func TestService_UpdateIssuer_DestroyKeyFirst(t *testing.T) {
	t.Parallel()
	ctx := testCtx(orgAdminUser, "1")

	// archived returns the row of a root of the provider, Archived
	archived := func(t *testing.T, tca *testCA, svc *Service) *model.Issuer {
		storeRootIssuer(tca, nil)
		issuer, err := svc.RegisterIssuer(ctx, rootKey("GONE"))
		require.NoError(t, err)
		row, err := tca.rows.getIssuer(ctx, rowID(t, issuer.ID))
		require.NoError(t, err)
		require.True(t, core.IsKeyURI(row.KeyID), "the provider keeps the key")
		tca.rows.update(row.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Archived })
		return row
	}
	// expectDestroyed is the one update of the status that a destruction
	// commits
	expectDestroyed := func(tca *testCA, row *model.Issuer) {
		tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), &query.UpdateIssuerRequest{ID: row.ID.UInt64(), OrgID: 1, Status: pb.IssuerStatus_Destroyed}).DoAndReturn(
			func(_ context.Context, req *query.UpdateIssuerRequest) (*model.Issuer, error) {
				return tca.rows.update(row.ID, func(m *model.Issuer) { m.Status = req.Status }), nil
			})
	}
	destroy := func(svc *Service, row *model.Issuer) (*pb.Issuer, error) {
		return svc.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{ID: row.ID.String(), Status: pb.IssuerStatus_Destroyed})
	}
	requireStatus := func(t *testing.T, tca *testCA, row *model.Issuer, exp pb.IssuerStatus_Enum) {
		t.Helper()
		got, err := tca.rows.getIssuer(ctx, row.ID.UInt64())
		require.NoError(t, err)
		assert.Equal(t, exp, got.Status)
	}

	t.Run("the provider fails", func(t *testing.T) {
		t.Parallel()
		inmem := inmemcrypto.NewProvider()
		keys := &refusingKeys{KeyManager: inmem}
		tca, _ := newCeremonyCA(t, gomock.NewController(t))
		tca.withRootProvider(t, &uriProvider{
			Provider:     inmem,
			KeyManager:   keys,
			manufacturer: "TEST-root",
			kind:         cryptoprov.ProviderTypeAWS,
		})
		svc := tca.service()
		row := archived(t, tca, svc)
		updates := tca.events.count(pb.EventType_IssuerUpdated)

		// the update is of a transaction that the failure rolls back: the
		// row of the mock stays as it was
		tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, req *query.UpdateIssuerRequest) (*model.Issuer, error) {
				uncommitted := *row
				uncommitted.Status = req.Status
				return &uncommitted, nil
			})
		keys.refuse(errors.New("no permission to destroy"))
		_, err := destroy(svc, row)
		require.EqualError(t, err, "unavailable: unable to remove the key of the issuer from its key provider: the issuer is still archived")
		requireStatus(t, tca, row, pb.IssuerStatus_Archived)
		_, err = tca.keys.Signer(ctx, row)
		require.NoError(t, err, "the key is still there")
		assert.Equal(t, updates, tca.events.count(pb.EventType_IssuerUpdated), "no event of a destruction that did not happen")

		// the provider answers again: the same request completes
		keys.refuse(nil)
		expectDestroyed(tca, row)
		res, err := destroy(svc, row)
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Destroyed, res.Status)
		_, err = tca.keys.Signer(ctx, row)
		assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
		evt := tca.events.last(pb.EventType_IssuerUpdated)
		require.NotNil(t, evt)
		assert.Equal(t, `issuer "GONE" updated: status Destroyed; its key was removed from the key provider "root"`, evt.Description.String())
	})

	t.Run("the key is gone", func(t *testing.T) {
		t.Parallel()
		inmem := inmemcrypto.NewProvider()
		tca, _ := newCeremonyCA(t, gomock.NewController(t))
		tca.withRootProvider(t, &uriProvider{
			Provider:     inmem,
			KeyManager:   inmem,
			manufacturer: "TEST-root",
			kind:         cryptoprov.ProviderTypeAWS,
		})
		svc := tca.service()
		row := archived(t, tca, svc)
		// an earlier request removed the key and did not commit the status
		require.NoError(t, tca.keys.Destroy(ctx, row))

		expectDestroyed(tca, row)
		res, err := destroy(svc, row)
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Destroyed, res.Status)
	})

	t.Run("the provider removes no keys", func(t *testing.T) {
		t.Parallel()
		tca, _ := newCeremonyCA(t, gomock.NewController(t))
		tca.withRootProvider(t, &keptKeys{Provider: inmemcrypto.NewProvider()})
		svc := tca.service()
		row := archived(t, tca, svc)

		expectDestroyed(tca, row)
		res, err := destroy(svc, row)
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Destroyed, res.Status)
		_, err = tca.keys.Signer(ctx, row)
		require.NoError(t, err, "the key is left with the provider")
		evt := tca.events.last(pb.EventType_IssuerUpdated)
		require.NotNil(t, evt)
		assert.Equal(t, `issuer "GONE" updated: status Destroyed; the key provider "root" removes no keys: the key is left with it`, evt.Description.String())
	})
}
