package backend_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/backend"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const (
	keptKMSName   = "kept"
	keptRootLabel = "KEPT_ROOT"
	// keptEvents is more than the events of the test
	keptEvents = 10
)

// keptKMS is a provider that keeps its keys, as a KMS does, and removes
// none while it refuses
type keptKMS struct {
	*inmemcrypto.Provider
	refuses atomic.Bool
}

func (p *keptKMS) Manufacturer() string          { return keptKMSName }
func (p *keptKMS) Type() cryptoprov.ProviderType { return cryptoprov.ProviderTypeAWS }

func (p *keptKMS) ExportKey(_ context.Context, keyID string) (string, []byte, error) {
	return "pkcs11:manufacturer=" + p.Manufacturer() + ";model=" + p.Model() + ";serial=1;type=private;id=" + keyID, nil, nil
}

func (p *keptKMS) DestroyKey(ctx context.Context, keyID string) error {
	if p.refuses.Load() {
		return errors.New("no permission to destroy")
	}
	return p.Provider.DestroyKey(ctx, keyID)
}

// TestService_DestroyKeyFirst_EndToEnd destroys an issuer over the
// configured database, which is the one that rolls a status back: while the
// provider refuses to remove the key the request fails, the stored issuer is
// Archived and no event tells of a destruction; the same request completes
// when the provider answers, and its event tells what became of the key
func TestService_DestroyKeyFirst_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	kms := &keptKMS{Provider: inmemcrypto.NewProvider()}
	kp, err := ca.NewKeyProvider(keptKMSName, "", kms, nil, nil)
	require.NoError(t, err)
	keys, err := ca.NewKeys([]*ca.KeyProvider{kp}, e.dp)
	require.NoError(t, err)
	svc := backend.New(e.provider, e.provider, e.authorizer, backend.NewTestRegistry(t, e.provider, keys, ca.Options{}))
	o := e.org(t, svc, "Kept Keys")

	root, err := svc.RegisterIssuer(o.ctx, rootRequest(keptRootLabel, ""))
	require.NoError(t, err)
	id, err := xdb.ParseID(root.ID)
	require.NoError(t, err)
	stored := func() pb.IssuerStatus_Enum {
		row, err := e.provider.GetIssuer(context.Background(), id.UInt64())
		require.NoError(t, err)
		return row.Status
	}
	// updates returns the descriptions of the events of the updates of the
	// issuer, which are written in the background
	updates := func() []string {
		res, err := e.provider.ListEvents(context.Background(), &query.ListEventsRequest{
			OrgID: o.id.UInt64(),
			Type:  pb.EventType_IssuerUpdated,
			Limit: keptEvents,
		})
		if err != nil {
			return nil
		}
		var list []string
		for _, evt := range res.Rows {
			list = append(list, evt.Description.String())
		}
		return list
	}
	const archivedEvent = `issuer "` + keptRootLabel + `" updated: status Archived`
	_, err = svc.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(updates()) == 1 }, eventsWait, eventsTick)

	destruction := &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Destroyed}
	kms.refuses.Store(true)
	_, err = svc.UpdateIssuer(o.ctx, destruction)
	requireStatus(t, err, codes.Unavailable, "unable to remove the key of the issuer from its key provider: the issuer is still archived")
	assert.Equal(t, pb.IssuerStatus_Archived, stored())

	kms.refuses.Store(false)
	destroyed, err := svc.UpdateIssuer(o.ctx, destruction)
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Destroyed, destroyed.Status)
	assert.Equal(t, pb.IssuerStatus_Destroyed, stored())
	res, err := kms.ListKeys(context.Background(), &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)
	assert.Empty(t, res.Keys, "the provider has the key no more")

	// the events are those of the two changes that were committed: the
	// refused destruction left none
	require.Eventually(t, func() bool { return len(updates()) == 2 }, eventsWait, eventsTick)
	assert.ElementsMatch(t, []string{
		archivedEvent,
		`issuer "` + keptRootLabel + `" updated: status Destroyed; its key was removed from the key provider "` + keptKMSName + `"`,
	}, updates())
}

// poolWatch is the database of an instance that counts the reads of a key
// provider that are made on the connections of the pool while one of its
// authority transactions is open: such a read waits for a second connection
// while the transaction holds the first, so with a pool that has a limit the
// operations that run together wait for each other
type poolWatch struct {
	db.Provider
	open  atomic.Int32
	reads atomic.Int32
}

func (w *poolWatch) WithAuthorityTx(ctx context.Context, orgID uint64, exclusive bool, run func(db.AuthorityTx) error) error {
	return w.Provider.WithAuthorityTx(ctx, orgID, exclusive, func(tx db.AuthorityTx) error {
		w.open.Add(1)
		defer w.open.Add(-1)
		return run(tx)
	})
}

func (w *poolWatch) GetKeyProvider(ctx context.Context, orgID, id uint64) (*model.KeyProvider, error) {
	if w.open.Load() > 0 {
		w.reads.Add(1)
	}
	return w.Provider.GetKeyProvider(ctx, orgID, id)
}

// TestService_DestroyKey_ProviderBeforeTx destroys an issuer whose key is in
// a key provider of its org, on an instance that does not have the provider
// in memory: the row of the provider is read before the transaction of the
// operation, not on another connection while it is open
func TestService_DestroyKey_ProviderBeforeTx(t *testing.T) {
	e := newOrgProvidersEnv(t)
	first := e.instance(t, true)
	o := e.org(t, first, "Cold Keys")
	own := awsProvider(t, first, o, ownProvider, accountAKey)
	root, err := first.RegisterIssuer(o.ctx, rootRequest("COLD_ROOT", ownProvider))
	require.NoError(t, err)
	require.Equal(t, own.ID, root.KeyProviderID)
	_, err = first.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)

	watched := *e
	watch := &poolWatch{Provider: e.provider}
	watched.provider = watch
	cold := watched.instance(t, true)
	destroyed, err := cold.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Destroyed})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Destroyed, destroyed.Status)
	assert.Zero(t, watch.reads.Load(), "reads of the key provider beside an open transaction")
}

// TestService_DestroyLeaveKey_EndToEnd destroys an issuer whose key provider
// of the org is not asked: the key stays in the account, and the provider,
// which the issuer held until then, can be deleted
func TestService_DestroyLeaveKey_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, true)
	o := e.org(t, svc, "Left Keys")
	own := awsProvider(t, svc, o, ownProvider, accountAKey)
	root, err := svc.RegisterIssuer(o.ctx, rootRequest("LEFT_ROOT", ownProvider))
	require.NoError(t, err)
	id, err := xdb.ParseID(root.ID)
	require.NoError(t, err)
	row, err := e.provider.GetIssuer(context.Background(), id.UInt64())
	require.NoError(t, err)
	_, err = svc.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	deletion := &privpb.DeleteKeyProviderRequest{ID: own.ID}
	_, err = svc.DeleteKeyProvider(o.ctx, deletion)
	requireStatus(t, err, codes.FailedPrecondition, "the key provider has the key of an issuer that is not destroyed")

	destroyed, err := svc.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Destroyed, LeaveKey: true})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Destroyed, destroyed.Status)
	cfg, err := cryptoprov.ParseTokenConfig("account.json", []byte(`{"Manufacturer":"AWSKMS","Model":"left","Attributes":"Region=us-west-2"}`))
	require.NoError(t, err)
	account, err := e.accounts.load(cfg, &cryptoprov.Credentials{
		AWS: &cryptoprov.AWSCredentials{
			AccessKeyID:     accountAKey,
			SecretAccessKey: accountSecret,
		},
	})
	require.NoError(t, err)
	uri, err := cryptoprov.ParsePrivateKeyURI(row.KeyID)
	require.NoError(t, err)
	manager, ok := account.(cryptoprov.KeyManager)
	require.True(t, ok)
	key, err := manager.KeyInfo(context.Background(), uri.ID(), cryptoprov.KeyFieldState)
	require.NoError(t, err)
	assert.Equal(t, cryptoprov.KeyStateEnabled, key.State, "the key is left in the account")
	require.NoError(t, manager.DestroyKey(context.Background(), uri.ID()))
	_, err = svc.DeleteKeyProvider(o.ctx, deletion)
	require.NoError(t, err)
}

// racedDB is the database of an instance that runs a request of another one
// between the check of an operation and its transaction, once
type racedDB struct {
	db.Provider
	race atomic.Pointer[func()]
}

func (r *racedDB) WithAuthorityTx(ctx context.Context, orgID uint64, exclusive bool, run func(db.AuthorityTx) error) error {
	if race := r.race.Swap(nil); race != nil {
		(*race)()
	}
	return r.Provider.WithAuthorityTx(ctx, orgID, exclusive, run)
}

// TestService_DestroyTwice_EndToEnd destroys an issuer by two requests that
// both found it Archived, one that leaves the key and one that does not: only
// the first changes it, so that its event tells what became of the key
func TestService_DestroyTwice_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	for _, tc := range []struct {
		name  string
		first bool
		keys  int
	}{
		{"the first leaves the key", true, 1},
		{"the first removes the key", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kms := &keptKMS{Provider: inmemcrypto.NewProvider()}
			kp, err := ca.NewKeyProvider(keptKMSName, "", kms, nil, nil)
			require.NoError(t, err)
			keys, err := ca.NewKeys([]*ca.KeyProvider{kp}, e.dp)
			require.NoError(t, err)
			raced := &racedDB{Provider: e.provider}
			svc := backend.New(raced, raced, e.authorizer, backend.NewTestRegistry(t, raced, keys, ca.Options{}))
			o := e.org(t, svc, "Raced Keys")
			root, err := svc.RegisterIssuer(o.ctx, rootRequest(keptRootLabel, ""))
			require.NoError(t, err)
			_, err = svc.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Archived})
			require.NoError(t, err)

			destroy := func(leaveKey bool) error {
				_, err := svc.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Destroyed, LeaveKey: leaveKey})
				return err
			}
			var firstErr error
			race := func() { firstErr = destroy(tc.first) }
			raced.race.Store(&race)
			err = destroy(!tc.first)
			require.NoError(t, firstErr)
			requireStatus(t, err, codes.FailedPrecondition, "the status of the issuer is no longer Archived")
			res, err := kms.ListKeys(context.Background(), &cryptoprov.ListKeysRequest{})
			require.NoError(t, err)
			assert.Len(t, res.Keys, tc.keys, "the key is as the first request left it")
		})
	}
}
