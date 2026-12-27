package ca_test

import (
	"bytes"
	"context"
	"crypto"
	"io"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// cacheGoroutine is in the stack of the goroutine of a cache of an
	// issuer registry or of the key providers of the orgs, from the moment
	// the cache is built: the function that started it
	cacheGoroutine = "created by github.com/effective-security/trustyca/internal/ca.newClockedCache["
	// closeOrg is the org of closeFixture, and closeProvider the key
	// provider it brings
	closeOrg      = 1
	closeProvider = 11
	// ownLabel is the label of the issuer of closeFixture whose key is in
	// the key provider of the org, and ownPeer the profile that signs with it
	ownLabel = "OWN"
	ownPeer  = "own-peer"
	// closeMessage is the error of a client of the test that does not close
	closeMessage = "the client does not close"
)

// cacheGoroutines returns the number of goroutines of the process that a
// cache of a registry or of the key providers of orgs runs: those with the
// cache in their stack
func cacheGoroutines(t *testing.T) int {
	t.Helper()
	var stacks bytes.Buffer
	// the stacks of all goroutines, a blank line between two
	require.NoError(t, pprof.Lookup("goroutine").WriteTo(&stacks, 2))
	count := 0
	for stack := range strings.SplitSeq(stacks.String(), "\n\n") {
		if strings.Contains(stack, cacheGoroutine) {
			count++
		}
	}
	return count
}

// requireCacheGoroutines waits until the process has the number of goroutines
// of caches: one that Close ended may still be returning
func requireCacheGoroutines(t *testing.T, count int, msg string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return cacheGoroutines(t) == count
	}, waitTimeout, waitTick, msg)
}

// countedClient is a client of the cloud that counts how many times it is
// closed, and fails to close when the test says so. Its keys refuse to sign
// once it is closed, as those of the crypto providers of xpki do.
type countedClient struct {
	*cloudClient
	closes   atomic.Int32
	closeErr error
}

// Close closes the client and returns the error the test gave it
func (p *countedClient) Close() error {
	p.closes.Add(1)
	_ = p.cloudClient.Close()
	return p.closeErr
}

// GetKey returns the key of an issuer, which signs until the client is closed
func (p *countedClient) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	key, err := p.cloudClient.GetKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.Errorf("key of %T type does not sign", key)
	}
	return &countedKey{
		Signer: signer,
		client: p.cloudClient,
	}, nil
}

// countedKey is the key of an issuer in a countedClient: every signature is
// a request to the cloud
type countedKey struct {
	crypto.Signer
	client *cloudClient
}

// Sign signs with the key, unless its client is closed
func (k *countedKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	err := k.client.request()
	if err != nil {
		return nil, err
	}
	return k.Signer.Sign(rand, digest, opts)
}

// countedCloud has the clients that the key providers of a test opened
type countedCloud struct {
	mu      sync.Mutex
	clients []*countedClient
	// failing is the model of the providers whose clients do not close
	failing string
}

// wrap makes the key providers open countedClients
func (c *countedCloud) wrap(cfg *ca.OrgKeyProvidersConfig) {
	load := cfg.Load
	cfg.Load = func(tc cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
		prov, err := load(tc, creds)
		if err != nil {
			return nil, err
		}
		client := &countedClient{cloudClient: prov.(*cloudClient)}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.failing != "" && tc.Model() == c.failing {
			client.closeErr = errors.New(closeMessage)
		}
		c.clients = append(c.clients, client)
		return client, nil
	}
}

// closes returns how many times each client was closed, in the order in which
// they were opened
func (c *countedCloud) closes() []int32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := make([]int32, len(c.clients))
	for i, client := range c.clients {
		list[i] = client.closes.Load()
	}
	return list
}

// closeFixture is a CA of an org with two issuers that sign: the one of
// fixture.org, whose key is in the software provider of the deployment, and
// a root whose key is in the key provider that the org brings. Its registry
// is cold, over a DB whose reads can be held, as those of the store of the
// key providers can.
type closeFixture struct {
	*orgFixture
	orgID xdb.ID
	held  *heldDb
	// counted has the clients of the key providers: after newCloseFixture
	// the one that checked the credentials, closed, and the one of the
	// provider in memory
	counted *countedCloud
	// soft is the issuer with the software key, own the one of the org
	soft *model.Issuer
	own  *model.Issuer
	// row is the row of the key provider of the org
	row *model.KeyProvider
	csr string
}

func newCloseFixture(t *testing.T) *closeFixture {
	t.Helper()
	counted := new(countedCloud)
	f := &closeFixture{
		orgFixture: newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) {
			// a retired provider is closed by Close, or not at all
			cfg.RetireDelay = time.Hour
			counted.wrap(cfg)
		}),
		orgID:   xdb.NewID(closeOrg),
		counted: counted,
		csr:     newCSR(t, "close.example.com"),
	}
	f.soft = f.org(f.orgID).issuer
	f.row = f.provider(closeProvider, closeOrg, ownKMS, accountA)
	f.own = f.ownRoot(closeOrg, ownKMS, ownLabel)
	f.profile(f.orgID, xdb.ID(0), peerProfileDef(ownPeer, ownLabel, "1h"))
	// the registry of the tests is cold
	f.held = &heldDb{fakeDb: f.db}
	f.registry = ca.NewRegistry(f.held, f.keys, ca.Options{})
	t.Cleanup(func() { _ = f.registry.Close() })
	return f
}

// resolve returns the resolution of a request for the profile
func (f *closeFixture) resolve(profile string) (*ca.Resolution, error) {
	return f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.orgID, Profile: profile})
}

// sign signs a certificate with the resolution
func (f *closeFixture) sign(res *ca.Resolution) error {
	_, _, err := res.Issuer.Sign(f.ctx, csr.SignRequest{
		Request: f.csr,
		Profile: res.ProfileName,
	})
	return err
}

// reads returns the number of reads of the DB and of the store of the key
// providers
func (f *closeFixture) reads() int {
	total := 0
	for _, r := range []*heldReader{&f.held.heldReader, &f.rows.heldReader} {
		r.mu.Lock()
		for _, count := range r.reads {
			total += count
		}
		r.mu.Unlock()
	}
	return total
}

// isClosedError reports whether the error is one of a lookup or of a
// signature after Close: of the registry, of the key providers of the orgs,
// or of the client of a key provider
func isClosedError(err error) bool {
	return errors.IsAny(err, ca.ErrRegistryClosed, ca.ErrOrgKeyProvidersClosed, awskmscrypto.ErrClosed)
}

// TestRegistry_Close_Goroutines counts the goroutines of the caches of a
// registry and of the key providers of the orgs: each cache runs one, and
// Close ends them and drops what the caches hold. The test is not parallel:
// it counts the goroutines of the process.
func TestRegistry_Close_Goroutines(t *testing.T) {
	before := cacheGoroutines(t)
	f := newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) { cfg.RetireDelay = time.Hour })
	f.provider(closeProvider, closeOrg, ownKMS, accountA)
	issuer := f.ownRoot(closeOrg, ownKMS, ownLabel)
	_, err := f.registry.Issuer(f.ctx, issuer)
	require.NoError(t, err)
	require.Equal(t, 1, f.registry.Len())
	require.Equal(t, 1, f.cloud.open())
	assert.Equal(t, before+4, cacheGoroutines(t), "the three caches of the registry and the one of the key providers")

	require.NoError(t, f.registry.Close())
	requireCacheGoroutines(t, before, "the goroutines of the caches remain")
	assert.Zero(t, f.registry.Len(), "the registry holds its issuers")
	assert.Zero(t, f.cloud.open(), "the key provider of the org is open")
	assert.NoError(t, f.registry.Close(), "closed twice")
	assert.NoError(t, f.orgs.Close())
	assert.Equal(t, before, cacheGoroutines(t))

	// the key providers of the orgs alone, which serve no registry
	dp, err := dataprotection.NewSymmetric([]byte(testDPSecret))
	require.NoError(t, err)
	orgs, err := ca.NewOrgKeyProviders(f.rows, dp, ca.OrgKeyProvidersConfig{})
	require.NoError(t, err)
	assert.Equal(t, before+1, cacheGoroutines(t))
	require.NoError(t, orgs.Close())
	requireCacheGoroutines(t, before, "the goroutine of the key providers remains")

	var none *ca.OrgKeyProviders
	assert.NoError(t, none.Close(), "an instance without key providers of orgs")
	registry := ca.NewRegistry(f.db, nil, ca.Options{})
	assert.NoError(t, registry.Close(), "a registry without keys")
	requireCacheGoroutines(t, before, "the goroutines of a registry without keys remain")
}

// TestRegistry_Closed covers a registry after Close: every lookup fails with
// ErrRegistryClosed and reads nothing, so nothing is built again, and what
// only changes the memory does nothing
func TestRegistry_Closed(t *testing.T) {
	t.Parallel()
	f := newCloseFixture(t)
	res, err := f.resolve(peerProfile)
	require.NoError(t, err)
	built, err := f.registry.Issuer(f.ctx, f.own)
	require.NoError(t, err)
	require.Equal(t, 2, f.registry.Len())
	require.Equal(t, 1, f.cloud.open())

	require.NoError(t, f.registry.Close())
	assert.Zero(t, f.registry.Len())
	assert.Zero(t, f.cloud.open())
	reads := f.reads()

	noProject := xdb.ID(0)
	for _, tc := range []struct {
		name   string
		lookup func() error
	}{
		{
			name: "Resolve",
			lookup: func() error {
				_, err := f.resolve(peerProfile)
				return err
			},
		},
		{
			name: "Resolve with the row of the issuer",
			lookup: func() error {
				_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
					OrgID:   f.orgID,
					Profile: ownPeer,
					Issuer:  f.own,
				})
				return err
			},
		},
		{
			name: "FindProfile",
			lookup: func() error {
				_, err := f.registry.FindProfile(f.ctx, f.orgID, noProject, peerProfile)
				return err
			},
		},
		{
			name: "FindIssuer",
			lookup: func() error {
				_, err := f.registry.FindIssuer(f.ctx, f.orgID, noProject, issuerLabel)
				return err
			},
		},
		{
			name: "Issuer",
			lookup: func() error {
				_, err := f.registry.Issuer(f.ctx, f.soft)
				return err
			},
		},
		{
			name: "IssuerBySKID",
			lookup: func() error {
				_, _, err := f.registry.IssuerBySKID(f.ctx, f.soft.Skid)
				return err
			},
		},
		{
			name: "IssuerByKeyHash",
			lookup: func() error {
				_, _, err := f.registry.IssuerByKeyHash(f.ctx, crypto.SHA1, res.Issuer.KeyHash(crypto.SHA1))
				return err
			},
		},
		{
			name: "IssuerByNameHash",
			lookup: func() error {
				_, _, err := f.registry.IssuerByNameHash(f.ctx, crypto.SHA256, built.NameHash(crypto.SHA256))
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.lookup()
			require.ErrorIs(t, err, ca.ErrRegistryClosed)
			assert.EqualError(t, err, "registry is closed")
			assert.True(t, ca.IsProviderError(err), "not the fault of a request")
		})
	}
	assert.Equal(t, reads, f.reads(), "a closed registry reads nothing")

	assert.NotPanics(t, func() {
		f.registry.InvalidateIssuer(f.soft)
		f.registry.InvalidateProfile(f.orgID, noProject, peerProfile)
		f.registry.Purge()
	})
	assert.Zero(t, f.registry.Len())
	assert.Same(t, f.keys, f.registry.Keys())
	assert.Nil(t, f.registry.Catalog())
	assert.Nil(t, f.registry.IssuerURLs())
	assert.NoError(t, f.registry.Close(), "closed twice")
	assert.Equal(t, []int32{1, 1}, f.counted.closes(), "the client of the provider in memory was closed once")
}

// TestOrgKeyProviders_Closed covers the key providers of the orgs after
// Close: nothing is loaded, and what keeps nothing in memory still answers
func TestOrgKeyProviders_Closed(t *testing.T) {
	t.Parallel()
	f := newCloseFixture(t)
	_, err := f.registry.Issuer(f.ctx, f.own)
	require.NoError(t, err)
	require.NoError(t, f.orgs.Close())
	assert.Zero(t, f.cloud.open())
	opened := len(f.counted.closes())

	for _, tc := range []struct {
		name   string
		lookup func() error
	}{
		{
			name: "the provider of a new issuer",
			lookup: func() error {
				_, err := f.keys.Provider(f.ctx, ownKMS, f.orgID, pb.AuthorityType_Root)
				return err
			},
		},
		{
			name: "the signer of an issuer",
			lookup: func() error {
				_, err := f.keys.Signer(f.ctx, f.own)
				return err
			},
		},
		{
			name: "the build of an issuer",
			lookup: func() error {
				_, err := f.registry.Issuer(f.ctx, f.own)
				return err
			},
		},
		{
			name: "Refresh",
			lookup: func() error {
				return f.orgs.Refresh(f.ctx, f.row)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.lookup()
			require.ErrorIs(t, err, ca.ErrOrgKeyProvidersClosed)
			assert.True(t, ca.IsProviderError(err), "not the fault of a request")
		})
	}
	assert.Len(t, f.counted.closes(), opened, "no client was opened")
	assert.NotPanics(t, func() { f.orgs.Forget(closeOrg, closeProvider) })

	// the providers of the deployment are not those of the registry: what
	// loaded them closes them
	kp, err := f.keys.Provider(f.ctx, f.prov.Manufacturer(), f.orgID, pb.AuthorityType_Root)
	require.NoError(t, err)
	assert.Same(t, f.prov, kp.Provider)
	res, err := f.resolve(peerProfile)
	require.NoError(t, err, "the registry is not closed")
	assert.NoError(t, f.sign(res))

	// what keeps nothing in memory
	assert.NoError(t, f.orgs.CheckEnabled())
	assert.True(t, f.orgs.Metadata().Enabled)
	_, err = f.orgs.Pb(f.row)
	assert.NoError(t, err)
	verified, err := f.orgs.Verify(f.ctx, f.row, f.own)
	require.NoError(t, err)
	assert.Equal(t, f.row.ID.UInt64(), verified.ID.UInt64())
	_, err = f.orgs.WithCredentials(f.ctx, f.row, accessKey(accountANext))
	assert.NoError(t, err)
	assert.Zero(t, f.cloud.open(), "each closed the client it opened")
	assert.NoError(t, f.orgs.Close(), "closed twice")
	assert.NoError(t, f.registry.Close())
}

// TestOrgKeyProviders_Close covers what Close closes: the providers in
// memory and the retired ones that wait for their time, each once, also when
// one of them fails to close. The error names the row and has nothing of the
// credentials.
func TestOrgKeyProviders_Close(t *testing.T) {
	t.Parallel()
	f := newCloseFixture(t)
	failing := f.provider(secondProvider, closeOrg, secondKMS, accountA)
	f.counted.mu.Lock()
	f.counted.failing = "kp-" + xdb.IDString(secondProvider)
	f.counted.mu.Unlock()

	former, err := f.keys.Provider(f.ctx, ownKMS, f.orgID, pb.AuthorityType_Root)
	require.NoError(t, err)
	// the credentials of the provider change: the former one is retired,
	// and its time to close is an hour away
	next := f.active(f.row, accessKey(accountANext))
	require.NoError(t, f.orgs.Refresh(f.ctx, next))
	require.True(t, former.Retired())
	current, err := f.keys.Provider(f.ctx, ownKMS, f.orgID, pb.AuthorityType_Root)
	require.NoError(t, err)
	require.NotSame(t, former, current)
	second, err := f.keys.Provider(f.ctx, secondKMS, f.orgID, pb.AuthorityType_Root)
	require.NoError(t, err)
	// the clients, in the order in which they were opened: for the check of
	// the first credentials, of the provider that is retired, for the checks
	// of the credentials of the second provider and of the new ones, and of
	// the two providers in memory
	require.Equal(t, []int32{1, 0, 1, 1, 0, 0}, f.counted.closes())
	require.Equal(t, 3, f.cloud.open())

	err = f.orgs.Close()
	require.Error(t, err)
	assert.EqualError(t, err, "unable to close key provider "+failing.ID.String()+": "+closeMessage)
	assert.NotContains(t, err.Error(), secretMarker)
	assert.Equal(t, []int32{1, 1, 1, 1, 1, 1}, f.counted.closes(), "every client is closed once, though one fails")
	assert.Zero(t, f.cloud.open())
	assert.True(t, current.Retired())
	assert.True(t, second.Retired())

	assert.Equal(t, err, f.orgs.Close(), "a later call returns what the first one did")
	assert.Equal(t, err, f.registry.Close(), "the registry returns the error of its key providers")
	assert.Equal(t, []int32{1, 1, 1, 1, 1, 1}, f.counted.closes())
}

// TestRegistry_Close_HeldIssuer covers a request that holds an issuer while
// the registry is closed: Close does not wait for it. An issuer whose key is in
// a key provider of the org fails with the error of the closed provider, and
// one with a key of a provider of the deployment signs until what loaded that
// provider closes it.
func TestRegistry_Close_HeldIssuer(t *testing.T) {
	t.Parallel()
	f := newCloseFixture(t)
	soft, err := f.resolve(peerProfile)
	require.NoError(t, err)
	own, err := f.resolve(ownPeer)
	require.NoError(t, err)
	require.NoError(t, f.sign(soft))
	require.NoError(t, f.sign(own))

	require.NoError(t, f.registry.Close())
	err = f.sign(own)
	require.ErrorIs(t, err, awskmscrypto.ErrClosed, "the error of the provider")
	assert.NotErrorIs(t, err, ca.ErrRegistryClosed)
	assert.NoError(t, f.sign(soft), "the provider of the deployment is open")
	_, err = f.resolve(peerProfile)
	assert.ErrorIs(t, err, ca.ErrRegistryClosed, "the next request")
}

// TestRegistry_Close_CheckedCertificate covers a request that has checked
// its certificate and holds the issuer for the signature while the registry
// is closed: the signature fails with the error of the closed provider of
// the org, or succeeds with a key of the deployment, and never panics
func TestRegistry_Close_CheckedCertificate(t *testing.T) {
	t.Parallel()
	f := newCloseFixture(t)
	check := func(profile string) *ca.CheckedCertificate {
		res, err := f.resolve(profile)
		require.NoError(t, err)
		checked, err := ca.PreviewCertificate(res, &ca.CertificateRecord{
			OrgID:   f.orgID,
			Profile: profile,
		}, csr.SignRequest{
			Request: f.csr,
			Profile: res.ProfileName,
		})
		require.NoError(t, err)
		return checked
	}
	soft, own := check(peerProfile), check(ownPeer)

	require.NoError(t, f.registry.Close())
	require.NotPanics(t, func() {
		row, err := own.Sign(f.ctx)
		require.ErrorIs(t, err, awskmscrypto.ErrClosed, "the error of the provider")
		assert.Nil(t, row)
		row, err = soft.Sign(f.ctx)
		require.NoError(t, err, "the provider of the deployment is open")
		assert.NotEmpty(t, row.Pem)
	})
}

// TestRegistry_Close_DuringLookup covers the lookups that are on their way
// when the registry is closed: each holds a read of the DB until Close has
// returned. It then fails, or returns what it built to its caller, and
// leaves nothing in memory and no client of a key provider open.
func TestRegistry_Close_DuringLookup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// reader, read and arg name the read that the lookup holds
		reader func(f *closeFixture) *heldReader
		read   string
		arg    string
		// forget drops the key provider from memory first, which retires it
		forget bool
		lookup func(f *closeFixture) error
		// exp is the error of the lookup
		exp error
	}{
		{
			name:   "the label of a profile",
			reader: func(f *closeFixture) *heldReader { return &f.held.heldReader },
			read:   readFindProfile,
			arg:    peerProfile,
			lookup: func(f *closeFixture) error {
				_, err := f.resolve(peerProfile)
				return err
			},
			exp: ca.ErrRegistryClosed,
		},
		{
			name:   "the label of an issuer",
			reader: func(f *closeFixture) *heldReader { return &f.held.heldReader },
			read:   readFindIssuer,
			arg:    issuerLabel,
			lookup: func(f *closeFixture) error {
				_, err := f.resolve(peerProfile)
				return err
			},
			exp: ca.ErrRegistryClosed,
		},
		{
			name:   "the key identifier of an issuer",
			reader: func(f *closeFixture) *heldReader { return &f.held.heldReader },
			read:   readGetIssuerBySKID,
			arg:    "",
			lookup: func(f *closeFixture) error {
				_, _, err := f.registry.IssuerBySKID(f.ctx, f.soft.Skid)
				return err
			},
			exp: ca.ErrRegistryClosed,
		},
		{
			name:   "the key provider of an issuer",
			reader: func(f *closeFixture) *heldReader { return &f.rows.heldReader },
			read:   readGetKeyProvider,
			arg:    idArg(closeProvider),
			forget: true,
			lookup: func(f *closeFixture) error {
				// the build of the issuer began before Close
				_, err := f.registry.Issuer(f.ctx, f.own)
				return err
			},
			exp: ca.ErrOrgKeyProvidersClosed,
		},
		{
			name:   "the key provider of a new issuer",
			reader: func(f *closeFixture) *heldReader { return &f.rows.heldReader },
			read:   readGetOrgKeyProviders,
			arg:    idArg(closeOrg),
			lookup: func(f *closeFixture) error {
				_, err := f.keys.Provider(f.ctx, ownKMS, f.orgID, pb.AuthorityType_Root)
				return err
			},
			exp: ca.ErrOrgKeyProvidersClosed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newCloseFixture(t)
			arg := tc.arg
			if tc.read == readGetIssuerBySKID {
				arg = f.soft.Skid
			}
			if tc.forget {
				f.orgs.Forget(closeOrg, closeProvider)
			}
			opened := len(f.counted.closes())
			var err error
			tc.reader(f).during(t, tc.read, arg, func() {
				err = tc.lookup(f)
			}, func() {
				assert.NoError(t, f.registry.Close())
			})
			assert.ErrorIs(t, err, tc.exp)
			assert.Zero(t, f.registry.Len(), "the lookup added an issuer")
			assert.Len(t, f.counted.closes(), opened, "the lookup opened a client")
			assert.Zero(t, f.cloud.open(), "the provider in memory or the retired one is open")

			// nothing was kept: the next lookups read nothing
			reads := f.reads()
			_, err = f.resolve(peerProfile)
			assert.ErrorIs(t, err, ca.ErrRegistryClosed)
			_, err = f.keys.Signer(f.ctx, f.own)
			assert.ErrorIs(t, err, ca.ErrOrgKeyProvidersClosed)
			assert.Equal(t, reads, f.reads())
		})
	}
}

// TestRegistry_Close_DuringBuild covers the build of an issuer that goes on
// after the registry is closed: the issuer is returned to the lookup, whose
// request began before, and is not kept
func TestRegistry_Close_DuringBuild(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	f.responder()
	var built *ca.Resolution
	var err error
	// the build of the issuer reads the profile of its responder
	f.held.during(t, readFindProfile, ocspProfile, func() {
		built, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: responderPeer})
	}, func() {
		assert.NoError(t, f.registry.Close())
	})
	require.NoError(t, err)
	require.NotNil(t, built)
	assert.Equal(t, 1, f.builds())
	assert.Zero(t, f.registry.Len(), "a closed registry keeps no issuer")
	_, _, err = built.Issuer.Sign(f.ctx, csr.SignRequest{
		Request: newCSR(t, "build.example.com"),
		Profile: built.ProfileName,
	})
	assert.NoError(t, err, "the key is of a provider of the deployment")

	_, err = f.resolve()
	assert.ErrorIs(t, err, ca.ErrRegistryClosed)
	assert.Equal(t, 1, f.builds(), "nothing is built again")
}

// TestRegistry_CloseRace closes a registry, from several goroutines, under
// lookups, signatures and changes: for the race detector. Every call returns
// what it found or an error of what is closed, none panics, and afterwards
// the registry holds nothing and no client of a key provider is open.
func TestRegistry_CloseRace(t *testing.T) {
	t.Parallel()
	f := newCloseFixture(t)
	noProject := xdb.ID(0)
	held, err := f.resolve(ownPeer)
	require.NoError(t, err)

	const (
		// warm is the number of calls of each kind before the registry is
		// closed
		warm    = 5
		closers = 3
		// budget is how long a lookup may go on after Close has returned
		// before the test fails: every one finds the registry closed at its
		// next call
		budget = 10 * time.Second
	)
	lookups := []func() error{
		func() error {
			res, err := f.resolve(peerProfile)
			if err != nil {
				return err
			}
			return f.sign(res)
		},
		func() error {
			res, err := f.resolve(ownPeer)
			if err != nil {
				return err
			}
			return f.sign(res)
		},
		func() error {
			// a request that got its issuer before
			return f.sign(held)
		},
		func() error {
			_, _, err := f.registry.IssuerBySKID(f.ctx, f.own.Skid)
			return err
		},
		func() error {
			// by the key identifier when the issuer is not in memory
			_, _, err := f.registry.IssuerByKeyHash(f.ctx, crypto.SHA1, held.Issuer.KeyHash(crypto.SHA1))
			return err
		},
		func() error {
			_, err := f.keys.Provider(f.ctx, ownKMS, f.orgID, pb.AuthorityType_Root)
			return err
		},
		func() error {
			_, err := f.keys.Signer(f.ctx, f.own)
			return err
		},
		func() error {
			_, err := f.registry.FindIssuer(f.ctx, f.orgID, noProject, issuerLabel)
			if err != nil {
				return err
			}
			_, err = f.registry.FindProfile(f.ctx, f.orgID, noProject, peerProfile)
			return err
		},
	}
	// what drops entries under the lookups, so that they load again
	changes := []func() error{
		func() error {
			f.registry.InvalidateIssuer(f.soft)
			f.registry.InvalidateProfile(f.orgID, noProject, peerProfile)
			return nil
		},
		func() error {
			f.orgs.Forget(closeOrg, closeProvider)
			return nil
		},
		func() error {
			return f.orgs.Refresh(f.ctx, f.row)
		},
		func() error {
			f.registry.Purge()
			_ = f.registry.Len()
			return nil
		},
	}

	closed := make(chan struct{})
	late := make(chan struct{})
	var warmed, lookedUp, changed sync.WaitGroup
	warmed.Add(len(lookups))
	for i, lookup := range lookups {
		lookedUp.Go(func() {
			// until the lookup finds the registry closed
			for calls := 0; ; calls++ {
				if calls == warm {
					warmed.Done()
				}
				err := lookup()
				if err == nil {
					select {
					case <-late:
						assert.Fail(t, "the registry is closed, and the lookup succeeds", "lookup %d", i)
						return
					default:
					}
					continue
				}
				assert.True(t, isClosedError(err), "lookup %d: %v", i, err)
				if calls < warm {
					warmed.Done()
				}
				return
			}
		})
	}
	for i, change := range changes {
		changed.Go(func() {
			for {
				select {
				case <-closed:
					return
				default:
				}
				err := change()
				if err != nil && !assert.True(t, isClosedError(err), "change %d: %v", i, err) {
					return
				}
				// the lookups run between two changes, also on one CPU
				runtime.Gosched()
			}
		})
	}

	warmed.Wait()
	var closing sync.WaitGroup
	for range closers {
		closing.Go(func() {
			assert.NoError(t, f.registry.Close())
		})
	}
	closing.Wait()
	timer := time.AfterFunc(budget, func() { close(late) })
	lookedUp.Wait()
	timer.Stop()
	close(closed)
	changed.Wait()

	assert.Zero(t, f.registry.Len())
	assert.Zero(t, f.cloud.open(), "a client of a key provider is open")
	for i, closes := range f.counted.closes() {
		assert.Equal(t, int32(1), closes, "client %d", i)
	}
	_, err = f.resolve(peerProfile)
	assert.ErrorIs(t, err, ca.ErrRegistryClosed)
}
