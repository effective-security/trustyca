package ca_test

import (
	"context"
	"crypto"
	"fmt"
	"math/rand/v2"
	"strconv"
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// The org of forgetFixture, the row of its key provider and the name of
	// the provider
	forgetOrg      = 1
	forgetProvider = 11
	// secondProvider is another key provider of the org and secondKMS its
	// name; otherOrg has otherOrgProvider. The generations of the two orgs
	// are not the same one.
	secondProvider   = 12
	secondKMS        = "second-kms"
	otherOrg         = 2
	otherOrgProvider = 21

	// versionKeyPrefix starts the access key of a version of the row of a
	// key provider, and versionKeyFormat makes the key of its number
	versionKeyPrefix = "AKIA"
	versionKeyFormat = versionKeyPrefix + "%016d"
	// lostLookups is the number of lookups that lose a race together
	lostLookups = 4
	// shortTTL is a time to live of the providers in memory that a test
	// waits for: long enough for the lookups that follow a load
	shortTTL = 200 * time.Millisecond
	// waitTimeout and waitTick are how long and how often a test asks
	// whether something that happens later has happened
	waitTimeout = 5 * time.Second
	waitTick    = time.Millisecond
)

// versionKey returns the access key of the version of a row: every version of
// a test has credentials of its own, so that the credentials a signer was
// made with name the version of the row
func versionKey(version int) string {
	return fmt.Sprintf(versionKeyFormat, version)
}

// keyVersion returns the version that an access key of versionKey names
func keyVersion(accessKey string) (int, error) {
	version, err := strconv.Atoi(strings.TrimPrefix(accessKey, versionKeyPrefix))
	if err != nil {
		return 0, errors.Wrapf(err, "not the access key of a version: %s", accessKey)
	}
	return version, nil
}

// signedInClient is a client of the cloud whose keys say which access key it
// signed in with
type signedInClient struct {
	*cloudClient
	accessKey string
}

// GetKey returns the key of an issuer with the access key of the client
func (p *signedInClient) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	key, err := p.cloudClient.GetKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.Errorf("key of %T type does not sign", key)
	}
	return &signedInKey{
		Signer:    signer,
		accessKey: p.accessKey,
	}, nil
}

// signedInKey is the signer of an issuer with the access key of the client
// that loaded it: the credentials the issuer signs with
type signedInKey struct {
	crypto.Signer
	accessKey string
}

// signerVersion returns the version of the row whose credentials the signer
// was made with
func signerVersion(signer crypto.Signer) (int, error) {
	key, ok := signer.(*signedInKey)
	if !ok {
		return 0, errors.Errorf("signer of %T type is not of a client of the test", signer)
	}
	return keyVersion(key.accessKey)
}

// forgetFixture is a CA of an org that has a key provider and a root whose
// key is in it. Every version of the row of the provider has an access key of
// its own (versionKey), all of the account that has the key, so a lookup says
// which version it used: the first one is 1.
type forgetFixture struct {
	*orgFixture
	// row is the newest row of the provider that the store has
	row *model.KeyProvider
	// version is the number of row
	version int
	// issuerID is the ID of the root
	issuerID uint64
	// skid is the key identifier of the root
	skid string
}

// newForgetFixture returns the fixture with the first version of the provider
// in memory. A provider that leaves the memory is closed after retireDelay:
// a test whose lookups go on with one sets a delay that does not end. The
// mods change the other settings of the key providers, such as the size and
// the time to live of their memory.
func newForgetFixture(t *testing.T, retireDelay time.Duration, mods ...func(cfg *ca.OrgKeyProvidersConfig)) *forgetFixture {
	t.Helper()
	// the account of every access key of a version, set before the first
	// client signs in
	var account *cloudAccount
	f := &forgetFixture{
		orgFixture: newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) {
			load := cfg.Load
			cfg.RetireDelay = retireDelay
			for _, mod := range mods {
				mod(cfg)
			}
			cfg.Load = func(cfg cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
				prov, err := load(cfg, creds)
				if err != nil {
					return nil, err
				}
				client := prov.(*cloudClient)
				client.account = account
				return &signedInClient{
					cloudClient: client,
					accessKey:   creds.AWS.AccessKeyID,
				}, nil
			}
		}),
		version: 1,
	}
	account = f.cloud.accounts[accountA]
	f.row = f.provider(forgetProvider, forgetOrg, ownKMS, versionKey(f.version))
	issuer := f.ownRoot(forgetOrg, ownKMS, "A")
	f.issuerID = issuer.ID.UInt64()
	f.skid = issuer.Skid
	return f
}

// next stores the next version of the row of the provider, as another
// request or another instance does, and returns it. Nothing is told to the
// key providers.
func (f *forgetFixture) next() *model.KeyProvider {
	f.t.Helper()
	f.version++
	f.row = f.active(f.row, accessKey(versionKey(f.version)))
	return f.row
}

// forget drops the provider from memory
func (f *forgetFixture) forget() {
	f.orgs.Forget(forgetOrg, forgetProvider)
}

// refresh tells the key providers that this instance stored the row
func (f *forgetFixture) refresh(row *model.KeyProvider) {
	f.t.Helper()
	require.NoError(f.t, f.orgs.Refresh(f.ctx, row))
}

// reads returns how many times the row of the provider was read by its ID
func (f *forgetFixture) reads() int {
	return f.rows.count(readGetKeyProvider, idArg(forgetProvider))
}

// issuerRow returns the row of the root, a copy for each caller
func (f *forgetFixture) issuerRow() (*model.Issuer, error) {
	return f.db.GetIssuer(f.ctx, f.issuerID)
}

// builtVersion returns the version of the provider that the registry built
// the root with, or builds it with now
func (f *forgetFixture) builtVersion() (int, error) {
	row, err := f.issuerRow()
	if err != nil {
		return 0, err
	}
	issuer, err := f.registry.Issuer(f.ctx, row)
	if err != nil {
		return 0, err
	}
	return signerVersion(issuer.Signer())
}

// bySKIDVersion is builtVersion for the root that its key identifier names,
// as a request for the status of a certificate finds it
func (f *forgetFixture) bySKIDVersion() (int, error) {
	issuer, _, err := f.registry.IssuerBySKID(f.ctx, f.skid)
	if err != nil {
		return 0, err
	}
	return signerVersion(issuer.Signer())
}

// signedVersion returns the version of the provider that gives the signer of
// the root
func (f *forgetFixture) signedVersion() (int, error) {
	row, err := f.issuerRow()
	if err != nil {
		return 0, err
	}
	signer, err := f.keys.Signer(f.ctx, row)
	if err != nil {
		return 0, err
	}
	return signerVersion(signer)
}

// newIssuerVersion returns the version of the provider that a new issuer of
// the org gets by the name of the provider
func (f *forgetFixture) newIssuerVersion() (int, error) {
	kp, err := f.keys.Provider(f.ctx, ownKMS, xdb.NewID(forgetOrg), pb.AuthorityType_Root)
	if err != nil {
		return 0, err
	}
	return providerVersion(kp)
}

// providerVersion returns the version of the row that the provider was
// loaded from
func providerVersion(kp *ca.KeyProvider) (int, error) {
	client, ok := kp.Provider.(*signedInClient)
	if !ok {
		return 0, errors.Errorf("provider of %T type is not a client of the test", kp.Provider)
	}
	return keyVersion(client.accessKey)
}

// providerLookup is a lookup of the key provider of forgetFixture, which
// reads its row when the provider is not in memory
type providerLookup struct {
	name string
	// read and arg name the read of the store that the lookup makes
	read string
	arg  string
	// run returns the version of the provider that the lookup used
	run func(f *forgetFixture) (int, error)
}

// providerLookups are the lookups of a key provider: the three that find it
// by the row of an issuer, and the one of a new issuer, which reads the
// providers of the org
var providerLookups = []providerLookup{
	{
		name: "the build of an issuer",
		read: readGetKeyProvider,
		arg:  idArg(forgetProvider),
		run:  (*forgetFixture).builtVersion,
	},
	{
		name: "the build of an issuer by its key identifier",
		read: readGetKeyProvider,
		arg:  idArg(forgetProvider),
		run:  (*forgetFixture).bySKIDVersion,
	},
	{
		name: "the signer of an issuer",
		read: readGetKeyProvider,
		arg:  idArg(forgetProvider),
		run:  (*forgetFixture).signedVersion,
	},
	{
		name: "the provider of a new issuer",
		read: readGetOrgKeyProviders,
		arg:  idArg(forgetOrg),
		run:  (*forgetFixture).newIssuerVersion,
	},
}

// requireVersion checks that every lookup of the provider uses the version
// now, and that together they read its row by its ID as many times as reads
func (f *forgetFixture) requireVersion(version, reads int) {
	f.t.Helper()
	before := f.reads()
	f.requireLookups(version)
	assert.Equal(f.t, reads, f.reads()-before, "the reads of the row")
}

// requireLookups checks that every lookup of the provider uses the version
// now, whatever it reads for that
func (f *forgetFixture) requireLookups(version int) {
	f.t.Helper()
	for _, lookup := range providerLookups {
		got, err := lookup.run(f)
		require.NoError(f.t, err, lookup.name)
		assert.Equal(f.t, version, got, lookup.name)
	}
}

// TestOrgKeyProviders_ForgetDuringLookup covers a lookup that read the row of
// a key provider before the row changed and the provider was forgotten: the
// lookup uses what it read, for its request ran beside the change, and the
// provider is not kept in memory, so the next lookup reads the row again and
// the registry builds the issuer with the provider of the current row
func TestOrgKeyProviders_ForgetDuringLookup(t *testing.T) {
	t.Parallel()
	for _, lookup := range providerLookups {
		t.Run(lookup.name, func(t *testing.T) {
			t.Parallel()
			f := newForgetFixture(t, time.Minute)
			// the provider left the memory, as after the time to live
			f.forget()

			var got int
			var err error
			f.rows.during(t, lookup.read, lookup.arg, func() {
				got, err = lookup.run(f)
			}, func() {
				f.next()
				f.forget()
			})
			require.NoError(t, err)
			assert.Equal(t, 1, got, "the lookup uses the row it read")
			f.requireVersion(2, 1)
		})
	}
}

// TestOrgKeyProviders_LookupAfterForget covers a lookup that starts after the
// provider was forgotten: what it reads is kept in memory
func TestOrgKeyProviders_LookupAfterForget(t *testing.T) {
	t.Parallel()
	for _, lookup := range providerLookups {
		t.Run(lookup.name, func(t *testing.T) {
			t.Parallel()
			f := newForgetFixture(t, time.Minute)
			f.next()
			f.forget()

			got, err := lookup.run(f)
			require.NoError(t, err)
			assert.Equal(t, 2, got)
			f.requireVersion(2, 0)
		})
	}
}

// TestOrgKeyProviders_LookupKept covers what a lookup of a key provider that
// is not in memory does with the provider when something else happens between
// its read and the end of its load. Every Forget and every Refresh of a
// provider of its org has it not kept, also one that changes nothing in
// memory: the generation is one of the org, and another org leaves it as it
// is.
func TestOrgKeyProviders_LookupKept(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// before runs before the lookup starts
		before func(f *forgetFixture) *model.KeyProvider
		// change runs while the lookup has its rows, with what before returned
		change func(f *forgetFixture, row *model.KeyProvider)
		kept   bool
	}{
		{
			name: "nothing",
			kept: true,
		},
		{
			name: "Refresh of the version in memory",
			change: func(f *forgetFixture, _ *model.KeyProvider) {
				f.refresh(f.row)
			},
		},
		{
			name: "Refresh of an older version than the one in memory",
			before: func(f *forgetFixture) *model.KeyProvider {
				older := f.row
				f.refresh(f.next())
				return older
			},
			change: func(f *forgetFixture, older *model.KeyProvider) {
				f.refresh(older)
			},
		},
		{
			name: "Forget of a provider of another org",
			change: func(f *forgetFixture, _ *model.KeyProvider) {
				f.orgs.Forget(otherOrg, otherOrgProvider)
			},
			kept: true,
		},
		{
			name: "Forget of the provider, which is not in memory",
			change: func(f *forgetFixture, _ *model.KeyProvider) {
				f.orgs.Forget(forgetOrg, secondProvider)
			},
		},
		{
			name: "Forget of another provider of the org",
			change: func(f *forgetFixture, _ *model.KeyProvider) {
				f.forget()
			},
		},
		{
			name: "Refresh of a newer version of another provider of the org",
			change: func(f *forgetFixture, _ *model.KeyProvider) {
				f.refresh(f.next())
			},
		},
		{
			name: "Refresh of another provider of the org that is not in memory",
			before: func(f *forgetFixture) *model.KeyProvider {
				f.forget()
				return nil
			},
			change: func(f *forgetFixture, _ *model.KeyProvider) {
				f.refresh(f.next())
			},
		},
	}
	second := func(f *forgetFixture) (*ca.KeyProvider, error) {
		return f.keys.Provider(f.ctx, secondKMS, xdb.NewID(forgetOrg), pb.AuthorityType_Root)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newForgetFixture(t, time.Minute)
			f.provider(secondProvider, forgetOrg, secondKMS, versionKey(1))
			f.provider(otherOrgProvider, otherOrg, ownKMS, versionKey(1))
			var row *model.KeyProvider
			if tc.before != nil {
				row = tc.before(f)
			}

			var kp *ca.KeyProvider
			var err error
			f.rows.during(t, readGetOrgKeyProviders, idArg(forgetOrg), func() {
				kp, err = second(f)
			}, func() {
				if tc.change != nil {
					tc.change(f, row)
				}
			})
			require.NoError(t, err)
			next, err := second(f)
			require.NoError(t, err)
			assert.False(t, next.Retired())
			if tc.kept {
				assert.Same(t, kp, next)
				return
			}
			assert.NotSame(t, kp, next, "the provider is loaded again")
			assert.True(t, kp.Retired(), "what was built with the provider of the lookup is built again")
			again, err := second(f)
			require.NoError(t, err)
			assert.Same(t, next, again)
		})
	}
}

// TestOrgKeyProviders_RefreshThenEvicted covers a Refresh that changes
// nothing in memory, where another lookup already put the provider of its row
// or of a newer one, while a lookup that read an older row is on its way. The
// provider then leaves the memory, by its size or by the time to live, before
// that lookup goes on: it has nothing in memory to compare its row with, and
// still does not add its provider, since Refresh raised the generation.
func TestOrgKeyProviders_RefreshThenEvicted(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name string
		// newer says that the memory has a newer row than the one of Refresh
		newer bool
	}{
		{
			name: "Refresh of the version in memory",
		},
		{
			name:  "Refresh of an older version than the one in memory",
			newer: true,
		},
	}
	evictions := []struct {
		name string
		cfg  func(cfg *ca.OrgKeyProvidersConfig)
		// evict makes the provider leave the memory
		evict func(t *testing.T, f *forgetFixture, kp *ca.KeyProvider)
		// reads is how many times the lookups read the row afterwards; -1
		// when the time to live decides
		reads int
	}{
		{
			name: "evicted by the size of the memory",
			cfg: func(cfg *ca.OrgKeyProvidersConfig) {
				cfg.Size = 1
			},
			evict: func(t *testing.T, f *forgetFixture, kp *ca.KeyProvider) {
				require.False(t, kp.Retired(), "Refresh changes nothing in memory")
				_, err := f.keys.Provider(f.ctx, secondKMS, xdb.NewID(forgetOrg), pb.AuthorityType_Root)
				require.NoError(t, err)
				require.True(t, kp.Retired(), "the other provider takes its place")
			},
			reads: 1,
		},
		{
			name: "expired by the time to live",
			cfg: func(cfg *ca.OrgKeyProvidersConfig) {
				cfg.TTL = shortTTL
			},
			evict: func(t *testing.T, _ *forgetFixture, kp *ca.KeyProvider) {
				require.Eventually(t, kp.Retired, waitTimeout, waitTick)
			},
			reads: -1,
		},
	}
	for _, row := range rows {
		for _, eviction := range evictions {
			t.Run(row.name+", "+eviction.name, func(t *testing.T) {
				t.Parallel()
				f := newForgetFixture(t, time.Minute, eviction.cfg)
				f.provider(secondProvider, forgetOrg, secondKMS, versionKey(1))
				f.forget()

				var got int
				var err error
				f.rows.during(t, readGetKeyProvider, idArg(forgetProvider), func() {
					got, err = f.signedVersion()
				}, func() {
					stored := f.next()
					if row.newer {
						// of a later change, whose Refresh has not run yet
						f.next()
					}
					// another lookup reads the newest row and adds its provider
					kp, err := f.keys.Provider(f.ctx, ownKMS, xdb.NewID(forgetOrg), pb.AuthorityType_Root)
					require.NoError(t, err)
					f.refresh(stored)
					eviction.evict(t, f, kp)
				})
				require.NoError(t, err)
				assert.Equal(t, 1, got, "the lookup uses the row it read")
				if eviction.reads < 0 {
					f.requireLookups(f.version)
					return
				}
				f.requireVersion(f.version, eviction.reads)
			})
		}
	}
}

// clients returns how many clients signed in to the cloud, closed or not
func (c *fakeCloud) clients() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.opened)
}

// TestOrgKeyProviders_Burst covers the lookups of a key provider that is not
// in memory, which read its row at one time. They load one provider. When
// the row changed and the provider was forgotten since they read, each one
// has a provider of its own, which is retired from the start and closed after
// the delay of a retired one, so no client stays open for a lookup that lost.
func TestOrgKeyProviders_Burst(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// forgotten says that the row changes and the provider is forgotten
		// while the lookups have their rows
		forgotten bool
	}{
		{
			name: "one provider is loaded",
		},
		{
			name:      "the lookups that lost are closed",
			forgotten: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newForgetFixture(t, time.Millisecond)
			f.forget()
			// the client of the provider that left the memory
			require.Eventually(t, func() bool {
				return f.cloud.open() == 0
			}, waitTimeout, waitTick)

			lookup := func() (*ca.KeyProvider, error) {
				return f.keys.Provider(f.ctx, ownKMS, xdb.NewID(forgetOrg), pb.AuthorityType_Root)
			}
			held := f.rows.hold(lostLookups, readGetOrgKeyProviders, idArg(forgetOrg))
			kps := make([]*ca.KeyProvider, lostLookups)
			errs := make([]error, lostLookups)
			var wg sync.WaitGroup
			for i := range lostLookups {
				wg.Go(func() {
					kps[i], errs[i] = lookup()
				})
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				wg.Wait()
			}()
			select {
			case <-held.all:
			case <-done:
				require.FailNow(t, "the lookups did not read the providers of the org")
			}
			if tc.forgotten {
				f.next()
				f.forget()
			}
			// the lookups have signed in to nothing yet
			clients := f.cloud.clients()
			close(held.release)
			<-done

			for i, kp := range kps {
				require.NoError(t, errs[i])
				version, err := providerVersion(kp)
				require.NoError(t, err)
				assert.Equal(t, 1, version, "the lookup uses the row it read")
				if tc.forgotten {
					assert.True(t, kp.Retired(), "what is built with the provider is built again")
				} else {
					assert.Same(t, kps[0], kp)
					assert.False(t, kp.Retired())
				}
			}
			if !tc.forgotten {
				assert.Equal(t, 1, f.cloud.clients()-clients)
				assert.Equal(t, 1, f.cloud.open())
				return
			}
			assert.Equal(t, lostLookups, f.cloud.clients()-clients, "a client for each lookup")
			require.Eventually(t, func() bool {
				return f.cloud.open() == 0
			}, waitTimeout, waitTick, "the clients of the lookups are closed")

			kept, err := lookup()
			require.NoError(t, err)
			assert.False(t, kept.Retired())
			again, err := lookup()
			require.NoError(t, err)
			assert.Same(t, kept, again)
			assert.Equal(t, 1, f.cloud.open(), "the client of the provider in memory")
		})
	}
}

// TestOrgKeyProviders_Refresh covers what Refresh promises: once it has
// returned, the memory has no older version of the provider than its row,
// whatever the order in which the rows of two changes arrive and whatever a
// lookup read before
func TestOrgKeyProviders_Refresh(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		run  func(t *testing.T, f *forgetFixture)
		// want is the version every lookup uses afterwards, and reads how
		// many times they read the row by its ID
		want  int
		reads int
	}{
		{
			name: "a newer row replaces the provider in memory",
			run: func(_ *testing.T, f *forgetFixture) {
				f.refresh(f.next())
			},
			want: 2,
		},
		{
			name: "a newer row of a provider that is not in memory is read by the next lookup",
			run: func(_ *testing.T, f *forgetFixture) {
				f.forget()
				f.refresh(f.next())
			},
			want:  2,
			reads: 1,
		},
		{
			name: "a lookup with an older row and the provider in memory",
			run: func(t *testing.T, f *forgetFixture) {
				var got int
				var err error
				f.rows.during(t, readGetOrgKeyProviders, idArg(forgetOrg), func() {
					got, err = f.newIssuerVersion()
				}, func() {
					f.refresh(f.next())
				})
				require.NoError(t, err)
				assert.Equal(t, 2, got, "the lookup gets the newer provider in memory")
			},
			want: 2,
		},
		{
			name: "a lookup with an older row and no provider in memory",
			run: func(t *testing.T, f *forgetFixture) {
				f.forget()
				var got int
				var err error
				f.rows.during(t, readGetKeyProvider, idArg(forgetProvider), func() {
					got, err = f.signedVersion()
				}, func() {
					f.refresh(f.next())
				})
				require.NoError(t, err)
				assert.Equal(t, 1, got, "the lookup uses the row it read")
			},
			want:  2,
			reads: 1,
		},
		{
			name: "two rows out of order, the newer one in memory",
			run: func(_ *testing.T, f *forgetFixture) {
				older := f.next()
				f.refresh(f.next())
				f.refresh(older)
			},
			want: 3,
		},
		{
			name: "two rows out of order, the newer one forgotten in between",
			run: func(_ *testing.T, f *forgetFixture) {
				older := f.next()
				f.refresh(f.next())
				f.forget()
				f.refresh(older)
			},
			want:  3,
			reads: 1,
		},
		{
			name: "two rows out of order, no provider in memory",
			run: func(_ *testing.T, f *forgetFixture) {
				f.forget()
				older := f.next()
				f.refresh(f.next())
				f.refresh(older)
			},
			want:  3,
			reads: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newForgetFixture(t, time.Minute)
			tc.run(t, f)
			f.requireVersion(tc.want, tc.reads)
		})
	}
}

// TestOrgKeyProviders_RefreshFails covers a row that does not load: the
// provider of the former row does not stay in memory, with or without a
// Forget of the caller
func TestOrgKeyProviders_RefreshFails(t *testing.T) {
	t.Parallel()
	f := newForgetFixture(t, time.Minute)
	former, err := f.keys.Provider(f.ctx, ownKMS, xdb.NewID(forgetOrg), pb.AuthorityType_Root)
	require.NoError(t, err)

	broken := *f.row
	broken.Credentials = "not-the-credentials-of-the-row"
	broken.UpdatedAt = xdb.UTC(f.row.UpdatedAt.UTC().Add(time.Second))
	f.rows.put(&broken)
	err = f.orgs.Refresh(f.ctx, &broken)
	require.ErrorContains(t, err, "unable to unprotect the credentials")
	assert.True(t, former.Retired())
	_, err = f.signedVersion()
	require.ErrorContains(t, err, "unable to unprotect the credentials", "the row is read again")

	// a row that is not Active is refused, and the provider is not in memory
	// either
	f.next()
	_, err = f.signedVersion()
	require.NoError(t, err)
	pending := *f.row
	pending.Status = pb.KeyProviderStatus_Pending
	pending.UpdatedAt = xdb.UTC(f.row.UpdatedAt.UTC().Add(time.Second))
	f.rows.put(&pending)
	require.ErrorIs(t, f.orgs.Refresh(f.ctx, &pending), ca.ErrKeyProviderNotActive)
	_, err = f.signedVersion()
	require.ErrorIs(t, err, ca.ErrKeyProviderNotActive)
}

// TestOrgKeyProviders_ForgetRace runs the lookups of a key provider while
// several requests change its row, each of which then tells the key providers
// with Refresh or with Forget, in an order that is not the one of the rows.
// A lookup that starts after one of them returned never uses an older version
// than its row: neither the memory nor an issuer of the registry has one.
func TestOrgKeyProviders_ForgetRace(t *testing.T) {
	t.Parallel()
	f := newForgetFixture(t, time.Minute)

	const (
		readers = 8
		writers = 3
		// the writers make up to rounds versions, for as long as budget: with
		// one or two CPUs and the race detector a round takes much longer
		rounds = 300
		budget = 2 * time.Second
	)
	stop := make(chan struct{})
	stopped := func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}
	var (
		// commit makes the store get the versions in their order, as the DB
		// does for the changes of one row; row and version are the last one
		commit  sync.Mutex
		row     = f.row
		version = f.version
		// seen is the newest version that a Refresh or a Forget that returned
		// was called for
		seen atomic.Int64
	)
	seen.Store(int64(version))
	// store commits the next version; false when there is none
	store := func() (*model.KeyProvider, int, bool) {
		commit.Lock()
		defer commit.Unlock()
		if version >= rounds || stopped() {
			return nil, 0, false
		}
		next, err := f.orgs.WithCredentials(f.ctx, row, accessKey(versionKey(version+1)))
		if !assert.NoError(t, err) {
			return nil, 0, false
		}
		next.UpdatedAt = xdb.UTC(row.UpdatedAt.UTC().Add(time.Second))
		f.rows.put(next)
		row = next
		version++
		return next, version, true
	}

	var changes, lookups sync.WaitGroup
	for range writers {
		changes.Go(func() {
			for {
				next, number, ok := store()
				if !ok {
					return
				}
				if rand.IntN(3) == 0 {
					f.forget()
				} else if !assert.NoError(t, f.orgs.Refresh(f.ctx, next)) {
					return
				}
				for {
					last := seen.Load()
					if last >= int64(number) || seen.CompareAndSwap(last, int64(number)) {
						break
					}
				}
			}
		})
	}
	for i := range readers {
		lookups.Go(func() {
			lookup := providerLookups[i%len(providerLookups)]
			for !stopped() {
				last := int(seen.Load())
				got, err := lookup.run(f)
				if !assert.NoError(t, err, lookup.name) {
					return
				}
				if !assert.GreaterOrEqual(t, got, last, lookup.name) {
					return
				}
			}
		})
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		changes.Wait()
	}()
	timeout := time.NewTimer(budget)
	defer timeout.Stop()
	select {
	case <-written:
	case <-timeout.C:
	}
	close(stop)
	<-written
	lookups.Wait()

	commit.Lock()
	last := version
	commit.Unlock()
	require.Equal(t, int64(last), seen.Load(), "every change was told")
	before := f.reads()
	for _, lookup := range providerLookups {
		got, err := lookup.run(f)
		require.NoError(t, err, lookup.name)
		assert.Equal(t, last, got, lookup.name)
	}
	assert.LessOrEqual(t, f.reads()-before, 1, "the row is read once at most")
}
