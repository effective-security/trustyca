package ca

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noIssuers is a DB that has no issuer under any key identifier; the methods
// it does not implement panic through the nil embedded interface
type noIssuers struct {
	db.CaReadonlyDb
}

func (noIssuers) GetIssuerBySKID(_ context.Context, skid string) (*model.Issuer, error) {
	return nil, xdb.CheckNotFoundError(sql.ErrNoRows, "issuer", skid)
}

// expiredLabel is the responder profile of the issuers of withExpired
const expiredLabel = "ocsp"

// withExpired returns a registry with two issuers of an org in memory and an
// expired entry before, between and after them in the order of their use, as
// the cache has them: it removes the expired entries a hundredth of the TTL
// apart, and until then they are counted and their keys are listed. The cache
// of the issuers has the clock of the test and no goroutine, so nothing
// removes them meanwhile.
func withExpired(t *testing.T) (r *Registry, org xdb.ID, first, last *issuerEntry) {
	t.Helper()
	r = NewRegistry(noIssuers{}, nil, Options{})
	t.Cleanup(func() { assert.NoError(t, r.Close()) })
	clock := newTestClock()
	r.issuers.Close()
	r.issuers = newClockedCache[uint64, *issuerEntry](0, nil, testCacheTTL, clock.Now, 0)
	org = xdb.NewID(1)
	add := func(id uint64) *issuerEntry {
		e := &issuerEntry{
			row: &model.Issuer{
				ID:     xdb.NewID(id),
				OrgID:  org,
				Skid:   xdb.IDString(id),
				Status: pb.IssuerStatus_Active,
			},
			responder: expiredLabel,
		}
		r.issuers.Add(id, e)
		return e
	}
	// these expire first
	add(1)
	add(3)
	add(5)
	clock.Advance(testCacheTTL / 2)
	first = add(2)
	last = add(4)
	// used in the order of their IDs
	for id := uint64(1); id <= 5; id++ {
		_, ok := r.issuers.Get(id)
		require.True(t, ok)
	}
	clock.Advance(testCacheTTL/2 + time.Second)
	require.Equal(t, []uint64{1, 2, 3, 4, 5}, r.issuers.Keys())
	require.Equal(t, 5, r.Len())
	require.Equal(t, []*issuerEntry{first, last}, r.issuers.Values())
	return r, org, first, last
}

// TestRegistry_ExpiredEntries covers what reads every issuer in memory, the
// lookups by key identifier and by hash and the invalidation of a profile,
// over entries that have expired and that the cache has not removed yet:
// they are no issuers in memory
func TestRegistry_ExpiredEntries(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	anyIssuer := func(*authority.Issuer) bool { return true }
	tests := []struct {
		name string
		run  func(t *testing.T, r *Registry, org xdb.ID, first, last *issuerEntry)
	}{
		{
			name: "built",
			run: func(t *testing.T, r *Registry, _ xdb.ID, first, last *issuerEntry) {
				built := r.built()
				if assert.Len(t, built, 2) {
					assert.Same(t, first, built[0])
					assert.Same(t, last, built[1])
				}
			},
		},
		{
			name: "IssuerBySKID",
			run: func(t *testing.T, r *Registry, _ xdb.ID, _, last *issuerEntry) {
				_, _, err := r.IssuerBySKID(ctx, "none")
				assert.ErrorIs(t, err, ErrIssuerNotFound)
				_, row, err := r.IssuerBySKID(ctx, last.row.Skid)
				assert.NoError(t, err)
				assert.Same(t, last.row, row)
			},
		},
		{
			name: "issuerInMemory",
			run: func(t *testing.T, r *Registry, _ xdb.ID, first, _ *issuerEntry) {
				_, _, err := r.issuerInMemory(ctx, func(*authority.Issuer) bool { return false })
				assert.ErrorIs(t, err, ErrIssuerNotFound)
				_, row, err := r.issuerInMemory(ctx, anyIssuer)
				assert.NoError(t, err)
				assert.Same(t, first.row, row)
			},
		},
		{
			name: "InvalidateProfile",
			run: func(t *testing.T, r *Registry, org xdb.ID, first, last *issuerEntry) {
				r.InvalidateProfile(org, xdb.ID(0), expiredLabel)
				assert.True(t, first.outdated())
				assert.True(t, last.outdated())
				// a retired issuer only says which row it is, and the DB
				// has none
				_, _, err := r.issuerInMemory(ctx, anyIssuer)
				assert.ErrorIs(t, err, ErrIssuerNotFound)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, org, first, last := withExpired(t)
			assert.NotPanics(t, func() {
				tc.run(t, r, org, first, last)
			})
		})
	}
}

// TestRegistry_Close_Generations covers the generations at Close: every one
// is raised, as by Purge, so a lookup that read a row before Close does not
// add it afterwards, in the registry and in the key providers of the orgs
func TestRegistry_Close_Generations(t *testing.T) {
	t.Parallel()
	dp, err := dataprotection.NewSymmetric([]byte("close-generations"))
	require.NoError(t, err)
	keys, err := NewKeys(nil, dp)
	require.NoError(t, err)
	orgs, err := NewOrgKeyProviders(noRows{}, dp, OrgKeyProvidersConfig{})
	require.NoError(t, err)
	keys.SetOrgProviders(orgs)
	r := NewRegistry(noIssuers{}, keys, Options{})

	// orgs with a generation of their own, and one that has none yet
	const closedOrgs = 16
	before := make([]uint64, closedOrgs)
	own := make([]uint64, closedOrgs)
	for i := range own {
		id := uint64(i + 1)
		own[i] = id
		if i > 0 {
			r.InvalidateIssuer(&model.Issuer{
				ID:    xdb.NewID(id),
				OrgID: xdb.NewID(id),
			})
			orgs.Forget(id, id)
		}
		before[i] = r.generation(id)
		require.Equal(t, before[i], orgs.generation(id))
	}
	require.NoError(t, r.Close())
	for i, id := range own {
		assert.Greater(t, r.generation(id), before[i], "the registry, org %d", id)
		assert.Greater(t, orgs.generation(id), before[i], "the key providers, org %d", id)
	}
	// a resolution that was read under a former generation is not kept, and
	// one that is read now is not either
	key := scopeKey{orgID: own[0]}
	keep(r, before[0], r.profiles, key, &model.CertificateProfile{})
	keep(r, r.generation(own[0]), r.profiles, key, &model.CertificateProfile{})
	assert.Zero(t, r.profiles.Len())
}

// TestGenerations_OfOrg covers the generation of an org in the registry and
// in the key providers of the orgs: it is of that org alone. The
// invalidations of other orgs, however many, leave it, so what a lookup of
// the org builds or loads beside them is kept.
func TestGenerations_OfOrg(t *testing.T) {
	t.Parallel()
	const (
		org    = 1
		id     = 7
		others = 1000
	)
	dp, err := dataprotection.NewSymmetric([]byte("generations-of-org"))
	require.NoError(t, err)
	keys, err := NewKeys(nil, dp)
	require.NoError(t, err)
	orgs, err := NewOrgKeyProviders(noRows{}, dp, OrgKeyProvidersConfig{})
	require.NoError(t, err)
	keys.SetOrgProviders(orgs)
	r := NewRegistry(noIssuers{}, keys, Options{})
	t.Cleanup(func() { assert.NoError(t, r.Close()) })

	gen, loaded := r.generation(org), orgs.generation(org)
	at := r.reading(org)
	var all readings
	r.readAll(&all)
	for other := uint64(org + 1); other <= org+others; other++ {
		r.InvalidateIssuer(&model.Issuer{
			ID:    xdb.NewID(other),
			OrgID: xdb.NewID(other),
		})
		orgs.Forget(other, id)
	}
	assert.Equal(t, gen, r.generation(org), "the registry")
	assert.Equal(t, loaded, orgs.generation(org), "the key providers")
	entry := func() *issuerEntry {
		return &issuerEntry{
			row: &model.Issuer{
				ID:    xdb.NewID(id),
				OrgID: xdb.NewID(org),
			},
		}
	}
	assert.True(t, r.keepIssuer(at, entry()), "an issuer of a lookup of the org")
	assert.True(t, r.keepIssuer(r.at(&all, org), entry()), "an issuer of a lookup that learned the org from its row")
}

// TestRegistry_KeepIssuer covers the addition of a built issuer under the
// generation that its lookup took: it is kept while no invalidation of its
// org ended since, and under the generation of its own org only. An issuer
// that is not kept changes nothing in memory: a retired issuer of the row
// stays.
func TestRegistry_KeepIssuer(t *testing.T) {
	t.Parallel()
	const (
		org = 1
		id  = 7
	)
	const other = org + 1
	noProject := xdb.ID(0)
	own := func(r *Registry) reading { return r.reading(org) }
	entry := func() *issuerEntry {
		return &issuerEntry{
			row: &model.Issuer{
				ID:    xdb.NewID(id),
				OrgID: xdb.NewID(org),
			},
		}
	}
	tests := []struct {
		name string
		// at takes the generation of the lookup, before change
		at     func(r *Registry) reading
		change func(r *Registry)
		kept   bool
		// emptied is true when the change removes every issuer from memory
		emptied bool
	}{
		{
			name: "the generation of the lookup",
			at:   own,
			kept: true,
		},
		{
			name: "the generations of every org",
			at: func(r *Registry) reading {
				var all readings
				r.readAll(&all)
				return r.at(&all, org)
			},
			kept: true,
		},
		{
			name: "another org invalidated",
			at:   own,
			change: func(r *Registry) {
				r.InvalidateProfile(xdb.NewID(other), noProject, expiredLabel)
				r.InvalidateIssuer(&model.Issuer{
					ID:    xdb.NewID(id + 1),
					OrgID: xdb.NewID(other),
				})
			},
			kept: true,
		},
		{
			name: "a profile of the org invalidated",
			at:   own,
			change: func(r *Registry) {
				r.InvalidateProfile(xdb.NewID(org), noProject, expiredLabel)
			},
		},
		{
			name: "another issuer of the org invalidated",
			at:   own,
			change: func(r *Registry) {
				r.InvalidateIssuer(&model.Issuer{
					ID:    xdb.NewID(id + 1),
					OrgID: xdb.NewID(org),
				})
			},
		},
		{
			name: "the generations of every org, the org invalidated",
			at: func(r *Registry) reading {
				var all readings
				r.readAll(&all)
				return r.at(&all, org)
			},
			change: func(r *Registry) {
				r.InvalidateProfile(xdb.NewID(org), noProject, expiredLabel)
			},
		},
		{
			name: "the generation of another org",
			at: func(r *Registry) reading {
				return r.reading(other)
			},
		},
		{
			name:    "purged",
			at:      own,
			change:  (*Registry).Purge,
			emptied: true,
		},
		{
			name: "closed",
			at:   own,
			change: func(r *Registry) {
				assert.NoError(t, r.Close())
			},
			emptied: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := NewRegistry(noIssuers{}, nil, Options{})
			t.Cleanup(func() { assert.NoError(t, r.Close()) })
			// a retired issuer of the row is in memory
			retired := entry()
			retired.responderChanged.Store(true)
			require.True(t, r.issuers.Add(id, retired))

			at := tc.at(r)
			if tc.change != nil {
				tc.change(r)
			}
			built := entry()
			assert.Equal(t, tc.kept, r.keepIssuer(at, built))
			inMemory, ok := r.issuers.Peek(id)
			switch {
			case tc.kept:
				require.True(t, ok)
				assert.Same(t, built, inMemory)
			case tc.emptied:
				assert.False(t, ok)
			default:
				require.True(t, ok, "the retired issuer left the memory")
				assert.Same(t, retired, inMemory)
			}
		})
	}
}

// TestReading_Covers covers which build answers a request that waited for
// it: one of the same org whose generation is not older than the one of the
// request
func TestReading_Covers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		build reading
		asked reading
		exp   bool
	}{
		{
			name:  "the same generation",
			build: reading{orgID: 3, gen: 5},
			asked: reading{orgID: 3, gen: 5},
			exp:   true,
		},
		{
			name:  "a later build",
			build: reading{orgID: 3, gen: 6},
			asked: reading{orgID: 3, gen: 5},
			exp:   true,
		},
		{
			name:  "asked after an invalidation",
			build: reading{orgID: 3, gen: 5},
			asked: reading{orgID: 3, gen: 6},
		},
		{
			name:  "another org",
			build: reading{orgID: 4, gen: 5},
			asked: reading{orgID: 3, gen: 5},
		},
		{
			// read before an invalidation that ended before the org was
			// known: how old the build is is not known
			name: "a build under a superseded reading",
			build: reading{
				orgID:      3,
				gen:        5,
				superseded: true,
			},
			asked: reading{orgID: 3, gen: 5},
		},
		{
			name:  "asked under a superseded reading",
			build: reading{orgID: 3, gen: 6},
			asked: reading{
				orgID:      3,
				gen:        5,
				superseded: true,
			},
			exp: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.exp, tc.build.covers(tc.asked))
		})
	}
}
