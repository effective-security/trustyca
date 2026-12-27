package ca

import (
	"context"
	"database/sql"
	"testing"
	"time"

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
				ID:    xdb.NewID(id),
				OrgID: org,
				Skid:  xdb.IDString(id),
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

	// an org of each counter
	before := make([]uint64, genStripes)
	own := make([]uint64, genStripes)
	found := 0
	for id := uint64(1); found < genStripes; id++ {
		stripe := genStripe(id)
		if own[stripe] != 0 {
			continue
		}
		own[stripe] = id
		before[stripe] = r.generation(id)
		require.Equal(t, before[stripe], orgs.generation(id))
		found++
	}
	require.NoError(t, r.Close())
	for stripe, id := range own {
		assert.Greater(t, r.generation(id), before[stripe], "the registry, org %d", id)
		assert.Greater(t, orgs.generation(id), before[stripe], "the key providers, org %d", id)
	}
	// a resolution that was read under a former generation is not kept, and
	// one that is read now is not either
	key := scopeKey{orgID: own[0]}
	keep(r, before[0], r.profiles, key, &model.CertificateProfile{})
	keep(r, r.generation(own[0]), r.profiles, key, &model.CertificateProfile{})
	assert.Zero(t, r.profiles.Len())
}
