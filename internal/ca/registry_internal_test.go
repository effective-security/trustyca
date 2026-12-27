package ca

import (
	"context"
	"database/sql"
	"testing"

	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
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
// expired entry before, between and after them, as the cache has them: the
// cache (hashicorp/golang-lru/v2/expirable, as pinned in go.mod) removes the
// entries of one interval, a hundredth of the TTL, together, and until then
// its Values has the zero value, a nil entry, in the place of each one that
// has expired. The nil values are put beside the issuers through the cache
// itself, so no clock is involved.
func withExpired(t *testing.T) (r *Registry, org xdb.ID, first, last *issuerEntry) {
	t.Helper()
	r = NewRegistry(noIssuers{}, nil, Options{})
	org = xdb.NewID(1)
	live := func(id uint64) *issuerEntry {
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
	r.issuers.Add(1, nil)
	first = live(2)
	r.issuers.Add(3, nil)
	last = live(4)
	r.issuers.Add(5, nil)
	require.Equal(t, []*issuerEntry{nil, first, nil, last, nil}, r.issuers.Values())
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
