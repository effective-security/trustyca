package ca

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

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

// TestRegistry_ExpiredEntries covers the lookups and the invalidation that
// read every issuer in memory while entries expire: the cache removes the
// entries of one interval together, when the last of them has expired, and
// has no value for the others meanwhile
func TestRegistry_ExpiredEntries(t *testing.T) {
	t.Parallel()
	const (
		ttl = 200 * time.Millisecond
		// entries are added one every step, over several of the intervals
		// in which the cache removes them
		entries = 200
		step    = 100 * time.Microsecond
		label   = "ocsp"
	)
	ctx := context.Background()
	org := xdb.NewID(1)
	r := NewRegistry(noIssuers{}, nil, Options{
		TTL:  ttl,
		Size: entries,
	})
	tick := time.NewTicker(step)
	defer tick.Stop()
	for id := uint64(1); id <= entries; id++ {
		<-tick.C
		r.issuers.Add(id, &issuerEntry{
			row: &model.Issuer{
				ID:    xdb.NewID(id),
				OrgID: xdb.NewID(1),
				Skid:  xdb.IDString(id),
			},
			responder: label,
		})
	}

	// expired is set once the cache had an entry without a value
	expired := false
	lookups := func() {
		_, _, err := r.IssuerBySKID(ctx, "none")
		assert.ErrorIs(t, err, ErrIssuerNotFound)
		_, _, err = r.issuerInMemory(ctx, func(*authority.Issuer) bool { return false })
		assert.ErrorIs(t, err, ErrIssuerNotFound)
		r.InvalidateProfile(org, xdb.ID(0), label)
	}
	require.Eventually(t, func() bool {
		expired = expired || slices.Contains(r.issuers.Values(), nil)
		return !assert.NotPanics(t, lookups) || r.Len() == 0
	}, 50*ttl, step)
	assert.True(t, expired, "the lookups ran over entries that had expired")
}
