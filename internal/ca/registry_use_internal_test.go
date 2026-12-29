package ca

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// useOrg and useIssuer are the org and the row ID of the issuer of these
	// tests
	useOrg    = 1
	useIssuer = 7
	// noStatus is a status that the API does not have
	noStatus = pb.IssuerStatus_Enum(99)
)

// issuerStatuses returns every status that the API has, and one that it does
// not have
func issuerStatuses() []pb.IssuerStatus_Enum {
	statuses := []pb.IssuerStatus_Enum{noStatus}
	for status := range pb.IssuerStatus_Enum_name {
		statuses = append(statuses, pb.IssuerStatus_Enum(status))
	}
	slices.Sort(statuses)
	return statuses
}

// TestUse_Allows covers the rule of the statuses: which rows an issuer is
// built from and returned for, by the use of the lookup. An issuer signs
// when it is Active, and publishes its CRL and answers an OCSP request when
// it is Active or Archived, which are the statuses of the issuers that the
// CRL publisher lists.
func TestUse_Allows(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		to      use
		allowed []pb.IssuerStatus_Enum
	}{
		{
			name:    "to sign",
			to:      toSign,
			allowed: []pb.IssuerStatus_Enum{pb.IssuerStatus_Active},
		},
		{
			name:    "to answer",
			to:      toAnswer,
			allowed: CrlStatuses,
		},
		{
			name: "no use",
		},
		{
			name: "a use that is none of them",
			to:   toAnswer + 1,
		},
	}
	statuses := issuerStatuses()
	require.Len(t, statuses, 7, "Unknown, Pending, Active, Archived, Destroyed, External, and one more")
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, status := range statuses {
				assert.Equal(t, slices.Contains(tc.allowed, status), tc.to.allows(status), status.String())
			}
		})
	}
}

// usedRegistry returns a registry over a DB without issuers and without
// keys, so a test fails when a lookup builds, and the row of an issuer of
// useOrg with the status
func usedRegistry(t *testing.T, status pb.IssuerStatus_Enum) (*Registry, *model.Issuer) {
	t.Helper()
	r := NewRegistry(noIssuers{}, nil, Options{})
	t.Cleanup(func() { assert.NoError(t, r.Close()) })
	return r, &model.Issuer{
		ID:        xdb.NewID(useIssuer),
		OrgID:     xdb.NewID(useOrg),
		Skid:      xdb.IDString(useIssuer),
		Status:    status,
		UpdatedAt: xdb.UTC(time.Unix(1_700_000_000, 0)),
	}
}

// earlier returns the row as a lookup has it that read it before it got the
// status it has: Active, and older
func earlier(row *model.Issuer) *model.Issuer {
	res := *row
	res.Status = pb.IssuerStatus_Active
	res.UpdatedAt = xdb.UTC(row.UpdatedAt.UTC().Add(-time.Second))
	return &res
}

// requireUse checks what a lookup with the use got: the issuer, when the
// status allows the use, or ErrIssuerNotActive
func requireUse(t *testing.T, to use, status pb.IssuerStatus_Enum, exp, got *issuerEntry, err error) {
	t.Helper()
	if to.allows(status) {
		require.NoError(t, err)
		assert.Same(t, exp, got)
		return
	}
	require.ErrorIs(t, err, ErrIssuerNotActive)
	assert.Nil(t, got)
}

// TestRegistry_AnswersUse covers the status of the row of an issuer that a
// lookup would return without building: one in memory, one that the build of
// another request holds, and a retired one in memory whose row would be
// built again. Whatever the status of the row that the lookup has, the issuer
// is returned only when the status of its own row allows the use of the
// lookup, and no row that does not allow it is built.
func TestRegistry_AnswersUse(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	anyIssuer := func(*authority.Issuer) bool { return true }
	uses := []use{toSign, toAnswer}

	for _, status := range issuerStatuses() {
		t.Run("in memory, "+status.String(), func(t *testing.T) {
			t.Parallel()
			r, row := usedRegistry(t, status)
			e := &issuerEntry{row: row}
			require.True(t, r.issuers.Add(useIssuer, e))
			at := r.reading(useOrg)
			for _, to := range uses {
				// the lookup has the row before the change of its status
				got, err := r.entry(ctx, earlier(row), at, to)
				requireUse(t, to, status, e, got, err)
				got, err = r.entryOf(ctx, earlier(row), to)
				requireUse(t, to, status, e, got, err)
				// and the row itself
				got, err = r.entry(ctx, row, at, to)
				requireUse(t, to, status, e, got, err)
				got, err = r.entryOf(ctx, row, to)
				requireUse(t, to, status, e, got, err)
			}
			// the lookups of an OCSP request do not find in memory what
			// does not answer, and the DB of the test has no issuer
			_, found, err := r.IssuerBySKID(ctx, row.Skid)
			if toAnswer.allows(status) {
				require.NoError(t, err)
				assert.Same(t, row, found)
			} else {
				assert.ErrorIs(t, err, ErrIssuerNotFound)
			}
			_, found, err = r.issuerInMemory(ctx, anyIssuer)
			if toAnswer.allows(status) {
				require.NoError(t, err)
				assert.Same(t, row, found)
			} else {
				assert.ErrorIs(t, err, ErrIssuerNotFound)
			}
			assert.Zero(t, r.Builds())
		})

		t.Run("held by a build, "+status.String(), func(t *testing.T) {
			t.Parallel()
			r, row := usedRegistry(t, status)
			e := &issuerEntry{row: row}
			at := r.reading(useOrg)
			// a request built the issuer and did not keep it, and another
			// one waits
			b := r.joinBuild(useIssuer)
			b.last, b.at = e, at
			for _, to := range uses {
				got, err := r.entry(ctx, earlier(row), at, to)
				requireUse(t, to, status, e, got, err)
			}
			require.NoError(t, b.take(ctx))
			r.leaveBuild(useIssuer, b, true)
			assert.Zero(t, r.Builds())
			assert.Zero(t, r.Len())
		})

		t.Run("in memory after the wait, "+status.String(), func(t *testing.T) {
			t.Parallel()
			type answer struct {
				entry *issuerEntry
				err   error
			}
			for _, to := range uses {
				r, row := usedRegistry(t, status)
				e := &issuerEntry{row: row}
				at := r.reading(useOrg)
				waits := make(chan struct{})
				r.OnBuildJoined(func(_ uint64, requests int) {
					if requests == 2 {
						close(waits)
					}
				})
				// a request builds the issuer, and another one, which has
				// the row before the change of its status, waits for it
				b := r.joinBuild(useIssuer)
				require.NoError(t, b.take(ctx))
				done := make(chan answer, 1)
				go func() {
					got, err := r.entry(ctx, earlier(row), at, to)
					done <- answer{
						entry: got,
						err:   err,
					}
				}()
				<-waits
				// the build is kept: the request that waited finds the
				// issuer in memory when it looks again
				require.True(t, r.issuers.Add(useIssuer, e))
				r.leaveBuild(useIssuer, b, true)
				got := <-done
				requireUse(t, to, status, e, got.entry, got.err)
				assert.Zero(t, r.Builds())
			}
		})

		t.Run("retired in memory, "+status.String(), func(t *testing.T) {
			t.Parallel()
			if toSign.allows(status) {
				t.Skip("the row is built again, which the registry of the test cannot do")
			}
			r, row := usedRegistry(t, status)
			e := &issuerEntry{row: row}
			e.responderChanged.Store(true)
			require.True(t, r.issuers.Add(useIssuer, e))
			// the row of the retired issuer is the newer one: it is the
			// one to build, and it does not sign
			got, err := r.entry(ctx, earlier(row), r.reading(useOrg), toSign)
			require.ErrorIs(t, err, ErrIssuerNotActive)
			assert.Nil(t, got)
			assert.Zero(t, r.Builds())
		})
	}
}

// TestRegistry_Invalidate_Order covers the order of an invalidation: what it
// supersedes is removed from memory before the generation of the org is
// raised, both under the lock of the additions. A lookup takes the
// generation with no lock and then answers from memory: one that took the
// raised generation while the superseded resolution was still in memory
// would keep the issuer that it builds from that resolution, after the
// invalidation has returned.
func TestRegistry_Invalidate_Order(t *testing.T) {
	t.Parallel()
	r, _ := usedRegistry(t, pb.IssuerStatus_Active)
	before := r.reading(useOrg)
	dropped := false
	r.invalidate(useOrg, func() {
		dropped = true
		assert.Equal(t, before, r.reading(useOrg), "the generation is raised after the removal")
		if r.mu.TryLock() {
			r.mu.Unlock()
			assert.Fail(t, "the removal is not under the lock of the additions")
		}
	})
	require.True(t, dropped)
	after := r.reading(useOrg)
	assert.Equal(t, before.orgID, after.orgID)
	assert.Equal(t, before.gen+1, after.gen, "and raised once")
	if assert.True(t, r.mu.TryLock(), "the lock is released") {
		r.mu.Unlock()
	}
}

// TestSameTenant covers the scope that an issuer answers the row of a caller
// in, and the one that an issuer signs for
func TestSameTenant(t *testing.T) {
	t.Parallel()
	const (
		org     = 1
		project = 201
	)
	row := func(orgID, projectID uint64) *model.Issuer {
		return &model.Issuer{
			ID:        xdb.NewID(useIssuer),
			OrgID:     xdb.NewID(orgID),
			ProjectID: xdb.NewID(projectID),
		}
	}
	tests := []struct {
		name string
		row  *model.Issuer
		// same is whether the row is of the tenant of an issuer of the
		// project of the org
		same bool
		// signs is whether an issuer with the row signs for the project of
		// the org, and orgWide whether it signs for the org with no project
		signs   bool
		orgWide bool
	}{
		{
			name:  "the project",
			row:   row(org, project),
			same:  true,
			signs: true,
		},
		{
			name:    "the org",
			row:     row(org, 0),
			signs:   true,
			orgWide: true,
		},
		{
			name: "another project",
			row:  row(org, project+1),
		},
		{
			name: "the project of another org",
			row:  row(org+1, project),
		},
		{
			name: "another org",
			row:  row(org+1, 0),
		},
	}
	own := row(org, project)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.same, sameTenant(own, tc.row))
			assert.Equal(t, tc.same, sameTenant(tc.row, own))
			assert.Equal(t, tc.signs, signsFor(tc.row, org, project))
			assert.Equal(t, tc.orgWide, signsFor(tc.row, org, 0))
		})
	}
}
