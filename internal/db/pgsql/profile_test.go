package pgsql_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func Test_Profile(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_Profile")
	project, err := provider.RegisterProject(ctx, &model.Project{OrgID: org.ID, Name: "CA"})
	require.NoError(t, err)

	def := &pb.CertProfile{
		Label:       "peer",
		IssuerLabel: "L2",
		Expiry:      "168h",
		Backdate:    "30m",
		Usages:      []string{"signing", "server auth", "client auth"},
	}

	_, err = provider.RegisterProfile(ctx, &model.CertificateProfile{OrgID: org.ID})
	assert.EqualError(t, err, "invalid label: required")

	registerProfile := func(orgID, projectID xdb.ID, p *pb.CertProfile) *model.CertificateProfile {
		t.Helper()
		m, err := model.NewCertificateProfile(orgID, projectID, p)
		require.NoError(t, err)
		res, err := provider.RegisterProfile(ctx, m)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, _ = provider.DeleteProfile(ctx, res.OrgID.UInt64(), res.ID.UInt64())
		})
		return res
	}

	orgProfile := registerProfile(org.ID, xdb.ID(0), def)
	assert.Equal(t, pb.ItemStatus_Active, orgProfile.Status)
	assert.Equal(t, "peer", orgProfile.Label)
	assert.Equal(t, "L2", orgProfile.IssuerLabel)
	assert.False(t, orgProfile.CreatedAt.IsZero())
	op, err := orgProfile.Pb()
	require.NoError(t, err)
	assert.Equal(t, "168h", op.Expiry, "jsonb normalizes the document, so the config is compared parsed")
	assert.Equal(t, def.Usages, op.Usages)

	// the same label in the project scope is another profile
	prjProfile := registerProfile(org.ID, project.ID, def)
	assert.NotEqual(t, orgProfile.ID.UInt64(), prjProfile.ID.UInt64())
	assert.Equal(t, project.ID.UInt64(), prjProfile.ProjectID.UInt64())

	// a profile of another org, for any issuer
	_, otherOrg := setupOwnerAndOrg(t, "Test_Profile_Other")
	otherLabel := "ocsp_" + certutil.RandomString(8)
	otherProfile := registerProfile(otherOrg.ID, xdb.ID(0), &pb.CertProfile{Label: otherLabel, IssuerLabel: model.AnyIssuerLabel})
	assert.Equal(t, otherOrg.ID.UInt64(), otherProfile.OrgID.UInt64())

	// every profile belongs to an org
	noOrg, err := model.NewCertificateProfile(xdb.ID(0), xdb.ID(0), &pb.CertProfile{Label: otherLabel, IssuerLabel: model.AnyIssuerLabel})
	require.NoError(t, err)
	_, err = provider.RegisterProfile(ctx, noOrg)
	assert.EqualError(t, err, "invalid org ID: required")

	// registering the label again in the same scope replaces the definition
	def2, ok := proto.Clone(def).(*pb.CertProfile)
	require.True(t, ok)
	def2.IssuerLabel = "L3"
	def2.Expiry = "24h"
	def2.Status = pb.ItemStatus_Inactive
	replaced := registerProfile(org.ID, xdb.ID(0), def2)
	assert.Equal(t, orgProfile.ID.UInt64(), replaced.ID.UInt64(), "the row is kept")
	assert.Equal(t, "L3", replaced.IssuerLabel)
	assert.Equal(t, pb.ItemStatus_Inactive, replaced.Status)
	assert.Equal(t, orgProfile.CreatedAt.UnixMilli(), replaced.CreatedAt.UnixMilli())
	assert.Greater(t, replaced.UpdatedAt.UnixMilli(), orgProfile.UpdatedAt.UnixMilli())
	rp, err := replaced.Pb()
	require.NoError(t, err)
	assert.Equal(t, "24h", rp.Expiry)
	assert.Equal(t, def.Usages, rp.Usages)
	assert.Equal(t, orgProfile.ID.String(), rp.ID)
	assert.Equal(t, org.ID.String(), rp.OrgID)
	assert.Empty(t, rp.ProjectID)

	// get and find by exact scope
	got, err := provider.GetProfile(ctx, prjProfile.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, "L2", got.IssuerLabel)
	_, err = provider.GetProfile(ctx, 1)
	assert.ErrorContains(t, err, "record not found: certificate_profile: 1")

	found, err := provider.FindProfile(ctx, org.ID.UInt64(), 0, "peer")
	require.NoError(t, err)
	assert.Equal(t, orgProfile.ID.UInt64(), found.ID.UInt64())
	found, err = provider.FindProfile(ctx, org.ID.UInt64(), project.ID.UInt64(), "peer")
	require.NoError(t, err)
	assert.Equal(t, prjProfile.ID.UInt64(), found.ID.UInt64())
	_, err = provider.FindProfile(ctx, org.ID.UInt64(), 0, "nope")
	assert.ErrorContains(t, err, "record not found")
	found, err = provider.FindProfile(ctx, otherOrg.ID.UInt64(), 0, otherLabel)
	require.NoError(t, err)
	assert.Equal(t, otherProfile.ID.UInt64(), found.ID.UInt64())
	_, err = provider.FindProfile(ctx, org.ID.UInt64(), 0, otherLabel)
	assert.ErrorContains(t, err, "record not found", "the profiles of another org are not visible")
	_, err = provider.FindProfile(ctx, 0, 0, otherLabel)
	assert.ErrorIs(t, err, db.ErrOrgRequired, "a label is found in the scope of an org")

	// list
	list, err := provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 2)
	assert.Equal(t, prjProfile.ID.UInt64(), list.Rows[0].ID.UInt64())
	assert.Equal(t, orgProfile.ID.UInt64(), list.Rows[1].ID.UInt64())
	res, err := list.Pb()
	require.NoError(t, err)
	require.Len(t, res.Profiles, 2)
	assert.Nil(t, res.NextPage)

	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), Scope: pb.Scope_Org, Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, orgProfile.ID.UInt64(), list.Rows[0].ID.UInt64())

	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), ProjectID: project.ID.UInt64(), Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, prjProfile.ID.UInt64(), list.Rows[0].ID.UInt64())

	// the org-wide rows and the rows of the caller's projects
	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), ProjectIDs: []uint64{project.ID.UInt64()}, Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 2)
	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), ProjectIDs: []uint64{}, Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, orgProfile.ID.UInt64(), list.Rows[0].ID.UInt64(), "no project grant: the org-wide rows only")

	// the profiles of a page of certificates: by ID and by label, in every
	// scope the request covers
	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), IDs: []uint64{orgProfile.ID.UInt64(), 1}, Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, orgProfile.ID.UInt64(), list.Rows[0].ID.UInt64())
	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), Labels: []string{orgProfile.Label, "nope"}, Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, list.Rows)
	for _, row := range list.Rows {
		assert.Equal(t, orgProfile.Label, row.Label)
	}
	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), Labels: []string{"nope"}, Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, list.Rows)

	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), IssuerLabel: "L3", Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, orgProfile.ID.UInt64(), list.Rows[0].ID.UInt64())

	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), Status: pb.ItemStatus_Active, Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, prjProfile.ID.UInt64(), list.Rows[0].ID.UInt64())

	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: otherOrg.ID.UInt64(), Limit: 500})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1, "the list of an org has no row of another org")
	assert.Equal(t, otherProfile.ID.UInt64(), list.Rows[0].ID.UInt64())
	_, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{Limit: 10})
	assert.ErrorIs(t, err, db.ErrOrgScopeRequired)

	// cursor pagination
	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), Limit: 1})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, prjProfile.ID.UInt64(), list.Rows[0].ID.UInt64())
	require.True(t, list.HasNextPage)
	next, err := query.ParseCursor(list.Cursor)
	require.NoError(t, err)
	list, err = provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: org.ID.UInt64(), Limit: 1, Cursor: next})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, orgProfile.ID.UInt64(), list.Rows[0].ID.UInt64())

	// delete is scoped by org
	n, err := provider.DeleteProfile(ctx, 0, prjProfile.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 0, n, "a profile is deleted in its org only")
	n, err = provider.DeleteProfile(ctx, org.ID.UInt64(), prjProfile.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	n, err = provider.DeleteProfile(ctx, org.ID.UInt64(), prjProfile.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 0, n)
	_, err = provider.GetProfile(ctx, prjProfile.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")
}

// Test_Profile_UpdatedAt covers the order of the versions of a profile: every
// replacement of the row has a greater updated_at than the one before, also
// when the clock of its transaction does not. An issuer in memory registers a
// profile under its ID and the milliseconds of that time.
func Test_Profile_UpdatedAt(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_Profile_UpdatedAt")
	orgID := org.ID.UInt64()

	definition := func(t *testing.T, label, expiry string) *model.CertificateProfile {
		t.Helper()
		m, err := model.NewCertificateProfile(org.ID, xdb.ID(0), &pb.CertProfile{
			Label:       label,
			IssuerLabel: "L2",
			Expiry:      expiry,
		})
		require.NoError(t, err)
		return m
	}
	// register registers the profile with the DB or a transaction
	register := func(t *testing.T, on db.CaDb, label, expiry string) *model.CertificateProfile {
		t.Helper()
		res, err := on.RegisterProfile(ctx, definition(t, label, expiry))
		require.NoError(t, err)
		return res
	}
	begin := func(t *testing.T) (xdb.Provider, db.CaDb) {
		t.Helper()
		tx, err := provider.BeginTx(ctx, nil)
		require.NoError(t, err)
		on, ok := tx.(db.CaDb)
		require.True(t, ok)
		return tx, on
	}
	cleanup := func(t *testing.T, m *model.CertificateProfile) {
		t.Helper()
		id := m.ID.UInt64()
		t.Cleanup(func() {
			_, _ = provider.DeleteProfile(ctx, orgID, id)
		})
	}
	// requireReplaced checks that next replaced the row of last
	requireReplaced := func(t *testing.T, last, next *model.CertificateProfile) {
		t.Helper()
		assert.Equal(t, last.ID.UInt64(), next.ID.UInt64(), "the row is kept")
		assert.Equal(t, last.CreatedAt.UTC(), next.CreatedAt.UTC())
		assert.Greater(t, next.UpdatedAt.UnixMilli(), last.UpdatedAt.UnixMilli())
	}
	requireStored := func(t *testing.T, last *model.CertificateProfile, expiry string) {
		t.Helper()
		stored, err := provider.GetProfile(ctx, last.ID.UInt64())
		require.NoError(t, err)
		assert.Equal(t, last.UpdatedAt.UTC(), stored.UpdatedAt.UTC(), "the replacement returns the stored time")
		def, err := stored.Definition()
		require.NoError(t, err)
		assert.Equal(t, expiry, def.Expiry)
	}

	// Now() is the start of the transaction, so it is one time for the insert
	// and for every replacement
	t.Run("one_transaction", func(t *testing.T) {
		const label = "one"
		tx, on := begin(t)
		defer func() { _ = tx.Close() }()
		var started time.Time
		require.NoError(t, tx.QueryRowContext(ctx, "SELECT Now()::timestamptz(3)").Scan(&started))

		last := register(t, on, label, "1h")
		cleanup(t, last)
		assert.Equal(t, started.UTC(), last.CreatedAt.UTC())
		assert.Equal(t, started.UTC(), last.UpdatedAt.UTC(), "a new row has no former version")
		for _, expiry := range []string{"2h", "3h", "4h"} {
			next := register(t, on, label, expiry)
			requireReplaced(t, last, next)
			last = next
		}
		require.NoError(t, tx.Commit())
		requireStored(t, last, "4h")
	})

	// a profile that is registered again after it was deleted is another row:
	// its time may be the one of the deleted row, its ID is not
	t.Run("deleted", func(t *testing.T) {
		const label = "deleted"
		tx, on := begin(t)
		defer func() { _ = tx.Close() }()
		first := register(t, on, label, "1h")
		n, err := on.DeleteProfile(ctx, orgID, first.ID.UInt64())
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
		again := register(t, on, label, "2h")
		cleanup(t, again)
		require.NoError(t, tx.Commit())
		assert.NotEqual(t, first.ID.UInt64(), again.ID.UInt64())
		assert.Equal(t, first.UpdatedAt.UTC(), again.UpdatedAt.UTC())
		requireStored(t, again, "2h")
	})

	// the transaction that replaces last started first: its Now() is older
	// than the updated_at it finds
	t.Run("reverse_order", func(t *testing.T) {
		const label = "reverse"
		cleanup(t, register(t, provider, label, "1h"))

		tx, older := begin(t)
		defer func() { _ = tx.Close() }()
		var started time.Time
		require.NoError(t, tx.QueryRowContext(ctx, "SELECT Now()").Scan(&started))

		// two replacements, each at least a millisecond after the one before:
		// the second is later than the start also when all are in one
		// millisecond
		register(t, provider, label, "2h")
		first := register(t, provider, label, "3h")
		require.Truef(t, started.Before(first.UpdatedAt.UTC()),
			"the transaction started at %s, not before %s", started.UTC(), first.UpdatedAt.UTC())

		last := register(t, older, label, "4h")
		require.NoError(t, tx.Commit())
		requireReplaced(t, first, last)
		requireStored(t, last, "4h")
	})

	// a replacement that waits for the row lock of another one computes
	// updated_at from the version that the other transaction committed
	t.Run("blocked", func(t *testing.T) {
		const label = "blocked"
		cleanup(t, register(t, provider, label, "1h"))

		waiter, blocked := begin(t)
		defer func() { _ = waiter.Close() }()
		var pid int
		var started time.Time
		require.NoError(t, waiter.QueryRowContext(ctx, "SELECT pg_backend_pid(), Now()").Scan(&pid, &started))

		// when the test fails, the lock is released first, then the
		// replacement ends, and then its transaction is closed
		var wg sync.WaitGroup
		defer wg.Wait()
		holder, holding := begin(t)
		defer func() { _ = holder.Close() }()

		// two replacements, as in reverse_order
		register(t, holding, label, "2h")
		first := register(t, holding, label, "3h")
		require.Truef(t, started.Before(first.UpdatedAt.UTC()),
			"the transaction started at %s, not before %s", started.UTC(), first.UpdatedAt.UTC())

		waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		req := definition(t, label, "4h")
		var last *model.CertificateProfile
		done := make(chan error, 1)
		wg.Go(func() {
			var err error
			last, err = blocked.RegisterProfile(waitCtx, req)
			done <- err
		})
		require.Eventually(t, func() bool {
			var waiting bool
			err := provider.QueryRowContext(ctx, waitingBackendQuery, pid).Scan(&waiting)
			return err == nil && waiting
		}, 10*time.Second, 5*time.Millisecond, "the replacement waits for the lock")

		require.NoError(t, holder.Commit())
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			require.FailNow(t, "the replacement still waits after the commit")
		}
		require.NoError(t, waiter.Commit())
		requireReplaced(t, first, last)
		requireStored(t, last, "4h")
	})
}
