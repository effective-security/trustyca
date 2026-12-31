package pgsql_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/flake"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cleanupTB is a test whose cleanups run when it is told to, and which records
// its failures
type cleanupTB struct {
	testing.TB
	cleanups []func()
	errors   []string
}

func (c *cleanupTB) Cleanup(f func()) {
	c.cleanups = append(c.cleanups, f)
}

func (c *cleanupTB) Errorf(format string, args ...any) {
	c.errors = append(c.errors, fmt.Sprintf(format, args...))
}

// end runs the cleanups as the end of a test does, the last one first
func (c *cleanupTB) end() {
	for _, f := range slices.Backward(c.cleanups) {
		f()
	}
	c.cleanups = nil
}

// lastCrls returns the number of last_crl rows of an upstream CA
func lastCrls(t *testing.T, ikid string) int {
	t.Helper()
	var count int
	err := provider.QueryRowContext(ctx,
		"SELECT count(*) FROM "+schema.LastCrlTableInfo.SchemaName+" WHERE "+schema.LastCrl.Ikid.Name+" = $1",
		ikid).Scan(&count)
	require.NoError(t, err)
	return count
}

// Test_CleanupOrg checks the helper that every test with an org uses: it
// deletes the rows that no method of the DB deletes, and fails the test that
// leaves any other row of its org
func Test_CleanupOrg(t *testing.T) {
	owner := loginMember(t, "Cleanup Owner")
	org, err := provider.RegisterOrg(ctx, &model.Org{Name: "Test_CleanupOrg"}, owner.ID.UInt64())
	require.NoError(t, err)
	orgID := org.ID.UInt64()
	// the test under check leaves a row; this one does not
	testutils.CleanupOrg(t, provider, orgID)

	checked := &cleanupTB{TB: t}
	testutils.CleanupOrg(checked, provider, orgID)

	m, approval := newCeremony(org, xdb.ID(0), owner, 2, "request-cleanup")
	_, err = provider.RegisterCeremony(ctx, m, approval)
	require.NoError(t, err)

	upstream := testutils.NewTestCA(t, "Cleanup Upstream Root", nil)
	row := upstreamRow(t, registerUpstream(t, org.ID, upstream), upstream)
	_, err = provider.ImportCrl(ctx, newUpstreamCrl(row, 1, xdb.UTC(time.Now()), upstream.SignCRL(t, 1)))
	require.NoError(t, err)
	assert.Equal(t, 1, lastCrls(t, row.Skid))

	profile, err := model.NewCertificateProfile(org.ID, xdb.ID(0), &pb.CertProfile{
		Label:       "left",
		IssuerLabel: model.AnyIssuerLabel,
		Expiry:      "168h",
	})
	require.NoError(t, err)
	profile, err = provider.RegisterProfile(ctx, profile)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = provider.DeleteProfile(ctx, orgID, profile.ID.UInt64())
	})

	left, err := testutils.OrgRows(ctx, provider, orgID)
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{
		schema.CeremonyTableInfo.Name:           1,
		schema.CeremonyApprovalTableInfo.Name:   1,
		schema.CertificateProfileTableInfo.Name: 1,
		schema.CrlTableInfo.Name:                1,
		schema.IssuerTableInfo.Name:             1,
		schema.MembershipTableInfo.Name:         1,
		schema.OrgTableInfo.Name:                1,
	}, left)

	// the issuer goes with its CRL, as the cleanup of a test does it, and
	// the profile is forgotten
	_, err = provider.DeleteIssuer(ctx, orgID, row.ID.UInt64())
	require.NoError(t, err)
	checked.end()
	require.Len(t, checked.errors, 1)
	assert.Contains(t, checked.errors[0], "map[certificate_profile:1]")
	assert.Contains(t, checked.errors[0], fmt.Sprintf("the test left rows of org %d", orgID))
	assert.Zero(t, lastCrls(t, row.Skid))

	// nothing is reported once the profile is deleted
	_, err = provider.DeleteProfile(ctx, orgID, profile.ID.UInt64())
	require.NoError(t, err)
	checked.errors = nil
	testutils.CleanupOrg(checked, provider, orgID)
	checked.end()
	assert.Empty(t, checked.errors)
}

// Test_CleanupOrg_ParentCA imports a CRL of a CA of the parent test in the org
// of a subtest: the record of the CRL is there for the subtests that follow, and
// goes when the parent ends. A run that filters the import out (-run, -skip)
// has nothing to check
func Test_CleanupOrg_ParentCA(t *testing.T) {
	var ikid string
	t.Run("parent", func(t *testing.T) {
		upstream := testutils.NewTestCA(t, "Cleanup Parent Root", nil)
		t.Run("import", func(t *testing.T) {
			_, org := setupOwnerAndOrg(t, "Test_CleanupOrg_ParentCA")
			row := upstreamRow(t, registerUpstream(t, org.ID, upstream), upstream)
			_, err := provider.ImportCrl(ctx, newUpstreamCrl(row, 1, xdb.UTC(time.Now()), upstream.SignCRL(t, 1)))
			require.NoError(t, err)
			ikid = row.Skid
		})
		if ikid != "" {
			assert.Equal(t, 1, lastCrls(t, ikid))
		}
	})
	if ikid == "" {
		t.Skip("the import did not run")
	}
	assert.Zero(t, lastCrls(t, ikid))
}

// Test_OrgGuard checks the guard of the run of a package: it reports the org of
// a test that has no cleanup, and an event without an org, of the DBs whose IDs
// it knows only
func Test_OrgGuard(t *testing.T) {
	var report strings.Builder
	guard := &testutils.OrgGuard{Output: &report}
	assert.Equal(t, 0, guard.Check(0), "no ID is generated")

	cfg, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	guarded, err := db.New(cfg.SQL.DataSource, nil, 0, 0, guard.Record(flake.DefaultIDGenerator))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, guarded.Close()) })

	// the org of another process
	owner, _ := setupOwnerAndOrg(t, "Test_OrgGuard")
	org, err := guarded.RegisterOrg(ctx, &model.Org{Name: "Test_OrgGuard Left"}, owner.ID.UInt64())
	require.NoError(t, err)
	orgID := org.ID.UInt64()
	// the test under check has no cleanup; this one does, from the moment the
	// org is there
	checked := &cleanupTB{TB: t}
	testutils.CleanupOrg(checked, provider, orgID)
	t.Cleanup(checked.end)
	event, err := guarded.CreateEvent(ctx, &model.Event{
		Type:   pb.EventType_UserSignedIn,
		Source: "test",
		Title:  "Test_OrgGuard",
	})
	require.NoError(t, err)
	deleteEvent := func() {
		_, err := provider.ExecContext(ctx,
			"DELETE FROM "+schema.EventTableInfo.SchemaName+" WHERE "+schema.Event.ID.Name+" = $1", event.ID)
		assert.NoError(t, err)
	}
	t.Cleanup(deleteEvent)

	left, err := guard.Left(ctx, provider)
	require.NoError(t, err)
	assert.Equal(t, map[uint64]map[string]int64{
		0: {
			schema.EventTableInfo.Name: 1,
		},
		orgID: {
			schema.MembershipTableInfo.Name: 1,
			schema.OrgTableInfo.Name:        1,
		},
	}, left)
	assert.Equal(t, 1, guard.Check(0))
	assert.Contains(t, report.String(), fmt.Sprintf("%d:map[membership:1 org:1]", orgID))
	assert.Equal(t, 2, guard.Check(2))

	checked.end()
	assert.Empty(t, checked.errors)
	deleteEvent()
	report.Reset()
	assert.Equal(t, 0, guard.Check(0))
	assert.Equal(t, 2, guard.Check(2))
	assert.Empty(t, report.String())
}

// Test_OrgGuard_User checks that the guard of the run of a package reports the
// user and the login that a test leaves, which have no org, and not the ones of
// another process
func Test_OrgGuard_User(t *testing.T) {
	var report strings.Builder
	guard := &testutils.OrgGuard{Output: &report}
	cfg, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	guarded, err := db.New(cfg.SQL.DataSource, nil, 0, 0, guard.Record(flake.DefaultIDGenerator))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, guarded.Close()) })

	login := func(p db.Provider, email string, idp pb.IDP_Enum) {
		_, _, err := p.LoginUser(ctx, &model.Login{
			ExternalID: email,
			Name:       "Test_OrgGuard_User",
			Email:      email,
			Provider:   idp,
		})
		require.NoError(t, err)
	}
	newEmail := func() string {
		email := provider.NextID().String() + "@example.com"
		t.Cleanup(func() {
			_, err := provider.DeleteUserByEmail(ctx, email)
			assert.NoError(t, err)
		})
		return email
	}
	left := func() map[uint64]map[string]int64 {
		rows, err := guard.Left(ctx, provider)
		require.NoError(t, err)
		return rows
	}

	// the user of another process, and a login of this one for it
	other := newEmail()
	login(provider, other, pb.IDP_Github)
	assert.Empty(t, left())
	login(guarded, other, pb.IDP_Google)
	assert.Equal(t, map[uint64]map[string]int64{
		0: {
			schema.LoginTableInfo.Name: 1,
		},
	}, left())

	email := newEmail()
	login(guarded, email, pb.IDP_Github)
	assert.Equal(t, map[uint64]map[string]int64{
		0: {
			schema.LoginTableInfo.Name: 2,
			schema.UserTableInfo.Name:  1,
		},
	}, left())
	assert.Equal(t, 1, guard.Check(0))
	assert.Contains(t, report.String(), "0:map[login:2 user:1]")

	for _, address := range []string{other, email} {
		_, err = provider.DeleteUserByEmail(ctx, address)
		require.NoError(t, err)
	}
	report.Reset()
	assert.Equal(t, 0, guard.Check(0))
	assert.Empty(t, report.String())
}
