package pgsql_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/trustyca/tests/testutils"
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
	lastCrls := func() int {
		t.Helper()
		var count int
		err := provider.QueryRowContext(ctx, "SELECT count(*) FROM trustyca.last_crl WHERE ikid = $1", row.Skid).Scan(&count)
		require.NoError(t, err)
		return count
	}
	assert.Equal(t, 1, lastCrls())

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
	assert.Zero(t, lastCrls())

	// nothing is reported once the profile is deleted
	_, err = provider.DeleteProfile(ctx, orgID, profile.ID.UInt64())
	require.NoError(t, err)
	checked.errors = nil
	testutils.CleanupOrg(checked, provider, orgID)
	checked.end()
	assert.Empty(t, checked.errors)
}
