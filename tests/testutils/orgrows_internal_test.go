package testutils

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Test_tablesByOrg has the tables that CleanupOrg and OrgGuard do not count by
// org. If a new table brought you here, its rows belong to an org through
// another table or to none, and nothing reports the ones that a test leaves.
// Decide what deletes them before you add the table to the list: a foreign key
// with a cascade, a method of the DB that the tests call, or CleanupOrg, as it
// does for last_crl, with a count of its own in OrgGuard.
func Test_tablesByOrg(t *testing.T) {
	with, without := tablesByOrg()
	assert.Equal(t, []string{
		"last_crl",          // CleanupOrg, by the keys of NewTestCA
		"login",             // DeleteUserByEmail
		"org",               // counted by its ID
		"schema_migrations", // the migrations
		"user",              // DeleteUserByEmail
	}, without)
	assert.Contains(t, with, "ceremony_approval")
	assert.NotContains(t, with, "vw_membership_info")
}
