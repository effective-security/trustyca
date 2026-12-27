package backend_test

import (
	"os"
	"testing"

	"github.com/effective-security/trustyca/tests/testutils"
)

// TestMain fails the run when a test leaves an org in the configured DB
func TestMain(m *testing.M) {
	os.Exit(testutils.RunTests(m))
}
