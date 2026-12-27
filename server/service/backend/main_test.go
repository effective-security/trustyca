package backend_test

import (
	"bytes"
	"fmt"
	"os"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/server/service/backend"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const (
	// registryCaches is in the stack of the goroutine of each cache of an
	// issuer registry and of the key providers of orgs: the function of
	// internal/ca that started it. Their Close ends the goroutines.
	registryCaches = "created by github.com/effective-security/trustyca/internal/ca.newClockedCache["
	// exitFailed is the exit code of a run of tests that failed
	exitFailed = 1
	// cachesTimeout and cachesPoll are how long and how often the goroutines
	// of closed caches are waited for: they may still be returning
	cachesTimeout = 10 * time.Second
	cachesPoll    = 10 * time.Millisecond
)

// TestMain fails the run when a test leaves an org in the configured DB, or an
// issuer registry or key providers of orgs that are not closed
func TestMain(m *testing.M) {
	guard := testutils.GuardOrgs()
	os.Exit(guard.Check(checkRegistries(m.Run())))
}

// checkRegistries returns the exit code of a run of tests: the one of the run,
// or a failure, which it reports, when a cache of a registry or of the key
// providers of orgs still runs. No test runs any more, so none may.
func checkRegistries(code int) int {
	closed := assert.Eventually(stderrT{}, func() bool {
		return registryGoroutines() == 0
	}, cachesTimeout, cachesPoll, "the tests left issuer registries or key providers of orgs open")
	if closed {
		return code
	}
	_, _ = fmt.Fprintf(os.Stderr, "%d caches of internal/ca still run: build a registry with NewTestRegistry, "+
		"and close the key providers of orgs that no registry has\n", registryGoroutines())
	return max(code, exitFailed)
}

// stderrT reports the failure of an assertion that is made outside a test
type stderrT struct{}

// Errorf prints the failure
func (stderrT) Errorf(format string, args ...any) {
	_, _ = fmt.Fprintf(os.Stderr, format+"\n", args...)
}

// registryGoroutines returns the number of the goroutines of the process that
// a cache of a registry or of the key providers of orgs runs
func registryGoroutines() int {
	var stacks bytes.Buffer
	// the stacks of all goroutines, a blank line between two; a write to the
	// buffer does not fail
	_ = pprof.Lookup("goroutine").WriteTo(&stacks, 2)
	count := 0
	for stack := range strings.SplitSeq(stacks.String(), "\n\n") {
		if strings.Contains(stack, registryCaches) {
			count++
		}
	}
	return count
}

// TestNewTestRegistry checks what TestMain relies on: the goroutines of the
// caches are found while a registry is open, and the registry of a test and the
// key providers of orgs of its keys are closed with the test. It is not
// parallel: it counts the goroutines of the process against their number at
// its start, which is the one of the fixtures that paused parallel tests built
// before they paused; no other test runs beside it.
func TestNewTestRegistry(t *testing.T) {
	before := registryGoroutines()
	noCaches := func() bool {
		return registryGoroutines() <= before
	}
	var (
		registry *ca.Registry
		own      *ca.OrgKeyProviders
	)
	require.True(t, t.Run("open", func(t *testing.T) {
		dp, err := dataprotection.NewSymmetric([]byte("registry-of-a-test"))
		require.NoError(t, err)
		keys, err := ca.NewKeys(nil, dp)
		require.NoError(t, err)
		caDb := mocktrustycadb.NewMockCaDb(gomock.NewController(t))
		registry = backend.NewTestRegistry(t, caDb, keys, ca.Options{})
		withRegistry := registryGoroutines()
		assert.Greater(t, withRegistry, before, "the caches of the registry")

		own, err = ca.NewOrgKeyProviders(caDb, dp, ca.OrgKeyProvidersConfig{})
		require.NoError(t, err)
		keys.SetOrgProviders(own)
		assert.Greater(t, registryGoroutines(), withRegistry, "the cache of the key providers of orgs")
	}))
	if registry == nil {
		// t.Run reports success for a subtest that -run filtered out
		t.Skip("the subtest that builds the registry did not run")
	}
	require.Eventually(t, noCaches, cachesTimeout, cachesPoll, "the goroutines of the caches remain")
	// a closed registry reads no DB
	_, err := registry.FindProfile(t.Context(), xdb.NewID(1), xdb.ID(0), "nosuchprofile")
	require.ErrorIs(t, err, ca.ErrRegistryClosed)
	err = own.Refresh(t.Context(), &model.KeyProvider{ID: xdb.NewID(1), OrgID: xdb.NewID(1)})
	require.ErrorIs(t, err, ca.ErrOrgKeyProvidersClosed)
}
