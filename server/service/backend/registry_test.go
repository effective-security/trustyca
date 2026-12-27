package backend

import (
	"testing"

	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/stretchr/testify/assert"
)

// NewTestRegistry returns an issuer registry that is closed when the test
// ends, before what the test had when it built it. Every registry that a
// test of the package builds itself is built here, also by the external
// tests (the one of a container is closed by its Closer): its caches run
// goroutines until Close, and TestMain fails the run that leaves one. Close also closes the key providers of orgs that the keys have by
// then, so what a test gives to Keys.SetOrgProviders needs no cleanup of its
// own.
func NewTestRegistry(t testing.TB, caDb db.CaReadonlyDb, keys *core.Keys, opts core.Options) *core.Registry {
	t.Helper()
	registry := core.NewRegistry(caDb, keys, opts)
	t.Cleanup(func() { assert.NoError(t, registry.Close(), "the registry of the test does not close") })
	return registry
}
