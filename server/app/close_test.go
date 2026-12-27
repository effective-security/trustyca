package app

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/guid"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// the models of the crypto providers of Test_App_Close_Providers: of
	// the service (crypto_provider) and of the authorities
	// (ca.key_providers)
	closedService   = "svc"
	closedAuthority = "ca"
	// startTimeout is how long the app of a test may take to start
	startTimeout = 30 * time.Second
)

// closedProvider is a software crypto provider with the manufacturer and
// the model of its configuration, which tells the test when it is closed
type closedProvider struct {
	*inmemcrypto.Provider
	cfg    cryptoprov.TokenConfig
	closed func(model string)
}

func (p *closedProvider) Manufacturer() string { return p.cfg.Manufacturer() }
func (p *closedProvider) Model() string        { return p.cfg.Model() }

func (p *closedProvider) Close() error {
	p.closed(p.cfg.Model())
	return nil
}

// Test_App_Close_Providers runs an instance with crypto providers of the
// service and a key provider of the authorities, stops it by a signal and
// closes it, as the main function does. Run stops the listeners and the
// tasks and closes nothing that they use; Close then closes the registry,
// whose caches run no goroutine any more, and each crypto provider once, the
// one of the authorities after the registry. The test is not parallel: it
// counts the goroutines of the process.
func Test_App_Close_Providers(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgPath, err := filepath.Abs(projFolder + "etc/dev/" + config.ConfigFileName)
	require.NoError(t, err)

	var (
		mu       sync.Mutex
		closed   []string
		registry *ca.Registry
		// open is whether the registry answered when the key provider of
		// the authorities was closed
		open bool
	)
	registryClosed := func() bool {
		// the lookup of a closed registry reads no DB
		_, err := registry.FindProfile(t.Context(), xdb.NewID(1), xdb.ID(0), "nosuchprofile")
		return errors.Is(err, ca.ErrRegistryClosed)
	}
	manufacturer := "trustyca-test-" + guid.MustCreate()
	require.NoError(t, cryptoprov.Register(manufacturer, func(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return &closedProvider{
			Provider: inmemcrypto.NewProvider(),
			cfg:      cfg,
			closed: func(model string) {
				mu.Lock()
				defer mu.Unlock()
				closed = append(closed, model)
				if model == closedAuthority {
					open = !registryClosed()
				}
			},
		}, nil
	}))
	t.Cleanup(func() { _, _ = cryptoprov.Unregister(manufacturer) })
	dir := t.TempDir()
	token := func(model string) string {
		file := filepath.Join(dir, model+".yaml")
		require.NoError(t, os.WriteFile(file, []byte("---\nmanufacturer: "+manufacturer+"\nmodel: "+model+"\n"), 0600))
		return file
	}
	override := filepath.Join(dir, "override.yaml")
	require.NoError(t, os.WriteFile(override, []byte(noMigrations+
		"crypto_provider: {default: "+token(closedService)+"}\n"+
		"ca: {key_providers: [{name: test, config: "+token(closedAuthority)+"}]}\n"), 0600))

	// the registries of the tests before this one may keep theirs
	before := registryGoroutines(t)
	sigs := make(chan os.Signal, 2)
	app := NewApp([]string{
		"--cfg", cfgPath,
		"--cfg-override", override,
		"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
		"--backend-listen-url", testutils.CreateURL("http", "localhost"),
		"--aia-listen-url", "none",
	}).WithSignal(sigs)
	started := make(chan bool, 1)
	stopped := make(chan error, 1)
	go func() {
		stopped <- app.Run(started)
	}()
	select {
	case <-started:
	case err := <-stopped:
		require.NoError(t, err)
		require.Fail(t, "the app did not start")
	case <-time.After(startTimeout):
		require.Fail(t, "the app did not start")
	}
	require.NoError(t, app.container.Invoke(func(c *cryptoprov.Crypto, r *ca.Registry) {
		require.Equal(t, closedService, c.Default().Model())
		registry = r
	}))
	require.Len(t, registry.Keys().KeyProviders(), 2, "the one of the test and the software one of the dev configuration")
	running := registryGoroutines(t)
	assert.Greater(t, running, before, "the caches of the registry of the backend service")

	// the signal stops the listeners and the tasks: what they use stays
	// until Close
	sigs <- syscall.SIGTERM
	require.NoError(t, <-stopped)
	mu.Lock()
	assert.Empty(t, closed, "Run closed a crypto provider")
	mu.Unlock()
	assert.False(t, registryClosed(), "Run closed the registry")
	assert.Equal(t, running, registryGoroutines(t))

	require.NoError(t, app.Close())
	// a goroutine that Close ended may still be returning
	require.Eventually(t, func() bool {
		return registryGoroutines(t) == before
	}, 10*time.Second, 10*time.Millisecond, "the goroutines of the caches remain")
	assert.True(t, registryClosed())
	mu.Lock()
	defer mu.Unlock()
	assert.ElementsMatch(t, []string{closedService, closedAuthority}, closed, "each provider once")
	assert.False(t, open, "the key provider of the authorities was closed before the registry")
}
