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
	"github.com/effective-security/trustyca/internal/db"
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
	// closeTimeout and closePoll are how long and how often a test waits
	// for what the Close of the app ends
	closeTimeout = 30 * time.Second
	closePoll    = 10 * time.Millisecond
	// dbClosed is the error of a query of a closed DB
	dbClosed = "sql: database is closed"
	// blockedLimit is how long the listeners of Test_App_Close_BlockedProviders
	// wait for their requests when they stop, which is how long the closers
	// wait for the crypto providers, and blockedShutdown the override that
	// sets it. The aia listener, which the arguments of the test disable,
	// would wait for unusedLimit: a listener that the process does not run
	// does not count.
	blockedLimit    = 200 * time.Millisecond
	unusedLimit     = time.Hour
	blockedShutdown = "servers:\n" +
		"  aia: {timeout: {shutdown: 1h}}\n" +
		"  wfe: {timeout: {shutdown: 200ms}}\n" +
		"  backend: {timeout: {shutdown: 200ms}}\n"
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

// providersApp is a running instance with a crypto provider of the service
// (closedService) and a key provider of the authorities (closedAuthority),
// which tell the test when they are closed
type providersApp struct {
	app      *App
	registry *ca.Registry
	db       db.Provider
	// before and running are the numbers of the goroutines of the caches of
	// the registries of the process before the app started, and with it
	before  int
	running int
	sigs    chan os.Signal
	stopped chan error
}

// startProvidersApp starts the instance of the dev configuration with the
// two providers and the lines of extra in its override; closed is called in
// the Close of each provider with its model, also on other goroutines than
// the one of the test
func startProvidersApp(t *testing.T, extra string, closed func(model string)) *providersApp {
	t.Helper()
	testutils.SetDataProtectionSeed(t)
	cfgPath, err := filepath.Abs(projFolder + "etc/dev/" + config.ConfigFileName)
	require.NoError(t, err)
	manufacturer := "trustyca-test-" + guid.MustCreate()
	require.NoError(t, cryptoprov.Register(manufacturer, func(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return &closedProvider{
			Provider: inmemcrypto.NewProvider(),
			cfg:      cfg,
			closed:   closed,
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
		"ca: {key_providers: [{name: test, config: "+token(closedAuthority)+"}]}\n"+
		extra), 0600))

	p := &providersApp{
		// the registries of the tests before this one may keep theirs
		before:  registryGoroutines(t),
		sigs:    make(chan os.Signal, 2),
		stopped: make(chan error, 1),
	}
	p.app = NewApp([]string{
		"--cfg", cfgPath,
		"--cfg-override", override,
		"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
		"--backend-listen-url", testutils.CreateURL("http", "localhost"),
		"--aia-listen-url", "none",
	}).WithSignal(p.sigs)
	started := make(chan bool, 1)
	go func() {
		p.stopped <- p.app.Run(started)
	}()
	select {
	case <-started:
	case err := <-p.stopped:
		require.NoError(t, err)
		require.Fail(t, "the app did not start")
	case <-time.After(startTimeout):
		require.Fail(t, "the app did not start")
	}
	require.NoError(t, p.app.container.Invoke(func(c *cryptoprov.Crypto, r *ca.Registry, d db.Provider) {
		require.Equal(t, closedService, c.Default().Model())
		p.registry = r
		p.db = d
	}))
	require.Len(t, p.registry.Keys().KeyProviders(), 2, "the one of the test and the software one of the dev configuration")
	p.running = registryGoroutines(t)
	assert.Greater(t, p.running, p.before, "the caches of the registry of the backend service")
	return p
}

// registryClosed reports whether the registry of the app is closed
func (p *providersApp) registryClosed(t *testing.T) bool {
	// the lookup of a closed registry reads no DB
	_, err := p.registry.FindProfile(t.Context(), xdb.NewID(1), xdb.ID(0), "nosuchprofile")
	return errors.Is(err, ca.ErrRegistryClosed)
}

// ping asks the DB of the app for a row
func (p *providersApp) ping(t *testing.T) error {
	var one int
	return p.db.QueryRowContext(t.Context(), "SELECT 1").Scan(&one)
}

// stop stops the app by a signal, as the process is stopped
func (p *providersApp) stop(t *testing.T) {
	t.Helper()
	p.sigs <- syscall.SIGTERM
	require.NoError(t, <-p.stopped)
}

// Test_App_Close_Providers runs an instance with crypto providers of the
// service and a key provider of the authorities, stops it by a signal and
// closes it, as the main function does. Run stops the listeners and the
// tasks and closes nothing that they use; Close then closes the registry,
// whose caches run no goroutine any more, and each crypto provider once, the
// one of the authorities after the registry. The test is not parallel: it
// counts the goroutines of the process.
func Test_App_Close_Providers(t *testing.T) {
	var (
		mu     sync.Mutex
		closed []string
		// open is whether the registry answered when the key provider of
		// the authorities was closed
		open bool
		p    *providersApp
	)
	p = startProvidersApp(t, "", func(model string) {
		mu.Lock()
		defer mu.Unlock()
		closed = append(closed, model)
		if model == closedAuthority {
			open = !p.registryClosed(t)
		}
	})

	// the signal stops the listeners and the tasks: what they use stays
	// until Close
	p.stop(t)
	mu.Lock()
	assert.Empty(t, closed, "Run closed a crypto provider")
	mu.Unlock()
	assert.False(t, p.registryClosed(t), "Run closed the registry")
	assert.Equal(t, p.running, registryGoroutines(t))
	require.NoError(t, p.ping(t))

	require.NoError(t, p.app.Close())
	// a goroutine that Close ended may still be returning
	require.Eventually(t, func() bool {
		return registryGoroutines(t) == p.before
	}, closeTimeout, closePoll, "the goroutines of the caches remain")
	assert.True(t, p.registryClosed(t))
	assert.EqualError(t, p.ping(t), dbClosed)
	mu.Lock()
	defer mu.Unlock()
	assert.ElementsMatch(t, []string{closedService, closedAuthority}, closed, "each provider once")
	assert.False(t, open, "the key provider of the authorities was closed before the registry")
}

// Test_App_Close_BlockedProviders closes an instance whose crypto providers
// do not close: the Close of each waits, as the one of a provider that has a
// request without an answer. Close of the app waits for the providers of each
// setting for the time a listener waits for its requests, which is short
// here, and no longer: it returns, the registry and the DB are closed, and
// the two providers are left behind, still closing. The aia listener, which
// the arguments disable, would wait for an hour and does not count. The test
// is not parallel: it counts the goroutines of the process.
func Test_App_Close_BlockedProviders(t *testing.T) {
	var (
		mu      sync.Mutex
		entered []string
		ended   []string
	)
	release := make(chan struct{})
	calls := func(list *[]string) []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string{}, *list...)
	}
	p := startProvidersApp(t, blockedShutdown, func(model string) {
		mu.Lock()
		entered = append(entered, model)
		mu.Unlock()
		<-release
		mu.Lock()
		ended = append(ended, model)
		mu.Unlock()
	})
	for name, srv := range p.app.cfg.HTTPServers {
		limit := blockedLimit
		if srv.Disabled {
			limit = unusedLimit
		}
		require.Equal(t, limit, srv.Timeout.Shutdown, name)
	}
	require.True(t, p.app.cfg.HTTPServers[config.AIAServerName].Disabled, "by --aia-listen-url none")
	p.stop(t)
	require.NoError(t, p.ping(t))

	closed := make(chan error, 1)
	go func() {
		closed <- p.app.Close()
	}()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(closeTimeout):
		require.Fail(t, "Close waits for a provider that does not close")
	}
	assert.ElementsMatch(t, []string{closedService, closedAuthority}, calls(&entered), "each provider once")
	assert.Empty(t, calls(&ended), "the providers are still closing")
	assert.True(t, p.registryClosed(t))
	assert.EqualError(t, p.ping(t), dbClosed, "the DB is closed behind a provider that does not close")
	require.Eventually(t, func() bool {
		return registryGoroutines(t) == p.before
	}, closeTimeout, closePoll, "the goroutines of the caches remain")

	// what was left behind ends when its provider answers
	close(release)
	require.Eventually(t, func() bool {
		return len(calls(&ended)) == 2
	}, closeTimeout, closePoll)
	assert.Len(t, calls(&entered), 2)
}
