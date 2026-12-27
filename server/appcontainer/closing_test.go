package appcontainer

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/guid"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const (
	// what the closer of a test closes, by the names of the closeLog: the
	// registry, the DB, and the models of the crypto providers of the service
	// (crypto_provider) and of the key providers of the authorities
	// (ca.key_providers)
	closedRegistry = "registry"
	closedDb       = "db"
	svcDefault     = "svc-default"
	svcOther       = "svc-other"
	caIssuing      = "ca-issuing"
	caRoot         = "ca-root"
	// notClosing is the error of a crypto provider that does not close, and
	// tokenSecret an attribute of the configuration of a provider, which no
	// error shows
	notClosing  = "the token does not close"
	tokenSecret = "pin-0123456789"
	// closePanic is what the Close of a crypto provider of a test panics with
	closePanic = "the token panics"
	// panicText is the error of a provider whose Close panicked, before the
	// Go type of the value of the panic
	panicText = "the close of the provider panicked with a value of type "
	// waitLimit and waitStep are how long and how often a test waits for
	// what another goroutine does
	waitLimit = 10 * time.Second
	waitStep  = time.Millisecond
)

// what the closer of a container closes one after the other; the providers
// of a setting are closed beside each other, in no order
var (
	registrySet    = []string{closedRegistry}
	dbSet          = []string{closedDb}
	serviceSet     = []string{svcOther, svcDefault}
	authoritiesSet = []string{caRoot, caIssuing}
)

// requireSets requires that the names are those of the sets, one set after
// the other, each in any order
func requireSets(t *testing.T, names []string, sets ...[]string) {
	t.Helper()
	at := 0
	for _, set := range sets {
		require.GreaterOrEqual(t, len(names), at+len(set), "%v has not %v", names, set)
		require.ElementsMatch(t, set, names[at:at+len(set)], "%v from %d", names, at)
		at += len(set)
	}
	require.Len(t, names, at, "%v", names)
}

// blockedClose is the Close of a crypto provider that does not return until
// the test releases it
type blockedClose struct {
	// entered is closed when Close is called, which then waits for release
	entered chan struct{}
	release chan struct{}
	enter   sync.Once
}

// closeLog records what is closed, in the order of closing
type closeLog struct {
	mu     sync.Mutex
	closed []string
	// ended are the models of the providers whose Close returned
	ended []string
	// loads is the number of crypto providers that were loaded
	loads int
	// failing are the models of the providers that do not close, panicking
	// of those whose Close panics, and blocked of those whose Close waits
	// for the test
	failing   []string
	panicking []string
	blocked   map[string]*blockedClose
	// panicValue is what the Close of a provider panics with; closePanic
	// without one
	panicValue any
}

// closing returns the Close of the providers of the model that waits for
// the test, when it has begun
func (l *closeLog) closing(model string) *blockedClose {
	l.mu.Lock()
	blocked := l.blocked[model]
	l.mu.Unlock()
	if blocked == nil {
		return nil
	}
	select {
	case <-blocked.entered:
		return blocked
	default:
		return nil
	}
}

// block makes the Close of the providers of the model wait for the test
func (l *closeLog) block(model string) *blockedClose {
	l.mu.Lock()
	defer l.mu.Unlock()
	blocked := &blockedClose{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	if l.blocked == nil {
		l.blocked = make(map[string]*blockedClose)
	}
	l.blocked[model] = blocked
	return blocked
}

// returned returns the models of the providers whose Close has returned
func (l *closeLog) returned() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.ended...)
}

func (l *closeLog) add(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = append(l.closed, name)
}

// list returns what was closed until now
func (l *closeLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.closed...)
}

// OnClose registers the closer with the one of the test; the registry of
// the CA is recorded when it is closed
type recordingCloser struct {
	*Closer
	log *closeLog
}

func (r *recordingCloser) OnClose(closer io.Closer) {
	if registry, ok := closer.(*ca.Registry); ok {
		closer = closerFunc(func() error {
			r.log.add(closedRegistry)
			return registry.Close()
		})
	}
	r.Closer.OnClose(closer)
}

// recordedProvider is a software crypto provider with the manufacturer and
// the model of its configuration, which records when it is closed
type recordedProvider struct {
	*inmemcrypto.Provider
	cfg cryptoprov.TokenConfig
	log *closeLog
}

func (p *recordedProvider) Manufacturer() string { return p.cfg.Manufacturer() }
func (p *recordedProvider) Model() string        { return p.cfg.Model() }

func (p *recordedProvider) Close() error {
	model := p.cfg.Model()
	p.log.add(model)
	p.log.mu.Lock()
	blocked := p.log.blocked[model]
	fails := slices.Contains(p.log.failing, model)
	panics := slices.Contains(p.log.panicking, model)
	value := cmp.Or(p.log.panicValue, any(closePanic))
	p.log.mu.Unlock()
	if blocked != nil {
		blocked.enter.Do(func() { close(blocked.entered) })
		<-blocked.release
	}
	if panics {
		panic(value)
	}
	p.log.mu.Lock()
	p.log.ended = append(p.log.ended, model)
	p.log.mu.Unlock()
	if fails {
		return errors.New(notClosing)
	}
	return nil
}

// closeFixture has the configuration files of crypto providers that record
// when they are closed, under a manufacturer of the test
type closeFixture struct {
	log          *closeLog
	manufacturer string
	dir          string
}

// unclosed returns the number of the providers whose Close has not ended, as
// it is under the lock with which it changes
func (c *cryptoProviders) unclosed() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.open
}

func newCloseFixture(t *testing.T) *closeFixture {
	t.Helper()
	f := &closeFixture{
		log:          new(closeLog),
		manufacturer: "trustyca-test-" + guid.MustCreate(),
		dir:          t.TempDir(),
	}
	require.NoError(t, cryptoprov.Register(f.manufacturer, func(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		f.log.mu.Lock()
		defer f.log.mu.Unlock()
		f.log.loads++
		return &recordedProvider{
			Provider: inmemcrypto.NewProvider(),
			cfg:      cfg,
			log:      f.log,
		}, nil
	}))
	t.Cleanup(func() { _, _ = cryptoprov.Unregister(f.manufacturer) })
	return f
}

// token writes the configuration of a provider with the model and returns
// its file
func (f *closeFixture) token(t *testing.T, model string) string {
	t.Helper()
	file := filepath.Join(f.dir, model+".yaml")
	content := "---\nmanufacturer: " + f.manufacturer + "\nmodel: " + model + "\npin: " + tokenSecret + "\n"
	require.NoError(t, os.WriteFile(file, []byte(content), 0600))
	return file
}

// config returns a configuration with two crypto providers of the service
// and two key providers of the authorities
func (f *closeFixture) config(t *testing.T) *config.Configuration {
	t.Helper()
	return &config.Configuration{
		CryptoProv: config.CryptoProv{
			Default:   f.token(t, svcDefault),
			Providers: []string{f.token(t, svcOther)},
		},
		CA: config.CA{
			KeyProviders: []config.KeyProvider{
				{
					Name:   "issuing",
					Config: f.token(t, caIssuing),
				},
				{
					Name:   "root",
					Config: f.token(t, caRoot),
				},
			},
		},
	}
}

// container returns a container of the configuration over a DB that only
// records when it is closed, and the closer that the container registers
// with
func (f *closeFixture) container(t *testing.T, cfg *config.Configuration) (*ContainerFactory, *recordingCloser) {
	t.Helper()
	testutils.SetDataProtectionSeed(t)
	closer := &recordingCloser{
		Closer: NewCloser(4),
		log:    f.log,
	}
	factory := NewContainerFactory(closer).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return cfg, nil
		}).
		WithDbProvider(func(_ *config.Configuration, closer CloseRegistrator) (db.Provider, db.OrgsDb, db.OrgsReadonlyDb, db.CaDb, db.CaReadonlyDb, error) {
			// no call is expected: nothing of the tests reads the DB
			d := mocktrustycadb.NewMockProvider(gomock.NewController(t))
			closer.OnClose(closerFunc(func() error {
				f.log.add(closedDb)
				return nil
			}))
			return d, d, d, d, d, nil
		})
	return factory, closer
}

// requireClosed requires that the registry answers as a closed one: its
// lookup reads no DB
func requireClosed(t *testing.T, registry *ca.Registry) {
	t.Helper()
	_, err := registry.FindProfile(t.Context(), xdb.NewID(1), xdb.ID(0), "any")
	require.ErrorIs(t, err, ca.ErrRegistryClosed)
}

// TestContainer_Close covers what the closer of a container closes, and in
// which order: the registry before the key providers of the authorities,
// whose keys its issuers sign with, and those before the DB, which the
// registry reads. The crypto providers of the service and the registry do
// not use each other: they are closed in the reverse order in which the
// process asked for them. Every provider is closed once.
func TestContainer_Close(t *testing.T) {
	for _, tc := range []struct {
		name string
		// invoke asks the container for the crypto providers and the
		// registry, in an order
		invoke func(t *testing.T) any
		exp    [][]string
	}{
		{
			name: "the crypto providers first",
			invoke: func(t *testing.T) any {
				return func(c *cryptoprov.Crypto, r *ca.Registry) {
					require.NotNil(t, c)
					require.Len(t, r.Keys().KeyProviders(), 2)
				}
			},
			exp: [][]string{registrySet, authoritiesSet, dbSet, serviceSet},
		},
		{
			name: "the registry first",
			invoke: func(t *testing.T) any {
				return func(r *ca.Registry, c *cryptoprov.Crypto) {
					require.NotNil(t, c)
					require.Len(t, r.Keys().KeyProviders(), 2)
				}
			},
			exp: [][]string{serviceSet, registrySet, authoritiesSet, dbSet},
		},
		{
			name: "the registry alone",
			invoke: func(t *testing.T) any {
				return func(r *ca.Registry) {
					require.Len(t, r.Keys().KeyProviders(), 2)
				}
			},
			exp: [][]string{registrySet, authoritiesSet, dbSet},
		},
		{
			name: "the crypto providers alone",
			invoke: func(t *testing.T) any {
				return func(c *cryptoprov.Crypto) {
					require.NotNil(t, c)
				}
			},
			exp: [][]string{serviceSet},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCloseFixture(t)
			factory, closer := f.container(t, f.config(t))
			container, err := factory.CreateContainerWithDependencies()
			require.NoError(t, err)
			assert.Zero(t, f.log.loads, "the container builds what is asked for")
			require.NoError(t, container.Invoke(tc.invoke(t)))
			// and what was built once is not built again
			require.NoError(t, container.Invoke(tc.invoke(t)))
			require.Empty(t, f.log.list())

			require.NoError(t, closer.Close())
			requireSets(t, f.log.list(), tc.exp...)
			assert.EqualError(t, closer.Close(), "already closed")
			requireSets(t, f.log.list(), tc.exp...)
		})
	}
}

// TestContainer_Close_Registry covers the registry of a closed container: it
// answers as a closed one, and the key providers of the authorities are
// closed after it
func TestContainer_Close_Registry(t *testing.T) {
	f := newCloseFixture(t)
	factory, closer := f.container(t, f.config(t))
	container, err := factory.CreateContainerWithDependencies()
	require.NoError(t, err)
	var registry *ca.Registry
	require.NoError(t, container.Invoke(func(r *ca.Registry) {
		registry = r
	}))
	require.NoError(t, closer.Close())
	requireClosed(t, registry)
	assert.NoError(t, registry.Close(), "closed twice")
	requireSets(t, f.log.list(), registrySet, authoritiesSet, dbSet)
}

// TestContainer_Close_Error covers a crypto provider that does not close:
// the others, the registry and the DB are closed, and the error names the
// setting and the provider, with nothing of its configuration
func TestContainer_Close_Error(t *testing.T) {
	for _, tc := range []struct {
		failing string
		exp     string
	}{
		{
			failing: caRoot,
			exp:     "ca.key_providers: unable to close %s/ca-root: " + notClosing,
		},
		{
			failing: svcOther,
			exp:     "crypto_provider: unable to close %s/svc-other: " + notClosing,
		},
	} {
		t.Run(tc.failing, func(t *testing.T) {
			f := newCloseFixture(t)
			f.log.failing = []string{tc.failing}
			factory, closer := f.container(t, f.config(t))
			container, err := factory.CreateContainerWithDependencies()
			require.NoError(t, err)
			require.NoError(t, container.Invoke(func(*cryptoprov.Crypto, *ca.Registry) {}))

			err = closer.Close()
			require.Error(t, err)
			assert.EqualError(t, err, strings.ReplaceAll(tc.exp, "%s", f.manufacturer))
			assert.NotContains(t, fmt.Sprintf("%+v", err), tokenSecret)
			requireSets(t, f.log.list(), registrySet, authoritiesSet, dbSet, serviceSet)
		})
	}
}

// TestContainer_Close_SameFile covers a provider that both settings name:
// each setting loads its own instance, and each instance is closed once
func TestContainer_Close_SameFile(t *testing.T) {
	f := newCloseFixture(t)
	cfg := f.config(t)
	cfg.CA.KeyProviders[0].Config = cfg.CryptoProv.Default
	factory, closer := f.container(t, cfg)
	container, err := factory.CreateContainerWithDependencies()
	require.NoError(t, err)
	var service, authority cryptoprov.Provider
	require.NoError(t, container.Invoke(func(c *cryptoprov.Crypto, r *ca.Registry) {
		service = c.Default()
		authority = r.Keys().KeyProviders()[0].Provider
	}))
	require.NotSame(t, service, authority)
	assert.Equal(t, service.Model(), authority.Model())
	require.NoError(t, closer.Close())
	requireSets(t, f.log.list(), registrySet, []string{caRoot, svcDefault}, dbSet, serviceSet)

	// one setting does not name a provider twice
	twice := f.config(t)
	twice.CryptoProv.Providers = append(twice.CryptoProv.Providers, twice.CryptoProv.Default)
	_, err = provideCrypto(twice, closing(t))
	assert.ErrorIs(t, err, cryptoprov.ErrDuplicateProvider)
	twice = f.config(t)
	twice.CA.KeyProviders[1].Config = twice.CA.KeyProviders[0].Config
	_, err = provideCA(twice, nil, nil, closing(t))
	assert.ErrorContains(t, err, "ca.key_providers: ")
}

// load returns the provider of a configuration of the test with the model
func (f *closeFixture) load(t *testing.T, model string) cryptoprov.Provider {
	t.Helper()
	prov, err := cryptoprov.LoadProvider(f.token(t, model))
	require.NoError(t, err)
	return prov
}

// closeError is the error of the provider of a setting that did not close
func (f *closeFixture) closeError(setting, model, cause string) string {
	return setting + ": unable to close " + f.manufacturer + "/" + model + ": " + cause
}

// TestCryptoProviders_Close covers the closer of the providers of a setting:
// an instance that the list has twice is closed once, a provider without a
// Close is passed, a later call closes nothing, and every error is returned
func TestCryptoProviders_Close(t *testing.T) {
	f := newCloseFixture(t)
	load := func(model string) cryptoprov.Provider {
		return f.load(t, model)
	}
	first, second, third := load("first"), load("second"), load("third")
	f.log.failing = []string{"second"}
	closer := newCryptoProviders(settingCrypto, []cryptoprov.Provider{
		first,
		inmemcrypto.NewProvider(),
		second,
		nil,
		first,
		third,
		second,
	}, 0)
	err := closer.Close()
	assert.EqualError(t, err, f.closeError(settingCrypto, "second", notClosing))
	assert.Zero(t, closer.unclosed(), "the count goes down with the done that Close waited for")
	assert.ElementsMatch(t, []string{"second", "third", "first"}, f.log.list())
	assert.Equal(t, err, closer.Close())
	assert.Len(t, f.log.list(), 3)

	assert.NoError(t, newCryptoProviders(settingCrypto, nil, 0).Close())
	assert.NoError(t, keyProvidersCloser(nil, 0).Close())
	closeUnused(closer)
	assert.Len(t, f.log.list(), 3)
}

// TestCryptoProviders_Close_Errors covers several providers of one closer
// that fail to close, and one whose Close panics: every provider is closed,
// the error has each failure, in the order of closing, and a later call
// returns the same error
func TestCryptoProviders_Close_Errors(t *testing.T) {
	f := newCloseFixture(t)
	models := []string{"first", "second", "third", "fourth", "fifth"}
	providers := make([]cryptoprov.Provider, len(models))
	for i, model := range models {
		providers[i] = f.load(t, model)
	}
	f.log.failing = []string{"first", "fourth"}
	f.log.panicking = []string{"third"}
	closer := newCryptoProviders(settingKeyProviders, providers, 0)
	var err error
	require.NotPanics(t, func() {
		err = closer.Close()
	})
	// the last of the setting first
	assert.EqualError(t, err, strings.Join([]string{
		f.closeError(settingKeyProviders, "fourth", notClosing),
		f.closeError(settingKeyProviders, "third", panicText+"string"),
		f.closeError(settingKeyProviders, "first", notClosing),
	}, "\n"))
	assert.NotErrorIs(t, err, ca.ErrCloseTimeout)
	assert.Zero(t, closer.unclosed())
	assert.ElementsMatch(t, models, f.log.list(), "every provider is closed")
	assert.Equal(t, err, closer.Close(), "a later call returns the error")
	assert.Len(t, f.log.list(), len(models))
	require.NotPanics(t, func() { closeUnused(closer) })
}

// TestCryptoProviders_Close_Blocked covers providers whose Close does not
// return, as the one of a provider of xpki that waits for a request without
// an answer: the closer closes the others meanwhile, waits for its limit and
// no longer, and returns an error that names the providers that are left
// behind, still closing
func TestCryptoProviders_Close_Blocked(t *testing.T) {
	f := newCloseFixture(t)
	models := []string{"first", "second", "third", "fourth"}
	providers := make([]cryptoprov.Provider, len(models))
	for i, model := range models {
		providers[i] = f.load(t, model)
	}
	second, third := f.log.block("second"), f.log.block("third")
	closer := newCryptoProviders(settingCrypto, providers, time.Hour)
	assert.Equal(t, time.Hour, closer.limit)
	limit := make(chan time.Time)
	closer.after = func(d time.Duration) <-chan time.Time {
		assert.Equal(t, time.Hour, d)
		return limit
	}
	done := make(chan error, 1)
	go func() {
		done <- closer.Close()
	}()
	<-second.entered
	<-third.entered
	// the closer has found the others closed
	require.Eventually(t, func() bool {
		return closer.unclosed() == 2
	}, waitLimit, waitStep)
	assert.ElementsMatch(t, []string{"first", "fourth"}, f.log.returned())
	select {
	case err := <-done:
		require.Fail(t, "Close returned before its limit", "%v", err)
	default:
	}

	close(limit)
	err := <-done
	assert.ErrorIs(t, err, ca.ErrCloseTimeout)
	assert.EqualError(t, err, strings.Join([]string{
		f.closeError(settingCrypto, "third", ca.ErrCloseTimeout.Error()),
		f.closeError(settingCrypto, "second", ca.ErrCloseTimeout.Error()),
	}, "\n"))
	assert.Equal(t, err, closer.Close(), "a later call does not wait again")
	assert.Len(t, f.log.returned(), 2)

	// what was left behind ends when its provider answers
	close(second.release)
	close(third.release)
	require.Eventually(t, func() bool {
		return closer.unclosed() == 0
	}, waitLimit, waitStep)
	assert.ElementsMatch(t, models, f.log.returned())
	assert.Len(t, f.log.list(), len(models), "each provider was closed once")

	// the limit by the clock, and its default
	stuck := f.log.block("stuck")
	closer = newCryptoProviders(settingKeyProviders, []cryptoprov.Provider{f.load(t, "stuck")}, 20*time.Millisecond)
	err = closer.Close()
	assert.EqualError(t, err, f.closeError(settingKeyProviders, "stuck", ca.ErrCloseTimeout.Error()))
	close(stuck.release)
	for _, limit := range []time.Duration{0, -time.Second} {
		assert.Equal(t, ca.DefaultCloseTimeout, newCryptoProviders(settingCrypto, nil, limit).limit)
	}
}

// guardedProvider is a crypto provider that answers nothing while it
// closes: its manufacturer and its model wait for the Close that the test
// holds, as those of a provider that guards them with the lock of its Close
type guardedProvider struct {
	*recordedProvider
}

func (p guardedProvider) Manufacturer() string {
	p.wait()
	return p.recordedProvider.Manufacturer()
}

func (p guardedProvider) Model() string {
	p.wait()
	return p.recordedProvider.Model()
}

// wait returns when the provider is not closing
func (p guardedProvider) wait() {
	if closing := p.log.closing(p.cfg.Model()); closing != nil {
		<-closing.release
	}
}

// namelessProvider is a crypto provider that panics when it is asked for its
// manufacturer, with a value that holds a secret
type namelessProvider struct {
	*recordedProvider
}

func (p namelessProvider) Manufacturer() string {
	panic(tokenPanic{pin: tokenSecret})
}

// TestCryptoProviders_Close_Guarded covers a provider that answers nothing
// while its Close runs: the closer has its name from before, so the error of
// a Close that does not return in time names it, and the closer does not
// wait for the provider beyond its limit. A provider that panics when it is
// asked for its name is closed all the same, and has no name in the error.
func TestCryptoProviders_Close_Guarded(t *testing.T) {
	f := newCloseFixture(t)
	guarded := guardedProvider{recordedProvider: f.load(t, "guarded").(*recordedProvider)}
	other := f.load(t, "other")
	held := f.log.block("guarded")
	closer := newCryptoProviders(settingCrypto, []cryptoprov.Provider{guarded, other}, time.Hour)
	limit := make(chan time.Time)
	closer.after = func(time.Duration) <-chan time.Time {
		return limit
	}
	done := make(chan error, 1)
	go func() {
		done <- closer.Close()
	}()
	<-held.entered
	require.Eventually(t, func() bool {
		return closer.unclosed() == 1
	}, waitLimit, waitStep)
	close(limit)
	select {
	case err := <-done:
		// the name of the fixture: the provider itself does not answer
		assert.EqualError(t, err, settingCrypto+": unable to close "+f.manufacturer+"/guarded: "+ca.ErrCloseTimeout.Error())
	case <-time.After(waitLimit):
		require.Fail(t, "the closer asks a provider that is closing for its name")
	}
	close(held.release)
	require.Eventually(t, func() bool {
		return closer.unclosed() == 0
	}, waitLimit, waitStep)

	nameless := namelessProvider{recordedProvider: f.load(t, "nameless").(*recordedProvider)}
	f.log.failing = []string{"nameless"}
	require.NotPanics(t, func() {
		closer = newCryptoProviders(settingKeyProviders, []cryptoprov.Provider{nameless}, 0)
	})
	err := closer.Close()
	assert.EqualError(t, err, settingKeyProviders+": unable to close a provider without a name: "+notClosing)
	assert.NotContains(t, fmt.Sprintf("%+v", err), tokenSecret)
}

// tokenPanic is the value of a panic that holds a secret
type tokenPanic struct {
	pin string
}

// logBuffer is the log output of a test, written by every goroutine
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestCryptoProviders_Close_PanicValue covers a provider that panics in its
// Close with a value that holds a secret, as the configuration of its token:
// the error says that it panicked and with a value of which type, and
// neither the error, in the forms that the closers log, nor the log of the
// closer of a container and of a constructor that fails has the value. The
// log formatter is process-wide, as the tests of this package are not
// parallel.
func TestCryptoProviders_Close_PanicValue(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		kind  string
	}{
		{
			name:  "a string",
			value: "pin=" + tokenSecret,
			kind:  "string",
		},
		{
			name:  "a struct",
			value: tokenPanic{pin: tokenSecret},
			kind:  "appcontainer.tokenPanic",
		},
		{
			name:  "an error",
			value: errors.Newf("unable to log in with %s", tokenSecret),
			kind:  "*withstack.withStack",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := new(logBuffer)
			prev := xlog.GetFormatter()
			xlog.SetFormatter(xlog.NewStringFormatter(capture))
			t.Cleanup(func() { xlog.SetFormatter(prev) })
			f := newCloseFixture(t)
			f.log.panicking = []string{"service", "authority", "unused"}
			f.log.panicValue = tc.value
			text := panicText + tc.kind

			// the closer of a container, which logs the error of each closer
			// and returns the last
			closer := NewCloser(2)
			closer.OnClose(newCryptoProviders(settingCrypto, []cryptoprov.Provider{f.load(t, "service")}, 0))
			closer.OnClose(newCryptoProviders(settingKeyProviders, []cryptoprov.Provider{f.load(t, "authority")}, 0))
			var err error
			require.NotPanics(t, func() {
				err = closer.Close()
			})
			assert.EqualError(t, err, f.closeError(settingCrypto, "service", text))
			// the form in which App.Close logs the error of a closer
			verbose := fmt.Sprintf("%+v", err)
			assert.NotContains(t, verbose, tokenSecret)
			// the stack is the one of the closer, where it wraps the error,
			// and not the one of the panic
			assert.NotContains(t, verbose, "recordedProvider", "no stack of the panic")

			// a constructor that fails after it loaded a provider
			require.NotPanics(t, func() {
				closeUnused(newCryptoProviders(settingKeyProviders, []cryptoprov.Provider{f.load(t, "unused")}, 0))
			})

			logged := capture.String()
			assert.NotContains(t, logged, tokenSecret)
			for _, exp := range []string{
				f.closeError(settingCrypto, "service", text),
				f.closeError(settingKeyProviders, "authority", text),
				f.closeError(settingKeyProviders, "unused", text),
				"reason=" + reasonCloseUnused,
			} {
				assert.Contains(t, logged, exp)
			}
			assert.ElementsMatch(t, []string{"service", "authority", "unused"}, f.log.list(), "each provider was closed")
		})
	}
}

// uncomparable is a crypto provider of a type whose values cannot be
// compared
type uncomparable struct {
	*recordedProvider
	_ []int
}

// holding is a crypto provider of a type whose values can be compared,
// unless what one holds cannot: comparing two that hold a slice panics
type holding struct {
	*recordedProvider
	held any
}

// TestCryptoProviders_Uncomparable covers providers that cannot be compared,
// by their type or by what a value of them holds: each value is closed, and
// nothing panics. Values that can be compared and are equal are one provider.
func TestCryptoProviders_Uncomparable(t *testing.T) {
	f := newCloseFixture(t)
	prov := f.load(t, "value").(*recordedProvider)
	value := uncomparable{recordedProvider: prov}
	require.False(t, reflect.TypeOf(value).Comparable())
	closer := newCryptoProviders(settingCrypto, []cryptoprov.Provider{value, prov, value}, 0)
	require.NotPanics(t, func() {
		assert.NoError(t, closer.Close())
	})
	assert.Equal(t, []string{"value", "value", "value"}, f.log.list())

	// the type can be compared, and two of its values cannot
	f = newCloseFixture(t)
	prov = f.load(t, "held").(*recordedProvider)
	slice := holding{
		recordedProvider: prov,
		held:             []int{1},
	}
	number := holding{
		recordedProvider: prov,
		held:             1,
	}
	require.True(t, reflect.TypeOf(slice).Comparable())
	require.Panics(t, func() {
		var a, b cryptoprov.Provider = slice, slice
		_ = a == b
	})
	assert.False(t, sameProvider(slice, slice))
	assert.False(t, sameProvider(slice, number))
	assert.False(t, sameProvider(number, prov), "two types")
	assert.True(t, sameProvider(number, number))
	assert.True(t, sameProvider(prov, prov))
	closer = newCryptoProviders(settingCrypto, []cryptoprov.Provider{slice, number, slice, number, prov, prov}, 0)
	require.NotPanics(t, func() {
		assert.NoError(t, closer.Close())
	})
	assert.Len(t, f.log.list(), 4, "the two with a slice, the one with a number and the provider itself")
}

// TestProvideCA_ClosesUnused covers a constructor that fails after it
// loaded providers: nothing is registered for them, so it closes them
func TestProvideCA_ClosesUnused(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	dp, err := dataprotection.NewSymmetric([]byte("closes-unused"))
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		change func(f *closeFixture, cfg *config.Configuration)
		err    string
		// exp is what the constructor closed
		exp []string
	}{
		{
			name: "the second provider does not load",
			change: func(f *closeFixture, cfg *config.Configuration) {
				cfg.CA.KeyProviders[1].Config = filepath.Join(f.dir, "missing.yaml")
			},
			err: "ca.key_providers: unable to load root: ",
			exp: []string{caIssuing},
		},
		{
			name: "the limits of the second provider are refused",
			change: func(_ *closeFixture, cfg *config.Configuration) {
				cfg.CA.KeyProviders[1].Types = []string{"nosuchtype"}
			},
			err: "ca.key_providers: key provider root: invalid authority type: nosuchtype",
			exp: []string{caRoot, caIssuing},
		},
		{
			name: "two providers have one name",
			change: func(_ *closeFixture, cfg *config.Configuration) {
				cfg.CA.KeyProviders[1].Name = cfg.CA.KeyProviders[0].Name
			},
			err: "ca.key_providers: ",
			exp: []string{caRoot, caIssuing},
		},
		{
			name: "a provider does not close either",
			change: func(f *closeFixture, cfg *config.Configuration) {
				cfg.CA.KeyProviders[1].Name = cfg.CA.KeyProviders[0].Name
				f.log.failing = []string{caRoot}
			},
			err: "ca.key_providers: ",
			exp: []string{caRoot, caIssuing},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCloseFixture(t)
			cfg := f.config(t)
			tc.change(f, cfg)
			closer := NewCloser(1)
			registry, err := provideCA(cfg, dp, nil, closer)
			require.Error(t, err, "the error of the constructor, not of a Close")
			assert.ErrorContains(t, err, tc.err)
			assert.NotContains(t, err.Error(), notClosing)
			assert.Nil(t, registry)
			assert.ElementsMatch(t, tc.exp, f.log.list())
			assert.NoError(t, closer.Close(), "nothing was registered")
			assert.Len(t, f.log.list(), len(tc.exp))
		})
	}

	// the crypto providers of the service: xpki closes what it loaded
	f := newCloseFixture(t)
	cfg := f.config(t)
	cfg.CryptoProv.Providers = append(cfg.CryptoProv.Providers, filepath.Join(f.dir, "missing.yaml"))
	closer := NewCloser(1)
	crypto, err := provideCrypto(cfg, closer)
	require.Error(t, err)
	assert.Nil(t, crypto)
	assert.ElementsMatch(t, []string{svcDefault, svcOther}, f.log.list())
	assert.NoError(t, closer.Close(), "nothing was registered")
	assert.Len(t, f.log.list(), 2)
}

// TestProvide_WithoutCloser covers the constructors that are given no
// closer: they register nothing, and their caller closes what they built
func TestProvide_WithoutCloser(t *testing.T) {
	f := newCloseFixture(t)
	cfg := f.config(t)
	crypto, err := provideCrypto(cfg, nil)
	require.NoError(t, err)
	registry, err := provideCA(cfg, nil, nil, nil)
	require.NoError(t, err)
	require.Empty(t, f.log.list())

	require.NoError(t, registry.Close())
	requireClosed(t, registry)
	assert.Empty(t, f.log.list(), "the registry does not close the providers of the deployment")
	require.NoError(t, keyProvidersCloser(registry.Keys().KeyProviders(), 0).Close())
	require.NoError(t, newCryptoProviders(settingCrypto, crypto.Providers(), 0).Close())
	requireSets(t, f.log.list(), authoritiesSet, serviceSet)
}

// TestContainer_Close_Blocked covers a container with crypto providers whose
// Close does not return: the closer waits for each setting for its limit
// and no longer, so what is closed after the providers, the DB among it, is
// closed, and the error of the closer names the provider that is left
// behind
func TestContainer_Close_Blocked(t *testing.T) {
	for _, tc := range []struct {
		name string
		// blocked are the models of the providers whose Close does not
		// return
		blocked []string
		// exp are the errors that the closer logs, the last of which it
		// returns
		exp []string
	}{
		{
			name:    "a key provider of the authorities",
			blocked: []string{caIssuing},
			exp:     []string{"ca.key_providers: unable to close %s/ca-issuing: "},
		},
		{
			name:    "a crypto provider of the service",
			blocked: []string{svcDefault},
			exp:     []string{"crypto_provider: unable to close %s/svc-default: "},
		},
		{
			name:    "one of each",
			blocked: []string{caRoot, svcOther},
			exp: []string{
				"ca.key_providers: unable to close %s/ca-root: ",
				"crypto_provider: unable to close %s/svc-other: ",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCloseFixture(t)
			cfg := f.config(t)
			// the limit of the closers is the one of the listeners
			cfg.HTTPServers = map[string]*gserver.Config{
				"wfe":     {},
				"backend": new(gserver.Config),
			}
			cfg.HTTPServers["backend"].Timeout.Shutdown = time.Hour
			blocked := make(map[string]*blockedClose)
			for _, model := range tc.blocked {
				blocked[model] = f.log.block(model)
			}
			factory, closer := f.container(t, cfg)
			container, err := factory.CreateContainerWithDependencies()
			require.NoError(t, err)
			var registry *ca.Registry
			require.NoError(t, container.Invoke(func(_ *cryptoprov.Crypto, r *ca.Registry) {
				registry = r
			}))
			// the limits of the test, one for the providers of each setting
			limits := make(map[string]chan time.Time)
			closers := make(map[string]*cryptoProviders)
			for _, registered := range closer.closers {
				providers, ok := registered.(*cryptoProviders)
				if !ok {
					continue
				}
				assert.Equal(t, time.Hour, providers.limit, providers.setting)
				limit := make(chan time.Time)
				limits[providers.setting] = limit
				closers[providers.setting] = providers
				providers.after = func(time.Duration) <-chan time.Time {
					return limit
				}
			}
			require.Len(t, limits, 2)

			done := make(chan error, 1)
			go func() {
				done <- closer.Close()
			}()
			// the closer runs the settings one after the other: the key
			// providers of the authorities, then the DB, then the crypto
			// providers of the service
			for _, setting := range []string{settingKeyProviders, settingCrypto} {
				set := serviceSet
				if setting == settingKeyProviders {
					set = authoritiesSet
				}
				var waits int
				for _, model := range set {
					if b := blocked[model]; b != nil {
						<-b.entered
						waits++
					}
				}
				if waits == 0 {
					continue
				}
				// the closer has found the others of the setting closed
				require.Eventually(t, func() bool {
					return closers[setting].unclosed() == waits
				}, waitLimit, waitStep)
				select {
				case err := <-done:
					require.Fail(t, "the closer returned before the limit", "%s: %v", setting, err)
				default:
				}
				if setting == settingKeyProviders {
					assert.NotContains(t, f.log.list(), closedDb, "the DB is closed after the key providers")
				}
				close(limits[setting])
			}
			err = <-done
			require.Error(t, err)
			assert.ErrorIs(t, err, ca.ErrCloseTimeout)
			last := strings.ReplaceAll(tc.exp[len(tc.exp)-1], "%s", f.manufacturer)
			assert.EqualError(t, err, last+ca.ErrCloseTimeout.Error())

			// everything else is closed, the DB too
			requireSets(t, f.log.list(), registrySet, authoritiesSet, dbSet, serviceSet)
			requireClosed(t, registry)
			returned := f.log.returned()
			assert.Len(t, returned, 4-len(tc.blocked))
			for _, model := range tc.blocked {
				assert.NotContains(t, returned, model)
				close(blocked[model].release)
			}
			require.Eventually(t, func() bool {
				return len(f.log.returned()) == 4
			}, waitLimit, waitStep, "what was left behind ends when its provider answers")
		})
	}
}

// TestCloseTimeout covers the limit of the wait for the providers: the
// longest time a listener waits for its requests, which the closers of the
// two settings and the key providers of the orgs get
func TestCloseTimeout(t *testing.T) {
	assert.Zero(t, closeTimeout(&config.Configuration{}))
	cfg := &config.Configuration{
		HTTPServers: map[string]*gserver.Config{
			"wfe":     new(gserver.Config),
			"backend": new(gserver.Config),
			"aia":     new(gserver.Config),
			"none":    nil,
		},
	}
	assert.Zero(t, closeTimeout(cfg), "no listener sets a limit")
	cfg.HTTPServers["wfe"].Timeout.Shutdown = 3 * time.Second
	cfg.HTTPServers["backend"].Timeout.Shutdown = 15 * time.Second
	cfg.HTTPServers["aia"].Timeout.Shutdown = time.Minute
	assert.Equal(t, time.Minute, closeTimeout(cfg))
	// a listener that the process does not run does not count: disabled in
	// the configuration, or by an argument that server/app applies to it
	cfg.HTTPServers["aia"].Disabled = true
	assert.Equal(t, 15*time.Second, closeTimeout(cfg))
	cfg.HTTPServers["backend"].Disabled = true
	assert.Equal(t, 3*time.Second, closeTimeout(cfg))
	cfg.HTTPServers["wfe"].Disabled = true
	assert.Zero(t, closeTimeout(cfg), "no listener runs: the default")
	cfg.HTTPServers["wfe"].Disabled = false
	cfg.HTTPServers["backend"].Disabled = false
	assert.Equal(t, 15*time.Second, closeTimeout(cfg))

	settings, err := checkCA(cfg, nil, nil)
	require.NoError(t, err)
	assert.Nil(t, settings.orgProviders, "an instance without a DB has none")
	cfg.CA.OrgKeyProviders.Enabled = true
	settings, err = checkCA(cfg, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, settings.orgProviders)
	assert.Equal(t, 15*time.Second, settings.orgProviders.CloseTimeout)
}

// TestDryRun_Closes covers the stand-ins of a dry run for the crypto
// providers and the registry: their checks load no provider and register
// nothing with the closer, so a dry run has none to close
func TestDryRun_Closes(t *testing.T) {
	f := newCloseFixture(t)
	cfg := f.config(t)
	closer := &recordingCloser{
		Closer: NewCloser(1),
		log:    f.log,
	}
	var registrator CloseRegistrator = closer
	args := map[reflect.Type]reflect.Value{
		reflect.TypeFor[*config.Configuration](): reflect.ValueOf(cfg),
		reflect.TypeFor[CloseRegistrator]():      reflect.ValueOf(&registrator).Elem(),
	}
	checked := 0
	for _, standIn := range DryRun(cfg) {
		built := standIn.Types[0]
		if built != reflect.TypeFor[*cryptoprov.Crypto]() && built != reflect.TypeFor[*ca.Registry]() {
			continue
		}
		check := reflect.ValueOf(standIn.Check)
		var in []reflect.Value
		for param := range check.Type().Ins() {
			arg, ok := args[param]
			if !ok {
				// the data protection and the DB, which the checks do not use
				arg = reflect.Zero(param)
			}
			in = append(in, arg)
		}
		require.Contains(t, slices.Collect(check.Type().Ins()), reflect.TypeFor[CloseRegistrator](),
			"the check of %v takes the closer of its constructor", built)
		out := check.Call(in)
		require.Len(t, out, 1)
		assert.Nil(t, out[0].Interface(), built.String())
		checked++
	}
	assert.Equal(t, 2, checked)
	assert.Zero(t, f.log.loads, "a dry run loads no crypto provider")
	assert.Empty(t, closer.closers, "a stand-in registers nothing")
	assert.NoError(t, closer.Close())
	assert.Empty(t, f.log.list())
}
