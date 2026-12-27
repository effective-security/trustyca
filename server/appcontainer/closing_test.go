package appcontainer

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/guid"
	"github.com/effective-security/xdb"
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
)

// closeLog records what is closed, in the order of closing
type closeLog struct {
	mu     sync.Mutex
	closed []string
	// loads is the number of crypto providers that were loaded
	loads int
	// failing is the model of the providers that do not close
	failing string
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
	p.log.add(p.cfg.Model())
	p.log.mu.Lock()
	defer p.log.mu.Unlock()
	if p.log.failing == p.cfg.Model() {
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
		exp    []string
	}{
		{
			name: "the crypto providers first",
			invoke: func(t *testing.T) any {
				return func(c *cryptoprov.Crypto, r *ca.Registry) {
					require.NotNil(t, c)
					require.Len(t, r.Keys().KeyProviders(), 2)
				}
			},
			exp: []string{closedRegistry, caRoot, caIssuing, closedDb, svcOther, svcDefault},
		},
		{
			name: "the registry first",
			invoke: func(t *testing.T) any {
				return func(r *ca.Registry, c *cryptoprov.Crypto) {
					require.NotNil(t, c)
					require.Len(t, r.Keys().KeyProviders(), 2)
				}
			},
			exp: []string{svcOther, svcDefault, closedRegistry, caRoot, caIssuing, closedDb},
		},
		{
			name: "the registry alone",
			invoke: func(t *testing.T) any {
				return func(r *ca.Registry) {
					require.Len(t, r.Keys().KeyProviders(), 2)
				}
			},
			exp: []string{closedRegistry, caRoot, caIssuing, closedDb},
		},
		{
			name: "the crypto providers alone",
			invoke: func(t *testing.T) any {
				return func(c *cryptoprov.Crypto) {
					require.NotNil(t, c)
				}
			},
			exp: []string{svcOther, svcDefault},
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
			assert.Equal(t, tc.exp, f.log.list())
			assert.EqualError(t, closer.Close(), "already closed")
			assert.Equal(t, tc.exp, f.log.list(), "nothing is closed twice")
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
	assert.Equal(t, []string{closedRegistry, caRoot, caIssuing, closedDb}, f.log.list())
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
			f.log.failing = tc.failing
			factory, closer := f.container(t, f.config(t))
			container, err := factory.CreateContainerWithDependencies()
			require.NoError(t, err)
			require.NoError(t, container.Invoke(func(*cryptoprov.Crypto, *ca.Registry) {}))

			err = closer.Close()
			require.Error(t, err)
			assert.EqualError(t, err, strings.ReplaceAll(tc.exp, "%s", f.manufacturer))
			assert.NotContains(t, fmt.Sprintf("%+v", err), tokenSecret)
			assert.Equal(t, []string{closedRegistry, caRoot, caIssuing, closedDb, svcOther, svcDefault}, f.log.list())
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
	assert.Equal(t, []string{closedRegistry, caRoot, svcDefault, closedDb, svcOther, svcDefault}, f.log.list())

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

// TestCryptoProviders_Close covers the closer of the providers of a setting:
// an instance that the list has twice is closed once, a provider without a
// Close is passed, a later call closes nothing, and every error is returned
func TestCryptoProviders_Close(t *testing.T) {
	f := newCloseFixture(t)
	load := func(model string) cryptoprov.Provider {
		prov, err := cryptoprov.LoadProvider(f.token(t, model))
		require.NoError(t, err)
		return prov
	}
	first, second, third := load("first"), load("second"), load("third")
	f.log.failing = "second"
	closer := newCryptoProviders(settingCrypto, []cryptoprov.Provider{
		first,
		inmemcrypto.NewProvider(),
		second,
		nil,
		first,
		third,
		second,
	})
	err := closer.Close()
	assert.EqualError(t, err, "crypto_provider: unable to close "+f.manufacturer+"/second: "+notClosing)
	assert.Equal(t, []string{"second", "third", "first"}, f.log.list(), "the reverse order of the list")
	assert.Equal(t, err, closer.Close())
	assert.Len(t, f.log.list(), 3)

	// each error of several
	f.log.failing = "third"
	closer = newCryptoProviders(settingKeyProviders, []cryptoprov.Provider{third, third})
	both := errors.Join(closer.Close(), err)
	assert.ErrorContains(t, both, "ca.key_providers: unable to close "+f.manufacturer+"/third: "+notClosing)
	assert.ErrorContains(t, both, "/second: ")

	assert.NoError(t, newCryptoProviders(settingCrypto, nil).Close())
	assert.NoError(t, keyProvidersCloser(nil).Close())
	closeUnused(closer)
}

// uncomparable is a crypto provider of a type whose values cannot be
// compared
type uncomparable struct {
	*recordedProvider
	_ []int
}

// TestCryptoProviders_Uncomparable covers providers of a type that cannot be
// compared: each value is closed, and nothing panics
func TestCryptoProviders_Uncomparable(t *testing.T) {
	f := newCloseFixture(t)
	prov, err := cryptoprov.LoadProvider(f.token(t, "value"))
	require.NoError(t, err)
	value := uncomparable{recordedProvider: prov.(*recordedProvider)}
	require.False(t, reflect.TypeOf(value).Comparable())
	closer := newCryptoProviders(settingCrypto, []cryptoprov.Provider{value, prov, value})
	require.NotPanics(t, func() {
		assert.NoError(t, closer.Close())
	})
	assert.Equal(t, []string{"value", "value", "value"}, f.log.list())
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
				f.log.failing = caRoot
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
			assert.Equal(t, tc.exp, f.log.list())
			assert.NoError(t, closer.Close(), "nothing was registered")
			assert.Equal(t, tc.exp, f.log.list())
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
	require.NoError(t, keyProvidersCloser(registry.Keys().KeyProviders()).Close())
	require.NoError(t, newCryptoProviders(settingCrypto, crypto.Providers()).Close())
	assert.Equal(t, []string{caRoot, caIssuing, svcOther, svcDefault}, f.log.list())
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
