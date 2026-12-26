package appcontainer

import (
	"context"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/porto/pkg/revocation"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/trustyca/api/client"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/xdb/pkg/flake"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/accesstoken"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"go.uber.org/dig"

	// register providers
	_ "github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	_ "github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca/internal", "appcontainer")

// ContainerFactoryFn defines an app container factory interface
type ContainerFactoryFn func() (*dig.Container, error)

// ProvideConfigurationFn defines Configuration provider
type ProvideConfigurationFn func() (*config.Configuration, error)

// ProvideDiscoveryFn defines Discovery provider
type ProvideDiscoveryFn func() (discovery.Discovery, error)

// ProvideSchedulerFn defines Scheduler provider
type ProvideSchedulerFn func() (tasks.Scheduler, error)

// ProvideJwtFn defines JWT provider
type ProvideJwtFn func(cfg *config.Configuration, dp dataprotection.Provider, cache cache.Provider, crypto *cryptoprov.Crypto) (jwt.Parser, jwt.Signer, error)

// ProvideDbFn defines DB provider
type ProvideDbFn func(cfg *config.Configuration, closer CloseRegistrator) (db.Provider, db.OrgsDb, db.OrgsReadonlyDb, db.CaDb, db.CaReadonlyDb, error)

// ProvideClientFactoryFn defines client.Facroty provider
type ProvideClientFactoryFn func(cfg *config.Configuration) (client.Factory, error)

// ProvideDataprotectionFn defines data protection provider
type ProvideDataprotectionFn func() (dataprotection.Provider, error)

// ProvideAuthorizerFn defines role checker provider
type ProvideAuthorizerFn func(trustycaDb db.OrgsDb, c cache.Provider) authctx.Authorizer

// ProvideOAuth2ClientsFn defines OAuth2 clients provider
type ProvideOAuth2ClientsFn func(cfg *config.Configuration) (*oauth2client.Provider, error)

// ProvideCryptoFn defines the provider of the crypto providers of the
// service itself (crypto_provider); nil when the configuration has none
type ProvideCryptoFn func(cfg *config.Configuration) (*cryptoprov.Crypto, error)

// ProvideCAFn defines the provider of the CA issuer registry, with the key
// providers of the authorities (ca.key_providers)
type ProvideCAFn func(cfg *config.Configuration, dp dataprotection.Provider, caDb db.CaDb) (*ca.Registry, error)

// CloseRegistrator provides interface to release resources on close
type CloseRegistrator interface {
	OnClose(closer io.Closer)
}

// ContainerFactory is default implementation
type ContainerFactory struct {
	closer CloseRegistrator

	configProvider        ProvideConfigurationFn
	discoveryProvider     ProvideDiscoveryFn
	schedulerProvider     ProvideSchedulerFn
	dbProvider            ProvideDbFn
	jwtProvider           ProvideJwtFn
	clientFactoryProvider ProvideClientFactoryFn
	dpProvider            ProvideDataprotectionFn
	oauthProviderProvider ProvideOAuth2ClientsFn
	cryptoProvider        ProvideCryptoFn
	caProvider            ProvideCAFn
	cacheProvider         ProvideCacheFn
	authorizerProvider    ProvideAuthorizerFn

	// awsSessionProvider    ProvideAwsFactoryFn
}

// NewContainerFactory returns an instance of ContainerFactory
func NewContainerFactory(closer CloseRegistrator) *ContainerFactory {
	f := &ContainerFactory{
		closer: closer,
	}

	defaultSchedulerProv := func() (tasks.Scheduler, error) {
		return tasks.NewScheduler(), nil
	}

	// configure with default providers
	return f.
		WithDiscoveryProvider(provideDiscovery).
		//WithAwsSessionProvider(provideAwsSession).
		WithSchedulerProvider(defaultSchedulerProv).
		WithJwtProvider(provideJwt).
		WithDbProvider(provideDb).
		WithClientFactoryProvider(provideClientFactory).
		WithDataprotectionProvider(provideDp).
		WithCacheProvider(provideCache).
		WithAuthorizerProvider(provideAuthorizer).
		WithOAuth2ClientsProvider(provideOAuth2Clients).
		WithCryptoProvider(provideCrypto).
		WithCAProvider(provideCA)
}

// WithConfigurationProvider allows to specify configuration
func (f *ContainerFactory) WithConfigurationProvider(p ProvideConfigurationFn) *ContainerFactory {
	f.configProvider = p
	return f
}

// WithCryptoProvider allows to specify custom Crypto loader
func (f *ContainerFactory) WithCryptoProvider(p ProvideCryptoFn) *ContainerFactory {
	f.cryptoProvider = p
	return f
}

// WithCAProvider allows to specify a custom provider of the CA issuer
// registry
func (f *ContainerFactory) WithCAProvider(p ProvideCAFn) *ContainerFactory {
	f.caProvider = p
	return f
}

// WithCacheProvider allows to specify Cache provider
func (f *ContainerFactory) WithCacheProvider(p ProvideCacheFn) *ContainerFactory {
	f.cacheProvider = p
	return f
}

// WithDiscoveryProvider allows to specify Discovery
func (f *ContainerFactory) WithDiscoveryProvider(p ProvideDiscoveryFn) *ContainerFactory {
	f.discoveryProvider = p
	return f
}

// WithDataprotectionProvider allows to specify Data protection provider
func (f *ContainerFactory) WithDataprotectionProvider(p ProvideDataprotectionFn) *ContainerFactory {
	f.dpProvider = p
	return f
}

// WithClientFactoryProvider allows to specify custom client.Factory provider
func (f *ContainerFactory) WithClientFactoryProvider(p ProvideClientFactoryFn) *ContainerFactory {
	f.clientFactoryProvider = p
	return f
}

// WithJwtProvider allows to specify custom JWT provider
func (f *ContainerFactory) WithJwtProvider(p ProvideJwtFn) *ContainerFactory {
	f.jwtProvider = p
	return f
}

// WithDbProvider allows to specify custom DB provider
func (f *ContainerFactory) WithDbProvider(p ProvideDbFn) *ContainerFactory {
	f.dbProvider = p
	return f
}

// WithSchedulerProvider allows to specify custom Scheduler
func (f *ContainerFactory) WithSchedulerProvider(p ProvideSchedulerFn) *ContainerFactory {
	f.schedulerProvider = p
	return f
}

// WithAuthorizerProvider allows to specify custom RoleChecker provider
func (f *ContainerFactory) WithAuthorizerProvider(p ProvideAuthorizerFn) *ContainerFactory {
	f.authorizerProvider = p
	return f
}

// WithOAuth2ClientsProvider allows to specify custom OAuth2 clients provider
func (f *ContainerFactory) WithOAuth2ClientsProvider(p ProvideOAuth2ClientsFn) *ContainerFactory {
	f.oauthProviderProvider = p
	return f
}

// ProvideCacheFn defines Cache provider
type ProvideCacheFn func(cfg *config.Configuration, closer CloseRegistrator) (cache.Provider, error)

// CreateContainerWithDependencies returns an instance of Container
func (f *ContainerFactory) CreateContainerWithDependencies() (*dig.Container, error) {
	container := dig.New()

	constructors := []any{
		f.configProvider,
		func() CloseRegistrator {
			return f.closer
		},
		f.discoveryProvider,
		f.schedulerProvider,
		f.jwtProvider,
		f.dbProvider,
		f.clientFactoryProvider,
		f.dpProvider,
		f.cacheProvider,
		f.authorizerProvider,
		f.oauthProviderProvider,
		f.cryptoProvider,
		f.caProvider,
	}

	for idx, c := range constructors {
		err := container.Provide(c)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to provide constructor %d: %T", idx, c)
		}
	}

	return container, nil
}

func provideDiscovery() (discovery.Discovery, error) {
	return discovery.New(), nil
}

// provideJwt returns the token parser and signer. A revoked token (Auth.RevokeToken,
// the sign-out of a bearer or cookie session) is refused at once by the
// process that revoked it, and by the others once they reload the revoked
// IDs from the cache, within the snapshot TTL of porto/pkg/revocation. The
// crypto providers of the service (crypto_provider) hold the signing key
// when the provider configuration names one by its URI; they are nil when
// none is configured.
func provideJwt(cfg *config.Configuration, dp dataprotection.Provider, cache cache.Provider, crypto *cryptoprov.Crypto) (jwt.Parser, jwt.Signer, error) {
	var provider jwt.Provider
	var err error
	if cfg.Auth.JWT != "" {
		provider, err = jwt.LoadProvider(context.Background(), cfg.Auth.JWT, crypto)
		if err != nil {
			return nil, nil, err
		}
	}
	// we encrypt Admin access token,
	// the accesstoken provider handles both, encrypted PAT and plain JWT
	at := accesstoken.New(dp, provider)
	at.SetRevocation(revocation.New(cache))
	return at, at, nil
}

// provideDb opens the DB of the process, which the closer closes. The closer
// waits for no user of the DB: its owner stops them first, and what still runs
// then fails.
func provideDb(cfg *config.Configuration, closer CloseRegistrator) (db.Provider, db.OrgsDb, db.OrgsReadonlyDb, db.CaDb, db.CaReadonlyDb, error) {
	d, err := db.New(
		cfg.SQL.DataSource,
		cfg.SQL.MigrationsDir,
		cfg.SQL.ForceVersion,
		cfg.SQL.MigrateVersion,
		flake.DefaultIDGenerator)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if closer != nil {
		closer.OnClose(d)
	}
	return d, d, d, d, d, nil
}

func provideClientFactory(cfg *config.Configuration) (client.Factory, error) {
	var ops []client.Option
	// if cfg.Client.EnableCNA {
	// 	ci := awsprov.NewCallerIdentity(awsFactory, 5*time.Minute, nil)
	// 	ops = append(ops, client.WithCallerIdentity(ci))
	// }
	f, err := client.NewFactory(cfg.Clients, ops...)
	if err != nil {
		return nil, errors.WithMessage(err, "invalid clients configuration")
	}
	return f, nil
}

func provideOAuth2Clients(cfg *config.Configuration) (*oauth2client.Provider, error) {
	ocfg, err := config.LoadOAuth2Clients(cfg.Auth.OAuth2Clients)
	if err != nil {
		return nil, err
	}
	return oauth2client.NewProvider(ocfg)
}

// provideAuthorizer gives the whole app one role checker over the cache of
// the deployment, so a service that invalidates the grants of a user clears
// the cache the authz interceptor of every instance reads: with Redis, the
// signing pod sees a membership the web pod changed.
func provideAuthorizer(trustycaDb db.OrgsDb, c cache.Provider) authctx.Authorizer {
	return authctx.NewAuthorizer(trustycaDb, c)
}

func provideDp() (dataprotection.Provider, error) {
	seed := os.Getenv("TRUSTYCA_DP_SEED")
	if seed == "" {
		logger.KV(xlog.ERROR, "err", "TRUSTYCA_DP_SEED not defined")
		return nil, errors.Errorf("TRUSTYCA_DP_SEED not defined")
	}
	p, err := dataprotection.NewSymmetric([]byte(seed))
	if err != nil {
		return nil, err
	}
	return p, nil
}

// provideCache returns the cache of the deployment: Redis, which its instances
// share, or the memory of a process that runs alone. A Redis must not evict
// keys (maxmemory-policy noeviction): the accepted DPoP proofs are in it, and
// one that is evicted can be replayed.
func provideCache(cfg *config.Configuration, closer CloseRegistrator) (p cache.Provider, err error) {
	// the root should be the same for all services
	rootKey := "/trustyca"
	switch cfg.Cache.Provider {
	case "redis":
		if cfg.Cache.Redis == nil ||
			cfg.Cache.Redis.Server == "" {
			return nil, errors.New("invalid redis config")
		}
		p, err = cache.NewRedisProvider(*cfg.Cache.Redis, rootKey)
		if err != nil {
			return
		}
	case "memory", "default", "":
		p = cache.NewMemoryProvider(rootKey)
		if closer != nil {
			p = newCleanedCache(p, memoryCleanInterval)
		}
	}
	if p == nil {
		return nil, errors.Errorf("unsupported cache provider: %s", cfg.Cache.Provider)
	}
	if closer != nil {
		closer.OnClose(p)
	}
	return
}

// devKMSMarker is in the name of the token configurations of the KMS
// emulators of the local stack, which take any credentials
const devKMSMarker = "aws-dev-kms"

// softwareProviderDescription describes the software provider to the admins
// of an org
const softwareProviderDescription = "Software keys, stored wrapped in the database: for development only"

// setDevKMSEnv gives the AWS SDK the credentials the KMS emulators of the
// local stack ignore, when a token configuration is one of theirs and the
// environment has none
func setDevKMSEnv(location string) {
	if strings.Contains(location, devKMSMarker) && os.Getenv("AWS_ACCESS_KEY_ID") == "" {
		os.Setenv("AWS_ACCESS_KEY_ID", "notusedbyemulator")
		os.Setenv("AWS_SECRET_ACCESS_KEY", "notusedbyemulator")
		os.Setenv("AWS_DEFAULT_REGION", "us-west-2")
	}
}

// registerPKCS11 registers the PKCS#11 loader for the manufacturers; one
// that is registered already is kept
func registerPKCS11(manufacturers []string) {
	for _, m := range manufacturers {
		_ = cryptoprov.Register(m, crypto11.LoadProvider)
	}
}

// provideCrypto returns the crypto providers of the service itself
// (crypto_provider), or nil when the configuration names none. The keys of
// the issuers are in the key providers of the authorities, which provideCA
// loads.
func provideCrypto(cfg *config.Configuration) (*cryptoprov.Crypto, error) {
	logger.KV(xlog.TRACE,
		"default", cfg.CryptoProv.Default,
		"providers", cfg.CryptoProv.Providers)

	registerPKCS11(cfg.CryptoProv.PKCS11Manufacturers)
	if cfg.CryptoProv.Default == "" {
		if len(cfg.CryptoProv.Providers) > 0 {
			return nil, errors.New("crypto_provider.default is required with crypto_provider.providers")
		}
		return nil, nil
	}
	setDevKMSEnv(cfg.CryptoProv.Default)
	for _, location := range cfg.CryptoProv.Providers {
		setDevKMSEnv(location)
	}

	crypto, err := cryptoprov.Load(cfg.CryptoProv.Default, cfg.CryptoProv.Providers)
	if err != nil {
		return nil, err
	}
	return crypto, nil
}

// loadKeyProviders loads the key providers of the authorities
// (ca.key_providers) in the order of the configuration, and adds the
// software provider last when ca.allow_software_keys allows keys that no
// provider holds. A provider that does not load fails the start: an issuer
// whose key is there would fail at its first request instead.
func loadKeyProviders(cfg *config.Configuration) ([]*ca.KeyProvider, error) {
	registerPKCS11(cfg.CA.PKCS11Manufacturers)
	providers := make([]*ca.KeyProvider, 0, len(cfg.CA.KeyProviders)+1)
	for _, kc := range cfg.CA.KeyProviders {
		if kc.Config == "" {
			return nil, errors.Errorf("ca.key_providers: %s has no config", kc.Name)
		}
		setDevKMSEnv(kc.Config)
		prov, err := cryptoprov.LoadProvider(kc.Config)
		if err != nil {
			return nil, errors.WithMessagef(err, "ca.key_providers: unable to load %s", kc.Name)
		}
		kp, err := ca.NewKeyProvider(kc.Name, kc.Description, prov, kc.Types, kc.Orgs)
		if err != nil {
			return nil, errors.WithMessage(err, "ca.key_providers")
		}
		providers = append(providers, kp)
		logger.KV(xlog.NOTICE,
			"status", "key_provider_loaded",
			"key_provider", kp.Name,
			"kind", kp.Kind().String(),
			"types", kc.Types,
			"orgs", len(kp.Orgs))
	}
	if cfg.CA.AllowSoftwareKeys {
		kp, err := ca.NewKeyProvider(ca.SoftwareKeyProvider, softwareProviderDescription, inmemcrypto.NewProvider(), nil, nil)
		if err != nil {
			return nil, err
		}
		providers = append(providers, kp)
	}
	return providers, nil
}

// retireGrace is how much longer than a request a replaced key provider of an
// org still works
const retireGrace = time.Minute

// retireDelay returns how long a replaced key provider of an org still works:
// longer than the longest request of the listeners (`timeouts.handler`),
// which can hold an issuer built with it. Zero, the default of the ca
// package, when no listener sets a limit.
func retireDelay(cfg *config.Configuration) time.Duration {
	var longest time.Duration
	for _, srv := range cfg.HTTPServers {
		if srv != nil {
			longest = max(longest, srv.Timeouts.Handler)
		}
	}
	if longest <= 0 {
		return 0
	}
	return longest + retireGrace
}

// provideCA gives the CA service its issuer registry over the CA tables,
// the key providers of the authorities, the data protection provider, the
// profile catalog of `ca.profile_catalog` (a template that does not
// validate fails the start) and the public addresses of the issuers of
// `ca.issuer_urls`. It registers nothing: a deployment starts with
// no issuer, trust anchor or profile, and the orgs make theirs. Only what
// needs the registry builds it (the
// backend service, the crl_renewal and key_provider_check tasks), so a
// process without them loads no key provider of the authorities.
func provideCA(cfg *config.Configuration, dp dataprotection.Provider, caDb db.CaDb) (*ca.Registry, error) {
	if cfg.CA.AllowSoftwareKeys && cfg.Service.Environment == config.EnvironmentProd {
		return nil, errors.New("ca.allow_software_keys is not allowed in the prod environment: issuer keys must live in a crypto provider")
	}
	orgProviders := &cfg.CA.OrgKeyProviders
	if orgProviders.AWSEndpoint != "" && cfg.Service.Environment == config.EnvironmentProd {
		return nil, errors.New("ca.org_key_providers.aws_endpoint is not allowed in the prod environment: it is the address of an emulator")
	}
	providers, err := loadKeyProviders(cfg)
	if err != nil {
		return nil, err
	}
	keys, err := ca.NewKeys(providers, dp)
	if err != nil {
		return nil, errors.WithMessage(err, "ca.key_providers")
	}
	if !cfg.CA.AllowSoftwareKeys {
		keys.DisableSoftwareKeys()
	}
	// an instance that takes no new provider of an org still signs with the
	// issuers that have their key in one
	if orgProviders.Enabled || (dp != nil && caDb != nil) {
		own, err := ca.NewOrgKeyProviders(caDb, dp, ca.OrgKeyProvidersConfig{
			Enabled:      orgProviders.Enabled,
			AWSPrincipal: orgProviders.AWSPrincipal,
			AWSEndpoint:  orgProviders.AWSEndpoint,
			TTL:          cfg.CA.IssuerCacheTTL,
			RetireDelay:  retireDelay(cfg),
		})
		if err != nil {
			return nil, errors.WithMessage(err, "ca.org_key_providers")
		}
		keys.SetOrgProviders(own)
		logger.KV(xlog.NOTICE,
			"status", "org_key_providers",
			"enabled", orgProviders.Enabled,
			"aws_principal", orgProviders.AWSPrincipal)
	}
	var catalog *ca.Catalog
	if dir := cfg.CA.ProfileCatalog; dir != "" {
		catalog, err = ca.LoadCatalog(dir)
		if err != nil {
			return nil, errors.WithMessagef(err, "ca.profile_catalog: %s", dir)
		}
		logger.KV(xlog.NOTICE,
			"status", "profile_catalog_loaded",
			"templates", catalog.Len())
	}
	urls, err := issuerURLs(&cfg.CA.IssuerURLs)
	if err != nil {
		return nil, err
	}
	registry := ca.NewRegistry(caDb, keys, ca.Options{
		TTL:        cfg.CA.IssuerCacheTTL,
		Size:       cfg.CA.IssuerCacheSize,
		Catalog:    catalog,
		IssuerURLs: urls,
	})
	return registry, nil
}

// issuerURLs returns the public addresses of the issuers of
// `ca.issuer_urls`: the URL templates the settings of an issuer may name
// and the ones the server offers. A template that is no public address
// fails the start: the certificates would carry it.
func issuerURLs(cfg *config.IssuerURLs) (*ca.IssuerURLs, error) {
	urls, err := ca.NewIssuerURLs(ca.IssuerURLsConfig{
		AIA:  urlTemplates(&cfg.AIA),
		OCSP: urlTemplates(&cfg.OCSP),
		CRL:  urlTemplates(&cfg.CRL),
	})
	if err != nil {
		return nil, errors.WithMessage(err, "ca.issuer_urls")
	}
	desc := urls.Pb()
	logger.KV(xlog.NOTICE,
		"status", "issuer_urls_loaded",
		"aia", desc.AiaURL.Mode.String(),
		"ocsp", desc.OcspURL.Mode.String(),
		"crl", desc.CrlURL.Mode.String())
	return urls, nil
}

// urlTemplates returns the templates of one address of the configuration
func urlTemplates(cfg *config.URLTemplates) ca.URLTemplates {
	return ca.URLTemplates{
		Default: cfg.Default,
		Allowed: cfg.Allowed,
	}
}
