package appcontainer

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/porto/pkg/revocation"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/porto/pkg/tlsconfig"
	"github.com/effective-security/trustyca/api/client"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xdb/pkg/flake"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/accesstoken"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/redis/go-redis/v9"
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
// service itself (crypto_provider); nil when the configuration has none. It
// registers the providers it loads with the closer, when it is given one.
type ProvideCryptoFn func(cfg *config.Configuration, closer CloseRegistrator) (*cryptoprov.Crypto, error)

// ProvideCAFn defines the provider of the CA issuer registry, with the key
// providers of the authorities (ca.key_providers). It registers the key
// providers it loads and then the registry with the closer, when it is given
// one, so that the registry is closed first.
type ProvideCAFn func(cfg *config.Configuration, dp dataprotection.Provider, caDb db.CaDb, closer CloseRegistrator) (*ca.Registry, error)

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

// CreateContainerWithDependencies returns an instance of Container. It has the
// ParserFailure of the container beside what the constructors return.
func (f *ContainerFactory) CreateContainerWithDependencies() (*dig.Container, error) {
	container := dig.New()

	failure := new(ParserFailure)
	constructors := f.constructors()
	ofParser := parserConstructors(constructors)
	for idx, c := range constructors {
		var opts []dig.ProvideOption
		if ofParser[idx] {
			opts = append(opts, dig.WithProviderCallback(failure.record(idx)))
		}
		err := container.Provide(c, opts...)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to provide constructor %d: %T", idx, c)
		}
	}
	err := container.Provide(func() *ParserFailure { return failure })
	if err != nil {
		return nil, errors.Wrap(err, "failed to provide the record of the token parser")
	}

	return container, nil
}

// ParserFailure keeps why the container did not build the token parser when it
// was last asked for it: the error of the constructor of the parser, or of the
// constructor of what the parser takes, if that one failed. It is a record: it
// changes nothing of what the container calls, and reading it calls nothing.
//
// gserver.Start logs this error and goes on without a parser, and the container
// calls a constructor that failed again when its types are asked for again. So
// who wants the error reads it here: asking for the parser again could load a
// crypto provider again, and give another error, or none.
type ParserFailure struct {
	lock sync.Mutex
	// by is the index of the constructor that returned err
	by  int
	err error
}

// Err returns the last error, or nothing when the constructor that returned it
// succeeded later, or when none failed
func (p *ParserFailure) Err() error {
	p.lock.Lock()
	defer p.lock.Unlock()
	return p.err
}

// record returns what the container calls after each call of the constructor
// with the index
func (p *ParserFailure) record(idx int) dig.Callback {
	return func(call dig.CallbackInfo) {
		p.lock.Lock()
		defer p.lock.Unlock()
		switch {
		case call.Error != nil:
			p.by, p.err = idx, call.Error
		case p.by == idx:
			p.err = nil
		}
	}
}

// parserConstructors tells for each of the constructors whether the container
// calls it to build the token parser: the one that returns the parser, and the
// ones that return what such a constructor takes
func parserConstructors(constructors []any) []bool {
	needed := map[reflect.Type]bool{
		reflect.TypeFor[jwt.Parser](): true,
	}
	called := make([]bool, len(constructors))
	for more := true; more; {
		more = false
		for i, c := range constructors {
			typ := reflect.TypeOf(c)
			if called[i] || !returnsAny(typ, needed) {
				continue
			}
			called[i], more = true, true
			for in := range typ.Ins() {
				needed[in] = true
			}
		}
	}
	return called
}

// returnsAny reports whether a function returns one of the types
func returnsAny(fn reflect.Type, types map[reflect.Type]bool) bool {
	for out := range fn.Outs() {
		if types[out] {
			return true
		}
	}
	return false
}

func provideDiscovery() (discovery.Discovery, error) {
	return discovery.New(), nil
}

// loadTokenProvider loads the token provider of `auth.jwt_provider`, or none
// when the configuration names no file. The crypto providers of the service
// (crypto_provider) hold the signing key when the file names one by its URI;
// they are nil when none is configured. provideJwt builds the parser and the
// signer over the provider, and a dry run, which does not build them, runs it
// alone with crypto providers that are described and not loaded (DryRun): the
// error is errNotAsked then, when everything passed but the key itself, which
// is in one of them.
//
// The file is loaded by loadTokenFile and the provider is built by xpki
// (jwt.NewProvider). Between the two, the entries of `keys` are checked when
// the file has no `private_key`, which is when xpki reads them
// (checkTokenKeys), and the provider takes the seeds that were checked: each
// replaces the seed of its entry in the configuration given to xpki, which
// reads no source again, since a checked seed names none.
//
// An error names the file and has no value of it: the file holds the seeds
// or the private key of the tokens, and the errors of the loader and of the
// key parsers quote the values they refuse (tokenFileError,
// tokenProviderError). The name of the file is checked first: a value that
// cannot be a path is refused before it is read (config.CheckPath), and the
// error of a file that cannot be read has the setting and not its value.
func loadTokenProvider(cfg *config.Configuration, crypto *cryptoprov.Crypto) (jwt.Provider, error) {
	file := cfg.Auth.JWT
	if file == "" {
		return nil, nil
	}
	err := config.CheckPath(settingTokenProvider, file)
	if err != nil {
		return nil, err
	}
	pcfg, err := loadTokenFile(file)
	if err != nil {
		return nil, err
	}
	withKeys := pcfg.PrivateKey == ""
	if withKeys {
		var seeds []string
		seeds, err = checkTokenKeys(file, pcfg.KeyID, pcfg.Keys)
		if err != nil {
			return nil, err
		}
		for i, seed := range seeds {
			pcfg.Keys[i].Seed = seed
		}
	}
	provider, err := jwt.NewProvider(context.Background(), pcfg, crypto)
	if err != nil {
		return nil, tokenProviderError(file, withKeys, err)
	}
	return provider, nil
}

// loadTokenFile loads the file of a token provider as jwt.LoadProviderConfig
// does, and returns the same (TestLoadTokenFile). That one opens the file, and
// each file that a value of it names (`file://`), without a check, so a start
// or a dry run could wait for a pipe and never end, or read a device as long as
// there is memory. Here the file is read once by readTokenFile and what was
// read is decoded (decodeTokenConfig), so no library opens it by its name,
// and the files of the values are read by readTokenFile too (tokenValues).
func loadTokenFile(file string) (*jwt.ProviderConfig, error) {
	content, err := readTokenFile(config.PathSetting{
		Name: settingTokenProvider,
		Path: file,
	})
	if err != nil {
		return nil, err
	}
	pcfg := new(jwt.ProviderConfig)
	err = decodeTokenConfig(file, content, pcfg)
	if err == nil {
		err = tokenValues().ExpandAll(pcfg)
	}
	if err != nil {
		return nil, tokenFileError(file, err)
	}
	if pcfg.PrivateKey == "" {
		if pcfg.KeyID == "" {
			return nil, errors.Errorf(xpkiMissingKid, file)
		}
		if len(pcfg.Keys) == 0 {
			return nil, errors.Errorf(xpkiMissingKeys, file)
		}
	}
	return pcfg, nil
}

// tokenValues returns what resolves the values of the file of a token
// provider: as the functions of configloader do, but a file that a value names
// is a regular one of maxTokenFile bytes at most. Its error is not returned to
// the operator as it is (tokenFileError, tokenKeySeed).
func tokenValues() *configloader.Expander {
	return &configloader.Expander{
		SecretProvider: configloader.SecretProviderInstance,
		ReadFile: func(name string) ([]byte, error) {
			return readTokenFile(config.PathSetting{
				Name: settingTokenProvider,
				Path: name,
			})
		},
	}
}

// The settings that name a file or a folder, by the names of the
// configuration, for the errors that have the setting and not its value
const (
	settingTokenProvider     = "auth.jwt_provider"
	settingRedisTLSCert      = "cache.redis.client_tls.cert"
	settingRedisTLSKey       = "cache.redis.client_tls.key"
	settingRedisTLSTrustedCA = "cache.redis.client_tls.trusted_ca"
	settingProfileCatalog    = "ca.profile_catalog"
	// with the index of the key provider
	settingKeyProviderConfig = "ca.key_providers[%d].config"
	settingCryptoDefault     = "crypto_provider.default"
	// with the index of the location
	settingCryptoProvider = "crypto_provider.providers[%d]"
	settingMigrationsDir  = "sql.migrations_dir"
	// the settings that list the vendor names of PKCS#11 tokens
	settingCryptoPKCS11      = "crypto_provider.pkcs11_manufacturers"
	settingKeyProviderPKCS11 = "ca.pkcs11_manufacturers"
	// with the index and the name of the key provider
	settingKeyProviderTypes = "ca.key_providers[%d]: %s: `types` is now `authority_types`: rename it, else the provider would take the keys of every authority type"
	settingDataSource       = "sql.data_source"
	// with the name of the parameter of the address
	settingDataSourceFile = settingDataSource + ": %s"
	// with the index of the client
	settingClientTLS = "clients[%d].client_tls."
)

// What the file of a token provider is refused for, with the file
const (
	tokenFileInvalid = "auth.jwt_provider: %s: cannot be loaded: its content is not valid"
	// with the line of the document that its decoder refuses
	tokenFileInvalidLine = tokenFileInvalid + " (line %s)"
	// when the decoder gives no line: the document, or what a value names
	tokenFileUnresolved = tokenFileInvalid + ", or a variable, a file or a secret that a value of it names cannot be read"
	tokenKidNoKey       = "auth.jwt_provider: %s: kid names no entry of keys"
	tokenPrivateKey     = "auth.jwt_provider: %s: private_key cannot be loaded"
	tokenProviderFailed = "auth.jwt_provider: %s: the provider cannot be built"
)

// The errors of xpki that have no value of the file of a token provider:
// the ones of jwt.LoadProviderConfig, with the file, which loadTokenFile
// returns, and the ones of jwt.NewProvider
const (
	xpkiMissingKid  = "missing kid: %q"
	xpkiMissingKeys = "missing keys: %q"
	xpkiNoIssuer    = "issuer not configured"
	xpkiNoCrypto    = "Crypto provider not provided to load private key"
)

// yamlErrorLine takes the line of the document from the error of its YAML
// decoder: the digits only, since the rest of the text can quote a value
var yamlErrorLine = regexp.MustCompile("^yaml: (?:unmarshal errors:\n  )?line ([0-9]+): ")

// The extensions of the files that are read as JSON and as TOML; any other one
// is read as YAML
const (
	extJSON = ".json"
	extTOML = ".toml"
)

// tokenFileError returns the error of a file of a token provider that
// configloader did not load, without a value of the file. The loader expands
// the values and its errors quote them: the value with a variable it cannot
// expand, the name of what a value names, the text that a decoder refuses.
//
// Kept is the error of the operating system for the file itself, which is
// the cause (os.ErrNotExist). It is returned with the setting and without the
// path: the path of a file that was not read is the value of the setting as it
// is, and a seed written where the name of the file belongs is one line that
// passes for a path. Any other error is answered by a fixed text, with the
// line of the document when its YAML decoder gives one.
func tokenFileError(file string, err error) error {
	var perr *fs.PathError
	if errors.As(err, &perr) && perr.Path == file {
		return config.UnreadPathError([]config.PathSetting{
			{
				Name: settingTokenProvider,
				Path: file,
			},
		}, err)
	}
	line := refusedLine(file, err)
	if line != "" {
		return errors.Errorf(tokenFileInvalidLine, file, line)
	}
	return errors.Errorf(tokenFileUnresolved, file)
}

// refusedLine returns the line of the file that its YAML decoder refuses, or
// nothing when the error gives none, and for a TOML file: xpki gives the
// decoder a document that it made from the file, which has other lines
func refusedLine(file string, err error) string {
	if strings.EqualFold(filepath.Ext(file), extTOML) {
		return ""
	}
	match := yamlErrorLine.FindStringSubmatch(errors.UnwrapAll(err).Error())
	if match == nil {
		return ""
	}
	return match[1]
}

// tokenProviderError returns the error of a token provider that xpki did
// not build from the file, without a value of the file: the errors of xpki
// that have none are kept, and any other is answered by a fixed text. With
// a private key these are the errors of its parser and of its crypto
// provider, which quote the key or its URI. With keys, which were checked,
// xpki has no other error. The error of a provider that a dry run only
// describes is kept, for the dry run to tell it (errNotAsked).
func tokenProviderError(file string, withKeys bool, err error) error {
	if errors.Is(err, errNotAsked) {
		return errors.WithStack(errNotAsked)
	}
	switch err.Error() {
	case xpkiNoIssuer, xpkiNoCrypto:
		return err
	}
	if withKeys {
		return errors.Errorf(tokenProviderFailed, file)
	}
	return errors.Errorf(tokenPrivateKey, file)
}

// What an entry of the keys of a token provider is refused for
const (
	// tokenKeyEntry names the entry: the file and the index
	tokenKeyEntry        = "auth.jwt_provider: %s: keys[%d] %s"
	tokenKeyNoValue      = "has no value"
	tokenKeyNoID         = "has no id"
	tokenKeyNoSeed       = "has no seed"
	tokenKeySeedUnusable = "has a seed that cannot be used"
	// with the name of the source
	tokenKeySeedUnread = "has a seed that cannot be read from its "
)

// seedSources are the prefixes of a value that configloader.ResolveValue
// reads from a source, with the name of the source in an error; it returns
// any other value as it is
var seedSources = []struct {
	prefix string
	name   string
}{
	{
		prefix: configloader.FileSource,
		name:   "file",
	},
	{
		prefix: configloader.EnvSource,
		name:   "variable",
	},
	{
		prefix: configloader.SecretSource,
		name:   "secret",
	},
}

// seedSourceName returns the name of the source that a seed names, or nothing
// for a seed that names none
func seedSourceName(seed string) string {
	for _, source := range seedSources {
		if strings.HasPrefix(seed, source.prefix) {
			return source.name
		}
	}
	return ""
}

// checkTokenKeys returns the seeds of the keys of the token provider in the
// file, in the order of the entries. It refuses an entry that has no value,
// no id or no seed (a key needs a seed), and a kid that names no entry. The
// error names the file and the index of the entry, and no value of it.
func checkTokenKeys(file, kid string, keys []*jwt.Key) ([]string, error) {
	seeds := make([]string, 0, len(keys))
	for i, key := range keys {
		seed, problem := tokenKeySeed(key)
		if problem != "" {
			return nil, errors.Errorf(tokenKeyEntry, file, i, problem)
		}
		seeds = append(seeds, seed)
	}
	if !slices.ContainsFunc(keys, func(key *jwt.Key) bool {
		return key.ID == kid
	}) {
		return nil, errors.Errorf(tokenKidNoKey, file)
	}
	return seeds, nil
}

// tokenKeySeed returns the seed of an entry of the keys of a token
// provider, or what the entry is refused for.
//
// The seed is the one of the loaded configuration, or what its source gives
// when it names one: the source is read once, here, as the function that xpki
// calls for a seed as it builds the provider reads it
// (configloader.ResolveValue), but with the check of a file (tokenValues).
// The error of a source is not returned, since it has the text that names
// the source, which is the value of the seed: the entry is refused with the
// name of the kind of its source.
//
// xpki calls the function again for the seed it is given, and that call
// must read nothing, or the provider would have another seed than the
// checked one: the function reads a source only for a value that starts
// with a prefix of seedSources, ${} in a value is not expanded, and a seed
// that still names a source after its source was read is refused.
func tokenKeySeed(key *jwt.Key) (seed string, problem string) {
	switch {
	case key == nil:
		return "", tokenKeyNoValue
	case key.ID == "":
		return "", tokenKeyNoID
	case key.Seed == "":
		return "", tokenKeyNoSeed
	}
	seed, err := tokenValues().ResolveValue(key.Seed)
	switch {
	case err != nil:
		return "", tokenKeySeedUnread + seedSourceName(key.Seed)
	case seed == "":
		return "", tokenKeyNoSeed
	case seedSourceName(seed) != "":
		return "", tokenKeySeedUnusable
	}
	return seed, ""
}

// provideJwt returns the token parser and signer. A revoked token (Auth.RevokeToken,
// the sign-out of a bearer or cookie session) is refused at once by the
// process that revoked it, and by the others once they reload the revoked
// IDs from the cache, within the snapshot TTL of porto/pkg/revocation.
func provideJwt(cfg *config.Configuration, dp dataprotection.Provider, cache cache.Provider, crypto *cryptoprov.Crypto) (jwt.Parser, jwt.Signer, error) {
	provider, err := loadTokenProvider(cfg, crypto)
	if err != nil {
		return nil, nil, err
	}
	// we encrypt Admin access token,
	// the accesstoken provider handles both, encrypted PAT and plain JWT
	at := accesstoken.New(dp, provider)
	at.SetRevocation(revocation.New(cache))
	return at, at, nil
}

// provideDb opens the DB of the process, which the closer closes. The closer
// waits for no user of the DB: its owner stops them first, and what still runs
// then fails. The settings are checked first (checkSQL), and the DB is opened
// with the address that was checked. No error has a credential of the address
// (dataSource.openError). A dry run calls it too.
func provideDb(cfg *config.Configuration, closer CloseRegistrator) (db.Provider, db.OrgsDb, db.OrgsReadonlyDb, db.CaDb, db.CaReadonlyDb, error) {
	source, err := checkSQL(cfg)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	d, err := db.New(
		source.address,
		cfg.SQL.MigrationsDir,
		cfg.SQL.ForceVersion,
		cfg.SQL.MigrateVersion,
		flake.DefaultIDGenerator)
	if err != nil {
		return nil, nil, nil, nil, nil, source.openError(err)
	}
	if closer != nil {
		closer.OnClose(d)
	}
	return d, d, d, d, d, nil
}

// clientTLSFiles returns the files of the `client_tls` of the service client
// at the index of `clients`, by the names that the client opens
// (client.Config.TLSFiles) and in the order in which it reads them; it does not
// read the other files of the section
func clientTLSFiles(index int, cfg *client.Config) []config.PathSetting {
	prefix := fmt.Sprintf(settingClientTLS, index)
	tls := cfg.TLSFiles()
	return []config.PathSetting{
		{
			Name: prefix + "trusted_ca",
			Path: tls.TrustedCAFile,
		},
		{
			Name: prefix + "cert",
			Path: tls.CertFile,
		},
		{
			Name: prefix + "key",
			Path: tls.KeyFile,
		},
	}
}

// provideClientFactory returns the factory of the service clients of
// `clients`. A client reads its files when a service dials with it, at the
// first request that needs it, so the form of their names is checked here
// (config.CheckPath), and that a file that is there is no pipe, no device and
// no longer than config.MaxFile (config.CheckFile): a file that is not there
// is the error of the dial. It is checked for every client, also for one that
// reads no file, since no service of the process dials with it or its servers
// have no TLS: an entry that is not valid is refused where it is written. A
// dry run calls it too.
func provideClientFactory(cfg *config.Configuration) (client.Factory, error) {
	for i := range cfg.Clients {
		files := clientTLSFiles(i, &cfg.Clients[i])
		err := config.CheckPaths(files)
		if err != nil {
			return nil, err
		}
		err = config.CheckFiles(files, config.MaxFile)
		if err != nil {
			return nil, err
		}
	}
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

const (
	// cacheRootKey is the root of the keys of the cache: the same for all
	// services
	cacheRootKey = "/trustyca"
	// cacheRedis is the `cache.provider` of a Redis; the others are the
	// memory of the process
	cacheRedis = "redis"
)

// redisTLSFiles returns the files of the `client_tls` of a Redis, in the
// order in which porto reads them
func redisTLSFiles(tls *tlsconfig.ClientTLS) []config.PathSetting {
	return []config.PathSetting{
		{
			Name: settingRedisTLSTrustedCA,
			Path: tls.TrustedCAFile,
		},
		{
			Name: settingRedisTLSCert,
			Path: tls.CertFile,
		},
		{
			Name: settingRedisTLSKey,
			Path: tls.KeyFile,
		},
	}
}

// checkCache checks the provider of the cache: its name, that a Redis has
// its settings, and that the files of its `client_tls` are named by what
// can be a path (config.CheckPath) and are no pipe, no device and no longer
// than config.MaxFile (config.CheckFile), before porto reads them by their
// names. provideCache
// runs it before it builds, and a dry run in the place of building a Redis
// (DryRun), so these refusals are the same in both.
func checkCache(cfg *config.Configuration) error {
	switch cfg.Cache.Provider {
	case cacheRedis:
		rcfg := cfg.Cache.Redis
		if rcfg == nil || rcfg.Server == "" {
			return errors.New("invalid redis config")
		}
		if rcfg.ClientTLS != nil {
			files := redisTLSFiles(rcfg.ClientTLS)
			err := config.CheckPaths(files)
			if err != nil {
				return err
			}
			err = config.CheckFiles(files, config.MaxFile)
			if err != nil {
				return err
			}
		}
	case "memory", "default", "":
	default:
		return errors.Errorf("unsupported cache provider: %s", cfg.Cache.Provider)
	}
	return nil
}

// The errors of go-redis for an address, by how they begin. What follows
// the first four is taken from the address.
const (
	redisErrScheme   = "redis: invalid URL scheme: "
	redisErrOption   = "redis: unexpected option: "
	redisErrDatabase = "redis: invalid database number: "
	redisErrPath     = "redis: invalid URL path: "
	redisErrUnix     = "redis: empty unix socket path"
)

var (
	// redisSchemes are the schemes of the address of a Redis
	redisSchemes = []string{"redis", "rediss", "unix"}

	// redisOptionError matches the error of go-redis for the value of an
	// option of the address: it has the name that go-redis gives the
	// option, and then the value
	redisOptionError = regexp.MustCompile(`^redis: invalid ([a-z_]+) (?:number|duration|boolean): `)

	// redisOptions are the options of the address whose value go-redis
	// checks as it parses the address (TestCheckCache tries each one): an
	// error names an option only when it is one of these. skip_verify is
	// an option of an address with TLS only (rediss).
	redisOptions = []string{
		"auth_empty_password",
		"conn_max_idle_time",
		"conn_max_lifetime",
		"conn_max_lifetime_jitter",
		"conn_max_lifetime_reap_interval",
		"context_timeout_enabled",
		"dial_timeout",
		"dialer_retries",
		"dialer_retry_timeout",
		"disable_identity",
		"idle_timeout",
		"max_active_conns",
		"max_concurrent_dials",
		"max_conn_age",
		"max_idle_conns",
		"max_retries",
		"max_retry_backoff",
		"min_idle_conns",
		"min_retry_backoff",
		"pipeline_min_idle_conns",
		"pipeline_pool_size",
		"pipeline_read_buffer_size",
		"pipeline_write_buffer_size",
		"pool_fifo",
		"pool_size",
		"pool_timeout",
		"protocol",
		"read_buffer_size",
		"read_timeout",
		"skip_verify",
		"write_buffer_size",
		"write_timeout",
	}
)

// checkRedisAddress checks the address of a Redis with the options of its
// URL, as go-redis parses it for the client. The error says what part is
// refused and has nothing of the address: an address can have a password,
// and the errors of the parsers repeat the part they refuse, which is the
// password when the address is not written as it should be. So the error
// of the parser is not returned, and not wrapped.
func checkRedisAddress(server string) error {
	_, err := redis.ParseURL(server)
	if err == nil {
		return nil
	}
	return errors.Errorf("invalid redis address: %s", redisAddressProblem(server, err.Error()))
}

// redisAddressProblem returns what to say of an address that go-redis
// refused with the text: one of the texts below, with the name of an option
// of redisOptions or a scheme of redisSchemes at most. A text that is not
// known is answered with the last one.
func redisAddressProblem(server, text string) string {
	switch {
	case strings.HasPrefix(text, redisErrScheme):
		return "the scheme is not redis, rediss or unix"
	case strings.HasPrefix(text, redisErrOption):
		return "an option of the address is not supported"
	case strings.HasPrefix(text, redisErrDatabase), strings.HasPrefix(text, redisErrPath):
		return "the database, which is the path or the option db, is not a number that is not negative"
	case text == redisErrUnix:
		return "the path of the unix socket is empty"
	}
	if match := redisOptionError.FindStringSubmatch(text); match != nil {
		if i := slices.Index(redisOptions, match[1]); i >= 0 {
			return "the value of the option " + redisOptions[i] + " is not valid"
		}
		return "the value of an option is not valid"
	}
	problem := "cache.redis.server cannot be parsed"
	scheme, _, _ := strings.Cut(server, ":")
	if i := slices.Index(redisSchemes, strings.ToLower(scheme)); i >= 0 {
		problem += " as an address of the scheme " + redisSchemes[i]
	}
	return problem
}

// checkRedis checks the settings of a Redis without building its client,
// which can dial as soon as it is built (`min_idle_conns`): the address with
// the options of its URL (checkRedisAddress), and the files of `client_tls`.
// It does not connect, so it does not tell whether the Redis is there.
//
// Only a dry run runs it (DryRun). A start leaves these checks to
// cache.NewRedisProvider of porto, which makes them as it builds the client,
// so the files are read once. They are repeated here in the order of porto,
// since porto has no function that runs them without building the client,
// and TestCheckCache compares the two: both refuse the same settings, the
// error of `client_tls` is the one of porto or, for a file that cannot be
// read, the one of redisTLSError, and the error of an address is the one of
// checkRedisAddress; provideCache returns the same two.
func checkRedis(rcfg *cache.RedisConfig) error {
	err := checkRedisAddress(rcfg.Server)
	if err != nil {
		return err
	}
	if rcfg.ClientTLS != nil {
		_, err = rcfg.ClientTLS.Config()
		if err != nil {
			return redisTLSError(rcfg.ClientTLS, errors.WithMessage(err, "client_tls"))
		}
	}
	return nil
}

// redisTLSError returns the error of the `client_tls` of a Redis for the
// error of porto. For a file that cannot be read it is the error of the
// operating system with the name of the setting and without the path: the
// path of a file that was not read is the value of the setting as it is,
// and the key is the setting of a secret. Any other error is the one of
// porto, which has at most a path that was read.
func redisTLSError(tls *tlsconfig.ClientTLS, err error) error {
	if tls == nil {
		return err
	}
	return config.UnreadPathError(redisTLSFiles(tls), err)
}

// provideCache returns the cache of the deployment: Redis, which its instances
// share, or the memory of a process that runs alone. A Redis must not evict
// keys (maxmemory-policy noeviction): the accepted DPoP proofs are in it, and
// one that is evicted can be replayed. The provider is checked first
// (checkCache); porto checks the settings of a Redis as it builds the client.
// When porto refuses the address, the error is the one of checkRedisAddress,
// which has nothing of the address, and the error of a file of `client_tls`
// that cannot be read is the one of redisTLSError.
func provideCache(cfg *config.Configuration, closer CloseRegistrator) (cache.Provider, error) {
	err := checkCache(cfg)
	if err != nil {
		return nil, err
	}
	var p cache.Provider
	if cfg.Cache.Provider == cacheRedis {
		p, err = cache.NewRedisProvider(*cfg.Cache.Redis, cacheRootKey)
		if err != nil {
			aerr := checkRedisAddress(cfg.Cache.Redis.Server)
			if aerr != nil {
				return nil, aerr
			}
			return nil, redisTLSError(cfg.Cache.Redis.ClientTLS, err)
		}
	} else {
		p = cache.NewMemoryProvider(cacheRootKey)
		if closer != nil {
			p = newCleanedCache(p, memoryCleanInterval)
		}
	}
	if closer != nil {
		closer.OnClose(p)
	}
	return p, nil
}

// devKMSMarker is in the name of the token configurations of the KMS
// emulators of the local stack, which take any credentials
const devKMSMarker = "aws-dev-kms"

// softwareProviderDescription describes the software provider to the admins
// of an org
const softwareProviderDescription = "Software keys, stored wrapped in the database: for development only"

// envAccessKeyID is the variable that the credentials of the AWS SDK start with
const envAccessKeyID = "AWS_ACCESS_KEY_ID"

// devKMSVariables are what the AWS SDK needs for the KMS emulators of the local
// stack, which ignore the credentials
var devKMSVariables = map[string]string{
	envAccessKeyID:          "notusedbyemulator",
	"AWS_SECRET_ACCESS_KEY": "notusedbyemulator",
	"AWS_DEFAULT_REGION":    "us-west-2",
}

// devKMSEnv is the change of the environment of the process that a constructor
// of crypto providers makes for the KMS emulators. The environment is of every
// AWS client of the process, so a constructor that fails puts it back
// (restore). Only the constructors have one: a dry run changes no environment.
type devKMSEnv struct {
	// former has the values before the change, nil for a variable that was not
	// set; it is nil when nothing was changed
	former map[string]*string
}

// set gives the environment the credentials, when a token configuration is one
// of an emulator and the environment has none
func (e *devKMSEnv) set(locations ...string) {
	ofEmulator := slices.ContainsFunc(locations, func(location string) bool {
		return strings.Contains(location, devKMSMarker)
	})
	if !ofEmulator || os.Getenv(envAccessKeyID) != "" {
		return
	}
	e.former = make(map[string]*string, len(devKMSVariables))
	for name, value := range devKMSVariables {
		former, ok := os.LookupEnv(name)
		if ok {
			e.former[name] = &former
		} else {
			e.former[name] = nil
		}
		_ = os.Setenv(name, value)
	}
}

// restore puts back what set changed
func (e *devKMSEnv) restore() {
	for name, value := range e.former {
		if value == nil {
			_ = os.Unsetenv(name)
		} else {
			_ = os.Setenv(name, *value)
		}
	}
	e.former = nil
}

// loadProvider loads the crypto provider with the loader of its manufacturer,
// the providerLoader of a start
func (e *devKMSEnv) loadProvider(location string, tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	e.set(location)
	return cryptoprov.LoadProviderFromConfig(tc)
}

// registerPKCS11 registers the PKCS#11 loader of xpki, for the process, under
// the vendor names of the setting, so that a token configuration with one of
// them as its manufacturer loads a PKCS#11 module. A name that has a loader
// keeps it. An empty name and the name of a provider that is no PKCS#11
// token (AWSKMS, GCPKMS, inmem) are refused with the setting, and then none of
// its names is registered (loader.RegisterPKCS11).
//
// The loaders are of the process: the names of one setting serve the
// providers of the other one when the start runs its constructor first. A
// dry run follows that order with a registry of its own (dryRunLoaders).
func registerPKCS11(s pkcs11Setting) error {
	err := loader.RegisterPKCS11(s.vendors...)
	if err != nil {
		return errors.WithMessage(err, s.name)
	}
	return nil
}

// cryptoFiles returns the files of the crypto providers of the service, in the
// order in which they are loaded. A location that names a provider and no file,
// such as inmem, is one of them: it has the form of a path, and nothing reads
// it.
func cryptoFiles(cfg *config.Configuration) []config.PathSetting {
	files := make([]config.PathSetting, 0, len(cfg.CryptoProv.Providers)+1)
	files = append(files, config.PathSetting{
		Name: settingCryptoDefault,
		Path: cfg.CryptoProv.Default,
	})
	for i, location := range cfg.CryptoProv.Providers {
		files = append(files, config.PathSetting{
			Name: fmt.Sprintf(settingCryptoProvider, i),
			Path: location,
		})
	}
	return files
}

// checkCrypto checks the list of the crypto providers of the service: it
// needs a default one, and each entry is the name of a file, whose form is
// checked (config.CheckPath). It loads and registers nothing.
func checkCrypto(cfg *config.Configuration) error {
	if cfg.CryptoProv.Default == "" && len(cfg.CryptoProv.Providers) > 0 {
		return errors.New("crypto_provider.default is required with crypto_provider.providers")
	}
	return config.CheckPaths(cryptoFiles(cfg))
}

// loadCrypto returns the crypto providers of the service itself, or nil when
// the configuration names none, with each provider as load gives it. It
// refuses what checkCrypto does, a token configuration that cannot be read
// (readTokenConfig), what load refuses, and two providers with one
// manufacturer and model (cryptoprov.Crypto.Add). provideCrypto runs it with
// devKMSEnv.loadProvider, and a dry run with describeProvider (DryRun). When it
// fails, the providers that were loaded are closed.
func loadCrypto(cfg *config.Configuration, load providerLoader) (_ *cryptoprov.Crypto, err error) {
	err = checkCrypto(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.CryptoProv.Default == "" {
		return nil, nil
	}
	var loaded []cryptoprov.Provider
	defer func() {
		if err != nil {
			closeUnused(newCryptoProviders(settingCrypto, loaded, closeTimeout(cfg)))
		}
	}()
	var crypto *cryptoprov.Crypto
	// the default one is the first
	for _, file := range cryptoFiles(cfg) {
		tc, err := readTokenConfig(file.Name, file.Path)
		if err != nil {
			return nil, err
		}
		prov, err := load(file.Path, tc)
		if err != nil {
			return nil, errors.WithMessage(err, file.Name)
		}
		loaded = append(loaded, prov)
		if crypto == nil {
			crypto, err = cryptoprov.New(prov, nil)
		} else {
			err = crypto.Add(prov)
		}
		if err != nil {
			return nil, errors.WithMessagef(err, addProviderFailed, file.Name)
		}
	}
	return crypto, nil
}

// provideCrypto returns the crypto providers of the service itself
// (crypto_provider), or nil when the configuration names none. The keys of
// the issuers are in the key providers of the authorities, which provideCA
// loads. It registers the PKCS#11 loader of the vendor names of
// `crypto_provider.pkcs11_manufacturers` with xpki, for the process, whether
// the configuration names a provider or not, and fails for a name that is no
// vendor of a token (registerPKCS11).
//
// The container loads the providers, so it closes them: they are registered
// with the closer, which closes them after what was built with them (the
// token signer of provideJwt, which has nothing to close itself). Without a
// closer the caller closes the providers of the result.
func provideCrypto(cfg *config.Configuration, closer CloseRegistrator) (_ *cryptoprov.Crypto, err error) {
	// the lists are checked before the environment is changed
	err = registerPKCS11(cryptoPKCS11(cfg))
	if err != nil {
		return nil, err
	}
	err = checkCrypto(cfg)
	if err != nil {
		return nil, err
	}
	env := new(devKMSEnv)
	defer func() {
		if err != nil {
			env.restore()
		}
	}()
	// for every provider before the first one is loaded
	env.set(cfg.CryptoProv.Default)
	env.set(cfg.CryptoProv.Providers...)
	crypto, err := loadCrypto(cfg, env.loadProvider)
	if err != nil {
		return nil, err
	}
	if crypto == nil {
		return nil, nil
	}
	// after the load: a value that names no file can be the content of one
	logger.KV(xlog.TRACE,
		"default", cfg.CryptoProv.Default,
		"providers", cfg.CryptoProv.Providers)
	if closer != nil {
		closer.OnClose(newCryptoProviders(settingCrypto, crypto.Providers(), closeTimeout(cfg)))
	}
	return crypto, nil
}

// constructors returns the constructors of the container. None takes a
// parameter object (dig.In), and one that takes a type that a dry run does
// not build has a stand-in itself (DryRun): TestDryRun checks both.
func (f *ContainerFactory) constructors() []any {
	return []any{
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
}

// StandIn is what a dry run of the app does in the place of building some
// types of the container, whose constructor connects or loads a crypto
// provider when it is called.
type StandIn struct {
	// Types are the types that the dry run does not ask the container for:
	// the results of one constructor
	Types []reflect.Type
	// Check is a function with the parameters of the constructor of the
	// types (TestDryRun compares the parameters; the checks of the two
	// agree because both call one function), which returns an error or
	// nothing.
	// The dry run calls it once, where the start would call the
	// constructor, with what the container builds for its parameters, and
	// with the zero value for a parameter whose type has a StandIn itself,
	// after the Check of that one. So what the constructor takes is still
	// built or checked, in the order of the start. Check runs what the
	// constructor checks before it builds, when that is a function of its
	// own, and must not use a parameter that can be a zero value.
	Check any
}

// DryRun returns the stand-ins of a dry run under the configuration, for the
// constructors of NewContainerFactory:
//
//   - the crypto providers of the service, always: their constructor
//     registers the PKCS#11 loaders of the process, and under
//     `crypto_provider.default` it loads a client of a KMS or a PKCS#11
//     module, which needs the credentials, and can need the network, of an
//     instance that runs. What needs no provider is checked (loadCrypto): the
//     list of the providers, their token configuration files, and that no two
//     have one manufacturer and model;
//   - the token parser and signer, always, since they take the crypto
//     providers: the file of `auth.jwt_provider` is loaded and checked
//     (loadTokenProvider), but for the key itself when it is in one of the
//     crypto providers: that the URI of the key names one is checked, and the
//     provider is not asked for the key;
//   - the cache and the authorizer over it, under `cache.provider: redis`:
//     the client of a Redis can dial when it is built. Its settings are
//     checked (checkCache, checkRedis);
//   - the issuer registry of the CA, always: it loads the key providers of
//     `ca.key_providers`. What it checks before it loads them is checked
//     (checkCA), and of the key providers what needs none loaded (loadKeys):
//     their token configuration files, names, authority types and orgs, and
//     that no two are the same. Its caches start goroutines, which the closer
//     stops, as it stops the cleaning of the memory cache.
//
// The functions named here are the ones that the constructors run. Where one
// loads a crypto provider, it is given the function that does so
// (providerLoader), and the one of a dry run describes the provider by its
// token configuration instead (describeProvider), after it checked that a
// start has a loader for its manufacturer at that moment (dryRunLoaders): a
// provider of the build, or a PKCS#11 token whose vendor a
// `pkcs11_manufacturers` lists that the start has registered by then. The
// names of these lists are checked as a start checks them (registerPKCS11),
// and registered with nothing of the process. What the loader of a provider
// refuses is not checked: the settings of a KMS or of a PKCS#11 module, a
// missing credential.
//
// The other constructors are called as in a start. Of them only the one of
// the DB connects; the memory cache starts its cleaning, which the closer
// stops. The stand-ins take the place of the types whatever constructor the
// factory was given for them (With*Provider). A stand-in registers nothing
// with the closer: a dry run builds no crypto provider and no registry, so
// it has none to close.
func DryRun(cfg *config.Configuration) []StandIn {
	// the crypto providers of the service, described: the check of the token
	// provider runs after the one that sets them
	var described *cryptoprov.Crypto
	// the loaders that the start has when it runs the constructor of a check
	loaders := newDryRunLoaders()
	list := []StandIn{
		{
			Types: []reflect.Type{reflect.TypeFor[*cryptoprov.Crypto]()},
			Check: func(cfg *config.Configuration, _ CloseRegistrator) error {
				describe, err := loaders.describe(cryptoPKCS11(cfg))
				if err != nil {
					return err
				}
				described, err = loadCrypto(cfg, describe)
				return err
			},
		},
		{
			Types: []reflect.Type{
				reflect.TypeFor[jwt.Parser](),
				reflect.TypeFor[jwt.Signer](),
			},
			Check: func(cfg *config.Configuration, _ dataprotection.Provider, _ cache.Provider, _ *cryptoprov.Crypto) error {
				_, err := loadTokenProvider(cfg, described)
				if errors.Is(err, errNotAsked) {
					// the key is in a provider that a start loads
					return nil
				}
				return err
			},
		},
	}
	if cfg.Cache.Provider == cacheRedis {
		list = append(list,
			StandIn{
				Types: []reflect.Type{reflect.TypeFor[cache.Provider]()},
				Check: func(cfg *config.Configuration, _ CloseRegistrator) error {
					err := checkCache(cfg)
					if err != nil {
						return err
					}
					return checkRedis(cfg.Cache.Redis)
				},
			},
			StandIn{
				Types: []reflect.Type{reflect.TypeFor[authctx.Authorizer]()},
				Check: func(db.OrgsDb, cache.Provider) {},
			},
		)
	}
	return append(list, StandIn{
		Types: []reflect.Type{reflect.TypeFor[*ca.Registry]()},
		Check: func(cfg *config.Configuration, dp dataprotection.Provider, caDb db.CaDb, _ CloseRegistrator) error {
			_, err := checkCA(cfg, dp, caDb)
			if err != nil {
				return err
			}
			describe, err := loaders.describe(keyProviderPKCS11(cfg))
			if err != nil {
				return err
			}
			_, _, err = loadKeys(cfg, dp, describe)
			return err
		},
	})
}

// loadKeyProviders loads the key providers of the authorities
// (ca.key_providers) in the order of the configuration, each crypto provider
// as load gives it, and adds the software provider last when
// ca.allow_software_keys allows keys that no provider holds. A provider that does not load fails the start: an issuer
// whose key is there would fail at its first request instead. The providers
// that were loaded before the one that fails are closed; the caller closes
// the ones of the result (keyProvidersCloser).
func loadKeyProviders(cfg *config.Configuration, load providerLoader) (_ []*ca.KeyProvider, err error) {
	providers := make([]*ca.KeyProvider, 0, len(cfg.CA.KeyProviders)+1)
	limit := closeTimeout(cfg)
	defer func() {
		if err != nil {
			closeUnused(keyProvidersCloser(providers, limit))
		}
	}()
	for i, kc := range cfg.CA.KeyProviders {
		if kc.Config == "" {
			return nil, errors.Errorf(settingKeyProviders+": %s has no config", kc.Name)
		}
		var prov cryptoprov.Provider
		tc, err := readTokenConfig(fmt.Sprintf(settingKeyProviderConfig, i), kc.Config)
		if err == nil {
			prov, err = load(kc.Config, tc)
		}
		if err != nil {
			return nil, errors.WithMessagef(err, settingKeyProviders+": unable to load %s", kc.Name)
		}
		kp, err := ca.NewKeyProvider(kc.Name, kc.Description, prov, kc.AuthorityTypes, kc.Orgs)
		if err != nil {
			// the list does not have the provider yet
			closeUnused(newCryptoProviders(settingKeyProviders, []cryptoprov.Provider{prov}, limit))
			return nil, errors.WithMessage(err, settingKeyProviders)
		}
		providers = append(providers, kp)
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

// loadKeys returns the key management over the key providers of the
// authorities, each crypto provider as load gives it, and the closer of these
// providers. It refuses what loadKeyProviders and ca.NewKeys do: a token
// configuration that cannot be read, what load refuses, a name, an authority
// type or an org that is not valid, two providers with one name, and one
// crypto provider listed twice. provideCA runs it with devKMSEnv.loadProvider,
// and a dry run with describeProvider (DryRun). When it fails, the providers
// that were loaded are closed.
func loadKeys(cfg *config.Configuration, dp dataprotection.Provider, load providerLoader) (*ca.Keys, *cryptoProviders, error) {
	providers, err := loadKeyProviders(cfg, load)
	if err != nil {
		return nil, nil, err
	}
	loaded := keyProvidersCloser(providers, closeTimeout(cfg))
	keys, err := ca.NewKeys(providers, dp)
	if err != nil {
		closeUnused(loaded)
		return nil, nil, errors.WithMessage(err, settingKeyProviders)
	}
	return keys, loaded, nil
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

// closeTimeout returns how long the closer waits for the crypto providers of
// a setting to close, and the registry for the key providers of the orgs: as
// long as the listener that waits longest for its requests in flight
// (`timeout.shutdown`), of the listeners that the process runs. A listener
// that is disabled is not one of them: in the configuration, or by an
// argument of the process, which server/app applies to the configuration
// before the container reads it (`--only-server`, a listen URL of `none`).
// A provider waits in its Close for its operations in flight, which had that
// long, or the time of the tasks, to end before the closer runs. Zero, the
// default of the ca package (ca.DefaultCloseTimeout), when no listener that
// runs sets a limit.
func closeTimeout(cfg *config.Configuration) time.Duration {
	var longest time.Duration
	for _, srv := range cfg.HTTPServers {
		if srv != nil && !srv.Disabled {
			longest = max(longest, srv.Timeout.Shutdown)
		}
	}
	return longest
}

// caSettings is what checkCA makes of the `ca` section for provideCA
type caSettings struct {
	// orgProviders are the settings of the key providers of the orgs; nil
	// when the instance has none
	orgProviders *ca.OrgKeyProvidersConfig
	// catalog is the profile catalog of `ca.profile_catalog`; nil without one
	catalog *ca.Catalog
	// urls are the public addresses of the issuers of `ca.issuer_urls`
	urls *ca.IssuerURLs
}

// isProfileFile tells whether the loader of the profile catalog reads a file
// of its folder, by its name (pbconv.LoadProfiles)
func isProfileFile(name string) bool {
	return slices.Contains(pbconv.ProfileFileExtensions, filepath.Ext(name))
}

// checkCA checks what provideCA refuses of the `ca` section before it loads a
// key provider, and builds nothing that runs: what the prod environment does
// not allow, the form of what names a folder or a file (the profile catalog
// and the configuration of each key provider: config.CheckPath), the
// settings of the key providers of the orgs, the templates of the profile
// catalog and the public addresses of the issuers. provideCA runs it first,
// and a dry run runs it alone (DryRun).
func checkCA(cfg *config.Configuration, dp dataprotection.Provider, caDb db.CaDb) (*caSettings, error) {
	if cfg.CA.AllowSoftwareKeys && cfg.Service.Environment == config.EnvironmentProd {
		return nil, errors.New("ca.allow_software_keys is not allowed in the prod environment: issuer keys must live in a crypto provider")
	}
	orgProviders := &cfg.CA.OrgKeyProviders
	if orgProviders.AWSEndpoint != "" && cfg.Service.Environment == config.EnvironmentProd {
		return nil, errors.New("ca.org_key_providers.aws_endpoint is not allowed in the prod environment: it is the address of an emulator")
	}
	// what the section names as a folder or a file is checked before it is
	// read: the key providers are loaded after these checks
	err := config.CheckPath(settingProfileCatalog, cfg.CA.ProfileCatalog)
	if err != nil {
		return nil, err
	}
	for i, kc := range cfg.CA.KeyProviders {
		if len(kc.Types) > 0 {
			// the name is not checked yet: the index says which entry
			return nil, errors.Errorf(settingKeyProviderTypes, i, kc.Name)
		}
		err = config.CheckPath(fmt.Sprintf(settingKeyProviderConfig, i), kc.Config)
		if err != nil {
			return nil, err
		}
	}
	settings := new(caSettings)
	// an instance that takes no new provider of an org still signs with the
	// issuers that have their key in one
	if orgProviders.Enabled || (dp != nil && caDb != nil) {
		settings.orgProviders = &ca.OrgKeyProvidersConfig{
			Enabled:      orgProviders.Enabled,
			AWSPrincipal: orgProviders.AWSPrincipal,
			AWSEndpoint:  orgProviders.AWSEndpoint,
			TTL:          cfg.CA.IssuerCacheTTL,
			RetireDelay:  retireDelay(cfg),
			CloseTimeout: closeTimeout(cfg),
		}
		err = settings.orgProviders.Validate()
		if err != nil {
			return nil, errors.WithMessage(err, "ca.org_key_providers")
		}
	}
	if dir := cfg.CA.ProfileCatalog; dir != "" {
		// the loader reads the profiles by their names
		err = config.CheckFolder(config.PathSetting{
			Name: settingProfileCatalog,
			Path: dir,
		}, config.MaxFile, isProfileFile)
		if err != nil {
			return nil, err
		}
		settings.catalog, err = ca.LoadCatalog(dir)
		if err != nil {
			return nil, errors.WithMessagef(err, settingProfileCatalog+": %s", dir)
		}
		logger.KV(xlog.NOTICE,
			"status", "profile_catalog_loaded",
			"templates", settings.catalog.Len())
	}
	settings.urls, err = issuerURLs(&cfg.CA.IssuerURLs)
	if err != nil {
		return nil, err
	}
	return settings, nil
}

// provideCA gives the CA service its issuer registry over the CA tables,
// the key providers of the authorities, the data protection provider, the
// profile catalog of `ca.profile_catalog` (a template that does not
// validate fails the start) and the public addresses of the issuers of
// `ca.issuer_urls`. What needs no key provider is checked first (checkCA),
// then the vendor names of the PKCS#11 tokens are registered with xpki, for
// the process (registerPKCS11).
// It registers no issuer: a deployment starts with
// no issuer, trust anchor or profile, and the orgs make theirs. Only what
// needs the registry builds it (the
// backend service, the crl_renewal and key_provider_check tasks), so a
// process without them loads no key provider of the authorities.
//
// What it builds is closed by the closer, in the order of its use: the
// registry first, which stops its caches and closes the key providers of the
// orgs that its lookups loaded (ca.Registry.Close), then the key providers
// of the authorities, which the container loaded and which neither ca.Keys
// nor the registry closes, and after them the DB, which the registry was
// built over. Without a closer the caller closes the registry and then the
// crypto providers of its Keys.KeyProviders. When the constructor fails
// after it loaded the key providers, it closes them.
func provideCA(cfg *config.Configuration, dp dataprotection.Provider, caDb db.CaDb, closer CloseRegistrator) (_ *ca.Registry, err error) {
	settings, err := checkCA(cfg, dp, caDb)
	if err != nil {
		return nil, err
	}
	err = registerPKCS11(keyProviderPKCS11(cfg))
	if err != nil {
		return nil, err
	}
	env := new(devKMSEnv)
	defer func() {
		if err != nil {
			env.restore()
		}
	}()
	keys, loaded, err := loadKeys(cfg, dp, env.loadProvider)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			closeUnused(loaded)
		}
	}()
	loadedKeys := keys.KeyProviders()
	for i, kc := range cfg.CA.KeyProviders {
		kp := loadedKeys[i]
		logger.KV(xlog.NOTICE,
			"status", "key_provider_loaded",
			"key_provider", kp.Name,
			"kind", kp.Kind().String(),
			"manufacturer", kp.Manufacturer(),
			"authority_types", kc.AuthorityTypes,
			"orgs", len(kp.Orgs))
	}
	if !cfg.CA.AllowSoftwareKeys {
		keys.DisableSoftwareKeys()
	}
	if settings.orgProviders != nil {
		own, err := ca.NewOrgKeyProviders(caDb, dp, *settings.orgProviders)
		if err != nil {
			return nil, errors.WithMessage(err, "ca.org_key_providers")
		}
		keys.SetOrgProviders(own)
		logger.KV(xlog.NOTICE,
			"status", "org_key_providers",
			"enabled", settings.orgProviders.Enabled,
			"aws_principal", settings.orgProviders.AWSPrincipal)
	}
	registry := ca.NewRegistry(caDb, keys, ca.Options{
		TTL:        cfg.CA.IssuerCacheTTL,
		Size:       cfg.CA.IssuerCacheSize,
		Catalog:    settings.catalog,
		IssuerURLs: settings.urls,
	})
	if closer != nil {
		// the closer runs in the reverse order: the registry, then what its
		// issuers sign with
		closer.OnClose(loaded)
		closer.OnClose(registry)
	}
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
