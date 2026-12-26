package appcontainer

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/trustyca/api/client"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/guid"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/dig"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/proto"
)

const projFolder = "../../"

// startProfile is a profile label no new org has
const startProfile = "server"

func TestNewContainerFactory(t *testing.T) {
	output := path.Join(os.TempDir(), "tests", "trustyca", guid.MustCreate())
	_ = os.MkdirAll(output, 0777)
	defer os.Remove(output)

	tcases := []struct {
		name string
		err  string
		cfg  *config.Configuration
	}{
		{
			name: "default",
			cfg:  &config.Configuration{},
		},
	}

	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			container, err := NewContainerFactory(nil).
				WithConfigurationProvider(func() (*config.Configuration, error) {
					return tc.cfg, nil
				}).
				CreateContainerWithDependencies()
			require.NoError(t, err)

			err = container.Invoke(func(cfg *config.Configuration,
				scheduler tasks.Scheduler,
			) {
			})
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.err, err.Error())
			}
		})
	}
}

// devContainer builds the container of the dev configuration over the
// local stack. The seed the software keys in the dev DB are wrapped under
// must be the one of every process that uses that DB.
func devContainer(t *testing.T) *dig.Container {
	t.Helper()
	testutils.SetDataProtectionSeed(t)
	t.Setenv("TRUSTYCA_GITHUB_CLIENT_ID", "testclientid")
	t.Setenv("TRUSTYCA_GITHUB_CLIENT_SECRET", "testclientsecret")
	cfgPath, err := filepath.Abs(projFolder + "etc/dev/" + config.ConfigFileName)
	require.NoError(t, err)

	closer := NewCloser(4)
	t.Cleanup(func() { assert.NoError(t, closer.Close()) })
	f := NewContainerFactory(closer).
		WithConfigurationProvider(func() (*config.Configuration, error) {

			f, err := config.DefaultFactory()
			require.NoError(t, err)

			cfg := new(config.Configuration)
			_, err = f.LoadForHostName(cfgPath, "", cfg)
			require.NoError(t, err)

			return cfg, nil
		})

	container, err := f.CreateContainerWithDependencies()
	require.NoError(t, err)
	return container
}

func TestAppContainer(t *testing.T) {
	container := devContainer(t)
	err := container.Invoke(func(
		_ *config.Configuration,
		_ tasks.Scheduler,
		_ db.Provider,
		_ db.OrgsDb,
		_ cache.Provider,
		_ jwt.Parser,
		_ client.Factory,
		_ authctx.Authorizer,
		_ *oauth2client.Provider,
		registry *ca.Registry,
	) {
		// the registry is provided with no issuer: orgs register them
		require.NotNil(t, registry)
	})
	require.NoError(t, err)
}

// TestProvideDb_Closed covers the DB of a container: the closer closes it
// after what was registered later, which may use it, and closing it again is
// harmless
func TestProvideDb_Closed(t *testing.T) {
	closer := NewCloser(2)
	container, err := NewContainerFactory(closer).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return testutils.LoadConfig("UNIT_TEST")
		}).
		CreateContainerWithDependencies()
	require.NoError(t, err)
	var provider db.Provider
	require.NoError(t, container.Invoke(func(p db.Provider) { provider = p }))

	ping := func() error {
		var one int
		return provider.QueryRowContext(t.Context(), "SELECT 1").Scan(&one)
	}
	var pingOnClose error
	closer.OnClose(closerFunc(func() error {
		pingOnClose = ping()
		return nil
	}))
	require.NoError(t, ping())

	require.NoError(t, closer.Close())
	assert.NoError(t, pingOnClose, "closed before its user")
	assert.EqualError(t, ping(), "sql: database is closed")
	assert.NoError(t, provider.Close(), "closed twice")
}

// TestProvideDb_NoCloser covers a container without a closer: its caller closes
// the DB
func TestProvideDb_NoCloser(t *testing.T) {
	container, err := NewContainerFactory(nil).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return testutils.LoadConfig("UNIT_TEST")
		}).
		CreateContainerWithDependencies()
	require.NoError(t, err)
	require.NoError(t, container.Invoke(func(p db.Provider) error {
		return p.Close()
	}))
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// TestRegistry_StartsEmpty builds the registry of the dev configuration: a
// deployment starts with no issuer, and the registry registers none. It
// resolves nothing without an org, and nothing for an org that registered
// no profile: the first issuer of a deployment is the root an org registers
func TestRegistry_StartsEmpty(t *testing.T) {
	container := devContainer(t)
	var registry *ca.Registry
	var provider db.Provider
	require.NoError(t, container.Invoke(func(r *ca.Registry, p db.Provider) {
		registry, provider = r, p
	}))
	ctx := context.Background()
	assert.Equal(t, 0, registry.Len(), "no issuer is loaded when the service starts")

	_, err := registry.Resolve(ctx, &ca.ResolveRequest{Profile: startProfile})
	assert.ErrorIs(t, err, db.ErrOrgRequired, "every issuer belongs to an org")

	ownerID := provider.NextID()
	login := &model.Login{
		ID:         ownerID,
		ExternalID: ownerID.String(),
		Name:       "Start Owner",
		Email:      ownerID.String() + "@example.com",
		Provider:   pb.IDP_Github,
	}
	_, owner, err := provider.LoginUser(ctx, login)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = provider.DeleteUserByEmail(ctx, login.Email) })
	org, err := provider.RegisterOrg(ctx, &model.Org{Name: "Start Org " + ownerID.String()}, owner.ID.UInt64())
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = provider.DeleteOrg(ctx, org.ID.UInt64()) })

	_, err = registry.Resolve(ctx, &ca.ResolveRequest{OrgID: org.ID, Profile: startProfile})
	assert.ErrorIs(t, err, ca.ErrProfileNotFound, "a new org has no profile and no issuer")
	_, err = registry.FindIssuer(ctx, org.ID, xdb.ID(0), "root")
	assert.ErrorIs(t, err, ca.ErrIssuerNotFound)
	issuers, err := provider.ListIssuers(ctx, &query.ListIssuersRequest{OrgID: org.ID.UInt64(), Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, issuers.Rows)
	roots, err := provider.ListRoots(ctx, &query.ListRootsRequest{OrgID: org.ID.UInt64(), Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, roots.Rows)
	assert.Equal(t, 0, registry.Len())
}

// TestProvideCA_SoftwareKeys covers the production guard of the issuer
// keys: a prod environment refuses to start with software keys allowed
func TestProvideCA_SoftwareKeys(t *testing.T) {
	cfg := &config.Configuration{
		Service: config.Service{Environment: config.EnvironmentProd},
		CA:      config.CA{AllowSoftwareKeys: true},
	}
	_, err := provideCA(cfg, nil, nil)
	require.EqualError(t, err, "ca.allow_software_keys is not allowed in the prod environment: issuer keys must live in a crypto provider")

	// without them, the registry is built with the keys disabled
	// and no key provider
	cfg.CA.AllowSoftwareKeys = false
	registry, err := provideCA(cfg, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, registry.Keys().KeyProviders())
	_, _, err = registry.Keys().ImportKey(context.Background(), nil, "", []byte("key"), "label", nil)
	assert.ErrorIs(t, err, ca.ErrSoftwareKeysDisabled)

	// a development environment allows them, and has the software provider
	cfg.Service.Environment = "dev"
	cfg.CA.AllowSoftwareKeys = true
	registry, err = provideCA(cfg, nil, nil)
	require.NoError(t, err)
	providers := registry.Keys().KeyProviders()
	require.Len(t, providers, 1)
	assert.Equal(t, ca.SoftwareKeyProvider, providers[0].Name)
	assert.Equal(t, pb.KeyProviderKind_Software, providers[0].Kind())
	_, _, err = registry.Keys().ImportKey(context.Background(), nil, "", []byte("key"), "label", nil)
	assert.NotErrorIs(t, err, ca.ErrSoftwareKeysDisabled, "refused for another reason: %v", err)
}

// TestRetireDelay covers how long a replaced key provider of an org stays
// open: longer than the longest request of the listeners
func TestRetireDelay(t *testing.T) {
	t.Parallel()
	listener := func(handler time.Duration) *gserver.Config {
		c := &gserver.Config{}
		c.Timeouts.Handler = handler
		return c
	}
	cfg := &config.Configuration{}
	assert.Zero(t, retireDelay(cfg), "the default of the ca package")
	cfg.HTTPServers = map[string]*gserver.Config{"none": nil, "aia": listener(0)}
	assert.Zero(t, retireDelay(cfg))
	cfg.HTTPServers["wfe"] = listener(30 * time.Second)
	cfg.HTTPServers["backend"] = listener(20 * time.Minute)
	assert.Equal(t, 21*time.Minute, retireDelay(cfg))
}

// TestProvideCA_OrgKeyProviders covers the key providers of the orgs: they
// need the data protection provider, and an emulator is not for production
func TestProvideCA_OrgKeyProviders(t *testing.T) {
	cfg := &config.Configuration{
		Service: config.Service{Environment: config.EnvironmentProd},
		CA: config.CA{
			OrgKeyProviders: config.OrgKeyProviders{
				Enabled:     true,
				AWSEndpoint: "http://localhost:54551",
			},
		},
	}
	_, err := provideCA(cfg, nil, nil)
	require.EqualError(t, err, "ca.org_key_providers.aws_endpoint is not allowed in the prod environment: it is the address of an emulator")
	cfg.CA.OrgKeyProviders.AWSEndpoint = ""
	_, err = provideCA(cfg, nil, nil)
	require.ErrorContains(t, err, "ca.org_key_providers: ")

	dp, err := dataprotection.NewSymmetric([]byte("the seed of the key provider tests"))
	require.NoError(t, err)
	caDb := mocktrustycadb.NewMockCaDb(gomock.NewController(t))
	cfg.CA.OrgKeyProviders.AWSPrincipal = "*"
	_, err = provideCA(cfg, dp, caDb)
	require.ErrorContains(t, err, "invalid AWS principal")
	cfg.CA.OrgKeyProviders.AWSPrincipal = "arn:aws:iam::123456789012:role/trustyca-signer"
	registry, err := provideCA(cfg, dp, caDb)
	require.NoError(t, err)
	assert.NoError(t, registry.Keys().OrgProviders().CheckEnabled())

	// off by default: the issuers that have their key in one still load
	cfg.CA.OrgKeyProviders = config.OrgKeyProviders{}
	registry, err = provideCA(cfg, dp, caDb)
	require.NoError(t, err)
	assert.NotNil(t, registry.Keys().OrgProviders())
	assert.ErrorIs(t, registry.Keys().OrgProviders().CheckEnabled(), ca.ErrOrgKeyProvidersDisabled)
}

// TestProvideCA_ProfileCatalog covers the profile catalog of a
// configuration: the registry has its templates, and a folder that is
// missing or has a template that does not validate refuses the start
func TestProvideCA_ProfileCatalog(t *testing.T) {
	cfg := &config.Configuration{}
	registry, err := provideCA(cfg, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, 0, registry.Catalog().Len(), "a deployment without a catalog")

	dir := t.TempDir()
	cfg.CA.ProfileCatalog = dir
	_, err = provideCA(cfg, nil, nil)
	require.Error(t, err)
	assert.Equal(t, "ca.profile_catalog: "+dir+": no profile files in "+dir, err.Error())

	const profile = "description: TLS server certificate\nexpiry: 2160h\nusages:\n  - signing\n  - server auth\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "server.yaml"), []byte(profile), 0600))
	registry, err = provideCA(cfg, nil, nil)
	require.NoError(t, err)
	templates := registry.Catalog().Templates()
	require.Len(t, templates, 1)
	assert.Equal(t, "server", templates[0].Label)
	assert.Equal(t, "TLS server certificate", templates[0].Description)
	assert.Empty(t, templates[0].IssuerLabel)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte("expiry: 1h\n"), 0600))
	_, err = provideCA(cfg, nil, nil)
	require.Error(t, err)
	assert.Equal(t, "ca.profile_catalog: "+dir+": profile broken: invalid profile: no usages specified", err.Error())

	// the catalog of the dev configuration
	cfg.CA.ProfileCatalog = "../../etc/dev/profiles"
	registry, err = provideCA(cfg, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, 15, registry.Catalog().Len())
}

// TestProvideCA_IssuerURLs covers the public addresses of the issuers of a
// configuration: the registry has them as the API answers them, a
// deployment without the section configures none, and a template that is no
// public address refuses the start
func TestProvideCA_IssuerURLs(t *testing.T) {
	const (
		aiaURL = "http://aia.example.com/v1/cert/:ISSUER_ID"
		crlURL = "http://aia.example.com/v1/crl/:ISSUER_ID"
	)
	cfg := &config.Configuration{}
	registry, err := provideCA(cfg, nil, nil)
	require.NoError(t, err)
	unconfigured := &pb.IssuerURLTemplates{Mode: pb.IssuerURLMode_Unconfigured}
	assert.True(t, proto.Equal(&pb.IssuerURLs{
		AiaURL:  unconfigured,
		OcspURL: unconfigured,
		CrlURL:  unconfigured,
	}, registry.IssuerURLs().Pb()), "a deployment without the section")
	require.NoError(t, registry.IssuerURLs().Check(&pb.IssuerConfig{AiaURL: "http://anywhere.example/ca.crt"}, nil))

	cfg.CA.IssuerURLs = config.IssuerURLs{
		AIA: config.URLTemplates{
			Default: aiaURL,
			Allowed: []string{aiaURL},
		},
		CRL: config.URLTemplates{
			Default: crlURL,
		},
	}
	registry, err = provideCA(cfg, nil, nil)
	require.NoError(t, err)
	urls := registry.IssuerURLs()
	assert.True(t, proto.Equal(&pb.IssuerURLs{
		AiaURL: &pb.IssuerURLTemplates{
			Mode:    pb.IssuerURLMode_Restricted,
			Default: aiaURL,
			Allowed: []string{aiaURL},
		},
		OcspURL: unconfigured,
		CrlURL: &pb.IssuerURLTemplates{
			Mode:    pb.IssuerURLMode_Suggested,
			Default: crlURL,
		},
	}, urls.Pb()), "%v", urls.Pb())
	require.NoError(t, urls.Check(&pb.IssuerConfig{AiaURL: aiaURL, CrlURL: "http://anywhere.example/ca.crl"}, nil))
	err = urls.Check(&pb.IssuerConfig{AiaURL: "http://anywhere.example/ca.crt"}, nil)
	assert.ErrorIs(t, err, ca.ErrURLNotAllowed)

	cfg.CA.IssuerURLs.AIA.Default = crlURL
	_, err = provideCA(cfg, nil, nil)
	require.EqualError(t, err, "ca.issuer_urls: AiaURL: default is not one of the allowed URL templates: "+crlURL)
	cfg.CA.IssuerURLs.AIA.Default = ""
	cfg.CA.IssuerURLs.OCSP.Allowed = []string{"aia.example.com/v1/ocsp"}
	_, err = provideCA(cfg, nil, nil)
	require.EqualError(t, err, "ca.issuer_urls: OcspURL: allowed: URL template is not an http or https URL: aia.example.com/v1/ocsp")

	// the addresses of the dev configuration are the routes of its aia
	// listener, offered and not enforced
	dev, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	urls, err = issuerURLs(&dev.CA.IssuerURLs)
	require.NoError(t, err)
	desc := urls.Pb()
	assert.Equal(t, pb.IssuerURLMode_Suggested, desc.AiaURL.Mode)
	assert.Equal(t, "http://localhost:8888/v1/cert/:ISSUER_ID", desc.AiaURL.Default)
	assert.Equal(t, "http://localhost:8888/v1/ocspi/:ISSUER_ID", desc.OcspURL.Default)
	assert.Equal(t, "http://localhost:8888/v1/crl/:ISSUER_ID", desc.CrlURL.Default)
}

// TestProvideOAuth2Clients covers a client whose emails and domains are written
// with capitals and white space: it serves the addresses of a login, which are
// in lower case
func TestProvideOAuth2Clients(t *testing.T) {
	file := filepath.Join(t.TempDir(), "oauth2_clients.yaml")
	cfg := &config.Configuration{
		Auth: config.Auth{
			OAuth2Clients: file,
		},
	}
	load := func(clients string) (*oauth2client.Provider, error) {
		require.NoError(t, os.WriteFile(file, []byte(clients), 0600))
		return provideOAuth2Clients(cfg)
	}

	provider, err := load(`
clients:
  - provider_id: google
    client_id: MixedCaseID
    domains: [Example.com, lower.example.com]
  - provider_id: github
    emails: [Alice@Example.com, " bob@example.com "]
`)
	require.NoError(t, err)
	for email, exp := range map[string]string{
		"user@example.com":       "google",
		"user@lower.example.com": "google",
		"alice@example.com":      "github",
		"bob@example.com":        "github",
	} {
		cl := provider.ClientForEmail(email)
		if assert.NotNil(t, cl, email) {
			assert.Equal(t, exp, cl.Config().ProviderID, email)
		}
	}
	assert.Nil(t, provider.ClientForEmail("user@other.example.com"))
	assert.Equal(t, "MixedCaseID", provider.ClientForProvider("google").Config().ClientID)

	// two clients for one domain, however each writes it
	_, err = load(`
clients:
  - provider_id: google
    domains: [Example.com]
  - provider_id: github
    domains: [example.com]
`)
	assert.EqualError(t, err, `auth.oauth2_clients: domain "example.com" is listed by the clients "google" and "github": list it in one client`)

	_, err = load("clients: [null]")
	assert.EqualError(t, err, "auth.oauth2_clients: client 0 is empty")

	// no file configures no client
	cfg.Auth.OAuth2Clients = ""
	provider, err = provideOAuth2Clients(cfg)
	require.NoError(t, err)
	assert.Empty(t, provider.ClientNames())

	cfg.Auth.OAuth2Clients = file + ".missing"
	_, err = provideOAuth2Clients(cfg)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// kmsConfig writes the token configuration of a KMS provider that is never
// called: a provider is loaded without a connection
func kmsConfig(t *testing.T, model string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), model+".yaml")
	cfg := "---\nmanufacturer: AWSKMS\nmodel: " + model + "\nattributes: Endpoint=http://localhost:1,Region=us-west-2\n"
	require.NoError(t, os.WriteFile(file, []byte(cfg), 0600))
	return file
}

// TestLoadKeyProviders covers the key providers of the authorities of a
// configuration: their order, their limits and what refuses a start
func TestLoadKeyProviders(t *testing.T) {
	// the AWS SDK of the providers needs credentials to load
	t.Setenv("AWS_ACCESS_KEY_ID", "notused")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "notused")
	t.Setenv("AWS_DEFAULT_REGION", "us-west-2")

	org := xdb.NewID(77)
	cfg := &config.Configuration{
		CA: config.CA{
			AllowSoftwareKeys: true,
			KeyProviders: []config.KeyProvider{
				{
					Name:        "issuing",
					Description: "online tiers",
					Config:      kmsConfig(t, "issuing"),
					Types:       []string{"Issuing", "Shaken"},
				},
				{
					Name:   "root",
					Config: kmsConfig(t, "root"),
					Types:  []string{"Root", "Intermediate"},
					Orgs:   []string{org.String()},
				},
			},
		},
	}
	providers, err := loadKeyProviders(cfg)
	require.NoError(t, err)
	require.Len(t, providers, 3)
	assert.Equal(t, &pb.KeyProvider{
		Name:        "issuing",
		Description: "online tiers",
		Kind:        pb.KeyProviderKind_KMS,
		Types:       []pb.AuthorityType_Enum{pb.AuthorityType_Issuing, pb.AuthorityType_Shaken},
	}, providers[0].Pb())
	assert.Equal(t, "root", providers[1].Name)
	assert.Equal(t, []uint64{org.UInt64()}, providers[1].Orgs)
	assert.Equal(t, "root", providers[1].Provider.Model())
	// the software provider is the last choice
	assert.Equal(t, ca.SoftwareKeyProvider, providers[2].Name)
	assert.Equal(t, pb.KeyProviderKind_Software, providers[2].Kind())
	assert.Empty(t, providers[2].Types)

	registry, err := provideCA(cfg, nil, nil)
	require.NoError(t, err)
	keys := registry.Keys()
	p, err := keys.Provider(context.Background(), "", org, pb.AuthorityType_Root)
	require.NoError(t, err)
	assert.Equal(t, "root", p.Name)
	p, err = keys.Provider(context.Background(), "", xdb.NewID(78), pb.AuthorityType_Root)
	require.NoError(t, err)
	assert.Equal(t, ca.SoftwareKeyProvider, p.Name, "the provider of another org is not offered")

	// without software keys there is no software provider
	cfg.CA.AllowSoftwareKeys = false
	providers, err = loadKeyProviders(cfg)
	require.NoError(t, err)
	assert.Len(t, providers, 2)

	for _, tc := range []struct {
		name   string
		change func(c *config.CA)
		exp    string
	}{
		{
			name:   "no config",
			change: func(c *config.CA) { c.KeyProviders[0].Config = "" },
			exp:    "ca.key_providers: issuing has no config",
		},
		{
			name:   "missing file",
			change: func(c *config.CA) { c.KeyProviders[1].Config = "/nonexistent/kms.yaml" },
			exp:    "ca.key_providers: unable to load root",
		},
		{
			name:   "no name",
			change: func(c *config.CA) { c.KeyProviders[0].Name = "" },
			exp:    "ca.key_providers: key provider name is required",
		},
		{
			name:   "type",
			change: func(c *config.CA) { c.KeyProviders[0].Types = []string{"Leaf"} },
			exp:    "ca.key_providers: key provider issuing: invalid authority type: Leaf",
		},
		{
			name:   "org",
			change: func(c *config.CA) { c.KeyProviders[1].Orgs = []string{"acme"} },
			exp:    "ca.key_providers: key provider root: invalid org ID: acme",
		},
		{
			name:   "duplicate name",
			change: func(c *config.CA) { c.KeyProviders[1].Name = "issuing" },
			exp:    "ca.key_providers: duplicate key provider name: issuing",
		},
		{
			name:   "same provider twice",
			change: func(c *config.CA) { c.KeyProviders[1].Config = c.KeyProviders[0].Config },
			exp:    "ca.key_providers: key providers issuing and root are the same crypto provider: AWSKMS/issuing",
		},
		{
			name:   "software name taken",
			change: func(c *config.CA) { c.AllowSoftwareKeys = true; c.KeyProviders[0].Name = ca.SoftwareKeyProvider },
			exp:    "ca.key_providers: duplicate key provider name: inmem",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := &config.Configuration{CA: cfg.CA}
			bad.CA.KeyProviders = slices.Clone(cfg.CA.KeyProviders)
			tc.change(&bad.CA)
			_, err := provideCA(bad, nil, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.exp)
		})
	}
}

// TestProvideCrypto covers the crypto providers of the service itself: a
// configuration without them loads none, and the token provider of a seed
// needs none
func TestProvideCrypto(t *testing.T) {
	crypto, err := provideCrypto(&config.Configuration{})
	require.NoError(t, err)
	assert.Nil(t, crypto)

	_, err = provideCrypto(&config.Configuration{
		CryptoProv: config.CryptoProv{Providers: []string{"inmem"}},
	})
	assert.EqualError(t, err, "crypto_provider.default is required with crypto_provider.providers")

	crypto, err = provideCrypto(&config.Configuration{
		CryptoProv: config.CryptoProv{Default: "inmem"},
	})
	require.NoError(t, err)
	require.NotNil(t, crypto)
	assert.Equal(t, "inmem", crypto.Default().Manufacturer())

	_, err = provideCrypto(&config.Configuration{
		CryptoProv: config.CryptoProv{Default: "/nonexistent/kms.yaml"},
	})
	assert.Error(t, err)
}
