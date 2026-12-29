package appcontainer

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/porto/pkg/tlsconfig"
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
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/x/guid"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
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
	unsetDriverVariables(t)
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
	isolateDriver(t)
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
	isolateDriver(t)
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

// closing returns a closer that the end of the test closes: what a
// constructor of the test registers with it does not outlive the test
func closing(t *testing.T) *Closer {
	t.Helper()
	closer := NewCloser(2)
	t.Cleanup(func() { assert.NoError(t, closer.Close()) })
	return closer
}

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
	_, err := provideCA(cfg, nil, nil, closing(t))
	require.EqualError(t, err, "ca.allow_software_keys is not allowed in the prod environment: issuer keys must live in a crypto provider")

	// without them, the registry is built with the keys disabled
	// and no key provider
	cfg.CA.AllowSoftwareKeys = false
	registry, err := provideCA(cfg, nil, nil, closing(t))
	require.NoError(t, err)
	assert.Empty(t, registry.Keys().KeyProviders())
	_, _, err = registry.Keys().ImportKey(context.Background(), nil, "", []byte("key"), "label", nil)
	assert.ErrorIs(t, err, ca.ErrSoftwareKeysDisabled)

	// a development environment allows them, and has the software provider
	cfg.Service.Environment = "dev"
	cfg.CA.AllowSoftwareKeys = true
	registry, err = provideCA(cfg, nil, nil, closing(t))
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
	_, err := provideCA(cfg, nil, nil, closing(t))
	require.EqualError(t, err, "ca.org_key_providers.aws_endpoint is not allowed in the prod environment: it is the address of an emulator")
	cfg.CA.OrgKeyProviders.AWSEndpoint = ""
	_, err = provideCA(cfg, nil, nil, closing(t))
	require.ErrorContains(t, err, "ca.org_key_providers: ")

	dp, err := dataprotection.NewSymmetric([]byte("the seed of the key provider tests"))
	require.NoError(t, err)
	caDb := mocktrustycadb.NewMockCaDb(gomock.NewController(t))
	cfg.CA.OrgKeyProviders.AWSPrincipal = "*"
	_, err = provideCA(cfg, dp, caDb, closing(t))
	require.ErrorContains(t, err, "invalid AWS principal")
	cfg.CA.OrgKeyProviders.AWSPrincipal = "arn:aws:iam::123456789012:role/trustyca-signer"
	registry, err := provideCA(cfg, dp, caDb, closing(t))
	require.NoError(t, err)
	assert.NoError(t, registry.Keys().OrgProviders().CheckEnabled())

	// off by default: the issuers that have their key in one still load
	cfg.CA.OrgKeyProviders = config.OrgKeyProviders{}
	registry, err = provideCA(cfg, dp, caDb, closing(t))
	require.NoError(t, err)
	assert.NotNil(t, registry.Keys().OrgProviders())
	assert.ErrorIs(t, registry.Keys().OrgProviders().CheckEnabled(), ca.ErrOrgKeyProvidersDisabled)
}

// TestProvideCA_ProfileCatalog covers the profile catalog of a
// configuration: the registry has its templates, and a folder that is
// missing or has a template that does not validate refuses the start
func TestProvideCA_ProfileCatalog(t *testing.T) {
	cfg := &config.Configuration{}
	registry, err := provideCA(cfg, nil, nil, closing(t))
	require.NoError(t, err)
	assert.Equal(t, 0, registry.Catalog().Len(), "a deployment without a catalog")

	dir := t.TempDir()
	cfg.CA.ProfileCatalog = dir
	_, err = provideCA(cfg, nil, nil, closing(t))
	require.Error(t, err)
	assert.Equal(t, "ca.profile_catalog: "+dir+": no profile files in "+dir, err.Error())

	const profile = "description: TLS server certificate\nexpiry: 2160h\nusages:\n  - signing\n  - server auth\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "server.yaml"), []byte(profile), 0600))
	registry, err = provideCA(cfg, nil, nil, closing(t))
	require.NoError(t, err)
	templates := registry.Catalog().Templates()
	require.Len(t, templates, 1)
	assert.Equal(t, "server", templates[0].Label)
	assert.Equal(t, "TLS server certificate", templates[0].Description)
	assert.Empty(t, templates[0].IssuerLabel)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte("expiry: 1h\n"), 0600))
	_, err = provideCA(cfg, nil, nil, closing(t))
	require.Error(t, err)
	assert.Equal(t, "ca.profile_catalog: "+dir+": profile broken: invalid profile: no usages specified", err.Error())

	// the catalog of the dev configuration
	cfg.CA.ProfileCatalog = "../../etc/dev/profiles"
	registry, err = provideCA(cfg, nil, nil, closing(t))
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
	registry, err := provideCA(cfg, nil, nil, closing(t))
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
	registry, err = provideCA(cfg, nil, nil, closing(t))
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
	_, err = provideCA(cfg, nil, nil, closing(t))
	require.EqualError(t, err, "ca.issuer_urls: AiaURL: default is not one of the allowed URL templates: "+crlURL)
	cfg.CA.IssuerURLs.AIA.Default = ""
	cfg.CA.IssuerURLs.OCSP.Allowed = []string{"aia.example.com/v1/ocsp"}
	_, err = provideCA(cfg, nil, nil, closing(t))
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
					Name:           "issuing",
					Description:    "online tiers",
					Config:         kmsConfig(t, "issuing"),
					AuthorityTypes: []string{"Issuing", "Shaken"},
				},
				{
					Name:           "root",
					Config:         kmsConfig(t, "root"),
					AuthorityTypes: []string{"Root", "Intermediate"},
					Orgs:           []string{org.String()},
				},
			},
		},
	}
	providers, err := loadKeyProviders(cfg, new(devKMSEnv).loadProvider)
	require.NoError(t, err)
	// the caller closes what it loads
	closing(t).OnClose(keyProvidersCloser(providers, 0))
	require.Len(t, providers, 3)
	assert.Equal(t, &pb.KeyProvider{
		Name:           "issuing",
		Description:    "online tiers",
		Kind:           pb.KeyProviderKind_KMS,
		Manufacturer:   "AWSKMS",
		AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Issuing, pb.AuthorityType_Shaken},
	}, providers[0].Pb())
	assert.Equal(t, "root", providers[1].Name)
	assert.Equal(t, []uint64{org.UInt64()}, providers[1].Orgs)
	assert.Equal(t, "root", providers[1].Provider.Model())
	// the software provider is the last choice
	assert.Equal(t, ca.SoftwareKeyProvider, providers[2].Name)
	assert.Equal(t, pb.KeyProviderKind_Software, providers[2].Kind())
	assert.Equal(t, inmemcrypto.ProviderName, providers[2].Manufacturer())
	assert.Empty(t, providers[2].AuthorityTypes)

	registry, err := provideCA(cfg, nil, nil, closing(t))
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
	providers, err = loadKeyProviders(cfg, new(devKMSEnv).loadProvider)
	require.NoError(t, err)
	closing(t).OnClose(keyProvidersCloser(providers, 0))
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
			exp:    "ca.key_providers: unable to load root: ca.key_providers[1].config: unable to read file: " + syscall.ENOENT.Error(),
		},
		{
			name:   "no name",
			change: func(c *config.CA) { c.KeyProviders[0].Name = "" },
			exp:    "ca.key_providers: key provider name is required",
		},
		{
			name:   "type",
			change: func(c *config.CA) { c.KeyProviders[0].AuthorityTypes = []string{"Leaf"} },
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
			_, err := provideCA(bad, nil, nil, closing(t))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.exp)
		})
	}
}

// TestProvideCrypto covers the crypto providers of the service itself: a
// configuration without them loads none, and the token provider of a seed
// needs none
func TestProvideCrypto(t *testing.T) {
	crypto, err := provideCrypto(&config.Configuration{}, closing(t))
	require.NoError(t, err)
	assert.Nil(t, crypto)

	_, err = provideCrypto(&config.Configuration{
		CryptoProv: config.CryptoProv{Providers: []string{"inmem"}},
	}, closing(t))
	assert.EqualError(t, err, "crypto_provider.default is required with crypto_provider.providers")

	crypto, err = provideCrypto(&config.Configuration{
		CryptoProv: config.CryptoProv{Default: "inmem"},
	}, closing(t))
	require.NoError(t, err)
	require.NotNil(t, crypto)
	assert.Equal(t, "inmem", crypto.Default().Manufacturer())

	_, err = provideCrypto(&config.Configuration{
		CryptoProv: config.CryptoProv{Default: "/nonexistent/kms.yaml"},
	}, closing(t))
	assert.Error(t, err)
}

// TestCheckCrypto covers the check of the list of the crypto providers, which
// a dry run runs alone: it registers no PKCS#11 loader, and the constructor
// registers the ones of the configuration for the process, with a default
// provider or without
func TestCheckCrypto(t *testing.T) {
	manufacturer := "trustyca-test-" + guid.MustCreate()
	t.Cleanup(func() {
		_, _ = cryptoprov.Unregister(manufacturer)
	})
	cfg := &config.Configuration{
		CryptoProv: config.CryptoProv{
			PKCS11Manufacturers: []string{manufacturer},
		},
	}
	require.NoError(t, checkCrypto(cfg))
	cfg.CryptoProv.Providers = []string{"inmem"}
	err := checkCrypto(cfg)
	require.Error(t, err)
	assert.NotContains(t, cryptoprov.Registered(), manufacturer)

	_, built := provideCrypto(cfg, closing(t))
	assert.EqualError(t, built, err.Error(), "the error of the constructor")
	assert.Contains(t, cryptoprov.Registered(), manufacturer)
	cfg.CryptoProv.Default = "inmem"
	assert.NoError(t, checkCrypto(cfg))
}

// TestCheckCrypto_Paths covers the locations of the crypto providers that hold
// the content of a file and not its name: the dry run and the constructor
// refuse them with the setting, and the constructor refuses so one of a single
// line, which has the form of a path; neither the error nor the log, at any
// level, has the value. It replaces the log formatter of the process: not
// parallel.
func TestCheckCrypto_Paths(t *testing.T) {
	const (
		token    = "t0ken-s3cret"
		content  = "manufacturer: test\npin: " + token
		notAPath = ": a path is expected, not the content of a file: the value has a line break or another control character"

		repo = "github.com/effective-security/trustyca/internal"
		pkg  = "appcontainer"
	)
	// the AWS SDK of the provider needs credentials to load
	t.Setenv("AWS_ACCESS_KEY_ID", "notused")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "notused")
	t.Setenv("AWS_DEFAULT_REGION", "us-west-2")
	loaded := kmsConfig(t, "loaded")
	var out strings.Builder
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(&out))
	xlog.SetPackageLogLevel(repo, pkg, xlog.TRACE)
	t.Cleanup(func() {
		xlog.SetPackageLogLevel(repo, pkg, xlog.INFO)
		xlog.SetFormatter(prev)
	})

	for _, tc := range []struct {
		name   string
		crypto config.CryptoProv
		err    string
	}{
		{
			name:   "default",
			crypto: config.CryptoProv{Default: content},
			err:    "crypto_provider.default" + notAPath,
		},
		{
			name: "providers",
			crypto: config.CryptoProv{
				Default:   "inmem",
				Providers: []string{loaded, content},
			},
			err: "crypto_provider.providers[1]" + notAPath,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Configuration{CryptoProv: tc.crypto}
			_, built := provideCrypto(cfg, closing(t))
			for _, err := range []error{checkCrypto(cfg), built} {
				require.EqualError(t, err, tc.err)
				assert.NotContains(t, fmt.Sprintf("%+v", err), token)
			}
			assert.NotContains(t, out.String(), token)
		})
	}

	// a content of one line has the form of a path: the file that is not
	// there is reported by the setting and the cause, and is not logged
	for setting, crypto := range map[string]config.CryptoProv{
		"crypto_provider.default": {
			Default: token,
		},
		"crypto_provider.providers[1]": {
			Default:   inmemcrypto.ProviderName,
			Providers: []string{loaded, token},
		},
	} {
		t.Run("one_line_"+setting, func(t *testing.T) {
			cfg := &config.Configuration{CryptoProv: crypto}
			require.NoError(t, checkCrypto(cfg))
			_, err := provideCrypto(cfg, closing(t))
			require.EqualError(t, err, setting+": unable to read file: "+syscall.ENOENT.Error())
			assert.ErrorIs(t, err, os.ErrNotExist)
			assert.NotContains(t, fmt.Sprintf("%+v", err), token)
			assert.NotContains(t, out.String(), token)
		})
	}

	// what is loaded is logged, so the log above was captured
	_, err := provideCrypto(&config.Configuration{
		CryptoProv: config.CryptoProv{
			Default:   inmemcrypto.ProviderName,
			Providers: []string{loaded},
		},
	}, closing(t))
	require.NoError(t, err)
	assert.Contains(t, out.String(), loaded)
}

// TestProvideClientFactory covers the names of the files of the service
// clients: the content of a file is refused with the setting, and a file that
// is not there is not, since a client reads its files when it dials
func TestProvideClientFactory(t *testing.T) {
	const (
		token    = "t0ken-s3cret"
		content  = "-----BEGIN PRIVATE KEY-----\n" + token + "\n-----END PRIVATE KEY-----"
		notAPath = ": a path is expected, not the content of a file: the value has a line break or another control character"
	)
	valid := gserver.TLSInfo{
		CertFile:      "/nonexistent/client.pem",
		KeyFile:       "/nonexistent/client.key",
		TrustedCAFile: "/nonexistent/root.pem",
	}
	for setting, set := range map[string]func(*gserver.TLSInfo){
		"cert":       func(tls *gserver.TLSInfo) { tls.CertFile = content },
		"key":        func(tls *gserver.TLSInfo) { tls.KeyFile = content },
		"trusted_ca": func(tls *gserver.TLSInfo) { tls.TrustedCAFile = content },
	} {
		t.Run(setting, func(t *testing.T) {
			tls := valid
			set(&tls)
			cfg := &config.Configuration{
				Clients: []client.Config{
					{
						Name:      client.ClientNameCA,
						ClientTLS: valid,
					},
					{
						Name:      client.ClientNameAIA,
						ClientTLS: tls,
					},
				},
			}
			_, err := provideClientFactory(cfg)
			require.EqualError(t, err, "clients[1].client_tls."+setting+notAPath)
			assert.NotContains(t, fmt.Sprintf("%+v", err), token)

			cfg.Clients = cfg.Clients[:1]
			factory, err := provideClientFactory(cfg)
			require.NoError(t, err)
			assert.NotNil(t, factory)
		})
	}

	// the client expands a name before it opens the file, so the name that it
	// opens is the one that is checked
	const variable = "TRUSTYCA_TEST_CLIENT_KEY"
	expanded := &config.Configuration{
		Clients: []client.Config{
			{
				Name: client.ClientNameCA,
				ClientTLS: gserver.TLSInfo{
					CertFile: valid.CertFile,
					KeyFile:  "$" + variable,
				},
			},
		},
	}
	for _, tc := range []struct {
		name  string
		value string
		err   string
	}{
		{
			name:  "content",
			value: content,
			err:   "clients[0].client_tls.key" + notAPath,
		},
		{
			name:  "too_long",
			value: strings.Repeat(token, config.MaxPathLen),
			err:   "clients[0].client_tls.key: a path is expected, not the content of a file: the value is longer than 4096 bytes",
		},
		{
			name:  "path",
			value: valid.KeyFile,
		},
	} {
		t.Run("variable_"+tc.name, func(t *testing.T) {
			t.Setenv(variable, tc.value)
			_, err := provideClientFactory(expanded)
			if tc.err == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", err), token)
		})
	}
}

// TestLoadTokenProvider covers the file of auth.jwt_provider, which the
// constructor of the tokens and the dry run load with one function. An
// entry of keys without a value, without an id or without a seed, or with a
// seed that cannot be read or used, is refused before xpki reads it, with
// an error that names the file and the index. What xpki refuses is returned
// with its error when the error has no value of the file, and with a fixed
// text otherwise: no error has a seed, a private key or the text of a
// document that does not parse
func TestLoadTokenProvider(t *testing.T) {
	provider, err := loadTokenProvider(&config.Configuration{}, nil)
	require.NoError(t, err)
	assert.Nil(t, provider, "no file is configured")

	const (
		unsetEnv = "TRUSTYCA_TEST_SEED_THAT_IS_NOT_SET"
		// sourceEnv has a seed, or the source of one
		sourceEnv = "TRUSTYCA_TEST_SEED_SOURCE"
		header    = "issuer: trustyca\nkid: \"1\"\n"
		oneKey    = header + "keys:\n  - id: \"1\"\n    seed: "
		noValue   = "auth.jwt_provider: %s: keys[0] has no value"
		noID      = "auth.jwt_provider: %s: keys[0] has no id"
		noSeed    = "auth.jwt_provider: %s: keys[0] has no seed"
		unread    = "auth.jwt_provider: %s: keys[0] has a seed that cannot be read from its "
		noKey     = "auth.jwt_provider: %s: private_key cannot be loaded"
		// of a file that the loader of xpki refuses, with the line that its
		// YAML decoder gives, or without one
		invalid    = "auth.jwt_provider: %s: cannot be loaded: its content is not valid"
		unresolved = invalid + ", or a variable, a file or a secret that a value of it names cannot be read"
		// token is a value of a file that no error has
		token = "t0ken-s3cret"
	)
	require.Empty(t, os.Getenv(unsetEnv))
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.txt")
	require.NoError(t, os.WriteFile(empty, nil, 0600))
	seedFile := filepath.Join(dir, "seed.txt")
	require.NoError(t, os.WriteFile(seedFile, []byte("s33d\n"), 0600))
	missing := filepath.Join(dir, "missing.txt")
	// a file whose content names a source
	sourceFile := filepath.Join(dir, "source.txt")
	require.NoError(t, os.WriteFile(sourceFile, []byte("file://"+seedFile+"\n"), 0600))
	// the crypto providers of a file with a private key
	crypto, err := provideCrypto(&config.Configuration{
		CryptoProv: config.CryptoProv{Default: inmemcrypto.ProviderName},
	}, closing(t))
	require.NoError(t, err)
	require.NotNil(t, crypto)

	for _, tc := range []struct {
		name    string
		content string
		// source is the value of sourceEnv
		source string
		// secrets is the provider of the secrets of the process
		secrets secrets
		// ext is the extension of the file, of a YAML document without one
		ext string
		// crypto gives the crypto providers
		crypto bool
		// err is the error, with %s for the file; a case without one loads
		err string
	}{
		{
			name:    "seed",
			content: oneKey + "s33d\n",
		},
		{
			name:    "seed_of_a_file",
			content: oneKey + "file://" + seedFile + "\n",
		},
		{
			name:    "seed_of_a_variable",
			content: oneKey + "env://" + sourceEnv + "\n",
			source:  "s33d",
		},
		{
			name:    "seed_of_a_variable_that_names_a_file",
			content: oneKey + "env://" + sourceEnv + "\n",
			source:  "file://" + seedFile,
		},
		{
			name:    "null_key",
			content: header + "keys: [null]\n",
			err:     noValue,
		},
		{
			name:    "null_key_after_a_key",
			content: oneKey + "s33d\n  -\n",
			err:     "auth.jwt_provider: %s: keys[1] has no value",
		},
		{
			// the keys are not read with a private key, which needs the
			// crypto providers
			name:    "null_key_with_private_key",
			content: header + "private_key: pkcs11:object=tokens\nkeys: [null]\n",
			err:     "Crypto provider not provided to load private key",
		},
		{
			name:    "no_keys",
			content: header + "keys: []\n",
			err:     "missing keys: %q",
		},
		{
			name:    "no_kid",
			content: "issuer: trustyca\nkeys:\n  - id: \"1\"\n    seed: s33d\n",
			err:     "missing kid: %q",
		},
		{
			name:    "kid_without_key",
			content: header + "keys:\n  - id: \"2\"\n    seed: s33d\n",
			err:     "auth.jwt_provider: %s: kid names no entry of keys",
		},
		{
			name:    "no_issuer",
			content: "kid: \"1\"\nkeys:\n  - id: \"1\"\n    seed: s33d\n",
			err:     "issuer not configured",
		},
		{
			name:    "key_without_id",
			content: header + "keys:\n  - seed: s33d\n",
			err:     noID,
		},
		{
			name:    "key_without_id_after_a_key",
			content: oneKey + "s33d\n  - seed: s33d\n",
			err:     "auth.jwt_provider: %s: keys[1] has no id",
		},
		{
			name:    "empty_seed",
			content: oneKey + "\"\"\n",
			err:     noSeed,
		},
		{
			name:    "key_without_seed",
			content: header + "keys:\n  - id: \"1\"\n",
			err:     noSeed,
		},
		{
			name:    "key_without_seed_after_a_key",
			content: oneKey + "s33d\n  - id: \"2\"\n",
			err:     "auth.jwt_provider: %s: keys[1] has no seed",
		},
		{
			name:    "seed_of_an_empty_file",
			content: oneKey + "file://" + empty + "\n",
			err:     noSeed,
		},
		{
			name:    "seed_of_a_name_that_is_not_set",
			content: oneKey + "${" + unsetEnv + "}\n",
			err:     noSeed,
		},
		{
			name:    "seed_of_a_variable_that_names_an_empty_file",
			content: oneKey + "env://" + sourceEnv + "\n",
			source:  "file://" + empty,
			err:     noSeed,
		},
		{
			name:    "seed_of_an_unset_variable",
			content: oneKey + "env://" + unsetEnv + "\n",
			err:     unresolved,
		},
		{
			// the kind of the source, and nothing of what names it
			name:    "seed_of_a_variable_that_names_a_missing_file",
			content: oneKey + "env://" + sourceEnv + "\n",
			source:  "file://" + missing + "." + token,
			err:     unread + "file",
		},
		{
			name:    "seed_of_a_variable_that_names_an_unset_variable",
			content: oneKey + "env://" + sourceEnv + "\n",
			source:  "env://" + unsetEnv,
			err:     unread + "variable",
		},
		{
			name:    "seed_of_a_variable_that_names_a_secret_without_a_provider",
			content: oneKey + "env://" + sourceEnv + "\n",
			source:  "secret://" + token,
			err:     unread + "secret",
		},
		{
			// the first entry that is refused is the one of the error
			name:    "null_key_after_a_seed_of_a_missing_file",
			content: oneKey + "env://" + sourceEnv + "\n  -\n",
			source:  "file://" + missing,
			err:     unread + "file",
		},
		{
			name:    "seed_of_a_variable_that_names_a_file_that_names_a_source",
			content: oneKey + "env://" + sourceEnv + "\n",
			source:  "file://" + sourceFile,
			err:     "auth.jwt_provider: %s: keys[0] has a seed that cannot be used",
		},
		{
			name:    "seed_of_a_secret",
			content: oneKey + "secret://seed\n",
			secrets: secrets{"seed": "s33d"},
		},
		{
			name:    "seed_of_an_empty_secret",
			content: oneKey + "secret://seed\n",
			secrets: secrets{"seed": ""},
			err:     noSeed,
		},
		{
			name:    "seed_of_a_secret_without_a_provider",
			content: oneKey + "secret://seed\n",
			err:     unresolved,
		},
		{
			// the loader quotes a value with a variable that is not closed
			name:    "seed_with_an_open_variable",
			content: oneKey + token + "$" + "{\n",
			err:     unresolved,
		},
		{
			name:    "seed_of_a_missing_file",
			content: oneKey + "file://" + missing + "." + token + "\n",
			err:     unresolved,
		},
		{
			// the decoder quotes the text next to the fault
			name:    "document_that_does_not_parse",
			content: oneKey + token + ": x\n",
			err:     invalid + " (line 5)",
		},
		{
			name:    "keys_that_are_a_text",
			content: header + "keys: " + token + "\n",
			err:     invalid + " (line 3)",
		},
		{
			name:    "token_expiry_that_is_a_text",
			content: oneKey + "s33d\ntoken_expiry: " + token + "\n",
			err:     unresolved,
		},
		{
			name:    "json_document_that_does_not_parse",
			ext:     ".json",
			content: `{"issuer": "trustyca", "kid": "1", "keys": [{"id": "1", "seed": ` + token + `}]}`,
			err:     unresolved,
		},
		{
			// the parser of a key and the crypto providers quote the key
			name:    "private_key_that_does_not_parse",
			content: header + "private_key: " + token + "\n",
			crypto:  true,
			err:     noKey,
		},
		{
			name:    "private_key_of_an_unknown_provider",
			content: header + "private_key: pkcs11:manufacturer=" + token + ";model=" + token + ";id=" + token + "\n",
			crypto:  true,
			err:     noKey,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.source != "" {
				t.Setenv(sourceEnv, tc.source)
			}
			if tc.secrets != nil {
				prev := configloader.SecretProviderInstance
				configloader.SecretProviderInstance = tc.secrets
				t.Cleanup(func() {
					configloader.SecretProviderInstance = prev
				})
			}
			file := filepath.Join(dir, tc.name+cmp.Or(tc.ext, ".yaml"))
			require.NoError(t, os.WriteFile(file, []byte(tc.content), 0600))
			cfg := &config.Configuration{Auth: config.Auth{JWT: file}}
			var providers *cryptoprov.Crypto
			if tc.crypto {
				providers = crypto
			}

			var provider jwt.Provider
			var err error
			require.NotPanics(t, func() {
				provider, err = loadTokenProvider(cfg, providers)
			})
			// the constructor returns the same
			_, _, built := provideJwt(cfg, nil, nil, providers)
			if tc.err == "" {
				require.NoError(t, err)
				assert.NotNil(t, provider)
				assert.NoError(t, built)
				return
			}
			require.Error(t, err)
			assert.Nil(t, provider)
			require.Error(t, built)
			exp := tc.err
			if strings.Contains(exp, "%") {
				exp = fmt.Sprintf(exp, file)
			}
			assert.EqualError(t, err, exp)
			assert.EqualError(t, built, exp, "the error of the constructor")
			// an error has nothing of a seed or of another value of the
			// file, with what it wraps
			for _, e := range []error{err, built} {
				text := fmt.Sprintf("%+v", e)
				assert.NotContains(t, text, "s33d")
				assert.NotContains(t, text, "t0ken")
				assert.NotContains(t, text, "s3cret")
			}
		})
	}

	// the name of the file: a value that cannot be a path is refused before
	// it is read, and a file that cannot be read is the error of the
	// operating system with the setting and without the path, which is the
	// value as it is: one line of content, a seed where the name belongs,
	// would be in it
	const (
		unreadFile = "auth.jwt_provider: unable to read file: "
		notAPath   = "auth.jwt_provider: a path is expected, not the content of a file: "
	)
	for _, tc := range []struct {
		name  string
		file  string
		err   string
		cause error
	}{
		{
			name:  "missing",
			file:  filepath.Join(dir, "missing.yaml"),
			err:   unreadFile + syscall.ENOENT.Error(),
			cause: os.ErrNotExist,
		},
		{
			name: "directory",
			file: dir,
			err:  unreadFile + syscall.EISDIR.Error(),
		},
		{
			name:  "content_of_one_line",
			file:  token,
			err:   unreadFile + syscall.ENOENT.Error(),
			cause: os.ErrNotExist,
		},
		{
			name: "content",
			file: oneKey + token + "\n",
			err:  notAPath + "the value has a line break or another control character",
		},
		{
			name: "long_content",
			file: token + strings.Repeat("a", config.MaxPathLen),
			err:  notAPath + "the value is longer than 4096 bytes",
		},
	} {
		cfg := &config.Configuration{Auth: config.Auth{JWT: tc.file}}
		_, err = loadTokenProvider(cfg, nil)
		_, _, built := provideJwt(cfg, nil, nil, nil)
		for _, e := range []error{err, built} {
			require.EqualError(t, e, tc.err, tc.name)
			if tc.cause != nil {
				assert.ErrorIs(t, e, tc.cause, tc.name)
			}
			text := fmt.Sprintf("%+v", e)
			assert.NotContains(t, text, tc.file, tc.name)
			assert.NotContains(t, text, "t0ken", tc.name)
		}
	}
}

// TestLoadTokenProvider_SeedSource checks that the source of a seed is read
// once and that the token provider has the seed that was checked, with a
// source that counts its reads and gives another answer at each: the
// provider is built with the first answer or refused for it, and never
// built with the second
func TestLoadTokenProvider_SeedSource(t *testing.T) {
	const (
		// sourceEnv has the source of a seed, or a seed
		sourceEnv = "TRUSTYCA_TEST_SEED_SOURCE"
		issuer    = "trustyca"
		keyID     = "1"
		content   = "issuer: " + issuer + "\nkid: \"" + keyID + "\"\nkeys:\n  - id: \"" + keyID + "\"\n    seed: "
		// the names of the secrets
		seedName = "seed"
		nextName = "n3xt"
		// the answers of a source
		first  = "s33d-one"
		second = "s33d-two"
		// variable is not expanded in a seed
		variable = "$" + "{" + sourceEnv + "}"
		ofSecret = configloader.SecretSource + seedName
		ofEnv    = configloader.EnvSource + sourceEnv
		noSeed   = "auth.jwt_provider: %s: keys[0] has no seed"
		unusable = "auth.jwt_provider: %s: keys[0] has a seed that cannot be used"
	)
	dir := t.TempDir()
	seedFile := filepath.Join(dir, "seed.txt")
	require.NoError(t, os.WriteFile(seedFile, []byte(second+"\n"), 0600))

	// reference returns a provider of a seed, to verify the tokens of
	// another one
	reference := func(t *testing.T, seed string) jwt.Provider {
		t.Helper()
		provider, err := jwt.NewProvider(t.Context(), &jwt.ProviderConfig{
			Issuer: issuer,
			KeyID:  keyID,
			Keys: []*jwt.Key{
				{
					ID:   keyID,
					Seed: seed,
				},
			},
		}, nil)
		require.NoError(t, err)
		return provider
	}
	verify := &jwt.VerifyConfig{
		ExpectedIssuer: issuer,
	}

	for _, tc := range []struct {
		name string
		// seed is the seed in the file
		seed string
		// env is the value of sourceEnv
		env string
		// answers are the answers of each secret, in the order of its reads
		answers map[string][]string
		// key is the seed of the provider that is built, which is never the
		// second answer nor not, and err the error of one that is not built,
		// with %s for the file
		key string
		not string
		err string
		// reads is the number of reads of each secret
		reads map[string]int
	}{
		{
			name:    "secret",
			seed:    ofSecret,
			answers: map[string][]string{seedName: {first, second}},
			key:     first,
			reads:   map[string]int{seedName: 1},
		},
		{
			name:    "variable_that_names_a_secret",
			seed:    ofEnv,
			env:     ofSecret,
			answers: map[string][]string{seedName: {first, second}},
			key:     first,
			reads:   map[string]int{seedName: 1},
		},
		{
			name:    "variable_that_names_a_secret_that_is_empty_afterwards",
			seed:    ofEnv,
			env:     ofSecret,
			answers: map[string][]string{seedName: {first, ""}},
			key:     first,
			reads:   map[string]int{seedName: 1},
		},
		{
			name:    "secret_that_is_empty_at_first",
			seed:    ofSecret,
			answers: map[string][]string{seedName: {"", second}},
			err:     noSeed,
			reads:   map[string]int{seedName: 1},
		},
		{
			name:    "variable_that_names_a_secret_that_is_empty_at_first",
			seed:    ofEnv,
			env:     ofSecret,
			answers: map[string][]string{seedName: {"", second}},
			err:     noSeed,
			reads:   map[string]int{seedName: 1},
		},
		{
			// two sources, each read once
			name: "secret_that_names_a_secret",
			seed: ofSecret,
			answers: map[string][]string{
				seedName: {configloader.SecretSource + nextName, second},
				nextName: {first, second},
			},
			key: first,
			reads: map[string]int{
				seedName: 1,
				nextName: 1,
			},
		},
		{
			// the third source is not read
			name: "variable_that_names_a_secret_that_names_a_secret",
			seed: ofEnv,
			env:  ofSecret,
			answers: map[string][]string{
				seedName: {configloader.SecretSource + nextName},
				nextName: {second},
			},
			err:   unusable,
			reads: map[string]int{seedName: 1},
		},
		{
			name:    "variable_that_names_a_secret_that_names_a_file",
			seed:    ofEnv,
			env:     ofSecret,
			answers: map[string][]string{seedName: {configloader.FileSource + seedFile}},
			err:     unusable,
			reads:   map[string]int{seedName: 1},
		},
		{
			name:    "variable_that_names_a_secret_that_names_a_variable",
			seed:    ofEnv,
			env:     ofSecret,
			answers: map[string][]string{seedName: {ofEnv}},
			err:     unusable,
			reads:   map[string]int{seedName: 1},
		},
		{
			// what is not at the start of a seed names no source, and a
			// variable in a seed is not expanded: the seed is the text
			name:    "variable_that_names_a_secret_with_a_variable",
			seed:    ofEnv,
			env:     ofSecret,
			answers: map[string][]string{seedName: {first + variable + " " + ofSecret, second}},
			key:     first + variable + " " + ofSecret,
			not:     first + ofSecret + " " + ofSecret,
			reads:   map[string]int{seedName: 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv(sourceEnv, tc.env)
			}
			source := &seedSource{
				answers: tc.answers,
				reads:   map[string]int{},
			}
			prev := configloader.SecretProviderInstance
			configloader.SecretProviderInstance = source
			t.Cleanup(func() {
				configloader.SecretProviderInstance = prev
			})
			file := filepath.Join(dir, tc.name+".yaml")
			require.NoError(t, os.WriteFile(file, []byte(content+tc.seed+"\n"), 0600))

			provider, err := loadTokenProvider(&config.Configuration{
				Auth: config.Auth{JWT: file},
			}, nil)
			assert.Equal(t, tc.reads, source.reads, "the reads of each source")
			if tc.err != "" {
				require.EqualError(t, err, fmt.Sprintf(tc.err, file))
				assert.Nil(t, provider)
				// an error has nothing of a seed or of what a source gave
				text := fmt.Sprintf("%+v", err)
				assert.NotContains(t, text, "s33d")
				assert.NotContains(t, text, nextName)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, provider)

			// the tokens of the provider are the ones of its seed
			now := time.Now()
			token, err := provider.Sign(t.Context(), jwt.MapClaims{
				"iss": issuer,
				"sub": tc.name,
				"iat": now,
				"exp": now.Add(time.Hour),
			})
			require.NoError(t, err)
			claims, err := reference(t, tc.key).ParseToken(t.Context(), token, verify)
			require.NoError(t, err)
			assert.Equal(t, tc.name, claims["sub"])
			for _, other := range []string{second, tc.not} {
				if other == "" {
					continue
				}
				_, err = reference(t, other).ParseToken(t.Context(), token, verify)
				assert.Error(t, err, "a token of the provider is not one of another seed")
			}
		})
	}
}

// seedSource is a configloader.SecretProvider that gives the next of the
// answers of a secret at each read of it, the last one once they are all
// given, and counts the reads
type seedSource struct {
	answers map[string][]string
	reads   map[string]int
}

// GetSecret returns the next answer of the secret of the name
func (s *seedSource) GetSecret(name string) (string, error) {
	answers := s.answers[name]
	if len(answers) == 0 {
		return "", errors.Errorf("secret not found: %s", name)
	}
	answer := answers[min(s.reads[name], len(answers)-1)]
	s.reads[name]++
	return answer, nil
}

// secrets is a configloader.SecretProvider of a test
type secrets map[string]string

// GetSecret returns the secret of the name
func (s secrets) GetSecret(name string) (string, error) {
	val, ok := s[name]
	if !ok {
		return "", errors.Errorf("secret not found: %s", name)
	}
	return val, nil
}

// TestDryRun lists what a dry run does not ask the container for: the crypto
// providers of the service, the token parser and signer and the issuer
// registry always, the cache and the authorizer over it under a Redis. A
// stand-in takes what the constructor of its types takes, and no other
// constructor of the container takes a type with a stand-in, which it would
// build.
func TestDryRun(t *testing.T) {
	var (
		crypto     = reflect.TypeFor[*cryptoprov.Crypto]()
		cached     = reflect.TypeFor[cache.Provider]()
		authorizer = reflect.TypeFor[authctx.Authorizer]()
		parser     = reflect.TypeFor[jwt.Parser]()
		signer     = reflect.TypeFor[jwt.Signer]()
		registry   = reflect.TypeFor[*ca.Registry]()
		errorType  = reflect.TypeFor[error]()
	)
	redisCache := config.Cache{Provider: "redis"}
	always := []reflect.Type{crypto, parser, signer, registry}
	underRedis := []reflect.Type{crypto, parser, signer, cached, authorizer, registry}

	// the constructors of the container, by a type each one gives
	constructors := NewContainerFactory(nil).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return &config.Configuration{}, nil
		}).
		constructors()
	results := func(constructor reflect.Type) []reflect.Type {
		var types []reflect.Type
		for typ := range constructor.Outs() {
			if typ != errorType {
				types = append(types, typ)
			}
		}
		return types
	}
	givenBy := make(map[reflect.Type]reflect.Type)
	for _, constructor := range constructors {
		typ := reflect.TypeOf(constructor)
		require.Equal(t, reflect.Func, typ.Kind())
		require.False(t, typ.IsVariadic(), typ.String())
		for param := range typ.Ins() {
			// the checker of the dry run does not look into one
			require.False(t, dig.IsIn(param), "%v takes a parameter object", typ)
		}
		for _, result := range results(typ) {
			require.False(t, dig.IsOut(result), "%v returns a result object", typ)
			require.NotContains(t, givenBy, result)
			givenBy[result] = typ
		}
	}

	for _, tc := range []struct {
		name string
		cfg  config.Configuration
		exp  []reflect.Type
	}{
		{
			name: "none",
			exp:  always,
		},
		{
			// refused by the check of the crypto providers
			name: "providers_without_default",
			cfg: config.Configuration{
				CryptoProv: config.CryptoProv{Providers: []string{"inmem"}},
			},
			exp: always,
		},
		{
			name: "memory_cache",
			cfg: config.Configuration{
				Cache: config.Cache{Provider: "memory"},
			},
			exp: always,
		},
		{
			name: "crypto_provider",
			cfg: config.Configuration{
				CryptoProv: config.CryptoProv{Default: "inmem"},
			},
			exp: always,
		},
		{
			name: "redis",
			cfg: config.Configuration{
				Cache: redisCache,
			},
			exp: underRedis,
		},
		{
			name: "both",
			cfg: config.Configuration{
				CryptoProv: config.CryptoProv{Default: "inmem"},
				Cache:      redisCache,
			},
			exp: underRedis,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var types []reflect.Type
			standIns := DryRun(&tc.cfg)
			for _, standIn := range standIns {
				types = append(types, standIn.Types...)
				check := reflect.TypeOf(standIn.Check)
				require.Equal(t, reflect.Func, check.Kind())
				if count := check.NumOut(); count > 0 {
					require.Equal(t, 1, count)
					assert.Equal(t, errorType, check.Out(0))
				}
				// the stand-in is for all that one constructor gives, and
				// takes what it takes
				constructor := givenBy[standIn.Types[0]]
				require.NotNil(t, constructor, standIn.Types[0].String())
				assert.Equal(t, results(constructor), standIn.Types)
				assert.Equal(t, slices.Collect(constructor.Ins()), slices.Collect(check.Ins()),
					"the parameters of the constructor of %v", standIn.Types)
			}
			assert.Equal(t, tc.exp, types)

			// a constructor that is called takes no type that is not built
			for _, constructor := range constructors {
				typ := reflect.TypeOf(constructor)
				if slices.ContainsFunc(results(typ), func(result reflect.Type) bool {
					return slices.Contains(types, result)
				}) {
					continue
				}
				for param := range typ.Ins() {
					assert.False(t, slices.Contains(types, param),
						"%v takes %v, which a dry run does not build: give it a stand-in", typ, param)
				}
			}
		})
	}

	// the container gives every type that can have a stand-in
	testutils.SetDataProtectionSeed(t)
	container, err := NewContainerFactory(closing(t)).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return &config.Configuration{}, nil
		}).
		WithDbProvider(func(*config.Configuration, CloseRegistrator) (db.Provider, db.OrgsDb, db.OrgsReadonlyDb, db.CaDb, db.CaReadonlyDb, error) {
			ctrl := gomock.NewController(t)
			orgsDb := mocktrustycadb.NewMockOrgsDb(ctrl)
			caDb := mocktrustycadb.NewMockCaDb(ctrl)
			return nil, orgsDb, orgsDb, caDb, caDb, nil
		}).
		CreateContainerWithDependencies()
	require.NoError(t, err)
	for _, typ := range underRedis {
		fn := reflect.MakeFunc(reflect.FuncOf([]reflect.Type{typ}, nil, false), func([]reflect.Value) []reflect.Value {
			return nil
		})
		assert.NoError(t, container.Invoke(fn.Interface()), typ.String())
	}
}

// TestDryRun_Checks calls the checks of the stand-ins: the one of the crypto
// providers checks their list, the one of the tokens loads their file, the one
// of a Redis checks its settings, and the one of the registry checks the ca
// section with the list of its key providers
func TestDryRun_Checks(t *testing.T) {
	check := func(cfg *config.Configuration, typ reflect.Type) any {
		t.Helper()
		for _, standIn := range DryRun(cfg) {
			if slices.Contains(standIn.Types, typ) {
				return standIn.Check
			}
		}
		require.Fail(t, "no stand-in", typ.String())
		return nil
	}
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	cfg := &config.Configuration{
		Cache: config.Cache{Provider: "redis"},
		Auth:  config.Auth{JWT: missing},
	}

	cached, ok := check(cfg, reflect.TypeFor[cache.Provider]()).(func(*config.Configuration, CloseRegistrator) error)
	require.True(t, ok)
	closer := NewCloser(1)
	assert.EqualError(t, cached(cfg, closer), "invalid redis config")
	cfg.Cache.Redis = &cache.RedisConfig{Server: "http://localhost"}
	assert.ErrorContains(t, cached(cfg, closer), "invalid redis address: ")
	cfg.Cache.Redis.Server = "redis://localhost:1?min_idle_conns=2"
	assert.NoError(t, cached(cfg, closer))
	_, ok = check(cfg, reflect.TypeFor[authctx.Authorizer]()).(func(db.OrgsDb, cache.Provider))
	assert.True(t, ok)

	type tokensCheck = func(*config.Configuration, dataprotection.Provider, cache.Provider, *cryptoprov.Crypto) error
	tokens, ok := check(cfg, reflect.TypeFor[jwt.Signer]()).(tokensCheck)
	require.True(t, ok)
	err := tokens(cfg, nil, nil, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, _, exp := provideJwt(cfg, nil, nil, nil)
	assert.EqualError(t, err, exp.Error(), "the error of the constructor")
	cfg.Auth.JWT = ""
	assert.NoError(t, tokens(cfg, nil, nil, nil))

	// with a crypto provider too, although the file can name a key of one,
	// which is not asked for it (TestDryRun_TokenKey)
	cfg.Auth.JWT = missing
	cfg.CryptoProv.Default = "inmem"
	tokens, ok = check(cfg, reflect.TypeFor[jwt.Parser]()).(tokensCheck)
	require.True(t, ok)
	assert.EqualError(t, tokens(cfg, nil, nil, nil), exp.Error())

	// the checks take the closer of their constructors, and register nothing
	cryptoCheck, ok := check(cfg, reflect.TypeFor[*cryptoprov.Crypto]()).(func(*config.Configuration, CloseRegistrator) error)
	require.True(t, ok)
	crypto := func(cfg *config.Configuration) error {
		return cryptoCheck(cfg, closer)
	}
	assert.NoError(t, crypto(cfg))
	cfg.CryptoProv.Default = ""
	cfg.CryptoProv.Providers = []string{"inmem"}
	assert.EqualError(t, crypto(cfg), "crypto_provider.default is required with crypto_provider.providers")

	registryCheck, ok := check(cfg, reflect.TypeFor[*ca.Registry]()).(func(*config.Configuration, dataprotection.Provider, db.CaDb, CloseRegistrator) error)
	require.True(t, ok)
	registry := func(cfg *config.Configuration, dp dataprotection.Provider, caDb db.CaDb) error {
		return registryCheck(cfg, dp, caDb, closer)
	}
	// a key provider is not loaded, and its configuration file is read
	cfg.CA.KeyProviders = []config.KeyProvider{
		{
			Name:   "issuing",
			Config: missing,
		},
	}
	err = registry(cfg, nil, nil)
	assert.ErrorContains(t, err, "ca.key_providers: unable to load issuing")
	_, exp = provideCA(cfg, nil, nil, closing(t))
	assert.EqualError(t, err, exp.Error(), "the error of the constructor")
	// what names a file or a folder with a value that cannot be a path is
	// refused before it is read, by the dry run and by the constructor
	const (
		token    = "t0ken-s3cret"
		notAPath = ": a path is expected, not the content of a file: the value has a line break or another control character"
	)
	for _, tc := range []struct {
		set func(value string)
		err string
	}{
		{
			set: func(value string) { cfg.CA.KeyProviders[0].Config = value },
			err: "ca.key_providers[0].config" + notAPath,
		},
		{
			set: func(value string) { cfg.CA.ProfileCatalog = value },
			err: "ca.profile_catalog" + notAPath,
		},
	} {
		tc.set("manufacturer: test\npin: " + token + "\n")
		err = registry(cfg, nil, nil)
		_, exp = provideCA(cfg, nil, nil, closing(t))
		for _, e := range []error{err, exp} {
			require.EqualError(t, e, tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", e), token)
		}
		tc.set("")
	}
	cfg.CA.KeyProviders[0].Config = missing
	cfg.Service.Environment = config.EnvironmentProd
	cfg.CA.AllowSoftwareKeys = true
	err = registry(cfg, nil, nil)
	require.Error(t, err)
	_, exp = provideCA(cfg, nil, nil, closing(t))
	assert.EqualError(t, err, exp.Error(), "the error of the constructor")
	assert.Empty(t, closer.closers, "no check registered what it would have to close")
	assert.NoError(t, closer.Close(), "nothing was built")
}

// TestCheckCache covers the settings of the cache that are refused before it
// is built. The provider is checked by one function for the constructor and
// the dry run. The settings of a Redis are checked by the dry run alone,
// where porto checks them for the constructor: the two refuse the same
// settings, and the constructor returns the error of the dry run. The error
// of an address has nothing of the address, which can have a password.
func TestCheckCache(t *testing.T) {
	// what an address has, and no error may repeat
	const (
		user     = "us3rOfRedis"
		password = "s3cretOfRedis"
		host     = "h0stOfRedis"
		path     = "p4thOfRedis"
		option   = "opt10nOfRedis"
		value    = "v4lueOfRedis"
		// token is in the value of a file of client_tls that is not a path
		token = "t0ken-s3cret"

		credentials = user + ":" + password + "@"
		address     = "redis://" + credentials + host + ":1"
		tlsAddress  = "rediss://" + credentials + host + ":1"

		notParsed     = "invalid redis address: cache.redis.server cannot be parsed"
		notParsedTCP  = notParsed + " as an address of the scheme redis"
		badScheme     = "invalid redis address: the scheme is not redis, rediss or unix"
		badDatabase   = "invalid redis address: the database, which is the path or the option db, is not a number that is not negative"
		badOption     = "invalid redis address: an option of the address is not supported"
		badMinIdle    = "invalid redis address: the value of the option min_idle_conns is not valid"
		noRedisConfig = "invalid redis config"

		local      = "redis://localhost:1"
		tlsSetting = "cache.redis.client_tls."
		unreadFile = ": unable to read file: "
		notAPath   = ": a path is expected, not the content of a file: the value has a line break or another control character"
		pem        = "-----BEGIN PRIVATE KEY-----\n" + token + "\n-----END PRIVATE KEY-----"
	)
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.pem")
	// a file that is there, and has no certificate and no key
	other := filepath.Join(dir, "other.pem")
	require.NoError(t, os.WriteFile(other, []byte("other\n"), 0600))
	redisCache := func(server string, clientTLS *tlsconfig.ClientTLS) config.Cache {
		return config.Cache{
			Provider: "redis",
			Redis: &cache.RedisConfig{
				Server:    server,
				ClientTLS: clientTLS,
			},
		}
	}
	// check returns the error of the dry run for the cache, and requires
	// the one of the constructor to be the same and porto to agree
	check := func(t *testing.T, cached config.Cache, redis bool) error {
		t.Helper()
		cfg := &config.Configuration{Cache: cached}
		err := checkCache(cfg)
		if redis {
			// what porto refuses as it builds the client
			require.NoError(t, err)
			err = checkRedis(cfg.Cache.Redis)
			require.Error(t, err)
			_, perr := cache.NewRedisProvider(*cfg.Cache.Redis, cacheRootKey)
			require.Error(t, perr, "porto takes what the dry run refuses")
		}
		closer := NewCloser(1)
		_, built := provideCache(cfg, closer)
		require.NoError(t, closer.Close())
		if err == nil {
			require.NoError(t, built)
			return nil
		}
		require.EqualError(t, built, err.Error(), "the error of the constructor")
		for _, e := range []error{err, built} {
			text := fmt.Sprintf("%+v", e)
			for _, part := range []string{user, password, host, path, option, value, token} {
				require.NotContains(t, text, part)
			}
		}
		return err
	}

	for _, tc := range []struct {
		name  string
		cache config.Cache
		// redis is whether the settings of a Redis are refused, and the
		// provider is not
		redis bool
		// err is the whole error, or errPrefix the part before the text of
		// a library; a case without them passes
		err       string
		errPrefix string
		cause     error
	}{
		{
			name: "default",
		},
		{
			name:  "memory",
			cache: config.Cache{Provider: "memory"},
		},
		{
			name:  "unsupported",
			cache: config.Cache{Provider: "other"},
			err:   "unsupported cache provider: other",
		},
		{
			name:  "redis_without_settings",
			cache: config.Cache{Provider: "redis"},
			err:   noRedisConfig,
		},
		{
			name:  "redis_without_address",
			cache: redisCache("", nil),
			err:   noRedisConfig,
		},
		{
			name:  "redis_scheme",
			cache: redisCache("http://"+credentials+host, nil),
			redis: true,
			err:   badScheme,
		},
		{
			// the user is read as the scheme
			name:  "redis_without_scheme",
			cache: redisCache(credentials+host+":6379", nil),
			redis: true,
			err:   badScheme,
		},
		{
			// one slash: the rest is read as the path, the database
			name:  "redis_one_slash",
			cache: redisCache("redis:/"+credentials+host+":6379", nil),
			redis: true,
			err:   badDatabase,
		},
		{
			// no host: the password is read as the port
			name:  "redis_without_host",
			cache: redisCache("redis://"+user+":"+password, nil),
			redis: true,
			err:   notParsedTCP,
		},
		{
			name:  "redis_escape",
			cache: redisCache("rediss://"+user+":%zz"+password+"@"+host, nil),
			redis: true,
			err:   notParsed + " as an address of the scheme rediss",
		},
		{
			name:  "redis_port",
			cache: redisCache(address+"x", nil),
			redis: true,
			err:   notParsedTCP,
		},
		{
			name:  "redis_no_scheme_at_all",
			cache: redisCache("://"+credentials+host, nil),
			redis: true,
			err:   notParsed,
		},
		{
			name:  "redis_database",
			cache: redisCache(address+"/"+path, nil),
			redis: true,
			err:   badDatabase,
		},
		{
			name:  "redis_path",
			cache: redisCache(address+"/1/"+path, nil),
			redis: true,
			err:   badDatabase,
		},
		{
			name:  "redis_database_option",
			cache: redisCache(address+"?db="+value, nil),
			redis: true,
			err:   badDatabase,
		},
		{
			name:  "redis_option_value",
			cache: redisCache(address+"?min_idle_conns="+value, nil),
			redis: true,
			err:   badMinIdle,
		},
		{
			name:  "redis_option_negative",
			cache: redisCache(address+"?pool_size=-1", nil),
			redis: true,
			err:   "invalid redis address: the value of the option pool_size is not valid",
		},
		{
			name:  "redis_unknown_option",
			cache: redisCache(address+"?"+option+"=1", nil),
			redis: true,
			err:   badOption,
		},
		{
			name:  "redis_unix_without_path",
			cache: redisCache("unix://", nil),
			redis: true,
			err:   "invalid redis address: the path of the unix socket is empty",
		},
		{
			name:  "redis_skip_verify",
			cache: redisCache(tlsAddress+"?skip_verify="+value, nil),
			redis: true,
			err:   "invalid redis address: the value of the option skip_verify is not valid",
		},
		{
			// it is no option of an address without TLS
			name:  "redis_skip_verify_without_tls",
			cache: redisCache(address+"?skip_verify=true", nil),
			redis: true,
			err:   badOption,
		},
		{
			name:  "redis_dialer_retry_timeout",
			cache: redisCache(address+"?dialer_retry_timeout=-1s", nil),
			redis: true,
			err:   "invalid redis address: the value of the option dialer_retry_timeout is not valid",
		},
		{
			// a file that cannot be read: the setting, and not its value
			name: "redis_client_tls_trusted_ca_missing",
			cache: redisCache(local, &tlsconfig.ClientTLS{
				TrustedCAFile: missing,
			}),
			redis: true,
			err:   tlsSetting + "trusted_ca" + unreadFile + syscall.ENOENT.Error(),
			cause: os.ErrNotExist,
		},
		{
			name: "redis_client_tls_cert_missing",
			cache: redisCache(local, &tlsconfig.ClientTLS{
				CertFile: missing,
				KeyFile:  other,
			}),
			redis: true,
			err:   tlsSetting + "cert" + unreadFile + syscall.ENOENT.Error(),
			cause: os.ErrNotExist,
		},
		{
			// one line where the name of the key belongs is read as a name
			name: "redis_client_tls_key_of_one_line",
			cache: redisCache(local, &tlsconfig.ClientTLS{
				CertFile: other,
				KeyFile:  token,
			}),
			redis: true,
			err:   tlsSetting + "key" + unreadFile + syscall.ENOENT.Error(),
			cause: os.ErrNotExist,
		},
		{
			// the error of porto for a file that was read has its path
			name: "redis_client_tls_without_certificates",
			cache: redisCache(local, &tlsconfig.ClientTLS{
				TrustedCAFile: other,
			}),
			redis:     true,
			errPrefix: "client_tls: ",
		},
		{
			// the content of a file where its name belongs is not read
			name: "redis_client_tls_key_content",
			cache: redisCache(local, &tlsconfig.ClientTLS{
				CertFile: other,
				KeyFile:  pem,
			}),
			err: tlsSetting + "key" + notAPath,
		},
		{
			name: "redis_client_tls_cert_content",
			cache: redisCache(local, &tlsconfig.ClientTLS{
				CertFile: pem,
				KeyFile:  other,
			}),
			err: tlsSetting + "cert" + notAPath,
		},
		{
			name: "redis_client_tls_trusted_ca_content",
			cache: redisCache(local, &tlsconfig.ClientTLS{
				TrustedCAFile: pem,
			}),
			err: tlsSetting + "trusted_ca" + notAPath,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := check(t, tc.cache, tc.redis)
			switch {
			case tc.err != "":
				assert.EqualError(t, err, tc.err)
			case tc.errPrefix != "":
				require.Error(t, err)
				assert.True(t, strings.HasPrefix(err.Error(), tc.errPrefix), "%v", err)
				// the error of porto
				_, perr := cache.NewRedisProvider(*tc.cache.Redis, cacheRootKey)
				assert.EqualError(t, perr, err.Error(), "the error of porto")
			default:
				assert.NoError(t, err)
			}
			if tc.cause != nil {
				assert.ErrorIs(t, err, tc.cause)
			}
		})
	}

	// an error names an option when go-redis checks its value, which it
	// does for each of them in an address with TLS
	for _, name := range redisOptions {
		err := check(t, redisCache(tlsAddress+"?"+name+"="+value, nil), true)
		assert.EqualError(t, err, "invalid redis address: the value of the option "+name+" is not valid")
	}
	// and no other text of go-redis is taken for the name of an option
	assert.Equal(t, "the value of an option is not valid",
		redisAddressProblem(address, "redis: invalid some_new_option number: "+value))
	assert.Equal(t, "cache.redis.server cannot be parsed as an address of the scheme redis",
		redisAddressProblem(address, "redis: invalid "+option+" number: "+value))
	assert.Equal(t, "cache.redis.server cannot be parsed as an address of the scheme redis",
		redisAddressProblem(address, "redis: "+password))
	assert.Equal(t, "cache.redis.server cannot be parsed",
		redisAddressProblem(user+"://"+host, "parse \""+password+"\""))

	// the options of the address are checked, and nothing is built for them
	valid := redisCache(address+"/2?min_idle_conns=2&dial_timeout=3s", nil)
	assert.NoError(t, checkCache(&config.Configuration{Cache: valid}))
	assert.NoError(t, checkRedis(valid.Redis))
}

// TestParserFailure covers the record of why the token parser was not built: it
// has the error of the last call of the constructor that failed, of the parser or
// of what the parser takes, and nothing once that one succeeded. The container
// calls the constructors as it does without the record: one that failed again,
// each time its types are asked for again, and reading the record none.
func TestParserFailure(t *testing.T) {
	var calls []string
	// the errors of the next calls, by the constructor
	results := make(map[string][]error)
	call := func(name string) error {
		calls = append(calls, name)
		next := results[name]
		if len(next) == 0 {
			return nil
		}
		results[name] = next[1:]
		return next[0]
	}
	newContainer := func() *dig.Container {
		container, err := NewContainerFactory(nil).
			WithConfigurationProvider(func() (*config.Configuration, error) {
				return new(config.Configuration), nil
			}).
			WithDataprotectionProvider(func() (dataprotection.Provider, error) { return nil, nil }).
			WithCacheProvider(func(*config.Configuration, CloseRegistrator) (cache.Provider, error) {
				return nil, call("cache")
			}).
			WithCryptoProvider(func(*config.Configuration, CloseRegistrator) (*cryptoprov.Crypto, error) {
				return nil, call("crypto")
			}).
			WithJwtProvider(func(*config.Configuration, dataprotection.Provider, cache.Provider, *cryptoprov.Crypto) (jwt.Parser, jwt.Signer, error) {
				return nil, nil, call("jwt")
			}).
			WithOAuth2ClientsProvider(func(*config.Configuration) (*oauth2client.Provider, error) {
				return nil, call("clients")
			}).
			CreateContainerWithDependencies()
		require.NoError(t, err)
		return container
	}
	recorded := func(container *dig.Container) error {
		var res error
		require.NoError(t, container.Invoke(func(failure *ParserFailure) {
			res = failure.Err()
		}))
		return res
	}
	parser := func(jwt.Parser) {}
	container := newContainer()
	other := newContainer()
	assert.NoError(t, recorded(container))

	first, second, third := errors.New("first"), errors.New("second"), errors.New("third")
	results["cache"] = []error{first}
	results["crypto"] = []error{first, second}
	results["jwt"] = []error{third}
	results["clients"] = []error{errors.New("clients")}
	for i, step := range []struct {
		ask   any
		calls []string
		// err is what the request returns, and recorded what the record has then
		err      error
		recorded error
	}{
		{
			ask:      parser,
			calls:    []string{"cache"},
			err:      first,
			recorded: first,
		},
		{
			// not for the parser
			ask:      func(*oauth2client.Provider) {},
			calls:    []string{"clients"},
			err:      results["clients"][0],
			recorded: first,
		},
		{
			ask:      parser,
			calls:    []string{"cache", "crypto"},
			err:      first,
			recorded: first,
		},
		{
			ask:      func(jwt.Signer) {},
			calls:    []string{"crypto"},
			err:      second,
			recorded: second,
		},
		{
			ask:      parser,
			calls:    []string{"crypto", "jwt"},
			err:      third,
			recorded: third,
		},
		{
			ask:   parser,
			calls: []string{"jwt"},
		},
		{
			ask: parser,
		},
	} {
		calls = nil
		err := container.Invoke(step.ask)
		assert.Equal(t, step.err, dig.RootCause(err), "step %d", i)
		got := recorded(container)
		assert.Equal(t, step.recorded, dig.RootCause(got), "step %d", i)
		if step.recorded != nil && step.recorded == step.err {
			assert.ErrorContains(t, err, got.Error(), "step %d: the record is not of the request", i)
		}
		assert.Equal(t, step.calls, calls, "step %d", i)
	}
	// the record is of one container
	assert.NoError(t, recorded(other))
}

// TestParserFailure_Parallel covers the lock of the record
func TestParserFailure_Parallel(t *testing.T) {
	failure := new(ParserFailure)
	refused := errors.New("refused")
	var wg sync.WaitGroup
	for i := range 8 {
		record := failure.record(i)
		wg.Go(func() {
			for range 100 {
				record(dig.CallbackInfo{Error: refused})
				err := failure.Err()
				assert.True(t, err == nil || errors.Is(err, refused), "%v", err)
				record(dig.CallbackInfo{})
			}
		})
	}
	wg.Wait()
	// the last error was cleared by the constructor that gave it
	assert.NoError(t, failure.Err())
}

// TestParserConstructors covers which constructors of the container the record
// of the token parser is of
func TestParserConstructors(t *testing.T) {
	constructors := NewContainerFactory(nil).
		WithConfigurationProvider(func() (*config.Configuration, error) { return nil, nil }).
		constructors()
	var got []reflect.Type
	for i, called := range parserConstructors(constructors) {
		if called {
			got = append(got, reflect.TypeOf(constructors[i]).Out(0))
		}
	}
	assert.ElementsMatch(t, []reflect.Type{
		reflect.TypeFor[*config.Configuration](),
		reflect.TypeFor[CloseRegistrator](),
		reflect.TypeFor[jwt.Parser](),
		reflect.TypeFor[dataprotection.Provider](),
		reflect.TypeFor[cache.Provider](),
		reflect.TypeFor[*cryptoprov.Crypto](),
	}, got)
}

// TestLoadTokenFile compares what loadTokenFile returns for a file of a token
// provider with what jwt.LoadProviderConfig does, whose place it takes
func TestLoadTokenFile(t *testing.T) {
	dir := t.TempDir()
	const seedEnv = "TRUSTYCA_TEST_TOKEN_SEED"
	t.Setenv(seedEnv, "s33d")
	value := filepath.Join(dir, "value.txt")
	require.NoError(t, os.WriteFile(value, []byte("of-a-file\n"), 0600))
	for name, content := range map[string]string{
		"seed.yaml":      "issuer: trustyca\nkid: \"1\"\ntoken_expiry: 2h\nkeys:\n  - id: \"1\"\n    seed: s33d\n",
		"file.yaml":      "issuer: trustyca\nkid: \"1\"\nkeys:\n  - id: \"1\"\n    seed: file://" + value + "\n",
		"file_part.yaml": "issuer: trustyca\nkid: \"1\"\nkeys:\n  - id: \"1\"\n    seed: a-${file://" + value + "}\n",
		"variable.json":  `{"issuer": "trustyca", "kid": "1", "keys": [{"id": "1", "seed": "${` + seedEnv + `}"}]}`,
		"source.toml":    "issuer = \"trustyca\"\nkid = \"1\"\n[[keys]]\nid = \"1\"\nseed = \"env://" + seedEnv + "\"\n",
		"key.yaml":       "issuer: trustyca\nprivate_key: file://" + value + "\n",
		"no_kid.yaml":    "issuer: trustyca\nkeys:\n  - id: \"1\"\n    seed: s33d\n",
		"no_keys.yaml":   "issuer: trustyca\nkid: \"1\"\n",
		"empty.yaml":     "",
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(dir, name)
			require.NoError(t, os.WriteFile(file, []byte(content), 0600))
			exp, expErr := jwt.LoadProviderConfig(file)
			got, err := loadTokenFile(file)
			assert.Equal(t, exp, got)
			if expErr != nil {
				assert.EqualError(t, err, expErr.Error())
				return
			}
			assert.NoError(t, err)
		})
	}

	// the bound of the file, and of one that a value names
	long := filepath.Join(dir, "long.yaml")
	require.NoError(t, os.WriteFile(long, []byte("issuer: "+strings.Repeat("a", maxTokenFile)), 0600))
	_, err := loadTokenFile(long)
	assert.EqualError(t, err, "auth.jwt_provider: the file is longer than 65536 bytes")
	file := filepath.Join(dir, "long_value.yaml")
	require.NoError(t, os.WriteFile(file, []byte("kid: file://"+long+"\n"), 0600))
	_, err = loadTokenFile(file)
	assert.EqualError(t, err, fmt.Sprintf(tokenFileUnresolved, file))
}
