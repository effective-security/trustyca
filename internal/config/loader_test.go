package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/client"
	"github.com/effective-security/x/configloader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const projFolder = "../../"

func TestConfigFilesAreYAML(t *testing.T) {
	isJSON := func(file string) {
		abs := projFolder + file
		f, err := os.Open(abs)
		require.NoError(t, err, "Unable to open file: %v", file)
		defer f.Close()
		var v map[string]any
		assert.NoError(t, yaml.NewDecoder(f).Decode(&v), "YAML parser error for file %v", file)
	}
	isJSON("etc/dev/" + ConfigFileName)
}

func TestLoadConfig(t *testing.T) {
	_, err := Load("missing.yaml")
	assert.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "not found") || os.IsNotExist(err), "LoadConfig with missing file should return a file doesn't exist error: %v", errors.WithStack(err))

	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	c, err := Load(cfgFile)
	require.NoError(t, err, "failed to load config: %v", cfgFile)

	testDirAbs := func(name, dir string) {
		if dir != "" {
			assert.True(t, filepath.IsAbs(dir), "dir %q should be an absoluite path, have: %s", name, dir)
		}
	}
	// the service clients of the dev configuration, by name; their files
	// are expanded to absolute paths
	clients := map[string]client.Config{}
	for _, cl := range c.Clients {
		clients[cl.Name] = cl
	}
	require.Len(t, clients, len(c.Clients), "client names are unique")
	for _, name := range []string{client.ClientNameCA, client.ClientNameAIA, client.ClientNameAdmin} {
		cl, ok := clients[name]
		require.True(t, ok, "client %s", name)
		testDirAbs("Clients."+name+".ClientTLS.TrustedCAFile", cl.ClientTLS.TrustedCAFile)
		testDirAbs("Clients."+name+".ClientTLS.CertFile", cl.ClientTLS.CertFile)
		testDirAbs("Clients."+name+".ClientTLS.KeyFile", cl.ClientTLS.KeyFile)
		assert.NotEmpty(t, cl.ClientTLS.CertFile, "client %s", name)
	}
	assert.Equal(t, "https://localhost:8881", clients[client.ClientNameAIA].ServerURL[BackendServerName])

	// the dev instance offers the local identity provider
	assert.True(t, c.Service.IsLocal())

	// the key providers of the authorities, in the order of preference:
	// the online tiers in one KMS, the tiers that sign CA certificates in
	// another. The service itself keeps no key in a provider.
	require.Len(t, c.CA.KeyProviders, 2)
	issuing, root := c.CA.KeyProviders[0], c.CA.KeyProviders[1]
	assert.Equal(t, "issuing", issuing.Name)
	assert.Equal(t, []string{"Issuing", "Shaken", "ShakenDelegated"}, issuing.AuthorityTypes)
	assert.Equal(t, "root", root.Name)
	assert.Equal(t, []string{"Root", "Intermediate"}, root.AuthorityTypes)
	for _, kp := range c.CA.KeyProviders {
		assert.NotEmpty(t, kp.Description, kp.Name)
		assert.FileExists(t, kp.Config, kp.Name)
		assert.Empty(t, kp.Orgs, kp.Name)
	}
	assert.NotEqual(t, issuing.Config, root.Config)
	assert.Equal(t, OrgKeyProviders{
		Enabled:     true,
		AWSEndpoint: "http://localhost:54551",
	}, c.CA.OrgKeyProviders)
	assert.Equal(t, []string{"SoftHSM"}, c.CA.PKCS11Manufacturers)
	assert.Empty(t, c.CryptoProv.Default)
	assert.Empty(t, c.CryptoProv.Providers)
	// the profile catalog is a folder of the configuration
	assert.DirExists(t, c.CA.ProfileCatalog)
	assert.True(t, strings.HasSuffix(c.CA.ProfileCatalog, "/etc/dev/profiles"), c.CA.ProfileCatalog)

	// the public addresses of the issuers are the routes of the aia
	// listener of a developer machine; the placeholder of the issuer is not
	// expanded as a variable, and any other address is accepted
	assert.Equal(t, IssuerURLs{
		AIA: URLTemplates{
			Default: "http://localhost:8888/v1/cert/:ISSUER_ID",
		},
		OCSP: URLTemplates{
			Default: "http://localhost:8888/v1/ocspi/:ISSUER_ID",
		},
		CRL: URLTemplates{
			Default: "http://localhost:8888/v1/crl/:ISSUER_ID",
		},
	}, c.CA.IssuerURLs)

	wfe := c.HTTPServers["wfe"]
	require.NotNil(t, wfe)
	require.NotNil(t, wfe.CORS)
	require.NoError(t, wfe.CORS.Validate())
	// the console in bearer mode, and in cookie mode on a host under the
	// cookie domain
	assert.Contains(t, wfe.CORS.AllowedOrigins, "http://localhost:4200")
	assert.Contains(t, wfe.CORS.AllowedOrigins, "https://app.local.trustyca.io:4200")
	ccfg := wfe.IdentityMap.GetCookiesConfig()
	assert.Equal(t, ".local.trustyca.io", ccfg.Domain)
	assert.NotEmpty(t, ccfg.Auth)
	assert.NotEmpty(t, ccfg.CSRF)
}

// TestLoadConfig_ListenerTimeouts covers the bound the server puts on a
// request of the listeners that sign or forward to one that does: above the
// 60 s the console allows a key operation, and for the overrides of the
// integration test stack the one of the base file
func TestLoadConfig_ListenerTimeouts(t *testing.T) {
	const consoleKeyOperation = 60 * time.Second

	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+ConfigFileName, projFolder)
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		override string
		shutdown time.Duration
	}{
		{"base", "", 3 * time.Second},
		{"citest", "etc/dev/trustyca-config.citest.yaml", 15 * time.Second},
		{"citest-offline", "etc/dev/trustyca-config.citest-offline.yaml", 15 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TRUSTYCA_HOSTNAME", "listener-timeouts")
			t.Setenv("TRUSTYCA_SQL_CONN", "postgres://trustyca@localhost")
			overrideFile := ""
			if tc.override != "" {
				var err error
				overrideFile, err = configloader.GetAbsFilename(tc.override, projFolder)
				require.NoError(t, err)
			}
			var c Configuration
			require.NoError(t, LoadWithOverride(cfgFile, overrideFile, &c, nil))

			for _, name := range []string{WFEServerName, BackendServerName} {
				srv := c.HTTPServers[name]
				require.NotNil(t, srv, name)
				assert.Equal(t, 2*time.Minute, srv.Timeouts.Handler, name)
				assert.Greater(t, srv.Timeouts.Handler, consoleKeyOperation, name)
				assert.Equal(t, tc.shutdown, srv.Timeout.Shutdown, name)
			}
			// the public listener, above the 15 s an OCSP answer may take
			aia := c.HTTPServers[AIAServerName]
			require.NotNil(t, aia)
			assert.Equal(t, 30*time.Second, aia.Timeouts.Handler)
			// the former name of timeout.shutdown is deprecated, and a
			// server that sets both does not start
			for name, srv := range c.HTTPServers {
				assert.Zero(t, srv.Timeout.Request, name)
				assert.NoError(t, srv.Validate(), name)
			}
		})
	}
}

func TestLoadYAML(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	f, err := DefaultFactory()
	require.NoError(t, err)

	var c Configuration
	_, err = f.Load(cfgFile, &c)
	require.NoError(t, err, "failed to load config: %v", cfgFile)

	// the CA section and the scheduled tasks of the dev configuration
	assert.Equal(t, 5*time.Minute, c.CA.IssuerCacheTTL)
	assert.Equal(t, 1000, c.CA.IssuerCacheSize)
	assert.Equal(t, "240h0m0s", c.CA.Retention.ExpiredAfter.String())
	require.Len(t, c.Tasks, 3)
	assert.Equal(t, Task{Name: "crl_renewal", Schedule: "every 10 minutes"}, c.Tasks[0])
	assert.Equal(t, Task{Name: "cert_status", Schedule: "every 1 hour"}, c.Tasks[1])
	assert.Equal(t, Task{Name: "key_provider_check", Schedule: "every 1 hour"}, c.Tasks[2])
}

// TestLoadKeyProviderTypes covers the authority types of a key provider of
// the authorities, and the former name of their key, which is read apart so
// that a start can refuse it: the loader skips a key that it does not know,
// and the provider would take the keys of every type
func TestLoadKeyProviderTypes(t *testing.T) {
	file := filepath.Join(t.TempDir(), ConfigFileName)
	content := "---\nca:\n  key_providers:\n" +
		"    - name: root\n      config: inmem\n      authority_types: [Root, Intermediate]\n" +
		"    - name: issuing\n      config: inmem\n      types: [Issuing]\n"
	require.NoError(t, os.WriteFile(file, []byte(content), 0600))

	f, err := DefaultFactory()
	require.NoError(t, err)
	var c Configuration
	_, err = f.Load(file, &c)
	require.NoError(t, err)

	require.Len(t, c.CA.KeyProviders, 2)
	root, issuing := c.CA.KeyProviders[0], c.CA.KeyProviders[1]
	assert.Equal(t, []string{"Root", "Intermediate"}, root.AuthorityTypes)
	assert.Empty(t, root.Types)
	assert.Empty(t, issuing.AuthorityTypes)
	assert.Equal(t, []string{"Issuing"}, issuing.Types)
}

func TestLoadYAMLOverrideByHostname(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("testdata/test_config.yaml", ".")
	require.NoError(t, err, "unable to determine config file")

	f, err := DefaultFactory()
	require.NoError(t, err)

	t.Setenv("TRUSTYCA_HOSTNAME", "UNIT_TEST")

	var c Configuration
	_, err = f.Load(cfgFile, &c)
	require.NoError(t, err, "failed to load config: %v", cfgFile)
	assert.Equal(t, "UNIT_TEST", c.Service.Environment)
	assert.Equal(t, "local", c.Service.Region)
	assert.Equal(t, "trustyca", c.Service.Name)
	assert.NotEmpty(t, c.Service.ClusterName)

	assert.Len(t, c.LogLevels, 4)
	assert.True(t, c.Metrics.GetDisabled())

	wfe := c.HTTPServers[WFEServerName]
	require.NotNil(t, wfe)
	assert.False(t, wfe.Disabled)
	assert.True(t, wfe.CORS.GetEnabled())
	assert.False(t, wfe.CORS.GetDebug())
	require.NotEmpty(t, c.HTTPServers)

	wfe2 := c.HTTPServers["wfe2"]
	require.NotNil(t, wfe2)
	assert.NotContains(t, wfe2.ServerTLS.CertFile, "$")
	assert.NotContains(t, wfe2.ServerTLS.TrustedCAFile, "$")
}

func TestLoadYAMLWithOverride(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("testdata/test_config.yaml", ".")
	require.NoError(t, err, "unable to determine config file")
	cfgOverrideFile, err := configloader.GetAbsFilename("testdata/test_config-override.yaml", ".")
	require.NoError(t, err, "unable to determine config file")

	f, err := DefaultFactory()
	require.NoError(t, err)

	f.WithOverride(cfgOverrideFile)

	t.Setenv("TRUSTYCA_HOSTNAME", "UNIT_TEST")

	var c Configuration
	_, err = f.Load(cfgFile, &c)
	require.NoError(t, err, "failed to load config: %v", cfgFile)
	assert.Equal(t, "UNIT_TEST", c.Service.Environment)
	assert.Equal(t, "local", c.Service.Region)
	assert.Equal(t, "trustyca", c.Service.Name)
	assert.NotEmpty(t, c.Service.ClusterName)

	assert.Len(t, c.LogLevels, 4)

	wfe := c.HTTPServers[WFEServerName]
	require.NotNil(t, wfe)
	assert.False(t, wfe.Disabled)
	assert.True(t, wfe.CORS.GetEnabled())
	assert.False(t, wfe.CORS.GetDebug())
	require.NotEmpty(t, c.HTTPServers)

	assert.True(t, c.Metrics.GetDisabled())
}

func TestService_IsLocal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		env, cluster string
		want         bool
	}{
		{env: EnvironmentLocal, cluster: ClusterLocal, want: true},
		// every other environment or cluster fails closed
		{env: EnvironmentDev, cluster: ClusterLocal},
		{env: EnvironmentProd, cluster: ClusterLocal},
		{env: "UNIT_TEST", cluster: ClusterLocal},
		{env: "", cluster: ClusterLocal},
		{env: EnvironmentLocal, cluster: "dev"},
		{env: EnvironmentLocal, cluster: ""},
		{env: "LOCAL", cluster: ClusterLocal},
	}
	for _, tc := range tests {
		got := Service{Environment: tc.env, ClusterName: tc.cluster}.IsLocal()
		assert.Equal(t, tc.want, got, "env=%q cluster=%q", tc.env, tc.cluster)
	}
}

func TestLoadCitestOverride(t *testing.T) {
	// a host name without an entry in the hostmap, so the unit test
	// override of an earlier test does not apply
	t.Setenv("TRUSTYCA_HOSTNAME", "citest")
	// the compose file of the stack sets it
	const sqlConn = "postgres://trustyca@sql.local.trustyca.io:55432?sslmode=verify-full&dbname=trustycadb"
	t.Setenv("TRUSTYCA_SQL_CONN", sqlConn)

	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+ConfigFileName, projFolder)
	require.NoError(t, err)
	overrideFile, err := configloader.GetAbsFilename("etc/dev/trustyca-config.citest.yaml", projFolder)
	require.NoError(t, err)

	var c Configuration
	require.NoError(t, LoadWithOverride(cfgFile, overrideFile, &c, nil))

	// the integration test stack offers the local identity provider
	assert.True(t, c.Service.IsLocal())
	assert.Empty(t, c.Tasks)
	assert.True(t, c.Metrics.GetDisabled())
	assert.Equal(t, "https://api.local.trustyca.io:8880/v1/auth/authorize", c.Auth.AuthURL)
	assert.Equal(t, sqlConn, c.SQL.DataSource)

	require.NotNil(t, c.Cache.Redis)
	assert.Equal(t, "redis://redis.local.trustyca.io:6379", c.Cache.Redis.Server)
	assert.Equal(t, "redis", c.Cache.Redis.Password)
	require.NotNil(t, c.Cache.Redis.ClientTLS)
	assert.True(t, strings.HasSuffix(c.Cache.Redis.ClientTLS.TrustedCAFile, "/.trustyca/certs/trusty_infra_root.pem"))

	// the one KMS emulator of the stack takes the keys of every authority
	// type: the list of the override replaces the list of the base file,
	// and nothing of its entries is left
	require.Len(t, c.CA.KeyProviders, 1)
	kms := c.CA.KeyProviders[0]
	assert.Equal(t, "kms", kms.Name)
	assert.FileExists(t, kms.Config)
	assert.True(t, strings.HasSuffix(kms.Config, "/kms/aws-dev-kms.citest.yaml"))
	assert.Equal(t, OrgKeyProviders{
		Enabled:     true,
		AWSEndpoint: "http://kms.local.trustyca.io:54551",
	}, c.CA.OrgKeyProviders)
	assert.Empty(t, kms.AuthorityTypes)
	assert.Empty(t, kms.Orgs)
	assert.Empty(t, c.CryptoProv.Default)
	// the profile catalog is the one of the dev configuration
	assert.DirExists(t, c.CA.ProfileCatalog)
	// the settings of an issuer name the aia listener of the web pod and
	// nothing else
	const aia = "http://api.local.trustyca.io:8888/v1/"
	assert.Equal(t, IssuerURLs{
		AIA: URLTemplates{
			Default: aia + "cert/:ISSUER_ID",
			Allowed: []string{aia + "cert/:ISSUER_ID"},
		},
		OCSP: URLTemplates{
			Default: aia + "ocspi/:ISSUER_ID",
			Allowed: []string{aia + "ocspi/:ISSUER_ID"},
		},
		CRL: URLTemplates{
			Default: aia + "crl/:ISSUER_ID",
			Allowed: []string{aia + "crl/:ISSUER_ID"},
		},
	}, c.CA.IssuerURLs)

	// the rest of the wfe is the dev configuration: the cookie session of
	// the console is tested with its cookies and CORS
	wfe := c.HTTPServers[WFEServerName]
	require.NotNil(t, wfe)
	assert.Equal(t, 15*time.Second, wfe.Timeout.Shutdown)
	assert.True(t, strings.HasSuffix(wfe.ServerTLS.CertFile, "/.trustyca/certs/trustyca_server.pem"))
	assert.Contains(t, wfe.CORS.AllowedOrigins, "https://app.local.trustyca.io:4200")
	ccfg := wfe.IdentityMap.GetCookiesConfig()
	assert.True(t, strings.HasSuffix("api.local.trustyca.io", ccfg.Domain), "the API host is under the cookie domain %s", ccfg.Domain)
	assert.NotEmpty(t, ccfg.Auth)
	assert.NotEmpty(t, ccfg.CSRF)

	// the operator of the tests replaces the operators of the dev
	// configuration on the WFE, and the rest of the DPoP map is kept
	backend := c.HTTPServers[BackendServerName]
	require.NotNil(t, backend)
	operators := map[string][]string{"trustyca-admin": {"operator@trustyca.io"}}
	assert.Equal(t, operators, wfe.IdentityMap.DPoP.Roles)
	assert.Equal(t, "https://api.local.trustyca.io:8880", wfe.IdentityMap.DPoP.ExternalURL)
	assert.True(t, wfe.IdentityMap.DPoP.RequireATH)

	// the service clients of the web pod dial the signing pod, each with
	// the certificate of its own identity
	require.Len(t, c.Clients, 3)
	for i, exp := range []struct {
		name string
		cert string
	}{
		{"ca", "/.trustyca/certs/trustyca_peer.pem"},
		{"aia", "/.trustyca/certs/trustyca_aia.pem"},
		{"admin", "/.trustyca/certs/trustyca_admin.pem"},
	} {
		cl := c.Clients[i]
		assert.Equal(t, exp.name, cl.Name)
		assert.Equal(t, map[string]string{BackendServerName: "https://ca.local.trustyca.io:8881"}, cl.ServerURL, exp.name)
		require.NotNil(t, cl.ClientTLS, exp.name)
		assert.True(t, strings.HasSuffix(cl.ClientTLS.CertFile, exp.cert), cl.ClientTLS.CertFile)
	}
	assert.False(t, backend.IdentityMap.DPoP.Enabled)
	assert.Equal(t, []string{"https://0.0.0.0:8881"}, backend.ListenURLs)
	assert.Equal(t, 15*time.Second, backend.Timeout.Shutdown)
}

// TestLoadCitestOfflineOverride loads the configuration of the offline
// instance of the integration test stack: one process with its own
// database, KMS and operators, and no Redis
func TestLoadCitestOfflineOverride(t *testing.T) {
	t.Setenv("TRUSTYCA_HOSTNAME", "citest-offline")
	const sqlConn = "postgres://trustyca@sql-offline.local.trustyca.io:55432?sslmode=verify-full&dbname=trustycadb"
	t.Setenv("TRUSTYCA_SQL_CONN", sqlConn)
	// the stack sets it to the folder of the SoftHSM that its setup installs
	t.Setenv("TRUSTYCA_SOFTHSM_DIR", "/home/ci/.trustyca-ci/softhsm")

	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+ConfigFileName, projFolder)
	require.NoError(t, err)
	overrideFile, err := configloader.GetAbsFilename("etc/dev/trustyca-config.citest-offline.yaml", projFolder)
	require.NoError(t, err)

	var c Configuration
	require.NoError(t, LoadWithOverride(cfgFile, overrideFile, &c, nil))

	assert.True(t, c.Service.IsLocal())
	assert.Empty(t, c.Tasks)
	assert.True(t, c.Auth.RequireInvitations)
	assert.Equal(t, "https://offline.local.trustyca.io:8880/v1/auth/authorize", c.Auth.AuthURL)
	assert.Equal(t, sqlConn, c.SQL.DataSource)
	// the cache of one process
	assert.Equal(t, "memory", c.Cache.Provider)

	// the token and the KMS of the instance take the keys of the tiers that
	// sign CA certificates, the token first, and no key is kept outside them
	require.Len(t, c.CA.KeyProviders, 2)
	assert.Equal(t, KeyProvider{
		Name:           "hsm",
		Description:    "SoftHSM token of the offline instance",
		Config:         "/home/ci/.trustyca-ci/softhsm/token.json",
		AuthorityTypes: []string{"Root", "Intermediate"},
	}, c.CA.KeyProviders[0])
	assert.Equal(t, []string{"SoftHSM"}, c.CA.PKCS11Manufacturers)
	kms := c.CA.KeyProviders[1]
	assert.Equal(t, "offline", kms.Name)
	assert.FileExists(t, kms.Config)
	assert.True(t, strings.HasSuffix(kms.Config, "/kms/aws-dev-kms.citest-offline.yaml"))
	assert.Equal(t, OrgKeyProviders{
		Enabled:     true,
		AWSEndpoint: "http://kms-offline.local.trustyca.io:54551",
	}, c.CA.OrgKeyProviders)
	assert.Equal(t, []string{"Root", "Intermediate"}, kms.AuthorityTypes)
	assert.Empty(t, kms.Orgs)
	assert.False(t, c.CA.AllowSoftwareKeys)
	assert.DirExists(t, c.CA.ProfileCatalog)
	// the instance is not on the network: its authorities publish through
	// the aia listener of the online instance, and it names no OCSP
	// responder, since the override takes the default of the base file away
	const aia = "http://api.local.trustyca.io:8888/v1/"
	assert.Equal(t, IssuerURLs{
		AIA: URLTemplates{
			Default: aia + "cert/:ISSUER_ID",
			Allowed: []string{aia + "cert/:ISSUER_ID"},
		},
		CRL: URLTemplates{
			Default: aia + "crl/:ISSUER_ID",
			Allowed: []string{aia + "crl/:ISSUER_ID"},
		},
	}, c.CA.IssuerURLs)

	// only the WFE maps operator logins
	operators := map[string][]string{"trustyca-admin": {"operator@trustyca.io", "operator2@trustyca.io"}}
	for _, name := range []string{WFEServerName, BackendServerName} {
		srv := c.HTTPServers[name]
		require.NotNil(t, srv, name)
		// every listener runs in the one process
		assert.False(t, srv.Disabled, name)
		assert.Equal(t, 15*time.Second, srv.Timeout.Shutdown, name)
		if name == WFEServerName {
			assert.Equal(t, operators, srv.IdentityMap.DPoP.Roles, name)
			assert.Equal(t, "https://offline.local.trustyca.io:8880", srv.IdentityMap.DPoP.ExternalURL, name)
			assert.True(t, srv.IdentityMap.DPoP.RequireATH, name)
		} else {
			assert.False(t, srv.IdentityMap.DPoP.Enabled)
		}
	}
}

// TestLoadHSMOverride loads the override that keeps the keys of the roots and
// the L1 CAs of a development instance in the SoftHSM token of
// `make hsmconfig`
func TestLoadHSMOverride(t *testing.T) {
	t.Setenv("TRUSTYCA_HOSTNAME", "hsm")
	home, err := os.UserHomeDir()
	require.NoError(t, err)

	// a copy of the dev configuration with the files that `make start-sql` and
	// `make start-sql-dev` write: the loader reads them, and CI has no dev
	// database
	const devDatabase = "the dev database"
	dir := t.TempDir()
	require.NoError(t, os.CopyFS(dir, os.DirFS(projFolder+"etc/dev")))
	for name, val := range map[string]string{
		"sql-conn-trustycadb.unittest.txt": "the unittest database",
		"sql-conn-trustycadb.dev.txt":      devDatabase,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(val), 0o600))
	}
	cfgFile := filepath.Join(dir, ConfigFileName)
	overrideFile := filepath.Join(dir, "trustyca-config.hsm.yaml")

	var base, c Configuration
	require.NoError(t, LoadWithOverride(cfgFile, "", &base, nil))
	require.NoError(t, LoadWithOverride(cfgFile, overrideFile, &c, nil))

	// the list of the override replaces the list of the base file: it has
	// the providers of the base file as they are there, and the token before
	// the provider that takes the same authority types, so that a root or an
	// L1 CA that names no provider gets its key in the token
	require.Len(t, base.CA.KeyProviders, 2)
	issuing, root := base.CA.KeyProviders[0], base.CA.KeyProviders[1]
	hsm := KeyProvider{
		Name:           "hsm",
		Description:    "SoftHSM token of the root and intermediate authorities",
		Config:         filepath.Join(home, ".trustyca/softhsm/token.json"),
		AuthorityTypes: []string{"Root", "Intermediate"},
	}
	assert.Equal(t, []KeyProvider{issuing, hsm, root}, c.CA.KeyProviders)
	assert.Equal(t, hsm.AuthorityTypes, root.AuthorityTypes)
	// SoftHSM has its loader without an entry, and the base file names it
	assert.Equal(t, base.CA.PKCS11Manufacturers, c.CA.PKCS11Manufacturers)

	// the server takes one override, so this one uses the dev database too:
	// nothing else differs from the configuration with the dev override
	var dev Configuration
	require.NoError(t, LoadWithOverride(cfgFile, filepath.Join(dir, "trustyca-config.dev.yaml"), &dev, nil))
	assert.Equal(t, devDatabase, c.SQL.DataSource)
	c.CA.KeyProviders = dev.CA.KeyProviders
	assert.Equal(t, dev, c)
}
