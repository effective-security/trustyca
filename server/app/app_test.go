package app

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	trustyTasks "github.com/effective-security/trustyca/server/tasks"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/x/guid"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/dig"
)

const projFolder = "../../"

var (
	testDirPath = filepath.Join(os.TempDir(), "tests", "trustyca", guid.MustCreate())
)

func TestMain(m *testing.M) {
	_ = os.MkdirAll(testDirPath, 0700)
	defer os.RemoveAll(testDirPath)

	// ensure task are not started
	os.Setenv("TRUSTYCA_HOSTNAME", "UNIT_TEST")

	// Run the tests
	rc := m.Run()
	os.Exit(rc)
}

func Test_App_NoConfig(t *testing.T) {
	app := NewApp([]string{"--dry-run"})
	defer app.Close()

	err := app.Run(nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to load configuration: file \"trustyca-config.yaml\" not found in")
}

func Test_AppOnClose(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	c := &closer{}
	app := NewApp([]string{
		"--log-std",
		"--cfg", cfgFile,
		"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
		"--backend-listen-url", testutils.CreateURL("http", "localhost"),
		"--aia-listen-url", testutils.CreateURL("http", "localhost"),
	})

	app.OnClose(c)
	assert.False(t, c.closed)

	err = app.loadConfig()
	require.NoError(t, err)

	err = app.Close()
	require.NoError(t, err)

	assert.True(t, c.closed)

	err = app.Close()
	require.Error(t, err)
	assert.Equal(t, "already closed", err.Error())
}

// Test_App_ClientCertFlags checks that the single client certificate flags
// of porto are refused: a process dials with the named clients of the
// configuration, each with its own certificate
func Test_App_ClientCertFlags(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	for _, flag := range []string{"--client-cert", "--client-key", "--client-trusted-ca"} {
		app := NewApp([]string{
			"--dry-run",
			"--cfg", cfgFile,
			flag, "/tmp/client.pem",
		})
		err = app.loadConfig()
		assert.EqualError(t, err, "--client-cert, --client-key and --client-trusted-ca are not supported: set client_tls of the clients in the configuration", flag)
		require.NoError(t, app.Close())
	}
}

// Test_App_InvalidServer refuses the configuration of a listener that would
// not start before anything runs, in a dry run too: an override that sets the
// former name of a setting of the base file sets both. A disabled listener
// is not checked, since it does not start.
func Test_App_InvalidServer(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	override := filepath.Join(t.TempDir(), "override.yaml")
	require.NoError(t, os.WriteFile(override, []byte("servers:\n  wfe:\n    timeout:\n      request: 5s\n"), 0600))

	args := []string{"--dry-run", "--cfg", cfgFile, "--cfg-override", override}
	app := NewApp(args)
	err = app.Run(nil)
	assert.EqualError(t, err, "invalid configuration of the wfe server: timeout: set shutdown or its former name request, not both")
	_ = app.Close()

	app = NewApp(append(args, "--wfe-listen-url", "none"))
	require.NoError(t, app.loadConfig())
	require.NoError(t, app.Close())
}

// Test_App_IdentityMap refuses to start with an operator that no login can be:
// a listener compares an address in lower case with the email mapping as it is
// written. It refuses an identity under two roles of one method too, which an
// override adds to the roles of the base file, and an empty entry. The mapping
// of a listener or of a login method that is off is not checked, since nothing
// reads it.
func Test_App_IdentityMap(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	const refused = `matches no address: write the email in lower case, without white space around it`
	for _, tc := range []struct {
		name     string
		override string
		args     []string
		err      string
	}{
		{
			name:     "lower_case",
			override: "servers: {wfe: {identity_map: {jwt_dpop: {roles: {trustyca-admin: [operator@example.com]}}}}}",
		},
		{
			name:     "dpop",
			override: "servers: {wfe: {identity_map: {jwt_dpop: {roles: {trustyca-admin: [operator@example.com, Second@Example.com]}}}}}",
			err:      `invalid configuration of the wfe server: identity_map.jwt_dpop.roles."trustyca-admin": "Second@Example.com" ` + refused,
		},
		{
			name:     "bearer",
			override: "servers: {wfe: {identity_map: {jwt: {roles: {trustyca-admin: [Operator@example.com]}}}}}",
			err:      `invalid configuration of the wfe server: identity_map.jwt.roles."trustyca-admin": "Operator@example.com" ` + refused,
		},
		{
			name:     "admin_listener",
			override: "servers: {admin: {identity_map: {jwt_dpop: {enabled: true, roles: {trustyca-admin: [Operator@example.com]}}}}}",
			err:      `invalid configuration of the admin server: identity_map.jwt_dpop.roles."trustyca-admin": "Operator@example.com" ` + refused,
		},
		{
			// the base file has it under trustyca-admin
			name:     "certificate_under_two_roles",
			override: "servers: {wfe: {identity_map: {tls: {roles: {user: [spiffe://trustyca/admin]}}}}}",
			err:      `invalid configuration of the wfe server: identity_map.tls.roles: "spiffe://trustyca/admin" is listed under "trustyca-admin" and "user": list it under one role`,
		},
		{
			name:     "empty_entry",
			override: "servers: {wfe: {identity_map: {jwt_dpop: {role_claim: sub, roles: {trustyca-admin: ['']}}}}}",
			err:      `invalid configuration of the wfe server: identity_map.jwt_dpop.roles."trustyca-admin": an entry is empty and names no identity: set it or remove it`,
		},
		{
			name:     "certificate_method_off",
			override: "servers: {wfe: {identity_map: {tls: {enabled: false, roles: {user: [spiffe://trustyca/admin]}}}}}",
		},
		{
			name:     "method_off",
			override: "servers: {backend: {identity_map: {jwt_dpop: {roles: {trustyca-admin: [Operator@example.com]}}}}}",
		},
		{
			name:     "listener_off",
			override: "servers: {wfe: {identity_map: {jwt_dpop: {roles: {trustyca-admin: [Operator@example.com]}}}}}",
			args:     []string{"--wfe-listen-url", "none"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			override := filepath.Join(t.TempDir(), "override.yaml")
			require.NoError(t, os.WriteFile(override, []byte(tc.override+"\n"), 0600))

			app := NewApp(append([]string{"--dry-run", "--cfg", cfgFile, "--cfg-override", override}, tc.args...))
			err := app.loadConfig()
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}
			require.NoError(t, app.Close())
		})
	}
}

// Test_App_RedirectDomains refuses an entry of auth.allowed_redirect_domains
// that matches no redirect URL as it is written, before anything starts. Only
// the auth service of an enabled listener reads the entries.
func Test_App_RedirectDomains(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	const (
		capitals = "auth: {allowed_redirect_domains: [localhost, App.example.com]}\n"
		refused  = `auth.allowed_redirect_domains: "App.example.com" matches no redirect URL: write the host in lower case, without white space`
	)
	for _, tc := range []struct {
		name     string
		override string
		args     []string
		err      string
	}{
		{
			name:     "lower_case",
			override: "auth: {allowed_redirect_domains: [localhost, app.example.com]}",
		},
		{
			name:     "capitals",
			override: capitals,
			err:      refused,
		},
		{
			name:     "white_space",
			override: "auth: {allowed_redirect_domains: ['app.example.com ']}",
			err:      `auth.allowed_redirect_domains: "app.example.com " matches no redirect URL: write the host in lower case, without white space`,
		},
		{
			name:     "empty_entry",
			override: "auth: {allowed_redirect_domains: ['']}",
			err:      "auth.allowed_redirect_domains: an entry is empty and names no host: set it to a host name",
		},
		{
			name:     "only_server_with_auth",
			override: capitals,
			args:     []string{"--only-server", config.WFEServerName},
			err:      refused,
		},
		{
			name:     "only_server_without_auth",
			override: capitals,
			args:     []string{"--only-server", config.AIAServerName},
		},
		{
			name:     "listener_without_auth",
			override: capitals + "servers: {wfe: {services: [status]}}",
		},
		{
			name:     "listener_off",
			override: capitals,
			args:     []string{"--wfe-listen-url", "none"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			override := filepath.Join(t.TempDir(), "override.yaml")
			require.NoError(t, os.WriteFile(override, []byte(tc.override+"\n"), 0600))

			app := NewApp(append([]string{"--dry-run", "--cfg", cfgFile, "--cfg-override", override}, tc.args...))
			err := app.loadConfig()
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}
			require.NoError(t, app.Close())
		})
	}
}

// Test_App_ShippedConfigurations checks the configurations of etc/dev as a
// start does. The files with the connection of a DB are not in the repository:
// each is written when its DB is created, so the test has its own, in a folder
// that takes the place of etc/dev in the values of the configurations. No DB is
// opened.
func Test_App_ShippedConfigurations(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	overrides, err := filepath.Glob(filepath.Join(filepath.Dir(cfgFile), "trustyca-config.*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, overrides)

	const sqlConn = "postgres://trustyca@localhost"
	configDir := t.TempDir()
	for _, name := range []string{"sql-conn-trustycadb.unittest.txt", "sql-conn-trustycadb.dev.txt"} {
		require.NoError(t, os.WriteFile(filepath.Join(configDir, name), []byte(sqlConn+"\n"), 0600))
	}

	for _, override := range append(overrides, "") {
		// without an override the base file is loaded alone
		t.Run(filepath.Base(cmp.Or(override, cfgFile)), func(t *testing.T) {
			// a host name without an entry in the hostmap
			t.Setenv("TRUSTYCA_HOSTNAME", "shipped")
			t.Setenv("TRUSTYCA_CONFIG_DIR", configDir)
			t.Setenv("TRUSTYCA_SQL_CONN", sqlConn)
			args := []string{"--dry-run", "--cfg", cfgFile}
			if override != "" {
				args = append(args, "--cfg-override", override)
			}
			app := NewApp(args)
			if assert.NoError(t, app.loadConfig()) {
				assert.Equal(t, sqlConn, app.cfg.SQL.DataSource)
			}
			require.NoError(t, app.Close())
		})
	}
}

// Test_App_DryRun_OAuth2Clients covers the file of auth.oauth2_clients: the dry
// run refuses what the start refuses, with the error of the start, and accepts
// what it accepts. Only the auth service of an enabled listener reads the file.
func Test_App_DryRun_OAuth2Clients(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	const (
		secret = "not-to-be-shown"
		broken = "clients: [\n"
		// ends a start that passed the listeners
		unknownTask = "tasks: [{name: unknown}]\n"
		// stands for a configuration that names no file
		noFile = "-"
		// an environment variable that nothing sets
		unsetEnv = "TRUSTYCA_TEST_UNSET_CLIENT_SECRET"
	)
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.yaml")
	wfe := []string{"--wfe-listen-url", testutils.CreateURL("http", "localhost"), "--aia-listen-url", "none"}

	for _, tc := range []struct {
		name string
		// clients is the content of the file, which is missing when it is
		// empty
		clients  string
		override string
		args     []string
		// err is the whole error, or errPrefix the part before the text of
		// the operating system or of the YAML library
		err       string
		errPrefix string
		// cause is the sentinel under errPrefix, when there is one
		cause error
	}{
		{
			name:      "missing",
			args:      wfe,
			errPrefix: "auth.oauth2_clients: unable to read file: ",
			cause:     os.ErrNotExist,
		},
		{
			name:      "malformed",
			clients:   broken,
			args:      wfe,
			errPrefix: "auth.oauth2_clients: unable parse YAML: " + filepath.Join(dir, "malformed.yaml") + ": ",
		},
		{
			name:    "environment_not_set",
			clients: "clients:\n  - {provider_id: google, client_secret: 'env://" + unsetEnv + "'}\n",
			args:    wfe,
			err:     "auth.oauth2_clients: environment variable not set: " + unsetEnv,
		},
		{
			name:      "only_server_with_auth",
			clients:   broken,
			args:      []string{"--only-server", config.WFEServerName},
			errPrefix: "auth.oauth2_clients: unable parse YAML: " + filepath.Join(dir, "only_server_with_auth.yaml") + ": ",
		},
		{
			// --only-server leaves the addresses of the configuration
			name:     "only_server_without_auth",
			clients:  broken,
			override: "servers: {aia: {listen_urls: ['" + testutils.CreateURL("http", "localhost") + "']}}\n",
			args:     []string{"--only-server", config.AIAServerName},
		},
		{
			name: "domain_of_two_clients",
			clients: "clients:\n" +
				"  - {provider_id: google, client_secret: " + secret + ", domains: [example.com]}\n" +
				"  - {provider_id: github, client_secret: " + secret + ", domains: [Example.com]}\n",
			args: wfe,
			err:  `auth.oauth2_clients: domain "example.com" is listed by the clients "google" and "github": list it in one client`,
		},
		{
			// refused by the registry of the clients, not by the loader
			name: "provider_of_two_clients",
			clients: "clients:\n" +
				"  - {provider_id: google, client_secret: " + secret + "}\n" +
				"  - {provider_id: google, client_secret: " + secret + "}\n",
			args: wfe,
			err:  "OAuth provider already registered: google",
		},
		{
			name:    "valid",
			clients: "clients:\n  - {provider_id: google, client_secret: " + secret + "}\n",
			args:    wfe,
		},
		{
			name:    "no_file",
			clients: noFile,
			args:    wfe,
		},
		{
			name:     "listener_without_auth",
			clients:  broken,
			override: "servers: {wfe: {services: [status]}}\n",
			args:     wfe,
		},
		{
			name:    "auth_listener_off",
			clients: broken,
			args:    []string{"--wfe-listen-url", "none", "--aia-listen-url", testutils.CreateURL("http", "localhost")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientsFile := missing
			switch tc.clients {
			case "":
			case noFile:
				clientsFile = ""
			default:
				clientsFile = filepath.Join(dir, tc.name+".yaml")
				require.NoError(t, os.WriteFile(clientsFile, []byte(tc.clients), 0600))
			}
			run := func(override string, args ...string) error {
				t.Helper()
				file := filepath.Join(t.TempDir(), "override.yaml")
				override += tc.override + "auth: {oauth2_clients: '" + clientsFile + "'}\n"
				require.NoError(t, os.WriteFile(file, []byte(override), 0600))
				app := NewApp(slices.Concat(args, tc.args, []string{
					"--cfg", cfgFile,
					"--cfg-override", file,
					"--backend-listen-url", "none",
				}))
				defer func() { assert.NoError(t, app.Close()) }()
				err := app.Run(nil)
				if err != nil {
					assert.NotContains(t, fmt.Sprintf("%+v", err), secret)
				}
				// the container adds where it needed the clients
				return dig.RootCause(err)
			}

			dryErr := run("", "--dry-run")
			startErr := run(unknownTask)
			if tc.err != "" || tc.errPrefix != "" {
				require.Error(t, dryErr)
				assert.EqualError(t, startErr, dryErr.Error(), "the error of the dry run")
				if tc.err != "" {
					assert.EqualError(t, dryErr, tc.err)
				} else {
					assert.True(t, strings.HasPrefix(dryErr.Error(), tc.errPrefix), "%v", dryErr)
				}
				if tc.cause != nil {
					assert.ErrorIs(t, dryErr, tc.cause)
				}
				return
			}
			assert.NoError(t, dryErr)
			assert.EqualError(t, startErr, "task not registered: unknown", "the listeners started")
		})
	}
}

// Test_App_RefusedConfiguration asks twice for a configuration that is refused:
// the App does not keep it, wherever the load fails
func Test_App_RefusedConfiguration(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	for _, tc := range []struct {
		name     string
		override string
		args     []string
		err      string
	}{
		{
			name:     "listener",
			override: "servers: {wfe: {timeout: {request: 5s}}}",
			err:      "invalid configuration of the wfe server: timeout: set shutdown or its former name request, not both",
		},
		{
			name:     "identity_map",
			override: "servers: {wfe: {identity_map: {jwt_dpop: {roles: {trustyca-admin: ['']}}}}}",
			err:      `invalid configuration of the wfe server: identity_map.jwt_dpop.roles."trustyca-admin": an entry is empty and names no identity: set it or remove it`,
		},
		{
			name:     "redirect_domain",
			override: "auth: {allowed_redirect_domains: [App.example.com]}",
			err:      `auth.allowed_redirect_domains: "App.example.com" matches no redirect URL: write the host in lower case, without white space`,
		},
		{
			name:     "server_name",
			override: "servers: {other: {disabled: true}}",
			err:      "unknows server name in configuration: other",
		},
		{
			name:     "flag",
			override: "tasks: []",
			args:     []string{"--client-cert", "/tmp/client.pem"},
			err:      "--client-cert, --client-key and --client-trusted-ca are not supported: set client_tls of the clients in the configuration",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			override := filepath.Join(t.TempDir(), "override.yaml")
			require.NoError(t, os.WriteFile(override, []byte(tc.override+"\n"), 0600))
			app := NewApp(append([]string{"--dry-run", "--cfg", cfgFile, "--cfg-override", override}, tc.args...))
			for range 2 {
				cfg, err := app.Configuration()
				assert.EqualError(t, err, tc.err)
				assert.Nil(t, cfg)
			}
			assert.EqualError(t, app.Run(nil), tc.err)
			require.NoError(t, app.Close())
		})
	}
}

// Test_App_ListenerWithoutSettings refuses a listener that is a key without a
// value, whether it is enabled or not: the start and the dry run name it
func Test_App_ListenerWithoutSettings(t *testing.T) {
	const refused = "invalid configuration of the wfe server: it has no settings"
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	empty := filepath.Join(t.TempDir(), "empty.yaml")
	require.NoError(t, os.WriteFile(empty, []byte("servers:\n  wfe:\n"), 0600))

	for _, tc := range []struct {
		name string
		args []string
		cfg  *config.Configuration
	}{
		{
			name: "file",
			args: []string{"--cfg", empty},
		},
		{
			name: "override",
			args: []string{"--cfg", cfgFile, "--cfg-override", empty},
		},
		{
			name: "disabled",
			args: []string{"--cfg", cfgFile, "--cfg-override", empty, "--wfe-listen-url", "none"},
		},
		{
			name: "with_configuration",
			cfg: &config.Configuration{
				HTTPServers: map[string]*gserver.Config{
					config.WFEServerName: nil,
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range [][]string{nil, {"--dry-run"}} {
				app := NewApp(slices.Concat(mode, tc.args)).WithConfiguration(tc.cfg)
				cfg, err := app.Configuration()
				assert.EqualError(t, err, refused)
				assert.Nil(t, cfg)
				assert.EqualError(t, app.Run(nil), refused)
				require.NoError(t, app.Close())
			}
		})
	}
}

// Test_App_RepeatedLoad loads a refused configuration again and again: the logs
// are set up once, with one closer and one formatter
func Test_App_RepeatedLoad(t *testing.T) {
	logDir := t.TempDir()
	app := NewApp([]string{"--log-dir", logDir}).WithConfiguration(&config.Configuration{
		HTTPServers: map[string]*gserver.Config{
			"other": {},
		},
	})
	_, err := app.Configuration()
	require.EqualError(t, err, "unknows server name in configuration: other")
	formatter := xlog.GetFormatter()
	for range 2 {
		_, err = app.Configuration()
		require.EqualError(t, err, "unknows server name in configuration: other")
	}
	assert.Len(t, app.closers, 1)
	assert.Same(t, formatter, xlog.GetFormatter())

	require.NoError(t, app.Close())
	assert.NotSame(t, formatter, xlog.GetFormatter(), "the closer of the logs restores the formatter")
	assert.FileExists(t, filepath.Join(logDir, "trusty.log"))
}

// Test_App_WithConfiguration covers a configuration that is not loaded from a
// file: it is checked as one that is, with the arguments of the App applied
// first
func Test_App_WithConfiguration(t *testing.T) {
	newConfig := func(t *testing.T) *config.Configuration {
		t.Helper()
		cfg, err := testutils.LoadConfig("UNIT_TEST")
		require.NoError(t, err)
		return cfg
	}

	t.Run("refused", func(t *testing.T) {
		const refused = `invalid configuration of the wfe server: identity_map.jwt_dpop.roles."trustyca-admin": "Operator@example.com" matches no address: write the email in lower case, without white space around it`
		cfg := newConfig(t)
		cfg.HTTPServers[config.WFEServerName].IdentityMap.DPoP.Roles[operatorRole] = []string{"Operator@example.com"}

		app := NewApp(nil).WithConfiguration(cfg)
		for range 2 {
			kept, err := app.Configuration()
			assert.EqualError(t, err, refused)
			assert.Nil(t, kept)
		}
		assert.EqualError(t, app.Run(nil), refused)
		require.NoError(t, app.Close())

		// a listener that the arguments disable is not checked
		app = NewApp([]string{"--wfe-listen-url", "none"}).WithConfiguration(cfg)
		kept, err := app.Configuration()
		require.NoError(t, err)
		assert.Same(t, cfg, kept)
		assert.True(t, kept.HTTPServers[config.WFEServerName].Disabled)
		require.NoError(t, app.Close())
	})

	t.Run("partial", func(t *testing.T) {
		cfg := &config.Configuration{}
		app := NewApp(nil).WithConfiguration(cfg)
		kept, err := app.Configuration()
		require.NoError(t, err)
		assert.Same(t, cfg, kept)

		// another one replaces it
		cfg = newConfig(t)
		kept, err = app.WithConfiguration(cfg).Configuration()
		require.NoError(t, err)
		assert.Same(t, cfg, kept)
		require.NoError(t, app.Close())
	})

	t.Run("dry_run", func(t *testing.T) {
		app := NewApp([]string{"--dry-run"}).WithConfiguration(newConfig(t))
		assert.NoError(t, app.Run(nil))
		require.NoError(t, app.Close())
	})
}

// Test_App_WithConfiguration_Container replaces a configuration that the
// container resolved: the dry run loads the OAuth2 clients of the new one, and
// Close closes the DB of each container
func Test_App_WithConfiguration_Container(t *testing.T) {
	cfg, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	app := NewApp([]string{"--dry-run"}).WithConfiguration(cfg)
	former, err := app.Container()
	require.NoError(t, err)
	var providers []db.Provider
	require.NoError(t, former.Invoke(func(resolved *config.Configuration, _ *oauth2client.Provider, p db.Provider) {
		assert.Same(t, cfg, resolved)
		providers = append(providers, p)
	}))

	replaced, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	replaced.Auth.OAuth2Clients = filepath.Join(t.TempDir(), "missing.yaml")
	require.Contains(t, replaced.HTTPServers[config.WFEServerName].Services, "auth")
	err = dig.RootCause(app.WithConfiguration(replaced).Run(nil))
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.True(t, strings.HasPrefix(err.Error(), "auth.oauth2_clients: unable to read file: "), "%v", err)

	current, err := app.Container()
	require.NoError(t, err)
	assert.NotSame(t, former, current)
	require.NoError(t, current.Invoke(func(resolved *config.Configuration, p db.Provider) {
		assert.Same(t, replaced, resolved)
		providers = append(providers, p)
	}))
	assert.NotSame(t, providers[0], providers[1])

	require.NoError(t, app.Close())
	for _, p := range providers {
		var one int
		err = p.QueryRowContext(t.Context(), "SELECT 1").Scan(&one)
		assert.EqualError(t, err, "sql: database is closed")
	}
}

// Test_App_LogLevels sets the log levels of a configuration when it passed its
// checks: one that is refused leaves the levels of the process as they were.
// The repository of the logger is the test's own.
func Test_App_LogLevels(t *testing.T) {
	const repo = "github.com/effective-security/trustyca/server/app/levels_test"
	levels := xlog.NewPackageLogger(repo, "levels")
	// a configuration with levels for every repository changes them too
	xlog.SetRepoLogLevel(repo, xlog.INFO)
	require.False(t, levels.LevelAt(xlog.DEBUG))
	cfg := &config.Configuration{
		LogLevels: []xlog.RepoLogLevel{
			{
				Repo:    repo,
				Package: "*",
				Level:   "DEBUG",
			},
		},
		HTTPServers: map[string]*gserver.Config{
			config.WFEServerName: nil,
		},
	}
	app := NewApp(nil).WithConfiguration(cfg)
	_, err := app.Configuration()
	require.EqualError(t, err, "invalid configuration of the wfe server: it has no settings")
	assert.False(t, levels.LevelAt(xlog.DEBUG), "the levels of a refused configuration")

	delete(cfg.HTTPServers, config.WFEServerName)
	_, err = app.Configuration()
	require.NoError(t, err)
	assert.True(t, levels.LevelAt(xlog.DEBUG))
	require.NoError(t, app.Close())
}

func Test_AppInitWithRun(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	c := &closer{}
	app := NewApp([]string{
		"--dry-run",
		"--cfg", cfgFile,
		"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
		"--backend-listen-url", testutils.CreateURL("http", "localhost"),
		"--aia-listen-url", testutils.CreateURL("http", "localhost"),
	})

	app.OnClose(c)

	err = app.Run(nil)
	require.NoError(t, err)

	// the dry run opened the DB to check its schema
	var provider db.Provider
	require.NoError(t, app.container.Invoke(func(p db.Provider) { provider = p }))
	require.NoError(t, app.Close())
	assert.True(t, c.closed)
	var one int
	err = provider.QueryRowContext(t.Context(), "SELECT 1").Scan(&one)
	assert.EqualError(t, err, "sql: database is closed")
}

func Test_AppInitWithCfg(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	cpuf := path.Join(testDirPath, "profiler")
	defer os.Remove(cpuf)

	c := &closer{}
	app := NewApp([]string{
		"--dry-run",
		"--cfg", cfgFile,
		"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
		"--backend-listen-url", testutils.CreateURL("http", "localhost"),
		"--aia-listen-url", testutils.CreateURL("http", "localhost"),
	})
	app.OnClose(c)

	err = app.loadConfig()
	require.NoError(t, err)

	_, err = app.containerFactory()
	require.NoError(t, err)

	require.NoError(t, app.Close())
	assert.True(t, c.closed)
}

// Test_App_CloseWaitsForTasks fails the start of an app after a task began its
// first run: the run ends before the app closes the DB it uses
func Test_App_CloseWaitsForTasks(t *testing.T) {
	const taskName = "test_db_user"
	// long enough to be in flight when Run returns
	const transactions = 200
	type result struct {
		completed int
		err       error
	}
	done := make(chan result, 1)
	trustyTasks.Factories[taskName] = func(s tasks.Scheduler, name, schedule string, _ ...string) any {
		return func(p db.Provider) error {
			task, err := tasks.NewTask(schedule)
			if err != nil {
				return err
			}
			task.Do(name, func() {
				var res result
				defer func() { done <- res }()
				for range transactions {
					tx, err := p.BeginTx(context.Background(), nil)
					if err == nil {
						err = tx.Rollback()
					}
					if err != nil {
						res.err = err
						return
					}
					res.completed++
				}
			})
			s.Add(task)
			go task.Run()
			return nil
		}
	}
	t.Cleanup(func() { delete(trustyTasks.Factories, taskName) })

	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	app := NewApp([]string{
		"--cfg", cfgFile,
		"--wfe-listen-url", "none",
		"--admin-listen-url", "none",
		"--backend-listen-url", "none",
		"--aia-listen-url", "none",
	})
	require.NoError(t, app.loadConfig())
	app.cfg.Tasks = []config.Task{
		{
			Name:     taskName,
			Schedule: "every 1 hour",
		},
		{
			Name: "unknown",
		},
	}
	err = app.Run(nil)
	assert.EqualError(t, err, "task not registered: unknown")
	require.NoError(t, app.Close())
	select {
	case res := <-done:
		assert.NoError(t, res.err, "the DB was closed under the run")
		assert.Equal(t, transactions, res.completed)
	case <-time.After(10 * time.Second):
		require.Fail(t, "the task did not run")
	}
}

// Test_waitTasks covers the bound of the wait: a run in flight and a first run
// that has not begun are waited for until the timeout
func Test_waitTasks(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	task, err := tasks.NewTask("every 1 hour")
	require.NoError(t, err)
	task.Do("blocked", func() {
		close(started)
		<-release
	})
	s := tasks.NewScheduler().Add(task)

	const timeout = 50 * time.Millisecond
	start := time.Now()
	waitTasks(s, timeout)
	assert.GreaterOrEqual(t, time.Since(start), timeout, "the first run has not begun")

	go task.Run()
	<-started
	start = time.Now()
	waitTasks(s, timeout)
	assert.GreaterOrEqual(t, time.Since(start), timeout, "the run is in flight")
	assert.True(t, task.IsRunning())

	// the wait for a run counts toward the grace of the shutdown
	app := &App{scheduler: s}
	time.AfterFunc(4*timeout, func() { close(release) })
	assert.GreaterOrEqual(t, app.stopServers(), timeout)
	assert.False(t, task.IsRunning())
}

func Test_AppInstance_StartStop(t *testing.T) {
	// the software keys in the dev DB are wrapped under the seed of the
	// environment: every process that uses that DB has the same seed
	testutils.SetDataProtectionSeed(t)
	cfgPath, err := filepath.Abs(projFolder + "etc/dev/" + config.ConfigFileName)
	require.NoError(t, err)

	sigs := make(chan os.Signal, 2)
	app := NewApp([]string{
		"--log-std",
		"--cfg", cfgPath,
		"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
		"--backend-listen-url", testutils.CreateURL("http", "localhost"),
		"--aia-listen-url", testutils.CreateURL("http", "localhost"),
	}).WithSignal(sigs)
	defer app.Close()

	var wg sync.WaitGroup
	startedCh := make(chan bool)

	var expError error
	wg.Add(1)
	go func() {
		defer wg.Done()

		expError = app.Run(startedCh)
		if expError != nil {
			t.Log(expError.Error())
			startedCh <- false
		}
	}()

	// wait for start
	select {
	case ret := <-startedCh:
		if assert.True(t, ret, "server NOT started") {
			t.Log("server started")
			// trigger stop
			sigs <- syscall.SIGUSR2
			sigs <- syscall.SIGTERM
			t.Log("server stopping...")
		}

	case <-time.After(10 * time.Second):
		t.Log("failed to start")
		require.True(t, false, "failed to start")
		break
	}

	// wait for stop
	wg.Wait()

	require.NoError(t, expError)
}

// Test_AppInstance_WebRole starts the listeners of a web pod (DESIGN.md
// section 2.2) under a configuration whose key provider of the authorities
// does not exist: the wfe and aia listeners start, because only the
// backend service and the crl_renewal and key_provider_check tasks build the
// issuer registry, which loads the key providers, while a process that runs the backend
// service fails to start on them
func Test_AppInstance_WebRole(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgPath, err := filepath.Abs(projFolder + "etc/dev/" + config.ConfigFileName)
	require.NoError(t, err)
	override := filepath.Join(t.TempDir(), "web-role.yaml")
	require.NoError(t, os.WriteFile(override, []byte(`
metrics:
  disabled: true
tasks: []
ca:
  key_providers:
    - name: missing
      config: /nonexistent/trustyca/kms.yaml
`), 0o600))

	start := func(backendURL string) error {
		sigs := make(chan os.Signal, 2)
		app := NewApp([]string{
			"--log-std",
			"--cfg", cfgPath,
			"--cfg-override", override,
			"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
			"--backend-listen-url", backendURL,
			"--aia-listen-url", testutils.CreateURL("http", "localhost"),
		}).WithSignal(sigs)
		defer app.Close()

		startedCh := make(chan bool, 1)
		errCh := make(chan error, 1)
		go func() {
			errCh <- app.Run(startedCh)
		}()
		select {
		case <-startedCh:
			sigs <- syscall.SIGTERM
			return <-errCh
		case err := <-errCh:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("timeout")
		}
	}

	// a web pod: wfe and aia, no backend
	require.NoError(t, start("none"))

	// a signing pod needs the key providers of its authorities
	err = start(testutils.CreateURL("http", "localhost"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca.key_providers: unable to load missing")
	assert.Contains(t, err.Error(), "/nonexistent/trustyca/kms.yaml")
}

// Test_AppInstance_DPoPReplay calls the wfe of a running app with a DPoP token:
// a proof is accepted once, for the external URL of the listener and with the
// hash of the token. A page of the UI is public, and a path without a rule is
// not.
func Test_AppInstance_DPoPReplay(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgPath, err := filepath.Abs(projFolder + "etc/dev/" + config.ConfigFileName)
	require.NoError(t, err)

	wfeURL := testutils.CreateURL("http", "localhost")
	sigs := make(chan os.Signal, 2)
	app := NewApp([]string{
		"--log-std",
		"--cfg", cfgPath,
		"--wfe-listen-url", wfeURL,
		"--backend-listen-url", testutils.CreateURL("http", "localhost"),
		"--aia-listen-url", testutils.CreateURL("http", "localhost"),
	}).WithSignal(sigs)
	defer app.Close()

	startedCh := make(chan bool, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- app.Run(startedCh)
	}()
	select {
	case <-startedCh:
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.Fail(t, "failed to start")
	}
	defer func() {
		sigs <- syscall.SIGTERM
		assert.NoError(t, <-errCh)
	}()

	idm := app.cfg.HTTPServers[config.WFEServerName].IdentityMap
	external, err := url.Parse(idm.DPoP.ExternalURL)
	require.NoError(t, err)
	require.NotEmpty(t, external.Host)
	external.Path = pb.PathForStatusCaller

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	proofs, err := dpop.NewSigner(key)
	require.NoError(t, err)
	var token string
	require.NoError(t, app.container.Invoke(func(signer jwt.Signer) error {
		now := time.Now()
		token, err = signer.Sign(t.Context(), jwt.MapClaims{
			"jti":   guid.MustCreate(),
			"iss":   signer.Issuer(),
			"aud":   idm.DPoP.Audience,
			"sub":   "7",
			"email": idm.DPoP.Roles[operatorRole][0],
			"iat":   now.Unix(),
			"nbf":   now.Unix(),
			"exp":   now.Add(time.Minute).Unix(),
			"cnf":   map[string]any{"jkt": proofs.JWKThumbprint()},
		})
		return err
	}))

	client := &http.Client{Timeout: 10 * time.Second}
	get := func(path, proof string) (int, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, wfeURL+path, nil)
		require.NoError(t, err)
		if proof != "" {
			r.Header.Set(header.Authorization, header.DPoP+" "+token)
			r.Header.Set(header.DPoP, proof)
		}
		res, err := client.Do(r)
		require.NoError(t, err)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, string(body)
	}
	proofFor := func(u *url.URL, claims any) string {
		t.Helper()
		proof, err := proofs.Sign(t.Context(), http.MethodGet, u, claims)
		require.NoError(t, err)
		return proof
	}
	ath := map[string]any{dpop.ClaimAccessTokenHash: dpop.AccessTokenHash(token)}

	proof := proofFor(external, ath)
	status, body := get(pb.PathForStatusCaller, proof)
	require.Equal(t, http.StatusOK, status, body)
	assert.Contains(t, body, operatorRole)
	status, _ = get(pb.PathForStatusCaller, proof)
	assert.Equal(t, http.StatusUnauthorized, status, "a replayed proof")
	status, body = get(pb.PathForStatusCaller, proofFor(external, ath))
	assert.Equal(t, http.StatusOK, status, "another proof: %s", body)

	status, _ = get(pb.PathForStatusCaller, proofFor(external, nil))
	assert.Equal(t, http.StatusUnauthorized, status, "a proof without the hash of the token")
	received, err := url.Parse(wfeURL + pb.PathForStatusCaller)
	require.NoError(t, err)
	status, _ = get(pb.PathForStatusCaller, proofFor(received, ath))
	assert.Equal(t, http.StatusUnauthorized, status, "a proof for the host of the request")

	status, _ = get("/", "")
	assert.Equal(t, http.StatusOK, status)
	status, _ = get("/unlisted", "")
	assert.Equal(t, http.StatusUnauthorized, status)
}

type closer struct {
	closed bool
}

func (c *closer) Close() error {
	if c.closed {
		return errors.New("already closed")
	}
	c.closed = true
	return nil
}
