package app

import (
	"bytes"
	"cmp"
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/server/appcontainer"
	trustyTasks "github.com/effective-security/trustyca/server/tasks"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/x/guid"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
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
// run refuses what the start refuses, with the cause of the start, and accepts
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

// noMigrations is the override of a test that builds the container of the
// configuration of etc/dev more than once: the DB runs no migration. A run
// of the migrations keeps a connection of the database after the DB is
// closed, so a table of such containers would keep one for each. The
// migrations of the configuration run in the tests of a started instance
// (Test_AppInstance_StartStop).
const noMigrations = "sql: {migrations_dir: ''}\n"

// requireNoMigrations checks that the configuration of the app, which has
// the override noMigrations, names no migrations
func requireNoMigrations(t *testing.T, app *App) {
	t.Helper()
	require.NotNil(t, app.cfg, "the configuration is loaded")
	require.Empty(t, app.cfg.SQL.MigrationsDir)
}

// Test_App_DryRun_Start compares the dry run with the start for what a start
// refuses after the configuration: a service or a task without a factory, and
// what a constructor of the container refuses when a service of an enabled
// listener asks for it. The dry run ends with the cause of the start, the one
// of the first check that fails in the order of the start, and it passes what
// the start gets past. The cache of the configuration is a Redis, which the
// dry run does not build, and the issuer registry is never built by it: their
// checks and what they take are compared as well.
func Test_App_DryRun_Start(t *testing.T) {
	// the AWS SDK of a crypto provider needs credentials to load
	t.Setenv("AWS_ACCESS_KEY_ID", "notused")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "notused")
	t.Setenv("AWS_DEFAULT_REGION", "us-west-2")
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	const (
		// ends a start that passed the listeners
		unknownTask = "tasks: [{name: unknown}]\n"
		noService   = `service factory is not registered: "nosuch"`
		// a task that the start makes before a refused one: it does nothing,
		// since the DB is shared with the tests of other packages, whose CRLs a
		// real task would publish
		noTask = "test_nothing"
	)
	trustyTasks.Factories[noTask] = func(tasks.Scheduler, string, string, ...string) any {
		return func() {}
	}
	t.Cleanup(func() { delete(trustyTasks.Factories, noTask) })
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.yaml")
	broken := filepath.Join(dir, "broken.yaml")
	require.NoError(t, os.WriteFile(broken, []byte("clients: [\n"), 0600))
	brokenClients := "auth: {oauth2_clients: '" + broken + "'}\n"
	// a file of the token provider with an entry of keys without a value
	nullKey := filepath.Join(dir, "null-key.yaml")
	require.NoError(t, os.WriteFile(nullKey, []byte("issuer: trustyca\nkid: \"1\"\nkeys: [null]\n"), 0600))
	// and with an entry that has no seed: a key needs one
	noSeed := filepath.Join(dir, "no-seed.yaml")
	require.NoError(t, os.WriteFile(noSeed, []byte("issuer: trustyca\nkid: \"1\"\nkeys:\n  - id: \"1\"\n"), 0600))
	// a file of the token provider that loads, a file of one line and a
	// private key, each with a text that no error has, for the settings that
	// name them by a reference and so hold their content
	provider := filepath.Join(dir, "provider.yaml")
	require.NoError(t, os.WriteFile(provider, []byte("issuer: trustyca\nkid: \"1\"\nkeys:\n  - id: \"1\"\n    seed: t0ken-s3cret\n"), 0600))
	oneLine := filepath.Join(dir, "one-line.txt")
	require.NoError(t, os.WriteFile(oneLine, []byte("t0ken-s3cret\n"), 0600))
	privateKey := filepath.Join(dir, "private-key.pem")
	require.NoError(t, os.WriteFile(privateKey, []byte("-----BEGIN PRIVATE KEY-----\nt0ken-s3cret\n-----END PRIVATE KEY-----\n"), 0600))
	certificate := filepath.Join(dir, "certificate.pem")
	require.NoError(t, os.WriteFile(certificate, []byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), 0600))
	const notAPath = ": a path is expected, not the content of a file: the value has a line break or another control character"
	// serverTLS is an override with a file of the TLS of the wfe that is
	// written as a reference
	serverTLS := func(setting string) string {
		return "servers: {wfe: {server_tls: {" + setting + ": 'file://" + privateKey + "'}}}\n"
	}
	// the error of the operating system for a file that is not there
	notThere := syscall.ENOENT.Error()
	// and with a seed that its loader refuses: no error has the seed
	openVariable := filepath.Join(dir, "open-variable.yaml")
	require.NoError(t, os.WriteFile(openVariable, []byte("issuer: trustyca\nkid: \"1\"\nkeys:\n  - id: \"1\"\n    seed: t0ken-s3cret$"+"{\n"), 0600))
	// the configuration of a crypto provider that loads without a connection,
	// and one with a list where the PIN belongs
	kms := filepath.Join(dir, "kms.yaml")
	require.NoError(t, os.WriteFile(kms, []byte("manufacturer: AWSKMS\nmodel: test\nattributes: Endpoint=http://localhost:1,Region=us-west-2\n"), 0600))
	pinList := filepath.Join(dir, "pin-list.yaml")
	require.NoError(t, os.WriteFile(pinList, []byte("manufacturer: AWSKMS\npin: [t0ken-s3cret]\n"), 0600))
	// tokenMethods is an override of a wfe without the auth service, with the
	// token methods of its identity map
	tokenMethods := func(jwt, dpop bool) string {
		return fmt.Sprintf("servers: {wfe: {services: [status], identity_map: {jwt: {enabled: %t}, jwt_dpop: {enabled: %t}}}}\n", jwt, dpop)
	}
	const none = "none"
	listen := func(wfe, backend, aia bool) []string {
		url := func(enabled bool) string {
			if enabled {
				return testutils.CreateURL("http", "localhost")
			}
			return none
		}
		return []string{
			"--wfe-listen-url", url(wfe),
			"--backend-listen-url", url(backend),
			"--aia-listen-url", url(aia),
		}
	}
	wfe := listen(true, false, false)
	// a signing pod
	backend := listen(false, true, false)
	aia := listen(false, false, true)

	for _, tc := range []struct {
		name     string
		override string
		// tasks is the list of the tasks of both runs; without one the dry
		// run has no task, and an unknown one ends the start
		tasks string
		args  []string
		// sql is the sql section of the override in the place of noMigrations
		sql string
		// notLoaded is set when the App refuses the configuration as it loads
		// it, before there is a container
		notLoaded bool
		// noSeed takes the seed of the data protection provider from the
		// environment of both runs
		noSeed bool
		// err is the whole error, or errPrefix the part before the text of
		// the operating system or of a library; a case without them passes
		err       string
		errPrefix string
		// cause is the sentinel under errPrefix, when there is one
		cause error
	}{
		{
			name:     "unknown_service",
			override: "servers: {wfe: {services: [status, nosuch]}}\n",
			args:     wfe,
			err:      noService,
		},
		{
			// the services are taken in their order: the one before the
			// clients of the auth service
			name:     "unknown_service_first",
			override: "servers: {wfe: {services: [nosuch, auth]}}\n" + brokenClients,
			args:     wfe,
			err:      noService,
		},
		{
			name:      "unknown_service_last",
			override:  "servers: {wfe: {services: [auth, nosuch]}}\n" + brokenClients,
			args:      wfe,
			errPrefix: "auth.oauth2_clients: unable parse YAML: " + broken + ": ",
		},
		{
			name:     "unknown_service_of_a_disabled_listener",
			override: "servers: {wfe: {services: [nosuch]}}\n",
			args:     aia,
		},
		{
			name:  "unknown_task",
			tasks: "tasks: [{name: nosuch}]\n",
			args:  wfe,
			err:   "task not registered: nosuch",
		},
		{
			// the listeners come before the tasks
			name:     "unknown_service_and_task",
			override: "servers: {wfe: {services: [nosuch]}}\n",
			tasks:    "tasks: [{name: nosuch}]\n",
			args:     wfe,
			err:      noService,
		},
		{
			name:     "jwt_provider_missing",
			override: "auth: {jwt_provider: '" + missing + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: unable to read file: " + notThere,
			cause:    os.ErrNotExist,
		},
		{
			// the aia listener has no service that signs a token
			name:     "jwt_provider_missing_without_user",
			override: "auth: {jwt_provider: '" + missing + "'}\n",
			args:     aia,
		},
		{
			name:     "cache_provider_unsupported",
			override: "cache: {provider: nosuch}\n",
			args:     wfe,
			err:      "unsupported cache provider: nosuch",
		},
		{
			// the aia listener has no proofs to keep and no authorizer
			name:     "cache_provider_unsupported_without_user",
			override: "cache: {provider: nosuch}\n",
			args:     aia,
		},
		{
			// the cache of a process, which the dry run builds
			name:     "jwt_provider_missing_memory_cache",
			override: "cache: {provider: memory}\nauth: {jwt_provider: '" + missing + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: unable to read file: " + notThere,
			cause:    os.ErrNotExist,
		},
		{
			// neither run panics on it
			name:     "jwt_provider_null_key",
			override: "auth: {jwt_provider: '" + nullKey + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: " + nullKey + ": keys[0] has no value",
		},
		{
			name:     "jwt_provider_null_key_memory_cache",
			override: "cache: {provider: memory}\nauth: {jwt_provider: '" + nullKey + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: " + nullKey + ": keys[0] has no value",
		},
		{
			name:     "jwt_provider_key_without_seed",
			override: "auth: {jwt_provider: '" + noSeed + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: " + noSeed + ": keys[0] has no seed",
		},
		{
			name:     "jwt_provider_seed_with_an_open_variable",
			override: "auth: {jwt_provider: '" + openVariable + "'}\n",
			args:     wfe,
			err: "auth.jwt_provider: " + openVariable + ": cannot be loaded: its content is not valid," +
				" or a variable, a file or a secret that a value of it names cannot be read",
		},
		{
			// one slash is missing: neither run repeats the address, which
			// has a password
			name:     "redis_address_with_credentials",
			override: "cache: {provider: redis, redis: {server: 'redis:/us3r:s3cret@localhost:6379'}}\n",
			args:     wfe,
			err:      "invalid redis address: the database, which is the path or the option db, is not a number from 0",
		},
		{
			// the settings of a Redis are checked, and nothing dials it
			name:      "redis_address_invalid",
			override:  "cache: {provider: redis, redis: {server: 'http://localhost'}}\n",
			args:      wfe,
			errPrefix: "invalid redis address: ",
		},
		{
			name:      "redis_option_invalid",
			override:  "cache: {provider: redis, redis: {server: 'redis://localhost:1?min_idle_conns=few'}}\n",
			args:      wfe,
			errPrefix: "invalid redis address: ",
		},
		{
			name:     "redis_client_tls_missing",
			override: "cache: {redis: {client_tls: {trusted_ca: '" + missing + "'}}}\n",
			args:     wfe,
			err:      "cache.redis.client_tls.trusted_ca: unable to read file: " + notThere,
			cause:    os.ErrNotExist,
		},
		{
			// a setting that names a file, written as a reference to the
			// file: the configuration loader puts the content of the file
			// into the setting, which is not read as a name, and no error
			// has it
			name:     "jwt_provider_reference",
			override: "auth: {jwt_provider: 'file://" + provider + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider" + notAPath,
		},
		{
			// one line passes for a name: the error of the file that is not
			// there has the setting and not its value
			name:     "jwt_provider_reference_of_one_line",
			override: "auth: {jwt_provider: 'file://" + oneLine + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: unable to read file: " + notThere,
			cause:    os.ErrNotExist,
		},
		{
			// beside a certificate that is named by its path
			name:     "redis_client_tls_key_reference",
			override: "cache: {redis: {client_tls: {cert: '" + certificate + "', key: 'file://" + privateKey + "'}}}\n",
			args:     wfe,
			err:      "cache.redis.client_tls.key" + notAPath,
		},
		{
			name:     "oauth2_clients_reference",
			override: "auth: {oauth2_clients: 'file://" + provider + "'}\n",
			args:     wfe,
			err:      "auth.oauth2_clients" + notAPath,
		},
		{
			name:     "profile_catalog_reference",
			override: "ca: {profile_catalog: 'file://" + provider + "'}\n",
			args:     backend,
			err:      "ca.profile_catalog" + notAPath,
		},
		{
			name:     "key_provider_config_reference",
			override: "ca: {key_providers: [{name: issuing, config: 'file://" + provider + "'}]}\n",
			args:     backend,
			err:      "ca.key_providers[0].config" + notAPath,
		},
		{
			name:     "crypto_provider_default_reference",
			override: "crypto_provider: {default: 'file://" + provider + "'}\n",
			args:     wfe,
			err:      "crypto_provider.default" + notAPath,
		},
		{
			name:     "crypto_provider_providers_reference",
			override: "crypto_provider: {default: inmem, providers: ['file://" + provider + "']}\n",
			args:     wfe,
			err:      "crypto_provider.providers[0]" + notAPath,
		},
		{
			name: "migrations_dir_reference",
			sql:  "sql: {migrations_dir: 'file://" + provider + "'}\n",
			args: wfe,
			err:  "sql.migrations_dir" + notAPath,
		},
		{
			// the address of the DB may be a reference, here to a wrong
			// file: neither run repeats what it holds
			name: "data_source_of_another_file",
			sql:  "sql: {migrations_dir: '', data_source: 'file://" + privateKey + "'}\n",
			args: wfe,
			err:  "sql.data_source cannot be parsed as the address of a DB",
		},
		{
			name:      "server_tls_cert_reference",
			override:  serverTLS("cert"),
			args:      wfe,
			notLoaded: true,
			err:       "servers.wfe.server_tls.cert" + notAPath,
		},
		{
			name:      "server_tls_key_reference",
			override:  serverTLS("key"),
			args:      wfe,
			notLoaded: true,
			err:       "servers.wfe.server_tls.key" + notAPath,
		},
		{
			name:      "server_tls_trusted_ca_reference",
			override:  serverTLS("trusted_ca"),
			args:      wfe,
			notLoaded: true,
			err:       "servers.wfe.server_tls.trusted_ca" + notAPath,
		},
		{
			name:      "server_tls_client_ca_reference",
			override:  serverTLS("client_ca"),
			args:      wfe,
			notLoaded: true,
			err:       "servers.wfe.server_tls.client_ca" + notAPath,
		},
		{
			// nothing reads the files of a listener that does not start
			name:     "server_tls_reference_of_a_disabled_listener",
			override: serverTLS("key"),
			args:     aia,
		},
		{
			// the aia service takes the clients, which read their files when
			// they dial
			name:     "client_tls_key_reference",
			override: "clients: [{name: aia, client_tls: {cert: '" + certificate + "', key: 'file://" + privateKey + "'}}]\n",
			args:     aia,
			err:      "clients[0].client_tls.key" + notAPath,
		},
		{
			// the registry of a signing pod takes the data protection
			// provider, and nothing else of the pod asks for it
			name:   "seed_missing_signing_pod",
			args:   backend,
			noSeed: true,
			err:    "TRUSTYCA_DP_SEED not defined",
		},
		{
			name:   "seed_missing_tasks",
			tasks:  "tasks: [{name: key_provider_check, schedule: every 1 hour}]\n",
			args:   aia,
			noSeed: true,
			err:    "TRUSTYCA_DP_SEED not defined",
		},
		{
			// an error of the container comes before the one of the schedule
			name:   "seed_missing_and_schedule_invalid",
			tasks:  "tasks: [{name: key_provider_check, schedule: nope}]\n",
			args:   aia,
			noSeed: true,
			err:    "TRUSTYCA_DP_SEED not defined",
		},
		{
			// what the registry checks before it loads a key provider
			name:      "profile_catalog_missing",
			override:  "ca: {profile_catalog: '" + missing + "'}\n",
			args:      backend,
			errPrefix: "ca.profile_catalog: " + missing + ": ",
		},
		{
			name:     "aws_principal_invalid",
			override: "ca: {org_key_providers: {aws_principal: trustyca}}\n",
			args:     backend,
			err:      "ca.org_key_providers: invalid AWS principal of the key providers of orgs: the ARN of an IAM role or user is expected",
		},
		{
			// a web pod builds no registry
			name:     "aws_principal_invalid_without_user",
			override: "ca: {org_key_providers: {aws_principal: trustyca}}\n",
			args:     wfe,
		},
		{
			name:  "schedule_invalid",
			tasks: "tasks: [{name: " + noTask + ", schedule: every 1 hour}, {name: cert_status, schedule: every hour now}]\n",
			args:  aia,
			err:   `failed to create a task: cert_status: tasks[1].schedule: task format not valid: "every hour now"`,
		},
		{
			name:  "schedule_missing",
			tasks: "tasks: [{name: key_provider_check}]\n",
			args:  aia,
			err:   `failed to create a task: key_provider_check: tasks[0].schedule: task format not valid: ""`,
		},
		{
			// the listener parses tokens and has no service that takes the
			// parser
			name:     "token_method_jwt_provider_missing",
			override: tokenMethods(true, true) + "auth: {jwt_provider: '" + missing + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: unable to read file: " + notThere,
			cause:    os.ErrNotExist,
		},
		{
			name:     "token_method_jwt_only",
			override: tokenMethods(true, false) + "auth: {jwt_provider: '" + noSeed + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: " + noSeed + ": keys[0] has no seed",
		},
		{
			name:     "token_method_dpop_only",
			override: tokenMethods(false, true) + "auth: {jwt_provider: '" + noSeed + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: " + noSeed + ": keys[0] has no seed",
		},
		{
			// what the parser is built over
			name:     "token_method_crypto_provider_missing",
			override: tokenMethods(true, false) + "crypto_provider: {default: '" + missing + "'}\n",
			args:     wfe,
			err:      "crypto_provider.default: unable to read file: " + notThere,
			cause:    os.ErrNotExist,
		},
		{
			// the listener parses no token
			name:     "no_token_method_jwt_provider_missing",
			override: tokenMethods(false, false) + "auth: {jwt_provider: '" + missing + "'}\n",
			args:     wfe,
		},
		{
			// the service identities of the backend are certificates
			name:     "backend_jwt_provider_missing",
			override: "auth: {jwt_provider: '" + missing + "'}\n",
			args:     backend,
		},
		{
			// the function of the auth service takes the clients before the
			// parser
			name:      "auth_service_clients_before_the_parser",
			override:  "auth: {oauth2_clients: '" + broken + "', jwt_provider: '" + missing + "'}\n",
			args:      wfe,
			errPrefix: "auth.oauth2_clients: unable parse YAML: " + broken + ": ",
		},
		{
			name:     "jwt_provider_missing_under_a_crypto_provider",
			override: "crypto_provider: {default: inmem}\nauth: {jwt_provider: '" + missing + "'}\n",
			args:     wfe,
			err:      "auth.jwt_provider: unable to read file: " + notThere,
			cause:    os.ErrNotExist,
		},
		{
			name:     "crypto_provider_invalid",
			override: "crypto_provider: {default: inmem, providers: ['" + pinList + "']}\n",
			args:     wfe,
			err:      "crypto_provider.providers[0]: " + pinList + ": cannot be loaded: its content is not valid (line 2)",
		},
		{
			name:     "crypto_provider_twice",
			override: "crypto_provider: {default: '" + kms + "', providers: ['" + kms + "']}\n",
			args:     wfe,
			err:      `crypto_provider.providers[0]: unable to add the provider: manufacturer "AWSKMS" and model "test": duplicate provider`,
		},
		{
			name:     "key_provider_missing",
			override: "ca: {key_providers: [{name: issuing, config: '" + missing + "'}]}\n",
			args:     backend,
			err:      "ca.key_providers: unable to load issuing: ca.key_providers[0].config: unable to read file: " + notThere,
			cause:    os.ErrNotExist,
		},
		{
			// the registry is built for a task too
			name:     "key_provider_invalid_of_a_task",
			override: "ca: {key_providers: [{name: issuing, config: '" + pinList + "'}]}\n",
			tasks:    "tasks: [{name: crl_renewal, schedule: every 1 hour}]\n",
			args:     aia,
			err:      "ca.key_providers: unable to load issuing: ca.key_providers[0].config: " + pinList + ": cannot be loaded: its content is not valid (line 2)",
		},
		{
			name:     "key_provider_name_twice",
			override: "ca: {key_providers: [{name: issuing, config: '" + kms + "'}, {name: issuing, config: inmem}]}\n",
			args:     backend,
			err:      "ca.key_providers: duplicate key provider name: issuing",
		},
		{
			name:     "key_provider_twice",
			override: "ca: {key_providers: [{name: issuing, config: '" + kms + "'}, {name: root, config: '" + kms + "'}]}\n",
			args:     backend,
			err:      "ca.key_providers: key providers issuing and root are the same crypto provider: AWSKMS/test",
		},
		{
			name:     "metrics_provider_unknown",
			override: "metrics: {disabled: false, provider: nosuch}\n",
			args:     wfe,
			err:      `metrics provider "nosuch" not supported`,
		},
		{
			name:     "metrics_provider_without_section",
			override: "metrics: {disabled: false, provider: 'inmem,cloudwatch'}\n",
			args:     wfe,
			err:      "metrics: provider cloudwatch requires the cloudwatch config section",
		},
		{
			name:     "metrics_disabled",
			override: "metrics: {disabled: true, provider: nosuch}\n",
			args:     wfe,
		},
		{
			// the metrics start before the listeners
			name:     "metrics_before_the_listeners",
			override: "metrics: {disabled: false, provider: nosuch}\nservers: {wfe: {services: [nosuch]}}\n",
			args:     wfe,
			err:      `metrics provider "nosuch" not supported`,
		},
		{
			name:     "authz_path",
			override: "servers: {wfe: {services: [status], authz: {allow_any: [no-slash]}}}\n",
			args:     wfe,
			err:      `not valid Authz allow_any path: "no-slash"`,
		},
		{
			name:     "identity_map",
			override: "servers: {wfe: {services: [status], identity_map: {cookies: {auth: a, csrf: ''}, jwt: {enabled: true}}}}\n",
			args:     wfe,
			err:      "unable to create roles AuthZ: cookies: csrf is required when auth is set",
		},
		{
			name:     "listen_url_port",
			override: "servers: {wfe: {services: [status]}}\n",
			args: []string{
				"--wfe-listen-url", "http://127.0.0.1:65536",
				"--backend-listen-url", none,
				"--aia-listen-url", none,
			},
			err: "listen_urls[0] has no valid port: the form is scheme://host:port",
		},
		{
			// the services of a listener are built before its addresses
			name:     "service_before_the_listen_url",
			override: "servers: {wfe: {services: [nosuch]}}\n",
			args: []string{
				"--wfe-listen-url", "http://127.0.0.1:65536",
				"--backend-listen-url", none,
				"--aia-listen-url", none,
			},
			err: noService,
		},
		{
			// a web pod has no key provider of the authorities
			name:     "key_provider_missing_without_user",
			override: "ca: {key_providers: [{name: issuing, config: '" + missing + "'}]}\n",
			args:     wfe,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.noSeed {
				t.Setenv(testutils.DataProtectionSeedEnv, "")
			} else {
				testutils.SetDataProtectionSeed(t)
			}
			run := func(tasks string, args ...string) error {
				t.Helper()
				file := filepath.Join(t.TempDir(), "override.yaml")
				require.NoError(t, os.WriteFile(file, []byte(cmp.Or(tc.sql, noMigrations)+tasks+tc.override), 0600))
				app := NewApp(slices.Concat(args, tc.args, []string{
					"--cfg", cfgFile,
					"--cfg-override", file,
				}))
				defer func() { assert.NoError(t, app.Close()) }()
				var err error
				require.NotPanics(t, func() {
					err = app.Run(nil)
				})
				switch {
				case tc.notLoaded:
					assert.Nil(t, app.cfg)
				case tc.sql == "":
					requireNoMigrations(t, app)
				}
				if err != nil {
					// with what the container adds
					text := fmt.Sprintf("%+v", err)
					assert.NotContains(t, text, "s3cret")
					assert.NotContains(t, text, "t0ken")
				}
				// the container adds where it needed what failed
				return dig.RootCause(err)
			}

			dryErr := run(tc.tasks, "--dry-run")
			startErr := run(cmp.Or(tc.tasks, unknownTask))
			if tc.err == "" && tc.errPrefix == "" {
				assert.NoError(t, dryErr)
				assert.EqualError(t, startErr, "task not registered: unknown", "the listeners started")
				return
			}
			require.Error(t, dryErr)
			assert.EqualError(t, startErr, dryErr.Error(), "the cause of the dry run")
			if tc.err != "" {
				assert.EqualError(t, dryErr, tc.err)
			} else {
				assert.True(t, strings.HasPrefix(dryErr.Error(), tc.errPrefix), "%v", dryErr)
			}
			if tc.cause != nil {
				assert.ErrorIs(t, dryErr, tc.cause)
			}
		})
	}
}

// Test_App_ServerTLS_Unread covers a file of the TLS of a listener that cannot
// be read, which porto finds as the listener starts, and as the dry run checks
// it: the error has the setting and the cause and not the value, which is one
// line here, the content of a file, and so passes for a path.
func Test_App_ServerTLS_Unread(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	const token = "t0ken-s3cret"
	oneLine := filepath.Join(t.TempDir(), "one-line.txt")
	require.NoError(t, os.WriteFile(oneLine, []byte(token+"\n"), 0600))

	for _, setting := range []string{"cert", "key", "trusted_ca", "client_ca"} {
		t.Run(setting, func(t *testing.T) {
			override := filepath.Join(t.TempDir(), "override.yaml")
			require.NoError(t, os.WriteFile(override, []byte(noMigrations+
				"tasks: []\n"+
				"servers: {wfe: {services: [status], server_tls: {"+setting+": 'file://"+oneLine+"'}}}\n"), 0600))
			for _, dryRun := range []string{"--dry-run=false", "--dry-run=true"} {
				app := NewApp([]string{
					dryRun,
					"--cfg", cfgFile,
					"--cfg-override", override,
					"--wfe-listen-url", testutils.CreateURL("https", "localhost"),
					"--backend-listen-url", "none",
					"--aia-listen-url", "none",
				})
				err := app.Run(nil)
				assert.NoError(t, app.Close())
				require.EqualError(t, err, "servers.wfe.server_tls."+setting+": unable to read file: "+syscall.ENOENT.Error(), dryRun)
				assert.ErrorIs(t, err, os.ErrNotExist)
				assert.NotContains(t, fmt.Sprintf("%+v", err), token)
			}
		})
	}
}

// Test_App_ServerTLS_NoRegularFile covers a file of the TLS of a listener
// that is a pipe: porto reads it with config.ReadTLSFile, which does not wait
// for a writer, so a start and a dry run refuse it, with the setting and not
// the path. The OCSP file beside the certificate has no setting, and is refused
// with its path.
func Test_App_ServerTLS_NoRegularFile(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe.pem")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	certs, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".trustyca/certs/trustyca_server.pem"))
	require.NoError(t, err)
	stapled := filepath.Join(dir, "stapled.pem")
	require.NoError(t, os.WriteFile(stapled, certs, 0o600))
	staple := filepath.Join(dir, "stapled.ocsp")
	require.NoError(t, syscall.Mkfifo(staple, 0o600))

	const ocsp = "ocsp"
	for _, setting := range []string{"cert", "key", "trusted_ca", "client_ca", ocsp} {
		value := setting + ": '" + pipe + "'"
		waited := pipe
		if setting == ocsp {
			value = "cert: '" + stapled + "'"
			waited = staple
		}
		for _, dryRun := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s_dry_run_%t", setting, dryRun), func(t *testing.T) {
				override := filepath.Join(t.TempDir(), "override.yaml")
				require.NoError(t, os.WriteFile(override, []byte(noMigrations+
					"tasks: []\n"+
					"servers: {wfe: {services: [status], server_tls: {"+value+"}}}\n"), 0600))
				args := []string{
					"--cfg", cfgFile,
					"--cfg-override", override,
					"--wfe-listen-url", testutils.CreateURL("https", "localhost"),
					"--backend-listen-url", "none",
					"--aia-listen-url", "none",
				}
				if dryRun {
					args = append(args, "--dry-run")
				}
				app := NewApp(args)
				done := make(chan error, 1)
				go func() { done <- app.Run(nil) }()
				select {
				case err := <-done:
					assert.NoError(t, app.Close())
					if setting == ocsp {
						require.EqualError(t, err, "unable to read OCSP file "+staple+": read "+staple+": the file is a pipe or a device")
						return
					}
					require.EqualError(t, err, "servers.wfe.server_tls."+setting+": the file is a pipe or a device")
					assert.NotContains(t, fmt.Sprintf("%+v", err), dir)
				case <-time.After(10 * time.Second):
					// a writer ends the wait of the start
					w, err := os.OpenFile(waited, os.O_WRONLY|syscall.O_NONBLOCK, 0)
					if err == nil {
						_ = w.Close()
					}
					require.FailNow(t, "the start waits for the pipe")
				}
			})
		}
	}
}

// Test_App_RefusedListeners covers two enabled listeners that are both
// refused: the dry run and the start name the same one, the first by its
// name, every time
func Test_App_RefusedListeners(t *testing.T) {
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	content := filepath.Join(t.TempDir(), "content.pem")
	require.NoError(t, os.WriteFile(content, []byte("one\ntwo\n"), 0600))

	// the order of a map is another one at each iteration
	const runs = 20
	refused := "server_tls: {key: 'file://" + content + "'}"
	for _, tc := range []struct {
		first  string
		second string
	}{
		{
			first:  config.AIAServerName,
			second: config.BackendServerName,
		},
		{
			first:  config.AIAServerName,
			second: config.WFEServerName,
		},
		{
			first:  config.BackendServerName,
			second: config.WFEServerName,
		},
	} {
		t.Run(tc.first+"_"+tc.second, func(t *testing.T) {
			override := filepath.Join(t.TempDir(), "override.yaml")
			require.NoError(t, os.WriteFile(override, []byte(noMigrations+
				"servers: {"+tc.second+": {"+refused+"}, "+tc.first+": {"+refused+"}}\n"), 0600))
			args := []string{
				"--cfg", cfgFile,
				"--cfg-override", override,
				"--wfe-listen-url", "https://localhost:1",
				"--backend-listen-url", "https://localhost:2",
				"--aia-listen-url", "https://localhost:3",
			}
			for range runs {
				for _, args := range [][]string{
					args,
					append([]string{"--dry-run"}, args...),
				} {
					app := NewApp(args)
					err := app.Run(nil)
					assert.NoError(t, app.Close())
					require.EqualError(t, err, "servers."+tc.first+".server_tls.key: a path is expected, not the content of a file: the value has a line break or another control character")
				}
			}
		})
	}
}

// Test_App_DryRun_StartsNothing runs a dry run next to what a running
// instance with the same arguments and configuration holds: the addresses of
// its Prometheus metrics and of its listeners are in use, and the dry run
// passes, since it opens none. It writes no CPU profile, and it does not build
// the client of the Redis of the cache, which dials as soon as it is built
// under this address: nothing connects to it.
func Test_App_DryRun_StartsNothing(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	hold := func() (net.Listener, string) {
		t.Helper()
		addr := testutils.CreateBindAddr("127.0.0.1")
		listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = listener.Close() })
		return listener, addr
	}
	_, promAddr := hold()
	_, wfeAddr := hold()
	_, backendAddr := hold()
	_, aiaAddr := hold()
	redis, redisAddr := hold()
	// the client keeps connections ready from the moment it is built
	redisURL := "redis://" + redisAddr + "?min_idle_conns=2"
	var connected atomic.Int32
	go func() {
		var conns []net.Conn
		for {
			conn, err := redis.Accept()
			if err != nil {
				// the listener is closed
				for _, conn := range conns {
					_ = conn.Close()
				}
				return
			}
			connected.Add(1)
			conns = append(conns, conn)
		}
	}()

	dir := t.TempDir()
	cpuProfile := filepath.Join(dir, "cpu.prof")
	override := filepath.Join(dir, "override.yaml")
	require.NoError(t, os.WriteFile(override, []byte(noMigrations+
		"metrics: {disabled: false, provider: prometheus}\n"+
		"cache: {provider: redis, redis: {server: '"+redisURL+"'}}\n"), 0600))

	app := NewApp([]string{
		"--dry-run",
		"--cfg", cfgFile,
		"--cfg-override", override,
		"--cpu-profile", cpuProfile,
		"--prom-addr", promAddr,
		"--wfe-listen-url", "http://" + wfeAddr,
		"--backend-listen-url", "http://" + backendAddr,
		"--aia-listen-url", "http://" + aiaAddr,
	})
	defer func() { assert.NoError(t, app.Close()) }()
	require.NoError(t, app.Run(nil))

	requireNoMigrations(t, app)

	// what a start with this configuration would open
	cfg := app.cfg
	require.False(t, cfg.Metrics.GetDisabled())
	assert.Equal(t, "prometheus", cfg.Metrics.Provider)
	assert.Equal(t, promAddr, cfg.Metrics.Prometheus.Addr)
	assert.Equal(t, redisURL, cfg.Cache.Redis.Server)
	for name, addr := range map[string]string{
		config.WFEServerName:     wfeAddr,
		config.BackendServerName: backendAddr,
		config.AIAServerName:     aiaAddr,
	} {
		srv := cfg.HTTPServers[name]
		assert.False(t, srv.Disabled, name)
		assert.NotEmpty(t, srv.Services, name)
		assert.Equal(t, []string{"http://" + addr}, srv.ListenURLs, name)
	}
	// the wfe keeps the DPoP proofs in the cache, and its services take it
	require.True(t, cfg.HTTPServers[config.WFEServerName].IdentityMap.DPoP.Enabled)
	assert.NoFileExists(t, cpuProfile)

	// the dry run opened the DB, and did not build the cache
	built := len(app.closers)
	require.NoError(t, app.container.Invoke(func(_ db.Provider) {}))
	assert.Len(t, app.closers, built, "the DB was built, with its closer")
	assert.Never(t, func() bool {
		return connected.Load() > 0
	}, 300*time.Millisecond, 10*time.Millisecond, "the dry run connected to Redis")

	// the client that the dry run did not build would have connected
	require.NoError(t, app.container.Invoke(func(_ cache.Provider) {}))
	assert.Len(t, app.closers, built+1, "the cache is built now, with its closer")
	assert.Eventually(t, func() bool {
		return connected.Load() > 0
	}, 10*time.Second, 10*time.Millisecond, "the client of this address dials when it is built")
}

// registryCaches is in the stack of the goroutine of each cache of an issuer
// registry and of the key providers of the orgs, from the moment the cache
// is built: the function of internal/ca that started it. Close of the
// registry ends the goroutines.
const registryCaches = "created by github.com/effective-security/trustyca/internal/ca.newClockedCache["

// registryGoroutines returns the number of the goroutines of the process
// that a cache of an issuer registry started: those with the function that
// builds the caches in their stack
func registryGoroutines(t *testing.T) int {
	t.Helper()
	var stacks bytes.Buffer
	// the stacks of all goroutines, a blank line between two
	require.NoError(t, pprof.Lookup("goroutine").WriteTo(&stacks, 2))
	count := 0
	for stack := range strings.SplitSeq(stacks.String(), "\n\n") {
		if strings.Contains(stack, registryCaches) {
			count++
		}
	}
	return count
}

// Test_App_DryRun_Goroutines repeats the dry run of a signing pod without a
// key provider of the authorities: it does not build the issuer registry,
// whose caches start goroutines. The registry that the container then builds
// for the test starts them, and the closer of the app ends them.
func Test_App_DryRun_Goroutines(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	override := filepath.Join(t.TempDir(), "override.yaml")
	require.NoError(t, os.WriteFile(override, []byte(noMigrations+
		"cache: {provider: memory}\n"+
		"ca: {key_providers: []}\n"+
		"tasks: [{name: key_provider_check, schedule: every 1 hour}]\n"), 0600))

	dryRun := func() *App {
		t.Helper()
		app := NewApp([]string{
			"--dry-run",
			"--cfg", cfgFile,
			"--cfg-override", override,
			"--wfe-listen-url", "none",
			"--backend-listen-url", testutils.CreateURL("http", "localhost"),
			"--aia-listen-url", "none",
		})
		t.Cleanup(func() {
			if !app.closed {
				assert.NoError(t, app.Close())
			}
		})
		require.NoError(t, app.Run(nil))
		requireNoMigrations(t, app)
		assert.Empty(t, app.cfg.CA.KeyProviders)
		backend := app.cfg.HTTPServers[config.BackendServerName]
		assert.False(t, backend.Disabled)
		assert.Contains(t, backend.Services, "backend")
		assert.Len(t, app.cfg.Tasks, 1)
		return app
	}

	// the registries of the tests before this one may keep theirs
	before := registryGoroutines(t)
	const runs = 5
	var app *App
	for range runs {
		app = dryRun()
	}
	assert.Equal(t, before, registryGoroutines(t), "%d dry runs built a registry", runs)

	// the registry of this configuration has such goroutines from the
	// moment it is built
	require.NoError(t, app.container.Invoke(func(*ca.Registry) {}))
	assert.Greater(t, registryGoroutines(t), before, "the goroutines of a registry")

	// the container registered the registry with the app, which closes it;
	// a goroutine that Close ended may still be returning
	require.NoError(t, app.Close())
	require.Eventually(t, func() bool {
		return registryGoroutines(t) == before
	}, 10*time.Second, 10*time.Millisecond, "the goroutines of the registry remain")
}

// Test_App_DryRun_PKCS11Loaders runs the dry run of a listener with the auth
// service, which takes the crypto providers of the service: the dry run does
// not call their constructor, which registers the PKCS#11 loaders of
// crypto_provider.pkcs11_manufacturers for the process, as the container
// then does for the test
func Test_App_DryRun_PKCS11Loaders(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	manufacturer := "trustyca-test-" + guid.MustCreate()
	t.Cleanup(func() {
		_, _ = cryptoprov.Unregister(manufacturer)
	})
	override := filepath.Join(t.TempDir(), "override.yaml")
	require.NoError(t, os.WriteFile(override, []byte(noMigrations+
		"crypto_provider: {pkcs11_manufacturers: ["+manufacturer+"]}\n"), 0600))

	app := NewApp([]string{
		"--dry-run",
		"--cfg", cfgFile,
		"--cfg-override", override,
		"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
		"--backend-listen-url", "none",
		"--aia-listen-url", "none",
	})
	defer func() { assert.NoError(t, app.Close()) }()
	require.NoError(t, app.Run(nil))

	requireNoMigrations(t, app)
	cfg := app.cfg
	assert.Equal(t, []string{manufacturer}, cfg.CryptoProv.PKCS11Manufacturers)
	assert.Empty(t, cfg.CryptoProv.Default)
	wfe := cfg.HTTPServers[config.WFEServerName]
	assert.False(t, wfe.Disabled)
	assert.Contains(t, wfe.Services, "auth")
	assert.NotContains(t, cryptoprov.Registered(), manufacturer, "the dry run registered a loader")

	// the constructor that the dry run did not call
	require.NoError(t, app.container.Invoke(func(*cryptoprov.Crypto) {}))
	assert.Contains(t, cryptoprov.Registered(), manufacturer)
}

type (
	// checked* are what the container of Test_checker gives, and what has
	// a stand-in in it: the second and the third
	checkedFirst  struct{}
	checkedSecond struct{}
	checkedThird  struct{}
	checkedFourth struct{}
)

// Test_checker covers what takes the place of the container in a dry run: it
// has the container build the parameters of a function in their order, runs
// the check of a stand-in once in the place of building its types, with what
// the check takes, and calls no function it is given.
func Test_checker(t *testing.T) {
	refused := errors.New("refused")
	for _, tc := range []struct {
		name string
		// fn is what the checker is given
		fn any
		// refuse is what fails: a constructor or the check of a stand-in
		refuse string
		// exp is what was built and checked, in the order
		exp []string
		err string
	}{
		{
			name: "built_in_order",
			fn:   func(*checkedFourth, *checkedFirst) {},
			exp:  []string{"fourth", "first"},
		},
		{
			name:   "constructor_refuses",
			fn:     func(*checkedFirst, *checkedFourth) {},
			refuse: "first",
			exp:    []string{"first"},
			err:    "refused",
		},
		{
			// the check of the third takes the first and the stand-in of the
			// second, as its constructor does
			name: "stand_in",
			fn:   func(*checkedThird, *checkedFirst) {},
			exp:  []string{"first", "check second", "check third"},
		},
		{
			name: "stand_in_checked_once",
			fn:   func(*checkedSecond, *checkedThird, *checkedSecond) {},
			exp:  []string{"check second", "first", "check third"},
		},
		{
			name:   "stand_in_refuses",
			fn:     func(*checkedSecond, *checkedFirst) {},
			refuse: "check second",
			exp:    []string{"check second"},
			err:    "refused",
		},
		{
			// what the constructor of a stand-in takes is built
			name:   "stand_in_prerequisite_refused",
			fn:     func(*checkedThird) {},
			refuse: "first",
			exp:    []string{"first"},
			err:    "refused",
		},
		{
			name:   "stand_in_of_a_stand_in_refuses",
			fn:     func(*checkedThird) {},
			refuse: "check second",
			exp:    []string{"first", "check second"},
			err:    "refused",
		},
		{
			// the container gives a variadic parameter nothing
			name: "variadic",
			fn:   func(*checkedFirst, ...*checkedSecond) {},
			exp:  []string{"first"},
		},
		{
			name: "no_parameters",
			fn:   func() {},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var done []string
			step := func(name string) error {
				done = append(done, name)
				if name == tc.refuse {
					return refused
				}
				return nil
			}
			container := dig.New()
			require.NoError(t, container.Provide(func() (*checkedFirst, error) {
				return &checkedFirst{}, step("first")
			}))
			// the constructor of the second is not called
			require.NoError(t, container.Provide(func() (*checkedSecond, error) {
				return &checkedSecond{}, step("second")
			}))
			require.NoError(t, container.Provide(func() (*checkedFourth, error) {
				return &checkedFourth{}, step("fourth")
			}))
			c, err := newChecker(container, []appcontainer.StandIn{
				{
					Types: []reflect.Type{reflect.TypeFor[*checkedSecond]()},
					Check: func() error {
						return step("check second")
					},
				},
				{
					Types: []reflect.Type{reflect.TypeFor[*checkedThird]()},
					Check: func(first *checkedFirst, second *checkedSecond) error {
						assert.NotNil(t, first, "what the container built")
						assert.Nil(t, second, "the zero value of a stand-in")
						return step("check third")
					},
				},
			})
			require.NoError(t, err)

			err = c.invoke(tc.fn)
			if tc.err == "" {
				require.NoError(t, err)
				// a check that passed is not run again
				require.NoError(t, c.invoke(tc.fn))
			} else {
				// the error is one of the container, as the one of a
				// constructor
				require.Error(t, err)
				assert.NotEqual(t, tc.err, err.Error())
				assert.EqualError(t, dig.RootCause(err), tc.err)
				assert.ErrorIs(t, dig.RootCause(err), refused)
			}
			assert.Equal(t, tc.exp, done)
		})
	}

	t.Run("not_called", func(t *testing.T) {
		container := dig.New()
		require.NoError(t, container.Provide(func() *checkedFirst { return &checkedFirst{} }))
		c, err := newChecker(container, []appcontainer.StandIn{
			{
				Types: []reflect.Type{
					reflect.TypeFor[*checkedSecond](),
					reflect.TypeFor[*checkedThird](),
				},
				// a check may return nothing
				Check: func(*checkedFirst) {},
			},
		})
		require.NoError(t, err)
		called := false
		fn := func(*checkedFirst, *checkedSecond, *checkedThird, ...string) error {
			called = true
			return errors.New("called")
		}
		require.NoError(t, c.invoke(fn))
		assert.False(t, called)

		// the function that the container is given names what is not built
		stub, err := c.dependencies(fn)
		require.NoError(t, err)
		assert.Equal(t,
			"func(*app.checkedFirst, struct { NotBuilt *app.checkedSecond }, struct { NotBuilt *app.checkedThird })",
			reflect.TypeOf(stub).String())
		// the container itself has no stand-in
		assert.Error(t, container.Invoke(func(*checkedSecond) {}))
	})

	t.Run("not_a_function", func(t *testing.T) {
		c, err := newChecker(dig.New(), nil)
		require.NoError(t, err)
		// what is no function is for the container to refuse
		for _, fn := range []any{nil, "task"} {
			exp := dig.New().Invoke(fn)
			require.Error(t, exp)
			assert.EqualError(t, c.invoke(fn), exp.Error())
		}
		// and what the container cannot build
		assert.Error(t, c.invoke(func(*checkedFirst) {}))

		for _, check := range []any{nil, "check", func(...*checkedFirst) {}} {
			_, err = newChecker(dig.New(), []appcontainer.StandIn{
				{
					Types: []reflect.Type{reflect.TypeFor[*checkedSecond]()},
					Check: check,
				},
			})
			assert.EqualError(t, err, "the check of the stand-in of [*app.checkedSecond] is not a function of the container")
		}
		// a parameter object has fields that the checker does not see: the
		// container would build a type that has a stand-in
		type object struct {
			dig.In

			First  *checkedFirst
			Second *checkedSecond
		}
		built := false
		container := dig.New()
		require.NoError(t, container.Provide(func() *checkedFirst { return &checkedFirst{} }))
		require.NoError(t, container.Provide(func() *checkedSecond {
			built = true
			return &checkedSecond{}
		}))
		standIn := appcontainer.StandIn{
			Types: []reflect.Type{reflect.TypeFor[*checkedSecond]()},
			Check: func() {},
		}
		c, err = newChecker(container, []appcontainer.StandIn{standIn})
		require.NoError(t, err)
		assert.EqualError(t, c.invoke(func(*checkedFirst, object) {}),
			"the dry run does not take the parameter object app.object (dig.In) of func(*app.checkedFirst, app.object): list its fields as parameters")
		_, err = newChecker(container, []appcontainer.StandIn{
			standIn,
			{
				Types: []reflect.Type{reflect.TypeFor[*checkedThird]()},
				Check: func(object) {},
			},
		})
		assert.EqualError(t, err,
			"the stand-in of [*app.checkedThird]: the dry run does not take the parameter object app.object (dig.In) of func(app.object): list its fields as parameters")
		assert.False(t, built)

		// a type has one stand-in
		_, err = newChecker(dig.New(), []appcontainer.StandIn{
			{
				Types: []reflect.Type{reflect.TypeFor[*checkedSecond]()},
				Check: func() {},
			},
			{
				Types: []reflect.Type{reflect.TypeFor[*checkedSecond]()},
				Check: func() {},
			},
		})
		assert.ErrorContains(t, err, "the stand-in of [*app.checkedSecond]: ")
	})
}

// goroutinesBy returns the numbers of the goroutines of the process by the
// function that started them
func goroutinesBy(t *testing.T) map[string]int {
	t.Helper()
	const createdBy = "\ncreated by "
	var stacks bytes.Buffer
	require.NoError(t, pprof.Lookup("goroutine").WriteTo(&stacks, 2))
	counts := make(map[string]int)
	for stack := range strings.SplitSeq(stacks.String(), "\n\n") {
		_, creator, _ := strings.Cut(stack, createdBy)
		creator, _, _ = strings.Cut(creator, "\n")
		creator, _, _ = strings.Cut(creator, " in goroutine ")
		counts[creator]++
	}
	return counts
}

// Test_App_DryRun_LoadsNothing runs a dry run of an instance with crypto
// providers for the service, its tokens and the authorities, with every
// listener and every task: no loader of a provider is called, no task runs
// and no service is made, and after Close no goroutine is left. The
// containers of a start call the loader.
func Test_App_DryRun_LoadsNothing(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")

	var loads atomic.Int32
	notLoaded := errors.New("the loader of the test loads nothing")
	manufacturer := "trustyca-test-" + guid.MustCreate()
	require.NoError(t, cryptoprov.Register(manufacturer, func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		loads.Add(1)
		return nil, notLoaded
	}))
	t.Cleanup(func() { _, _ = cryptoprov.Unregister(manufacturer) })

	dir := t.TempDir()
	file := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		return path
	}
	token := func(model string) string {
		return file(model+".yaml", "manufacturer: "+manufacturer+"\nmodel: "+model+"\n")
	}
	tokens := file("tokens.yaml", "issuer: trustyca\nprivate_key: 'pkcs11:manufacturer="+manufacturer+";model=svc;serial=1;id=1;type=private'\n")
	override := file("override.yaml", noMigrations+
		"cache: {provider: memory}\n"+
		"crypto_provider: {default: '"+token("svc")+"', providers: ['"+token("other")+"']}\n"+
		"auth: {jwt_provider: '"+tokens+"'}\n"+
		"ca: {key_providers: [{name: issuing, config: '"+token("issuing")+"'}, {name: root, config: '"+token("root")+"'}]}\n"+
		"tasks: [{name: crl_renewal, schedule: every 1 second}, {name: cert_status, schedule: every 1 second}, {name: key_provider_check, schedule: every 1 second}]\n")

	before := goroutinesBy(t)
	app := NewApp([]string{
		"--dry-run",
		"--cfg", cfgFile,
		"--cfg-override", override,
		"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
		"--backend-listen-url", testutils.CreateURL("http", "localhost"),
		"--aia-listen-url", testutils.CreateURL("http", "localhost"),
	})
	t.Cleanup(func() {
		if !app.closed {
			assert.NoError(t, app.Close())
		}
	})
	require.NoError(t, app.Run(nil))
	requireNoMigrations(t, app)
	require.Len(t, app.cfg.Tasks, 3)
	assert.Zero(t, loads.Load(), "the dry run loaded a crypto provider")
	assert.Nil(t, app.scheduler)
	assert.Empty(t, app.servers)
	require.NoError(t, app.container.Invoke(func(s tasks.Scheduler, d discovery.Discovery) {
		assert.Zero(t, s.Count(), "a task was made")
		var svc gserver.Service
		assert.NoError(t, d.ForEach(&svc, func(key string) error {
			return errors.Errorf("a service was made: %s", key)
		}))
	}))
	for creator, count := range goroutinesBy(t) {
		if count <= before[creator] {
			continue
		}
		for _, pkg := range []string{
			"effective-security/porto/gserver",
			"effective-security/porto/pkg/tasks",
			"effective-security/trustyca/internal/ca",
			"effective-security/trustyca/server/tasks",
			"effective-security/xpki",
		} {
			assert.NotContains(t, creator, pkg)
		}
	}

	// the constructors of a start call the loader, each for its providers
	for i, fn := range []any{
		func(*cryptoprov.Crypto) {},
		func(*ca.Registry) {},
	} {
		assert.ErrorIs(t, dig.RootCause(app.container.Invoke(fn)), notLoaded)
		assert.EqualValues(t, i+1, loads.Load())
	}

	require.NoError(t, app.Close())
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		for creator, count := range goroutinesBy(t) {
			// but for the one that runs this function
			if !strings.Contains(creator, "/testify/") {
				assert.LessOrEqual(c, count, before[creator], creator)
			}
		}
	}, 10*time.Second, 10*time.Millisecond, "the dry run left a goroutine")
}

// Test_App_DryRun_ServiceSettings covers a setting that the function of the
// factory of a service refuses: the start calls the function, the dry run
// calls the check of the service, and both have the error of the setting
func Test_App_DryRun_ServiceSettings(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err, "unable to determine config file")
	const cacheRefused = "aia.ocsp_cache_size: unable to create the OCSP cache: must provide a positive size"

	for _, tc := range []struct {
		name string
		aia  bool
		size int
		err  string
	}{
		{name: "negative", aia: true, size: -1, err: cacheRefused},
		{name: "default", aia: true, size: 0},
		{name: "one", aia: true, size: 1},
		{name: "negative_without_the_service", size: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(args ...string) error {
				file := filepath.Join(t.TempDir(), "override.yaml")
				services := "[status]"
				if tc.aia {
					services = "[status, aia]"
				}
				require.NoError(t, os.WriteFile(file, fmt.Appendf(nil,
					"%sservers: {aia: {services: %s}}\naia: {ocsp_cache_size: %d}\ntasks: [{name: unknown}]\n",
					noMigrations, services, tc.size), 0600))
				app := NewApp(append(args,
					"--cfg", cfgFile,
					"--cfg-override", file,
					"--wfe-listen-url", "none",
					"--backend-listen-url", "none",
					"--aia-listen-url", testutils.CreateURL("http", "localhost"),
				))
				defer func() { assert.NoError(t, app.Close()) }()
				return app.Run(nil)
			}
			dryErr, startErr := run("--dry-run"), run()
			if tc.err == "" {
				// the listener passed
				assert.EqualError(t, dryErr, "task not registered: unknown")
				assert.EqualError(t, startErr, "task not registered: unknown")
				return
			}
			assert.EqualError(t, dryErr, "service aia of the aia server: "+tc.err)
			assert.EqualError(t, startErr, `service factory failed, server="aia", service=aia: `+tc.err)
		})
	}
}

// Test_parserOf covers the parser that a dry run gives gserver.Check: there is
// one where the start has one, for a listener with a token method only
func Test_parserOf(t *testing.T) {
	enabled := roles.JWTIdentityMap{Enabled: true}
	assert.Nil(t, parserOf(nil))
	assert.Nil(t, parserOf(&roles.IdentityMap{TLS: roles.GenericIdentityMap{Enabled: true}}))
	assert.NotNil(t, parserOf(&roles.IdentityMap{JWT: enabled}))
}

// Test_checkParser covers the listeners that need the token parser: only one with
// a token method in its identity map is asked about, by the dry run, and a start
// leaves it to gserver.Start
func Test_checkParser(t *testing.T) {
	assert.False(t, parsesTokens(nil))
	assert.False(t, parsesTokens(new(roles.IdentityMap)))
	assert.False(t, parsesTokens(&roles.IdentityMap{TLS: roles.GenericIdentityMap{Enabled: true}}))
	jwtMap := &roles.IdentityMap{JWT: roles.JWTIdentityMap{Enabled: true}}
	dpopMap := &roles.IdentityMap{DPoP: roles.JWTIdentityMap{Enabled: true}}
	assert.True(t, parsesTokens(jwtMap))
	assert.True(t, parsesTokens(dpopMap))

	refused := errors.New("refused")
	var asked []reflect.Type
	invoke := func(fn any) error {
		asked = slices.AppendSeq(asked, reflect.TypeOf(fn).Ins())
		return refused
	}
	assert.NoError(t, checkParser(config.AIAServerName, new(gserver.Config), invoke))
	assert.NoError(t, checkParser(config.AIAServerName, &gserver.Config{IdentityMap: new(roles.IdentityMap)}, invoke))
	assert.Empty(t, asked)
	err := checkParser(config.AIAServerName, &gserver.Config{IdentityMap: jwtMap}, invoke)
	assert.EqualError(t, err, "token parser of the aia server: refused")
	assert.ErrorIs(t, err, refused)
	assert.Equal(t, []reflect.Type{reflect.TypeFor[jwt.Parser]()}, asked)

	// the options of a start do not ask for it
	asked = nil
	_, err = new(App).serverOptions(config.AIAServerName, &gserver.Config{IdentityMap: jwtMap}, invoke)
	require.NoError(t, err)
	assert.Empty(t, asked)

}

// vendorProvider is a crypto provider of a vendor of the test, whose signing
// key is in it
type vendorProvider struct {
	closedProvider
	key *ecdsa.PrivateKey
}

func (p *vendorProvider) GetKey(context.Context, string) (stdcrypto.PrivateKey, error) {
	return p.key, nil
}

// Test_App_Start_ParserAfterServices covers the order in which a start builds
// the token parser of a listener without the auth service: after the services of
// the listener, as gserver.Start does. The crypto provider of the key of the
// tokens is of a vendor that only ca.pkcs11_manufacturers names, which the
// constructor of the issuer registry registers.
//
// An earlier listener whose identity map has no token method changes nothing of
// it: gserver.Start does not ask for the parser for that one, whose vendor is not
// registered yet.
func Test_App_Start_ParserAfterServices(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	vendor := "trustyca-test-" + guid.MustCreate()
	t.Cleanup(func() { _, _ = cryptoprov.Unregister(vendor) })
	dir := t.TempDir()
	put := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		return path
	}
	settings := noMigrations +
		"cache: {provider: memory}\n" +
		"crypto_provider: {default: '" + put("vendor.yaml", "manufacturer: "+vendor+"\nmodel: svc\n") + "'}\n" +
		"auth: {jwt_provider: '" + put("tokens.yaml", "issuer: trustyca\nprivate_key: 'pkcs11:manufacturer="+vendor+";model=svc;serial=1;id=1;type=private'\n") + "'}\n" +
		"ca: {pkcs11_manufacturers: ['" + vendor + "']}\n" +
		"tasks: [{name: unknown}]\n"
	for name, tc := range map[string]struct {
		servers string
		// the listeners beside the backend that are enabled
		aia bool
		wfe bool
	}{
		"services_of_the_listener": {
			servers: "servers: {backend: {identity_map: {jwt: {enabled: true}}}}\n",
		},
		"services_of_an_earlier_listener": {
			servers: "servers: {aia: {services: [status], identity_map: {debug_logs: true}}, wfe: {services: [status]}}\n",
			aia:     true,
			wfe:     true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			// the vendor is of the process
			_, _ = cryptoprov.Unregister(vendor)
			url := func(enabled bool) string {
				if enabled {
					return testutils.CreateURL("http", "localhost")
				}
				return "none"
			}
			// a dry run takes the vendor in the order of the start, where
			// the registry has registered it before the parser is built,
			// and registers nothing itself
			dry := NewApp([]string{
				"--dry-run",
				"--cfg", cfgFile,
				"--cfg-override", put(name+"_dry.yaml", settings+tc.servers),
				"--wfe-listen-url", url(tc.wfe),
				"--aia-listen-url", url(tc.aia),
				"--backend-listen-url", url(true),
			})
			dryErr := dry.Run(nil)
			assert.NoError(t, dry.Close())
			assert.EqualError(t, dryErr, "task not registered: unknown", "the dry run")
			assert.NotContains(t, cryptoprov.Registered(), vendor)
			app := NewApp([]string{
				"--cfg", cfgFile,
				"--cfg-override", put(name+".yaml", settings+tc.servers),
				"--wfe-listen-url", url(tc.wfe),
				"--aia-listen-url", url(tc.aia),
				"--backend-listen-url", url(true),
			})
			var built []string
			app.WithContainerFactory(func() (*dig.Container, error) {
				return appcontainer.NewContainerFactory(app).
					WithConfigurationProvider(app.Configuration).
					WithCAProvider(func(cfg *config.Configuration, dp dataprotection.Provider, caDb db.CaDb, closer appcontainer.CloseRegistrator) (*ca.Registry, error) {
						built = append(built, "registry")
						for _, manufacturer := range cfg.CA.PKCS11Manufacturers {
							err := cryptoprov.Register(manufacturer, func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
								built = append(built, "provider")
								return &vendorProvider{
									closedProvider: closedProvider{
										Provider: inmemcrypto.NewProvider(),
										cfg:      tc,
										closed:   func(string) {},
									},
									key: key,
								}, nil
							})
							if err != nil {
								return nil, err
							}
						}
						keys, err := ca.NewKeys(nil, dp)
						if err != nil {
							return nil, err
						}
						registry := ca.NewRegistry(caDb, keys, ca.Options{})
						closer.OnClose(registry)
						return registry, nil
					}).
					CreateContainerWithDependencies()
			})
			defer func() { assert.NoError(t, app.Close()) }()
			assert.EqualError(t, app.Run(nil), "task not registered: unknown", "the listener started")
			assert.Equal(t, []string{"registry", "provider"}, built)
		})
	}
}

// Test_App_Start_ParserError covers a start that fails for the token parser of a
// listener without the auth service. It loads the crypto provider of the key of
// the tokens once, since a load is a login: gserver.Start asks for the parser for the
// first listener with a token method, and for none before it. The error is the
// one of that load, while a next one would succeed or fail for another reason.
func Test_App_Start_ParserError(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		aia  string
		// succeeds is set when a second load would succeed
		succeeds bool
	}{
		{
			name:     "next_succeeds",
			succeeds: true,
		},
		{
			name: "next_fails",
		},
		{
			// the identity map of the first listener has no token method
			name:     "second_listener",
			aia:      "aia: {services: [status], identity_map: {debug_logs: true}}, ",
			succeeds: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manufacturer := "trustyca-test-" + guid.MustCreate()
			loads := 0
			require.NoError(t, cryptoprov.Register(manufacturer, func(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
				loads++
				if loads == 1 || !tc.succeeds {
					return nil, errors.Errorf("load %d failed", loads)
				}
				return &closedProvider{
					Provider: inmemcrypto.NewProvider(),
					cfg:      cfg,
					closed:   func(string) {},
				}, nil
			}))
			t.Cleanup(func() { _, _ = cryptoprov.Unregister(manufacturer) })
			dir := t.TempDir()
			token := filepath.Join(dir, "token.yaml")
			require.NoError(t, os.WriteFile(token, []byte("manufacturer: "+manufacturer+"\n"), 0600))
			override := filepath.Join(dir, "override.yaml")
			require.NoError(t, os.WriteFile(override, []byte(noMigrations+
				"cache: {provider: memory}\n"+
				"crypto_provider: {default: '"+token+"'}\n"+
				"servers: {"+tc.aia+"wfe: {services: [status]}}\n"), 0600))
			aia := "none"
			if tc.aia != "" {
				aia = testutils.CreateURL("http", "localhost")
			}
			app := NewApp([]string{
				"--cfg", cfgFile,
				"--cfg-override", override,
				"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
				"--backend-listen-url", "none",
				"--aia-listen-url", aia,
			})
			defer func() { assert.NoError(t, app.Close()) }()
			err := app.Run(nil)
			assert.Equal(t, 1, loads)
			assert.ErrorContains(t, err, "identity_map: unable to get the token parser: ")
			assert.EqualError(t, dig.RootCause(err), "crypto_provider.default: load 1 failed")
		})
	}
}

// Test_App_DryRun_KeepsProcess covers what a dry run leaves of the process as it
// is: the environment, also with the token configuration of a KMS emulator, for
// which a start sets credentials, and the loaders of xpki, also with vendors of
// PKCS#11. It writes nothing beside its configuration, and leaves none of the
// files open (on Linux, where the process can list them).
func Test_App_DryRun_KeepsProcess(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err)
	for _, name := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION"} {
		t.Setenv(name, "")
	}
	dir := t.TempDir()
	dev := filepath.Join(dir, "aws-dev-kms.yaml")
	require.NoError(t, os.WriteFile(dev, []byte("manufacturer: AWSKMS\nmodel: dev\n"), 0600))
	override := filepath.Join(dir, "override.yaml")
	vendor := "trustyca-test-" + guid.MustCreate()
	require.NoError(t, os.WriteFile(override, []byte(noMigrations+
		"crypto_provider: {default: '"+dev+"', pkcs11_manufacturers: ['"+vendor+"-1']}\n"+
		"ca: {pkcs11_manufacturers: ['"+vendor+"-2'], key_providers: [{name: dev, config: '"+dev+"'}]}\n"), 0600))
	app := NewApp([]string{
		"--dry-run",
		"--cfg", cfgFile,
		"--cfg-override", override,
		"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
		"--backend-listen-url", testutils.CreateURL("http", "localhost"),
		"--aia-listen-url", testutils.CreateURL("http", "localhost"),
	})
	defer func() {
		if app != nil {
			assert.NoError(t, app.Close())
		}
	}()
	// the loader of the configuration sets variables of its own
	_, err = app.Configuration()
	require.NoError(t, err)
	environment, loaders := os.Environ(), cryptoprov.Registered()
	folders := []string{dir, filepath.Dir(cfgFile)}
	files := filesOf(t, folders)
	opened, listed := openFiles()
	require.NoError(t, app.Run(nil))
	stillOpen, _ := openFiles()
	assert.ElementsMatch(t, environment, os.Environ())
	assert.ElementsMatch(t, loaders, cryptoprov.Registered())
	assert.Equal(t, files, filesOf(t, folders))
	if listed {
		for _, name := range stillOpen {
			for _, folder := range folders {
				assert.False(t, strings.HasPrefix(name, folder), "left open: %s", name)
			}
		}
		require.NoError(t, app.Close())
		app = nil
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			left, _ := openFiles()
			assert.LessOrEqual(c, len(left), len(opened), "%v", left)
		}, 10*time.Second, 10*time.Millisecond)
	}
}

// openFiles returns what the open descriptors of the process are, and whether
// the platform lists them
func openFiles() ([]string, bool) {
	const folder = "/proc/self/fd"
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, false
	}
	var names []string
	for _, entry := range entries {
		// the one of the listing itself is closed
		name, err := os.Readlink(filepath.Join(folder, entry.Name()))
		if err == nil {
			names = append(names, name)
		}
	}
	return names, true
}

// filesOf returns the files under the folders, with their sizes and times
func filesOf(t *testing.T, folders []string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	for _, folder := range folders {
		require.NoError(t, filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			files[path] = fmt.Sprintf("%d %s %s", info.Size(), info.Mode(), info.ModTime())
			return nil
		}))
	}
	return files
}

// Test_checkServices covers the services of a listener in a dry run: they are
// looked up in their order, and the function of each one is given to invoke
func Test_checkServices(t *testing.T) {
	var invoked []any
	invoke := func(fn any) error {
		invoked = append(invoked, fn)
		return nil
	}
	require.NoError(t, checkServices(new(config.Configuration), "aia", &gserver.Config{}, invoke))
	assert.Empty(t, invoked, "a listener without services")

	err := checkServices(new(config.Configuration), "wfe", &gserver.Config{Services: []string{"status", "nosuch", "auth"}}, invoke)
	assert.EqualError(t, err, `service factory is not registered: "nosuch"`)
	require.Len(t, invoked, 1)
	assert.Equal(t, reflect.Func, reflect.TypeOf(invoked[0]).Kind())

	refused := errors.New("refused")
	err = checkServices(new(config.Configuration), "wfe", &gserver.Config{Services: []string{"status"}}, func(any) error {
		return refused
	})
	assert.EqualError(t, err, "service status of the wfe server: refused")
	assert.ErrorIs(t, err, refused)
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
		testutils.SetDataProtectionSeed(t)
		app := NewApp([]string{"--dry-run"}).WithConfiguration(newConfig(t))
		assert.NoError(t, app.Run(nil))
		require.NoError(t, app.Close())
	})
}

// Test_App_WithConfiguration_Container replaces a configuration that the
// container resolved: the dry run loads the OAuth2 clients of the new one, and
// Close closes the DB of each container
func Test_App_WithConfiguration_Container(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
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
	testutils.SetDataProtectionSeed(t)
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
	assert.Contains(t, err.Error(), "ca.key_providers: unable to load missing: ca.key_providers[0].config: unable to read file: "+syscall.ENOENT.Error())
	assert.NotContains(t, err.Error(), "/nonexistent/trustyca/kms.yaml")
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
