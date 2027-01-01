package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/x/guid"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/dig"
)

// runLimited runs the app and returns its error. A run that does not end by
// itself fails the test: it is stopped with a signal, as an instance that was
// started is, unless it waits in a call of the system.
func runLimited(t *testing.T, app *App) error {
	t.Helper()
	const limit = 20 * time.Second
	sigs := make(chan os.Signal, 2)
	app.WithSignal(sigs)
	done := make(chan error, 1)
	go func() { done <- app.Run(nil) }()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
	}
	sigs <- syscall.SIGTERM
	select {
	case <-done:
	case <-time.After(limit):
	}
	require.Fail(t, "the run does not end")
	return nil
}

// Test_App_DryRun_CPUProfile covers the file of --cpu-profile: the dry run
// refuses what the start cannot create, with its error, and leaves the folder
// and a file that is there as they were
func Test_App_DryRun_CPUProfile(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err)
	// a link in the path of the folder would count for the chain of links
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	override := filepath.Join(dir, "override.yaml")
	require.NoError(t, os.WriteFile(override, []byte(noMigrations+"cache: {provider: memory}\n"), 0600))
	const content = "the profile of a running instance"
	former := filepath.Join(dir, "former.prof")
	require.NoError(t, os.WriteFile(former, []byte(content), 0600))
	readOnly := filepath.Join(dir, "readonly.prof")
	require.NoError(t, os.WriteFile(readOnly, nil, 0400))
	writeOnly := filepath.Join(dir, "writeonly.prof")
	require.NoError(t, os.WriteFile(writeOnly, nil, 0200))
	closed := filepath.Join(dir, "closed")
	require.NoError(t, os.Mkdir(closed, 0500))
	pipe := filepath.Join(dir, "pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0600))

	run := func(t *testing.T, file string, args ...string) error {
		t.Helper()
		app := NewApp(append([]string{
			"--cfg", cfgFile,
			"--cfg-override", override,
			"--cpu-profile", file,
			"--wfe-listen-url", "none",
			"--backend-listen-url", "none",
			"--aia-listen-url", "none",
		}, args...))
		defer func() { assert.NoError(t, app.Close()) }()
		return runLimited(t, app)
	}

	// the start creates the file that a link names
	link := func(name, target string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.Symlink(target, path))
		return path
	}
	linkNew := link("new.link", "linked.prof")
	linkMissing := link("missing.link", filepath.Join("missing", "cpu.prof"))
	linkOfLink := link("link.link", "missing.link")
	// the longest chain of links that Linux follows; others follow fewer
	chain, links := "chained.prof", maxLinks
	if runtime.GOOS != "linux" {
		links = 5
	}
	for i := range links {
		name := "chain" + strconv.Itoa(i)
		link(name, chain)
		chain = name
	}
	// the path of a socket has a limit of about 100 bytes
	short, err := os.MkdirTemp("", "s")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(short)) })
	socket := filepath.Join(short, "s")
	listener, err := new(net.ListenConfig).Listen(t.Context(), "unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, listener.Close()) })
	// ".." of a linked folder is the one of its target
	sub := filepath.Join(closed, "sub")
	require.NoError(t, os.Chmod(closed, 0700))
	require.NoError(t, os.Mkdir(sub, 0700))
	require.NoError(t, os.Chmod(closed, 0500))
	// for the removal of the folder of the test
	t.Cleanup(func() { assert.NoError(t, os.Chmod(closed, 0700)) })
	linkSub := link("sub.link", sub)

	before := filesOf(t, []string{dir})
	for name, file := range map[string]string{
		"new":      filepath.Join(dir, "new.prof"),
		"former":   former,
		"link":     linkNew,
		"links":    filepath.Join(dir, chain),
		"device":   "/dev/zero",
		"pipe":     pipe,
		"no_file":  os.DevNull,
		"no_value": "",
	} {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, run(t, file, "--dry-run"))
		})
	}
	for _, tc := range []struct {
		name string
		file string
		err  string
		mode bool
		// linux is a case whose error is another one on other systems
		linux bool
	}{
		{
			name: "folder",
			file: dir,
			err:  "is a directory",
		},
		{
			name: "missing_folder",
			file: filepath.Join(dir, "missing", "cpu.prof"),
			err:  "no such file or directory",
		},
		{
			name: "link_to_a_missing_folder",
			file: linkMissing,
			err:  "no such file or directory",
		},
		{
			name: "socket",
			file: socket,
			err:  "no such device or address",

			linux: true,
		},
		{
			name: "link_to_a_link",
			file: linkOfLink,
			err:  "no such file or directory",
		},
		{
			name: "folder_above_a_link",
			file: linkSub + "/../cpu.prof",
			err:  "permission denied",
			mode: true,
		},
		{
			name: "file_as_folder",
			file: filepath.Join(former, "cpu.prof"),
			err:  "not a directory",
		},
		{
			name: "read_only_file",
			file: readOnly,
			err:  "permission denied",
			mode: true,
		},
		{
			// the start opens the file for reading too
			name: "write_only_file",
			file: writeOnly,
			err:  "permission denied",
			mode: true,
		},
		{
			name: "read_only_folder",
			file: filepath.Join(closed, "cpu.prof"),
			err:  "permission denied",
			mode: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mode && os.Geteuid() == 0 {
				t.Skip("the modes of a file do not stop root")
			}
			if tc.linux && runtime.GOOS != "linux" {
				t.Skip("the error is the one of Linux")
			}
			exp := "unable to create CPU profile: open " + tc.file + ": " + tc.err
			assert.EqualError(t, run(t, tc.file, "--dry-run"), exp)
			assert.EqualError(t, run(t, tc.file), exp, "the error of the start")
		})
	}
	assert.Equal(t, before, filesOf(t, []string{dir}))
	got, err := os.ReadFile(former)
	require.NoError(t, err)
	assert.Equal(t, content, string(got))

	// a start opens a pipe for reading and writing, and waits for no reader.
	// The profiler itself is of the process, and can run for the test.
	f, err := os.Create(pipe)
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

// Test_App_DryRun_LoadProviders covers --load-providers: the dry run loads the
// crypto providers that a start does, ends with the cause of the start when one
// does not load or does not have the key of the tokens, and Close closes them
func Test_App_DryRun_LoadProviders(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	cfgFile, err := configloader.GetAbsFilename("etc/dev/"+config.ConfigFileName, projFolder)
	require.NoError(t, err)

	const (
		unavailable = "unavailable"
		withKey     = "svc-with-key"
	)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var loads, closes atomic.Int32
	notLoaded := errors.New("the module of the test is not there")
	vendor := "trustyca-test-" + guid.MustCreate()
	require.NoError(t, cryptoprov.Register(vendor, func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		if tc.Model() == unavailable {
			return nil, notLoaded
		}
		loads.Add(1)
		prov := closedProvider{
			Provider: inmemcrypto.NewProvider(),
			cfg:      tc,
			closed:   func(string) { closes.Add(1) },
		}
		if tc.Model() == withKey {
			return &vendorProvider{
				closedProvider: prov,
				key:            key,
			}, nil
		}
		return &prov, nil
	}))
	t.Cleanup(func() { _, _ = cryptoprov.Unregister(vendor) })

	dir := t.TempDir()
	put := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		return path
	}
	token := func(model string) string {
		return put(model+".yaml", "manufacturer: "+vendor+"\nmodel: "+model+"\n")
	}
	tokens := func(model string) string {
		return put("tokens-"+model+".yaml", "issuer: trustyca\nprivate_key: 'pkcs11:manufacturer="+vendor+";model="+model+";serial=1;id=1;type=private'\n")
	}
	settings := func(service, authority, jwtFile string) string {
		res := noMigrations +
			"cache: {provider: memory}\n" +
			"crypto_provider: {default: '" + token(service) + "'}\n" +
			"ca: {key_providers: [{name: issuing, config: '" + token(authority) + "'}]}\n"
		if jwtFile != "" {
			res += "auth: {jwt_provider: '" + jwtFile + "'}\n"
		}
		return res
	}
	run := func(t *testing.T, content string, args ...string) (*App, error) {
		t.Helper()
		app := NewApp(append([]string{
			"--cfg", cfgFile,
			"--cfg-override", put("override.yaml", content),
			"--wfe-listen-url", testutils.CreateURL("http", "localhost"),
			"--backend-listen-url", testutils.CreateURL("http", "localhost"),
			"--aia-listen-url", "none",
		}, args...))
		return app, runLimited(t, app)
	}

	for _, tc := range []struct {
		name    string
		content string
		// loads is how many providers load before the dry run ends: the
		// backend listener, whose service takes the registry, is the first
		loads int32
		// err is the cause, when one is refused
		err string
	}{
		{
			name:    "loaded",
			content: settings("svc", "issuing", ""),
			loads:   2,
		},
		{
			name:    "service_provider",
			content: settings(unavailable, "issuing", ""),
			loads:   1,
			err:     notLoaded.Error(),
		},
		{
			name:    "authority_provider",
			content: settings("svc", unavailable, ""),
			err:     notLoaded.Error(),
		},
		{
			name:    "key_of_the_tokens",
			content: settings(withKey, "issuing", tokens(withKey)),
			loads:   2,
		},
		{
			name:    "missing_key_of_the_tokens",
			content: settings("svc", "issuing", tokens("svc")),
			loads:   2,
			err:     "private_key cannot be loaded",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loads.Store(0)
			closes.Store(0)
			app, err := run(t, tc.content, "--dry-run")
			assert.NoError(t, err, "without the option no provider is asked")
			require.NoError(t, app.Close())
			require.Zero(t, loads.Load())

			app, err = run(t, tc.content, "--dry-run", "--load-providers")
			assert.Equal(t, tc.loads, loads.Load())
			assert.Empty(t, app.servers)
			assert.Nil(t, app.scheduler)
			if tc.err == "" {
				require.NoError(t, err)
				// the container has what the dry run built
				require.NoError(t, app.container.Invoke(func(crypto *cryptoprov.Crypto, registry *ca.Registry) {
					assert.NotNil(t, crypto)
					assert.NotNil(t, registry)
				}))
				assert.Equal(t, tc.loads, loads.Load())
			} else {
				require.ErrorContains(t, err, tc.err)
			}
			require.NoError(t, app.Close())
			assert.Equal(t, loads.Load(), closes.Load(), "what was loaded is closed")

			if tc.err != "" {
				app, started := run(t, tc.content)
				require.NoError(t, app.Close())
				require.Error(t, started)
				assert.EqualError(t, dig.RootCause(err), dig.RootCause(started).Error(), "the cause of the start")
			}
		})
	}

	app, err := run(t, settings("svc", "issuing", ""), "--load-providers")
	assert.EqualError(t, err, "--load-providers is for --dry-run: a start loads the crypto providers")
	assert.NoError(t, app.Close())
}
