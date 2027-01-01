package appcontainer

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/tlsconfig"
	"github.com/effective-security/trustyca/api/client"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What is said of a file of the configuration that a library is not given
// to read, after the name of its setting
const (
	cfgFileWaits = ": the file is a pipe or a device"
	cfgFileLong  = ": the file is longer than %d bytes"
)

// endsSoon runs a check of the configuration and returns its error. A check
// that waits for the pipe fails the test, after a writer ended its wait.
func endsSoon(t *testing.T, pipe string, check func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- check() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		w, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			_ = w.Close()
		}
		require.FailNow(t, "the check waits for the pipe")
		return nil
	}
}

// makePipe makes a pipe without a writer in the folder
func makePipe(t *testing.T, dir, name string) string {
	t.Helper()
	pipe := filepath.Join(dir, name)
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	return pipe
}

// longFile makes a file that is one byte longer than config.MaxFile, with a
// hole for its content
func longFile(t *testing.T, dir, name string, mode os.FileMode) string {
	t.Helper()
	long := filepath.Join(dir, name)
	f, err := os.OpenFile(long, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(config.MaxFile+1))
	require.NoError(t, f.Close())
	require.NoError(t, os.Chmod(long, mode))
	return long
}

// TestCheckCA_CatalogFiles covers the files of the profile catalog: a pipe or a long file among the profiles
// refuses the start and the dry run, with the name of the file, and is not
// waited for. A file of the folder that is no profile is not looked at.
func TestCheckCA_CatalogFiles(t *testing.T) {
	const profile = "description: TLS server certificate\nexpiry: 2160h\nusages:\n  - signing\n  - server auth\n"
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "server.yaml"), []byte(profile), 0o600))
	notes := makePipe(t, dir, "notes.txt")
	cfg := &config.Configuration{}
	cfg.CA.ProfileCatalog = dir
	check := func() error {
		_, err := checkCA(cfg, nil, nil)
		return err
	}
	require.NoError(t, endsSoon(t, notes, check))

	pipe := makePipe(t, dir, "client.yml")
	refused := "ca.profile_catalog: " + dir + ": unable to read profile client: client.yml" + cfgFileWaits
	err := endsSoon(t, pipe, check)
	require.EqualError(t, err, refused)
	_, err = provideCA(cfg, nil, nil, closing(t))
	require.EqualError(t, err, refused)
	require.NoError(t, os.Remove(pipe))

	longFile(t, dir, "long.yaml", 0o600)
	err = check()
	require.EqualError(t, err, "ca.profile_catalog: "+dir+": unable to read profile long: long.yaml"+fmt.Sprintf(cfgFileLong, config.MaxFile))
}

// TestCheckCache_Files covers the files of the client_tls of a Redis, which
// porto reads by their names: a pipe or a long file refuses the constructor
// and the dry run alike, with the name of its setting and without the path
func TestCheckCache_Files(t *testing.T) {
	dir := t.TempDir()
	pipe := makePipe(t, dir, "pipe.pem")
	long := longFile(t, dir, "long.pem", 0o600)
	cert := filepath.Join(dir, "cert.pem")
	require.NoError(t, os.WriteFile(cert, []byte("cert\n"), 0o600))
	for _, tc := range []struct {
		name string
		tls  tlsconfig.ClientTLS
		err  string
	}{
		{
			name: "trusted_ca",
			tls:  tlsconfig.ClientTLS{TrustedCAFile: pipe},
			err:  "cache.redis.client_tls.trusted_ca" + cfgFileWaits,
		},
		{
			name: "cert",
			tls: tlsconfig.ClientTLS{
				CertFile: pipe,
				KeyFile:  filepath.Join(dir, "missing.pem"),
			},
			err: "cache.redis.client_tls.cert" + cfgFileWaits,
		},
		{
			name: "key",
			tls: tlsconfig.ClientTLS{
				CertFile: cert,
				KeyFile:  pipe,
			},
			err: "cache.redis.client_tls.key" + cfgFileWaits,
		},
		{
			name: "long",
			tls:  tlsconfig.ClientTLS{TrustedCAFile: long},
			err:  "cache.redis.client_tls.trusted_ca" + fmt.Sprintf(cfgFileLong, config.MaxFile),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Configuration{
				Cache: config.Cache{
					Provider: cacheRedis,
					Redis: &cache.RedisConfig{
						Server:    "redis://localhost:1",
						ClientTLS: &tc.tls,
					},
				},
			}
			err := endsSoon(t, pipe, func() error { return checkRedis(cfg.Cache.Redis) })
			require.EqualError(t, err, tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", err), dir)

			closer := NewCloser(1)
			err = endsSoon(t, pipe, func() error {
				_, err := provideCache(cfg, closer)
				return err
			})
			require.NoError(t, closer.Close())
			require.EqualError(t, err, tc.err)
		})
	}
}

// TestCheckSQL_Files covers the files of the sql section that a library
// reads by their names, beside the ones of the connection that the driver
// opens: the migrations of sql.migrations_dir, a file that the source names
// with file://, and the length of the files of the connection
func TestCheckSQL_Files(t *testing.T) {
	const address = "postgres://trustyca@localhost:1/db"
	isolateDriver(t)

	t.Run("migrations", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "1_tables.up.sql"), []byte("SELECT 1;\n"), 0o600))
		notes := makePipe(t, dir, "notes.txt")
		cfg := &config.Configuration{
			SQL: config.SQL{
				DataSource:    address,
				MigrationsDir: dir,
			},
		}
		check := func() error {
			_, err := checkSQL(cfg)
			return err
		}
		require.NoError(t, endsSoon(t, notes, check))

		pipe := makePipe(t, dir, "1_tables.down.sql")
		err := endsSoon(t, pipe, check)
		require.EqualError(t, err, "sql.migrations_dir: 1_tables.down.sql"+cfgFileWaits)
		require.NoError(t, os.Remove(pipe))

		longFile(t, dir, "2_more.up.sql", 0o600)
		require.EqualError(t, check(), "sql.migrations_dir: 2_more.up.sql"+fmt.Sprintf(cfgFileLong, config.MaxFile))
	})

	t.Run("the file of the source", func(t *testing.T) {
		dir := t.TempDir()
		source := filepath.Join(dir, "source")
		require.NoError(t, os.WriteFile(source, []byte(address+"\n"), 0o600))
		cfg := &config.Configuration{SQL: config.SQL{DataSource: "file://" + source}}
		_, err := checkSQL(cfg)
		require.NoError(t, err)

		pipe := makePipe(t, dir, "pipe")
		cfg.SQL.DataSource = "file://" + pipe
		err = endsSoon(t, pipe, func() error {
			_, err := checkSQL(cfg)
			return err
		})
		require.EqualError(t, err, "sql.data_source: file://"+pipe+cfgFileWaits)
	})

	t.Run("the length of a file of the connection", func(t *testing.T) {
		dir := connectionFiles(t)
		long := longFile(t, dir, "long", 0o600)
		tooLong := fmt.Sprintf(": the file is longer than %d bytes: the driver reads a file of the TLS whole", config.MaxFile)
		for _, tc := range []struct {
			name   string
			params map[string]string
			err    string
		}{
			{
				name: "sslrootcert",
				params: map[string]string{
					"sslmode":     "verify-full",
					"sslrootcert": long,
				},
				err: "sql.data_source: sslrootcert" + tooLong,
			},
			{
				name: "sslcert",
				params: map[string]string{
					"sslcert": long,
					"sslkey":  filepath.Join(dir, keyFile),
				},
				err: "sql.data_source: sslcert" + tooLong,
			},
			{
				// also under an sslmode with which the driver goes on
				// without the pair: it has read the file by then
				name: "sslcert_prefer",
				params: map[string]string{
					"sslmode": "prefer",
					"sslcert": long,
					"sslkey":  filepath.Join(dir, keyFile),
				},
				err: "sql.data_source: sslcert" + tooLong,
			},
			{
				name: "sslkey",
				params: map[string]string{
					"sslcert": filepath.Join(dir, certFile),
					"sslkey":  long,
				},
				err: "sql.data_source: sslkey" + tooLong,
			},
			{
				// the driver reads the file of the passwords line by
				// line, and not whole
				name: "passfile",
				params: map[string]string{
					"sslmode":  "disable",
					"passfile": long,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				query := url.Values{}
				for name, value := range tc.params {
					query.Set(name, value)
				}
				_, err := checkSQL(&config.Configuration{
					SQL: config.SQL{DataSource: address + "?" + query.Encode()},
				})
				if tc.err == "" {
					require.NoError(t, err)
					return
				}
				require.EqualError(t, err, tc.err)
				assert.NotContains(t, fmt.Sprintf("%+v", err), dir)
			})
		}
	})
}

// TestProvideClientFactory_Files covers the files of the client_tls of a
// service client, which a client reads by their names when it is dialed: a
// pipe or a long file refuses the factory, with the name of its setting and
// without the path
func TestProvideClientFactory_Files(t *testing.T) {
	dir := t.TempDir()
	pipe := makePipe(t, dir, "pipe.pem")
	long := longFile(t, dir, "long.pem", 0o600)
	missing := filepath.Join(dir, "missing.pem")
	for _, tc := range []struct {
		name string
		tls  gserver.TLSInfo
		err  string
	}{
		{
			name: "cert",
			tls: gserver.TLSInfo{
				CertFile: pipe,
				KeyFile:  missing,
			},
			err: "clients[1].client_tls.cert" + cfgFileWaits,
		},
		{
			name: "key",
			tls: gserver.TLSInfo{
				CertFile: missing,
				KeyFile:  pipe,
			},
			err: "clients[1].client_tls.key" + cfgFileWaits,
		},
		{
			name: "trusted_ca",
			tls:  gserver.TLSInfo{TrustedCAFile: pipe},
			err:  "clients[1].client_tls.trusted_ca" + cfgFileWaits,
		},
		{
			name: "long",
			tls:  gserver.TLSInfo{TrustedCAFile: long},
			err:  "clients[1].client_tls.trusted_ca" + fmt.Sprintf(cfgFileLong, config.MaxFile),
		},
		{
			// a client reads its files when it is dialed
			name: "not there",
			tls: gserver.TLSInfo{
				CertFile:      missing,
				KeyFile:       missing,
				TrustedCAFile: missing,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Configuration{
				Clients: []client.Config{
					{
						Name: client.ClientNameCA,
					},
					{
						Name:      client.ClientNameAIA,
						ClientTLS: tc.tls,
					},
				},
			}
			_, err := provideClientFactory(cfg)
			if tc.err == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", err), dir)
		})
	}
}

// TestProvideClientFactory_ReplacedFile covers a file of a service client that
// becomes a pipe after the start checked it: the dial refuses it, and does not
// wait for a writer
func TestProvideClientFactory_ReplacedFile(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root.pem")
	require.NoError(t, os.WriteFile(root, []byte("root\n"), 0o600))
	f, err := provideClientFactory(&config.Configuration{
		Clients: []client.Config{
			{
				Name: client.ClientNameCA,
				ServerURL: map[string]string{
					"backend": "https://localhost:1",
				},
				ClientTLS: gserver.TLSInfo{TrustedCAFile: root},
			},
		},
	})
	require.NoError(t, err)

	require.NoError(t, os.Remove(root))
	makePipe(t, dir, "root.pem")
	err = endsSoon(t, root, func() error {
		_, _, err := f.BackendClient(client.ClientNameCA, "backend")
		return err
	})
	require.EqualError(t, err, "unable to build TLS configuration: client_tls.trusted_ca: unable to read file: the file is a pipe or a device")
	assert.NotContains(t, fmt.Sprintf("%+v", err), dir)
}

// TestProvideCache_Staple covers the OCSP file beside the certificate of a
// Redis, which no setting names: a pipe is refused by the start and by the dry
// run, and not waited for
func TestProvideCache_Staple(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "client.pem")
	require.NoError(t, os.WriteFile(cert, []byte("client\n"), 0o600))
	staple := makePipe(t, dir, "client.ocsp")
	cfg := &config.Configuration{
		Cache: config.Cache{
			Provider: cacheRedis,
			Redis: &cache.RedisConfig{
				Server: "redis://localhost:1",
				ClientTLS: &tlsconfig.ClientTLS{
					CertFile: cert,
					KeyFile:  cert,
				},
			},
		},
	}
	startErr := endsSoon(t, staple, func() error {
		_, err := provideCache(cfg, closing(t))
		return err
	})
	require.EqualError(t, startErr, "client_tls: unable to read OCSP file "+staple+": read "+staple+": the file is a pipe or a device")
	dryErr := endsSoon(t, staple, func() error { return checkRedis(cfg.Cache.Redis) })
	require.EqualError(t, dryErr, startErr.Error())
}
