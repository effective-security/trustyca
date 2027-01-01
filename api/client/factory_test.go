package client

import (
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/gserver/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFactory(t *testing.T) {
	homeDir := os.Getenv("HOME")
	require.NotEmpty(t, homeDir, "HOME is not set")
	f, err := NewFactory([]Config{
		{
			Name: ClientNameCA,
			ServerURL: map[string]string{
				"local": "https://localhost:8880",
			},
			ClientTLS: gserver.TLSInfo{
				CertFile:      homeDir + "/.trustyca/certs/trustyca_peer.pem",
				KeyFile:       homeDir + "/.trustyca/certs/trustyca_peer.key",
				TrustedCAFile: homeDir + "/.trustyca/certs/trusty_infra_root.pem",
			},
		},
	}, WithTLS(nil))
	require.NoError(t, err)
	_, _, err = f.StatusClient(ClientNameCA, "invalid")
	assert.EqualError(t, err, "server invalid not found in client ca")
	_, _, err = f.StatusClient(ClientNameAIA, "local")
	assert.EqualError(t, err, "client aia not found")

	_, closer, err := f.StatusClient(ClientNameCA, "local")
	require.NoError(t, err)
	defer closer.Close()

	_, closer, err = f.OrgsClient(ClientNameCA, "local")
	require.NoError(t, err)
	defer closer.Close()

	_, closer, err = f.CAClient(ClientNameCA, "local")
	require.NoError(t, err)
	defer closer.Close()
	_, _, err = f.CAClient(ClientNameCA, "invalid")
	assert.EqualError(t, err, "server invalid not found in client ca")

	_, closer, err = f.CISClient(ClientNameCA, "local")
	require.NoError(t, err)
	defer closer.Close()

	assert.Nil(t, f.(*factory).dops.callerIdentity)
}

// TestNewFactory_Names covers the names of the clients: every client needs
// one, a name is unique, and each client dials with its own settings
func TestNewFactory_Names(t *testing.T) {
	_, err := NewFactory([]Config{
		{
			Name: ClientNameAIA,
		},
		{
			ServerURL: map[string]string{
				"backend": "https://localhost:8881",
			},
		},
	})
	assert.EqualError(t, err, "client 1 has no name")

	_, err = NewFactory([]Config{
		{
			Name: ClientNameAIA,
		},
		{
			Name: ClientNameAIA,
		},
	})
	assert.EqualError(t, err, "duplicate client: aia")

	f, err := NewFactory(nil)
	require.NoError(t, err)
	_, _, err = f.CAClient(ClientNameCA, "backend")
	assert.EqualError(t, err, "client ca not found")

	// the clients do not share their files: the aia client builds its TLS
	// configuration from files that do not exist, the ca client dials in
	// plaintext
	f, err = NewFactory([]Config{
		{
			Name: ClientNameAIA,
			ServerURL: map[string]string{
				"backend": "https://localhost:8881",
			},
			ClientTLS: gserver.TLSInfo{
				CertFile:      "/nope/aia.pem",
				KeyFile:       "/nope/aia.key",
				TrustedCAFile: "/nope/root.pem",
			},
		},
		{
			Name: ClientNameCA,
			ServerURL: map[string]string{
				"backend": "http://localhost:8881",
			},
		},
	})
	require.NoError(t, err)
	_, _, err = f.CAClient(ClientNameAIA, "backend")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to build TLS configuration")
	_, closer, err := f.CAClient(ClientNameCA, "backend")
	require.NoError(t, err)
	assert.NoError(t, closer.Close())
}

// TestFactory_WithTLS checks that the TLS configuration of the WithTLS
// option is the one the client dials with: the client TLS files, which do
// not exist here, are not read
func TestFactory_WithTLS(t *testing.T) {
	f, err := NewFactory([]Config{
		{
			Name: ClientNameCA,
			ServerURL: map[string]string{
				"local": "https://localhost:8880",
			},
			ClientTLS: gserver.TLSInfo{
				CertFile:      "/nope/client.pem",
				KeyFile:       "/nope/client.key",
				TrustedCAFile: "/nope/root.pem",
			},
		},
	})
	require.NoError(t, err)
	_, _, err = f.CAClient(ClientNameCA, "local")
	require.Error(t, err, "the client TLS files do not exist")
	assert.Contains(t, err.Error(), "unable to build TLS configuration")

	c, err := f.(*factory).NewClient(ClientNameCA, "local", WithTLS(&tls.Config{MinVersion: tls.VersionTLS12}))
	require.NoError(t, err)
	defer c.Close()
	assert.NotNil(t, c.Conn())
}

// TestFactory_UnreadFile covers a file of client_tls that cannot be read: the
// error has the setting and the cause, and not the value, which can be a key
// written where the name of its file belongs
func TestFactory_UnreadFile(t *testing.T) {
	const token = "t0ken-s3cret"
	other := filepath.Join(t.TempDir(), "other.pem")
	require.NoError(t, os.WriteFile(other, []byte("other\n"), 0600))

	const variable = "TRUSTYCA_TEST_CLIENT_KEY"
	t.Setenv(variable, token)
	for _, tc := range []struct {
		// setting is the name of the test, and of the setting of the error
		// without named
		setting string
		named   string
		tls     gserver.TLSInfo
	}{
		{
			// the name that the client opens is the expanded one
			setting: "key_of_a_variable",
			named:   "key",
			tls: gserver.TLSInfo{
				CertFile: other,
				KeyFile:  "$" + variable,
			},
		},
		{
			setting: "trusted_ca",
			tls:     gserver.TLSInfo{TrustedCAFile: token},
		},
		{
			setting: "cert",
			tls: gserver.TLSInfo{
				CertFile: token,
				KeyFile:  other,
			},
		},
		{
			setting: "key",
			tls: gserver.TLSInfo{
				CertFile: other,
				KeyFile:  token,
			},
		},
	} {
		t.Run(tc.setting, func(t *testing.T) {
			f, err := NewFactory([]Config{
				{
					Name: ClientNameCA,
					ServerURL: map[string]string{
						"backend": "https://localhost:1",
					},
					ClientTLS: tc.tls,
				},
			})
			require.NoError(t, err)
			_, _, err = f.BackendClient(ClientNameCA, "backend")
			require.EqualError(t, err, "unable to build TLS configuration: client_tls."+cmp.Or(tc.named, tc.setting)+": unable to read file: "+syscall.ENOENT.Error())
			assert.ErrorIs(t, err, os.ErrNotExist)
			assert.NotContains(t, fmt.Sprintf("%+v", err), token)
		})
	}
}

// TestFactory_FilesExpandedOnce covers a name of a file that has a variable of
// the environment: it is expanded as the factory is built, and the dial opens
// that name, whatever the variable has by then
func TestFactory_FilesExpandedOnce(t *testing.T) {
	const (
		variable = "TRUSTYCA_TEST_CLIENT_FILE"
		// of a file that is read
		notPEM = "unable to build TLS configuration: "
		unread = notPEM + "client_tls.key: unable to read file: "
	)
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.pem")
	// a name that has a variable after the expansion
	dollar := filepath.Join(dir, "$TRUSTYCA_TEST_UNSET.pem")
	other := filepath.Join(dir, "other.pem")
	for _, file := range []string{dollar, other} {
		require.NoError(t, os.WriteFile(file, []byte("other\n"), 0600))
	}

	for _, tc := range []struct {
		name string
		// built and dialed are the values of the variable
		built  string
		dialed string
		unread bool
	}{
		{
			name:   "changed_to_a_file",
			built:  missing,
			dialed: other,
			unread: true,
		},
		{
			name:   "changed_from_a_file",
			built:  other,
			dialed: missing,
		},
		{
			name:   "variable_in_the_expanded_name",
			built:  dollar,
			dialed: dollar,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(variable, tc.built)
			f, err := NewFactory([]Config{
				{
					Name: ClientNameCA,
					ServerURL: map[string]string{
						"backend": "https://localhost:1",
					},
					ClientTLS: gserver.TLSInfo{
						CertFile: other,
						KeyFile:  "$" + variable,
					},
				},
			})
			require.NoError(t, err)
			t.Setenv(variable, tc.dialed)
			_, _, err = f.BackendClient(ClientNameCA, "backend")
			if tc.unread {
				require.EqualError(t, err, unread+syscall.ENOENT.Error())
				return
			}
			require.ErrorContains(t, err, notPEM)
			assert.NotErrorIs(t, err, os.ErrNotExist, "the file is read")
		})
	}
}

// TestTLSFileError covers the errors that are not of a file of the section,
// which are returned as they are
func TestTLSFileError(t *testing.T) {
	files := &gserver.TLSInfo{
		CertFile: "/certs/client.pem",
		KeyFile:  "/certs/client.key",
	}
	for name, err := range map[string]error{
		"no_path":    errors.New("no certificate"),
		"other_file": &fs.PathError{Op: "open", Path: "/certs/other.pem", Err: syscall.ENOENT},
		// the trusted roots are not set
		"empty_path": &fs.PathError{Op: "open", Err: syscall.ENOENT},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Same(t, err, tlsFileError(files, err))
		})
	}
}

// TestConfig_TLSFiles covers the names of the files that a client opens
func TestConfig_TLSFiles(t *testing.T) {
	t.Setenv("HOME", "/home/trustyca")
	t.Setenv("TRUSTYCA_TEST_CERTS", "/certs")
	cfg := &Config{
		ClientTLS: gserver.TLSInfo{
			CertFile:      "$TRUSTYCA_TEST_CERTS/client.pem",
			KeyFile:       "~/client.key",
			TrustedCAFile: "$" + "{TRUSTYCA_TEST_CERTS}/root.pem",
			ClientCAFile:  "/certs/unused.pem",
		},
	}
	assert.Equal(t, &gserver.TLSInfo{
		CertFile:      "/certs/client.pem",
		KeyFile:       "/home/trustyca/client.key",
		TrustedCAFile: "/certs/root.pem",
	}, cfg.TLSFiles())
	assert.Equal(t, "~/client.key", cfg.ClientTLS.KeyFile, "the configuration is not changed")
	assert.Equal(t, &gserver.TLSInfo{}, new(Config).TLSFiles())
}

func TestFactoryCNA(t *testing.T) {
	ci := &callerIdentityMock{}
	cfgs := []Config{
		{
			Name: ClientNameCA,
			ServerURL: map[string]string{
				"local": "https://localhost:8880",
			},
			EnableCNA: true,
		},
	}

	f, err := NewFactory(cfgs, WithCallerIdentity(ci))
	require.NoError(t, err)
	assert.NotNil(t, f.(*factory).dops.callerIdentity)

	f, err = NewFactory(cfgs)
	require.NoError(t, err)
	assert.Nil(t, f.(*factory).dops.callerIdentity)

	c, err := f.(*factory).NewClient(ClientNameCA, "local", WithCallerIdentity(ci))
	require.NoError(t, err)
	ops := c.Opts()
	assert.NotNil(t, ops)
	con := c.Conn()
	assert.NotNil(t, con)
}

type callerIdentityMock struct {
	credentials.CallerIdentity
}

func (ci *callerIdentityMock) GetCallerIdentity(context.Context) (*credentials.Token, error) {
	return &credentials.Token{}, nil
}

// TestFactory_TLSFileReader covers the reader of the files of client_tls: each
// dial reads them with it, and its error has the setting and not the path
func TestFactory_TLSFileReader(t *testing.T) {
	const secret = "t0ken-s3cret"
	refused := errors.New("not a regular file")
	files := gserver.TLSInfo{
		CertFile:      "cert-" + secret,
		KeyFile:       "key-" + secret,
		TrustedCAFile: "root-" + secret,
	}
	var read []string
	f, err := NewFactory([]Config{
		{
			Name: ClientNameCA,
			ServerURL: map[string]string{
				"backend": "https://localhost:1",
			},
			ClientTLS: files,
		},
	}, WithTLSFileReader(func(name string) ([]byte, error) {
		read = append(read, name)
		return nil, &fs.PathError{Op: "read", Path: name, Err: refused}
	}))
	require.NoError(t, err)
	assert.Empty(t, read, "the files are read by a dial")
	for range 2 {
		read = nil
		_, _, err = f.BackendClient(ClientNameCA, "backend")
		require.EqualError(t, err, "unable to build TLS configuration: client_tls.trusted_ca: unable to read file: not a regular file")
		assert.ErrorIs(t, err, refused)
		assert.NotContains(t, fmt.Sprintf("%+v", err), secret)
		assert.Equal(t, []string{files.TrustedCAFile}, read)
	}
}

// TestFactory_TLSFileReader_Files covers a dial that passes: every file is read
// with the reader of the call, which takes the place of the one of the factory,
// the OCSP file beside the certificate too
func TestFactory_TLSFileReader_Files(t *testing.T) {
	certs := filepath.Join(os.Getenv("HOME"), ".trustyca", "certs")
	files := gserver.TLSInfo{
		CertFile:      filepath.Join(certs, "trustyca_server.pem"),
		KeyFile:       filepath.Join(certs, "trustyca_server.key"),
		TrustedCAFile: filepath.Join(certs, "trusty_infra_root.pem"),
	}
	f, err := NewFactory([]Config{
		{
			Name: ClientNameCA,
			ServerURL: map[string]string{
				"backend": "https://localhost:1",
			},
			ClientTLS: files,
		},
	}, WithTLSFileReader(func(string) ([]byte, error) {
		return nil, errors.New("the reader of the factory")
	}))
	require.NoError(t, err)

	var read []string
	_, closer, err := f.BackendClient(ClientNameCA, "backend", WithTLSFileReader(func(name string) ([]byte, error) {
		read = append(read, name)
		return os.ReadFile(name)
	}))
	require.NoError(t, err)
	require.NoError(t, closer.Close())
	assert.Equal(t, []string{
		files.TrustedCAFile,
		files.CertFile,
		files.KeyFile,
		filepath.Join(certs, "trustyca_server.ocsp"),
	}, read)
}
