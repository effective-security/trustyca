package config_test

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What is said of a file that is not read, after the name of its setting
const (
	fileWaits   = ": the file is a pipe or a device"
	fileOther   = ": the file is not a regular file"
	fileLong    = ": the file is longer than %d bytes"
	fileMissing = ": unable to read file: no such file or directory"
	fileFolder  = ": unable to read file: is a directory"
)

// fileKinds are the files of a folder of a test, by what they are
type fileKinds struct {
	dir     string
	regular string
	empty   string
	missing string
	pipe    string
	link    string
	socket  string
	device  string
}

// content is what the regular file of fileKinds has
const content = "listen: 8443\n"

// newFileKinds makes a folder with a file of each kind. The pipe has no
// writer: a read by its name waits for one without end.
func newFileKinds(t *testing.T) *fileKinds {
	t.Helper()
	// a short path: the one of a socket is limited
	dir, err := os.MkdirTemp("", "cfg")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	k := &fileKinds{
		dir:     dir,
		regular: filepath.Join(dir, "regular.yaml"),
		empty:   filepath.Join(dir, "empty.yaml"),
		missing: filepath.Join(dir, "missing.yaml"),
		pipe:    filepath.Join(dir, "pipe.yaml"),
		link:    filepath.Join(dir, "link.yaml"),
		socket:  filepath.Join(dir, "socket.yaml"),
		device:  "/dev/zero",
	}
	require.NoError(t, os.WriteFile(k.regular, []byte(content), 0o600))
	require.NoError(t, os.WriteFile(k.empty, nil, 0o600))
	require.NoError(t, syscall.Mkfifo(k.pipe, 0o600))
	require.NoError(t, os.Symlink(k.pipe, k.link))
	l, err := net.Listen("unix", k.socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	return k
}

// returns runs a read of the configuration and returns its error. A read that
// waits for the pipe fails the test, after a writer ended its wait.
func returns(t *testing.T, pipe string, read func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- read() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		w, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			_ = w.Close()
		}
		require.FailNow(t, "the read waits for the pipe")
		return nil
	}
}

// TestCheckFile covers the check of a file that a library reads by its name:
// a pipe, a device and any other file that is not a regular one are refused,
// and a file that is longer than the limit, with the name of the setting and
// never the path. What is not there, and a folder, are left to the reader,
// which has its own error for them.
func TestCheckFile(t *testing.T) {
	t.Parallel()
	const setting = "cache.redis.client_tls.key"
	k := newFileKinds(t)
	limit := int64(len(content))

	for _, tc := range []struct {
		name  string
		path  string
		limit int64
		err   string
	}{
		{
			name:  "a regular file of the limit",
			path:  k.regular,
			limit: limit,
		},
		{
			name:  "an empty file",
			path:  k.empty,
			limit: limit,
		},
		{
			name:  "no path",
			limit: limit,
		},
		{
			name:  "a file that is not there",
			path:  k.missing,
			limit: limit,
		},
		{
			name:  "a folder",
			path:  k.dir,
			limit: limit,
		},
		{
			name:  "a longer file",
			path:  k.regular,
			limit: limit - 1,
			err:   setting + fmt.Sprintf(fileLong, limit-1),
		},
		{
			name:  "a pipe",
			path:  k.pipe,
			limit: limit,
			err:   setting + fileWaits,
		},
		{
			name:  "a link to a pipe",
			path:  k.link,
			limit: limit,
			err:   setting + fileWaits,
		},
		{
			name:  "a device",
			path:  k.device,
			limit: limit,
			err:   setting + fileWaits,
		},
		{
			name:  "a socket",
			path:  k.socket,
			limit: limit,
			err:   setting + fileOther,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			file := config.PathSetting{
				Name: setting,
				Path: tc.path,
			}
			err := config.CheckFile(file, tc.limit)
			if tc.err == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", err), k.dir)
		})
	}

	t.Run("several", func(t *testing.T) {
		t.Parallel()
		files := []config.PathSetting{
			{
				Name: "tls.trusted_ca",
			},
			{
				Name: "tls.cert",
				Path: k.regular,
			},
			{
				Name: "tls.key",
				Path: k.pipe,
			},
			{
				Name: "tls.other",
				Path: k.socket,
			},
		}
		require.EqualError(t, config.CheckFiles(files, limit), "tls.key"+fileWaits)
		require.NoError(t, config.CheckFiles(files[:2], limit))
	})
}

// TestReadFile covers the read of a file of the configuration: it is opened
// once and without a wait, and is a regular file of the limit at most
func TestReadFile(t *testing.T) {
	t.Parallel()
	const setting = "auth.oauth2_clients"
	k := newFileKinds(t)
	limit := len(content)

	for _, tc := range []struct {
		name  string
		path  string
		limit int
		exp   string
		err   string
	}{
		{
			name:  "a regular file of the limit",
			path:  k.regular,
			limit: limit,
			exp:   content,
		},
		{
			name:  "an empty file",
			path:  k.empty,
			limit: limit,
		},
		{
			name:  "a longer file",
			path:  k.regular,
			limit: limit - 1,
			err:   setting + fmt.Sprintf(fileLong, limit-1),
		},
		{
			name:  "a file that is not there",
			path:  k.missing,
			limit: limit,
			err:   setting + fileMissing,
		},
		{
			name:  "a folder",
			path:  k.dir,
			limit: limit,
			err:   setting + fileFolder,
		},
		{
			name:  "a pipe",
			path:  k.pipe,
			limit: limit,
			err:   setting + fileWaits,
		},
		{
			name:  "a link to a pipe",
			path:  k.link,
			limit: limit,
			err:   setting + fileWaits,
		},
		{
			// it has no end
			name:  "a device",
			path:  k.device,
			limit: limit,
			err:   setting + fileWaits,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			file := config.PathSetting{
				Name: setting,
				Path: tc.path,
			}
			var got []byte
			err := returns(t, k.pipe, func() error {
				var err error
				got, err = config.ReadFile(file, tc.limit)
				return err
			})
			if tc.err == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.exp, string(got))
				return
			}
			require.EqualError(t, err, tc.err)
			assert.Nil(t, got)
			assert.NotContains(t, fmt.Sprintf("%+v", err), k.dir)
		})
	}

	t.Run("not there", func(t *testing.T) {
		t.Parallel()
		_, err := config.ReadFile(config.PathSetting{
			Name: setting,
			Path: k.missing,
		}, limit)
		assert.ErrorIs(t, err, os.ErrNotExist)
	})
}

// TestReadValueFile covers the reader of the values that name a file with
// file://: the file is one of ReadFile, of MaxFile at most, and the error
// has the reference, which is all that is known of the setting
func TestReadValueFile(t *testing.T) {
	t.Parallel()
	k := newFileKinds(t)

	got, err := config.ReadValueFile(k.regular)
	require.NoError(t, err)
	assert.Equal(t, content, string(got))

	err = returns(t, k.pipe, func() error {
		_, err := config.ReadValueFile(k.pipe)
		return err
	})
	require.EqualError(t, err, "file://"+k.pipe+fileWaits)

	_, err = config.ReadValueFile(k.missing)
	require.EqualError(t, err, "file://"+k.missing+fileMissing)
	assert.ErrorIs(t, err, os.ErrNotExist)

	long := filepath.Join(k.dir, "long.pem")
	f, err := os.Create(long)
	require.NoError(t, err)
	// a file with a hole: nothing is written
	require.NoError(t, f.Truncate(config.MaxFile+1))
	require.NoError(t, f.Close())
	_, err = config.ReadValueFile(long)
	require.EqualError(t, err, "file://"+long+fmt.Sprintf(fileLong, config.MaxFile))
}

// TestReadTLSFile covers the reader of the TLS files for porto: the error is
// one of the file system with the name that was asked for, by which
// UnreadPathError finds the setting
func TestReadTLSFile(t *testing.T) {
	t.Parallel()
	const setting = "server_tls.key"
	k := newFileKinds(t)
	long := filepath.Join(k.dir, "long.pem")
	f, err := os.Create(long)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(config.MaxFile+1))
	require.NoError(t, f.Close())

	got, err := config.ReadTLSFile(k.regular)
	require.NoError(t, err)
	assert.Equal(t, content, string(got))

	// the system refuses to open it, each one with its own error
	_, err = config.ReadTLSFile(k.socket)
	require.Error(t, err)

	for path, exp := range map[string]string{
		k.missing: fileMissing,
		k.dir:     fileFolder,
		k.pipe:    fileWaits,
		k.link:    fileWaits,
		k.device:  fileWaits,
		long:      fmt.Sprintf(fileLong, config.MaxFile),
	} {
		err := returns(t, k.pipe, func() error {
			_, err := config.ReadTLSFile(path)
			return err
		})
		var perr *fs.PathError
		require.ErrorAs(t, err, &perr, path)
		assert.Equal(t, path, perr.Path)
		assert.Equal(t, path == k.missing, errors.Is(err, fs.ErrNotExist), path)

		// as porto wraps it
		err = config.UnreadPathError([]config.PathSetting{
			{
				Name: setting,
				Path: path,
			},
		}, errors.Wrapf(err, "unable to read key file %s", path))
		require.EqualError(t, err, setting+exp)
		assert.NotContains(t, fmt.Sprintf("%+v", err), k.dir)
	}
}

// TestFolderFS covers the files of a folder that a library reads through an
// fs.FS: each one is opened as ReadFile does, and is named in the error with
// the setting of the folder, without its path
func TestFolderFS(t *testing.T) {
	t.Parallel()
	const setting = "ca.profile_catalog"
	folder := func(path string, limit int) fs.FS {
		return config.FolderFS(config.PathSetting{
			Name: setting,
			Path: path,
		}, limit)
	}

	t.Run("regular files", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(content), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "b.yaml"), nil, 0o600))
		require.NoError(t, fstest.TestFS(folder(dir, len(content)), "a.yaml", "b.yaml"))
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		k := newFileKinds(t)
		require.NoError(t, os.Mkdir(filepath.Join(k.dir, "folder.yaml"), 0o700))
		fsys := folder(k.dir, len(content)-1)
		for path, reason := range map[string]string{
			k.pipe:                              fileWaits,
			k.link:                              fileWaits,
			k.regular:                           fmt.Sprintf(fileLong, len(content)-1),
			k.missing:                           fileMissing,
			filepath.Join(k.dir, "folder.yaml"): fileFolder,
		} {
			name := filepath.Base(path)
			err := returns(t, k.pipe, func() error {
				_, err := fs.ReadFile(fsys, name)
				return err
			})
			require.EqualError(t, err, setting+": "+name+reason)
			assert.NotContains(t, fmt.Sprintf("%+v", err), k.dir)
		}
	})

	t.Run("replaced", func(t *testing.T) {
		t.Parallel()
		k := newFileKinds(t)
		fsys := folder(k.dir, len(content))
		got, err := fs.ReadFile(fsys, "regular.yaml")
		require.NoError(t, err)
		require.Equal(t, content, string(got))
		require.NoError(t, os.Rename(k.pipe, k.regular))
		err = returns(t, k.regular, func() error {
			_, err := fs.ReadFile(fsys, "regular.yaml")
			return err
		})
		require.EqualError(t, err, setting+": regular.yaml"+fileWaits)
	})

	t.Run("outside of the folder", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(content), 0o600))
		sub := filepath.Join(dir, "sub")
		require.NoError(t, os.Mkdir(sub, 0o700))
		// the last one is a name that the operating system cannot have
		for _, name := range []string{"../a.yaml", "/a.yaml", "a\x00.yaml"} {
			_, err := folder(sub, len(content)).Open(name)
			require.ErrorIs(t, err, fs.ErrInvalid, name)
		}
	})

	t.Run("no folder", func(t *testing.T) {
		t.Parallel()
		_, err := fs.ReadDir(folder(filepath.Join(t.TempDir(), "missing"), len(content)), ".")
		require.EqualError(t, err, setting+fileMissing)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("a link before ..", func(t *testing.T) {
		t.Parallel()
		// live is a link to release/etc, so live/../sql is release/sql
		dir := t.TempDir()
		for sub, text := range map[string]string{
			"release/etc": "",
			"release/sql": "of the release",
			"sql":         "of another folder",
		} {
			require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, sub, "a.yaml"), []byte(text), 0o600))
		}
		require.NoError(t, os.Symlink(filepath.Join(dir, "release/etc"), filepath.Join(dir, "live")))
		got, err := fs.ReadFile(folder(dir+"/live/../sql", 100), "a.yaml")
		require.NoError(t, err)
		assert.Equal(t, "of the release", string(got), "from the folder that is listed")
	})

	t.Run("removed after the listing", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		path := filepath.Join(dir, "a.yaml")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		entries, err := fs.ReadDir(folder(dir, len(content)), ".")
		require.NoError(t, err)
		require.Len(t, entries, 1)
		require.NoError(t, os.Remove(path))
		// an error of Info would have the path
		info, err := entries[0].Info()
		require.NoError(t, err)
		assert.Equal(t, "a.yaml", info.Name())
	})

	t.Run("not a folder", func(t *testing.T) {
		t.Parallel()
		k := newFileKinds(t)
		for _, path := range []string{k.regular, k.pipe} {
			err := returns(t, k.pipe, func() error {
				_, err := fs.ReadDir(folder(path, len(content)), ".")
				return err
			})
			require.EqualError(t, err, setting+": unable to read file: not a directory")
			assert.NotContains(t, fmt.Sprintf("%+v", err), k.dir)
		}
	})

	t.Run("no value", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, folder("", len(content)))
	})
}

// TestLoad_NoRegularFile covers the files that the loader of the
// configuration reads: the configuration file, its hostmap, the override that
// the hostmap names for the host and the one of the caller, and a file that a
// value names with file://. A pipe in the place of one is refused,
// and not waited for.
func TestLoad_NoRegularFile(t *testing.T) {
	t.Parallel()
	const (
		valid    = "---\nservice:\n  environment: test\n"
		cfgName  = "config.yaml"
		pipeName = "pipe.yaml"
	)
	// folder returns a folder with a configuration file and a pipe
	folder := func(t *testing.T, cfg string) (cfgFile, pipe string) {
		dir := t.TempDir()
		cfgFile = filepath.Join(dir, cfgName)
		require.NoError(t, os.WriteFile(cfgFile, []byte(cfg), 0o600))
		pipe = filepath.Join(dir, pipeName)
		require.NoError(t, syscall.Mkfifo(pipe, 0o600))
		return cfgFile, pipe
	}
	load := func(t *testing.T, pipe, cfgFile, override string) (*config.Configuration, error) {
		cfg := new(config.Configuration)
		err := returns(t, pipe, func() error {
			return config.LoadWithOverride(cfgFile, override, cfg, nil)
		})
		return cfg, err
	}

	t.Run("regular files", func(t *testing.T) {
		t.Parallel()
		cfgFile, pipe := folder(t, valid)
		value := filepath.Join(filepath.Dir(cfgFile), "source")
		require.NoError(t, os.WriteFile(value, []byte("postgres://db\n"), 0o600))
		override := filepath.Join(filepath.Dir(cfgFile), "override.yaml")
		require.NoError(t, os.WriteFile(override, []byte("---\nsql:\n  data_source: file://"+value+"\n"), 0o600))
		require.NoError(t, os.WriteFile(cfgFile+".hostmap", []byte("---\noverride:\n  no-such-host: missing.yaml\n"), 0o600))

		cfg, err := load(t, pipe, cfgFile, override)
		require.NoError(t, err)
		assert.Equal(t, "test", cfg.Service.Environment)
		assert.Equal(t, "postgres://db", cfg.SQL.DataSource)
	})

	t.Run("the configuration file", func(t *testing.T) {
		t.Parallel()
		_, pipe := folder(t, valid)
		_, err := load(t, pipe, pipe, "")
		require.ErrorContains(t, err, "configuration file"+fileWaits)

		_, err = config.Load(pipe)
		require.ErrorContains(t, err, "configuration file"+fileWaits)
	})

	t.Run("the override", func(t *testing.T) {
		t.Parallel()
		cfgFile, pipe := folder(t, valid)
		_, err := load(t, pipe, cfgFile, pipe)
		require.ErrorContains(t, err, "configuration override"+fileWaits)
	})

	t.Run("the hostmap", func(t *testing.T) {
		t.Parallel()
		cfgFile, pipe := folder(t, valid)
		require.NoError(t, os.Symlink(pipe, cfgFile+".hostmap"))
		_, err := load(t, pipe, cfgFile, "")
		require.ErrorContains(t, err, "configuration hostmap"+fileWaits)
	})

	t.Run("an override of the hostmap", func(t *testing.T) {
		t.Parallel()
		cfgFile, pipe := folder(t, valid)
		hostmap := "---\noverride:\n  no-such-host: missing.yaml\n  other-host: " + pipeName + "\n"
		require.NoError(t, os.WriteFile(cfgFile+".hostmap", []byte(hostmap), 0o600))
		err := returns(t, pipe, func() error {
			return config.LoadForHostName(cfgFile, "other-host", new(config.Configuration))
		})
		require.ErrorContains(t, err, "configuration hostmap: override of the host"+fileWaits)
		// the override of another host is not read
		_, err = load(t, pipe, cfgFile, "")
		require.NoError(t, err)
	})

	t.Run("the file of a value", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pipe := filepath.Join(dir, pipeName)
		require.NoError(t, syscall.Mkfifo(pipe, 0o600))
		cfgFile := filepath.Join(dir, cfgName)
		require.NoError(t, os.WriteFile(cfgFile, []byte("---\nsql:\n  data_source: file://"+pipe+"\n"), 0o600))
		_, err := load(t, pipe, cfgFile, "")
		require.ErrorContains(t, err, "file://"+pipe+fileWaits)
	})
}

// TestLoadOAuth2Clients_NoRegularFile covers the file of the OAuth2 clients
// and a file that a value of it names with file://: a pipe is refused, and
// not waited for
func TestLoadOAuth2Clients_NoRegularFile(t *testing.T) {
	t.Parallel()
	k := newFileKinds(t)

	err := returns(t, k.pipe, func() error {
		_, err := config.LoadOAuth2Clients(k.pipe)
		return err
	})
	require.EqualError(t, err, "auth.oauth2_clients"+fileWaits)

	clients := filepath.Join(k.dir, "clients.yaml")
	secret := filepath.Join(k.dir, "secret")
	require.NoError(t, os.WriteFile(secret, []byte("s3cret\n"), 0o600))
	body := "---\nclients:\n  - provider_id: google\n    client_id: trustyca\n    client_secret: file://%s\n"
	require.NoError(t, os.WriteFile(clients, fmt.Appendf(nil, body, secret), 0o600))
	cfg, err := config.LoadOAuth2Clients(clients)
	require.NoError(t, err)
	require.Len(t, cfg.Clients, 1)
	assert.Equal(t, "s3cret", cfg.Clients[0].ClientSecret)

	require.NoError(t, os.WriteFile(clients, fmt.Appendf(nil, body, k.pipe), 0o600))
	err = returns(t, k.pipe, func() error {
		_, err := config.LoadOAuth2Clients(clients)
		return err
	})
	require.ErrorContains(t, err, "auth.oauth2_clients: file://"+k.pipe+fileWaits)
}
