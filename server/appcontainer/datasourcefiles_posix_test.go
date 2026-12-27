//go:build !windows

package appcontainer

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFileModes covers the modes of the key and of the file of the passwords,
// bit by bit, against what the driver does with them
func TestFileModes(t *testing.T) {
	const password = "t0ken-s3cret"
	isolateDriver(t)
	dir := connectionFiles(t)
	key, err := os.ReadFile(filepath.Join(dir, keyFile))
	require.NoError(t, err)

	modes := []fs.FileMode{0o600, 0o400}
	for bit := fs.FileMode(1); bit <= 0o100; bit <<= 1 {
		modes = append(modes, 0o600|bit)
	}
	for _, mode := range modes {
		t.Run(fmt.Sprintf("%#o", mode), func(t *testing.T) {
			path := filepath.Join(dir, fmt.Sprintf("key%o", mode))
			writeMode(t, path, key, mode)
			info, err := os.Stat(path)
			require.NoError(t, err)
			starts := driverStarts(t, "postgres://trustyca:"+password+"@localhost/db?sslcert="+filepath.Join(dir, certFile)+"&sslkey="+path)
			assert.Equal(t, starts == "", isKeyModeRefused(info), "the key; the driver: %q", starts)

			path = filepath.Join(dir, fmt.Sprintf("pass%o", mode))
			writeMode(t, path, []byte("*:*:*:*:"+password+"\n"), mode)
			info, err = os.Stat(path)
			require.NoError(t, err)
			sent := sentPassword(t, "postgres://trustyca@localhost/db?sslmode=disable&passfile="+path)
			assert.Equal(t, sent == "", isPassfileModeRefused(info), "the file of the passwords")
			if sent != "" {
				assert.Equal(t, password, sent)
			}
		})
	}

	// the driver takes a key of root that its group can read
	for mode, refused := range map[fs.FileMode]bool{
		0o600: false,
		0o640: false,
		0o440: false,
		0o660: true,
		0o644: true,
		0o750: true,
	} {
		assert.Equal(t, refused, isKeyModeRefused(rootFileInfo{mode: mode}), "a key of root with the mode %#o", mode)
	}
}

// rootFileInfo is a file of root
type rootFileInfo struct {
	fs.FileInfo
	mode fs.FileMode
}

// Mode implements fs.FileInfo
func (f rootFileInfo) Mode() fs.FileMode {
	return f.mode
}

// Sys implements fs.FileInfo
func (f rootFileInfo) Sys() any {
	return &syscall.Stat_t{Uid: 0}
}
