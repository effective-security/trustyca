package testutils

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gateTB records how a test is gated, in place of the test that runs
type gateTB struct {
	testing.TB
	skipped string
	failed  string
}

func (g *gateTB) Helper() {}

func (g *gateTB) Skipf(format string, args ...any) {
	g.skipped = fmt.Sprintf(format, args...)
}

func (g *gateTB) Fatalf(format string, args ...any) {
	g.failed = fmt.Sprintf(format, args...)
}

// newSoftHSMDir makes the files of an installation that the gate looks for,
// in a home directory of the test
func newSoftHSMDir(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := SoftHSMDir()
	require.Equal(t, filepath.Join(home, ".trustyca", "softhsm"), dir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	for _, name := range []string{softHSMTokenConfig, softHSMConf} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600))
	}
	return dir
}

func TestUseSoftHSM(t *testing.T) {
	t.Run("installed", func(t *testing.T) {
		dir := newSoftHSMDir(t)
		t.Setenv(softHSMConfEnv, "")

		cfg, err := useSoftHSM(dir)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, "token.json"), cfg)
		assert.Equal(t, filepath.Join(dir, "softhsm2.conf"), os.Getenv(softHSMConfEnv),
			"the module reads the tokens of the fixture")
	})
	t.Run("the configuration of the caller is kept", func(t *testing.T) {
		dir := newSoftHSMDir(t)
		t.Setenv(softHSMConfEnv, "/elsewhere/softhsm2.conf")

		_, err := useSoftHSM(dir)
		require.NoError(t, err)
		assert.Equal(t, "/elsewhere/softhsm2.conf", os.Getenv(softHSMConfEnv))
	})
	t.Run("not installed", func(t *testing.T) {
		t.Setenv(softHSMConfEnv, "")

		_, err := useSoftHSM(filepath.Join(t.TempDir(), "softhsm"))
		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.Empty(t, os.Getenv(softHSMConfEnv), "nothing is set for a module that is not there")
	})
	t.Run("no softhsm2.conf", func(t *testing.T) {
		dir := newSoftHSMDir(t)
		t.Setenv(softHSMConfEnv, "")
		require.NoError(t, os.Remove(filepath.Join(dir, softHSMConf)))

		_, err := useSoftHSM(dir)
		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.Empty(t, os.Getenv(softHSMConfEnv))
	})
}

func TestRequireSoftHSM(t *testing.T) {
	t.Run("installed", func(t *testing.T) {
		dir := newSoftHSMDir(t)
		t.Setenv(softHSMConfEnv, "")
		t.Setenv(IntegrationEnv, IntegrationRequired)

		gate := &gateTB{TB: t}
		assert.Equal(t, filepath.Join(dir, "token.json"), RequireSoftHSM(gate))
		assert.Empty(t, gate.skipped)
		assert.Empty(t, gate.failed)
	})
	t.Run("skipped without the fixture", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv(softHSMConfEnv, "")
		t.Setenv(IntegrationEnv, "")

		gate := &gateTB{TB: t}
		assert.Empty(t, RequireSoftHSM(gate))
		assert.Contains(t, gate.skipped, "make hsmconfig")
		assert.Empty(t, gate.failed)
	})
	t.Run("required", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv(softHSMConfEnv, "")
		t.Setenv(IntegrationEnv, IntegrationRequired)

		gate := &gateTB{TB: t}
		assert.Empty(t, RequireSoftHSM(gate))
		assert.Empty(t, gate.skipped)
		assert.Contains(t, gate.failed, "make hsmconfig")
		assert.Contains(t, gate.failed, "TRUSTYCA_INTEGRATION=required")
	})
	t.Run("a fixture that cannot be read fails", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv(softHSMConfEnv, "")
		t.Setenv(IntegrationEnv, "")
		// a file where the folder is expected
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".trustyca"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(home, ".trustyca", "softhsm"), nil, 0o600))

		gate := &gateTB{TB: t}
		assert.Empty(t, RequireSoftHSM(gate))
		assert.Empty(t, gate.skipped, "it is there and broken")
		assert.NotEmpty(t, gate.failed)
	})
}
