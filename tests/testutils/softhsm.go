package testutils

import (
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
)

const (
	// IntegrationEnv is the environment variable that says whether a fixture
	// that is missing skips a test or fails it.
	IntegrationEnv = "TRUSTYCA_INTEGRATION"
	// IntegrationRequired is the value of IntegrationEnv that makes a missing
	// fixture fail the test. CI sets it, so that a test of a fixture is not
	// skipped there without notice.
	IntegrationRequired = "required"

	// softHSMConfEnv names the configuration a SoftHSM module reads when it
	// is initialized.
	softHSMConfEnv = "SOFTHSM2_CONF"

	// the folder of `make hsmconfig` under the home directory, and the files
	// of `hsm-tool softhsm install` there
	softHSMDataDir     = ".trustyca"
	softHSMDirName     = "softhsm"
	softHSMTokenConfig = "token.json"
	softHSMConf        = "softhsm2.conf"
)

// softHSMConfMu serializes useSoftHSM: the C library does not let one thread
// change the environment while another reads it, as the module does.
var softHSMConfMu sync.Mutex

// SoftHSMDir returns the folder `make hsmconfig` installs SoftHSM and its
// token to. It is under the home directory and not in the repository or in
// /tmp: it holds a PIN and the PKCS#11 module the tests load.
func SoftHSMDir() string {
	// without a home directory the path is relative, and the gate reports it
	home, _ := os.UserHomeDir()
	return filepath.Join(home, softHSMDataDir, softHSMDirName)
}

// RequireSoftHSM gates t on the SoftHSM token of `make hsmconfig` and returns
// the path of its token configuration, for crypto11.ConfigureFromFile or an
// entry of ca.key_providers. Without the fixture it skips t, and fails it
// when IntegrationEnv is IntegrationRequired; a fixture that is there and
// cannot be read fails t.
//
// It makes the module this process loads read the softhsm2.conf of the
// fixture, unless SOFTHSM2_CONF is set: SoftHSM reads the variable when the
// module is initialized, so the gate is called before a provider is loaded.
// Parallel tests may call it.
func RequireSoftHSM(t testing.TB) string {
	t.Helper()
	dir := SoftHSMDir()
	cfg, err := useSoftHSM(dir)
	switch {
	case err == nil:
		return cfg
	case !errors.Is(err, fs.ErrNotExist):
		t.Fatalf("SoftHSM in %s cannot be used: %v", dir, err)
	case os.Getenv(IntegrationEnv) == IntegrationRequired:
		t.Fatalf("SoftHSM is required (%s=%s) and not installed in %s, run 'make hsmconfig': %v",
			IntegrationEnv, IntegrationRequired, dir, err)
	default:
		t.Skipf("SoftHSM is not installed in %s, run 'make hsmconfig' (%s=%s fails instead): %v",
			dir, IntegrationEnv, IntegrationRequired, err)
	}
	return ""
}

// useSoftHSM returns the token configuration of the installation in dir, and
// sets SOFTHSM2_CONF to its softhsm2.conf unless the variable has a value. An
// installation without one of the two files is fs.ErrNotExist, and nothing is
// set for it.
func useSoftHSM(dir string) (string, error) {
	cfg := filepath.Join(dir, softHSMTokenConfig)
	conf := filepath.Join(dir, softHSMConf)
	for _, path := range []string{cfg, conf} {
		if _, err := os.Stat(path); err != nil {
			return "", errors.WithStack(err)
		}
	}

	softHSMConfMu.Lock()
	defer softHSMConfMu.Unlock()
	if os.Getenv(softHSMConfEnv) != "" {
		return cfg, nil
	}
	if err := os.Setenv(softHSMConfEnv, conf); err != nil {
		return "", errors.Wrapf(err, "unable to set %s", softHSMConfEnv)
	}
	return cfg, nil
}
