package appcontainer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLoadKeys_SoftHSM loads the key providers of the dev configuration with
// the override of the token (etc/dev/trustyca-config.hsm.yaml), as the start
// of a signing pod does, and describes them, as the dry run does. It needs
// the SoftHSM of `make hsmconfig`: skipped without it, and required in CI.
func TestLoadKeys_SoftHSM(t *testing.T) {
	tokenConfig := testutils.RequireSoftHSM(t)
	// a host name without an entry in the hostmap
	t.Setenv("TRUSTYCA_HOSTNAME", "hsm")
	// a copy of the dev configuration with the files of the databases, which
	// the loader reads: only `make start-sql-dev` writes the one of the
	// override, and the test opens no database
	dir := t.TempDir()
	require.NoError(t, os.CopyFS(dir, os.DirFS("../../etc/dev")))
	for _, name := range []string{"sql-conn-trustycadb.unittest.txt", "sql-conn-trustycadb.dev.txt"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("none"), 0o600))
	}
	cfgFile := filepath.Join(dir, config.ConfigFileName)
	override := filepath.Join(dir, "trustyca-config.hsm.yaml")
	cfg := new(config.Configuration)
	require.NoError(t, config.LoadWithOverride(cfgFile, override, cfg, nil))
	dp, err := dataprotection.NewSymmetric([]byte("softhsm"))
	require.NoError(t, err)

	names := func(providers []*ca.KeyProvider) []string {
		res := make([]string, 0, len(providers))
		for _, kp := range providers {
			res = append(res, kp.Name)
		}
		return res
	}
	token := &pb.KeyProvider{
		Name:           "hsm",
		Description:    "SoftHSM token of the root and intermediate authorities",
		Kind:           pb.KeyProviderKind_PKCS11,
		Manufacturer:   "SoftHSM",
		AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Intermediate},
	}

	require.NoError(t, registerPKCS11(keyProviderPKCS11(cfg)))
	env := new(devKMSEnv)
	t.Cleanup(env.restore)
	keys, loaded, err := loadKeys(cfg, dp, env.loadProvider)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, loaded.Close()) })

	require.Equal(t, []string{"issuing", "hsm", "root", ca.SoftwareKeyProvider}, names(keys.KeyProviders()))
	hsm := keys.KeyProviders()[1]
	assert.Equal(t, token, hsm.Pb())
	assert.Equal(t, tokenConfig, cfg.CA.KeyProviders[1].Config, "the override names the token of the fixture")
	// the token is the first choice for the tiers that sign CA certificates,
	// and takes no key of an issuing CA
	for _, typ := range []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Intermediate} {
		assert.Equal(t, []string{"hsm", "root", ca.SoftwareKeyProvider}, names(keys.AvailableProviders(typ)), typ.String())
	}
	assert.Equal(t, []string{"issuing", ca.SoftwareKeyProvider}, names(keys.AvailableProviders(pb.AuthorityType_Issuing)))

	// the dry run loads no module: it has the provider by the manufacturer of
	// its token configuration, in the same place
	described, _, err := loadKeys(cfg, dp, describeProvider)
	require.NoError(t, err)
	require.Equal(t, names(keys.KeyProviders()), names(described.KeyProviders()))
	assert.Equal(t, hsm.Manufacturer(), described.KeyProviders()[1].Manufacturer())
	assert.Equal(t, hsm.AuthorityTypes, described.KeyProviders()[1].AuthorityTypes)
}
