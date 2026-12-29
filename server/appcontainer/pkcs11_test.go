package appcontainer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/x/guid"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPKCS11Manufacturers_Refused covers the names that are no vendor of a
// PKCS#11 token: a start and a dry run refuse the list with one error, which
// has the setting, before a provider of that list is loaded, and register none
// of its names
func TestPKCS11Manufacturers_Refused(t *testing.T) {
	vendor := "trustyca-vendor-" + guid.MustCreate()
	for _, tc := range []struct {
		name   string
		change func(cfg *config.Configuration)
		err    string
		// loads is how many providers the start loads before it refuses:
		// the crypto providers of the service, when the list is the one of
		// the key providers
		loads int
	}{
		{
			name: "crypto_empty",
			change: func(cfg *config.Configuration) {
				cfg.CryptoProv.PKCS11Manufacturers = []string{vendor, ""}
			},
			err: "crypto_provider.pkcs11_manufacturers: PKCS#11 manufacturer name is empty",
		},
		{
			name: "crypto_kms",
			change: func(cfg *config.Configuration) {
				cfg.CryptoProv.PKCS11Manufacturers = []string{vendor, "GCPKMS"}
			},
			err: "crypto_provider.pkcs11_manufacturers: manufacturer GCPKMS is not a PKCS#11 provider",
		},
		{
			name: "ca_empty",
			change: func(cfg *config.Configuration) {
				cfg.CA.PKCS11Manufacturers = []string{""}
			},
			err:   "ca.pkcs11_manufacturers: PKCS#11 manufacturer name is empty",
			loads: 2,
		},
		{
			name: "ca_kms",
			change: func(cfg *config.Configuration) {
				cfg.CA.PKCS11Manufacturers = []string{vendor, "AWSKMS"}
			},
			err:   "ca.pkcs11_manufacturers: manufacturer AWSKMS is not a PKCS#11 provider",
			loads: 2,
		},
		{
			name: "ca_software",
			change: func(cfg *config.Configuration) {
				cfg.CA.PKCS11Manufacturers = []string{"inmem"}
			},
			err:   "ca.pkcs11_manufacturers: manufacturer inmem is not a PKCS#11 provider",
			loads: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCloseFixture(t)
			cfg := f.config(t)
			tc.change(cfg)
			before := cryptoprov.Registered()

			assert.EqualError(t, dryRunChecks(t, cfg), tc.err)
			assert.Zero(t, f.log.loads)
			assert.EqualError(t, construct(t, cfg), tc.err)
			assert.Equal(t, tc.loads, f.log.loads)
			assert.Equal(t, before, cryptoprov.Registered())
		})
	}
}

// TestPKCS11Manufacturers_Listed covers a token whose vendor has no loader in
// the build: a start and a dry run refuse it with one error until a setting
// lists the vendor. The loaders are of the process, so the setting of the
// constructor that runs first serves the providers of the other one too, and
// not the other way: here the crypto providers of the service are built
// before the key providers of the authorities. A dry run registers nothing
// with the process, and a start registers the PKCS#11 loader, which then
// answers for the token.
func TestPKCS11Manufacturers_Listed(t *testing.T) {
	const notRegistered = "provider not registered: "
	inCrypto := func(cfg *config.Configuration, token string) {
		cfg.CryptoProv.Providers = append(cfg.CryptoProv.Providers, token)
	}
	inKeyProviders := func(cfg *config.Configuration, token string) {
		cfg.CA.KeyProviders = append(cfg.CA.KeyProviders, config.KeyProvider{
			Name:   "hsm",
			Config: token,
		})
	}
	const (
		cryptoRefused = "crypto_provider.providers[1]: " + notRegistered
		keysRefused   = "ca.key_providers: unable to load hsm: " + notRegistered
	)
	for _, tc := range []struct {
		name string
		// use gives the token to a list of crypto providers
		use func(cfg *config.Configuration, token string)
		// list names the vendor in a setting
		list func(cfg *config.Configuration, vendor string)
		// unlisted is the error without the vendor in a setting, and err the
		// one with it, both before the vendor
		unlisted string
		err      string
	}{
		{
			name: "crypto_provider_in_its_setting",
			use:  inCrypto,
			list: func(cfg *config.Configuration, vendor string) {
				cfg.CryptoProv.PKCS11Manufacturers = []string{vendor}
			},
			unlisted: cryptoRefused,
		},
		{
			// the setting of the key providers is registered later
			name: "crypto_provider_in_the_setting_of_the_key_providers",
			use:  inCrypto,
			list: func(cfg *config.Configuration, vendor string) {
				cfg.CA.PKCS11Manufacturers = []string{vendor}
			},
			unlisted: cryptoRefused,
			err:      cryptoRefused,
		},
		{
			name: "key_provider_in_its_setting",
			use:  inKeyProviders,
			list: func(cfg *config.Configuration, vendor string) {
				cfg.CA.PKCS11Manufacturers = []string{vendor}
			},
			unlisted: keysRefused,
		},
		{
			name: "key_provider_in_the_setting_of_the_crypto_providers",
			use:  inKeyProviders,
			list: func(cfg *config.Configuration, vendor string) {
				cfg.CryptoProv.PKCS11Manufacturers = []string{vendor}
			},
			unlisted: keysRefused,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// the loaders are of the process: each case has a vendor
			vendor := "trustyca-vendor-" + guid.MustCreate()
			t.Cleanup(func() { _, _ = cryptoprov.Unregister(vendor) })
			f := newCloseFixture(t)
			token := filepath.Join(f.dir, "hsm.yaml")
			content := "---\nmanufacturer: " + vendor + "\nmodel: hsm\npath: " + filepath.Join(f.dir, "nosuch-pkcs11.so") + "\n"
			require.NoError(t, os.WriteFile(token, []byte(content), 0600))
			cfg := f.config(t)
			tc.use(cfg, token)

			assert.EqualError(t, dryRunChecks(t, cfg), tc.unlisted+vendor)
			assert.EqualError(t, construct(t, cfg), tc.unlisted+vendor)

			tc.list(cfg, vendor)
			dry := dryRunChecks(t, cfg)
			assert.NotContains(t, cryptoprov.Registered(), vendor, "a dry run registers nothing")
			started := construct(t, cfg)
			if tc.err != "" {
				assert.EqualError(t, dry, tc.err+vendor)
				assert.EqualError(t, started, tc.err+vendor)
				return
			}
			assert.NoError(t, dry)
			// the loader of the vendor finds no module at the path of the
			// token, which a dry run does not look for
			require.Error(t, started)
			assert.NotContains(t, started.Error(), notRegistered)
			assert.Contains(t, cryptoprov.Registered(), vendor)
		})
	}

	// a name that has a loader keeps it: a setting may name it again
	f := newCloseFixture(t)
	cfg := f.config(t)
	cfg.CryptoProv.PKCS11Manufacturers = []string{f.manufacturer}
	cfg.CA.PKCS11Manufacturers = []string{f.manufacturer}
	require.NoError(t, dryRunChecks(t, cfg))
	require.NoError(t, construct(t, cfg))
	assert.Equal(t, 4, f.log.loads, "the loader of the test loaded the providers")
}
