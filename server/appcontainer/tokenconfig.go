package appcontainer

import (
	"context"
	"crypto"
	"fmt"
	"io/fs"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

// What the token configuration file of a crypto provider is refused for, with
// the setting that names the file, and the file, which was read
const (
	tokenConfigInvalid = "%s: %s: cannot be loaded: its content is not valid"
	// with the line of the document that its decoder refuses
	tokenConfigInvalidLine = tokenConfigInvalid + " (line %s)"
	tokenConfigEmpty       = "%s: %s: has no token configuration"
	tokenConfigPin         = "%s: %s: unable to read the file of its pin"
)

// xpkiEmptyTokenConfig is the error of cryptoprov.LoadTokenConfig for a file
// without a key, with the file
const xpkiEmptyTokenConfig = "empty token configuration: %s"

// addProviderFailed is said of a crypto provider that cannot be used beside
// those before it, with the setting that names its file
const addProviderFailed = "%s: unable to add the provider"

// errNotAsked is the answer of a describedProvider to what needs the provider
var errNotAsked = errors.New("the crypto provider is described and not loaded")

// readTokenConfig reads the token configuration of a crypto provider from
// the location that the setting has: a file, or the name of the provider in
// memory. It loads no provider: a start gives the result to the loader of the
// provider, so the files are read once, and a dry run describes the provider
// with it (providerLoader).
func readTokenConfig(setting, location string) (cryptoprov.TokenConfig, error) {
	tc, err := cryptoprov.LoadTokenConfig(location)
	if err != nil {
		return nil, tokenConfigError(setting, location, err)
	}
	return tc, nil
}

// tokenConfigError returns the error of a token configuration that xpki did
// not read, without a value of the file, which can hold a PIN: the errors of
// the decoders quote the text they refuse, and the one of a PIN file has the
// name of that file, where the PIN itself may be written. The error is not
// wrapped. Kept are the cause of the operating system, for the file itself
// (config.UnreadPathError: with the setting and without the path) and for the
// file of the PIN, and the line of the document when its YAML decoder gives
// one.
func tokenConfigError(setting, location string, err error) error {
	var perr *fs.PathError
	if errors.As(err, &perr) {
		if perr.Path != location {
			// the only other file that is read
			return errors.WithMessagef(perr.Err, tokenConfigPin, setting, location)
		}
		return config.UnreadPathError([]config.PathSetting{
			{
				Name: setting,
				Path: location,
			},
		}, err)
	}
	if err.Error() == fmt.Sprintf(xpkiEmptyTokenConfig, location) {
		return errors.Errorf(tokenConfigEmpty, setting, location)
	}
	line := refusedLine(location, err)
	if line != "" {
		return errors.Errorf(tokenConfigInvalidLine, setting, location, line)
	}
	return errors.Errorf(tokenConfigInvalid, setting, location)
}

// providerLoader returns the crypto provider of the token configuration that
// was read from the location. The constructors of the container load it
// (loadProvider), and a dry run describes it (describeProvider): what is
// checked around it is the same function for both (loadCrypto, loadKeys).
type providerLoader func(location string, tc cryptoprov.TokenConfig) (cryptoprov.Provider, error)

// loadProvider loads the crypto provider with the loader of its manufacturer,
// the providerLoader of a start
func loadProvider(location string, tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	setDevKMSEnv(location)
	return cryptoprov.LoadProviderFromConfig(tc)
}

// describeProvider loads nothing, the providerLoader of a dry run
func describeProvider(_ string, tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	return &describedProvider{
		tc: tc,
	}, nil
}

// describedProvider stands in a dry run for a crypto provider that is not
// loaded. It has the manufacturer and the model of the token configuration,
// which are those of the provider (cryptoprov.Provider) and which identify it
// in cryptoprov.Crypto, in ca.Keys and in the URI of a key. It has nothing to
// close, and no key: what needs one is answered with errNotAsked.
type describedProvider struct {
	tc cryptoprov.TokenConfig
}

// Manufacturer returns the manufacturer of the token configuration
func (p *describedProvider) Manufacturer() string {
	return p.tc.Manufacturer()
}

// Model returns the model of the token configuration
func (p *describedProvider) Model() string {
	return p.tc.Model()
}

// Type returns no type: the loader of the provider chooses it
func (p *describedProvider) Type() cryptoprov.ProviderType {
	return ""
}

// Region returns no region: the loader of the provider reads it
func (p *describedProvider) Region() string {
	return ""
}

// GenerateKey returns errNotAsked
func (p *describedProvider) GenerateKey(context.Context, *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	return nil, errors.WithStack(errNotAsked)
}

// GetKey returns errNotAsked
func (p *describedProvider) GetKey(context.Context, string) (crypto.PrivateKey, error) {
	return nil, errors.WithStack(errNotAsked)
}

// IdentifyKey returns errNotAsked
func (p *describedProvider) IdentifyKey(context.Context, crypto.PrivateKey) (string, string, error) {
	return "", "", errors.WithStack(errNotAsked)
}

// ExportKey returns errNotAsked
func (p *describedProvider) ExportKey(context.Context, string) (string, []byte, error) {
	return "", nil, errors.WithStack(errNotAsked)
}
