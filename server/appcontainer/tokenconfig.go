package appcontainer

import (
	"context"
	"crypto"
	stderrors "errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
)

// What the token configuration file of a crypto provider is refused for, with
// the setting that names the file, and the file, which was read
const (
	tokenConfigInvalid = "%s: %s: cannot be loaded: its content is not valid"
	// with the line of the document that its decoder refuses
	tokenConfigInvalidLine = tokenConfigInvalid + " (line %s)"
	tokenConfigEmpty       = "%s: %s: has no token configuration"
)

// What the file of the PIN of a token configuration is refused for: pinFile
// names it by the token configuration, and never by its own name, where the PIN
// itself may be written
const (
	pinFile        = "%s: %s: the file of its pin"
	pinFileUnnamed = "%s: the name of the file is missing"
	pinFileWaits   = "%s: the file is a pipe or a device"
	pinFileLong    = "%s: the file is longer than %d bytes"
)

// pinFilePrefix is the prefix of a PIN that is read from a file
const pinFilePrefix = "file:"

// maxPinFile is the longest file of a PIN, in bytes
const maxPinFile = 1 << 16

// addProviderFailed is said of a crypto provider that cannot be used beside
// those before it, with the setting that names its file
const addProviderFailed = "%s: unable to add the provider"

// errNotAsked is the answer of a describedProvider to what needs the provider
var errNotAsked = errors.New("the crypto provider is described and not loaded")

// tokenConfig is the token configuration of a crypto provider, as its file has
// it: the names of the fields are those of cryptoprov.LoadTokenConfig
type tokenConfig struct {
	Man    string `json:"Manufacturer" yaml:"manufacturer"`
	Mod    string `json:"Model"        yaml:"model"`
	Dir    string `json:"Path"         yaml:"path"`
	Serial string `json:"TokenSerial"  yaml:"token_serial"`
	Label  string `json:"TokenLabel"   yaml:"token_label"`
	Pwd    string `json:"Pin"          yaml:"pin"`
	Attrs  string `json:"Attributes"   yaml:"attributes"`
}

// Manufacturer returns the manufacturer, which selects the loader
func (c *tokenConfig) Manufacturer() string { return c.Man }

// Model returns the model of the device
func (c *tokenConfig) Model() string { return c.Mod }

// Path returns the path of the PKCS#11 library
func (c *tokenConfig) Path() string { return c.Dir }

// TokenSerial returns the serial number of the token
func (c *tokenConfig) TokenSerial() string { return c.Serial }

// TokenLabel returns the label of the token
func (c *tokenConfig) TokenLabel() string { return c.Label }

// Pin returns the PIN of the token, read from its file when it is in one
func (c *tokenConfig) Pin() string { return c.Pwd }

// Attributes returns the attributes, a list of name=value
func (c *tokenConfig) Attributes() string { return c.Attrs }

// readTokenConfig reads the token configuration of a crypto provider from
// the location that the setting has: a file, or the name of the provider in
// memory. It loads no provider: a start gives the result to the loader of the
// provider, so the files are read once, and a dry run describes the provider
// with it (providerLoader).
//
// It reads what cryptoprov.LoadTokenConfig reads, and is used in its place
// since that one logs the name of the file of a PIN, at each folder where it
// is not: the PIN itself may be written there, and it does so for every name
// that is not absolute. TestReadTokenConfig compares the two. The file of a PIN
// is a regular file of maxPinFile bytes at most.
func readTokenConfig(setting, location string) (cryptoprov.TokenConfig, error) {
	if location == "" || location == inmemcrypto.ProviderName {
		// no file: the configuration of the provider in memory
		return cryptoprov.LoadTokenConfig(location)
	}
	tc := new(tokenConfig)
	err := configloader.Unmarshal(location, tc)
	if err != nil {
		return nil, tokenConfigError(setting, location, err)
	}
	if *tc == (tokenConfig{}) {
		// other keys alone are taken, no key is not
		var keys map[string]any
		err = configloader.Unmarshal(location, &keys)
		if err == nil && len(keys) == 0 {
			return nil, errors.Errorf(tokenConfigEmpty, setting, location)
		}
	}
	name, inFile := strings.CutPrefix(tc.Pwd, pinFilePrefix)
	if inFile {
		tc.Pwd, err = readPin(config.PathSetting{
			Name: fmt.Sprintf(pinFile, setting, location),
			Path: findPin(name, location),
		})
		if err != nil {
			return nil, err
		}
	}
	return tc, nil
}

// findPin returns the path of the file of a PIN: a relative name is looked for
// in the working directory, then in the folder of the token configuration. A
// name that is in neither is returned as it is.
func findPin(name, location string) string {
	if name == "" || filepath.IsAbs(name) {
		return name
	}
	var folders []string
	cwd, err := os.Getwd()
	if err == nil {
		folders = append(folders, cwd)
	}
	for _, folder := range append(folders, filepath.Dir(location)) {
		path := filepath.Join(folder, name)
		_, err = os.Stat(path)
		if !stderrors.Is(err, fs.ErrNotExist) {
			return path
		}
	}
	return name
}

// readPin reads a PIN from its file, without the line ends after it. The error
// has the name of the setting and the cause, nothing of the file and not its
// path.
func readPin(file config.PathSetting) (string, error) {
	if file.Path == "" {
		return "", errors.WithMessagef(fs.ErrNotExist, pinFileUnnamed, file.Name)
	}
	f, err := openFile(file)
	if err != nil {
		if errors.Is(err, errFileWaits) {
			return "", errors.Errorf(pinFileWaits, file.Name)
		}
		return "", err
	}
	content, err := readLimited(file, f, maxPinFile, pinFileLong)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(content), "\r\n"), nil
}

// tokenConfigError returns the error of a token configuration file that was
// not read or decoded, without a value of the file, which can hold a PIN: the
// errors of the decoders quote the text they refuse. The error is not wrapped.
// Kept are the cause of the operating system (config.UnreadPathError: with the
// setting and without the path), and the line of the document when its YAML
// decoder gives one.
func tokenConfigError(setting, location string, err error) error {
	var perr *fs.PathError
	if errors.As(err, &perr) {
		return unreadFile(config.PathSetting{
			Name: setting,
			Path: location,
		}, err)
	}
	line := refusedLine(location, err)
	if line != "" {
		return errors.Errorf(tokenConfigInvalidLine, setting, location, line)
	}
	return errors.Errorf(tokenConfigInvalid, setting, location)
}

// providerLoader returns the crypto provider of the token configuration that
// was read from the location. The constructors of the container load it
// (devKMSEnv.loadProvider), and a dry run describes it (describeProvider): what
// is checked around it is the same function for both (loadCrypto, loadKeys).
type providerLoader func(location string, tc cryptoprov.TokenConfig) (cryptoprov.Provider, error)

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
