package appcontainer

import (
	"context"
	"crypto"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"
)

// What the token configuration file of a crypto provider is refused for, with
// the setting that names the file, and the file, which was read
const (
	tokenConfigInvalid = "%s: %s: cannot be loaded: its content is not valid"
	// with the line of the document that its decoder refuses
	tokenConfigInvalidLine = tokenConfigInvalid + " (line %s)"
	tokenConfigEmpty       = "%s: %s: has no token configuration"
	// with the field
	tokenConfigNameLong    = "%s: %s: the %s is longer than %d bytes"
	tokenConfigNameControl = "%s: %s: the %s has a line break or another control character"
)

// maxTokenName is the longest manufacturer or model of a token configuration,
// in bytes: PKCS#11 gives them 32 and 16
const maxTokenName = 64

// What the file of the PIN of a token configuration is refused for: pinFile
// names it by the token configuration, and never by its own name, where the PIN
// itself may be written
const (
	pinFile        = "%s: %s: the file of its pin"
	pinFileUnnamed = "%s: the name of the file is missing"
)

// What readTokenFile refuses a file for, with the name of the setting
const (
	tokenFileWaits = "%s: the file is a pipe or a device"
	tokenFileLong  = "%s: the file is longer than %d bytes"
)

// pinFilePrefix is the prefix of a PIN that is read from a file
const pinFilePrefix = "file:"

// maxTokenFile is the longest file that readTokenFile reads, in bytes. A token
// configuration is seven short values, a PIN is one, and a token provider has a
// few seeds or a private key, so this is far above each, and a file that does
// not end is not read far.
const maxTokenFile = 1 << 16

// addProviderFailed is said of a crypto provider that cannot be used beside
// those before it, with the setting that names its file
const addProviderFailed = "%s: unable to add the provider"

// providerNotRegistered is said of a token configuration whose manufacturer
// has no loader, in the words of the registry of xpki, so that a dry run and a
// start refuse it with one error. The vendor of a PKCS#11 token gets its loader
// from `pkcs11_manufacturers`.
const providerNotRegistered = "provider not registered: %s"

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
// that is not absolute. It also waits for a pipe and reads a file without end,
// where a dry run has to answer: here the file and the one of a PIN are regular
// files of maxTokenFile bytes at most, each opened and read once. The
// manufacturer and the model are checked, since they are printed
// (checkTokenNames). TestReadTokenConfig compares the two readers.
func readTokenConfig(setting, location string) (cryptoprov.TokenConfig, error) {
	if location == "" || location == inmemcrypto.ProviderName {
		// no file: the configuration of the provider in memory
		return cryptoprov.LoadTokenConfig(location)
	}
	content, err := readTokenFile(config.PathSetting{
		Name: setting,
		Path: location,
	})
	if err != nil {
		return nil, err
	}
	tc := new(tokenConfig)
	err = decodeTokenConfig(location, content, tc)
	if err != nil {
		return nil, tokenConfigError(setting, location, err)
	}
	if *tc == (tokenConfig{}) {
		// other keys alone are taken, no key is not
		var keys map[string]any
		err = decodeTokenConfig(location, content, &keys)
		if err == nil && len(keys) == 0 {
			return nil, errors.Errorf(tokenConfigEmpty, setting, location)
		}
	}
	err = checkTokenNames(setting, location, tc)
	if err != nil {
		return nil, err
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

// readTokenFile reads a file of a crypto provider, its token configuration or
// its PIN, or a file of the token provider (loadTokenFile). It is opened once,
// without a wait, and must be a regular file of maxTokenFile bytes at most. The
// error has the name of the setting and the cause, nothing of the file and not
// its path.
func readTokenFile(file config.PathSetting) ([]byte, error) {
	f, err := openFile(file)
	if err != nil {
		if errors.Is(err, errFileWaits) {
			return nil, errors.Errorf(tokenFileWaits, file.Name)
		}
		return nil, err
	}
	return readLimited(file, f, maxTokenFile, tokenFileLong)
}

// decodeTokenConfig decodes the content of a token configuration file: JSON,
// TOML or YAML by its extension, as configloader.Unmarshal, which reads the file
// itself, selects it. TOML goes through YAML there too, so it has the keys of
// YAML. The error can quote the content (tokenConfigError).
func decodeTokenConfig(location string, content []byte, v any) error {
	switch strings.ToLower(filepath.Ext(location)) {
	case extJSON:
		return errors.WithStack(json.Unmarshal(content, v))
	case extTOML:
		tree := make(map[string]any)
		err := toml.Unmarshal(content, &tree)
		if err != nil {
			return errors.WithStack(err)
		}
		content, err = yaml.Marshal(tree)
		if err != nil {
			return errors.WithStack(err)
		}
	}
	return errors.WithStack(yaml.Unmarshal(content, v))
}

// checkTokenNames checks the manufacturer and the model of a token
// configuration. They are the two values of the file that are printed, by the
// container, by ca.Keys and by xpki: they name the provider to the operator. So
// a value that is no name, such as a part of another file, is refused here,
// with the field and without the value.
func checkTokenNames(setting, location string, tc *tokenConfig) error {
	for _, name := range []struct {
		field string
		value string
	}{
		{
			field: "manufacturer",
			value: tc.Man,
		},
		{
			field: "model",
			value: tc.Mod,
		},
	} {
		if len(name.value) > maxTokenName {
			return errors.Errorf(tokenConfigNameLong, setting, location, name.field, maxTokenName)
		}
		if strings.ContainsFunc(name.value, unicode.IsControl) {
			return errors.Errorf(tokenConfigNameControl, setting, location, name.field)
		}
	}
	return nil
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

// readPin reads a PIN from its file, without the line ends after it
// (readTokenFile)
func readPin(file config.PathSetting) (string, error) {
	if file.Path == "" {
		return "", errors.WithMessagef(fs.ErrNotExist, pinFileUnnamed, file.Name)
	}
	content, err := readTokenFile(file)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(content), "\r\n"), nil
}

// tokenConfigError returns the error of a token configuration file that was
// not decoded, without a value of the file, which can hold a PIN: the errors of
// the decoders quote the text they refuse. The error is not wrapped. Kept is the
// line of the document when its YAML decoder gives one.
func tokenConfigError(setting, location string, err error) error {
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

// pkcs11Setting is a setting that lists the vendor names of PKCS#11 tokens
type pkcs11Setting struct {
	name    string
	vendors []string
}

// cryptoPKCS11 returns the vendor names of the PKCS#11 tokens of the crypto
// providers of the service
func cryptoPKCS11(cfg *config.Configuration) pkcs11Setting {
	return pkcs11Setting{
		name:    settingCryptoPKCS11,
		vendors: cfg.CryptoProv.PKCS11Manufacturers,
	}
}

// keyProviderPKCS11 returns the vendor names of the PKCS#11 tokens of the key
// providers of the authorities
func keyProviderPKCS11(cfg *config.Configuration) pkcs11Setting {
	return pkcs11Setting{
		name:    settingKeyProviderPKCS11,
		vendors: cfg.CA.PKCS11Manufacturers,
	}
}

// dryRunLoaders has the manufacturers that a start has a loader for, at each
// moment of a dry run: those of the process when the dry run began, which the
// providers of the build register, and the vendor names of the PKCS#11 tokens
// that the checks of the dry run have registered until then, each in the place
// of its constructor (registerPKCS11). The loaders of a start are of the
// process, so the names of one setting serve the providers of the other one
// only when its constructor runs first, and a dry run runs the checks in the
// order in which a start runs the constructors. The names are registered in a
// copy of the registry of the process, which a dry run leaves as it was.
type dryRunLoaders struct {
	registry *cryptoprov.Registry
}

// newDryRunLoaders returns the loaders of the process, for one dry run
func newDryRunLoaders() *dryRunLoaders {
	return &dryRunLoaders{
		registry: cryptoprov.NewRegistry(),
	}
}

// describe registers the vendor names of the setting, as its constructor does,
// and returns the providerLoader of the check that stands for the constructor:
// describeProvider for a token configuration whose manufacturer has a loader
// by now, and the error of the registry of xpki for any other, which the start
// fails to load. A name that registerPKCS11 refuses is refused here, with the
// setting.
func (l *dryRunLoaders) describe(s pkcs11Setting) (providerLoader, error) {
	err := loader.RegisterPKCS11With(l.registry, s.vendors...)
	if err != nil {
		return nil, errors.WithMessage(err, s.name)
	}
	return func(location string, tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		// the manufacturer was checked for what cannot be printed
		// (readTokenConfig)
		if m := tc.Manufacturer(); !slices.Contains(l.registry.Registered(), m) {
			return nil, errors.Errorf(providerNotRegistered, m)
		}
		return describeProvider(location, tc)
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
