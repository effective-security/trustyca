package appcontainer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"maps"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unicode"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dryRunChecks runs the checks of the stand-ins of a dry run for the crypto
// providers of the service, the token parser and the registry, each after the
// ones of the types it takes, and returns the first error. No check registers
// something with the closer.
func dryRunChecks(t *testing.T, cfg *config.Configuration) error {
	t.Helper()
	closer := NewCloser(1)
	defer func() {
		assert.Empty(t, closer.closers)
		assert.NoError(t, closer.Close())
	}()
	for _, standIn := range DryRun(cfg, false) {
		var err error
		switch check := standIn.Check.(type) {
		case func(*config.Configuration, CloseRegistrator) error:
			if standIn.Types[0] == reflect.TypeFor[*cryptoprov.Crypto]() {
				err = check(cfg, closer)
			}
		case func(*config.Configuration, dataprotection.Provider, cache.Provider, *cryptoprov.Crypto) error:
			err = check(cfg, nil, nil, nil)
		case func(*config.Configuration, dataprotection.Provider, db.CaDb, CloseRegistrator) error:
			err = check(cfg, nil, nil, closer)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// construct runs the constructors that the checks of dryRunChecks stand for,
// in their order, and returns the first error
func construct(t *testing.T, cfg *config.Configuration) error {
	t.Helper()
	closer := closing(t)
	crypto, err := provideCrypto(cfg, closer)
	if err != nil {
		return err
	}
	_, _, err = provideJwt(cfg, nil, nil, crypto)
	if err != nil {
		return err
	}
	_, err = provideCA(cfg, nil, nil, closer)
	return err
}

// TestTokenConfigError covers a token configuration file that cannot be read,
// under each setting that names one: the constructor and the dry run refuse it
// with one error, which has the setting, the file when it was read, and
// nothing of its content, which can have a PIN
func TestTokenConfigError(t *testing.T) {
	const (
		token   = "t0ken-s3cret"
		invalid = "%s: %s: cannot be loaded: its content is not valid"
		pin     = "%s: %s: the file of its pin: "
		unread  = "%s: unable to read file: "
		noFile  = pin + "unable to read file: "
	)
	dir := t.TempDir()
	// what a PIN names is never told
	pinDir := filepath.Join(dir, "s3cret-dir")
	require.NoError(t, os.Mkdir(pinDir, 0700))
	pinLong := filepath.Join(dir, "s3cret-long")
	require.NoError(t, os.WriteFile(pinLong, bytes.Repeat([]byte("t0ken"), maxTokenFile), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "s3cret-max"), bytes.Repeat([]byte("t"), maxTokenFile), 0600))
	logged := captureEverything(t)
	for _, tc := range []struct {
		name string
		ext  string
		// content of the file, which is missing without one
		content string
		// file is the value of the setting in the place of the file
		file string
		// err has the setting and the file
		err   string
		cause error
	}{
		{
			name:  "missing",
			err:   unread + syscall.ENOENT.Error(),
			cause: os.ErrNotExist,
		},
		{
			name: "directory",
			file: dir,
			err:  unread + syscall.EISDIR.Error(),
		},
		{
			// one line of content where the name of the file belongs
			name:  "content_of_one_line",
			file:  token,
			err:   unread + syscall.ENOENT.Error(),
			cause: os.ErrNotExist,
		},
		{
			name:    "a_text",
			content: token + "\n",
			err:     invalid + " (line 1)",
		},
		{
			name:    "pin_that_is_a_list",
			content: "manufacturer: test\npin: [" + token + "]\n",
			err:     invalid + " (line 2)",
		},
		{
			name:    "document_that_does_not_parse",
			content: "manufacturer: test\nmodel: x\npin: " + token + ": x\n",
			err:     invalid + " (line 3)",
		},
		{
			name:    "json_that_does_not_parse",
			ext:     ".json",
			content: `{"Pin": ` + token + `}`,
			err:     invalid,
		},
		{
			name:    "json_of_another_type",
			ext:     ".json",
			content: `{"Pin": ["` + token + `"]}`,
			err:     invalid,
		},
		{
			name:    "toml_that_does_not_parse",
			ext:     ".toml",
			content: "pin = " + token + "\n",
			err:     invalid,
		},
		{
			// the line of its decoder is not one of the file
			name:    "toml_of_another_type",
			ext:     ".toml",
			content: "manufacturer = \"test\"\n\n\npin = [\"" + token + "\"]\n",
			err:     invalid,
		},
		{
			name:    "empty",
			content: "---\n",
			err:     "%s: %s: has no token configuration",
		},
		{
			// the PIN itself where the name of its file belongs
			name:    "pin_of_a_missing_file",
			content: "manufacturer: test\npin: file:" + token + "\n",
			err:     noFile + syscall.ENOENT.Error(),
			cause:   os.ErrNotExist,
		},
		{
			name:    "pin_of_a_missing_file_with_a_path",
			content: "manufacturer: test\npin: file:" + filepath.Join(dir, token) + "\n",
			err:     noFile + syscall.ENOENT.Error(),
			cause:   os.ErrNotExist,
		},
		{
			name:    "pin_of_a_missing_file_in_json",
			ext:     ".json",
			content: `{"Manufacturer": "test", "Pin": "file:` + token + `"}`,
			err:     noFile + syscall.ENOENT.Error(),
			cause:   os.ErrNotExist,
		},
		{
			name:    "pin_of_no_name",
			content: "manufacturer: t0ken\npin: 'file:'\n",
			err:     pin + "the name of the file is missing: " + os.ErrNotExist.Error(),
			cause:   os.ErrNotExist,
		},
		{
			name:    "pin_of_a_directory",
			content: "manufacturer: test\npin: file:" + pinDir + "\n",
			err:     noFile + syscall.EISDIR.Error(),
		},
		{
			name:    "pin_that_is_too_long",
			content: "manufacturer: test\npin: file:" + pinLong + "\n",
			err:     pin + "the file is longer than 65536 bytes",
		},
		{
			// one byte more than the limit
			name:    "too_long",
			content: "pin: " + token + strings.Repeat(" ", maxTokenFile+1-len("pin: "+token)),
			err:     "%s: the file is longer than 65536 bytes",
		},
		{
			name:    "manufacturer_too_long",
			content: "manufacturer: " + token + strings.Repeat("x", maxTokenName) + "\n",
			err:     "%s: %s: the manufacturer is longer than 64 bytes",
		},
		{
			name:    "manufacturer_with_a_line_break",
			content: "manufacturer: \"a\\n" + token + "\"\n",
			err:     "%s: %s: the manufacturer has a line break or another control character",
		},
		{
			name:    "model_too_long",
			ext:     ".json",
			content: `{"Manufacturer": "test", "Model": "` + token + strings.Repeat("x", 5000) + `"}`,
			err:     "%s: %s: the model is longer than 64 bytes",
		},
		{
			name:    "model_with_a_control_character",
			ext:     ".toml",
			content: "model = \"" + token + "\\t[1m\"\n",
			err:     "%s: %s: the model has a line break or another control character",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := tc.file
			if file == "" {
				file = filepath.Join(dir, tc.name+tc.ext)
				if tc.content != "" {
					require.NoError(t, os.WriteFile(file, []byte(tc.content), 0600))
				}
			}
			for setting, cfg := range map[string]*config.Configuration{
				"crypto_provider.default": {
					CryptoProv: config.CryptoProv{Default: file},
				},
				"crypto_provider.providers[1]": {
					CryptoProv: config.CryptoProv{
						Default:   inmemcrypto.ProviderName,
						Providers: []string{newCloseFixture(t).token(t, "other"), file},
					},
				},
				"ca.key_providers[1].config": {
					CA: config.CA{
						KeyProviders: []config.KeyProvider{
							{
								Name:   "first",
								Config: inmemcrypto.ProviderName,
							},
							{
								Name:   "second",
								Config: file,
							},
						},
					},
				},
			} {
				exp := fmt.Sprintf(tc.err, setting)
				if strings.Count(tc.err, "%s") == 2 {
					exp = fmt.Sprintf(tc.err, setting, file)
				}
				if strings.HasPrefix(setting, settingKeyProviders) {
					exp = "ca.key_providers: unable to load second: " + exp
				}
				for name, err := range map[string]error{
					"start":   construct(t, cfg),
					"dry run": dryRunChecks(t, cfg),
				} {
					require.EqualError(t, err, exp, name)
					if tc.cause != nil {
						assert.ErrorIs(t, err, tc.cause, name)
					}
					text := fmt.Sprintf("%+v", err)
					assert.NotContains(t, text, "t0ken", name)
					assert.NotContains(t, text, "s3cret", name)
				}
			}
			logger.KV(xlog.TRACE, "captured", tc.name)
			text := logged()
			assert.Contains(t, text, tc.name)
			assert.NotContains(t, text, "t0ken")
			assert.NotContains(t, text, "s3cret")
		})
	}

	// the longest PIN that is taken
	file := filepath.Join(dir, "max.yaml")
	require.NoError(t, os.WriteFile(file, []byte("pin: file:s3cret-max\n"), 0600))
	tc, err := readTokenConfig(settingCryptoDefault, file)
	require.NoError(t, err)
	assert.Len(t, tc.Pin(), maxTokenFile)
	assert.NotContains(t, logged(), "s3cret")

	// and the longest file and names, for both settings and both runs
	f := newCloseFixture(t)
	name := f.manufacturer + strings.Repeat("m", maxTokenName-len(f.manufacturer))
	require.NoError(t, cryptoprov.Register(name, func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return &describedProvider{
			tc: tc,
		}, nil
	}))
	t.Cleanup(func() { _, _ = cryptoprov.Unregister(name) })
	content := "manufacturer: " + name + "\nmodel: " + strings.Repeat("x", maxTokenName) + "\n#"
	require.NoError(t, os.WriteFile(file, []byte(content+strings.Repeat("#", maxTokenFile-len(content))), 0600))
	for _, cfg := range []*config.Configuration{
		{CryptoProv: config.CryptoProv{Default: file}},
		{CA: config.CA{KeyProviders: []config.KeyProvider{{Name: "max", Config: file}}}},
	} {
		assert.NoError(t, dryRunChecks(t, cfg))
		assert.NoError(t, construct(t, cfg))
	}
}

// captureEverything collects the log of the process, of every package at the
// most verbose level, until the test ends. The function that it returns gives
// what was logged since its last call.
func captureEverything(t *testing.T) func() string {
	t.Helper()
	capture := new(logBuffer)
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(capture))
	xlog.SetGlobalLogLevel(xlog.TRACE)
	t.Cleanup(func() {
		xlog.SetGlobalLogLevel(xlog.INFO)
		xlog.SetFormatter(prev)
	})
	return func() string {
		capture.mu.Lock()
		defer capture.mu.Unlock()
		text := capture.buf.String()
		capture.buf.Reset()
		return text
	}
}

// requireTokenConfig compares readTokenConfig with cryptoprov.LoadTokenConfig,
// which it is used in the place of: both take the file, and read the same from
// it, or both refuse it. The names that checkTokenNames refuses are the only
// difference. It returns the PIN, and whether the file was taken.
func requireTokenConfig(t *testing.T, location string) (string, bool) {
	t.Helper()
	tc, err := readTokenConfig(settingCryptoDefault, location)
	exp, expErr := cryptoprov.LoadTokenConfig(location)
	if expErr == nil && slices.ContainsFunc([]string{exp.Manufacturer(), exp.Model()}, func(name string) bool {
		return len(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0
	}) {
		require.ErrorContains(t, err, "control character")
		return "", false
	}
	require.Equal(t, expErr == nil, err == nil, "%s: %v: %v", location, expErr, err)
	if err != nil {
		require.Equal(t, errors.Is(expErr, os.ErrNotExist), errors.Is(err, os.ErrNotExist), "%v: %v", expErr, err)
		return "", false
	}
	require.Equal(t, exp.Manufacturer(), tc.Manufacturer())
	require.Equal(t, exp.Model(), tc.Model())
	require.Equal(t, exp.Path(), tc.Path())
	require.Equal(t, exp.TokenSerial(), tc.TokenSerial())
	require.Equal(t, exp.TokenLabel(), tc.TokenLabel())
	require.Equal(t, exp.Pin(), tc.Pin())
	require.Equal(t, exp.Attributes(), tc.Attributes())
	return tc.Pin(), true
}

// TestReadTokenConfig compares the reader with the one of xpki over the formats,
// the keys and the places of the file of a PIN. It changes the working
// directory, so it is not parallel.
func TestReadTokenConfig(t *testing.T) {
	logged := captureEverything(t)
	dir, cwd := t.TempDir(), t.TempDir()
	t.Chdir(cwd)
	put := func(folder, name, content string) string {
		path := filepath.Join(folder, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		return path
	}
	put(dir, "s3cret-beside", " beside \r\n\n")
	put(dir, "s3cret-both", "beside")
	put(cwd, "s3cret-both", "working\r")
	put(cwd, "sub/s3cret", "sub")
	absolute := put(t.TempDir(), "s3cret-absolute", "\nabsolute\n")
	empty := put(dir, "s3cret-empty", "")

	const refused = "refused"
	for name, exp := range map[string]string{
		"file:s3cret-beside":   " beside ",
		"file:s3cret-both":     "working",
		"file:./sub/s3cret":    "sub",
		"file:" + absolute:     "\nabsolute",
		"file:" + empty:        "",
		"file:s3cret-missing":  refused,
		"file:sub":             refused,
		"file:sub/s3cret/none": refused,
		"file:":                refused,
		"file: s3cret-beside":  refused,
		"FILE:s3cret-beside":   "FILE:s3cret-beside",
		" file:s3cret-beside":  " file:s3cret-beside",
		"env://HOME":           "env://HOME",
		"$HOME":                "$HOME",
		"secret://s3cret":      "secret://s3cret",
	} {
		pin := exp
		location := put(dir, "pin.yaml", "pin: '"+name+"'\n")
		tc, err := readTokenConfig(settingCryptoDefault, location)
		text := logged()
		assert.NotContains(t, text, "s3cret", name)
		if exp == refused {
			require.Error(t, err, name)
			assert.NotContains(t, fmt.Sprintf("%+v", err), "s3cret")
			pin = ""
		} else {
			require.NoError(t, err, name)
			assert.Equal(t, exp, tc.Pin(), name)
		}
		got, ok := requireTokenConfig(t, location)
		assert.Equal(t, exp != refused, ok, name)
		assert.Equal(t, pin, got, name)
		_ = logged()
	}

	for name, content := range map[string]string{
		"all.yaml":        "manufacturer: a\nmodel: b\npath: c\ntoken_serial: d\ntoken_label: e\npin: f\nattributes: g\n",
		"all.json":        `{"Manufacturer":"a","Model":"b","Path":"c","TokenSerial":"d","TokenLabel":"e","Pin":"f","Attributes":"g"}`,
		"all.toml":        "manufacturer='a'\nmodel='b'\npath='c'\ntoken_serial='d'\ntoken_label='e'\npin='f'\nattributes='g'\n",
		"all":             "manufacturer: a\nmodel: b\n",
		"yaml.JSON":       "manufacturer: a\n",
		"other_case.json": `{"MANUFACTURER":"a","tokenserial":"d","token_serial":"x"}`,
		"other_case.yaml": "Manufacturer: a\nTokenSerial: d\n",
		"other_keys.yaml": "x: 1\n",
		"other_keys.json": `{"x":1}`,
		"numbers.yaml":    "token_serial: 0123\npin: 1234\nmodel: true\n",
		"numbers.json":    `{"Pin":1234}`,
		"twice.yaml":      "pin: a\npin: b\n",
		"null.yaml":       "pin: null\nmodel: ~\n",
		"null.json":       "null",
		"empty.yaml":      "",
		"empty.json":      "{}",
		"empty.toml":      "",
		"list.yaml":       "[]",
		"documents.yaml":  "model: a\n---\nmodel: b\n",
		"all.TOML":        "manufacturer='a'\nmodel='b'\n",
		"all.yml":         "manufacturer: a\n",
		"all.conf":        "manufacturer: a\n",
		"all.jsonc":       "manufacturer: a\n",
		"all.toml.bak":    "manufacturer: a\n",
		"numbers.toml":    "pin = 1234\nmodel = true\ntoken_serial = 1.50\n",
		"date.toml":       "pin = 2024-01-02\nmodel = 2024-01-02T03:04:05Z\n",
		"twice.toml":      "pin = 'a'\npin = 'b'\n",
		"twice.json":      `{"Pin":"a","pin":"b"}`,
		"after.json":      `{"Pin":"a"} x`,
		"utf8.yaml":       "pin: \xff\n",
		"utf8.json":       "{\"Pin\":\"\xff\"}",
		"utf8.toml":       "pin = '\xff'\n",
		"bom.yaml":        "\xef\xbb\xbfpin: a\n",
		"bom.json":        "\xef\xbb\xbf{}",
		"other_keys.toml": "x = 1\n",
		"anchor.yaml":     "x: &a b\npin: *a\nmodel: *a\n",
	} {
		_, ok := requireTokenConfig(t, put(dir, name, content))
		if strings.HasPrefix(name, "all") {
			assert.True(t, ok, name)
		}
	}
	for _, location := range []string{"", inmemcrypto.ProviderName, "missing.yaml", dir} {
		requireTokenConfig(t, location)
	}
}

// TestProvide_Environment covers the credentials that a constructor sets for the
// KMS emulators: they are of the whole process, so a constructor that fails, at
// the list, at a file or at a loader, leaves the environment as it was, and
// one that does not fail keeps them. A dry run sets none.
func TestProvide_Environment(t *testing.T) {
	names := slices.Sorted(maps.Keys(devKMSVariables))
	environment := func() map[string]string {
		values := make(map[string]string)
		for _, name := range names {
			value, ok := os.LookupEnv(name)
			if ok {
				values[name] = value
			}
		}
		return values
	}
	for name, before := range map[string]map[string]string{
		"not_set":    {},
		"empty":      {envAccessKeyID: "", "AWS_SECRET_ACCESS_KEY": ""},
		"region_set": {"AWS_DEFAULT_REGION": "eu-west-1"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, name := range names {
				// put back at the end of the test
				t.Setenv(name, "")
				require.NoError(t, os.Unsetenv(name))
			}
			for name, value := range before {
				require.NoError(t, os.Setenv(name, value))
			}

			dir := t.TempDir()
			dev := filepath.Join(dir, devKMSMarker+".yaml")
			require.NoError(t, os.WriteFile(dev, []byte("manufacturer: AWSKMS\nmodel: dev\nattributes: Endpoint=http://localhost:1,Region=us-west-2\n"), 0600))
			unknown := filepath.Join(dir, "unknown.yaml")
			require.NoError(t, os.WriteFile(unknown, []byte("manufacturer: nosuch\n"), 0600))
			missing := filepath.Join(dir, "missing.yaml")
			keys := func(files ...string) config.CA {
				var c config.CA
				for i, file := range files {
					c.KeyProviders = append(c.KeyProviders, config.KeyProvider{
						Name:   strconv.Itoa(i),
						Config: file,
					})
				}
				return c
			}
			for name, cfg := range map[string]*config.Configuration{
				"no_default":     {CryptoProv: config.CryptoProv{Providers: []string{dev}}},
				"not_a_path":     {CryptoProv: config.CryptoProv{Default: dev, Providers: []string{"a\nb"}}},
				"missing_file":   {CryptoProv: config.CryptoProv{Default: dev, Providers: []string{missing}}},
				"unknown_loader": {CryptoProv: config.CryptoProv{Default: dev, Providers: []string{unknown}}},
				"twice":          {CryptoProv: config.CryptoProv{Default: dev, Providers: []string{dev}}},
				"key_missing":    {CA: keys(dev, missing)},
				"key_not_a_path": {CA: keys(dev, "a\nb")},
				"key_unknown":    {CA: keys(dev, unknown)},
				"key_twice":      {CA: keys(dev, dev)},
			} {
				_ = dryRunChecks(t, cfg)
				assert.Equal(t, before, environment(), "%s: the dry run", name)
				require.Error(t, construct(t, cfg), name)
				assert.Equal(t, before, environment(), name)
			}

			for _, cfg := range []*config.Configuration{
				{CryptoProv: config.CryptoProv{Default: inmemcrypto.ProviderName, Providers: []string{dev}}},
				{CA: keys(dev)},
			} {
				require.NoError(t, dryRunChecks(t, cfg))
				assert.Equal(t, before, environment())
				require.NoError(t, construct(t, cfg))
				assert.Equal(t, devKMSVariables, environment())
				for name := range devKMSVariables {
					value, ok := before[name]
					if ok {
						require.NoError(t, os.Setenv(name, value))
					} else {
						require.NoError(t, os.Unsetenv(name))
					}
				}
			}

			// credentials of the environment are kept
			require.NoError(t, os.Setenv(envAccessKeyID, "mine"))
			kept := environment()
			require.NoError(t, construct(t, &config.Configuration{CA: keys(dev)}))
			assert.Equal(t, kept, environment())
		})
	}
}

// TestTokenConfigError_Generated gives the reader files of generated text
// around a PIN: no error and no log has a part of it, and it reads what the
// reader of xpki does
func TestTokenConfigError_Generated(t *testing.T) {
	const pin = "qzxjkvwq"
	pieces := []string{
		pin, "pin: ", "pin = ", `"Pin": `, "file:", "manufacturer: ", "- ", "[", "]", "{", "}",
		"\"", "'", ":", "\n", "  ", "&", "*", "!!int ", "|", "\t", "=", ",", "%", "\x00", "#",
	}
	dir := t.TempDir()
	random := mathrand.New(mathrand.NewPCG(1, 2))
	logged := captureEverything(t)
	refused := 0
	for i := range 3000 {
		var content strings.Builder
		for range 1 + random.IntN(8) {
			content.WriteString(pieces[random.IntN(len(pieces))])
			if random.IntN(3) == 0 {
				content.WriteString(pin)
			}
		}
		file := filepath.Join(dir, strconv.Itoa(i%3)+[]string{".yaml", ".json", ".toml"}[i%3])
		require.NoError(t, os.WriteFile(file, []byte(content.String()), 0600))
		_, err := readTokenConfig(settingCryptoDefault, file)
		log := logged()
		requireTokenConfig(t, file)
		_ = logged()
		for part := 0; part+4 <= len(pin); part++ {
			require.NotContains(t, log, pin[part:part+4], "%q", content.String())
		}
		if err == nil {
			continue
		}
		refused++
		text := fmt.Sprintf("%+v", err)
		for part := 0; part+4 <= len(pin); part++ {
			require.NotContains(t, text, pin[part:part+4], "%q", content.String())
		}
		require.True(t, strings.HasPrefix(err.Error(), settingCryptoDefault+": "), "%v", err)
	}
	assert.Greater(t, refused, 1000)
}

// TestLoadCrypto_Load compares the list of the crypto providers that
// provideCrypto and a dry run accept with cryptoprov.Load, which loads such a
// list: over every pair and triple of the providers of the test, with names
// that differ in the space around them only
func TestLoadCrypto_Load(t *testing.T) {
	f := newCloseFixture(t)
	missing := filepath.Join(f.dir, "missing.yaml")
	padded := filepath.Join(f.dir, "padded.yaml")
	require.NoError(t, os.WriteFile(padded, []byte("manufacturer: "+f.manufacturer+"\nmodel: 'one '\n"), 0600))
	noModel := filepath.Join(f.dir, "no-model.yaml")
	require.NoError(t, os.WriteFile(noModel, []byte("manufacturer: "+f.manufacturer+"\n"), 0600))
	locations := []string{f.token(t, "one"), f.token(t, "two"), padded, noModel, missing, inmemcrypto.ProviderName}

	accepted := 0
	for i := range len(locations) * len(locations) * (len(locations) + 1) {
		list := []string{
			locations[i%len(locations)],
			locations[i/len(locations)%len(locations)],
		}
		if last := i / len(locations) / len(locations); last < len(locations) {
			list = append(list, locations[last])
		}
		cfg := &config.Configuration{
			CryptoProv: config.CryptoProv{
				Default:   list[0],
				Providers: list[1:],
			},
		}
		loaded, exp := cryptoprov.Load(list[0], list[1:])
		if exp == nil {
			accepted++
			require.NoError(t, newCryptoProviders(settingCrypto, loaded.Providers(), 0).Close())
		}
		loads := f.log.loads
		_, dry := loadCrypto(cfg, describeProvider)
		require.Equal(t, loads, f.log.loads, "a dry run loads no provider")
		crypto, started := provideCrypto(cfg, closing(t))
		if exp == nil {
			require.NoError(t, dry, "%v", list)
			require.NoError(t, started, "%v", list)
			require.Len(t, crypto.Providers(), len(loaded.Providers()))
			for i, prov := range crypto.Providers() {
				require.Equal(t, loaded.Providers()[i].Model(), prov.Model())
			}
			continue
		}
		require.Error(t, dry, "%v", list)
		require.EqualError(t, started, dry.Error(), "%v", list)
		for _, cause := range []error{cryptoprov.ErrDuplicateProvider, os.ErrNotExist} {
			require.Equal(t, errors.Is(exp, cause), errors.Is(dry, cause), "%v: %v: %v", list, exp, dry)
		}
	}
	assert.Greater(t, accepted, 10)
}

// TestLoadCrypto_Refused covers the list of the crypto providers of the
// service: two of one manufacturer and model are refused by the setting of the
// second one, by the constructor and by the dry run, and the error of a loader
// has the setting; the constructor closes what it loaded
func TestLoadCrypto_Refused(t *testing.T) {
	f := newCloseFixture(t)
	cfg := f.config(t)
	cfg.CryptoProv.Providers = append(cfg.CryptoProv.Providers, cfg.CryptoProv.Default)
	exp := "crypto_provider.providers[1]: unable to add the provider: manufacturer \"" + f.manufacturer +
		"\" and model \"" + svcDefault + "\": duplicate provider"
	assert.EqualError(t, dryRunChecks(t, cfg), exp)
	assert.Zero(t, f.log.loads)
	assert.Empty(t, f.log.list())
	assert.EqualError(t, construct(t, cfg), exp)
	assert.ElementsMatch(t, []string{svcDefault, svcOther, svcDefault}, f.log.list())

	// a manufacturer without a loader, which the dry run finds without the
	// loaders of the others
	f = newCloseFixture(t)
	cfg = f.config(t)
	unknown := filepath.Join(f.dir, "unknown.yaml")
	require.NoError(t, os.WriteFile(unknown, []byte("manufacturer: nosuch\n"), 0600))
	cfg.CryptoProv.Providers = append(cfg.CryptoProv.Providers, unknown)
	exp = "crypto_provider.providers[1]: provider not registered: nosuch"
	assert.EqualError(t, dryRunChecks(t, cfg), exp)
	assert.Zero(t, f.log.loads)
	assert.EqualError(t, construct(t, cfg), exp)
	assert.ElementsMatch(t, []string{svcDefault, svcOther}, f.log.list())
}

// TestLoadKeys_DryRun covers the key providers of the authorities: the
// constructor and the dry run refuse the same with one error, and the dry run
// loads none
func TestLoadKeys_DryRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(f *closeFixture, cfg *config.CA)
		// err has the manufacturer of the test
		err string
	}{
		{
			name:   "valid",
			change: func(*closeFixture, *config.CA) {},
		},
		{
			name:   "none",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders = nil },
		},
		{
			name:   "software_keys",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.AllowSoftwareKeys = true },
		},
		{
			name:   "no_config",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders[1].Config = "" },
			err:    "ca.key_providers: root has no config",
		},
		{
			name:   "no_name",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders[1].Name = " " },
			err:    "ca.key_providers: key provider name is required",
		},
		{
			name:   "type",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders[0].AuthorityTypes = []string{"Leaf"} },
			err:    "ca.key_providers: key provider issuing: invalid authority type: Leaf",
		},
		{
			// the former key of the authority types: the provider would
			// take the keys of every type
			name:   "former_types",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders[1].Types = []string{"Root"} },
			err:    "ca.key_providers[1]: root: `types` is now `authority_types`: rename it, else the provider would take the keys of every authority type",
		},
		{
			name:   "org",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders[1].Orgs = []string{"acme"} },
			err:    "ca.key_providers: key provider root: invalid org ID: acme",
		},
		{
			name: "no_loader",
			change: func(f *closeFixture, cfg *config.CA) {
				file := filepath.Join(f.dir, "unknown.yaml")
				_ = os.WriteFile(file, []byte("manufacturer: nosuch\nmodel: hsm\n"), 0600)
				cfg.KeyProviders[1].Config = file
			},
			err: "ca.key_providers: unable to load root: provider not registered: nosuch",
		},
		{
			name:   "duplicate_name",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders[1].Name = "issuing " },
			err:    "ca.key_providers: duplicate key provider name: issuing",
		},
		{
			// the name of the software keys is not of a provider, also where
			// the software provider is not in the list: an issuer whose
			// provider has the name is taken for one with a software key
			name:   "software_name",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders[1].Name = ca.SoftwareKeyProvider },
			err:    "ca.key_providers[1]: the name inmem is reserved for the software keys",
		},
		{
			name:   "software_name_padded",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders[1].Name = " inmem " },
			err:    "ca.key_providers[1]: the name inmem is reserved for the software keys",
		},
		{
			name: "software_name_with_software_keys",
			change: func(_ *closeFixture, cfg *config.CA) {
				cfg.AllowSoftwareKeys = true
				cfg.KeyProviders[0].Name = ca.SoftwareKeyProvider
			},
			err: "ca.key_providers[0]: the name inmem is reserved for the software keys",
		},
		{
			name:   "one_provider_twice",
			change: func(_ *closeFixture, cfg *config.CA) { cfg.KeyProviders[1].Config = cfg.KeyProviders[0].Config },
			err:    "ca.key_providers: key providers issuing and root are the same crypto provider: %s/ca-issuing",
		},
		{
			// names that differ in the space around them only
			name: "one_provider_twice_padded",
			change: func(f *closeFixture, cfg *config.CA) {
				file := filepath.Join(f.dir, "padded.yaml")
				_ = os.WriteFile(file, []byte("manufacturer: "+f.manufacturer+"\nmodel: '"+caIssuing+" '\n"), 0600)
				cfg.KeyProviders[1].Config = file
			},
			err: "ca.key_providers: unable to add key provider root: manufacturer \"%s\" and model \"ca-issuing\": duplicate provider",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCloseFixture(t)
			cfg := &config.Configuration{CA: f.config(t).CA}
			tc.change(f, &cfg.CA)
			dry := dryRunChecks(t, cfg)
			assert.Zero(t, f.log.loads)
			assert.Empty(t, f.log.list())
			started := construct(t, cfg)
			if tc.err == "" {
				assert.NoError(t, dry)
				assert.NoError(t, started)
				assert.Equal(t, len(cfg.CA.KeyProviders), f.log.loads)
				return
			}
			assert.EqualError(t, dry, strings.ReplaceAll(tc.err, "%s", f.manufacturer))
			require.Error(t, started)
			assert.EqualError(t, started, dry.Error())
			assert.Len(t, f.log.list(), f.log.loads, "what was loaded is closed")
		})
	}
}

// TestDryRun_TokenKey covers the file of the token provider under a crypto
// provider: everything of it is checked but the key that is in a provider,
// which is not asked for it
func TestDryRun_TokenKey(t *testing.T) {
	const (
		header    = "issuer: trustyca\nprivate_key: "
		noKey     = "auth.jwt_provider: %s: private_key cannot be loaded"
		keyOf     = "pkcs11:manufacturer=%s;model=%s;serial=1;id=1;type=private"
		keySecret = "?pin-value=t0ken-s3cret"
	)
	pvk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(pvk)
	require.NoError(t, err)
	block := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}))
	block = "|\n  " + strings.ReplaceAll(strings.TrimSpace(block), "\n", "\n  ") + "\n"

	f := newCloseFixture(t)
	for _, tc := range []struct {
		name    string
		content string
		// noProvider takes the crypto providers from the configuration
		noProvider bool
		// err has the file; started is the one of the constructor when the dry
		// run does not find it
		err     string
		started string
	}{
		{
			name:    "seed",
			content: "issuer: trustyca\nkid: \"1\"\nkeys:\n  - id: \"1\"\n    seed: s33d\n",
		},
		{
			name:    "seed_missing",
			content: "issuer: trustyca\nkid: \"1\"\nkeys:\n  - id: \"1\"\n",
			err:     "auth.jwt_provider: %s: keys[0] has no seed",
		},
		{
			name:    "key_in_the_file",
			content: header + block,
		},
		{
			name:    "key_in_the_file_that_does_not_parse",
			content: header + "t0ken-s3cret\n",
			err:     noKey,
		},
		{
			name:    "no_issuer",
			content: "private_key: '" + fmt.Sprintf(keyOf, f.manufacturer, svcOther) + "'\n",
			err:     "issuer not configured",
		},
		{
			// the provider does not have the key, which only the provider
			// tells
			name:    "key_of_the_default_provider",
			content: header + "'" + fmt.Sprintf(keyOf, f.manufacturer, svcDefault) + "'\n",
			started: noKey,
		},
		{
			name:    "key_of_another_provider",
			content: header + "'" + fmt.Sprintf(keyOf, f.manufacturer, svcOther) + keySecret + "'\n",
			started: noKey,
		},
		{
			name:    "key_of_a_provider_that_is_not_listed",
			content: header + "'" + fmt.Sprintf(keyOf, f.manufacturer, caIssuing) + keySecret + "'\n",
			err:     noKey,
		},
		{
			name:    "key_with_an_address_that_does_not_parse",
			content: header + "'pkcs11:t0ken-s3cret'\n",
			err:     noKey,
		},
		{
			name:       "key_without_a_provider",
			content:    header + "'" + fmt.Sprintf(keyOf, f.manufacturer, svcDefault) + keySecret + "'\n",
			noProvider: true,
			err:        "Crypto provider not provided to load private key",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Configuration{CryptoProv: f.config(t).CryptoProv}
			if tc.noProvider {
				cfg.CryptoProv = config.CryptoProv{}
			}
			cfg.Auth.JWT = filepath.Join(f.dir, tc.name+".yaml")
			require.NoError(t, os.WriteFile(cfg.Auth.JWT, []byte(tc.content), 0600))
			errorOf := func(text string) string {
				return strings.ReplaceAll(text, "%s", cfg.Auth.JWT)
			}
			loads := f.log.loads
			dry := dryRunChecks(t, cfg)
			assert.Equal(t, loads, f.log.loads)
			started := construct(t, cfg)
			loading := loadingTokenCheck(t, cfg)
			for _, err := range []error{dry, started, loading} {
				assert.NotContains(t, fmt.Sprintf("%+v", err), "s3cret")
			}
			// a dry run that loads the providers asks them for the key, and
			// finds what a start does
			if started == nil {
				assert.NoError(t, loading)
			} else {
				assert.EqualError(t, loading, started.Error())
			}
			switch {
			case tc.err != "":
				assert.EqualError(t, dry, errorOf(tc.err))
				assert.EqualError(t, started, errorOf(tc.err))
			case tc.started != "":
				assert.NoError(t, dry)
				assert.EqualError(t, started, errorOf(tc.started))
			default:
				assert.NoError(t, dry)
				assert.NoError(t, started)
			}
		})
	}
}

// loadingTokenCheck runs the check of the token parser of a dry run that loads
// the crypto providers, with the ones that the container gives it
func loadingTokenCheck(t *testing.T, cfg *config.Configuration) error {
	t.Helper()
	crypto, err := provideCrypto(cfg, closing(t))
	require.NoError(t, err)
	for _, standIn := range DryRun(cfg, true) {
		check, ok := standIn.Check.(func(*config.Configuration, dataprotection.Provider, cache.Provider, *cryptoprov.Crypto) error)
		if ok {
			return check(cfg, nil, nil, crypto)
		}
	}
	require.Fail(t, "no check of the token parser")
	return nil
}

// TestDescribedProvider compares the names of a described provider with those
// of the provider that the loader of the token configuration returns, for the
// providers that load without a connection, and checks that a described one
// has no key and nothing to close
func TestDescribedProvider(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "notused")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "notused")
	t.Setenv("AWS_DEFAULT_REGION", "us-west-2")
	for _, location := range []string{
		inmemcrypto.ProviderName,
		kmsConfig(t, "one"),
		kmsConfig(t, "' padded '"),
		kmsConfig(t, ""),
	} {
		tc, err := readTokenConfig(settingCryptoDefault, location)
		require.NoError(t, err)
		loaded, err := new(devKMSEnv).loadProvider(location, tc)
		require.NoError(t, err)
		closing(t).OnClose(newCryptoProviders(settingCrypto, []cryptoprov.Provider{loaded}, 0))
		described, err := describeProvider(location, tc)
		require.NoError(t, err)
		assert.Equal(t, loaded.Manufacturer(), described.Manufacturer(), location)
		assert.Equal(t, loaded.Model(), described.Model(), location)

		assert.Empty(t, described.Type())
		assert.Empty(t, described.Region())
		_, err = described.GenerateKey(t.Context(), nil)
		assert.ErrorIs(t, err, errNotAsked)
		_, err = described.GetKey(t.Context(), "1")
		assert.ErrorIs(t, err, errNotAsked)
		_, _, err = described.IdentifyKey(t.Context(), nil)
		assert.ErrorIs(t, err, errNotAsked)
		_, _, err = described.ExportKey(t.Context(), "1")
		assert.ErrorIs(t, err, errNotAsked)
		assert.Empty(t, newCryptoProviders(settingCrypto, []cryptoprov.Provider{described}, 0).closing)
	}
	// the key of the tokens is asked of the provider through this type
	assert.True(t, slices.ContainsFunc(DryRun(new(config.Configuration), false), func(s StandIn) bool {
		return slices.Contains(s.Types, reflect.TypeFor[jwt.Parser]())
	}))
}
