package appcontainer

import (
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xlog"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The names of the files of the tests, under a folder of the test
const (
	certFile    = "client.pem"
	keyFile     = "client.key"
	rootFile    = "root.pem"
	passFile    = "passwords"
	missingFile = "missing"
	wideFile    = "wide"
	closedFile  = "closed"
	folderFile  = "folder"
	linkFile    = "link"
)

// notUsedLog starts the log of a file that the driver goes on without
const notUsedLog = `reason=db_file_not_used err="`

// isolateDriver takes the files and the variables of the developer away from
// the driver of the DB: it gives the test an empty home, which it returns, and
// an environment without a variable of PostgreSQL. A test that calls it is not
// parallel.
func isolateDriver(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if strings.HasPrefix(name, "PG") || strings.HasPrefix(name, "SSLPG") {
			// an empty one is refused by the driver: Setenv restores it after
			// the test
			t.Setenv(name, "")
			require.NoError(t, os.Unsetenv(name))
		}
	}
	return home
}

// captureLog returns what the package logs from here to the end of the test,
// as lines without the time and the level
func captureLog(t *testing.T) func() []string {
	t.Helper()
	const (
		repo = "github.com/effective-security/trustyca/internal"
		pkg  = "appcontainer"
	)
	var out strings.Builder
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(&out).Options(xlog.FormatSkipTime(true)))
	xlog.SetPackageLogLevel(repo, pkg, xlog.TRACE)
	t.Cleanup(func() {
		xlog.SetPackageLogLevel(repo, pkg, xlog.INFO)
		xlog.SetFormatter(prev)
	})
	return func() []string {
		text := strings.TrimSpace(out.String())
		out.Reset()
		if text == "" {
			return nil
		}
		return strings.Split(text, "\n")
	}
}

// assertNotUsed checks that the log has a warning for each of the errors, in
// their order, and nothing else
func assertNotUsed(t *testing.T, lines, errs []string) {
	t.Helper()
	if !assert.Len(t, lines, len(errs), "the log: %q", lines) {
		return
	}
	for i, text := range errs {
		assert.Contains(t, lines[i], "level=W")
		assert.Contains(t, lines[i], notUsedLog+text+`"`)
	}
}

// connectionFiles writes the files of the tests into a new folder and returns
// it: a certificate and its key, a file of roots, a file of passwords, a key
// that everyone can read, one that nobody can, a folder and a link to the key
func connectionFiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	issued := testutils.NewTestCA(t, "trustyca client", nil)
	certPEM := []byte(testutils.CertPEM(issued.Cert))
	keyDER, err := x509.MarshalPKCS8PrivateKey(issued.Key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyDER,
	})
	for name, f := range map[string]struct {
		content []byte
		mode    fs.FileMode
	}{
		certFile:   {content: certPEM, mode: 0o644},
		rootFile:   {content: certPEM, mode: 0o644},
		keyFile:    {content: keyPEM, mode: 0o600},
		wideFile:   {content: keyPEM, mode: 0o644},
		closedFile: {content: keyPEM, mode: 0},
		passFile:   {content: []byte("*:*:*:*:t0ken-s3cret\n"), mode: 0o600},
	} {
		writeMode(t, filepath.Join(dir, name), f.content, f.mode)
	}
	require.NoError(t, os.Mkdir(filepath.Join(dir, folderFile), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(dir, keyFile), filepath.Join(dir, linkFile)))
	return dir
}

// writeMode writes a file with the mode, whatever the umask is
func writeMode(t *testing.T, path string, content []byte, mode fs.FileMode) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, content, 0o600))
	require.NoError(t, os.Chmod(path, mode))
}

// The first message that a server of the test reads from the driver
const (
	withoutTLS = "plain"
	withTLS    = "tls"
)

// serverDialer connects the driver to a server of the test, which has the
// messages of the start of each connection
type serverDialer struct {
	// starts has withTLS or withoutTLS for each connection that sent something
	starts chan string
	// servers are the ends of the connections of the server
	servers []net.Conn
}

// Dial implements pq.Dialer
func (d *serverDialer) Dial(_, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	d.servers = append(d.servers, server)
	go func() {
		defer func() { _ = server.Close() }()
		const (
			// the length and the code of a message of the start
			word       = 4
			requestTLS = 80877103
		)
		var header [2 * word]byte
		_, err := io.ReadFull(server, header[:])
		if err != nil {
			// the driver closed the connection: it refused a file
			return
		}
		start := withoutTLS
		if binary.BigEndian.Uint32(header[word:]) == requestTLS {
			start = withTLS
		}
		d.starts <- start
	}()
	return client, nil
}

// DialTimeout implements pq.Dialer
func (d *serverDialer) DialTimeout(network, address string, _ time.Duration) (net.Conn, error) {
	return d.Dial(network, address)
}

var _ pq.Dialer = (*serverDialer)(nil)

// driverStarts returns how the driver starts its connections with an address,
// in their order and separated by a comma, with a server that closes each of
// them. It is empty when the driver sent nothing, for a file that it refused.
func driverStarts(t *testing.T, address string) string {
	t.Helper()
	connector, err := pq.NewConnector(address)
	require.NoError(t, err)
	dialer := &serverDialer{starts: make(chan string, 4)}
	connector.Dialer(dialer)
	_, err = connector.Connect(t.Context())
	require.Error(t, err, "the server closes every connection")
	// under sslmode=prefer the driver leaves the first connection open
	for _, server := range dialer.servers {
		_ = server.Close()
	}
	close(dialer.starts)
	starts := make([]string, 0, cap(dialer.starts))
	for start := range dialer.starts {
		starts = append(starts, start)
	}
	return strings.Join(starts, ",")
}

// TestCheckSQL_ConnectionFiles covers the files of the connection that are not
// there or that the driver does not take: what is refused, what is logged, and
// what the driver does with the certificate and the key
func TestCheckSQL_ConnectionFiles(t *testing.T) {
	const (
		cert     = "sql.data_source: sslcert"
		key      = "sql.data_source: sslkey"
		root     = "sql.data_source: sslrootcert"
		pass     = "sql.data_source: passfile"
		noFile   = ": unable to read file: no such file or directory"
		noFolder = ": unable to read file: not a directory"
		noAccess = ": unable to read file: permission denied"
		isFolder = ": unable to read file: is a directory"
		keyMode  = key + ": the mode of the file is wider than 0600, or than 0640 for a file of root"
		passMode = pass + ": the mode of the file is wider than 0600"
		noCert   = key + ": there is no certificate for the key: sslcert is not set, and the default file of the driver is not there"
		homeKey  = key + " (not set, the default is ~/.postgresql/postgresql.key)"

		password = "t0ken-s3cret"
	)
	home := isolateDriver(t)
	dir := connectionFiles(t)
	logged := captureLog(t)
	for name, value := range map[string]string{
		"PGHOST": "localhost",
		"PGUSER": "trustyca",
	} {
		t.Setenv(name, value)
	}
	homeFiles := map[string]string{
		certFile: filepath.Join(home, ".postgresql", "postgresql.crt"),
		keyFile:  filepath.Join(home, ".postgresql", "postgresql.key"),
		rootFile: filepath.Join(home, ".postgresql", "root.crt"),
		passFile: filepath.Join(home, ".pgpass"),
	}

	for _, tc := range []struct {
		name string
		// params are the parameters, with the name of a file of the folder
		// for the ones that name a file
		params map[string]string
		// env are variables of the environment, like params
		env map[string]string
		// home are the default files of the driver that are there
		home []string
		// anonymous is set for an address without a password
		anonymous bool
		// closed is set for a file that cannot be read, which root can
		closed bool
		err    string
		// logged are the errors that are logged
		logged []string
		// starts is what the driver does (driverStarts); it is not compared
		// for an error of the root file
		starts string
		// inline is set when the driver parses the values, which are no PEM
		inline bool
	}{
		{
			name:   "nothing_named",
			params: map[string]string{"sslmode": "require"},
			starts: withTLS,
		},
		{
			name: "all_there",
			params: map[string]string{
				"sslmode":     "require",
				"sslcert":     certFile,
				"sslkey":      keyFile,
				"sslrootcert": rootFile,
				"passfile":    passFile,
			},
			anonymous: true,
			starts:    withTLS,
		},
		{
			name:   "link_to_the_key",
			params: map[string]string{"sslcert": certFile, "sslkey": linkFile},
			starts: withTLS,
		},
		{
			name: "all_defaults_there",
			home: []string{certFile, keyFile, rootFile, passFile},
			// nothing is named
			anonymous: true,
			starts:    withTLS,
		},

		// the certificate: the driver goes on without one that is not there
		{
			name:   "cert_missing",
			params: map[string]string{"sslcert": missingFile, "sslkey": keyFile},
			logged: []string{cert + noFile},
			starts: withTLS,
		},
		{
			name:   "cert_missing_verify_full",
			params: map[string]string{"sslmode": "verify-full", "sslcert": missingFile},
			logged: []string{cert + noFile},
			starts: withTLS,
		},
		{
			// one log for the two: the driver does not look at the key
			name:   "cert_and_key_missing",
			params: map[string]string{"sslcert": missingFile, "sslkey": missingFile},
			logged: []string{cert + noFile},
			starts: withTLS,
		},
		{
			name:   "cert_under_a_file",
			params: map[string]string{"sslcert": certFile + "/" + missingFile},
			logged: []string{cert + noFolder},
			starts: withTLS,
		},
		{
			name:   "cert_missing_of_the_environment",
			env:    map[string]string{"PGSSLCERT": missingFile},
			logged: []string{cert + noFile},
			starts: withTLS,
		},
		{
			// the default of the driver does not take its place
			name:   "cert_missing_default_there",
			params: map[string]string{"sslcert": missingFile},
			home:   []string{certFile, keyFile},
			logged: []string{cert + noFile},
			starts: withTLS,
		},
		{
			name:   "cert_closed",
			params: map[string]string{"sslcert": closedFile, "sslkey": keyFile},
			closed: true,
			err:    cert + noAccess,
		},
		{
			name:   "cert_folder",
			params: map[string]string{"sslcert": folderFile, "sslkey": keyFile},
			err:    cert + isFolder,
		},
		{
			name:   "cert_folder_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": folderFile, "sslkey": keyFile},
			logged: []string{cert + isFolder},
			starts: withoutTLS,
		},
		{
			name:   "cert_folder_allow",
			params: map[string]string{"sslmode": "allow", "sslcert": folderFile, "sslkey": keyFile},
			logged: []string{cert + isFolder},
			starts: withoutTLS,
		},

		// the key: the driver refuses it, and connects without TLS if it may
		{
			name:   "key_missing",
			params: map[string]string{"sslcert": certFile, "sslkey": missingFile},
			err:    key + noFile,
		},
		{
			name:   "key_missing_of_the_environment",
			params: map[string]string{"sslcert": certFile},
			env:    map[string]string{"PGSSLKEY": missingFile},
			err:    key + noFile,
		},
		{
			name:   "key_missing_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": certFile, "sslkey": missingFile},
			logged: []string{key + noFile},
			starts: withoutTLS,
		},
		{
			name:   "key_not_named",
			params: map[string]string{"sslcert": certFile},
			err:    homeKey + noFile,
		},
		{
			name:   "key_not_named_default_there",
			params: map[string]string{"sslcert": certFile},
			home:   []string{keyFile},
			starts: withTLS,
		},
		{
			name:   "key_without_cert",
			params: map[string]string{"sslkey": keyFile},
			logged: []string{noCert},
			starts: withTLS,
		},
		{
			name:   "key_missing_without_cert",
			params: map[string]string{"sslkey": missingFile},
			logged: []string{noCert},
			starts: withTLS,
		},
		{
			name:   "key_missing_default_cert",
			params: map[string]string{"sslkey": missingFile},
			home:   []string{certFile},
			err:    key + noFile,
		},
		{
			name:   "key_mode",
			params: map[string]string{"sslmode": "verify-ca", "sslcert": certFile, "sslkey": wideFile},
			err:    keyMode,
		},
		{
			name:   "key_mode_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": certFile, "sslkey": wideFile},
			logged: []string{keyMode},
			starts: withoutTLS,
		},
		{
			name:   "key_closed",
			params: map[string]string{"sslcert": certFile, "sslkey": closedFile},
			closed: true,
			err:    key + noAccess,
		},
		{
			name:   "key_folder",
			params: map[string]string{"sslcert": certFile, "sslkey": folderFile},
			err:    key + isFolder,
		},

		// a named root file must be there
		{
			name:   "root_missing",
			params: map[string]string{"sslrootcert": missingFile},
			err:    root + noFile,
		},
		{
			name: "root_missing_of_the_environment",
			env:  map[string]string{"PGSSLROOTCERT": missingFile},
			home: []string{rootFile},
			err:  root + noFile,
		},
		{
			// nothing is logged for a start that is refused
			name:      "root_and_the_others_missing",
			params:    map[string]string{"sslcert": missingFile, "sslrootcert": missingFile, "passfile": missingFile},
			anonymous: true,
			err:       root + noFile,
		},
		{
			name:   "root_closed",
			params: map[string]string{"sslmode": "prefer", "sslrootcert": closedFile},
			closed: true,
			err:    root + noAccess,
		},
		{
			name:   "root_folder",
			params: map[string]string{"sslmode": "prefer", "sslrootcert": folderFile},
			err:    root + isFolder,
		},

		// the file of the passwords, whatever the TLS is
		{
			name:      "passfile_missing",
			params:    map[string]string{"passfile": missingFile},
			anonymous: true,
			logged:    []string{pass + noFile},
			starts:    withTLS,
		},
		{
			name:      "passfile_missing_of_the_environment",
			env:       map[string]string{"PGPASSFILE": missingFile},
			home:      []string{passFile},
			anonymous: true,
			logged:    []string{pass + noFile},
			starts:    withTLS,
		},
		{
			name:      "passfile_mode",
			params:    map[string]string{"sslmode": "disable", "passfile": wideFile},
			anonymous: true,
			logged:    []string{passMode},
			starts:    withoutTLS,
		},
		{
			name:      "passfile_closed",
			params:    map[string]string{"passfile": closedFile},
			anonymous: true,
			closed:    true,
			logged:    []string{pass + noAccess},
			starts:    withTLS,
		},
		{
			name:      "passfile_folder",
			params:    map[string]string{"passfile": folderFile},
			anonymous: true,
			logged:    []string{pass + isFolder},
			starts:    withTLS,
		},
		{
			name:      "passfile_and_cert_missing",
			params:    map[string]string{"sslcert": missingFile, "passfile": missingFile},
			anonymous: true,
			logged:    []string{cert + noFile, pass + noFile},
			starts:    withTLS,
		},
		{
			// the driver has a password and does not look for one
			name:   "passfile_missing_with_a_password",
			params: map[string]string{"passfile": missingFile},
			starts: withTLS,
		},
		{
			name:      "passfile_missing_with_a_password_of_the_environment",
			params:    map[string]string{"passfile": missingFile},
			env:       map[string]string{"PGPASSWORD": password},
			anonymous: true,
			starts:    withTLS,
		},

		// what the driver does not use
		{
			name:   "disable",
			params: map[string]string{"sslmode": "disable", "sslcert": missingFile, "sslkey": missingFile, "sslrootcert": missingFile},
			starts: withoutTLS,
		},
		{
			name:   "disable_of_the_environment",
			params: map[string]string{"sslcert": missingFile, "sslkey": missingFile, "sslrootcert": missingFile},
			env:    map[string]string{"PGSSLMODE": "disable"},
			starts: withoutTLS,
		},
		{
			// the values are the content
			name:   "inline",
			params: map[string]string{"sslinline": "true", "sslcert": missingFile, "sslkey": missingFile, "sslrootcert": missingFile},
			inline: true,
		},
		{
			name:   "unix_socket",
			params: map[string]string{"sslmode": "verify-full", "sslcert": missingFile, "sslkey": missingFile, "sslrootcert": missingFile},
			env:    map[string]string{"PGHOST": "/run/postgresql"},
			starts: withoutTLS,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.closed && os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			value := func(name, value string) string {
				if name == "sslmode" || name == "sslinline" || name == "PGSSLMODE" || name == "PGHOST" || name == "PGPASSWORD" {
					return value
				}
				return filepath.Join(dir, value)
			}
			for name, val := range tc.env {
				t.Setenv(name, value(name, val))
			}
			for _, name := range tc.home {
				content, err := os.ReadFile(filepath.Join(dir, name))
				require.NoError(t, err)
				require.NoError(t, os.MkdirAll(filepath.Dir(homeFiles[name]), 0o700))
				writeMode(t, homeFiles[name], content, 0o600)
				t.Cleanup(func() { _ = os.Remove(homeFiles[name]) })
			}
			query := url.Values{}
			for name, val := range tc.params {
				query.Set(name, value(name, val))
			}
			address := url.URL{
				Scheme:   "postgres",
				User:     url.UserPassword("trustyca", password),
				Path:     "/db",
				RawQuery: query.Encode(),
			}
			if tc.anonymous {
				address.User = url.User("trustyca")
			}

			_, err := checkSQL(&config.Configuration{
				SQL: config.SQL{DataSource: address.String()},
			})
			lines := logged()
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}
			assertNotUsed(t, lines, tc.logged)
			for _, text := range append(lines, fmt.Sprintf("%+v", err)) {
				assert.NotContains(t, text, dir, "the value of a parameter")
			}

			if !strings.HasPrefix(tc.err, root) && !tc.inline {
				// it starts nothing when it refuses a file
				assert.Equal(t, tc.starts, driverStarts(t, address.String()), "what the driver does")
			}
		})
	}
}

// TestDriverConfig_NoDefault covers what tells a file that is named from a
// default one: the configuration of the driver has no name for a file that is
// there by default
func TestDriverConfig_NoDefault(t *testing.T) {
	home := isolateDriver(t)
	require.NoError(t, os.Mkdir(filepath.Join(home, ".postgresql"), 0o700))
	for _, name := range []string{".pgpass", ".postgresql/postgresql.crt", ".postgresql/postgresql.key", ".postgresql/root.crt"} {
		require.NoError(t, os.WriteFile(filepath.Join(home, name), nil, 0o600))
	}
	params, err := pq.NewConfig("postgres://trustyca@localhost/db")
	require.NoError(t, err)
	for _, f := range dataSourceFiles(&params) {
		assert.Empty(t, f.Path, f.Name)
	}
}

// passwordDialer connects the driver to a server that asks for the password
// and keeps it
type passwordDialer struct {
	password chan string
}

// Dial implements pq.Dialer
func (d *passwordDialer) Dial(_, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		password, _ := askPassword(server)
		_ = server.Close()
		d.password <- password
	}()
	return client, nil
}

// DialTimeout implements pq.Dialer
func (d *passwordDialer) DialTimeout(network, address string, _ time.Duration) (net.Conn, error) {
	return d.Dial(network, address)
}

// askPassword reads the start of a connection, asks for the password in clear
// text and returns it
func askPassword(conn net.Conn) (string, error) {
	const (
		word = 4
		// AuthenticationCleartextPassword: the type, the length and the code
		request = "R\x00\x00\x00\x08\x00\x00\x00\x03"
	)
	read := func() (string, error) {
		var length uint32
		err := binary.Read(conn, binary.BigEndian, &length)
		if err != nil {
			return "", err
		}
		message := make([]byte, length-word)
		_, err = io.ReadFull(conn, message)
		return string(message), err
	}
	_, err := read()
	if err != nil {
		return "", err
	}
	_, err = io.WriteString(conn, request)
	if err != nil {
		return "", err
	}
	// the type of the answer
	_, err = io.ReadFull(conn, make([]byte, 1))
	if err != nil {
		return "", err
	}
	answer, err := read()
	return strings.TrimSuffix(answer, "\x00"), err
}

// sentPassword returns the password that the driver sends with an address
func sentPassword(t *testing.T, address string) string {
	t.Helper()
	connector, err := pq.NewConnector(address)
	require.NoError(t, err)
	dialer := &passwordDialer{password: make(chan string, 1)}
	connector.Dialer(dialer)
	_, err = connector.Connect(t.Context())
	require.Error(t, err, "the server closes the connection")
	return <-dialer.password
}

// TestProvideDb_NamedRoot covers the open of the configured DB with a root
// file that is named, in each sslmode: it must be there where TLS is used
func TestProvideDb_NamedRoot(t *testing.T) {
	const missing = "sql.data_source: sslrootcert: unable to read file: no such file or directory"
	loaded, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	isolateDriver(t)
	logged := captureLog(t)
	noFile := filepath.Join(t.TempDir(), missingFile)

	for _, mode := range []string{"", "allow", "prefer", "require", "verify-ca", "verify-full"} {
		t.Run("sslmode_"+mode, func(t *testing.T) {
			params := map[string]string{"sslmode": mode}
			require.NoError(t, openDB(t, loaded.SQL.DataSource, params), "with the file")
			params["sslrootcert"] = noFile
			require.EqualError(t, openDB(t, loaded.SQL.DataSource, params), missing)
			assert.Empty(t, logged())
		})
	}
	// the driver uses no file, and the server refuses it
	err = openDB(t, loaded.SQL.DataSource, map[string]string{
		"sslmode":     "disable",
		"sslrootcert": noFile,
	})
	require.ErrorContains(t, err, "no encryption")
	assert.Empty(t, logged())
}

// TestProvideDb_FileNotUsed covers the open of the configured DB with a file
// that is named and that the driver goes on without: it is logged once, before
// the server answers, and the DB is opened when the server does not need it
func TestProvideDb_FileNotUsed(t *testing.T) {
	const (
		refused = "password authentication failed"
		cause   = ": unable to read file: no such file or directory"
	)
	loaded, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	address, err := url.Parse(loaded.SQL.DataSource)
	require.NoError(t, err)
	password, ok := address.User.Password()
	require.True(t, ok)
	anonymous := *address
	anonymous.User = url.User(address.User.Username())
	isolateDriver(t)
	logged := captureLog(t)
	dir := t.TempDir()
	passfile := filepath.Join(dir, passFile)
	writeMode(t, passfile, []byte("*:*:*:*:"+password+"\n"), 0o600)
	wide := filepath.Join(dir, wideFile)
	writeMode(t, wide, []byte("*:*:*:*:"+password+"\n"), 0o640)
	missing := filepath.Join(dir, missingFile)

	for _, tc := range []struct {
		name    string
		address string
		params  map[string]string
		env     map[string]string
		err     string
		logged  []string
	}{
		{
			name:    "cert",
			address: address.String(),
			params:  map[string]string{"sslcert": missing},
			logged:  []string{"sql.data_source: sslcert" + cause},
		},
		{
			name:    "cert_of_the_environment",
			address: address.String(),
			params:  map[string]string{"sslcert": "", "sslkey": ""},
			env:     map[string]string{"PGSSLCERT": missing},
			logged:  []string{"sql.data_source: sslcert" + cause},
		},
		{
			name:    "passfile_there",
			address: anonymous.String(),
			params:  map[string]string{"passfile": passfile},
		},
		{
			name:    "passfile",
			address: anonymous.String(),
			params:  map[string]string{"passfile": missing},
			err:     refused,
			logged:  []string{"sql.data_source: passfile" + cause},
		},
		{
			name:    "passfile_mode_of_the_environment",
			address: anonymous.String(),
			env:     map[string]string{"PGPASSFILE": wide},
			err:     refused,
			logged:  []string{"sql.data_source: passfile: the mode of the file is wider than 0600"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			err := openDB(t, tc.address, tc.params)
			lines := logged()
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}
			assertNotUsed(t, lines, tc.logged)
		})
	}
}

// openDB opens and closes the DB of an address, with its parameters replaced,
// or removed for an empty value, and returns the error of the open
func openDB(t *testing.T, dataSource string, params map[string]string) error {
	t.Helper()
	address, err := url.Parse(dataSource)
	require.NoError(t, err)
	query := address.Query()
	for name, value := range params {
		if value == "" {
			query.Del(name)
			continue
		}
		query.Set(name, value)
	}
	address.RawQuery = query.Encode()
	d, _, _, _, _, err := provideDb(&config.Configuration{
		SQL: config.SQL{DataSource: address.String()},
	}, nil)
	if err != nil {
		return err
	}
	require.NoError(t, d.Close())
	return nil
}
