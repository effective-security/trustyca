//go:build !windows

package appcontainer

import (
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/lib/pq"
	"github.com/lib/pq/pqerror"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The names of the files of TestCheckSQL_ConnectionFiles that are not regular,
// and of the link to the key
const (
	linkFile       = "link"
	linkToPipeFile = "link_to_pipe"
	pipeFile       = "pipe"
	widePipeFile   = "wide_pipe"
	socketFile     = "socket"
	emptyFile      = "empty"
)

// driverLimit is the time in which the driver must end what it does with an
// address: it has no limit itself for a file that waits
const driverLimit = 20 * time.Second

// notUsedLog starts the log of a file that the driver goes on without
const notUsedLog = `reason=db_file_not_used err="`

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
//
// opened tells whether the driver opened one of the pipes. The test is then the
// writer that it waits for, which writes nothing, so that it goes on.
func driverStarts(t *testing.T, address string, pipes ...string) (starts string, opened bool) {
	t.Helper()
	connector, err := pq.NewConnector(address)
	require.NoError(t, err)
	dialer := &serverDialer{starts: make(chan string, 4)}
	connector.Dialer(dialer)
	done := make(chan error, 1)
	go func() {
		_, err := connector.Connect(t.Context())
		done <- err
	}()
	limit := time.After(driverLimit)
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for ended := false; !ended; {
		select {
		case err = <-done:
			ended = true
		case <-limit:
			require.FailNow(t, "the driver waits for a file")
		case <-poll.C:
			for _, pipe := range pipes {
				// it fails while nothing has the pipe open to read it
				fd, err := syscall.Open(pipe, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
				if err == nil {
					opened = true
					_ = syscall.Close(fd)
				}
			}
		}
	}
	require.Error(t, err, "the server closes every connection")
	// under sslmode=prefer the driver leaves the first connection open
	for _, server := range dialer.servers {
		_ = server.Close()
	}
	close(dialer.starts)
	all := make([]string, 0, cap(dialer.starts))
	for start := range dialer.starts {
		all = append(all, start)
	}
	return strings.Join(all, ","), opened
}

// TestCheckSQL_ConnectionFiles covers the files of the connection that are not
// there or that the driver does not take: what is refused, what is logged, and
// what the driver does with the certificate and the key
func TestCheckSQL_ConnectionFiles(t *testing.T) {
	const (
		cert      = "sql.data_source: sslcert"
		key       = "sql.data_source: sslkey"
		root      = "sql.data_source: sslrootcert"
		pass      = "sql.data_source: passfile"
		noFile    = ": unable to read file: no such file or directory"
		noFolder  = ": unable to read file: not a directory"
		noAccess  = ": unable to read file: permission denied"
		isFolder  = ": unable to read file: is a directory"
		keyMode   = key + ": the mode of the file is wider than 0600, or than 0640 for a file of root"
		passMode  = pass + ": the mode of the file is refused: 0600 is expected, and the group can read or write the file, others have a right to it, or its owner can execute it"
		noRegular = ": the file is not a regular file"
		waits     = ": the file is a pipe or a device: the open of the DB can wait for it without end"
		noCert    = key + ": there is no certificate for the key: sslcert is not set, and the default file of the driver is not there"
		homeCert  = cert + " (not set, the default is ~/.postgresql/postgresql.crt)"
		homeKey   = key + " (not set, the default is ~/.postgresql/postgresql.key)"
		homeRoot  = root + " (not set, the default is ~/.postgresql/root.crt)"
		homePass  = pass + " (not set, the default is ~/.pgpass)"

		password = "t0ken-s3cret"
	)
	home := isolateDriver(t)
	dir := connectionFiles(t)
	require.NoError(t, os.Symlink(filepath.Join(dir, keyFile), filepath.Join(dir, linkFile)))
	writeMode(t, filepath.Join(dir, emptyFile), nil, 0o600)
	// with a mode that the driver takes
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, pipeFile), 0o600))
	require.NoError(t, os.Symlink(filepath.Join(dir, pipeFile), filepath.Join(dir, linkToPipeFile)))
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, widePipeFile), 0o600))
	require.NoError(t, os.Chmod(filepath.Join(dir, widePipeFile), 0o644))
	socket := filepath.Join(dir, socketFile)
	require.NoError(t, os.Symlink(listenSocket(t), socket))
	require.NoError(t, os.Chmod(socket, 0o600))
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
		// pipes are default files of the driver that are pipes
		pipes []string
		// sealed is a file or a folder of the home that has no right
		sealed string
		// anonymous is set for an address without a password
		anonymous bool
		// closed is set for a file that cannot be read, which root can
		closed bool
		err    string
		// logged are the errors that are logged
		logged []string
		// starts is what the driver does (driverStarts); it is not compared
		// for an error of the root file or of a file that it waits for
		starts string
		// noDriver is set for what the driver is not asked: it reads a device
		// without end, and it parses inline values, which are no PEM
		noDriver bool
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
			name:   "key_default_cert_closed",
			params: map[string]string{"sslkey": keyFile},
			home:   []string{certFile},
			sealed: ".postgresql/postgresql.crt",
			closed: true,
			err:    homeCert + noAccess,
		},
		{
			name:   "key_default_cert_closed_prefer",
			params: map[string]string{"sslmode": "prefer", "sslkey": keyFile},
			home:   []string{certFile},
			sealed: ".postgresql/postgresql.crt",
			closed: true,
			logged: []string{homeCert + noAccess},
			starts: withoutTLS,
		},
		{
			name:   "key_default_folder_closed",
			params: map[string]string{"sslkey": keyFile},
			home:   []string{certFile},
			sealed: ".postgresql",
			closed: true,
			err:    homeCert + noAccess,
		},
		{
			name:   "key_default_folder_closed_prefer",
			params: map[string]string{"sslmode": "prefer", "sslkey": keyFile},
			home:   []string{certFile},
			sealed: ".postgresql",
			closed: true,
			logged: []string{homeCert + noAccess},
			starts: withoutTLS,
		},
		{
			name:   "key_socket",
			params: map[string]string{"sslcert": certFile, "sslkey": socketFile},
			err:    key + noRegular,
		},
		{
			name:   "key_socket_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": certFile, "sslkey": socketFile},
			logged: []string{key + noRegular},
			starts: withoutTLS,
		},
		{
			name:   "key_pipe",
			params: map[string]string{"sslcert": certFile, "sslkey": pipeFile},
			err:    key + waits,
		},
		{
			name:   "key_pipe_allow",
			params: map[string]string{"sslmode": "allow", "sslcert": certFile, "sslkey": pipeFile},
			err:    key + waits,
		},
		{
			name:   "key_pipe_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": certFile, "sslkey": pipeFile},
			err:    key + waits,
		},
		{
			// the driver does not come to open it, here and below
			name:   "key_pipe_without_cert",
			params: map[string]string{"sslkey": pipeFile},
			logged: []string{noCert},
			starts: withTLS,
		},
		{
			name:   "key_pipe_cert_missing",
			params: map[string]string{"sslcert": missingFile, "sslkey": pipeFile},
			logged: []string{cert + noFile},
			starts: withTLS,
		},
		{
			name:   "key_pipe_cert_folder_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": folderFile, "sslkey": pipeFile},
			logged: []string{cert + isFolder},
			starts: withoutTLS,
		},
		{
			name:   "key_pipe_mode_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": certFile, "sslkey": widePipeFile},
			logged: []string{key + noRegular},
			starts: withoutTLS,
		},
		{
			name:   "cert_socket",
			params: map[string]string{"sslcert": socketFile, "sslkey": keyFile},
			err:    cert + noRegular,
		},
		{
			name:   "cert_socket_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": socketFile, "sslkey": keyFile},
			logged: []string{cert + noRegular},
			starts: withoutTLS,
		},
		{
			name:   "cert_pipe",
			params: map[string]string{"sslcert": pipeFile, "sslkey": keyFile},
			err:    cert + waits,
		},
		{
			name:   "cert_pipe_allow",
			params: map[string]string{"sslmode": "allow", "sslcert": pipeFile, "sslkey": keyFile},
			err:    cert + waits,
		},
		{
			name:   "cert_pipe_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": pipeFile, "sslkey": keyFile},
			err:    cert + waits,
		},
		{
			// the driver looks at the key before it opens the certificate
			name:   "cert_pipe_key_mode_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": pipeFile, "sslkey": wideFile},
			logged: []string{keyMode},
			starts: withoutTLS,
		},
		{
			name:   "cert_pipe_key_missing",
			params: map[string]string{"sslcert": pipeFile, "sslkey": missingFile},
			err:    key + noFile,
		},
		{
			name:     "cert_device_prefer",
			params:   map[string]string{"sslmode": "prefer", "sslcert": "/dev/zero", "sslkey": keyFile},
			err:      cert + waits,
			noDriver: true,
		},
		{
			// it is empty at once
			name:   "cert_null_device_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": os.DevNull, "sslkey": keyFile},
			logged: []string{cert + noRegular},
			starts: withoutTLS,
		},
		{
			name:   "cert_null_device",
			params: map[string]string{"sslcert": os.DevNull, "sslkey": keyFile},
			err:    cert + noRegular,
		},
		{
			name:   "cert_null_device_key_not_named",
			params: map[string]string{"sslcert": os.DevNull},
			err:    homeKey + noFile,
		},
		{
			// the driver reads the two files before it parses one, here and below
			name:   "cert_null_device_key_pipe",
			params: map[string]string{"sslcert": os.DevNull, "sslkey": pipeFile},
			err:    key + waits,
		},
		{
			name:   "cert_null_device_key_pipe_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": os.DevNull, "sslkey": pipeFile},
			err:    key + waits,
		},
		{
			name:   "cert_null_device_key_pipe_allow",
			params: map[string]string{"sslmode": "allow", "sslcert": os.DevNull, "sslkey": pipeFile},
			err:    key + waits,
		},
		{
			name:   "cert_null_device_default_key_pipe_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": os.DevNull},
			pipes:  []string{keyFile},
			err:    homeKey + waits,
		},
		{
			name:   "cert_empty_key_pipe_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": emptyFile, "sslkey": pipeFile},
			err:    key + waits,
		},
		{
			name:   "cert_no_pem_key_pipe_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": passFile, "sslkey": pipeFile},
			err:    key + waits,
		},
		{
			name:   "cert_null_device_key_socket_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": os.DevNull, "sslkey": socketFile},
			logged: []string{key + noRegular},
			starts: withoutTLS,
		},
		{
			// the driver does not come to the key, here and below
			name:   "cert_socket_key_pipe_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": socketFile, "sslkey": pipeFile},
			logged: []string{cert + noRegular},
			starts: withoutTLS,
		},
		{
			name:   "cert_folder_key_pipe_allow",
			params: map[string]string{"sslmode": "allow", "sslcert": folderFile, "sslkey": pipeFile},
			logged: []string{cert + isFolder},
			starts: withoutTLS,
		},
		{
			name:   "cert_closed_key_pipe_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": closedFile, "sslkey": pipeFile},
			closed: true,
			logged: []string{cert + noAccess},
			starts: withoutTLS,
		},
		{
			// nothing is named, and the driver opens it
			name:  "default_cert_pipe",
			home:  []string{keyFile},
			pipes: []string{certFile},
			err:   homeCert + waits,
		},
		{
			name:   "default_pipe_named_key_prefer",
			params: map[string]string{"sslmode": "prefer", "sslkey": keyFile},
			pipes:  []string{certFile},
			err:    homeCert + waits,
		},
		{
			name:  "default_key_pipe",
			home:  []string{certFile},
			pipes: []string{keyFile},
			err:   homeKey + waits,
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
		{
			name:   "root_socket",
			params: map[string]string{"sslrootcert": socketFile},
			err:    root + noRegular,
		},
		{
			name:   "root_pipe",
			params: map[string]string{"sslrootcert": pipeFile},
			err:    root + waits,
		},
		{
			name:   "root_pipe_prefer",
			params: map[string]string{"sslmode": "prefer", "sslrootcert": pipeFile},
			err:    root + waits,
		},
		{
			// the driver does not look for its default root file when the sslmode
			// is not set
			name:   "default_root_pipe",
			pipes:  []string{rootFile},
			starts: withTLS,
		},
		{
			name:   "default_root_pipe_require",
			params: map[string]string{"sslmode": "require"},
			pipes:  []string{rootFile},
			err:    homeRoot + waits,
		},
		{
			name:  "default_root_pipe_mode_of_the_environment",
			env:   map[string]string{"PGSSLMODE": "require"},
			pipes: []string{rootFile},
			err:   homeRoot + waits,
		},
		{
			name:   "default_root_pipe_verify_ca",
			params: map[string]string{"sslmode": "verify-ca"},
			pipes:  []string{rootFile},
			err:    homeRoot + waits,
		},
		{
			name:   "default_root_pipe_verify_full",
			params: map[string]string{"sslmode": "verify-full"},
			pipes:  []string{rootFile},
			err:    homeRoot + waits,
		},
		{
			name:   "default_root_pipe_prefer",
			params: map[string]string{"sslmode": "prefer"},
			pipes:  []string{rootFile},
			err:    homeRoot + waits,
		},
		{
			// when it tries again with TLS
			name:   "default_root_pipe_allow",
			params: map[string]string{"sslmode": "allow"},
			pipes:  []string{rootFile},
			err:    homeRoot + waits,
		},
		{
			name:   "default_root_pipe_with_a_pair",
			params: map[string]string{"sslmode": "require", "sslcert": certFile, "sslkey": keyFile},
			pipes:  []string{rootFile},
			err:    homeRoot + waits,
		},
		{
			name:   "default_root_pipe_cert_missing",
			params: map[string]string{"sslmode": "require", "sslcert": missingFile},
			pipes:  []string{rootFile},
			err:    homeRoot + waits,
		},
		{
			name:   "default_root_pipe_root_named",
			params: map[string]string{"sslmode": "require", "sslrootcert": rootFile},
			pipes:  []string{rootFile},
			starts: withTLS,
		},
		{
			// the driver does not come to it after a certificate or a key that it
			// does not take, here and below
			name:   "default_root_pipe_key_missing",
			params: map[string]string{"sslmode": "require", "sslcert": certFile, "sslkey": missingFile},
			pipes:  []string{rootFile},
			err:    key + noFile,
		},
		{
			name:   "default_root_pipe_key_mode_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": certFile, "sslkey": wideFile},
			pipes:  []string{rootFile},
			logged: []string{keyMode},
			starts: withoutTLS,
		},
		{
			name:   "default_root_pipe_key_mode_allow",
			params: map[string]string{"sslmode": "allow", "sslcert": certFile, "sslkey": wideFile},
			pipes:  []string{rootFile},
			logged: []string{keyMode},
			starts: withoutTLS,
		},
		{
			name:   "default_root_pipe_cert_null_device_prefer",
			params: map[string]string{"sslmode": "prefer", "sslcert": os.DevNull, "sslkey": keyFile},
			pipes:  []string{rootFile},
			logged: []string{cert + noRegular},
			starts: withoutTLS,
		},
		{
			// nothing is named, so nothing is logged
			name:   "default_root_pipe_default_key_missing_prefer",
			params: map[string]string{"sslmode": "prefer"},
			home:   []string{certFile},
			pipes:  []string{rootFile},
			starts: withoutTLS,
		},
		{
			name:   "root_link_to_a_pipe",
			params: map[string]string{"sslrootcert": linkToPipeFile},
			err:    root + waits,
		},
		{
			name:   "root_device",
			params: map[string]string{"sslrootcert": os.DevNull},
			err:    root + noRegular,
		},
		{
			// it names no file
			name:   "root_system",
			params: map[string]string{"sslmode": "verify-full", "sslrootcert": systemRoots},
			starts: withTLS,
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
			name:      "passfile_socket",
			params:    map[string]string{"passfile": socketFile},
			anonymous: true,
			logged:    []string{pass + noRegular},
			starts:    withTLS,
		},
		{
			name:      "passfile_pipe",
			params:    map[string]string{"passfile": pipeFile},
			anonymous: true,
			err:       pass + waits,
		},
		{
			name:      "passfile_pipe_disable",
			params:    map[string]string{"sslmode": "disable", "passfile": pipeFile},
			anonymous: true,
			err:       pass + waits,
		},
		{
			// nothing is logged for a start that is refused
			name:      "passfile_pipe_and_cert_missing",
			params:    map[string]string{"sslcert": missingFile, "passfile": pipeFile},
			anonymous: true,
			err:       pass + waits,
		},
		{
			// the driver does not open it, here and below
			name:      "passfile_pipe_mode",
			params:    map[string]string{"passfile": widePipeFile},
			anonymous: true,
			logged:    []string{pass + noRegular},
			starts:    withTLS,
		},
		{
			name:   "passfile_pipe_with_a_password",
			params: map[string]string{"passfile": pipeFile},
			starts: withTLS,
		},
		{
			name:      "default_passfile_pipe",
			pipes:     []string{passFile},
			anonymous: true,
			err:       homePass + waits,
		},
		{
			name:   "default_passfile_pipe_with_a_password",
			pipes:  []string{passFile},
			starts: withTLS,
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
			// and does not take the name for one, whatever it is
			name:   "passfile_content_with_a_password",
			params: map[string]string{"passfile": "one\ntwo"},
			starts: withTLS,
		},
		{
			name:      "passfile_content_with_a_password_of_the_environment",
			env:       map[string]string{"PGPASSWORD": password, "PGPASSFILE": "one\ntwo"},
			anonymous: true,
			starts:    withTLS,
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
			name:     "inline",
			params:   map[string]string{"sslinline": "true", "sslcert": missingFile, "sslkey": missingFile, "sslrootcert": missingFile},
			noDriver: true,
		},
		{
			name:   "unix_socket",
			params: map[string]string{"sslmode": "verify-full", "sslcert": missingFile, "sslkey": missingFile, "sslrootcert": missingFile},
			env:    map[string]string{"PGHOST": "/run/postgresql"},
			starts: withoutTLS,
		},
		{
			name:   "unix_socket_pipes",
			params: map[string]string{"sslcert": pipeFile, "sslkey": pipeFile, "sslrootcert": pipeFile},
			env:    map[string]string{"PGHOST": "/run/postgresql"},
			starts: withoutTLS,
		},
		{
			name:   "disable_pipes",
			params: map[string]string{"sslmode": "disable", "sslcert": pipeFile, "sslkey": pipeFile, "sslrootcert": pipeFile},
			starts: withoutTLS,
		},
		{
			name:   "disable_default_pipes",
			params: map[string]string{"sslmode": "disable"},
			home:   []string{keyFile},
			pipes:  []string{certFile, rootFile},
			starts: withoutTLS,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.closed && os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			value := func(name, value string) string {
				switch name {
				case "sslmode", "sslinline", "PGSSLMODE", "PGHOST", "PGPASSWORD":
					return value
				}
				if value == systemRoots || filepath.IsAbs(value) {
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
			for _, name := range tc.pipes {
				require.NoError(t, os.MkdirAll(filepath.Dir(homeFiles[name]), 0o700))
				require.NoError(t, syscall.Mkfifo(homeFiles[name], 0o600))
				t.Cleanup(func() { _ = os.Remove(homeFiles[name]) })
			}
			if tc.sealed != "" {
				sealed := filepath.Join(home, tc.sealed)
				require.NoError(t, os.Chmod(sealed, 0))
				t.Cleanup(func() { _ = os.Chmod(sealed, 0o700) })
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
				assert.NotContains(t, text, dir, "the check gives no value of a parameter")
				assert.NotContains(t, text, home, "the home")
			}

			if tc.noDriver {
				return
			}
			pipes := []string{filepath.Join(dir, pipeFile), filepath.Join(dir, widePipeFile)}
			for _, name := range tc.pipes {
				pipes = append(pipes, homeFiles[name])
			}
			starts, opened := driverStarts(t, address.String(), pipes...)
			refused := strings.HasSuffix(tc.err, waits)
			assert.Equal(t, refused, opened, "a pipe is refused when the driver opens it")
			if !strings.HasPrefix(tc.err, root) && !refused {
				// it starts nothing when it refuses a file
				assert.Equal(t, tc.starts, starts, "what the driver does")
			}
		})
	}
}

// TestCheckTLSFiles_NoFolder covers a user without a home, for whom the
// driver has no folder of default files: it goes on without the pair when only
// the key is named, and it refuses the certificate when only that is named. The
// system of the tests has an entry for the user, so the folder is given here.
func TestCheckTLSFiles_NoFolder(t *testing.T) {
	const (
		noCert = "sql.data_source: sslkey: there is no certificate for the key: sslcert is not set, and no default folder of the driver is known"
		noKey  = "sql.data_source: sslcert: there is no key for the certificate: sslkey is not set, and no default folder of the driver is known"
	)
	dir := connectionFiles(t)
	cert, key := filepath.Join(dir, certFile), filepath.Join(dir, keyFile)
	for _, tc := range []struct {
		name   string
		params pq.Config
		// notUsed is what is logged
		notUsed string
		err     string
	}{
		{
			name:   "nothing_named",
			params: pq.Config{SSLMode: pq.SSLModeRequire},
		},
		{
			name:    "key",
			params:  pq.Config{SSLMode: pq.SSLModeRequire, SSLKey: key},
			notUsed: noCert,
		},
		{
			name:   "cert",
			params: pq.Config{SSLCert: cert},
			err:    noKey,
		},
		{
			name:   "cert_verify_full",
			params: pq.Config{SSLMode: pq.SSLModeVerifyFull, SSLCert: cert},
			err:    noKey,
		},
		{
			name:    "cert_prefer",
			params:  pq.Config{SSLMode: pq.SSLModePrefer, SSLCert: cert},
			notUsed: noKey,
		},
		{
			name:    "cert_allow",
			params:  pq.Config{SSLMode: pq.SSLModeAllow, SSLCert: cert},
			notUsed: noKey,
		},
		{
			name:   "both",
			params: pq.Config{SSLCert: cert, SSLKey: key},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notUsed, err := checkTLSFiles(&tc.params, "")
			if tc.notUsed == "" {
				require.NoError(t, notUsed)
			} else {
				require.EqualError(t, notUsed, tc.notUsed)
			}
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tc.err)
			}
		})
	}
}

// TestCloseFile covers a file that cannot be closed: its error has the parameter
// and not the path, which the one of the system has
func TestCloseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), certFile)
	f, err := os.Create(path)
	require.NoError(t, err)
	setting := dataSourceFile(paramCert, path)
	require.NoError(t, closeFile(setting, f))
	require.ErrorContains(t, f.Close(), path)
	require.EqualError(t, closeFile(setting, f), "sql.data_source: sslcert: unable to read file: file already closed")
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
			starts, _ := driverStarts(t, withParams(t, "postgres://trustyca:"+password+"@localhost/db", map[string]string{
				"sslcert": filepath.Join(dir, certFile),
				"sslkey":  path,
			}))
			assert.Equal(t, starts == "", isKeyModeRefused(info), "the key; the driver: %q", starts)

			path = filepath.Join(dir, fmt.Sprintf("pass%o", mode))
			writeMode(t, path, []byte("*:*:*:*:"+password+"\n"), mode)
			info, err = os.Stat(path)
			require.NoError(t, err)
			sent := sentPassword(t, withParams(t, "postgres://trustyca@localhost/db", map[string]string{
				"sslmode":  "disable",
				"passfile": path,
			}))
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
	// the driver uses no file: the check has nothing to refuse
	_, err = checkSQL(&config.Configuration{
		SQL: config.SQL{
			DataSource: withParams(t, loaded.SQL.DataSource, map[string]string{
				"sslmode":     "disable",
				"sslrootcert": noFile,
			}),
		},
	})
	require.NoError(t, err)
	assert.Empty(t, logged())
}

// TestProvideDb_FileNotUsed covers the open of the configured DB with a file
// that is named and that the driver goes on without: the check logs it once per
// open, before the server answers, and the DB is opened when the server does not
// need the file. For the mode of a file of the passwords the driver writes a line
// of its own to stderr at each connection, which is not looked at here.
func TestProvideDb_FileNotUsed(t *testing.T) {
	const cause = ": unable to read file: no such file or directory"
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
		// err is the code of the server
		err    pqerror.Code
		logged []string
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
			err:     pqerror.InvalidPassword,
			logged:  []string{"sql.data_source: passfile" + cause},
		},
		{
			name:    "passfile_mode_of_the_environment",
			address: anonymous.String(),
			env:     map[string]string{"PGPASSFILE": wide},
			err:     pqerror.InvalidPassword,
			logged:  []string{"sql.data_source: passfile: the mode of the file is refused: 0600 is expected, and the group can read or write the file, others have a right to it, or its owner can execute it"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			err := openDB(t, tc.address, tc.params)
			lines := logged()
			if tc.err != "" {
				var answer *pq.Error
				require.ErrorAs(t, err, &answer)
				assert.Equal(t, tc.err, answer.Code)
			} else {
				require.NoError(t, err)
			}
			assertNotUsed(t, lines, tc.logged)
		})
	}
}

// openDB opens and closes the DB of an address, with its parameters replaced
// (withParams), and returns the error of the open
func openDB(t *testing.T, dataSource string, params map[string]string) error {
	t.Helper()
	d, _, _, _, _, err := provideDb(&config.Configuration{
		SQL: config.SQL{DataSource: withParams(t, dataSource, params)},
	}, nil)
	if err != nil {
		return err
	}
	require.NoError(t, d.Close())
	return nil
}

// TestReadTokenConfig_NoRegularFile covers a token configuration file and a file
// of a PIN that are no regular files: both settings refuse them in a dry run and
// in a start, without a wait for a writer and without an end of the memory, and
// the error of the PIN does not name its file
func TestReadTokenConfig_NoRegularFile(t *testing.T) {
	const (
		waits = "the file is a pipe or a device"
		null  = "the file is not a regular file"
	)
	dir := t.TempDir()
	pipe := filepath.Join(dir, "s3cret")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	pinned := filepath.Join(dir, "token.yaml")
	for name, exp := range map[string]string{
		pipe:        waits,
		"/dev/zero": waits,
		os.DevNull:  null,
	} {
		require.NoError(t, os.WriteFile(pinned, []byte("pin: file:"+name+"\n"), 0o600))
		for location, text := range map[string]string{
			name:   ": " + exp,
			pinned: ": " + pinned + ": the file of its pin: " + exp,
		} {
			for setting, cfg := range map[string]*config.Configuration{
				"crypto_provider.default": {
					CryptoProv: config.CryptoProv{Default: location},
				},
				"ca.key_providers: unable to load first: ca.key_providers[0].config": {
					CA: config.CA{KeyProviders: []config.KeyProvider{{Name: "first", Config: location}}},
				},
			} {
				for run, err := range map[string]error{
					"dry run": dryRunChecks(t, cfg),
					"start":   construct(t, cfg),
				} {
					require.EqualError(t, err, setting+text, run)
					assert.NotContains(t, fmt.Sprintf("%+v", err), name, run)
				}
			}
		}
	}
}

// TestLoadTokenProvider_NoRegularFile covers the file of the token provider, and
// a file that a value of it names, that are no regular files: a dry run and a
// start refuse them, without a wait for a writer and without an end of the
// memory, with and without a crypto provider of the service. The error has the
// setting, and not the name of the file that is not read.
func TestLoadTokenProvider_NoRegularFile(t *testing.T) {
	const (
		waits = "auth.jwt_provider: the file is a pipe or a device"
		// of a file that a value names
		unresolved = ": cannot be loaded: its content is not valid, or a variable, a file or a secret that a value of it names cannot be read"
	)
	dir := t.TempDir()
	pipe := filepath.Join(dir, "s3cret")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	seed := filepath.Join(dir, "seed.yaml")
	key := filepath.Join(dir, "key.yaml")
	for name, exp := range map[string]string{
		pipe:        waits,
		"/dev/zero": waits,
		os.DevNull:  "auth.jwt_provider: the file is not a regular file",
	} {
		require.NoError(t, os.WriteFile(seed, []byte("issuer: trustyca\nkid: \"1\"\nkeys:\n  - id: \"1\"\n    seed: file://"+name+"\n"), 0o600))
		require.NoError(t, os.WriteFile(key, []byte("issuer: trustyca\nprivate_key: file://"+name+"\n"), 0o600))
		for file, text := range map[string]string{
			name: exp,
			seed: "auth.jwt_provider: " + seed + unresolved,
			key:  "auth.jwt_provider: " + key + unresolved,
		} {
			for _, provider := range []string{"", inmemcrypto.ProviderName} {
				cfg := &config.Configuration{
					Auth:       config.Auth{JWT: file},
					CryptoProv: config.CryptoProv{Default: provider},
				}
				for run, err := range map[string]error{
					"dry run": dryRunChecks(t, cfg),
					"start":   construct(t, cfg),
				} {
					require.EqualError(t, err, text, "%s with the crypto provider %q", run, provider)
					assert.NotContains(t, fmt.Sprintf("%+v", err), name, run)
				}
			}
		}
	}
}

// TestFindPin_NoAccess covers a name of the file of a PIN that is in the working
// directory, in a folder that cannot be searched: it is the one that is taken,
// and refused, as xpki does, and not the one of the same name beside the token
// configuration
func TestFindPin_NoAccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can search every folder")
	}
	dir, cwd := t.TempDir(), t.TempDir()
	t.Chdir(cwd)
	for _, folder := range []string{dir, cwd} {
		require.NoError(t, os.Mkdir(filepath.Join(folder, "closed"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(folder, "closed", "pin"), []byte("1234"), 0o600))
	}
	closed := filepath.Join(cwd, "closed")
	require.NoError(t, os.Chmod(closed, 0))
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	file := filepath.Join(dir, "token.yaml")
	require.NoError(t, os.WriteFile(file, []byte("pin: file:closed/pin\n"), 0o600))
	_, err := readTokenConfig(settingCryptoDefault, file)
	assert.EqualError(t, err, "crypto_provider.default: "+file+": the file of its pin: unable to read file: permission denied")
	_, ok := requireTokenConfig(t, file)
	assert.False(t, ok)
}
