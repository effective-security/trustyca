//go:build !windows

package appcontainer

import (
	"bufio"
	"cmp"
	stderrors "errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The files that PGSERVICEFILE and the default file of a service are in
// TestCheckSQL_Service
const (
	services   = "services"
	missing    = "missing"
	aLink      = "link"
	aPipe      = "pipe"
	aPipeLink  = "pipe_link"
	aFolder    = "folder"
	aSocket    = "socket"
	underAFile = "services/file"
)

// opensDB returns the error of provideDb, which the start and the dry run call.
// The test fails when it does not end, as with a file that waits.
func opensDB(t *testing.T, address string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, _, _, _, _, err := provideDb(&config.Configuration{
			SQL: config.SQL{DataSource: address},
		}, nil)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(driverLimit):
		require.FailNow(t, "the check of the DB waits for a file")
		return nil
	}
}

// serviceFiles makes the files of a service in a new folder, each with a name that
// starts with the prefix
func serviceFiles(t *testing.T, dir, prefix, content string, mode fs.FileMode) {
	t.Helper()
	require.NoError(t, os.Mkdir(dir, 0o700))
	path := func(name string) string {
		return filepath.Join(dir, prefix+name)
	}
	writeMode(t, path(services), []byte(content), mode)
	require.NoError(t, os.Symlink(path(services), path(aLink)))
	require.NoError(t, syscall.Mkfifo(path(aPipe), 0o600))
	require.NoError(t, os.Symlink(path(aPipe), path(aPipeLink)))
	require.NoError(t, os.Mkdir(path(aFolder), 0o700))
	require.NoError(t, os.Symlink(listenSocket(t), path(aSocket)))
}

// maxSocketPath is less than any platform allows for the path of a socket: macOS
// allows 103 bytes, and its folder for temporary files has about 50
const maxSocketPath = 100

// listenSocket returns a socket in a folder of its own: the ones of the tests have
// a path that is too long for it on macOS
func listenSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "s")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	// as long as it is under the longest folder, of macOS
	const longest = len("/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T/")
	require.Less(t, longest+len(path)-len(filepath.Clean(os.TempDir())+"/"), maxSocketPath)
	require.Less(t, len(path), maxSocketPath)
	listener, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	return path
}

// TestCheckSQL_Service covers the service of the connection to the DB: how it and
// its file are found, and what is refused before the driver reads the file. No
// error and no line of the log has the name of the service, the path of the file,
// a value of the file or a credential. The driver is asked for the same address,
// but for the files that it would wait for.
func TestCheckSQL_Service(t *testing.T) {
	const (
		plain   = "postgres://trustyca:{password}@localhost:1/db"
		byParam = plain + "?service={service}"
		section = "# {token}\n[other]\nhost=other\n\n[{service}]\nhost={host}\npassword={token}\n"
		other   = "[other]\nhost={host}\npassword={token}\n"
		rowHost = "{host}"

		refused   = "sql.data_source: the driver of the DB does not accept a parameter of the address, or a PG variable of the environment"
		fromParam = "sql.data_source: the service named by the parameter service of the address"
		fromEnv   = "sql.data_source: the service named by PGSERVICE"
		inFile    = ": the file named by PGSERVICEFILE"
		inHome    = ": the file .pg_service.conf of the home folder of the user"
		noFile    = ": unable to read file: no such file or directory"
		noSection = ": the file has no section with the name of the service"
		noRegular = ": the file is not a regular file"
		waits     = ": the file is a pipe or a device: the open of the DB can wait for it without end"
		tooLong   = ": the file is longer than 1048576 bytes, which is the most that is read of the file of a service"

		driverNoFile    = "service file"
		driverNoSection = "definition of service"
		driverOther     = "pq: "
	)
	byEnv := map[string]string{"PGSERVICE": "{service}"}
	home := isolateDriver(t)
	homeServices := filepath.Join(home, ".pg_service.conf")
	base := t.TempDir()
	logged := captureLog(t)

	for i, tc := range []struct {
		name string
		// address is plain by default. The address, the variables, the content of
		// the file and the host have the values of the row between braces.
		address string
		env     map[string]string
		// file is the file of PGSERVICEFILE, when it is set
		file string
		// home is the file that ~/.pg_service.conf is a link to
		home string
		// content is the one of the file services
		content string
		// closed is set for a file that cannot be read, which root can
		closed bool
		err    string
		// driver is a part of the error of the driver, when it has one
		driver string
		// waits is set for a file that the driver would wait for: it is not asked
		waits bool
		// host is the one that the driver takes, without an error
		host string
	}{
		{
			name: "no_service",
			host: "localhost",
		},
		{
			// the file is not opened then, here and below
			name: "no_service_pipe",
			file: aPipe,
			home: aPipe,
			host: "localhost",
		},
		{
			name: "no_service_empty_variable",
			env:  map[string]string{"PGSERVICE": ""},
			file: aPipe,
			host: "localhost",
		},
		{
			name:    "no_service_empty_parameter",
			address: plain + "?service=",
			file:    aPipe,
			host:    "localhost",
		},
		{
			name:    "no_service_other_names",
			address: plain + "?Service={service}&servicefile={service}",
			file:    aPipe,
			host:    "localhost",
		},
		{
			// it has no scheme, and is refused before the file is opened
			name:    "keywords",
			address: "host=localhost password={password} service={service}",
			file:    aPipe,
			err:     "sql.data_source cannot be parsed as the address of a DB",
			waits:   true,
		},
		{
			// the driver does not come to the file
			name:    "address_not_taken",
			address: plain + "?service={service}&" + url.QueryEscape("one two") + "={token}",
			file:    aPipe,
			err:     refused,
			driver:  "connection info string",
		},

		// where the service and its file are found
		{
			name:    "address_and_file",
			address: byParam,
			file:    services,
			content: section,
			host:    rowHost,
		},
		{
			name:    "variable_and_file",
			env:     byEnv,
			file:    services,
			content: section,
			host:    rowHost,
		},
		{
			name:    "address_and_home",
			address: byParam,
			home:    services,
			content: section,
			host:    rowHost,
		},
		{
			name:    "variable_and_home",
			env:     byEnv,
			home:    services,
			content: section,
			host:    rowHost,
		},
		{
			name:    "address_before_the_variable",
			address: byParam,
			env:     map[string]string{"PGSERVICE": "other"},
			file:    services,
			content: section,
			host:    rowHost,
		},
		{
			name:    "variable_after_an_empty_parameter",
			address: plain + "?service=",
			env:     byEnv,
			file:    services,
			content: section,
			host:    rowHost,
		},
		{
			name:    "first_of_two_parameters",
			address: plain + "?service={service}&service=other",
			file:    services,
			content: section,
			host:    rowHost,
		},
		{
			name:    "parameter_with_spaces",
			address: plain + "? service ={service}",
			file:    services,
			content: section,
			host:    rowHost,
		},
		{
			// the driver takes it for two parameters
			name:    "parameter_of_two",
			address: plain + "?" + url.QueryEscape("role=one service") + "={service}",
			file:    services,
			content: section,
			host:    rowHost,
		},
		{
			name:    "file_before_the_home",
			address: byParam,
			file:    services,
			home:    aPipe,
			content: section,
			host:    rowHost,
		},
		{
			name:    "link",
			address: byParam,
			file:    aLink,
			content: section,
			host:    rowHost,
		},
		{
			// it is not one of the driver
			name:    "system_folder",
			address: byParam,
			env:     map[string]string{"PGSYSCONFDIR": "/etc"},
			err:     fromParam + inHome + noFile,
			driver:  driverNoFile,
		},

		// what is refused
		{
			name:    "missing",
			address: byParam,
			file:    missing,
			home:    services,
			content: section,
			err:     fromParam + inFile + noFile,
			driver:  driverNoFile,
		},
		{
			name:   "missing_of_the_variable",
			env:    byEnv,
			file:   missing,
			err:    fromEnv + inFile + noFile,
			driver: driverNoFile,
		},
		{
			name:   "missing_home",
			env:    byEnv,
			err:    fromEnv + inHome + noFile,
			driver: driverNoFile,
		},
		{
			name:    "empty_name_of_the_file",
			env:     map[string]string{"PGSERVICE": "{service}", "PGSERVICEFILE": ""},
			home:    services,
			content: section,
			err:     "sql.data_source: the service named by PGSERVICE has no file: PGSERVICEFILE is empty",
			driver:  driverNoFile,
		},
		{
			name:    "no_section",
			address: byParam,
			file:    services,
			content: other,
			err:     fromParam + inFile + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "no_section_of_the_variable",
			env:     byEnv,
			home:    services,
			content: other,
			err:     fromEnv + inHome + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "no_section_empty_file",
			address: byParam,
			file:    services,
			err:     fromParam + inFile + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "closed",
			address: byParam,
			file:    services,
			content: section,
			closed:  true,
			err:     fromParam + inFile + ": unable to read file: permission denied",
			driver:  driverOther,
		},
		{
			name:    "folder",
			address: byParam,
			file:    aFolder,
			err:     fromParam + inFile + ": unable to read file: is a directory",
			driver:  driverOther,
		},
		{
			name:    "under_a_file",
			address: byParam,
			file:    underAFile,
			err:     fromParam + inFile + ": unable to read file: not a directory",
			driver:  driverNoFile,
		},
		{
			name:    "socket",
			address: byParam,
			file:    aSocket,
			err:     fromParam + inFile + noRegular,
			driver:  driverOther,
		},
		{
			name:    "null_device",
			address: byParam,
			file:    os.DevNull,
			err:     fromParam + inFile + noRegular,
			driver:  driverNoSection,
		},
		{
			name:    "long_line",
			address: byParam,
			file:    services,
			content: "# " + strings.Repeat("{token}", bufio.MaxScanTokenSize) + "\n" + section,
			err:     fromParam + inFile + ": the file has a line that is longer than the driver of the DB reads",
			driver:  driverOther,
		},
		{
			name:    "pipe",
			address: byParam,
			file:    aPipe,
			err:     fromParam + inFile + waits,
			waits:   true,
		},
		{
			name:  "pipe_of_the_variable",
			env:   byEnv,
			file:  aPipe,
			err:   fromEnv + inFile + waits,
			waits: true,
		},
		{
			name:    "pipe_link",
			address: byParam,
			file:    aPipeLink,
			err:     fromParam + inFile + waits,
			waits:   true,
		},
		{
			name:    "pipe_home",
			address: byParam,
			home:    aPipe,
			err:     fromParam + inHome + waits,
			waits:   true,
		},
		{
			name:    "pipe_parameter_with_spaces",
			address: plain + "? service ={service}",
			file:    aPipe,
			err:     fromParam + inFile + waits,
			waits:   true,
		},
		{
			name:    "pipe_parameter_of_two",
			address: plain + "?" + url.QueryEscape("role=one service") + "={service}",
			file:    aPipe,
			err:     fromParam + inFile + waits,
			waits:   true,
		},
		{
			name:    "device",
			address: byParam,
			file:    "/dev/zero",
			err:     fromParam + inFile + waits,
			waits:   true,
		},

		// what the section holds is left to the driver
		{
			name:    "section_without_a_value",
			address: byParam,
			file:    services,
			content: section + "{token}\n",
			err:     refused,
			driver:  driverOther,
		},
		{
			name:    "section_with_an_unknown_setting",
			address: byParam,
			file:    services,
			content: section + "{token}={token}\n",
			err:     refused,
			driver:  driverOther,
		},
		{
			name:    "section_after_the_limit",
			address: byParam,
			file:    services,
			content: strings.Repeat("\n", 1<<20) + section,
			err:     fromParam + inFile + tooLong,
		},
		{
			name:    "no_section_after_the_limit",
			address: byParam,
			file:    services,
			content: strings.Repeat("\n", 1<<20) + other,
			err:     fromParam + inFile + tooLong,
			driver:  driverNoSection,
		},
		{
			// the driver would read it to the end of the section
			name:    "section_before_the_limit_of_a_long_file",
			address: byParam,
			file:    services,
			content: section + strings.Repeat("\n", 1<<20),
			err:     fromParam + inFile + tooLong,
		},

		// a value in a wrong place
		{
			name:    "content_for_the_file",
			address: byParam,
			env:     map[string]string{"PGSERVICEFILE": section},
			err:     fromParam + inFile + ": a path is expected, not the content of a file: the value has a line break or another control character",
			driver:  driverOther,
		},
		{
			name:    "address_for_the_file",
			address: byParam,
			env:     map[string]string{"PGSERVICEFILE": "postgres://user:{token}@{host}/db"},
			err:     fromParam + inFile + noFile,
			driver:  driverNoFile,
		},
		{
			name:    "address_for_the_service",
			env:     map[string]string{"PGSERVICE": "postgres://{service}:{token}@{host}/db"},
			file:    services,
			content: section,
			err:     fromEnv + inFile + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "password_for_the_service",
			env:     map[string]string{"PGSERVICE": "{env}", "PGPASSWORD": "{env}"},
			file:    services,
			content: section,
			err:     fromEnv + inFile + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "question_mark_in_the_password",
			address: "postgres://user:1?service={password}@localhost/db",
			file:    services,
			content: section,
			err:     fromParam + inFile + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "question_mark_and_ampersand_in_the_password",
			address: "postgres://user:1?service={password}&other={token}@localhost/db",
			file:    services,
			content: section,
			err:     fromParam + inFile + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "hash_in_the_password",
			address: "postgres://user:1?service={password}#{token}@localhost/db",
			file:    services,
			content: section,
			err:     fromParam + inFile + noSection,
			driver:  driverNoSection,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.closed && os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			// the values are of the row alone, so that they are found exactly
			values := map[string]string{
				"service":  fmt.Sprintf("s3rvice-%d-end", i),
				"password": fmt.Sprintf("addr3ss-%d-end", i),
				"env":      fmt.Sprintf("v4riable-%d-end", i),
				"token":    fmt.Sprintf("t0ken-%d-end", i),
				"host":     fmt.Sprintf("h0st-%d-end", i),
			}
			var pairs, hidden []string
			for name, value := range values {
				pairs = append(pairs, "{"+name+"}", value)
				hidden = append(hidden, value)
			}
			fill := strings.NewReplacer(pairs...).Replace

			mode := fs.FileMode(0o600)
			if tc.closed {
				mode = 0
			}
			dir := filepath.Join(base, fmt.Sprintf("f0lder-%d-end", i))
			prefix := fmt.Sprintf("f1le-%d-", i)
			serviceFiles(t, dir, prefix, fill(tc.content), mode)
			hidden = append(hidden, base, home, filepath.Base(dir), prefix, os.DevNull, "/dev/zero")
			path := func(name string) string {
				if filepath.IsAbs(name) {
					return name
				}
				return filepath.Join(dir, prefix+name)
			}

			address := fill(cmp.Or(tc.address, plain))
			for name, value := range tc.env {
				value = fill(value)
				t.Setenv(name, value)
				if value != "" && name != "PGSYSCONFDIR" {
					hidden = append(hidden, value)
				}
			}
			if tc.file != "" {
				t.Setenv("PGSERVICEFILE", path(tc.file))
			}
			if tc.home != "" {
				require.NoError(t, os.Symlink(path(tc.home), homeServices))
				t.Cleanup(func() { _ = os.Remove(homeServices) })
			}

			var err error
			if tc.err != "" {
				err = opensDB(t, address)
				require.EqualError(t, err, tc.err)
			} else {
				var source *dataSource
				source, err = checkSQL(&config.Configuration{
					SQL: config.SQL{DataSource: address},
				})
				require.NoError(t, err)
				if tc.host == rowHost {
					assert.Contains(t, source.credentials, values["token"], "the password of the section")
				}
			}
			lines := logged()
			assert.Empty(t, lines)
			for _, text := range append(lines, fmt.Sprint(err), fmt.Sprintf("%+v", err)) {
				for _, value := range hidden {
					assert.NotContains(t, text, value)
				}
			}
			if tc.waits {
				return
			}

			params, err := pq.NewConfig(address)
			if tc.driver != "" {
				require.ErrorContains(t, err, tc.driver)
			}
			if tc.err == "" {
				require.NoError(t, err)
				assert.Equal(t, fill(tc.host), params.Host)
			}
		})
	}
}

// driverService returns the name of the service that the driver takes from an
// address and the environment, for a file of services that is empty: its error has
// the name. asked is false when it does not come to the file.
func driverService(address string) (name string, asked bool) {
	_, err := pq.NewConfig(address)
	if err == nil {
		return "", true
	}
	quoted, found := strings.CutPrefix(err.Error(), "pq: definition of service ")
	if !found {
		return "", false
	}
	name, err = strconv.Unquote(strings.TrimSuffix(quoted, " not found"))
	return name, err == nil
}

// TestServiceOf compares the service that is taken from an address and from the
// environment with the one that the driver takes
func TestServiceOf(t *testing.T) {
	isolateDriver(t)
	path := filepath.Join(t.TempDir(), services)
	writeMode(t, path, nil, 0o600)
	t.Setenv("PGSERVICEFILE", path)
	compare := func(t *testing.T, address string) string {
		t.Helper()
		u, err := url.Parse(address)
		require.NoError(t, err)
		name, _ := serviceOf(u)
		driver, asked := driverService(address)
		if asked {
			assert.Equal(t, driver, name, "%q", address)
		}
		return name
	}

	const plain = "postgres://trustyca:one@localhost:1/db"
	for _, tc := range []struct {
		name    string
		address string
		service string
		// variable is the service of the address with PGSERVICE=variable
		variable string
	}{
		{name: "none", address: plain, variable: "variable"},
		{name: "no_parts", address: "postgres://", variable: "variable"},
		{name: "parameter", address: plain + "?service=one", service: "one", variable: "one"},
		{name: "empty", address: plain + "?service=", variable: "variable"},
		{name: "two", address: plain + "?service=one&service=two", service: "one", variable: "one"},
		{name: "first_of_two_empty", address: plain + "?service=&service=two", variable: "variable"},
		{name: "case", address: plain + "?SERVICE=one", variable: "variable"},
		{name: "marks", address: plain + "?service=" + url.QueryEscape(` a'b\c "d" `), service: ` a'b\c "d" `, variable: ` a'b\c "d" `},
		{name: "not_utf8", address: plain + "?service=%ff", service: "\xef\xbf\xbd", variable: "\xef\xbf\xbd"},
		{name: "space_before", address: plain + "? service=one", service: "one", variable: "one"},
		{name: "space_after", address: plain + "?service =one", service: "one", variable: "one"},
		{name: "space_of_two", address: plain + "?service=one& service=two&service =three", service: "one", variable: "one"},
		{name: "escaped_equals", address: plain + "?service%3Done", variable: "variable"},
		{name: "in_a_name", address: plain + "?role%3Done%20service=two", service: "two", variable: "two"},
		{name: "in_a_value", address: plain + "?options=-c%20service%3Dtwo&application_name=a%20service=b", variable: "variable"},
		{name: "emptied_by_a_name", address: plain + "?service%3D%27%27%20role=one", variable: ""},
		{name: "in_a_value_after_a_quote", address: plain + "?role%3D%27one=%20service%3Dtwo", service: "two'", variable: "two'"},
		{name: "not_parsed", address: plain + "?service=one&two%20three=four"},
		{name: "in_the_path", address: "postgres://localhost/db%20service=one", variable: "variable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.service, compare(t, tc.address))
			t.Setenv("PGSERVICE", "variable")
			assert.Equal(t, tc.variable, compare(t, tc.address))
		})
	}

	t.Run("random", func(t *testing.T) {
		t.Setenv("PGSERVICE", "variable")
		parts := []string{"service", "service", "role", "one", " ", "=", "'", "\\", "\t", "\"", "&", "host"}
		random := rand.New(rand.NewPCG(1, 2))
		text := func() string {
			var b strings.Builder
			for range random.IntN(6) {
				b.WriteString(parts[random.IntN(len(parts))])
			}
			return b.String()
		}
		named := 0
		for range 5000 {
			address := plain + "?"
			for range 1 + random.IntN(3) {
				address += url.QueryEscape(text()) + "=" + url.QueryEscape(text()) + "&"
			}
			if compare(t, address) != "variable" {
				named++
			}
		}
		assert.Greater(t, named, 500, "addresses that name a service or are not parsed")
	})
}

// failingFile is a file that cannot be closed
type failingFile struct {
	io.Reader
	path string
}

// Close implements io.Closer
func (f *failingFile) Close() error {
	return &fs.PathError{
		Op:   "close",
		Path: f.path,
		Err:  syscall.EIO,
	}
}

// TestReadServiceSection_Close covers the file of a service that cannot be closed:
// the error is told after a read that did not fail, without the path
func TestReadServiceSection_Close(t *testing.T) {
	file := config.PathSetting{
		Name: "sql.data_source: the service",
		Path: "/services/file",
	}
	for _, tc := range []struct {
		name    string
		content io.Reader
		err     string
	}{
		{name: "section", content: strings.NewReader("[one]\n"), err: ": unable to read file: input/output error"},
		{name: "no_section", content: strings.NewReader("[two]\n"), err: ": unable to read file: input/output error"},
		{
			name:    "read",
			content: iotest.ErrReader(&fs.PathError{Op: "read", Path: file.Path, Err: syscall.EISDIR}),
			err:     ": unable to read file: is a directory",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := readServiceSection(file, &failingFile{Reader: tc.content, path: file.Path}, "one")
			require.EqualError(t, err, file.Name+tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", err), file.Path)
		})
	}
}

// TestCheckSQL_ServiceValues covers what the section of a service gives: it is
// checked as a value of the address, and without the value in the error
func TestCheckSQL_ServiceValues(t *testing.T) {
	const token = "t0ken-s3cret"
	isolateDriver(t)
	file := filepath.Join(t.TempDir(), services)
	writeMode(t, file, []byte("[trustyca]\npassword="+token+"\nsslrootcert="+token+"\n"), 0o600)
	t.Setenv("PGSERVICEFILE", file)

	err := opensDB(t, "postgres://trustyca@localhost:1/db?service=trustyca")
	require.EqualError(t, err, "sql.data_source: sslrootcert: unable to read file: no such file or directory")
	assert.NotContains(t, fmt.Sprintf("%+v", err), token)
}

// TestCheckService_Limit covers the length of the file of a service, to the byte,
// wherever the section is
func TestCheckService_Limit(t *testing.T) {
	const (
		limit     = 1048576
		section   = "[one]\nuser=a\n"
		file      = "sql.data_source: the service named by the parameter service of the address: the file named by PGSERVICEFILE"
		tooLong   = file + ": the file is longer than 1048576 bytes, which is the most that is read of the file of a service"
		noSection = file + ": the file has no section with the name of the service"
	)
	isolateDriver(t)
	path := filepath.Join(t.TempDir(), services)
	t.Setenv("PGSERVICEFILE", path)
	blank := func(content string, size int) string {
		return strings.Repeat("\n", size-len(content))
	}
	for _, tc := range []struct {
		name    string
		content string
		err     string
	}{
		{name: "first", content: section + blank(section, limit)},
		{name: "last", content: blank(section, limit) + section},
		{name: "none", content: blank("", limit), err: noSection},
		{name: "none_one_less", content: blank("", limit-1), err: noSection},
		{name: "first_one_more", content: section + blank(section, limit+1), err: tooLong},
		{name: "last_one_more", content: blank(section, limit+1) + section, err: tooLong},
		{name: "none_one_more", content: blank("", limit+1), err: tooLong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeMode(t, path, []byte(tc.content), 0o600)
			_, err := checkSQL(&config.Configuration{
				SQL: config.SQL{DataSource: "postgres://trustyca@localhost/db?service=one"},
			})
			if tc.err == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.err)
		})
	}
}

// growingFile is a file that never ends
type growingFile struct {
	read int
}

// Read implements io.Reader
func (f *growingFile) Read(p []byte) (int, error) {
	if f.read > 2*maxServiceFile {
		return 0, errors.New("read after the limit")
	}
	for i := range p {
		p[i] = '\n'
	}
	f.read += len(p)
	return len(p), nil
}

// Close implements io.Closer
func (f *growingFile) Close() error {
	return nil
}

// TestReadServiceSection_Growing covers a file that grows as it is read: it is
// refused after the limit
func TestReadServiceSection_Growing(t *testing.T) {
	err := readServiceSection(config.PathSetting{Name: "file"}, &growingFile{}, "one")
	require.EqualError(t, err, "file: the file is longer than 1048576 bytes, which is the most that is read of the file of a service")
}

// TestOpenRegular covers what is in the place of a file when it is opened, after
// the path was looked at: the open does not wait, and it is refused as before
func TestOpenRegular(t *testing.T) {
	dir := t.TempDir()
	serviceFiles(t, filepath.Join(dir, "files"), "", "content", 0o600)
	for _, tc := range []struct {
		name  string
		err   string
		waits bool
	}{
		{name: services},
		{name: aLink},
		{name: aPipe, err: "setting: the file is a pipe or a device: the open of the DB can wait for it without end", waits: true},
		{name: aFolder, err: "setting: unable to read file: is a directory"},
		{name: missing, err: "setting: unable to read file: no such file or directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type result struct {
				file *os.File
				err  error
			}
			done := make(chan result, 1)
			go func() {
				f, err := openRegular(config.PathSetting{
					Name: "setting",
					Path: filepath.Join(dir, "files", tc.name),
				})
				done <- result{file: f, err: err}
			}()
			select {
			case got := <-done:
				assert.Equal(t, tc.waits, errors.Is(got.err, errFileWaits))
				if tc.err != "" {
					require.EqualError(t, got.err, tc.err)
					assert.NotContains(t, fmt.Sprintf("%+v", got.err), dir)
					assert.Nil(t, got.file)
					return
				}
				require.NoError(t, got.err)
				content, err := io.ReadAll(got.file)
				require.NoError(t, err)
				assert.Equal(t, "content", string(content))
				require.NoError(t, got.file.Close())
			case <-time.After(driverLimit):
				require.FailNow(t, "the open waits for a writer")
			}
		})
	}
}

// TestOpenError_ServiceFile covers the file of a service that is replaced after its
// check and before the DB is opened: the error of the driver has a value of it, and
// is not returned
func TestOpenError_ServiceFile(t *testing.T) {
	const (
		service = "s3rvice"
		token   = "t0ken-s3cret"
		section = "[" + service + "]\nhost=localhost\nport=1\n"
		file    = "sql.data_source: the service named by the parameter service of the address: the file named by PGSERVICEFILE"
		refused = "sql.data_source: the driver of the DB does not accept a parameter of the address, or a PG variable of the environment"
	)
	isolateDriver(t)
	for _, tc := range []struct {
		name    string
		content string
		// removed is set for a file that is not there any more
		removed bool
		// pipe is set for one that the driver would wait for: it is not asked
		pipe bool
		err  string
	}{
		{name: "no_value", content: section + token + "\n", err: refused},
		{name: "unknown_setting", content: section + token + "=" + token + "\n", err: refused},
		{name: "wrong_value", content: section + "sslmode=" + token + "\n", err: refused},
		{name: "no_section", content: "[other]\npassword=" + token + "\n", err: file + ": the file has no section with the name of the service"},
		{name: "removed", removed: true, err: file + ": unable to read file: no such file or directory"},
		{name: "pipe", pipe: true, err: file + ": the file is a pipe or a device: the open of the DB can wait for it without end"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), services)
			t.Setenv("PGSERVICEFILE", path)
			writeMode(t, path, []byte(section), 0o600)
			source, err := checkSQL(&config.Configuration{
				SQL: config.SQL{DataSource: "postgres://trustyca@localhost/db?service=" + service},
			})
			require.NoError(t, err)

			require.NoError(t, os.Remove(path))
			failed := errors.New("pq: " + token)
			if tc.pipe {
				require.NoError(t, syscall.Mkfifo(path, 0o600))
			} else {
				if !tc.removed {
					writeMode(t, path, []byte(tc.content), 0o600)
				}
				// it does not come to a connection
				_, failed = db.New(source.address, nil, 0, 0, nil)
				require.ErrorContains(t, failed, "pq: ")
			}
			err = source.openError(failed)
			require.EqualError(t, err, tc.err)
			for _, value := range []string{service, token, path} {
				assert.NotContains(t, fmt.Sprintf("%+v", err), value)
			}
		})
	}
}

// TestHasServiceSection compares what is a section of a service with what the
// driver takes for one, for the same files
func TestHasServiceSection(t *testing.T) {
	isolateDriver(t)
	long := strings.Repeat("x", bufio.MaxScanTokenSize)
	path := filepath.Join(t.TempDir(), services)
	t.Setenv("PGSERVICEFILE", path)
	for _, tc := range []struct {
		name    string
		content string
		service string
		found   bool
		tooLong bool
	}{
		{name: "section", content: "[one]\nuser=a\n", service: "one", found: true},
		{name: "no_end_of_line", content: "[one]", service: "one", found: true},
		{name: "carriage_return", content: "[one]\r\nuser=a\r\n", service: "one", found: true},
		{name: "only_carriage_return", content: "#\r[one]\ruser=a", service: "one"},
		{name: "spaces", content: " \t[ one\t] \nuser=a\n", service: "one", found: true},
		{name: "space_in_the_name", content: "[one two]\n", service: "one two", found: true},
		{name: "space_around_the_name", content: "[one]\n", service: " one"},
		{name: "second", content: "[two]\nuser=a\n[one]\nuser=b\n", service: "one", found: true},
		{name: "part", content: "[one]\n", service: "on"},
		{name: "case", content: "[ONE]\n", service: "one"},
		{name: "comment", content: "#[one]\n; [one]\n", service: "one"},
		{name: "after_the_header", content: "[one] # it\n", service: "one"},
		{name: "half", content: "[one\none]\n[\n]\n", service: "one"},
		{name: "value", content: "[two]\nuser=[one]\n", service: "one"},
		{name: "brackets", content: "[[one]]\n", service: "[one]", found: true},
		{name: "byte_order_mark", content: "\xef\xbb\xbf[one]\n", service: "one"},
		{name: "letters", content: "[\xc3\xa9t\xc3\xa9]\n", service: "\xc3\xa9t\xc3\xa9", found: true},
		{name: "not_utf8_in_the_address", content: "[\xff]\n", service: "\xff"},
		{name: "broken_before", content: "nothing\n=\n[one]\n", service: "one", found: true},
		{name: "empty", service: "one"},
		{name: "long_before", content: long + "\n[one]\n", service: "one", tooLong: true},
		{name: "long_after", content: "[two]\n" + long, service: "one", tooLong: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeMode(t, path, []byte(tc.content), 0o600)
			address, err := url.Parse("postgres://trustyca@localhost/db?service=" + url.QueryEscape(tc.service))
			require.NoError(t, err)
			service, _ := serviceOf(address)

			found, err := hasServiceSection([]byte(tc.content), service)
			assert.Equal(t, tc.found, found)
			_, driverErr := pq.NewConfig(address.String())
			switch {
			case tc.tooLong:
				assert.True(t, stderrors.Is(err, bufio.ErrTooLong))
				assert.True(t, stderrors.Is(driverErr, bufio.ErrTooLong))
			case tc.found:
				require.NoError(t, err)
				require.NoError(t, driverErr)
			default:
				require.NoError(t, err)
				require.ErrorContains(t, driverErr, "definition of service")
			}
		})
	}
}
