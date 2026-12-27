//go:build !windows

package appcontainer

import (
	"bufio"
	stderrors "errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/effective-security/trustyca/internal/config"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The files of services of TestCheckSQL_Service
const (
	servicesFile = "services.conf"
	brokenFile   = "broken.conf"
	unknownFile  = "unknown.conf"
	longFile     = "long.conf"
	largeFile    = "large.conf"
	spacedFile   = "with space.conf"
	secretFile   = "p4ssw0rd.conf"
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

// TestCheckSQL_Service covers the service of the connection to the DB: how it and
// its file are found, what is refused before the driver reads the file, and that
// no value of the file is told. The driver is asked for the same address, but for
// the files that it would wait for.
func TestCheckSQL_Service(t *testing.T) {
	const (
		service = "trustyca"
		host    = "h0st-of-the-file"
		token   = "t0ken-s3cret"
		mine    = "p4ssw0rd"

		plain  = "postgres://trustyca@localhost:1/db"
		signed = "postgres://trustyca:" + mine + "@localhost:1/db"

		refused   = "sql.data_source: the driver of the DB does not accept a parameter of the address, or a PG variable of the environment"
		ofService = " of the service \"" + service + "\""
		hidden    = "(not shown: it can have a part of a credential)"
		noFile    = ": unable to read file: no such file or directory"
		noSection = ": the file has no section with the name of the service"
		waits     = ": the file is a pipe or a device: the open of the DB can wait for it without end"
		noRegular = ": the file is not a regular file"

		driverNoFile    = "service file"
		driverNoSection = "definition of service"
		driverOther     = "pq: "
	)
	home := isolateDriver(t)
	homeServices := filepath.Join(home, ".pg_service.conf")
	dir := t.TempDir()
	path := func(name string) string {
		if filepath.IsAbs(name) {
			return name
		}
		return filepath.Join(dir, name)
	}
	section := "[" + service + "]\n"
	values := "host=" + host + "\npassword=" + token + "\n"
	for name, content := range map[string]string{
		servicesFile: "# " + token + "\n[other]\nhost=other\n\n" + section + values,
		brokenFile:   section + values + token + "\n",
		unknownFile:  section + values + token + "=" + token + "\n",
		longFile:     "# " + strings.Repeat(token, bufio.MaxScanTokenSize/len(token)+1) + "\n" + section + values,
		// the section is after what the check reads
		largeFile:  strings.Repeat("# "+token+"\n", maxServiceFile/len(token)) + section + values,
		spacedFile: "[other]\n" + values,
		secretFile: "[other]\n" + values,
		emptyFile:  "",
	} {
		writeMode(t, path(name), []byte(content), 0o600)
	}
	writeMode(t, path(closedFile), []byte(section+values), 0)
	require.NoError(t, os.Mkdir(path(folderFile), 0o700))
	require.NoError(t, syscall.Mkfifo(path(pipeFile), 0o600))
	require.NoError(t, os.Symlink(path(pipeFile), path(linkToPipeFile)))
	require.NoError(t, os.Symlink(path(servicesFile), path(linkFile)))
	listener, err := new(net.ListenConfig).Listen(t.Context(), "unix", path(socketFile))
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	logged := captureLog(t)

	fileOf := func(name string) string {
		return "sql.data_source: the file " + path(name) + ofService
	}
	for _, tc := range []struct {
		name string
		// address is plain by default
		address string
		env     map[string]string
		// file is the one of PGSERVICEFILE, when it is set
		file string
		// home is the file that ~/.pg_service.conf is a link to
		home string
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
			file: pipeFile,
			home: pipeFile,
			host: "localhost",
		},
		{
			name: "no_service_empty_variable",
			env:  map[string]string{"PGSERVICE": ""},
			file: pipeFile,
			host: "localhost",
		},
		{
			name:    "no_service_empty_parameter",
			address: plain + "?service=",
			file:    pipeFile,
			host:    "localhost",
		},
		{
			name:    "no_service_other_names",
			address: plain + "?Service=" + service + "&servicefile=" + service,
			file:    pipeFile,
			host:    "localhost",
		},
		{
			// it has no scheme, and is refused before the file is opened
			name:    "keywords",
			address: "host=localhost service=" + service,
			file:    pipeFile,
			err:     "sql.data_source cannot be parsed as the address of a DB",
			waits:   true,
		},

		// where the service and its file are found
		{
			name:    "address_and_file",
			address: plain + "?service=" + service,
			file:    servicesFile,
			host:    host,
		},
		{
			name: "variable_and_file",
			env:  map[string]string{"PGSERVICE": service},
			file: servicesFile,
			host: host,
		},
		{
			name:    "address_and_home",
			address: plain + "?service=" + service,
			home:    servicesFile,
			host:    host,
		},
		{
			name: "variable_and_home",
			env:  map[string]string{"PGSERVICE": service},
			home: servicesFile,
			host: host,
		},
		{
			name:    "address_before_the_variable",
			address: plain + "?service=other",
			env:     map[string]string{"PGSERVICE": service},
			file:    servicesFile,
			host:    "other",
		},
		{
			name:    "variable_after_an_empty_parameter",
			address: plain + "?service=",
			env:     map[string]string{"PGSERVICE": service},
			file:    servicesFile,
			host:    host,
		},
		{
			name:    "first_of_two_parameters",
			address: plain + "?service=other&service=" + service,
			file:    servicesFile,
			host:    "other",
		},
		{
			name:    "file_before_the_home",
			address: plain + "?service=" + service,
			file:    servicesFile,
			home:    pipeFile,
			host:    host,
		},
		{
			name:    "link",
			address: plain + "?service=" + service,
			file:    linkFile,
			host:    host,
		},
		{
			// it is not one of the driver
			name:    "system_folder",
			address: plain + "?service=" + service,
			env:     map[string]string{"PGSYSCONFDIR": dir},
			err:     "sql.data_source: the file " + homeServices + ofService + noFile,
			driver:  driverNoFile,
		},

		// what is refused
		{
			name:    "missing",
			address: plain + "?service=" + service,
			file:    missingFile,
			home:    servicesFile,
			err:     fileOf(missingFile) + noFile,
			driver:  driverNoFile,
		},
		{
			name:   "missing_home",
			env:    map[string]string{"PGSERVICE": service},
			err:    "sql.data_source: the file " + homeServices + ofService + noFile,
			driver: driverNoFile,
		},
		{
			name:   "empty_name_of_the_file",
			env:    map[string]string{"PGSERVICE": service, "PGSERVICEFILE": ""},
			home:   servicesFile,
			err:    "sql.data_source: the service \"" + service + "\" has no file: PGSERVICEFILE is empty",
			driver: driverNoFile,
		},
		{
			name:    "no_section",
			address: signed + "?service=" + service,
			file:    spacedFile,
			err:     fileOf(spacedFile) + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "no_section_other_case",
			address: plain + "?service=Trustyca",
			file:    servicesFile,
			err:     "sql.data_source: the file " + path(servicesFile) + " of the service \"Trustyca\"" + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "no_section_empty_file",
			address: plain + "?service=" + service,
			file:    emptyFile,
			err:     fileOf(emptyFile) + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "closed",
			address: plain + "?service=" + service,
			file:    closedFile,
			closed:  true,
			err:     fileOf(closedFile) + ": unable to read file: permission denied",
			driver:  driverOther,
		},
		{
			name:    "folder",
			address: plain + "?service=" + service,
			file:    folderFile,
			err:     fileOf(folderFile) + ": unable to read file: is a directory",
			driver:  driverOther,
		},
		{
			name:    "socket",
			address: plain + "?service=" + service,
			file:    socketFile,
			err:     fileOf(socketFile) + noRegular,
			driver:  driverOther,
		},
		{
			name:    "null_device",
			address: plain + "?service=" + service,
			file:    os.DevNull,
			err:     fileOf(os.DevNull) + noRegular,
			driver:  driverNoSection,
		},
		{
			name:    "long_line",
			address: plain + "?service=" + service,
			file:    longFile,
			err:     fileOf(longFile) + ": the file has a line that is longer than the driver of the DB reads",
			driver:  driverOther,
		},
		{
			name:    "pipe",
			address: plain + "?service=" + service,
			file:    pipeFile,
			err:     fileOf(pipeFile) + waits,
			waits:   true,
		},
		{
			name:  "pipe_of_the_variable",
			env:   map[string]string{"PGSERVICE": service},
			file:  pipeFile,
			err:   fileOf(pipeFile) + waits,
			waits: true,
		},
		{
			name:    "pipe_link",
			address: plain + "?service=" + service,
			file:    linkToPipeFile,
			err:     fileOf(linkToPipeFile) + waits,
			waits:   true,
		},
		{
			name:    "pipe_home",
			address: plain + "?service=" + service,
			home:    pipeFile,
			err:     "sql.data_source: the file " + homeServices + ofService + waits,
			waits:   true,
		},
		{
			name:    "device",
			address: plain + "?service=" + service,
			file:    "/dev/zero",
			err:     fileOf("/dev/zero") + waits,
			waits:   true,
		},
		{
			name:    "content_for_the_file",
			address: plain + "?service=" + service,
			env:     map[string]string{"PGSERVICEFILE": section + values},
			err:     "sql.data_source: the file" + ofService + ": a path is expected, not the content of a file: the value has a line break or another control character",
			driver:  driverOther,
		},
		{
			// the driver takes it for two parameters, and one is a service
			name:    "parameter_of_two",
			address: plain + "?" + url.QueryEscape("role=one service") + "=" + service,
			file:    pipeFile,
			err:     refused,
			waits:   true,
		},
		{
			name:    "parameter_with_a_space",
			address: plain + "?" + url.QueryEscape("role ") + "=" + service,
			err:     refused,
		},

		// what the section holds is left to the driver
		{
			name:    "section_without_a_value",
			address: plain + "?service=" + service,
			file:    brokenFile,
			err:     refused,
			driver:  driverOther,
		},
		{
			name:    "section_with_an_unknown_setting",
			address: plain + "?service=" + service,
			file:    unknownFile,
			err:     refused,
			driver:  driverOther,
		},
		{
			name:    "section_after_the_limit",
			address: plain + "?service=" + service,
			file:    largeFile,
			host:    host,
		},
		{
			name:    "no_section_after_the_limit",
			address: plain + "?service=one",
			file:    largeFile,
			err:     refused,
			driver:  driverNoSection,
		},

		// a part of a credential in the name or in the path
		{
			name:    "name_is_the_password",
			address: signed + "?service=" + mine,
			file:    servicesFile,
			err:     "sql.data_source: the file " + path(servicesFile) + " of the service " + hidden + noSection,
			driver:  driverNoSection,
		},
		{
			name:   "name_is_the_password_of_the_environment",
			env:    map[string]string{"PGSERVICE": mine, "PGPASSWORD": mine},
			file:   servicesFile,
			err:    "sql.data_source: the file " + path(servicesFile) + " of the service " + hidden + noSection,
			driver: driverNoSection,
		},
		{
			name:    "name_with_the_rest_of_an_address",
			address: "postgres://trustyca:1?service=" + mine + "@localhost/db",
			file:    servicesFile,
			err:     "sql.data_source: the file " + path(servicesFile) + " of the service " + hidden + noSection,
			driver:  driverNoSection,
		},
		{
			name:    "name_before_the_rest_of_an_address",
			address: "postgres://trustyca:1?service=" + mine + "#@localhost/db",
			file:    servicesFile,
			err:     "sql.data_source: the file " + path(servicesFile) + " of the service " + hidden + noSection,
			driver:  driverNoSection,
		},
		{
			name:   "name_of_two_lines",
			env:    map[string]string{"PGSERVICE": mine + "\n" + token},
			file:   servicesFile,
			err:    "sql.data_source: the file " + path(servicesFile) + " of the service " + hidden + noSection,
			driver: driverNoSection,
		},
		{
			name:   "long_name",
			env:    map[string]string{"PGSERVICE": strings.Repeat(mine, 20)},
			file:   servicesFile,
			err:    "sql.data_source: the file " + path(servicesFile) + " of the service " + hidden + noSection,
			driver: driverNoSection,
		},
		{
			name:    "path_with_the_password",
			address: signed + "?service=" + service,
			file:    secretFile,
			err:     "sql.data_source: the file " + hidden + ofService + noSection,
			driver:  driverNoSection,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.closed && os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			address := tc.address
			if address == "" {
				address = plain
			}
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			if tc.file != "" {
				t.Setenv("PGSERVICEFILE", path(tc.file))
			}
			if tc.home != "" {
				require.NoError(t, os.Symlink(path(tc.home), homeServices))
				t.Cleanup(func() { _ = os.Remove(homeServices) })
			}

			if tc.err != "" {
				err := opensDB(t, address)
				require.EqualError(t, err, tc.err)
				lines := logged()
				assert.Empty(t, lines)
				for _, text := range append(lines, fmt.Sprintf("%+v", err)) {
					for _, value := range []string{token, host, mine} {
						assert.NotContains(t, text, value)
					}
				}
			} else {
				source, err := checkSQL(&config.Configuration{
					SQL: config.SQL{DataSource: address},
				})
				require.NoError(t, err)
				if tc.host == host {
					assert.Contains(t, source.credentials, token, "the password of the section")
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
				assert.Equal(t, tc.host, params.Host)
			}
		})
	}
}

// TestCheckSQL_ServiceValues covers what the section of a service gives: it is
// checked as a value of the address, and without the value in the error
func TestCheckSQL_ServiceValues(t *testing.T) {
	const token = "t0ken-s3cret"
	isolateDriver(t)
	services := filepath.Join(t.TempDir(), servicesFile)
	writeMode(t, services, []byte("[trustyca]\npassword="+token+"\nsslrootcert="+token+"\n"), 0o600)
	t.Setenv("PGSERVICEFILE", services)

	err := opensDB(t, "postgres://trustyca@localhost:1/db?service=trustyca")
	require.EqualError(t, err, "sql.data_source: sslrootcert: unable to read file: no such file or directory")
	assert.NotContains(t, fmt.Sprintf("%+v", err), token)
}

// TestHasServiceSection compares what is a section of a service with what the
// driver takes for one, for the same files
func TestHasServiceSection(t *testing.T) {
	isolateDriver(t)
	long := strings.Repeat("x", bufio.MaxScanTokenSize)
	path := filepath.Join(t.TempDir(), servicesFile)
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
			service, err := serviceOf(address)
			require.NoError(t, err)

			found, err := hasServiceSection(strings.NewReader(tc.content), service)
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
