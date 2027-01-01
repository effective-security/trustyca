package appcontainer

import (
	"cmp"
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
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xdb/pkg/flake"
	"github.com/effective-security/xlog"
	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
	"github.com/golang-migrate/migrate/v4/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCheckSQL covers the settings of the DB that are refused before it is
// opened, and the files that its address names
func TestCheckSQL(t *testing.T) {
	const (
		notAPath = ": a path is expected, not the content of a file: the value has a line break or another control character"
		invalid  = "sql.data_source cannot be parsed as the address of a DB"
		refused  = "sql.data_source: the driver of the DB does not accept a parameter of the address, or a PG variable of the environment"

		token   = "t0ken-s3cret"
		user    = "trustyca:" + token
		address = "postgres://" + user + "@localhost:1"
	)
	isolateDriver(t)
	for _, tc := range []struct {
		name string
		sql  config.SQL
		err  string
	}{
		{
			name: "migrations_dir_content",
			sql: config.SQL{
				DataSource:    address,
				MigrationsDir: "one\n" + token,
			},
			err: "sql.migrations_dir" + notAPath,
		},
		{
			name: "data_source_line_break",
			sql:  config.SQL{DataSource: address + "?sslkey=one\ntwo"},
			err:  invalid,
		},
		{
			name: "data_source_port",
			sql:  config.SQL{DataSource: address + "x"},
			err:  invalid,
		},
		{
			// url.Parse takes it, and the driver takes it for keywords
			name: "data_source_one_slash",
			sql:  config.SQL{DataSource: "postgres:/" + user + "@localhost/db"},
			err:  invalid,
		},
		{
			name: "data_source_no_slash",
			sql:  config.SQL{DataSource: "postgres:" + user + "@localhost/db"},
			err:  invalid,
		},
		{
			name: "data_source_upper_case",
			sql:  config.SQL{DataSource: "POSTGRES://" + user + "@localhost/db"},
			err:  invalid,
		},
		{
			// xdb has no driver of this name
			name: "data_source_postgresql",
			sql:  config.SQL{DataSource: "postgresql://" + user + "@localhost/db"},
			err:  invalid,
		},
		{
			name: "data_source_no_scheme",
			sql:  config.SQL{DataSource: user + "@localhost/db"},
			err:  invalid,
		},
		{
			name: "data_source_keywords",
			sql:  config.SQL{DataSource: "host=localhost password=" + token},
			err:  invalid,
		},
		{
			name: "data_source_keywords_after_the_scheme",
			sql:  config.SQL{DataSource: "postgres:host=localhost password=" + token + " x"},
			err:  invalid,
		},
		{
			name: "data_source_password_escape",
			sql:  config.SQL{DataSource: "postgres://" + user + "%zz@localhost/db"},
			err:  invalid,
		},
		{
			name: "data_source_port_range",
			sql:  config.SQL{DataSource: "postgres://" + user + "@localhost:99999/db"},
			err:  refused,
		},
		{
			name: "data_source_sslmode",
			sql:  config.SQL{DataSource: address + "/db?sslmode=" + token},
			err:  refused,
		},
		{
			name: "data_source_connect_timeout",
			sql:  config.SQL{DataSource: address + "/db?connect_timeout=" + token},
			err:  refused,
		},
		{
			name: "data_source_client_encoding",
			sql:  config.SQL{DataSource: address + "/db?client_encoding=" + token},
			err:  refused,
		},
		{
			// an escaped line break passes the parsers
			name: "data_source_sslcert_content",
			sql:  config.SQL{DataSource: address + "/db?sslcert=one%0A" + token},
			err:  "sql.data_source: sslcert" + notAPath,
		},
		{
			name: "data_source_sslkey_content",
			sql:  config.SQL{DataSource: address + "/db?sslinline=false&sslkey=one%0A" + token},
			err:  "sql.data_source: sslkey" + notAPath,
		},
		{
			name: "data_source_sslrootcert_content",
			sql:  config.SQL{DataSource: address + "/db?sslrootcert=one%0A" + token},
			err:  "sql.data_source: sslrootcert" + notAPath,
		},
		{
			name: "data_source_passfile_content",
			sql:  config.SQL{DataSource: "postgres://trustyca@localhost:1/db?passfile=one%0A" + token},
			err:  "sql.data_source: passfile" + notAPath,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Configuration{SQL: tc.sql}
			_, err := checkSQL(cfg)
			_, _, _, _, _, built := provideDb(cfg, nil)
			for _, e := range []error{err, built} {
				require.EqualError(t, e, tc.err)
				assert.NotContains(t, fmt.Sprintf("%+v", e), token)
			}
		})
	}

	dir := connectionFiles(t)
	root := filepath.Join(dir, rootFile)
	cert := filepath.Join(dir, certFile)
	key := filepath.Join(dir, keyFile)
	source, err := checkSQL(&config.Configuration{
		SQL: config.SQL{
			DataSource: withParams(t, address, map[string]string{
				"sslmode":     "verify-full",
				"sslrootcert": root,
				"sslcert":     cert,
				"sslkey":      key,
			}),
			MigrationsDir: "../../sql/trustycadb/migrations",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, []config.PathSetting{
		{
			Name: "sql.data_source: sslcert",
			Path: cert,
		},
		{
			Name: "sql.data_source: sslkey",
			Path: key,
		},
		{
			Name: "sql.data_source: sslrootcert",
			Path: root,
		},
	}, source.files, "the driver has a password")

	// with sslinline the driver takes the values for the content
	source, err = checkSQL(&config.Configuration{
		SQL: config.SQL{
			DataSource: address + "?sslinline=true&sslcert=one%0Atwo&sslkey=one%0Atwo&sslrootcert=one%0Atwo",
		},
	})
	require.NoError(t, err)
	assert.Empty(t, source.files)
}

// TestCheckSQL_Environment covers the files of the connection that the driver takes
// from its variables of the environment and from its service: they are checked
// and reported like the ones of the address
func TestCheckSQL_Environment(t *testing.T) {
	const (
		token    = "t0ken-s3cret"
		notAPath = ": a path is expected, not the content of a file: the value has a line break or another control character"
		service  = "trustyca"
	)
	loaded, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	address, err := url.Parse(loaded.SQL.DataSource)
	require.NoError(t, err)
	isolateDriver(t)
	services := filepath.Join(t.TempDir(), "services.conf")
	require.NoError(t, os.WriteFile(services, []byte("["+service+"]\nsslkey="+token+"\n"), 0600))

	for _, tc := range []struct {
		name  string
		param string
		env   map[string]string
		err   string
	}{
		{
			name:  "content",
			param: "sslkey",
			env:   map[string]string{"PGSSLKEY": "one\n" + token},
			err:   "sql.data_source: sslkey" + notAPath,
		},
		{
			name:  "passfile_content",
			param: "passfile",
			env:   map[string]string{"PGPASSFILE": "one\n" + token},
			err:   "sql.data_source: passfile" + notAPath,
		},
		{
			name:  "unread_key",
			param: "sslkey",
			env:   map[string]string{"PGSSLKEY": token},
			err:   "sql.data_source: sslkey: unable to read file: " + syscall.ENOENT.Error(),
		},
		{
			name:  "unread_root",
			param: "sslrootcert",
			env:   map[string]string{"PGSSLROOTCERT": token},
			err:   "sql.data_source: sslrootcert: unable to read file: " + syscall.ENOENT.Error(),
		},
		{
			name:  "unread_key_of_a_service",
			param: "sslkey",
			env: map[string]string{
				"PGSERVICE":     service,
				"PGSERVICEFILE": services,
			},
			err: "sql.data_source: sslkey: unable to read file: " + syscall.ENOENT.Error(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			without := *address
			params := without.Query()
			params.Del(tc.param)
			without.RawQuery = params.Encode()
			if tc.param == "passfile" {
				// with a password the driver does not look for one
				without.User = url.User(address.User.Username())
			}

			_, _, _, _, _, err := provideDb(&config.Configuration{
				SQL: config.SQL{DataSource: without.String()},
			}, nil)
			require.EqualError(t, err, tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", err), token)
		})
	}
}

// TestCredentialsMisplaced covers the shapes of an address that has a part of
// its password after its host, and the ones that have an @ there and are as
// they should be
func TestCredentialsMisplaced(t *testing.T) {
	for address, misplaced := range map[string]bool{
		"postgres:///user:password@host/db":                                   true,
		"postgres:///user:password@host":                                      true,
		"postgres://user:1/rest@host/db":                                      true,
		"postgres://user:one@two/rest@host/db":                                true,
		"postgres://user:1?rest@host/db":                                      true,
		"postgres://user:1#rest@host/db":                                      true,
		"postgres://user:password@host/db":                                    false,
		"postgres://user:pass@word@host/db":                                   false,
		"postgres://user:password@host/db%40eu":                               false,
		"postgres://user:password@host/db@eu":                                 false,
		"postgres://user:password@host/db?application_name=worker@node":       false,
		"postgres:///db?host=@socket&user=user@domain&application_name=a@b/c": false,
	} {
		t.Run(address, func(t *testing.T) {
			u, err := url.Parse(address)
			require.NoError(t, err)
			assert.Equal(t, misplaced, credentialsMisplaced(u))
		})
	}
}

// TestOpenError_Migration covers the errors of the migrations, which run after
// the DB is opened: the text that the operator needs is kept, and a credential
// of the address in it is replaced
func TestOpenError_Migration(t *testing.T) {
	const (
		token = "t0ken-s3cret"
		step  = "unable to migrate DB"
	)
	isolateDriver(t)
	for _, address := range []string{
		"postgres://trustyca:" + token + "@localhost/db?application_name=worker@node",
		// also when the class alone is told of a connection
		"postgres:///trustyca:" + token + "@localhost/db",
		// a parameter that the server took is a part of no credential
		"postgres://trustyca:" + token + "@localhost/db?role=version",
	} {
		source, err := checkSQL(&config.Configuration{
			SQL: config.SQL{DataSource: address},
		})
		require.NoError(t, err)
		for name, err := range map[string]error{
			"dirty":       migrate.ErrDirty{Version: 7},
			"short":       migrate.ErrShortLimit{Short: 1},
			"locked":      migrate.ErrLocked,
			"no_version":  migrate.ErrNilVersion,
			"query":       &database.Error{Err: "migration failed", Query: []byte("SELECT version")},
			"query_value": database.Error{Err: "migration failed", Query: []byte("SELECT version")},
		} {
			t.Run(name, func(t *testing.T) {
				wrapped := errors.WithStack(err)
				assert.Same(t, wrapped, source.openError(wrapped), "by the type")
				wrapped = errors.WithMessage(err, step)
				assert.Same(t, wrapped, source.openError(wrapped), "by the step")
			})
		}
		wrapped := errors.WithMessage(errors.New("version file is not there"), step)
		assert.Same(t, wrapped, source.openError(wrapped), "an error of the step without a type")
	}

	source, err := checkSQL(&config.Configuration{
		SQL: config.SQL{DataSource: "postgres://trustyca:" + token + "@localhost/db"},
	})
	require.NoError(t, err)
	err = source.openError(errors.WithMessage(&database.Error{
		Err:   "migration failed",
		Query: []byte("ALTER ROLE trustyca PASSWORD '" + token + "'"),
	}, step))
	require.EqualError(t, err, "unable to migrate DB: migration failed in line 0: ALTER ROLE trustyca PASSWORD '[hidden]' (details: <nil>)")
	assert.NotContains(t, fmt.Sprintf("%+v", err), token)
}

// TestProvideDb_MigrationError covers a folder of the migrations that is not
// there: the DB is not opened, and the error has the setting and not the path
func TestProvideDb_MigrationError(t *testing.T) {
	loaded, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	address, err := url.Parse(loaded.SQL.DataSource)
	require.NoError(t, err)
	isolateDriver(t)
	missing := filepath.Join(t.TempDir(), "missing")

	_, _, _, _, _, err = provideDb(&config.Configuration{
		SQL: config.SQL{
			DataSource:    address.String() + "&application_name=worker@node",
			MigrationsDir: missing,
		},
	}, nil)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.EqualError(t, err, "sql.migrations_dir: unable to read file: "+syscall.ENOENT.Error())
}

// TestProvideDb_MigrationReplaced covers a migration that is replaced by a
// pipe after its check: the open of the DB, which reads the file again, refuses
// it and does not wait. The version of the configured DB does not change.
func TestProvideDb_MigrationReplaced(t *testing.T) {
	loaded, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	isolateDriver(t)
	dir := t.TempDir()
	require.NoError(t, os.CopyFS(dir, os.DirFS(loaded.SQL.MigrationsDir)))
	names, err := filepath.Glob(filepath.Join(dir, "*.up.sql"))
	require.NoError(t, err)
	require.NotEmpty(t, names)

	source, err := checkSQL(&config.Configuration{
		SQL: config.SQL{
			DataSource:    loaded.SQL.DataSource,
			MigrationsDir: dir,
		},
	})
	require.NoError(t, err)
	// the file of the version that the DB has is opened too
	last := slices.MaxFunc(names, func(a, b string) int {
		return cmp.Compare(migrationVersion(t, a), migrationVersion(t, b))
	})
	require.NoError(t, os.Remove(last))
	makePipe(t, dir, filepath.Base(last))

	err = endsSoon(t, last, func() error {
		p, err := db.New(source.address, source.migrations, 0, 0, flake.DefaultIDGenerator)
		if err != nil {
			return source.openError(err)
		}
		return p.Close()
	})
	require.ErrorContains(t, err, "unable to migrate DB: ")
	assert.ErrorContains(t, err, "sql.migrations_dir: "+filepath.Base(last)+cfgFileWaits)
	assert.NotContains(t, fmt.Sprintf("%+v", err), dir)
}

// migrationVersion returns the version in the name of a migration
func migrationVersion(t *testing.T, path string) uint {
	t.Helper()
	m, err := source.Parse(filepath.Base(path))
	require.NoError(t, err)
	return m.Version
}

// TestProvideDb_UnreadFile covers a file of the address of the DB that cannot
// be read: the error has the parameter and the cause, and not its value
func TestProvideDb_UnreadFile(t *testing.T) {
	const token = "t0ken-s3cret"
	loaded, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	isolateDriver(t)

	for _, name := range []string{"sslkey", "sslrootcert"} {
		t.Run(name, func(t *testing.T) {
			address, err := url.Parse(loaded.SQL.DataSource)
			require.NoError(t, err)
			params := address.Query()
			params.Set(name, token)
			address.RawQuery = params.Encode()

			_, _, _, _, _, err = provideDb(&config.Configuration{
				SQL: config.SQL{DataSource: address.String()},
			}, nil)
			require.EqualError(t, err, "sql.data_source: "+name+": unable to read file: "+syscall.ENOENT.Error())
			assert.ErrorIs(t, err, os.ErrNotExist)
			assert.NotContains(t, fmt.Sprintf("%+v", err), token)
		})
	}
}

// TestProvideDb_NoCredential covers the errors of a DB that is not opened, of
// the operating system and of a server that repeats everything it was sent:
// none has a credential of the address, whatever the shape of the address puts
// in the place of the host, of the DB or of a parameter. An error without one
// is returned as it is.
func TestProvideDb_NoCredential(t *testing.T) {
	const (
		token  = "t0ken-s3cret"
		hidden = " (the error is not shown: it can have a part of the address)"
		failed = "sql.data_source: the DB cannot be opened: "
		answer = failed + "the server answered 42704 undefined_object" + hidden
	)
	isolateDriver(t)
	server := repeatingServer(t)
	host, port, err := net.SplitHostPort(server)
	require.NoError(t, err)
	params := "host=" + host + "&port=" + port + "&sslmode=disable"

	for _, tc := range []struct {
		name    string
		address string
		// err is the error, or has the parts of the one of the server
		err string
		has []string
	}{
		{
			name:    "three_slashes",
			address: "postgres:///trustyca:" + token + "@localhost/db?" + params,
			err:     answer,
		},
		{
			// the password is 1/t0ken-s3cret, and the user passes for the host
			name:    "slash_in_the_password",
			address: "postgres://127.0.0.1:1/" + token + "@localhost/db?sslmode=disable",
			err:     failed + syscall.ECONNREFUSED.Error() + hidden,
		},
		{
			name:    "at_and_slash_in_the_password",
			address: "postgres://trustyca:one@" + server + "/" + token + "@localhost/db?sslmode=disable",
			err:     answer,
		},
		{
			name:    "question_mark_in_the_password",
			address: "postgres://127.0.0.1:1?" + token + "@localhost/db",
			err:     failed + syscall.ECONNREFUSED.Error() + hidden,
		},
		{
			name:    "hash_in_the_password",
			address: "postgres://127.0.0.1:1#" + token + "@localhost/db",
			err:     failed + syscall.ECONNREFUSED.Error() + hidden,
		},
		{
			name:    "ampersand_in_the_password",
			address: "postgres://" + server + "/db?sslmode=disable&user=trustyca&password=one&" + token + "=two",
			err:     answer,
		},
		{
			name:    "value_of_an_unknown_parameter",
			address: "postgres://trustyca@" + server + "/db?sslmode=disable&pasword=" + token,
			err:     answer,
		},
		{
			name:    "password_is_the_name_of_the_db",
			address: "postgres://trustyca:" + token + "@" + server + "/" + token + "?sslmode=disable",
			err:     answer,
		},
		{
			name:    "escaped_password_is_the_name_of_the_db",
			address: "postgres://trustyca:t0ken%2Ds3cret@" + server + "/" + token + "?sslmode=disable",
			err:     answer,
		},
		{
			name:    "password_parameter_is_the_name_of_the_db",
			address: "postgres://trustyca@" + server + "/" + token + "?sslmode=disable&password=" + token,
			err:     answer,
		},
		{
			name:    "answer_without_a_credential",
			address: "postgres://trustyca:" + token + "@" + server + "/orders?sslmode=disable",
			has:     []string{"failed to open DB: ", "user=trustyca", "database=orders", "(42704)"},
		},
		{
			// an @ that is no part of the credentials
			name:    "at_in_a_parameter",
			address: "postgres://trustyca:" + token + "@" + server + "/orders@eu?sslmode=disable&application_name=worker@node",
			has:     []string{"failed to open DB: ", "database=orders@eu", "application_name=worker@node", "(42704)"},
		},
		{
			name:    "refused_without_a_credential",
			address: "postgres://trustyca:" + token + "@127.0.0.1:1/orders?sslmode=disable",
			has:     []string{"failed to open DB: ", "127.0.0.1:1", syscall.ECONNREFUSED.Error()},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, _, _, err := provideDb(&config.Configuration{
				SQL: config.SQL{DataSource: tc.address},
			}, nil)
			require.Error(t, err)
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
			}
			for _, part := range tc.has {
				assert.ErrorContains(t, err, part)
			}
			assert.NotContains(t, fmt.Sprintf("%+v", err), token)
		})
	}
}

// repeatingServer is a server of the protocol of PostgreSQL that refuses every
// connection with an error that has the parameters it was sent. It returns
// its address.
func repeatingServer(t *testing.T) string {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				// the listener is closed
				return
			}
			_ = refuseStartup(conn)
			_ = conn.Close()
		}
	}()
	return listener.Addr().String()
}

// refuseStartup reads the startup message of a client, the length, the version
// of the protocol and the names and values of the parameters, and answers it
// with an error that has them
func refuseStartup(conn net.Conn) error {
	const (
		word      = 4
		separator = "\x00"
	)
	var length uint32
	err := binary.Read(conn, binary.BigEndian, &length)
	if err != nil {
		return err
	}
	message := make([]byte, length-word)
	_, err = io.ReadFull(conn, message)
	if err != nil {
		return err
	}
	text := "refused:"
	sent := strings.Split(string(message[word:]), separator)
	for i := 0; i+1 < len(sent) && sent[i] != ""; i += 2 {
		text += " " + sent[i] + "=" + sent[i+1]
	}
	fields := strings.Join([]string{
		"SFATAL",
		"C42704",
		"M" + text,
		separator,
	}, separator)
	answer := binary.BigEndian.AppendUint32([]byte("E"), uint32(len(fields)+word))
	_, err = conn.Write(append(answer, fields...))
	return err
}

// TestProvideDb_SourceReadOnce covers an address that is a reference to a
// source that gives another answer at each read: it is read once, and the DB
// is opened with the address that was checked. The test replaces the secrets
// of the process: not parallel.
func TestProvideDb_SourceReadOnce(t *testing.T) {
	const (
		token     = "t0ken-s3cret"
		addressOf = "trustyca-db"
		nameOf    = "trustyca-db-name"
		sourceEnv = "TRUSTYCA_TEST_DATA_SOURCE"
		// a second read would open another DB, whose key has another name
		second = "postgres://trustyca:" + token + "@127.0.0.1:1/other?sslkey=" + token
	)
	loaded, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	isolateDriver(t)
	first := loaded.SQL.DataSource

	for _, tc := range []struct {
		name    string
		source  string
		env     string
		answers map[string][]string
		reads   map[string]int
		err     string
	}{
		{
			name:    "secret",
			source:  configloader.SecretSource + addressOf,
			answers: map[string][]string{addressOf: {first, second}},
			reads:   map[string]int{addressOf: 1},
		},
		{
			// with what xdb removes around an address
			name:    "secret_in_quotes",
			source:  configloader.SecretSource + addressOf,
			answers: map[string][]string{addressOf: {"\" " + first + " \"", second}},
			reads:   map[string]int{addressOf: 1},
		},
		{
			name:    "variable_that_names_a_secret",
			source:  configloader.EnvSource + sourceEnv,
			env:     configloader.SecretSource + addressOf,
			answers: map[string][]string{addressOf: {first, second}},
			reads:   map[string]int{addressOf: 1},
		},
		{
			// xdb.Open follows two names, and no more
			name:    "secret_that_names_itself",
			source:  configloader.SecretSource + nameOf,
			answers: map[string][]string{nameOf: {configloader.SecretSource + nameOf}},
			reads:   map[string]int{nameOf: 2},
			err:     "sql.data_source cannot be parsed as the address of a DB",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv(sourceEnv, tc.env)
			}
			source := &seedSource{
				answers: tc.answers,
				reads:   map[string]int{},
			}
			prev := configloader.SecretProviderInstance
			configloader.SecretProviderInstance = source
			t.Cleanup(func() {
				configloader.SecretProviderInstance = prev
			})

			d, _, _, _, _, err := provideDb(&config.Configuration{
				SQL: config.SQL{DataSource: tc.source},
			}, nil)
			assert.Equal(t, tc.reads, source.reads, "the reads of each source")
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			defer func() { assert.NoError(t, d.Close()) }()
			assert.True(t, d.ConnectionString() == first, "the DB is opened with the address that was checked")
		})
	}
}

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
)

// isolateDriver takes the files and the variables of the developer away from
// the driver of the DB: it gives the test an empty home, which it returns, as the
// folder where the driver looks on each platform, and an environment without a
// variable of PostgreSQL. A test that calls it is not parallel.
func isolateDriver(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)
	unsetDriverVariables(t)
	return home
}

// unsetDriverVariables takes the variables of PostgreSQL out of the environment
// of the test
func unsetDriverVariables(t *testing.T) {
	t.Helper()
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if strings.HasPrefix(name, "PG") || strings.HasPrefix(name, "SSLPG") {
			// an empty one is refused by the driver: Setenv restores it after
			// the test
			t.Setenv(name, "")
			require.NoError(t, os.Unsetenv(name))
		}
	}
}

// The logger of the package
const (
	logRepo    = "github.com/effective-security/trustyca/internal"
	logPackage = "appcontainer"
)

// captureLog returns what the package logs from here to the end of the test,
// as lines without the time. The level and the formatter are restored.
func captureLog(t *testing.T) func() []string {
	t.Helper()
	var out strings.Builder
	level := xlog.DEBUG
	for level > xlog.CRITICAL && !logger.LevelAt(level) {
		level--
	}
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(&out).Options(xlog.FormatSkipTime(true)))
	xlog.SetPackageLogLevel(logRepo, logPackage, xlog.TRACE)
	t.Cleanup(func() {
		xlog.SetPackageLogLevel(logRepo, logPackage, level)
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

// TestCaptureLog covers the level of the package after a test that captures the
// log: it is the one from before
func TestCaptureLog(t *testing.T) {
	restored := captureLog(t)
	xlog.SetPackageLogLevel(logRepo, logPackage, xlog.NOTICE)
	t.Run("capture", func(t *testing.T) {
		logged := captureLog(t)
		logger.KV(xlog.TRACE, "status", "captured")
		assert.Len(t, logged(), 1)
	})
	assert.True(t, logger.LevelAt(xlog.NOTICE))
	assert.False(t, logger.LevelAt(xlog.INFO))
	assert.Empty(t, restored())
}

// connectionFiles writes the files of the tests into a new folder and returns
// it: a certificate and its key, a file of roots, a file of passwords, a key
// that everyone can read, one that nobody can and a folder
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
	return dir
}

// writeMode writes a file with the mode, whatever the umask is
func writeMode(t *testing.T, path string, content []byte, mode fs.FileMode) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, content, 0o600))
	require.NoError(t, os.Chmod(path, mode))
}

// withParams returns an address with its parameters replaced, or removed for an
// empty value
func withParams(t *testing.T, dataSource string, params map[string]string) string {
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
	return address.String()
}
