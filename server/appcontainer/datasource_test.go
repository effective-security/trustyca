package appcontainer

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/configloader"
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

	source, err := checkSQL(&config.Configuration{
		SQL: config.SQL{
			DataSource:    address + "?sslmode=verify-full&sslrootcert=/certs/root.pem&sslkey=/certs/client.key",
			MigrationsDir: "../../sql/trustycadb/migrations",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, []config.PathSetting{
		{
			Name: "sql.data_source: sslcert",
		},
		{
			Name: "sql.data_source: sslkey",
			Path: "/certs/client.key",
		},
		{
			Name: "sql.data_source: sslrootcert",
			Path: "/certs/root.pem",
		},
	}, source.files)
}

// TestProvideDb_UnreadFile covers a file of the address of the DB that cannot
// be read: the error has the parameter and the cause, and not its value
func TestProvideDb_UnreadFile(t *testing.T) {
	const token = "t0ken-s3cret"
	loaded, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)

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
			name:    "user_info_in_a_parameter",
			address: "postgres://trustyca@" + server + "/db?sslmode=disable&application_name=trustyca:" + token + "@localhost",
			err:     answer,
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
