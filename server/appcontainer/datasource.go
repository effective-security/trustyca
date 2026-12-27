package appcontainer

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"syscall"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/x/configloader"
	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
	"github.com/golang-migrate/migrate/v4/source"
	"github.com/lib/pq"
)

// dataSourceScheme starts the address of a DB. The driver of PostgreSQL takes
// a text without it for a list of keywords and quotes it in its errors, and
// under postgresql:// xdb finds no driver.
const dataSourceScheme = "postgres://"

// What `sql.data_source` is refused for
const (
	dataSourceInvalid = settingDataSource + " cannot be parsed as the address of a DB"
	// the driver takes the defaults of the parameters from the environment
	dataSourceParams = settingDataSource + ": the driver of the DB does not accept a parameter of the address, or a PG variable of the environment"
	// with the class of the cause (dbErrorClass)
	dataSourceFailed = settingDataSource + ": the DB cannot be opened: %s (the error is not shown: it can have a part of the address)"
)

// The classes of the causes of dataSourceFailed
const (
	// with the code and its name
	dbErrorServer      = "the server answered %s %s"
	dbErrorHost        = "the name of the host cannot be resolved"
	dbErrorCertificate = "the certificate of the server cannot be verified"
	dbErrorOther       = "unknown cause"
)

// migrationFailed starts the error of xdb.NewProvider for the migrations, which
// run after the DB is opened
const migrationFailed = "unable to migrate DB: "

// hiddenCredential takes the place of a credential in the error of a migration
const hiddenCredential = "[hidden]"

// dataSource is the address of the DB of the process, checked
type dataSource struct {
	// address is the value of `sql.data_source`, or what the source it names
	// gave: the DB is opened with it, so the source is read once
	address string
	// files are the files of the TLS of the connection that the driver reads
	files []config.PathSetting
	// credentials are the address, its user and password, and the password:
	// no error has them
	credentials []string
	// unknown are the names and the values of the parameters that the driver
	// does not know. The server quotes one that it does not know either, which
	// can be the rest of a password with an &
	unknown []string
	// misplaced is set when a part of the credentials of the address is in the
	// place of the host or of the name of the DB (credentialsMisplaced)
	misplaced bool
}

// checkSQL checks what the `sql` section names before the DB is opened: the
// form of the name of the folder of the migrations (config.CheckPath), and
// that the address of the DB is one that the driver accepts, with files of its
// TLS that have the form of a path. The address has a password, and the errors
// of its parsers repeat it, so they are answered by a fixed text; the error of
// a source that cannot be read has the name of the source.
func checkSQL(cfg *config.Configuration) (*dataSource, error) {
	err := config.CheckPath(settingMigrationsDir, cfg.SQL.MigrationsDir)
	if err != nil {
		return nil, err
	}
	// as xdb.Open does, which reads a source that gives the name of another
	// one; for the address that is returned it has nothing to read
	value, err := configloader.ResolveValue(cfg.SQL.DataSource)
	if err != nil {
		return nil, errors.WithMessage(err, settingDataSource)
	}
	value, err = configloader.ResolveValue(trimDataSource(value))
	if err != nil {
		return nil, errors.WithMessage(err, settingDataSource)
	}
	address := trimDataSource(value)
	rest, ok := strings.CutPrefix(address, dataSourceScheme)
	if !ok {
		return nil, errors.New(dataSourceInvalid)
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, errors.New(dataSourceInvalid)
	}
	params, err := pq.NewConfig(address)
	if err != nil {
		return nil, errors.New(dataSourceParams)
	}

	files := dataSourceFiles(&params)
	err = config.CheckPaths(files)
	if err != nil {
		return nil, err
	}

	userPassword, _ := u.User.Password()
	credentials := []string{
		address,
		userPassword,
		u.Query().Get("password"),
		// the one that the driver uses, which can be of the environment
		params.Password,
	}
	// the user and the password as they are written; a user alone is not a
	// credential
	authority := rest
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		_, password, found := strings.Cut(authority[:at], ":")
		if found {
			credentials = append(credentials, authority[:at], password)
		}
	}
	unknown := make([]string, 0, 2*len(params.Runtime))
	for name, val := range params.Runtime {
		unknown = append(unknown, name, val)
	}
	empty := func(s string) bool {
		return s == ""
	}
	return &dataSource{
		address:     address,
		files:       files,
		credentials: slices.DeleteFunc(credentials, empty),
		unknown:     slices.DeleteFunc(unknown, empty),
		misplaced:   credentialsMisplaced(u),
	}, nil
}

// dataSourceFiles returns the files of the TLS of the connection. They are the
// ones of the configuration of the driver and not of the address: the driver
// takes one that the address does not have from its service (PGSERVICE) or from
// PGSSLCERT, PGSSLKEY or PGSSLROOTCERT, and does not tell which, so a file has
// the name of its parameter in each case. With sslinline=true the driver reads
// no file: the three values are PEM blocks, which it parses as they are
// (sslClientCertificates and sslCertificateAuthority of lib/pq), so there is no
// path to check. Without it, a certificate that is not there is not an error of
// the driver, which connects without it.
func dataSourceFiles(params *pq.Config) []config.PathSetting {
	if params.SSLInline {
		return nil
	}
	return []config.PathSetting{
		{
			Name: fmt.Sprintf(settingDataSourceFile, "sslcert"),
			Path: params.SSLCert,
		},
		{
			Name: fmt.Sprintf(settingDataSourceFile, "sslkey"),
			Path: params.SSLKey,
		},
		{
			Name: fmt.Sprintf(settingDataSourceFile, "sslrootcert"),
			Path: params.SSLRootCert,
		},
	}
}

// credentialsMisplaced tells whether an address that was parsed has a part of
// its credentials after its host, where an error can quote it as the name of
// the DB or, for the part before it, as the host. The shapes are
//
//   - postgres:///user:password@host/db, with a slash too many;
//   - a password with a /, a ? or a # that is not escaped, which ends the
//     host: postgres://user:1/rest@host/db, postgres://user:one@two/rest@host/db,
//     postgres://user:1?rest@host/db and postgres://user:1#rest@host/db.
//
// So it is an @ in the path with a : before it or a / after it, in the name of
// a parameter, or in the fragment. An @ that is escaped, in the value of a
// parameter (application_name=worker@node) or in the name of a DB (/orders@eu)
// is a part of an address as it should be.
func credentialsMisplaced(u *url.URL) bool {
	const at = "@"
	if strings.Contains(u.EscapedFragment(), at) {
		return true
	}
	for param := range strings.SplitSeq(u.RawQuery, "&") {
		name, _, _ := strings.Cut(param, "=")
		if strings.Contains(name, at) {
			return true
		}
	}
	path := u.EscapedPath()
	i := strings.LastIndex(path, at)
	return i >= 0 && (strings.Contains(path[:i], ":") || strings.Contains(path[i:], "/"))
}

// trimDataSource returns the address without the quotes and the spaces around
// it, as xdb does
func trimDataSource(value string) string {
	return strings.TrimSpace(strings.Trim(value, "\""))
}

// openError returns the error of db.New, which opens the DB and runs its
// migrations, without a credential of the address. A file of the TLS that
// cannot be read is the name of its parameter and the cause
// (config.UnreadPathError).
//
// The error of a migration is returned as it is, since the operator needs its
// text, such as the version of a DB that is dirty; a credential that it has is
// replaced. Any other error is of the connection: it is returned as it is,
// unless it has a credential or a parameter that the driver does not know, or
// the address has its credentials in a wrong place: then only the class of the
// cause is told.
func (s *dataSource) openError(err error) error {
	err = config.UnreadPathError(s.files, err)
	text := err.Error()
	if isMigrationError(err) {
		shown := text
		for _, credential := range s.credentials {
			shown = strings.ReplaceAll(shown, credential, hiddenCredential)
		}
		if shown != text {
			// without the cause, which has the text
			return errors.New(shown)
		}
		return err
	}
	shown := func(secret string) bool {
		return strings.Contains(text, secret)
	}
	if s.misplaced || slices.ContainsFunc(s.credentials, shown) || slices.ContainsFunc(s.unknown, shown) {
		return errors.Errorf(dataSourceFailed, dbErrorClass(err))
	}
	return err
}

// isMigrationError tells whether an error of db.New is of the migrations, by
// the text of xdb for this step or by a type or a value of golang-migrate
func isMigrationError(err error) bool {
	if strings.HasPrefix(err.Error(), migrationFailed) {
		return true
	}
	var (
		dirty     migrate.ErrDirty
		short     migrate.ErrShortLimit
		multi     migrate.MultiError
		duplicate source.ErrDuplicateMigration
		query     database.Error
		queryPtr  *database.Error
	)
	return errors.As(err, &dirty) ||
		errors.As(err, &short) ||
		errors.As(err, &multi) ||
		errors.As(err, &duplicate) ||
		errors.As(err, &query) ||
		errors.As(err, &queryPtr) ||
		errors.IsAny(err,
			migrate.ErrNoChange,
			migrate.ErrNilVersion,
			migrate.ErrInvalidVersion,
			migrate.ErrLocked,
			migrate.ErrLockTimeout,
			database.ErrLocked,
			database.ErrNotLocked)
}

// dbErrorClass returns what kind of error a DB was not opened for, without a
// text that has a value of its address: the code of the server, or the error
// of the operating system
func dbErrorClass(err error) string {
	if e := new(pq.Error); errors.As(err, &e) {
		return fmt.Sprintf(dbErrorServer, e.Code, e.Code.Name())
	}
	if errno := syscall.Errno(0); errors.As(err, &errno) {
		return errno.Error()
	}
	if e := new(net.DNSError); errors.As(err, &e) {
		return dbErrorHost
	}
	if e := new(tls.CertificateVerificationError); errors.As(err, &e) {
		return dbErrorCertificate
	}
	return dbErrorOther
}
