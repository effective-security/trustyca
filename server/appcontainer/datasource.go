package appcontainer

import (
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"strings"
	"syscall"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xdb"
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

// dataSourceFiles are the parameters of `sql.data_source` that name a file,
// which the driver of PostgreSQL reads as it connects
var dataSourceFiles = []string{
	"sslcert",
	"sslkey",
	"sslrootcert",
}

// dataSource is the address of the DB of the process, checked
type dataSource struct {
	// address is the value of `sql.data_source`, or what the source it names
	// gave: the DB is opened with it, so the source is read once
	address string
	// files are the files that the address names
	files []config.PathSetting
	// secrets are the texts of the address that no error has
	secrets []string
	// misplaced is set when the address has an @ after its host: a password
	// with a character that is not escaped, or a slash too many, puts a part
	// of the credentials in the place of the host or of the name of the DB
	misplaced bool
}

// checkSQL checks what the `sql` section names before the DB is opened: the
// form of the name of the folder of the migrations (config.CheckPath), and
// that the address of the DB is one that the driver accepts. The address has a
// password, and the errors of its parsers repeat it, so they are answered by a
// fixed text; the error of a source that cannot be read has the name of the
// source.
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
	source, err := xdb.ParseConnectionString(address)
	if err != nil {
		return nil, errors.New(dataSourceInvalid)
	}
	params, err := pq.NewConfig(address)
	if err != nil {
		return nil, errors.New(dataSourceParams)
	}

	res := &dataSource{
		address: address,
		files:   make([]config.PathSetting, 0, len(dataSourceFiles)),
	}
	for _, name := range dataSourceFiles {
		res.files = append(res.files, config.PathSetting{
			Name: fmt.Sprintf(settingDataSourceFile, name),
			Path: source.Params[name],
		})
	}

	authority := rest
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
		res.misplaced = strings.Contains(rest[end:], "@")
	}
	secrets := []string{
		address,
		source.Password,
		source.Params["password"],
		// the one that the driver uses, which can be of the environment
		params.Password,
	}
	// the user and the password as they are written; a user alone is not a
	// credential
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		_, password, found := strings.Cut(authority[:at], ":")
		if found {
			secrets = append(secrets, authority[:at], password)
		}
	}
	// the server quotes a parameter that it does not know, and one that the
	// driver does not know can be the rest of a password with an &
	for name, val := range params.Runtime {
		secrets = append(secrets, name, val)
	}
	res.secrets = slices.DeleteFunc(secrets, func(s string) bool {
		return s == ""
	})
	return res, nil
}

// trimDataSource returns the address without the quotes and the spaces around
// it, as xdb does
func trimDataSource(value string) string {
	return strings.TrimSpace(strings.Trim(value, "\""))
}

// openError returns the error of a DB that was not opened, without a
// credential of its address. A file of the address that cannot be read is the
// name of its parameter and the cause (config.UnreadPathError). The errors of
// xdb, of the driver and of the server are returned as they are, unless one
// has a secret of the address, or the address has its credentials in a wrong
// place: then only the class of the cause is told.
func (s *dataSource) openError(err error) error {
	err = config.UnreadPathError(s.files, err)
	text := err.Error()
	if s.misplaced || slices.ContainsFunc(s.secrets, func(secret string) bool {
		return strings.Contains(text, secret)
	}) {
		return errors.Errorf(dataSourceFailed, dbErrorClass(err))
	}
	return err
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
