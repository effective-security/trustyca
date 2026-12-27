package appcontainer

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/xlog"
	"github.com/lib/pq"
)

// The parameters of the address of the DB that name a file
const (
	paramCert     = "sslcert"
	paramKey      = "sslkey"
	paramRoot     = "sslrootcert"
	paramPassfile = "passfile"
)

// systemRoots is the value of sslrootcert for the roots of the operating
// system: it names no file
const systemRoots = "system"

// The files of the client certificate that the driver looks for in its folder
// (driverHome) when the parameters name none
const (
	defaultCert = "postgresql.crt"
	defaultKey  = "postgresql.key"
)

// dbFileNotUsed is the reason that is logged for a file of the connection that
// is named and that the driver goes on without
const dbFileNotUsed = "db_file_not_used"

// What is said of a file of the connection, with the name of its parameter;
// for one that cannot be read it is the text of config.UnreadPathError
const (
	fileNotRegular      = "%s: the file is not a regular file"
	keyModeRefused      = "%s: the mode of the file is wider than 0600, or than 0640 for a file of root"
	passfileModeRefused = "%s: the mode of the file is refused: 0600 is expected, and the group can read or write the file, others have a right to it, or its owner can execute it"
	keyWithoutCert      = "%s: there is no certificate for the key: " + paramCert + " is not set, and the default file of the driver is not there"
	// the name of a file that the driver takes when none is named, with the
	// default
	defaultFileSetting = "%s (not set, the default is %s)"
)

// dataSourceFile returns the setting of a parameter that names a file
func dataSourceFile(param, path string) config.PathSetting {
	return config.PathSetting{
		Name: fmt.Sprintf(settingDataSourceFile, param),
		Path: path,
	}
}

// dataSourceFiles returns the files of the connection that are named. They are
// the ones of the configuration of the driver and not of the address: the
// driver takes one that the address does not have from its service (PGSERVICE)
// or from PGSSLCERT, PGSSLKEY, PGSSLROOTCERT or PGPASSFILE, and does not tell
// which, so a file has the name of its parameter in each case. The
// configuration has no default: the driver looks for its default files as it
// connects, so a name that is not empty is one that the operator gave.
//
// The driver looks for a password in a file only when it has none, so with a
// password the file of the passwords is not one of the files.
//
// With sslinline=true the driver reads no file of the TLS: the three values are
// PEM blocks, which it parses as they are (sslClientCertificates and
// sslCertificateAuthority of lib/pq), so there is no path to check.
func dataSourceFiles(params *pq.Config) []config.PathSetting {
	var files []config.PathSetting
	if !params.SSLInline {
		files = []config.PathSetting{
			dataSourceFile(paramCert, params.SSLCert),
			dataSourceFile(paramKey, params.SSLKey),
			dataSourceFile(paramRoot, params.SSLRootCert),
		}
	}
	if params.Password == "" {
		files = append(files, dataSourceFile(paramPassfile, params.Passfile))
	}
	return files
}

// checkConnectionFiles checks the files of the connection that are named and
// that the driver uses: that they are there, that they can be read and that
// the driver takes their mode. It opens a file and reads nothing of it. One that
// is not a regular file, or a link to one, cannot be used and is not opened.
//
//   - sslrootcert: a named root file must be there, whatever the sslmode that
//     uses TLS. One that is not there or cannot be read is an error.
//   - sslcert and sslkey: an error where the driver refuses to connect with
//     them, before it does and with the name of the parameter. Where it goes
//     on without them it is logged.
//   - passfile: the driver goes on without one that it does not use, so it is
//     logged.
//
// A default file of the driver that is not there is the normal case. The default
// certificate and the default key are checked only when the other one of the two
// is named: the driver then uses them together. What the driver does not use is
// not checked: the files of the TLS with sslinline=true, sslmode=disable or a
// unix socket, for which the driver sets sslmode=disable, and the file of the
// passwords when there is a password. What a file holds is left to the driver.
func checkConnectionFiles(params *pq.Config) error {
	if !params.SSLInline && params.SSLMode != pq.SSLModeDisable {
		err := checkRoot(params)
		if err != nil {
			return err
		}
		connects, err := checkClientCertificate(params)
		if err != nil && !connects {
			return err
		}
		warnFileNotUsed(err)
	}
	warnFileNotUsed(checkPassfile(params))
	return nil
}

// warnFileNotUsed logs why the driver goes on without a file, if it does. The
// error has the name of the parameter and not its value.
func warnFileNotUsed(err error) {
	if err != nil {
		logger.KV(xlog.WARNING, "reason", dbFileNotUsed, "err", err.Error())
	}
}

// checkRoot checks the file of the roots of the server certificate, when one
// is named: it must be there
func checkRoot(params *pq.Config) error {
	root := params.SSLRootCert
	if root == "" || root == systemRoots {
		return nil
	}
	return checkFile(dataSourceFile(paramRoot, root), nil, "")
}

// checkClientCertificate checks the certificate of the client and its key,
// when one of them is named, as the driver takes them
// (sslClientCertificates of lib/pq): it goes on without a certificate that is
// not there and does not look at the key then, and it uses no TLS with a
// certificate or a key that it cannot read, or a key whose mode it refuses.
//
// connects tells whether the driver can connect in spite of the error: without
// the certificate, or without TLS under sslmode=allow and prefer.
func checkClientCertificate(params *pq.Config) (connects bool, err error) {
	if params.SSLCert == "" && params.SSLKey == "" {
		return true, nil
	}
	cert := orDefaultFile(dataSourceFile(paramCert, params.SSLCert), defaultCert)
	key := orDefaultFile(dataSourceFile(paramKey, params.SSLKey), defaultKey)

	_, err = os.Stat(cert.Path)
	if errors.IsAny(err, syscall.ENOENT, syscall.ENOTDIR) {
		if params.SSLCert == "" {
			return true, errors.Errorf(keyWithoutCert, key.Name)
		}
		return true, config.UnreadPathError([]config.PathSetting{cert}, err)
	}

	withoutTLS := params.SSLMode == pq.SSLModeAllow || params.SSLMode == pq.SSLModePrefer
	err = checkFile(cert, nil, "")
	if err != nil {
		return withoutTLS, err
	}
	return withoutTLS, checkFile(key, isKeyModeRefused, keyModeRefused)
}

// orDefaultFile returns the file of a parameter or, when it names none, the
// default file of the TLS of the driver with this name
func orDefaultFile(file config.PathSetting, name string) config.PathSetting {
	if file.Path != "" {
		return file
	}
	return config.PathSetting{
		Name: fmt.Sprintf(defaultFileSetting, file.Name, driverFolder+name),
		Path: driverFile(name),
	}
}

// checkPassfile checks the file of the passwords, when one is named and the
// driver has no password: only then it looks for one in the file
func checkPassfile(params *pq.Config) error {
	if params.Passfile == "" || params.Password != "" {
		return nil
	}
	return checkFile(dataSourceFile(paramPassfile, params.Passfile), isPassfileModeRefused, passfileModeRefused)
}

// checkFile returns why the driver cannot use a file: the error of
// config.UnreadPathError, that it is not a regular file or, when refused tells
// so, the text for its mode. Each has the name of the setting. The file is found
// as the driver finds it, through a link. Only a regular file is opened: the
// open of a pipe waits for its writer, and a socket cannot be opened.
func checkFile(file config.PathSetting, refused func(info fs.FileInfo) bool, modeText string) error {
	info, err := os.Stat(file.Path)
	if err == nil {
		switch {
		case info.IsDir():
			err = &fs.PathError{
				Op:   "read",
				Path: file.Path,
				Err:  syscall.EISDIR,
			}
		case !info.Mode().IsRegular():
			return errors.Errorf(fileNotRegular, file.Name)
		case refused != nil && refused(info):
			return errors.Errorf(modeText, file.Name)
		default:
			err = checkOpens(file.Path)
		}
	}
	if err != nil {
		return config.UnreadPathError([]config.PathSetting{file}, err)
	}
	return nil
}

// checkOpens tells whether a file can be opened to be read
func checkOpens(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// driverFile returns the path of a default file of the TLS of the driver, or
// an empty one, which is not there, when the driver has no folder for it
func driverFile(name string) string {
	home := driverHome()
	if home == "" {
		return ""
	}
	return filepath.Join(home, name)
}
