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

// The files of the TLS that the driver looks for in its folder (driverHome)
// when the parameters name none
const (
	defaultCert = "postgresql.crt"
	defaultKey  = "postgresql.key"
	defaultRoot = "root.crt"
)

// errFileWaits marks the error of a file that the driver opens and can wait for
// without end: the DB is not opened with it, whatever the driver goes on without
var errFileWaits = errors.New("the open of the file can wait without end")

// dbFileNotUsed is the reason that is logged for a file of the connection that
// is named and that the driver goes on without
const dbFileNotUsed = "db_file_not_used"

// What is said of a file of the connection, with the name of its parameter;
// for one that cannot be read it is the text of config.UnreadPathError
const (
	fileNotRegular      = "%s: the file is not a regular file"
	fileWaits           = "%s: the file is a pipe or a device: the open of the DB can wait for it without end"
	keyModeRefused      = "%s: the mode of the file is wider than 0600, or than 0640 for a file of root"
	passfileModeRefused = "%s: the mode of the file is refused: 0600 is expected, and the group can read or write the file, others have a right to it, or its owner can execute it"
	keyWithoutCert      = "%s: there is no certificate for the key: " + paramCert + " is not set, and "
	noDefaultCert       = keyWithoutCert + "the default file of the driver is not there"
	noFolderForCert     = keyWithoutCert + "no default folder of the driver is known"
	noFolderForKey      = "%s: there is no key for the certificate: " + paramKey + " is not set, and no default folder of the driver is known"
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
//   - a pipe or a device that the driver opens (errFileWaits) is an error for
//     each of them, and also as a default file of the driver: the driver has no
//     limit of time for a file, so the start would not end.
//
// A default file of the driver that is not there is the normal case. The default
// certificate and the default key are checked only when the other one of the two
// is named, but for the pipe and the device: the driver then uses them together.
// What the driver does not use is not checked: the files of the TLS with
// sslinline=true, sslmode=disable or a unix socket, for which the driver sets
// sslmode=disable, and the file of the passwords when there is a password. What
// a file holds is left to the driver.
func checkConnectionFiles(params *pq.Config) error {
	var certErr error
	if !params.SSLInline && params.SSLMode != pq.SSLModeDisable {
		home := driverHome()
		err := checkRoot(params, home)
		if err != nil {
			return err
		}
		connects, err := checkClientCertificate(params, home)
		if err != nil && !connects {
			return err
		}
		certErr = err
	}
	err := checkPassfile(params)
	if errors.Is(err, errFileWaits) {
		return err
	}
	warnFileNotUsed(certErr)
	warnFileNotUsed(err)
	return nil
}

// warnFileNotUsed logs why the driver goes on without a file, if it does. This
// line has the name of the parameter and not its value. It is not the only one
// that the process can have: the driver writes to stderr itself, with the path,
// that it does not take the mode of a file of the passwords (Pgpass of lib/pq),
// each time it connects.
func warnFileNotUsed(err error) {
	if err != nil {
		logger.KV(xlog.WARNING, "reason", dbFileNotUsed, "err", err.Error())
	}
}

// onlyWaits returns the error of a file that is not named: nothing, unless the
// driver can wait for the file without end
func onlyWaits(err error) error {
	if errors.Is(err, errFileWaits) {
		return err
	}
	return nil
}

// checkRoot checks the file of the roots of the server certificate, when one
// is named: it must be there. home is the folder of the driver (driverHome).
func checkRoot(params *pq.Config, home string) error {
	root := dataSourceFile(paramRoot, params.SSLRootCert)
	switch {
	case root.Path == systemRoots:
		return nil
	case root.Path != "":
		return checkOpens(root)
	case home != "":
		return onlyWaits(checkOpens(defaultFile(root, home, defaultRoot)))
	}
	return nil
}

// checkClientCertificate checks the certificate of the client and its key,
// when one of them is named, as the driver takes them
// (sslClientCertificates of lib/pq): it goes on without a certificate that is
// not there and does not look at the key then, and it uses no TLS with a
// certificate or a key that it cannot read, or a key whose mode it refuses.
// home is the folder of the driver (driverHome), and empty when it has none.
//
// connects tells whether the driver can connect in spite of the error: without
// the certificate, or without TLS under sslmode=allow and prefer.
func checkClientCertificate(params *pq.Config, home string) (connects bool, err error) {
	certNamed, keyNamed := params.SSLCert != "", params.SSLKey != ""
	missing, err := clientCertificateError(params, home)
	if !certNamed && !keyNamed {
		err = onlyWaits(err)
	}
	if err == nil || errors.Is(err, errFileWaits) {
		return err == nil, err
	}
	return missing || params.SSLMode == pq.SSLModeAllow || params.SSLMode == pq.SSLModePrefer, err
}

// clientCertificateError returns why the driver does not use the certificate
// and the key, in the order in which it looks at them, so a file that it does
// not come to is not reported: the certificate is there, the mode of the key,
// the content of the certificate, the content of the key. missing is set when
// there is no certificate, with which the driver goes on.
func clientCertificateError(params *pq.Config, home string) (missing bool, err error) {
	cert := dataSourceFile(paramCert, params.SSLCert)
	key := dataSourceFile(paramKey, params.SSLKey)
	if cert.Path == "" {
		if home == "" {
			return true, errors.Errorf(noFolderForCert, key.Name)
		}
		cert = defaultFile(cert, home, defaultCert)
	}
	_, err = os.Stat(cert.Path)
	if err != nil {
		if !errors.IsAny(err, syscall.ENOENT, syscall.ENOTDIR) {
			return false, unreadFile(cert, err)
		}
		if params.SSLCert == "" {
			return true, errors.Errorf(noDefaultCert, key.Name)
		}
		return true, unreadFile(cert, err)
	}

	if key.Path == "" && home != "" {
		key = defaultFile(key, home, defaultKey)
	}
	if key.Path != "" {
		err = checkMode(key, isKeyModeRefused, keyModeRefused)
		if err != nil {
			return false, err
		}
	}
	err = checkOpens(cert)
	if err != nil {
		return false, err
	}
	if key.Path == "" {
		return false, errors.Errorf(noFolderForKey, cert.Name)
	}
	return false, checkOpens(key)
}

// defaultFile returns the default file of the driver, in its folder, for a
// parameter that names none
func defaultFile(file config.PathSetting, home, name string) config.PathSetting {
	return config.PathSetting{
		Name: fmt.Sprintf(defaultFileSetting, file.Name, driverFolder+name),
		Path: filepath.Join(home, name),
	}
}

// checkPassfile checks the file of the passwords, when one is named and the
// driver has no password: only then it looks for one in the file
func checkPassfile(params *pq.Config) error {
	if params.Password != "" {
		return nil
	}
	file := dataSourceFile(paramPassfile, params.Passfile)
	if file.Path != "" {
		return checkPasswords(file)
	}
	path := driverPassfile()
	if path == "" {
		return nil
	}
	return onlyWaits(checkPasswords(config.PathSetting{
		Name: fmt.Sprintf(defaultFileSetting, file.Name, driverPassfileName),
		Path: path,
	}))
}

// checkPasswords returns why the driver does not use a file of the passwords:
// it looks at the mode before it opens the file
func checkPasswords(file config.PathSetting) error {
	err := checkMode(file, isPassfileModeRefused, passfileModeRefused)
	if err != nil {
		return err
	}
	return checkOpens(file)
}

// unreadFile returns the error of a file that cannot be read, with the name of
// the setting and without the path (config.UnreadPathError)
func unreadFile(file config.PathSetting, err error) error {
	return config.UnreadPathError([]config.PathSetting{file}, err)
}

// checkMode returns why the driver does not come to open a file: it is not
// there, or refused tells that the driver does not take its mode, for which
// modeText is the text. The file is found as the driver finds it, through a
// link.
func checkMode(file config.PathSetting, refused func(info fs.FileInfo) bool, modeText string) error {
	info, err := os.Stat(file.Path)
	if err != nil {
		return unreadFile(file, err)
	}
	if !refused(info) {
		return nil
	}
	err = kindError(file, info)
	if err != nil {
		return err
	}
	return errors.Errorf(modeText, file.Name)
}

// checkOpens returns why a file that the driver opens cannot be read. Only a
// regular file is opened here: the open of a pipe waits for its writer, the one
// of a device depends on the device, and a socket cannot be opened. The error of
// a pipe or a device is marked with errFileWaits; the null device gives an empty
// file at once, so it is only not a regular file.
func checkOpens(file config.PathSetting) error {
	info, err := os.Stat(file.Path)
	if err != nil {
		return unreadFile(file, err)
	}
	if info.Mode()&(fs.ModeNamedPipe|fs.ModeDevice) != 0 && !isNullDevice(info) {
		return errors.Mark(errors.Errorf(fileWaits, file.Name), errFileWaits)
	}
	err = kindError(file, info)
	if err != nil {
		return err
	}
	f, err := os.Open(file.Path)
	if err != nil {
		return unreadFile(file, err)
	}
	return f.Close()
}

// kindError returns the error of what is not a regular file
func kindError(file config.PathSetting, info fs.FileInfo) error {
	if info.IsDir() {
		return unreadFile(file, &fs.PathError{
			Op:   "read",
			Path: file.Path,
			Err:  syscall.EISDIR,
		})
	}
	if !info.Mode().IsRegular() {
		return errors.Errorf(fileNotRegular, file.Name)
	}
	return nil
}

// isNullDevice tells whether a file is the null device
func isNullDevice(info fs.FileInfo) bool {
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(info, null)
}
