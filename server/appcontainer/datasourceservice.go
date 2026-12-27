package appcontainer

import (
	"bufio"
	stderrors "errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/config"
)

// What names a service of the connection to the DB, and its file: the parameter
// of the address and the variables of the environment. The file has no parameter,
// and the driver does not look at PGSYSCONFDIR.
const (
	paramService    = "service"
	envService      = "PGSERVICE"
	envServiceFile  = "PGSERVICEFILE"
	envPassword     = "PGPASSWORD"
	serviceFileName = ".pg_service.conf"
)

// What a service of the connection is refused for, with the name of the service
// or serviceNotShown
const (
	serviceFile      = settingDataSource + ": the file of the service %s"
	servicePath      = settingDataSource + ": the file %s of the service %s"
	serviceNotThere  = "%s: the file has no section with the name of the service"
	serviceLineLong  = "%s: the file has a line that is longer than the driver of the DB reads"
	serviceFileEmpty = settingDataSource + ": the service %s has no file: " + envServiceFile + " is empty"
	serviceNoHome    = settingDataSource + ": the service %s has no file: " + envServiceFile + " is not set, and no home of the user is known"
	// in the place of a name or a path
	serviceNotShown = "(not shown: it can have a part of a credential)"
)

const (
	// maxServiceFile is how much of the file of the service is read to look for
	// the section, in bytes. After it the driver tells whether it is there.
	maxServiceFile = 1 << 20
	// maxServiceName is the longest name of a service that an error has, in bytes
	maxServiceName = 128
	// serviceNameMarks are the characters of a name that an error has, with the
	// letters and the digits: another one is of an address or of a content
	serviceNameMarks = "_-. "
)

// checkService checks the service of the connection, when one is named, and its
// file. The driver reads the file as it parses the address (pq.NewConfig), so
// this is done before: it waits without end for a pipe or a device
// (errFileWaits), and its errors can have a line of the file.
//
// An error is one of a service that the driver cannot use: its file is not there
// or cannot be read (checkOpens), or has no section of its name. It has the name
// of the service and the path of the file, but for one that can have a part of a
// credential of the address. What the section holds is left to the driver.
func checkService(u *url.URL, credentials []string) error {
	service, err := serviceOf(u)
	if err != nil || service == "" {
		return err
	}

	password, _ := driverVariable(envPassword)
	if password != "" {
		credentials = append(slices.Clone(credentials), password)
	}
	name := serviceNotShown
	if isServiceName(service) && !credentialsMisplaced(u) && !hasCredential(service, credentials) {
		name = fmt.Sprintf("%q", service)
	}
	path, named := driverVariable(envServiceFile)
	if !named {
		path = homeFile(serviceFileName)
	}
	if path == "" {
		if named {
			return errors.Errorf(serviceFileEmpty, name)
		}
		return errors.Errorf(serviceNoHome, name)
	}
	// the form first: what passes is one line, which an error can have
	err = config.CheckPath(fmt.Sprintf(serviceFile, name), path)
	if err != nil {
		return err
	}
	shown := path
	if hasCredential(path, credentials) {
		shown = serviceNotShown
	}
	file := config.PathSetting{
		Name: fmt.Sprintf(servicePath, shown, name),
		Path: path,
	}
	err = checkOpens(file)
	if err != nil {
		return err
	}
	return checkServiceSection(file, service)
}

// serviceOf returns the name of the service that the driver takes: the one of the
// address, or the one of PGSERVICE. It is empty when none is named.
//
// The driver writes the parameters of the address as a list of keywords and
// parses it (convertURL and fromDSN of lib/pq): a parameter without a value is
// not in it, and of one that is given twice the first is. It does not escape the
// name of a parameter, so one with a space or a = is more than one keyword, and
// any of these can be a service. It names no parameter, and is refused.
func serviceOf(u *url.URL) (string, error) {
	splits := func(r rune) bool {
		return r == '=' || unicode.IsSpace(r)
	}
	params := u.Query()
	for name := range params {
		if params.Get(name) != "" && strings.ContainsFunc(name, splits) {
			return "", errors.New(dataSourceParams)
		}
	}
	if service := params.Get(paramService); service != "" {
		// the driver parses the list as runes
		return string([]rune(service)), nil
	}
	service, _ := driverVariable(envService)
	return service, nil
}

// driverVariable returns a variable of the environment as the driver finds it:
// by its exact name, also on Windows, where os.LookupEnv finds one in any case
func driverVariable(name string) (value string, ok bool) {
	for _, variable := range os.Environ() {
		key, val, found := strings.Cut(variable, "=")
		if found && key == name {
			value, ok = val, true
		}
	}
	return value, ok
}

// isServiceName tells whether an error can have the name of a service
func isServiceName(name string) bool {
	return len(name) <= maxServiceName && !strings.ContainsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(serviceNameMarks, r)
	})
}

// hasCredential tells whether a text has one of the credentials
func hasCredential(text string, credentials []string) bool {
	return slices.ContainsFunc(credentials, func(credential string) bool {
		return strings.Contains(text, credential)
	})
}

// checkServiceSection checks that the file of a service has its section. Nothing
// of the file is kept, and the error has none of it.
func checkServiceSection(file config.PathSetting, service string) error {
	f, err := os.Open(file.Path)
	if err != nil {
		return unreadFile(file, err)
	}
	limited := &io.LimitedReader{
		R: f,
		N: maxServiceFile,
	}
	found, err := hasServiceSection(limited, service)
	// it was only read
	_ = f.Close()
	switch {
	case stderrors.Is(err, bufio.ErrTooLong):
		return errors.Errorf(serviceLineLong, file.Name)
	case err != nil:
		return unreadFile(file, err)
	case !found && limited.N > 0:
		return errors.Errorf(serviceNotThere, file.Name)
	}
	return nil
}

// hasServiceSection tells whether a file of services has the section of a
// service, as the driver finds it (FindService of lib/pq): the first line that
// has the name between brackets, without the spaces around the line and around
// the name. A line has the limit of bufio.Scanner, for which the driver fails.
func hasServiceSection(r io.Reader, service string) (bool, error) {
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		name, isHeader := strings.CutPrefix(line, "[")
		if !isHeader {
			continue
		}
		name, isHeader = strings.CutSuffix(name, "]")
		if isHeader && strings.TrimSpace(name) == service {
			return true, nil
		}
	}
	return false, errors.WithStack(lines.Err())
}
