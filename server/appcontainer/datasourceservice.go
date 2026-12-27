package appcontainer

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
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
	serviceFileName = ".pg_service.conf"
)

// Where the name of a service and its file come from, as the errors have it: none
// has the name or the path, since a credential can be there by mistake. The
// default file is defaultServiceFile.
const (
	serviceByParam   = "the parameter " + paramService + " of the address"
	serviceByEnv     = envService
	serviceFileByEnv = "the file named by " + envServiceFile
)

// What a service of the connection is refused for, but for what checkOpens tells
// of its file
const (
	// with where the service and the file come from
	serviceFile = settingDataSource + ": the service named by %s: %s"
	// with where the service comes from and one of the two below
	serviceNoFile    = settingDataSource + ": the service named by %s has no file: %s"
	serviceFileEmpty = envServiceFile + " is empty"
	serviceNoHome    = envServiceFile + " is not set, and " + homeNotKnown

	serviceNotThere = "%s: the file has no section with the name of the service"
	serviceLineLong = "%s: the file has a line that is longer than the driver of the DB reads"
	serviceFileLong = "%s: the file is longer than %d bytes, which is the most that is read of the file of a service"
)

// maxServiceFile is the longest file of a service, in bytes. The driver reads the
// file up to the end of the section, whatever its length, at each connection.
const maxServiceFile = 1 << 20

// checkService checks the service of the connection, when one is named, and its
// file. The driver reads the file as it parses the address (pq.NewConfig), so
// this is done before: it waits without end for a pipe or a device
// (errFileWaits), and its errors can have a line of the file.
//
// An error is one of a service that the driver cannot use: it has no file, or its
// file is not there, cannot be read (openFile) or is too long, or has no section of
// its name. It tells where the name and the file come from and not what they are. What the
// section holds is left to the driver.
func checkService(u *url.URL) error {
	service, source := serviceOf(u)
	if service == "" {
		return nil
	}
	place := serviceFileByEnv
	path, named := driverVariable(envServiceFile)
	if !named {
		place = defaultServiceFile
		path = homeFile(serviceFileName)
	}
	if path == "" {
		cause := serviceNoHome
		if named {
			cause = serviceFileEmpty
		}
		return errors.Errorf(serviceNoFile, source, cause)
	}

	file := config.PathSetting{
		Name: fmt.Sprintf(serviceFile, source, place),
		Path: path,
	}
	err := config.CheckPath(file.Name, file.Path)
	if err != nil {
		return err
	}
	f, err := openFile(file)
	if err != nil {
		return err
	}
	return readServiceSection(file, f, service)
}

// serviceOf returns the name of the service that the driver takes and where it
// comes from: the parameter of the address, or PGSERVICE when the address has
// none. The name is empty when no service is named, or when the driver does not
// come to one, since it cannot parse the address.
func serviceOf(u *url.URL) (name, source string) {
	keywords, ok := parseKeywords(addressKeywords(u))
	if !ok {
		return "", ""
	}
	name, ok = keywords[paramService]
	if ok {
		return name, serviceByParam
	}
	name, _ = driverVariable(envService)
	return name, serviceByEnv
}

// addressKeywords returns an address as the list of keywords that the driver
// writes and parses (convertURL of lib/pq). A part or a parameter without a value
// is not in it, and of a parameter that is given twice the first is. The driver
// does not escape the name of a parameter, so one with a space or a = is not one
// keyword in the list.
func addressKeywords(u *url.URL) string {
	var list []string
	escaper := strings.NewReplacer(`'`, `\'`, `\`, `\\`)
	add := func(name, value string) {
		if value != "" {
			list = append(list, name+"='"+escaper.Replace(value)+"'")
		}
	}
	password, _ := u.User.Password()
	add("user", u.User.Username())
	add("password", password)
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		host, port = u.Host, ""
	}
	add("host", host)
	add("port", port)
	add("dbname", strings.TrimPrefix(u.Path, "/"))
	params := u.Query()
	for name := range params {
		add(name, params.Get(name))
	}
	slices.Sort(list)
	return strings.Join(list, " ")
}

// parseKeywords parses a list of keywords as the driver does (fromDSN of lib/pq):
// name=value with spaces around each of the three, where a value can be between
// quotes and a backslash takes the next character as it is. The last one of a name
// is taken. ok is false for a list that the driver does not take.
func parseKeywords(list string) (keywords map[string]string, ok bool) {
	keywords = make(map[string]string)
	rest := []rune(list)
	skipSpaces := func() {
		for len(rest) > 0 && unicode.IsSpace(rest[0]) {
			rest = rest[1:]
		}
	}
	endsName := func(r rune) bool {
		return r == '=' || unicode.IsSpace(r)
	}
	for skipSpaces(); len(rest) > 0; skipSpaces() {
		end := slices.IndexFunc(rest, endsName)
		if end < 0 {
			return nil, false
		}
		name := string(rest[:end])
		rest = rest[end:]
		skipSpaces()
		if len(rest) == 0 || rest[0] != '=' {
			return nil, false
		}
		rest = rest[1:]
		skipSpaces()

		quoted := len(rest) > 0 && rest[0] == '\''
		if quoted {
			rest = rest[1:]
		}
		var value []rune
		ended := false
		for len(rest) > 0 && !ended {
			r := rest[0]
			rest = rest[1:]
			switch {
			case quoted && r == '\'', !quoted && unicode.IsSpace(r):
				ended = true
				continue
			case r == '\\':
				if len(rest) == 0 {
					return nil, false
				}
				r = rest[0]
				rest = rest[1:]
			}
			value = append(value, r)
		}
		if quoted && !ended {
			return nil, false
		}
		keywords[name] = string(value)
	}
	return keywords, true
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

// readServiceSection looks for the section of a service in its file and closes the
// file. No more than one byte after maxServiceFile is read, also of a file that
// grows. Nothing of the file is kept, and the error has none of it.
func readServiceSection(file config.PathSetting, f io.ReadCloser, service string) error {
	content, err := io.ReadAll(io.LimitReader(f, maxServiceFile+1))
	closeErr := closeFile(file, f)
	switch {
	case err != nil:
		return unreadFile(file, err)
	case closeErr != nil:
		return closeErr
	case len(content) > maxServiceFile:
		return errors.Errorf(serviceFileLong, file.Name, maxServiceFile)
	}
	found, err := hasServiceSection(content, service)
	if err != nil {
		// the only error of a scan of what was read, without its text
		return errors.Errorf(serviceLineLong, file.Name)
	}
	if !found {
		return errors.Errorf(serviceNotThere, file.Name)
	}
	return nil
}

// hasServiceSection tells whether a file of services has the section of a
// service, as the driver finds it (FindService of lib/pq): the first line that
// has the name between brackets, without the spaces around the line and around
// the name. A line has the limit of bufio.Scanner, for which the driver fails.
func hasServiceSection(content []byte, service string) (bool, error) {
	lines := bufio.NewScanner(bytes.NewReader(content))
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
