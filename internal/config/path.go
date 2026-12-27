package config

import (
	"strings"
	"unicode"

	"github.com/cockroachdb/errors"
)

// MaxPathLen is the longest value of a setting that names a file or a
// folder, in bytes: the usual limit of a path of a file system
const MaxPathLen = 4096

// What CheckPath refuses a value for, with the name of the setting
const (
	pathNotExpected = "%s: a path is expected, not the content of a file: "
	pathHasControl  = pathNotExpected + "the value has a line break or another control character"
	pathTooLong     = pathNotExpected + "the value is longer than %d bytes"
)

// CheckPath refuses the value of a setting that names a file or a folder
// when the value cannot be the path that the operator meant: it has a line
// break or another control character, or it is longer than MaxPathLen. Such
// a value is the content of a file and not its name: the configuration
// loader replaces a value that is a file://, env:// or secret:// reference
// by what the reference gives, and what reads the setting as a path would
// then put the content, a key or a credential, into the error of the
// operating system.
//
// The error has the name of the setting and never its value. An empty value
// passes: whether a setting is required is not checked here. It is a check
// of the form of the value, not of the existence of the file, so it is made
// before the value is used, and what passes it is one line that an error
// may show as a path.
func CheckPath(setting, value string) error {
	if strings.ContainsFunc(value, unicode.IsControl) {
		return errors.Errorf(pathHasControl, setting)
	}
	if len(value) > MaxPathLen {
		return errors.Errorf(pathTooLong, setting, MaxPathLen)
	}
	return nil
}
