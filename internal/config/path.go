package config

import (
	"io/fs"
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

// pathUnread is said of a file of a setting that cannot be read, with the
// name of the setting and before the error of the operating system
const pathUnread = "%s: unable to read file"

// PathSetting is a setting that names a file or a folder
type PathSetting struct {
	// Name is the name of the setting in the configuration, for the errors
	Name string
	// Path is the value of the setting
	Path string
}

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
// may show as a path, unless the setting is one of a secret, such as a key
// (UnreadPathError).
func CheckPath(setting, value string) error {
	if strings.ContainsFunc(value, unicode.IsControl) {
		return errors.Errorf(pathHasControl, setting)
	}
	if len(value) > MaxPathLen {
		return errors.Errorf(pathTooLong, setting, MaxPathLen)
	}
	return nil
}

// CheckPaths runs CheckPath on the settings in their order, and returns the
// error of the first one that is refused
func CheckPaths(settings []PathSetting) error {
	for _, s := range settings {
		err := CheckPath(s.Name, s.Path)
		if err != nil {
			return err
		}
	}
	return nil
}

// UnreadPathError returns the error of what read the files of the settings.
// When err is the one of the operating system for the file of a setting, or the
// one of ReadTLSFile, it is replaced by the name of the setting and the cause,
// without the path: the path of a file that was not read is the value of the
// setting as it is, and a secret written where the name of its file belongs,
// such as a key, is one line that passes CheckPath. Any other error is returned
// as it is.
func UnreadPathError(settings []PathSetting, err error) error {
	var perr *fs.PathError
	if !errors.As(err, &perr) {
		return err
	}
	for _, s := range settings {
		if s.Path != "" && s.Path == perr.Path {
			return unreadFile(s, perr)
		}
	}
	return err
}
