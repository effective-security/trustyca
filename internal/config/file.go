package config

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/configloader"
)

// MaxFile is the longest file of the configuration that is read by its name,
// in bytes: the limit that configloader has for a file of a file:// value. No
// file of the configuration comes near it, and a file that does not end is
// not read as far as there is memory.
const MaxFile = 16 << 20

// What is said of a file of the configuration that is not read, with the
// name of its setting
const (
	fileWaits      = "%s: the file is a pipe or a device"
	fileNotRegular = "%s: the file is not a regular file"
	fileTooLong    = "%s: the file is longer than %d bytes"
	// the name of a file of a folder: the setting of the folder and the
	// name of the file in it
	folderFile = "%s: %s"
)

// CheckFile returns why the file of a setting must not be read by its name,
// as a library reads it: it is a pipe or a device, whose open or read can
// wait without end or never ends, another file that is not a regular one, or
// a file that is longer than limit bytes, which a reader that takes the file
// whole would hold in memory. The error has the name of the setting and
// never the path.
//
// A setting without a value, a file that is not there or cannot be looked
// at, and a folder pass: the reader has its own error for them. The file is
// found as the reader finds it, through a link. It is a check before the
// read, so a file that is replaced between the two is not checked; the
// operator names these files, and the process does not replace them.
// ReadFile is for a file that the caller reads itself.
func CheckFile(file PathSetting, limit int64) error {
	if file.Path == "" {
		return nil
	}
	info, err := os.Stat(file.Path)
	if err != nil || info.IsDir() {
		return nil
	}
	return fileError(file, info, limit)
}

// CheckFiles runs CheckFile on the settings in their order, and returns the
// error of the first one that is refused
func CheckFiles(files []PathSetting, limit int64) error {
	for _, file := range files {
		err := CheckFile(file, limit)
		if err != nil {
			return err
		}
	}
	return nil
}

// CheckFolder runs CheckFile on the files of the folder of a setting that
// its reader reads: reads tells them by their names. The error names the
// setting of the folder and the file in it, without the path of the folder.
// The folders in it are not looked into. A setting without a value and what
// is not a folder that can be listed pass: the reader has its own error for
// them, and does not open what is not a folder.
func CheckFolder(folder PathSetting, limit int64, reads func(name string) bool) error {
	if folder.Path == "" {
		return nil
	}
	info, err := os.Stat(folder.Path)
	if err != nil || !info.IsDir() {
		return nil
	}
	entries, err := os.ReadDir(folder.Path)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		name := entry.Name()
		if !reads(name) {
			continue
		}
		err = CheckFile(PathSetting{
			Name: fmt.Sprintf(folderFile, folder.Name, name),
			Path: filepath.Join(folder.Path, name),
		}, limit)
		if err != nil {
			return err
		}
	}
	return nil
}

// ReadFile reads the file of a setting. It is opened once, without a wait
// for the writer of a pipe, and must be a regular file of limit bytes at
// most: no more than one byte after the limit is read, also of a file that
// grows. The error has the name of the setting and the cause, never the
// path and nothing of the file.
func ReadFile(file PathSetting, limit int) ([]byte, error) {
	f, err := openNoWait(file.Path)
	if err != nil {
		return nil, unreadFile(file, err)
	}
	content, err := readOpened(file, f, limit)
	closeErr := f.Close()
	switch {
	case err != nil:
		return nil, err
	case closeErr != nil:
		return nil, unreadFile(file, closeErr)
	}
	return content, nil
}

// readOpened reads a file that ReadFile opened, after it looked at what was
// opened, which can be another file than the path named before
func readOpened(file PathSetting, f *os.File, limit int) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, unreadFile(file, err)
	}
	if info.IsDir() {
		return nil, unreadFile(file, &fs.PathError{
			Op:   "read",
			Path: file.Path,
			Err:  syscall.EISDIR,
		})
	}
	err = fileError(file, info, int64(limit))
	if err != nil {
		return nil, err
	}
	content, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, unreadFile(file, err)
	}
	if len(content) > limit {
		return nil, errors.Errorf(fileTooLong, file.Name, limit)
	}
	return content, nil
}

// ReadValueFile reads the file that a value of the configuration names with
// file://, as ReadFile does and MaxFile at most. It is the reader of such
// values for configloader (Factory.WithFileReader, Expander.ReadFile), whose
// own reader waits for a pipe. The reader is not told the setting, so the
// error names the reference, with the path that the value has.
func ReadValueFile(name string) ([]byte, error) {
	return ReadFile(PathSetting{
		Name: configloader.FileSource + name,
		Path: name,
	}, MaxFile)
}

// fileError returns why a file that is there and is not a folder is not
// read: for its kind or its length
func fileError(file PathSetting, info fs.FileInfo, limit int64) error {
	mode := info.Mode()
	switch {
	case mode&(fs.ModeNamedPipe|fs.ModeDevice|fs.ModeCharDevice) != 0:
		return errors.Errorf(fileWaits, file.Name)
	case !mode.IsRegular():
		return errors.Errorf(fileNotRegular, file.Name)
	case info.Size() > limit:
		return errors.Errorf(fileTooLong, file.Name, limit)
	}
	return nil
}

// unreadFile returns the error of a file that cannot be read, with the name
// of the setting and the cause, without the path (UnreadPathError)
func unreadFile(file PathSetting, err error) error {
	var perr *fs.PathError
	if errors.As(err, &perr) {
		return errors.WithMessagef(perr.Err, pathUnread, file.Name)
	}
	return errors.WithMessagef(err, pathUnread, file.Name)
}
