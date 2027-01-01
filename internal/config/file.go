package config

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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

// FolderFS returns the files in the folder of a setting, for a library that
// reads them through an fs.FS, or nil for a setting without a value. A file is
// read when it is opened, as ReadFile does, so what is checked is what the
// library gets, also when the file was replaced since the last time. The error
// names the setting of the folder and the file in it, without the path of the
// folder. Only the folder itself can be listed (fs.ReadDir with "."): another
// folder in it is refused as a file.
func FolderFS(folder PathSetting, limit int) fs.FS {
	if folder.Path == "" {
		return nil
	}
	return &folderFS{
		folder: folder,
		limit:  limit,
	}
}

// folderFS is the fs.FS of FolderFS
type folderFS struct {
	folder PathSetting
	limit  int
}

// rootName is the name of the folder of an fs.FS in it
const rootName = "."

// Open implements fs.FS
func (f *folderFS) Open(name string) (fs.File, error) {
	// what is no fs.ValidPath, and what is another path on this system, such as
	// a name with a backslash on Windows
	local, err := filepath.Localize(name)
	if err != nil {
		return nil, errors.WithStack(&fs.PathError{
			Op:   "open",
			Path: name,
			Err:  fs.ErrInvalid,
		})
	}
	if name == rootName {
		dir, err := f.openFolder()
		if err != nil {
			return nil, err
		}
		return dir, nil
	}
	file := PathSetting{
		Name: fmt.Sprintf(folderFile, f.folder.Name, name),
		// not cleaned (filepath.Join): with a link before a "..", the clean
		// path is of another folder than the one that is listed
		Path: f.folder.Path + string(filepath.Separator) + local,
	}
	content, info, err := readFile(file, f.limit)
	if err != nil {
		return nil, err
	}
	return &readFSFile{
		Reader: bytes.NewReader(content),
		info:   info,
	}, nil
}

// ReadDir implements fs.ReadDirFS, for the folder itself. The entries have
// their fs.FileInfo already, since an error of a later Info would have the path;
// a file that is removed meanwhile is left out.
func (f *folderFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name != rootName {
		return nil, errors.WithStack(&fs.PathError{
			Op:   "readdir",
			Path: name,
			Err:  fs.ErrInvalid,
		})
	}
	dir, err := f.openFolder()
	if err != nil {
		return nil, err
	}
	infos, err := dir.Readdir(-1)
	closeErr := dir.Close()
	err = cmp.Or(err, closeErr)
	if err != nil {
		return nil, unreadFile(f.folder, err)
	}
	entries := make([]fs.DirEntry, 0, len(infos))
	for _, info := range infos {
		entries = append(entries, fs.FileInfoToDirEntry(info))
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int {
		return cmp.Compare(a.Name(), b.Name())
	})
	return entries, nil
}

// openFolder opens the folder to list it. What is not a folder is refused
// here: the error of its listing would have the path.
func (f *folderFS) openFolder() (*os.File, error) {
	dir, err := openNoWait(f.folder.Path)
	if err != nil {
		return nil, unreadFile(f.folder, err)
	}
	info, err := dir.Stat()
	if err == nil && !info.IsDir() {
		err = syscall.ENOTDIR
	}
	if err != nil {
		_ = dir.Close()
		return nil, unreadFile(f.folder, err)
	}
	return dir, nil
}

// readFSFile is a file of folderFS, which is read already
type readFSFile struct {
	*bytes.Reader
	info fs.FileInfo
}

// Stat implements fs.File
func (f *readFSFile) Stat() (fs.FileInfo, error) { return f.info, nil }

// Close implements fs.File
func (f *readFSFile) Close() error { return nil }

// ReadFile reads the file of a setting. It is opened once, without a wait
// for the writer of a pipe, and must be a regular file of limit bytes at
// most: no more than one byte after the limit is read, also of a file that
// grows. The error has the name of the setting and the cause, never the
// path and nothing of the file.
func ReadFile(file PathSetting, limit int) ([]byte, error) {
	content, _, err := readFile(file, limit)
	return content, err
}

// readFile is ReadFile, with what the file was when it was opened
func readFile(file PathSetting, limit int) ([]byte, fs.FileInfo, error) {
	f, err := openNoWait(file.Path)
	if err != nil {
		return nil, nil, unreadFile(file, err)
	}
	content, info, err := readOpened(file, f, limit)
	closeErr := f.Close()
	switch {
	case err != nil:
		return nil, nil, err
	case closeErr != nil:
		return nil, nil, unreadFile(file, closeErr)
	}
	return content, info, nil
}

// readOpened reads a file that readFile opened, after it looked at what was
// opened, which can be another file than the path named before
func readOpened(file PathSetting, f *os.File, limit int) ([]byte, fs.FileInfo, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, nil, unreadFile(file, err)
	}
	if info.IsDir() {
		return nil, nil, unreadFile(file, &fs.PathError{
			Op:   "read",
			Path: file.Path,
			Err:  syscall.EISDIR,
		})
	}
	err = fileError(file, info, int64(limit))
	if err != nil {
		return nil, nil, err
	}
	content, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, nil, unreadFile(file, err)
	}
	if len(content) > limit {
		return nil, nil, errors.Errorf(fileTooLong, file.Name, limit)
	}
	return content, info, nil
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
