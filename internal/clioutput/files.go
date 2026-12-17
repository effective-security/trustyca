package clioutput

import (
	"os"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/fileutil/resolve"
)

// Files holds exclusive reservations in the order supplied to Reserve.
type Files struct {
	files []*os.File
}

const publicMode = 0644

// Reserve opens every destination before issuance. Exclusive creation
// also catches aliases of earlier paths and dangling symlinks.
func Reserve(paths ...string) (*Files, error) {
	f := new(Files)
	for _, path := range paths {
		out, err := os.OpenFile(resolve.ExpandPath(path), os.O_CREATE|os.O_WRONLY|os.O_EXCL, publicMode)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				err = errors.Errorf("file exists and is not replaced: %s", path)
			} else {
				err = errors.Wrapf(err, "unable to create the file %s", path)
			}
			f.Release(&err)
			return nil, err
		}
		f.files = append(f.files, out)
	}
	return f, nil
}

// checkPath prevents reporting success or deleting a replacement if a
// destination was moved while the command waited for the RPC.
func checkPath(file *os.File) error {
	opened, err := file.Stat()
	if err != nil {
		return errors.WithMessage(err, "unable to inspect output")
	}
	current, err := os.Lstat(file.Name())
	if err != nil {
		return errors.WithMessage(err, "unable to find output")
	}
	if !os.SameFile(opened, current) {
		return errors.Errorf("output path changed: %s", file.Name())
	}
	return nil
}

// Release closes and removes unused reservations. Defer it with a pointer
// to the command's return error to retain any cleanup errors.
func (f *Files) Release(result *error) {
	for _, file := range f.files {
		err := checkPath(file)
		if err == nil {
			err = errors.WithMessage(os.Remove(file.Name()), "unable to remove unused output")
		}
		if err = errors.Join(err, errors.WithMessage(file.Close(), "unable to close output")); err != nil {
			*result = errors.Join(*result, err)
		}
	}
	f.files = nil
}

// Write saves each PEM, including an empty intermediate chain. Once an
// RPC succeeded keep the output for recovery, even if one write fails.
func (f *Files) Write(texts ...string) error {
	if len(texts) != len(f.files) {
		return errors.New("one PEM value is required per output file")
	}
	var result error
	for i, file := range f.files {
		text := texts[i]
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		_, err := file.WriteString(text)
		result = errors.Join(result,
			errors.WithMessage(err, "unable to write output"),
			checkPath(file),
			errors.WithMessage(file.Close(), "unable to close output"),
		)
	}
	f.files = nil
	return result
}
