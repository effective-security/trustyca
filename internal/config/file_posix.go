//go:build !windows

package config

import (
	"os"
	"syscall"
)

// openNoWait opens a file to read it. The open of a pipe without a writer
// ends at once.
func openNoWait(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
