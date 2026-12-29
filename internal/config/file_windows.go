package config

import "os"

// openNoWait opens a file to read it. The open of a pipe does not wait for
// its other end on Windows: it fails when there is none.
func openNoWait(path string) (*os.File, error) {
	return os.Open(path)
}
