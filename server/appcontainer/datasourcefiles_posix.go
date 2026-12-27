//go:build !windows

package appcontainer

import (
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
)

// The bits of the mode of a file for which the driver does not use it. The
// ones of the file of the passwords are those of lib/pq, which does not look at
// the right of the group to execute.
const (
	keyModeBits      fs.FileMode = 0o777 &^ 0o600
	rootKeyModeBits  fs.FileMode = 0o777 &^ 0o640
	passfileModeBits fs.FileMode = 0o167
)

// isKeyModeRefused tells whether the driver refuses a key for its mode
func isKeyModeRefused(info fs.FileInfo) bool {
	refused := keyModeBits
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid == 0 {
		refused = rootKeyModeBits
	}
	return info.Mode()&refused != 0
}

// isPassfileModeRefused tells whether the driver skips the file of the
// passwords for its mode
func isPassfileModeRefused(info fs.FileInfo) bool {
	return info.Mode()&passfileModeBits != 0
}

// driverFolder is the folder of driverHome as the messages have it
const driverFolder = "~/.postgresql/"

// driverHome returns the folder of the default files of the TLS of the driver,
// or an empty string when it finds none
func driverHome() string {
	return inUserHome(".postgresql")
}

// driverPassfileName is the path of driverPassfile as the messages have it
const driverPassfileName = "~/.pgpass"

// driverPassfile returns the path of the default file of the passwords of the
// driver, or an empty string when it finds none
func driverPassfile() string {
	return inUserHome(".pgpass")
}

// inUserHome returns the path of a file in the home of the user as the driver
// finds it (Home of lib/pq): the one of the environment, or the one that the
// system has for the user. It is empty when neither has one, as for a user
// without an entry in the system.
func inUserHome(name string) string {
	home, _ := os.UserHomeDir()
	if home == "" {
		current, err := user.Current()
		if err != nil {
			return ""
		}
		home = current.HomeDir
	}
	return filepath.Join(home, name)
}
