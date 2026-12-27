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

// driverStatsKey tells that the driver looks at a key before it opens the
// certificate
const driverStatsKey = true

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
	home, ok := userHome()
	if !ok {
		return ""
	}
	return filepath.Join(home, ".postgresql")
}

// homeFolder is the folder of homeFile as the messages have it
const homeFolder = "~/"

// What the errors of a service have of its default file, and of a user without a
// home for it
const (
	defaultServiceFile = "the file " + serviceFileName + " of the home folder of the user"
	homeNotKnown       = "no home folder of the user is known"
)

// homeFile returns the path of a default file of the driver that is not one of
// the TLS, or an empty string when it finds no home
func homeFile(name string) string {
	home, _ := userHome()
	if home == "" {
		return ""
	}
	return filepath.Join(home, name)
}

// userHome returns the home of the user as the driver finds it (Home of lib/pq):
// the one of the environment, or the one that the system has for the user. ok is
// false for a user without an entry in the system. The home of an entry can be
// empty: the driver then has no file of homeFile, and takes the folder of
// its other files under the current one.
func userHome() (home string, ok bool) {
	home, _ = os.UserHomeDir()
	if home != "" {
		return home, true
	}
	current, err := user.Current()
	if err != nil {
		return "", false
	}
	return current.HomeDir, true
}

// openNoWait opens a file to read it. The open of a pipe without a writer ends at
// once.
func openNoWait(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// isNullDevice tells whether a file is the null device: the same file as the
// one the platform names
func isNullDevice(_ string, info fs.FileInfo) bool {
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(info, null)
}
