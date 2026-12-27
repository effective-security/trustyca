package appcontainer

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// driverStatsKey: the driver does not look at a key before it opens the
// certificate on Windows
const driverStatsKey = false

// isKeyModeRefused: the driver does not look at the mode of a key on Windows
func isKeyModeRefused(fs.FileInfo) bool {
	return false
}

// isPassfileModeRefused: the driver does not look at the mode of the file of
// the passwords on Windows
func isPassfileModeRefused(fs.FileInfo) bool {
	return false
}

// driverFolder is the folder of driverHome as the messages have it
const driverFolder = `%APPDATA%\postgresql\`

// driverHome returns the folder of the default files of the TLS of the driver,
// or an empty string when it finds none
func driverHome() string {
	data := os.Getenv("APPDATA")
	if data == "" {
		return ""
	}
	return filepath.Join(data, "postgresql")
}

// homeFolder is the folder of homeFile as the messages have it
const homeFolder = driverFolder

// What the errors of a service have of its default file, and of a user without a
// folder for it
const (
	defaultServiceFile = `the file postgresql\` + serviceFileName + " of the folder named by APPDATA"
	homeNotKnown       = "APPDATA is not set or is empty"
)

// homeFile returns the path of a default file of the driver that is not one of
// the TLS, or an empty string when it finds no home. On Windows the folder is
// the one of the files of the TLS.
func homeFile(name string) string {
	home := driverHome()
	if home == "" {
		return ""
	}
	return filepath.Join(home, name)
}

// openNoWait opens a file to read it. The open of a pipe does not wait for its
// other end on Windows: it fails when there is none.
func openNoWait(path string) (*os.File, error) {
	return os.Open(path)
}

// nullDevicePath is the null device as a device path
const nullDevicePath = `\\.\` + os.DevNull

// isNullDevice tells whether a file is the null device, by its name: a device
// and a pipe have no identity on Windows that tells them apart, so the console
// would be the same file as the null device. Any other device is one whose
// open can wait.
func isNullDevice(path string, info fs.FileInfo) bool {
	if info.Mode()&fs.ModeDevice == 0 {
		return false
	}
	return strings.EqualFold(path, os.DevNull) || strings.EqualFold(path, nullDevicePath)
}
