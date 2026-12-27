package appcontainer

import (
	"io/fs"
	"os"
	"path/filepath"
)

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
