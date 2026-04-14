package server

import (
	"os"
	"path/filepath"
	"strings"
)

// WebDirAllowed validates WEB_DIR before it is mounted as a static root.
func WebDirAllowed(dir string) (bool, string) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return false, "empty path"
	}

	cleaned := filepath.Clean(trimmed)
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return false, "unable to resolve absolute path"
	}

	vol := filepath.VolumeName(abs)
	withoutVol := strings.TrimPrefix(abs, vol)
	withoutVol = strings.ReplaceAll(withoutVol, "\\", "/")
	withoutVol = strings.TrimSpace(withoutVol)

	if withoutVol == "/" || withoutVol == "" {
		return false, "filesystem root is not allowed"
	}

	lower := strings.ToLower(withoutVol)
	if lower == "/tmp" || lower == "/var/tmp" {
		return false, "temp directory roots are not allowed"
	}
	if lower == "/home" || lower == "/users" {
		return false, "home directory roots are not allowed"
	}
	if home, err := os.UserHomeDir(); err == nil {
		homeAbs := filepath.Clean(home)
		if strings.EqualFold(abs, homeAbs) {
			return false, "home directory path is not allowed"
		}
	}
	return true, "allowed"
}
