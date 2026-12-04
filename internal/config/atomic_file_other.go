//go:build !windows

package config

import (
	"fmt"
	"os"
)

// replaceFile atomically replaces path with tmpPath. On POSIX systems rename
// is atomic and replaces an existing destination.
func replaceFile(tmpPath, path string) error {
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("failed to rename temp file into place: %w", err)
	}
	return nil
}
