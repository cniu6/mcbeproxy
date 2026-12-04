//go:build windows

package config

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
)

// replaceFile atomically replaces path with tmpPath using MoveFileEx with
// MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH. Unlike os.Rename on
// Windows it does not fail when the destination exists, and it does not need
// the remove-then-rename fallback that opened a window where the file was
// missing. It retries briefly on sharing violations (antivirus/indexer locks).
func replaceFile(tmpPath, path string) error {
	from, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return fmt.Errorf("failed to encode temp path: %w", err)
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("failed to encode destination path: %w", err)
	}

	const flags = windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		lastErr = windows.MoveFileEx(from, to, flags)
		if lastErr == nil {
			return nil
		}
		if !errors.Is(lastErr, windows.ERROR_ACCESS_DENIED) &&
			!errors.Is(lastErr, windows.ERROR_SHARING_VIOLATION) {
			break
		}
		// 10-50ms backoff between retries.
		time.Sleep(time.Duration(10*(attempt+1)) * time.Millisecond)
	}
	if lastErr != nil {
		return fmt.Errorf("failed to replace %s with %s: %w", path, tmpPath, lastErr)
	}
	return nil
}
