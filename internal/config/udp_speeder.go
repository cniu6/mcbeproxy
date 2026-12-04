package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// udpSpeederBinaryNamePattern restricts udp_speeder binary_path basenames to
// the speederv2 family so a config value cannot point exec.Command at an
// arbitrary program.
var udpSpeederBinaryNamePattern = regexp.MustCompile(`(?i)^speederv2([_-][A-Za-z0-9._-]+)?(\.exe)?$`)

const (
	maxUDPSpeederExtraArgs    = 32
	maxUDPSpeederFieldBytes   = 256
	maxUDPSpeederBinaryPathLn = 4096
)

// ValidateUDPSpeederBinaryPath validates an explicit udp_speeder binary_path.
// An empty path means auto-discovery and is always valid. Otherwise the path
// must not contain control characters, must not be a Windows UNC/device or
// drive-relative path, and its basename must look like a speederv2 binary.
func ValidateUDPSpeederBinaryPath(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if len(path) > maxUDPSpeederBinaryPathLn {
		return errors.New("udp_speeder.binary_path is too long")
	}
	if hasControlChars(path) {
		return errors.New("udp_speeder.binary_path contains control characters")
	}
	if runtime.GOOS == "windows" && isWindowsUnsafeBinaryPath(path) {
		return fmt.Errorf("udp_speeder.binary_path %q is not allowed", path)
	}
	base := filepath.Base(filepath.Clean(path))
	if !udpSpeederBinaryNamePattern.MatchString(base) {
		return fmt.Errorf("udp_speeder.binary_path basename %q must match speederv2[variant][.exe]", base)
	}
	return nil
}

// isWindowsUnsafeBinaryPath reports whether path is a UNC/device path or a
// drive-relative path (C:foo) on Windows.
func isWindowsUnsafeBinaryPath(path string) bool {
	if strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") {
		return true
	}
	// Drive-relative form: single letter, colon, then no path separator
	// ("C:foo", "C:"). Drive-absolute forms ("C:\\foo", "C:/foo") are fine.
	if len(path) >= 2 && path[1] == ':' && isASCIILetter(path[0]) {
		return len(path) == 2 || (path[2] != '\\' && path[2] != '/')
	}
	return false
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// validateUDPSpeederExtraArgs enforces the extra_args limits: at most 32
// entries, each at most 256 bytes and free of NUL/CR/LF.
func validateUDPSpeederExtraArgs(args []string) error {
	if len(args) > maxUDPSpeederExtraArgs {
		return fmt.Errorf("udp_speeder.extra_args: at most %d entries, got %d", maxUDPSpeederExtraArgs, len(args))
	}
	for i, arg := range args {
		if len(arg) > maxUDPSpeederFieldBytes {
			return fmt.Errorf("udp_speeder.extra_args[%d] exceeds %d bytes", i, maxUDPSpeederFieldBytes)
		}
		if strings.ContainsAny(arg, "\x00\r\n") {
			return fmt.Errorf("udp_speeder.extra_args[%d] contains NUL/CR/LF", i)
		}
	}
	return nil
}

// validateUDPSpeederSecret checks Key/FEC style fields: at most 256 bytes and
// no control characters.
func validateUDPSpeederSecret(name, value string) error {
	if len(value) > maxUDPSpeederFieldBytes {
		return fmt.Errorf("udp_speeder.%s exceeds %d bytes", name, maxUDPSpeederFieldBytes)
	}
	if hasControlChars(value) {
		return fmt.Errorf("udp_speeder.%s contains control characters", name)
	}
	return nil
}
