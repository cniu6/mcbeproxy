package proxy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveUDPSpeederBinaryPathRejectsArbitrary(t *testing.T) {
	cases := []string{
		"cmd.exe",
		`C:\Windows\System32\cmd.exe`,
		"/bin/sh",
		`\\server\share\speederv2.exe`,
	}
	for _, p := range cases {
		if _, err := resolveUDPSpeederBinaryPath(p); err == nil {
			t.Errorf("resolveUDPSpeederBinaryPath(%q) = nil, want error", p)
		}
	}
	if runtime.GOOS == "windows" {
		if _, err := resolveUDPSpeederBinaryPath(`//server/share/speederv2.exe`); err == nil {
			t.Error("resolveUDPSpeederBinaryPath(//server/share/speederv2.exe) = nil on windows, want error")
		}
	}
}

func TestResolveUDPSpeederBinaryPathAcceptsSpeederv2(t *testing.T) {
	dir := t.TempDir()
	name := "speederv2"
	if runtime.GOOS == "windows" {
		name = "speederv2.exe"
	}
	bin := filepath.Join(dir, name)
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := resolveUDPSpeederBinaryPath(bin)
	if err != nil {
		t.Fatalf("resolveUDPSpeederBinaryPath(%q) = %v", bin, err)
	}
	if !strings.HasSuffix(filepath.Base(got), name) {
		t.Fatalf("resolved = %q", got)
	}
}

func TestResolveUDPSpeederBinaryPathRejectsNonRegular(t *testing.T) {
	dir := t.TempDir()
	name := "speederv2"
	if runtime.GOOS == "windows" {
		name = "speederv2.exe"
	}
	// A directory named like the binary is not a regular file.
	if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveUDPSpeederBinaryPath(filepath.Join(dir, name)); err == nil {
		t.Fatal("directory named speederv2 should be rejected")
	}
}
