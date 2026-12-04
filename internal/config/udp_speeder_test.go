package config

import (
	"runtime"
	"strings"
	"testing"
)

func TestValidateUDPSpeederBinaryPath(t *testing.T) {
	accept := []string{
		"",
		"   ",
		"speederv2",
		"speederv2.exe",
		"SPEEDERV2.EXE",
		"Speederv2_amd64",
		"speederv2_x86.exe",
		"speederv2-v2",
		"speederv2_beta.1",
		"./speederv2",
		"sub/dir/speederv2",
		"C:/tools/speederv2.exe",
	}
	for _, p := range accept {
		if err := ValidateUDPSpeederBinaryPath(p); err != nil {
			t.Errorf("ValidateUDPSpeederBinaryPath(%q) = %v, want nil", p, err)
		}
	}
	if runtime.GOOS == "windows" {
		for _, p := range []string{`C:\tools\speederv2.exe`, `D:\speederv2_x64.exe`} {
			if err := ValidateUDPSpeederBinaryPath(p); err != nil {
				t.Errorf("ValidateUDPSpeederBinaryPath(%q) = %v on windows, want nil", p, err)
			}
		}
	}

	reject := []string{
		"cmd.exe",
		`C:\Windows\System32\cmd.exe`,
		"/bin/sh",
		"/usr/bin/env",
		`\\server\share\speederv2.exe`,
		"speederv2.exe.exe",
		"xspeederv2",
		"speederv2x",
		"my_speederv2",
		"speederv2_",
		"speederv2 .exe",
		"speederv2\x00.exe",
		"speederv2\n.exe",
		"speederv2\t.exe",
	}
	for _, p := range reject {
		if err := ValidateUDPSpeederBinaryPath(p); err == nil {
			t.Errorf("ValidateUDPSpeederBinaryPath(%q) = nil, want error", p)
		}
	}

	if runtime.GOOS == "windows" {
		winReject := []string{
			`//server/share/speederv2.exe`,
			`\\.\C:\speederv2.exe`,
			`\\?\C:\speederv2.exe`,
			`C:foo\speederv2.exe`,
			`C:speederv2.exe`,
			`d:relative`,
		}
		for _, p := range winReject {
			if err := ValidateUDPSpeederBinaryPath(p); err == nil {
				t.Errorf("ValidateUDPSpeederBinaryPath(%q) = nil on windows, want error", p)
			}
		}
	}
}

func TestUDPSpeederConfigValidateHardening(t *testing.T) {
	base := func() *UDPSpeederConfig {
		return &UDPSpeederConfig{
			Enabled:    true,
			RemoteAddr: "127.0.0.1:4096",
		}
	}

	if err := base().Validate(); err != nil {
		t.Fatalf("baseline validate: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*UDPSpeederConfig)
		wantErr bool
	}{
		{"bad binary", func(c *UDPSpeederConfig) { c.BinaryPath = "cmd.exe" }, true},
		{"bad binary path", func(c *UDPSpeederConfig) { c.BinaryPath = `/bin/sh` }, true},
		{"key control char", func(c *UDPSpeederConfig) { c.Key = "abc\x01def" }, true},
		{"key too long", func(c *UDPSpeederConfig) { c.Key = strings.Repeat("k", 257) }, true},
		{"key at limit", func(c *UDPSpeederConfig) { c.Key = strings.Repeat("k", 256) }, false},
		{"fec control char", func(c *UDPSpeederConfig) { c.FEC = "20:10\x7f" }, true},
		{"too many extra args", func(c *UDPSpeederConfig) {
			c.ExtraArgs = make([]string, 33)
			for i := range c.ExtraArgs {
				c.ExtraArgs[i] = "x"
			}
		}, true},
		{"extra arg too long", func(c *UDPSpeederConfig) { c.ExtraArgs = []string{strings.Repeat("a", 257)} }, true},
		{"extra arg NUL", func(c *UDPSpeederConfig) { c.ExtraArgs = []string{"a\x00b"} }, true},
		{"extra arg CRLF", func(c *UDPSpeederConfig) { c.ExtraArgs = []string{"a\r\nb"} }, true},
		{"extra arg ok", func(c *UDPSpeederConfig) { c.ExtraArgs = []string{"-v", "--flag=value"} }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mutate(cfg)
			err := cfg.Validate()
			if tc.wantErr && err == nil {
				t.Fatal("expected validation error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}
