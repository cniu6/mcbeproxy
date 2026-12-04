package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	invcfgOK1 = `{"id":"ok1","name":"ok1","target":"127.0.0.1","port":19132,"listen_addr":"0.0.0.0:19132","protocol":"raknet","enabled":true}`
	invcfgOK2 = `{"id":"ok2","name":"ok2","target":"127.0.0.1","port":19134,"listen_addr":"0.0.0.0:19134","protocol":"raknet","enabled":true}`
	invcfgBad = `{"id":"bad","name":"bad","target":"127.0.0.1","port":19133,"listen_addr":"0.0.0.0:19133","protocol":"raknet","enabled":true,"udp_speeder":{"enabled":true,"remote_addr":"127.0.0.1:1","binary_path":"sh"}}`
)

func invcfgWriteList(t *testing.T, entries ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server_list.json")
	if err := os.WriteFile(path, []byte("["+strings.Join(entries, ",")+"]"), 0o600); err != nil {
		t.Fatalf("write server list: %v", err)
	}
	return path
}

func invcfgLoad(t *testing.T, path string) *ConfigManager {
	t.Helper()
	mgr, err := NewConfigManager(path)
	if err != nil {
		t.Fatalf("NewConfigManager: %v", err)
	}
	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	return mgr
}

func TestConfigManagerLoadIsolatesInvalidServer(t *testing.T) {
	mgr := invcfgLoad(t, invcfgWriteList(t, invcfgOK1, invcfgBad, invcfgOK2))

	if got := mgr.ServerCount(); got != 3 {
		t.Fatalf("ServerCount() = %d, want 3", got)
	}
	for _, id := range []string{"ok1", "ok2"} {
		srv, ok := mgr.GetServer(id)
		if !ok || !srv.Enabled || srv.LoadError() != "" {
			t.Fatalf("server %s = %+v ok=%v, want enabled and valid", id, srv, ok)
		}
	}
	bad, ok := mgr.GetServer("bad")
	if !ok {
		t.Fatal("invalid server was dropped")
	}
	if bad.Enabled {
		t.Fatal("invalid server must be loaded disabled")
	}
	if !strings.Contains(bad.LoadError(), "speederv2") {
		t.Fatalf("LoadError() = %q, want the udp_speeder.binary_path reason", bad.LoadError())
	}
	if dto := bad.ToDTO("stopped", 0); dto.ConfigError != bad.LoadError() {
		t.Fatalf("DTO ConfigError = %q, want %q", dto.ConfigError, bad.LoadError())
	}
}

func TestConfigManagerReloadKeepsPreviousConfigWhenEditIsInvalid(t *testing.T) {
	path := invcfgWriteList(t, invcfgOK1)
	mgr := invcfgLoad(t, path)

	invalidEdit := `{"id":"ok1","name":"ok1","target":"127.0.0.1","port":19999,"listen_addr":"0.0.0.0:19999","protocol":"raknet","enabled":true,"udp_speeder":{"enabled":true,"remote_addr":"127.0.0.1:1","binary_path":"sh"}}`
	if err := os.WriteFile(path, []byte("["+invalidEdit+"]"), 0o600); err != nil {
		t.Fatalf("rewrite server list: %v", err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	srv, ok := mgr.GetServer("ok1")
	if !ok || srv.Port != 19132 || !srv.Enabled || srv.LoadError() != "" {
		t.Fatalf("server after invalid edit = %+v ok=%v, want the previous valid config (port 19132, enabled)", srv, ok)
	}
}

func TestConfigManagerSaveKeepsInvalidEntry(t *testing.T) {
	path := invcfgWriteList(t, invcfgOK1, invcfgBad)
	mgr := invcfgLoad(t, path)

	if err := mgr.UpdateServerProxyOutbound("ok1", ""); err != nil {
		t.Fatalf("UpdateServerProxyOutbound: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	var saved []map[string]any
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatalf("parse saved file: %v", err)
	}
	var bad map[string]any
	for _, entry := range saved {
		if entry["id"] == "bad" {
			bad = entry
		}
	}
	if len(saved) != 2 || bad == nil {
		t.Fatalf("saved file = %s, want both servers kept", data)
	}
	if bad["enabled"] != false {
		t.Fatalf("saved invalid entry enabled = %v, want false", bad["enabled"])
	}
	speeder, _ := bad["udp_speeder"].(map[string]any)
	if speeder["binary_path"] != "sh" {
		t.Fatalf("saved invalid entry lost its udp_speeder settings: %v", bad["udp_speeder"])
	}
}

func TestConfigManagerLoadRejectsEntryWithoutID(t *testing.T) {
	mgr, err := NewConfigManager(invcfgWriteList(t, `{"name":"x","target":"127.0.0.1","port":19132,"listen_addr":"0.0.0.0:19132","protocol":"raknet","enabled":true}`))
	if err != nil {
		t.Fatalf("NewConfigManager: %v", err)
	}
	if err := mgr.Load(); err == nil || !strings.Contains(err.Error(), "without id") {
		t.Fatalf("Load() error = %v, want a missing id error", err)
	}
}

func TestConfigManagerUpdateServerClearsLoadError(t *testing.T) {
	mgr := invcfgLoad(t, invcfgWriteList(t, invcfgBad))

	fixed, ok := mgr.GetServer("bad")
	if !ok {
		t.Fatal("bad server missing")
	}
	fixed.UDPSpeeder = nil
	fixed.Enabled = true
	if err := mgr.UpdateServer("bad", fixed); err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}
	got, _ := mgr.GetServer("bad")
	if got.LoadError() != "" || !got.Enabled {
		t.Fatalf("after fix: enabled=%v loadErr=%q, want enabled and valid", got.Enabled, got.LoadError())
	}
}
