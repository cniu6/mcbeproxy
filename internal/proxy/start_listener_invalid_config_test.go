package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mcpeserverproxy/internal/config"
)

func TestStartListenerRefusesInvalidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server_list.json")
	entry := `[{"id":"bad","name":"bad","target":"127.0.0.1","port":19133,"listen_addr":"0.0.0.0:19133","protocol":"raknet","enabled":true,"udp_speeder":{"enabled":true,"remote_addr":"127.0.0.1:1","binary_path":"sh"}}]`
	if err := os.WriteFile(path, []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr, err := config.NewConfigManager(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg, ok := mgr.GetServer("bad")
	if !ok {
		t.Fatal("bad server missing after load")
	}

	p := &ProxyServer{}
	err = p.startListener(cfg)
	if err == nil || !strings.Contains(err.Error(), "invalid configuration") {
		t.Fatalf("startListener() error = %v, want an invalid configuration refusal", err)
	}
	if len(p.listeners) != 0 {
		t.Fatalf("listener registered for an invalid config: %d", len(p.listeners))
	}
}
