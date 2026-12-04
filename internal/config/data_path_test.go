package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidateLocalFilePath(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	insideAbs := filepath.Join(wd, "data", "x.pem")

	accept := []string{
		"",
		"  ",
		"data/nethernet/a.pem",
		"./x.pem",
		"xbox_token_a.json",
		insideAbs,
	}
	for _, p := range accept {
		if err := validateLocalFilePath("field", p); err != nil {
			t.Errorf("validateLocalFilePath(%q) = %v, want nil", p, err)
		}
	}

	reject := []string{
		"../x",
		"data/../../x",
		".",
		"data/..",
		"/etc/passwd",
		"/tmp/zz7429_id.log",
		"/var/tmp/zzv599_altB.log",
		"/www/wwwroot/jiasuip.zerohh.top/public/zz9531_wr.log",
		filepath.Join(filepath.Dir(wd), "x"),
		"a\x00b",
		"a\nb",
	}
	if runtime.GOOS == "windows" {
		reject = append(reject, `C:\Windows\x`)
	}
	for _, p := range reject {
		err := validateLocalFilePath("field", p)
		if err == nil {
			t.Errorf("validateLocalFilePath(%q) = nil, want error", p)
			continue
		}
		if !strings.Contains(err.Error(), "must stay inside the program directory") {
			t.Errorf("validateLocalFilePath(%q) error = %q, want the confinement message", p, err)
		}
	}
}

func TestServerConfigValidateRejectsOutsideDataPaths(t *testing.T) {
	nethernet := func() *ServerConfig {
		return &ServerConfig{
			ID: "nn", Name: "nn", Protocol: ProxyModeRakNet, ProxyMode: ProxyModeNetherNet,
			NetherNetListenAddr: "127.0.0.1:19999",
			NetherNetCertFile:   "cert.pem", NetherNetKeyFile: "key.pem",
			NetherNetUpstream: "https://127.0.0.1:443",
		}
	}

	badIdentity := nethernet()
	badIdentity.NetherNetIdentityFile = "/tmp/zz7429_id.log"
	err := badIdentity.Validate()
	if err == nil || !strings.Contains(err.Error(), "nethernet_identity_file") {
		t.Fatalf("nethernet identity Validate() = %v, want a nethernet_identity_file error", err)
	}

	badToken := &ServerConfig{
		ID: "x", Name: "x", Target: "127.0.0.1", Port: 19132,
		ListenAddr: "0.0.0.0:19132", Protocol: "raknet",
		XboxTokenPath: "/etc/passwd",
	}
	err = badToken.Validate()
	if err == nil || !strings.Contains(err.Error(), "xbox_token_path") {
		t.Fatalf("xbox token Validate() = %v, want a xbox_token_path error", err)
	}

	if err := nethernet().Validate(); err != nil {
		t.Fatalf("nethernet config with default paths Validate() = %v, want nil", err)
	}
	ok := &ServerConfig{
		ID: "ok", Name: "ok", Target: "127.0.0.1", Port: 19132,
		ListenAddr: "0.0.0.0:19132", Protocol: "raknet",
		XboxTokenPath: "tokens/xbox_a.json",
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("config with in-dir token path Validate() = %v, want nil", err)
	}
}

func TestConfigManagerLoadDisablesServerWithOutsideDataPath(t *testing.T) {
	bad := `{"id":"badpath","name":"badpath","target":"127.0.0.1","port":19133,"listen_addr":"0.0.0.0:19133","protocol":"raknet","enabled":true,"xbox_token_path":"/etc/passwd"}`
	path := invcfgWriteList(t, bad, invcfgOK1)
	mgr := invcfgLoad(t, path)

	badSrv, ok := mgr.GetServer("badpath")
	if !ok {
		t.Fatal("invalid server was dropped")
	}
	if badSrv.Enabled || badSrv.LoadError() == "" {
		t.Fatalf("badpath server = enabled %v loadErr %q, want disabled with a reason", badSrv.Enabled, badSrv.LoadError())
	}
	if !strings.Contains(badSrv.LoadError(), "xbox_token_path") {
		t.Fatalf("LoadError() = %q, want a xbox_token_path reason", badSrv.LoadError())
	}
	good, ok := mgr.GetServer("ok1")
	if !ok || !good.Enabled || good.LoadError() != "" {
		t.Fatalf("ok1 server = %+v ok=%v, want enabled and valid", good, ok)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(data), `"xbox_token_path":"/etc/passwd"`) {
		t.Fatalf("server_list.json was rewritten: %s", data)
	}
}
