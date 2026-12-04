package config

import (
	"encoding/json"
	"testing"
)

func TestAPIListenUnmarshalAccepted(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		wantAddr string
		wantPort int
		all      bool
	}{
		{"number", `8080`, ":8080", 8080, true},
		{"numeric string", `"8080"`, ":8080", 8080, true},
		{"empty host", `":8080"`, ":8080", 8080, true},
		{"ipv4 any", `"0.0.0.0:8080"`, ":8080", 8080, true},
		{"ipv6 any", `"[::]:8080"`, ":8080", 8080, true},
		{"ipv4 loopback", `"127.0.0.1:8080"`, "127.0.0.1:8080", 8080, false},
		{"ipv6 loopback", `"[::1]:8080"`, "[::1]:8080", 8080, false},
		{"localhost", `"localhost:8080"`, "127.0.0.1:8080", 8080, false},
		{"localhost upper", `"LOCALHOST:9090"`, "127.0.0.1:9090", 9090, false},
		{"specific ipv4", `"192.168.1.5:8081"`, "192.168.1.5:8081", 8081, false},
		{"max port", `65535`, ":65535", 65535, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var a APIListen
			if err := json.Unmarshal([]byte(tc.input), &a); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.input, err)
			}
			if a.Addr() != tc.wantAddr {
				t.Fatalf("Addr() = %q, want %q", a.Addr(), tc.wantAddr)
			}
			if a.Port() != tc.wantPort {
				t.Fatalf("Port() = %d, want %d", a.Port(), tc.wantPort)
			}
			if a.IsAllInterfaces() != tc.all {
				t.Fatalf("IsAllInterfaces() = %v, want %v", a.IsAllInterfaces(), tc.all)
			}
		})
	}
}

func TestAPIListenUnmarshalRejected(t *testing.T) {
	inputs := []string{
		`0`, `-1`, `65536`, `70000`, `"0"`, `"65536"`, `"abc"`, `""`,
		`"example.com:8080"`, `"foo.local:8080"`, `"127.0.0.1"`, `"127.0.0.1:"`,
		`":0"`, `":65536"`, `"localhost"`, `"[::1]"`, `"::8080"`, `"1.2.3.4.5:80"`,
		`"127.0.0.1:abc"`, `"127.0.0.1:+80"`, `true`, `{}`, `[]`,
	}
	for _, in := range inputs {
		t.Run(in, func(t *testing.T) {
			var a APIListen
			if err := json.Unmarshal([]byte(in), &a); err == nil {
				t.Fatalf("unmarshal %s unexpectedly succeeded: %+v", in, a)
			}
		})
	}
}

func TestAPIListenMarshalRoundTrip(t *testing.T) {
	// All-interfaces marshals as a JSON number.
	var all APIListen
	if err := json.Unmarshal([]byte(`"0.0.0.0:8080"`), &all); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "8080" {
		t.Fatalf("marshal all-interfaces = %s, want 8080", data)
	}
	var back APIListen
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.Addr() != ":8080" || !back.IsAllInterfaces() {
		t.Fatalf("round trip = %+v", back)
	}

	// Specific host marshals as "host:port" string.
	var specific APIListen
	if err := json.Unmarshal([]byte(`"[::1]:8080"`), &specific); err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(specific)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `"[::1]:8080"` {
		t.Fatalf("marshal specific = %s, want \"[::1]:8080\"", data)
	}
	var back2 APIListen
	if err := json.Unmarshal(data, &back2); err != nil {
		t.Fatal(err)
	}
	if back2.Addr() != "[::1]:8080" || back2.IsAllInterfaces() {
		t.Fatalf("round trip = %+v", back2)
	}
}

func TestAPIListenNullIsNoop(t *testing.T) {
	var a APIListen
	a.host, a.port = "", 8080
	if err := json.Unmarshal([]byte(`null`), &a); err != nil {
		t.Fatal(err)
	}
	if a.Port() != 8080 {
		t.Fatalf("null reset port: %+v", a)
	}
}

func TestGlobalConfigDefaultAPIPort(t *testing.T) {
	gc := DefaultGlobalConfig()
	if gc.APIPort.Addr() != ":8080" || !gc.APIPort.IsAllInterfaces() {
		t.Fatalf("default api_port = %q", gc.APIPort.Addr())
	}
}

func TestGlobalConfigAPIPortFromJSON(t *testing.T) {
	var gc GlobalConfig
	if err := json.Unmarshal([]byte(`{"api_port":"127.0.0.1:8080"}`), &gc); err != nil {
		t.Fatal(err)
	}
	if gc.APIPort.Addr() != "127.0.0.1:8080" {
		t.Fatalf("api_port = %q", gc.APIPort.Addr())
	}
}
