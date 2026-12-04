package config

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// APIListen is the API server listen address from config.json "api_port".
// The zero value means "not configured" (port 0).
//
// An empty host (":8080", "0.0.0.0:8080", "[::]:8080") or a bare port number
// means all interfaces and marshals back to a JSON number so existing config
// files and the dashboard keep working. A specific IP or localhost binds only
// that address and marshals as "host:port".
type APIListen struct {
	host string // "" means all interfaces
	port int
}

// UnmarshalJSON accepts a JSON number (8080), a numeric string ("8080"), or a
// listen address (":8080", "0.0.0.0:8080", "[::]:8080", "127.0.0.1:8080",
// "[::1]:8080", "localhost:8080"). localhost maps to 127.0.0.1.
func (a *APIListen) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "null" {
		return nil
	}
	if len(s) >= 2 && s[0] == '"' {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		return a.parseString(strings.TrimSpace(str))
	}
	port, err := parseAPIPort(s)
	if err != nil {
		return fmt.Errorf("api_port: %w", err)
	}
	a.host, a.port = "", port
	return nil
}

// MarshalJSON emits a JSON number for all-interfaces binds and a "host:port"
// string for specific-address binds.
func (a APIListen) MarshalJSON() ([]byte, error) {
	if a.IsAllInterfaces() {
		return json.Marshal(a.port)
	}
	return json.Marshal(net.JoinHostPort(a.host, strconv.Itoa(a.port)))
}

func (a *APIListen) parseString(s string) error {
	if s == "" {
		return fmt.Errorf("api_port: empty listen address")
	}
	if isDigits(s) {
		port, err := parseAPIPort(s)
		if err != nil {
			return fmt.Errorf("api_port: %w", err)
		}
		a.host, a.port = "", port
		return nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("api_port: invalid listen address %q", s)
	}
	if !isDigits(portStr) {
		return fmt.Errorf("api_port: invalid port in %q", s)
	}
	port, err := parseAPIPort(portStr)
	if err != nil {
		return fmt.Errorf("api_port: %w", err)
	}
	normalized, all := normalizeAPIHost(host)
	if normalized == "" && !all {
		return fmt.Errorf("api_port: hostname %q is not allowed (only localhost or an IP address)", host)
	}
	a.host, a.port = normalized, port
	return nil
}

func parseAPIPort(s string) (int, error) {
	port, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("port must be between 1 and 65535, got %d", port)
	}
	return port, nil
}

// normalizeAPIHost maps a SplitHostPort host part to its canonical bind host.
// all=true means the address binds every interface (stored as "").
func normalizeAPIHost(host string) (string, bool) {
	switch {
	case host == "":
		return "", true
	case strings.EqualFold(host, "localhost"):
		return "127.0.0.1", false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", false
	}
	if ip.IsUnspecified() {
		return "", true
	}
	return ip.String(), false
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Port returns the TCP port, or 0 when unset.
func (a APIListen) Port() int { return a.port }

// Host returns the bind host, or "" when listening on all interfaces.
func (a APIListen) Host() string { return a.host }

// Addr returns the address to pass to net.Listen: ":PORT" for all interfaces,
// "host:PORT" for a specific bind.
func (a APIListen) Addr() string {
	if a.host == "" {
		return fmt.Sprintf(":%d", a.port)
	}
	return net.JoinHostPort(a.host, strconv.Itoa(a.port))
}

// String returns the same address as Addr.
func (a APIListen) String() string { return a.Addr() }

// IsAllInterfaces reports whether the API listens on every interface.
func (a APIListen) IsAllInterfaces() bool { return a.host == "" }
