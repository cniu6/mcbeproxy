package proxy

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"mcpeserverproxy/internal/config"
	"mcpeserverproxy/internal/db"
	"mcpeserverproxy/internal/session"
)

// fakeACLManager is a configurable ACLManager for ACL gate tests. It counts
// settings lookups separately from blacklist/access evaluations so tests can
// assert "allowed without evaluating".
type fakeACLManager struct {
	settings    *db.ACLSettings
	settingsErr error

	blacklist map[string]string // display name -> ban reason
	denied    map[string]bool   // CheckAccessWithError denies these names

	mu           sync.Mutex
	settingsCall int
	checkCalls   int
	blacklistHit int
}

func (m *fakeACLManager) CheckAccess(playerName, _ string) (bool, string) {
	allowed, reason, _ := m.CheckAccessWithError(playerName, "")
	return allowed, reason
}

func (m *fakeACLManager) CheckAccessWithError(playerName, _ string) (bool, string, error) {
	m.mu.Lock()
	m.checkCalls++
	m.mu.Unlock()
	if m.denied[playerName] {
		reason := ""
		if m.settings != nil {
			reason = m.settings.WhitelistMessage
		}
		return false, reason, nil
	}
	return true, "", nil
}

func (m *fakeACLManager) IsBlacklisted(playerName, _ string) (bool, *db.BlacklistEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if reason, ok := m.blacklist[playerName]; ok {
		m.blacklistHit++
		return true, &db.BlacklistEntry{DisplayName: playerName, Reason: reason, Enabled: true}
	}
	return false, nil
}

func (m *fakeACLManager) GetSettings(_ string) (*db.ACLSettings, error) {
	m.mu.Lock()
	m.settingsCall++
	m.mu.Unlock()
	return m.settings, m.settingsErr
}

func (m *fakeACLManager) counts() (settings, checks, blacklist int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settingsCall, m.checkCalls, m.blacklistHit
}

func newACLTestProxy(t *testing.T, mgr ACLManager) (*RawUDPProxy, *session.SessionManager) {
	t.Helper()
	sm := session.NewSessionManager(time.Hour)
	cfg := &config.ServerConfig{
		ID:         "acl-test",
		Target:     "127.0.0.1",
		Port:       19132,
		ListenAddr: "127.0.0.1:0",
		ProxyMode:  "raw_udp",
	}
	p := NewRawUDPProxy(cfg.ID, cfg, nil, sm)
	p.aclManager = mgr
	return p, sm
}

func aclTestClientInfo(p *RawUDPProxy, fresh bool) *rawUDPClientInfo {
	clientAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	ci := newRawUDPTestClient(p, clientAddr, newCountingPacketConn())
	if fresh {
		ci.openConnAt.Store(time.Now().UnixNano())
	}
	return ci
}

func kickText(ci *rawUDPClientInfo) string {
	ci.mu.Lock()
	defer ci.mu.Unlock()
	return ci.kickMessage
}

func whitelistSettings() *db.ACLSettings {
	return &db.ACLSettings{
		BlacklistEnabled: false,
		WhitelistEnabled: true,
		DefaultMessage:   "你已被封禁",
		WhitelistMessage: "你不在白名单中",
	}
}

func blacklistOnlySettings() *db.ACLSettings {
	return &db.ACLSettings{
		BlacklistEnabled: true,
		WhitelistEnabled: false,
		DefaultMessage:   "你已被封禁",
		WhitelistMessage: "你不在白名单中",
	}
}

// TestRawUDPACLFreshWhitelistDeadlineRejects: a fresh client (saw
// OpenConnectionRequest) whose Login never parses past the window is kicked
// like a whitelist denial once the time-based check fires.
func TestRawUDPACLFreshWhitelistDeadlineRejects(t *testing.T) {
	mgr := &fakeACLManager{settings: whitelistSettings()}
	p, sm := newACLTestProxy(t, mgr)
	ci := aclTestClientInfo(p, true)
	ci.openConnAt.Store(time.Now().Add(-RawUDPLoginParseWindow - time.Second).UnixNano())
	sess, _ := sm.GetOrCreate(ci.sessionKey, "acl-test")

	packet := rawUDPClonePacket([]byte{0x80, 0x00, 0x00, 0x00, 0xfe})
	if p.handlePacketWithLoginCheck(packet, ci) {
		t.Fatal("expected fresh unverified client to be rejected under whitelist")
	}
	putRawUDPBuffer(packet)

	if !ci.kicked.Load() {
		t.Fatal("client was not marked kicked")
	}
	if msg := kickText(ci); !strings.Contains(msg, "无法验证玩家身份") {
		t.Fatalf("kick message = %q, want identity-verification text", msg)
	}
	if sess.DisconnectStatus != "whitelist" {
		t.Fatalf("session disconnect status = %q, want whitelist", sess.DisconnectStatus)
	}
}

// TestRawUDPACLFreshWhitelistParseFailureRejects covers all three
// finishLoginParse failure reasons routing to the same rejection.
func TestRawUDPACLFreshWhitelistParseFailureRejects(t *testing.T) {
	for _, reason := range []string{"login_not_found", "budget_exhausted", "unknown_compression"} {
		t.Run(reason, func(t *testing.T) {
			mgr := &fakeACLManager{settings: whitelistSettings()}
			p, sm := newACLTestProxy(t, mgr)
			ci := aclTestClientInfo(p, true)
			sess, _ := sm.GetOrCreate(ci.sessionKey, "acl-test")

			p.finishLoginParse(ci, reason)

			if !ci.kicked.Load() {
				t.Fatal("client was not marked kicked after failed login parse")
			}
			if msg := kickText(ci); !strings.Contains(msg, "无法验证玩家身份") {
				t.Fatalf("kick message = %q, want identity-verification text", msg)
			}
			if sess.DisconnectStatus != "whitelist" {
				t.Fatalf("session disconnect status = %q, want whitelist", sess.DisconnectStatus)
			}
		})
	}
}

// TestRawUDPACLNotFreshStaysFailOpen: a mid-session client (no OpenConnection
// ever seen) keeps the historical fail-open behavior even when parsing fails.
func TestRawUDPACLNotFreshStaysFailOpen(t *testing.T) {
	mgr := &fakeACLManager{settings: whitelistSettings()}
	p, _ := newACLTestProxy(t, mgr)
	ci := aclTestClientInfo(p, false) // openConnAt stays 0

	p.finishLoginParse(ci, "login_not_found")
	if ci.kicked.Load() {
		t.Fatal("mid-session client must not be kicked by the fresh-handshake rule")
	}
	if msg := kickText(ci); msg != "" {
		t.Fatalf("unexpected kick message %q", msg)
	}
}

// TestRawUDPACLBlacklistOnlyFreshWarnsOnce: blacklist-only stays fail-open but
// flags the client for the rate-limited warning.
func TestRawUDPACLBlacklistOnlyFreshWarnsOnce(t *testing.T) {
	mgr := &fakeACLManager{settings: blacklistOnlySettings()}
	p, _ := newACLTestProxy(t, mgr)
	ci := aclTestClientInfo(p, true)

	p.finishLoginParse(ci, "login_not_found")
	if ci.kicked.Load() {
		t.Fatal("blacklist-only must stay fail-open")
	}
	if !ci.aclUnobservedWarned.Load() {
		t.Fatal("expected unobserved-login warning flag to be set")
	}
	if p.lastACLUnobservedWarnAt.Load() == 0 {
		t.Fatal("expected server-level warn timestamp to be set")
	}
}

// TestRawUDPACLWhitelistLoginOnListForwarded / NotOnListDenied exercise the
// real parseable-Login path through processLoginPhasePacket.
func TestRawUDPACLWhitelistLoginForwarded(t *testing.T) {
	for _, tc := range []struct {
		name     string
		denied   bool
		wantKick bool
	}{
		{name: "on list forwarded", denied: false},
		{name: "not on list denied", denied: true, wantKick: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &fakeACLManager{
				settings: whitelistSettings(),
				denied:   map[string]bool{testPlayerName: tc.denied},
			}
			p, _ := newACLTestProxy(t, mgr)
			ci := aclTestClientInfo(p, true)

			chainJWT := buildChainJWT(t, testPlayerName, testPlayerUUID, testPlayerXUID)
			chainData := buildStandardChainJSON(t, []string{chainJWT})
			connReq := buildConnectionRequestBytes(chainData, []byte(buildClientDataJWT(t, "ignored")))
			batch := buildLoginBatch(connReq)
			loginGamePacket := wrapGamePacket(t, 0xff, batch)
			loginFrame := wrapRakNetReliablePayloadForRawUDPTest(loginGamePacket)

			p.processLoginPhasePacket(ci, rawUDPClonePacket(loginFrame), ci.clientAddr)

			if tc.wantKick {
				if !ci.kicked.Load() {
					t.Fatal("whitelist-denied login was not kicked")
				}
				select {
				case <-ci.upstreamWriteCh:
					t.Fatal("denied login packet must not be forwarded upstream")
				case <-time.After(50 * time.Millisecond):
				}
			} else {
				if ci.kicked.Load() {
					t.Fatalf("allowed login was kicked: %q", kickText(ci))
				}
				select {
				case got := <-ci.upstreamWriteCh:
					putRawUDPBuffer(got)
				case <-time.After(2 * time.Second):
					t.Fatal("allowed login packet was not forwarded upstream")
				}
			}
		})
	}
}

// TestEvaluateACLBlacklistDefaultMessage pins the shared decision helper:
// DefaultMessage wins over the entry's own reason when blacklist is enabled.
func TestEvaluateACLBlacklistDefaultMessage(t *testing.T) {
	settings := blacklistOnlySettings()
	settings.DefaultMessage = "默认封禁语"
	mgr := &fakeACLManager{settings: settings, blacklist: map[string]string{"Bad": "自定义原因"}}

	d := evaluateACL(mgr, settings, "srv", "Bad")
	if d.Allowed || d.Kind != "blacklist" {
		t.Fatalf("decision = %+v", d)
	}
	if d.Reason != "默认封禁语" {
		t.Fatalf("reason = %q, want DefaultMessage", d.Reason)
	}
	if !strings.Contains(d.Message, "Bad") || !strings.Contains(d.Message, "默认封禁语") {
		t.Fatalf("message = %q", d.Message)
	}
}

// TestNetherNetACLCheck covers the RawUDPProxy-supplied offer gate decision
// matrix (the relay mechanics are covered in nethernet_relay_acl_test.go).
func TestNetherNetACLCheck(t *testing.T) {
	verified := netherNetIdentityObservation{Status: "verified_signaling", DisplayName: "Player1"}
	unverified := netherNetIdentityObservation{Status: "unverified", ReasonCode: "bad_signature"}

	t.Run("nil manager allows", func(t *testing.T) {
		p, _ := newACLTestProxy(t, nil)
		if ok, _ := p.netherNetACLCheck(verified); !ok {
			t.Fatal("nil ACL manager must allow")
		}
	})

	t.Run("both disabled allows without evaluating", func(t *testing.T) {
		mgr := &fakeACLManager{settings: &db.ACLSettings{BlacklistEnabled: false, WhitelistEnabled: false}}
		p, _ := newACLTestProxy(t, mgr)
		if ok, _ := p.netherNetACLCheck(verified); !ok {
			t.Fatal("ACL disabled must allow")
		}
		_, checks, _ := mgr.counts()
		if checks != 0 {
			t.Fatalf("manager evaluated %d times despite ACL disabled", checks)
		}
	})

	t.Run("verified blacklisted denied", func(t *testing.T) {
		mgr := &fakeACLManager{settings: blacklistOnlySettings(), blacklist: map[string]string{"Bad": "封禁原因"}}
		p, _ := newACLTestProxy(t, mgr)
		ok, reason := p.netherNetACLCheck(netherNetIdentityObservation{Status: "verified_signaling", DisplayName: "Bad"})
		// DefaultMessage ("你已被封禁") wins over the entry's own reason.
		if ok || reason != "你已被封禁" {
			t.Fatalf("ok=%v reason=%q", ok, reason)
		}
	})

	t.Run("verified whitelist not listed denied", func(t *testing.T) {
		mgr := &fakeACLManager{settings: whitelistSettings(), denied: map[string]bool{"Stranger": true}}
		p, _ := newACLTestProxy(t, mgr)
		ok, _ := p.netherNetACLCheck(netherNetIdentityObservation{Status: "verified_signaling", DisplayName: "Stranger"})
		if ok {
			t.Fatal("non-listed verified identity must be denied under whitelist")
		}
	})

	t.Run("verified whitelist listed allowed", func(t *testing.T) {
		mgr := &fakeACLManager{settings: whitelistSettings(), denied: map[string]bool{"Other": true}}
		p, _ := newACLTestProxy(t, mgr)
		if ok, _ := p.netherNetACLCheck(netherNetIdentityObservation{Status: "verified_signaling", DisplayName: "Player1"}); !ok {
			t.Fatal("listed verified identity must be allowed")
		}
	})

	t.Run("unverified whitelist denied", func(t *testing.T) {
		mgr := &fakeACLManager{settings: whitelistSettings()}
		p, _ := newACLTestProxy(t, mgr)
		ok, reason := p.netherNetACLCheck(unverified)
		if ok || !strings.Contains(reason, "whitelist: signaling identity not verified") || !strings.Contains(reason, "bad_signature") {
			t.Fatalf("ok=%v reason=%q", ok, reason)
		}
	})

	t.Run("unverified blacklist-only allowed", func(t *testing.T) {
		mgr := &fakeACLManager{settings: blacklistOnlySettings()}
		p, _ := newACLTestProxy(t, mgr)
		if ok, _ := p.netherNetACLCheck(unverified); !ok {
			t.Fatal("unverified identity under blacklist-only must be allowed")
		}
	})
}
