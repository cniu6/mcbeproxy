package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mcpeserverproxy/internal/db"
)

// stubNetherNetVerifier returns a fixed identity observation regardless of
// the offer bytes.
type stubNetherNetVerifier struct {
	obs netherNetIdentityObservation
	err error
}

func (s *stubNetherNetVerifier) VerifyOffer(context.Context, []byte) (netherNetIdentityObservation, error) {
	return s.obs, s.err
}

// aclRelayFixture builds a compat relay whose upstream counts POST /v1/join
// offers and answers them with a bridgeable SDP answer (media listener included).
func aclRelayFixture(t *testing.T, settings *db.ACLSettings, blacklist map[string]string, denied map[string]bool) (*netherNetRelay, *fakeACLManager, *RawUDPProxy, *atomic.Int32, string) {
	t.Helper()
	media, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = media.Close() })

	posts := &atomic.Int32{}
	offer := string(iceTestSDP("client", "client-password")) + "a=identity:client-identity-fixture\r\n"
	answer := string(iceTestSDP("acl", "acl-fixture")) + fmt.Sprintf("a=identity:target-identity-fixture\r\na=candidate:1 1 udp 1 127.0.0.1 %d typ host\r\n", media.LocalAddr().(*net.UDPAddr).Port)

	r := compatRelay(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		posts.Add(1)
		w.Header().Set("Content-Type", "application/sdp")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, answer)
	}))

	mgr := &fakeACLManager{settings: settings, blacklist: blacklist, denied: denied}
	p, _ := newACLTestProxy(t, mgr)
	r.accessChecker = p.netherNetACLCheck
	return r, mgr, p, posts, offer
}

func postNetherNetOffer(t *testing.T, r *netherNetRelay, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:21111/v1/join/fixture", strings.NewReader(body))
	request.SetPathValue("networkID", "fixture")
	response := httptest.NewRecorder()
	r.handleOffer(response, request)
	return response
}

func verifiedIdentity(name string) netherNetIdentityObservation {
	return netherNetIdentityObservation{Status: "verified_signaling", DisplayName: name, ReasonCode: "ok"}
}

func TestNetherNetRelayACLVerifiedBlacklistedDenied(t *testing.T) {
	r, _, _, posts, offer := aclRelayFixture(t, blacklistOnlySettings(), map[string]string{"Bad": "封禁原因"}, nil)
	r.verifier = &stubNetherNetVerifier{obs: verifiedIdentity("Bad")}

	resp := postNetherNetOffer(t, r, offer)
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", resp.Code)
	}
	if got := posts.Load(); got != 0 {
		t.Fatalf("denied offer reached upstream %d times", got)
	}
	if r.failStreak != 0 {
		t.Fatalf("ACL denial must not touch failStreak, got %d", r.failStreak)
	}
}

func TestNetherNetRelayACLVerifiedWhitelistMatrix(t *testing.T) {
	t.Run("not listed denied", func(t *testing.T) {
		r, _, _, posts, offer := aclRelayFixture(t, whitelistSettings(), nil, map[string]bool{"Stranger": true})
		r.verifier = &stubNetherNetVerifier{obs: verifiedIdentity("Stranger")}
		resp := postNetherNetOffer(t, r, offer)
		if resp.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d, want 503", resp.Code)
		}
		if posts.Load() != 0 {
			t.Fatal("denied offer reached upstream")
		}
	})

	t.Run("listed forwarded", func(t *testing.T) {
		r, _, _, posts, offer := aclRelayFixture(t, whitelistSettings(), nil, map[string]bool{"Other": true})
		r.verifier = &stubNetherNetVerifier{obs: verifiedIdentity("Player1")}
		resp := postNetherNetOffer(t, r, offer)
		if resp.Code < 200 || resp.Code >= 300 {
			t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
		}
		if posts.Load() != 1 {
			t.Fatalf("allowed offer did not reach upstream (posts=%d)", posts.Load())
		}
	})
}

func TestNetherNetRelayACLUnverifiedMatrix(t *testing.T) {
	unverified := netherNetIdentityObservation{Status: "unverified", ReasonCode: "bad_signature"}

	t.Run("whitelist denied", func(t *testing.T) {
		r, _, _, posts, _ := aclRelayFixture(t, whitelistSettings(), nil, nil)
		r.verifier = &stubNetherNetVerifier{obs: unverified}
		resp := postNetherNetOffer(t, r, "v=0\r\n")
		if resp.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d, want 503", resp.Code)
		}
		if posts.Load() != 0 {
			t.Fatal("denied offer reached upstream")
		}
	})

	t.Run("blacklist-only forwarded", func(t *testing.T) {
		r, _, _, posts, offer := aclRelayFixture(t, blacklistOnlySettings(), nil, nil)
		r.verifier = &stubNetherNetVerifier{obs: unverified}
		resp := postNetherNetOffer(t, r, offer)
		if resp.Code < 200 || resp.Code >= 300 {
			t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
		}
		if posts.Load() != 1 {
			t.Fatalf("unverified offer under blacklist-only must be forwarded (posts=%d)", posts.Load())
		}
	})
}

func TestNetherNetRelayACLDisabledAndNilManagerForwarded(t *testing.T) {
	t.Run("both disabled", func(t *testing.T) {
		r, mgr, _, posts, offer := aclRelayFixture(t, &db.ACLSettings{BlacklistEnabled: false, WhitelistEnabled: false}, nil, nil)
		r.verifier = &stubNetherNetVerifier{obs: verifiedIdentity("Anyone")}
		resp := postNetherNetOffer(t, r, offer)
		if resp.Code < 200 || resp.Code >= 300 {
			t.Fatalf("status=%d", resp.Code)
		}
		if posts.Load() != 1 {
			t.Fatal("offer not forwarded")
		}
		_, checks, _ := mgr.counts()
		if checks != 0 {
			t.Fatalf("ACL evaluated %d times despite both lists disabled", checks)
		}
	})

	t.Run("nil manager", func(t *testing.T) {
		p, _ := newACLTestProxy(t, nil) // aclManager stays nil
		r, _, _, posts, offer := aclRelayFixture(t, whitelistSettings(), nil, nil)
		r.accessChecker = p.netherNetACLCheck
		r.verifier = &stubNetherNetVerifier{obs: verifiedIdentity("Anyone")}
		resp := postNetherNetOffer(t, r, offer)
		if resp.Code < 200 || resp.Code >= 300 {
			t.Fatalf("status=%d", resp.Code)
		}
		if posts.Load() != 1 {
			t.Fatal("nil ACL manager must allow the offer")
		}
	})
}

func TestNetherNetRelayACLCheckerInjectedAfterStartHonored(t *testing.T) {
	r, _, _, posts, offer := aclRelayFixture(t, blacklistOnlySettings(), map[string]string{"Late": "晚到的封禁"}, nil)
	r.verifier = &stubNetherNetVerifier{obs: verifiedIdentity("Late")}
	// No checker at construction time; inject a denying one now.
	r.accessChecker = func(netherNetIdentityObservation) (bool, string) {
		return false, "injected denial"
	}
	resp := postNetherNetOffer(t, r, offer)
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", resp.Code)
	}
	if posts.Load() != 0 {
		t.Fatal("post-start injected checker was not honored")
	}
}

func TestNetherNetRelayACLDenialsDoNotDegrade(t *testing.T) {
	r, _, _, _, _ := aclRelayFixture(t, whitelistSettings(), nil, nil)
	r.verifier = &stubNetherNetVerifier{obs: netherNetIdentityObservation{Status: "unverified", ReasonCode: "x"}}
	r.accessChecker = func(netherNetIdentityObservation) (bool, string) {
		return false, "denied"
	}
	for i := 0; i < netherNetRelayFailureThreshold+3; i++ {
		resp := postNetherNetOffer(t, r, "v=0\r\n")
		if resp.Code != http.StatusServiceUnavailable {
			t.Fatalf("denial %d: status=%d", i, resp.Code)
		}
	}
	if r.failStreak != 0 {
		t.Fatalf("failStreak=%d after ACL denials, want 0", r.failStreak)
	}
	if r.degraded(time.Now()) {
		t.Fatal("relay degraded after ACL denials")
	}
}

func TestNetherNetRelayACLDoesNotGateProbe(t *testing.T) {
	r, _, _, _, _ := aclRelayFixture(t, whitelistSettings(), nil, nil)
	r.accessChecker = func(netherNetIdentityObservation) (bool, string) {
		return false, "denied"
	}
	response := httptest.NewRecorder()
	r.handleProbe(response, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/join", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET probe status=%d, want 200 — probe must not be ACL-gated", response.Code)
	}
}
