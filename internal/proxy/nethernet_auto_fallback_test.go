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
)

func TestNetherNetAutoFallsBackToRakNetAfterSetupFailures(t *testing.T) {
	var offers atomic.Int32
	r := compatRelay(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"name":"target"}`)
			return
		}
		offers.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	probe := func() int {
		rec := httptest.NewRecorder()
		r.handleProbe(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/join", nil))
		return rec.Code
	}
	offer := func() int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/join/1", strings.NewReader("v=0\r\n"))
		req.SetPathValue("networkID", "1")
		r.handleOffer(rec, req)
		return rec.Code
	}
	if got := probe(); got != http.StatusOK {
		t.Fatalf("healthy probe status=%d, want 200", got)
	}
	for i := 0; i < netherNetRelayFailureThreshold; i++ {
		if got := offer(); got != http.StatusInternalServerError {
			t.Fatalf("failing offer %d status=%d, want upstream 500", i, got)
		}
	}
	if got := probe(); got != http.StatusServiceUnavailable {
		t.Fatalf("degraded probe status=%d, want 503 so clients fall back to RakNet", got)
	}
	before := offers.Load()
	if got := offer(); got != http.StatusServiceUnavailable || offers.Load() != before {
		t.Fatalf("degraded offer status=%d, upstream hits %d->%d", got, before, offers.Load())
	}
	r.healthMu.Lock()
	r.degradedUntil = time.Now().Add(-time.Second)
	r.healthMu.Unlock()
	if got := probe(); got != http.StatusOK {
		t.Fatalf("probe after cooldown status=%d, want NetherNet preferred again", got)
	}
}

func TestNetherNetProbeKeepsKnownGoodTargetThroughTransientFailure(t *testing.T) {
	var broken atomic.Bool
	r := compatRelay(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if broken.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"name":"target"}`)
	}))
	probe := func() int {
		rec := httptest.NewRecorder()
		r.handleProbe(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/join", nil))
		return rec.Code
	}
	if got := probe(); got != http.StatusOK {
		t.Fatalf("healthy probe status=%d, want 200", got)
	}
	broken.Store(true)
	r.wg.Add(1)
	r.probeUpstream()
	if got := probe(); got != http.StatusOK {
		t.Fatalf("one failed probe status=%d, want last known-good 200", got)
	}
	r.upstreamMu.Lock()
	r.lastGoodAt = time.Now().Add(-netherNetRelayProbeGrace - time.Second)
	r.upstreamMu.Unlock()
	r.wg.Add(1)
	r.probeUpstream()
	if got := probe(); got != http.StatusServiceUnavailable {
		t.Fatalf("stale target status=%d, want 503", got)
	}
}

func TestNetherNetSessionsWithoutMediaDegradeNetherNet(t *testing.T) {
	r := compatRelay(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	for i := 0; i < netherNetRelayFailureThreshold; i++ {
		answer := fmt.Sprintf("v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:silent%d\r\na=identity:silent-%d\r\na=candidate:1 1 udp 1 127.0.0.1 %d typ host\r\n", i, i, target.LocalAddr().(*net.UDPAddr).Port)
		req := httptest.NewRequest(http.MethodPost, "http://"+r.udp.LocalAddr().String()+"/v1/join/silent", nil)
		if _, err := r.bridge(context.Background(), req, answer); err != nil {
			t.Fatal(err)
		}
	}
	r.sessions.Range(func(_, v any) bool {
		r.closeSession(v.(*netherNetSession), "client never reached the relay")
		return true
	})
	if !r.degraded(time.Now()) {
		t.Fatal("sessions that never delivered media did not degrade NetherNet")
	}
}
