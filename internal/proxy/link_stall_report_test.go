package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcpeserverproxy/internal/config"
	"mcpeserverproxy/internal/logger"
)

// ---------- fixtures ----------

func stallReportTestSample(at time.Time, upPkts, dnPkts, upBytes, dnBytes int64) linkSample {
	return linkSample{
		At:          at,
		UpPackets:   upPkts,
		DownPackets: dnPkts,
		UpBytes:     upBytes,
		DownBytes:   dnBytes,
	}
}

func stallReportTestCapture() linkStallCapture {
	trigger := time.Date(2026, 3, 1, 8, 13, 56, 120000000, time.UTC)
	c := linkStallCapture{
		Event:       "evt-1",
		Server:      "srv1",
		ID:          "flow-1",
		Protocol:    "raknet",
		Client:      "1.2.3.4:5000",
		Route:       "direct",
		Target:      "5.6.7.8:19132",
		TriggeredAt: trigger,
		Phase:       "after",
		Outcome:     "traffic_resumed",
		Reasons:     []string{"both_silent", "target_gap_observed"},
	}
	c.Before = []linkSample{
		stallReportTestSample(trigger.Add(-10*time.Second), 100, 200, 10000, 20000),
		stallReportTestSample(trigger.Add(-5*time.Second), 400, 800, 40000, 80000),
		stallReportTestSample(trigger, 700, 1500, 70000, 150000),
	}
	c.Samples = []linkSample{
		stallReportTestSample(trigger.Add(2*time.Second), 900, 1900, 90000, 190000),
		stallReportTestSample(trigger.Add(5*time.Second), 1100, 2300, 110000, 230000),
	}
	return c
}

// ---------- renderer tests ----------

func TestRenderLinkStallReportDirectRaknet(t *testing.T) {
	c := stallReportTestCapture()
	out := renderLinkStallReport(c, linkNodesSection{Note: "none (direct route)"})

	if !strings.Contains(out, "UDP link stall report | server=srv1 proto=raknet client=1.2.3.4:5000 target=5.6.7.8:19132 id=flow-1") {
		t.Fatalf("missing report header:\n%s", out)
	}
	if !strings.Contains(out, "  route    : direct") {
		t.Fatalf("missing direct route:\n%s", out)
	}
	if !strings.Contains(out, "reasons=both_silent,target_gap_observed  outcome=traffic_resumed  window=-10s..+5s") {
		t.Fatalf("missing trigger line:\n%s", out)
	}
	if !strings.Contains(out, "08:13:56.120") {
		t.Fatalf("missing trigger timestamp:\n%s", out)
	}
	// 5 timeline rows: -10, -5, *0, +2, +5
	rows := strings.Split(out, "\n")
	var timelineRows int
	var sawStar, sawFirstDash bool
	for _, r := range rows {
		if strings.HasPrefix(r, "             ") && (strings.Contains(r, " -") || strings.Contains(r, " +") || strings.Contains(r, "*")) {
			timelineRows++
			if strings.Contains(r, "*") {
				sawStar = true
			}
			if strings.Contains(r, "-10.0") {
				// first row must show '-' placeholders for rate/delta columns
				dashes := 0
				for _, f := range strings.Fields(r) {
					if f == "-" {
						dashes++
					}
				}
				if dashes >= 6 {
					sawFirstDash = true
				}
			}
		}
	}
	if timelineRows != 5 {
		t.Fatalf("expected 5 timeline rows, got %d:\n%s", timelineRows, out)
	}
	if !sawStar {
		t.Fatalf("trigger row not marked with '*':\n%s", out)
	}
	if !sawFirstDash {
		t.Fatalf("first timeline row missing '-' rates:\n%s", out)
	}
	if !strings.Contains(out, "  nodes    : none (direct route)") {
		t.Fatalf("missing nodes note:\n%s", out)
	}
	if !strings.Contains(out, "transport counters may be shared with other players") {
		t.Fatalf("missing note:\n%s", out)
	}
}

func TestRenderLinkStallReportNethernetChain(t *testing.T) {
	c := stallReportTestCapture()
	c.Protocol = "nethernet"
	c.Route = "chain-a"
	last := c.Samples[len(c.Samples)-1]
	last.Transport = []linkTransportSample{
		{ID: "t1", Layer: "proxy", HopIndex: 0, HopName: "hy2-a", HopProtocol: "hysteria2", Received: 10, Delivered: 9, Dropped: 1, Queue: 2, QueueBytes: 100},
		{ID: "t2", Layer: "proxy", HopIndex: 1, HopName: "ss-b", HopProtocol: "shadowsocks", Received: 8, Delivered: 8, Dropped: 0, Queue: 0, RemoteClosed: true},
	}
	last.TransportTruncated = false
	c.Samples[len(c.Samples)-1] = last

	out := renderLinkStallReport(c, linkNodesSection{Note: "none (direct route)"})
	if !strings.Contains(out, "proto=nethernet") {
		t.Fatalf("proto field wrong:\n%s", out)
	}
	if !strings.Contains(out, "  route    : hy2-a > ss-b") {
		t.Fatalf("route line should show hop chain:\n%s", out)
	}
	if !strings.Contains(out, "#1 hysteria2 hy2-a proxy recv=10 deliv=9 drop=1 queue=2") {
		t.Fatalf("missing hop #1:\n%s", out)
	}
	if !strings.Contains(out, "#2 shadowsocks ss-b proxy recv=8 deliv=8 drop=0 queue=0 [remote_closed]") {
		t.Fatalf("missing hop #2 with flag:\n%s", out)
	}
}

func TestRenderLinkStallReportNodesSection(t *testing.T) {
	section := linkNodesSection{
		Rows: []linkNodeSnapshot{
			{Name: "node-a", Kind: "route", TCPms: 87, UDPms: 95, HTTPms: -1, Healthy: true, HasHealth: true, Conns: 3,
				Window: linkNodeLatencyWindow{N: 6, Min: 85, Avg: 98, Max: 140}, HasWindow: true},
			{Name: "node-b", Kind: "group", TCPms: 200, UDPms: 500, HTTPms: 50, Healthy: false, HasHealth: true, Conns: 1,
				Window: linkNodeLatencyWindow{N: 4, Min: 400, Avg: 450, Max: 900, Fails: 2}, HasWindow: true, Anomaly: true},
			{Name: "node-c", Kind: "group", TCPms: -1, UDPms: -1, HTTPms: -1, HasHealth: false, Conns: 0},
		},
		More: 5,
	}
	out := renderLinkStallReport(stallReportTestCapture(), section)
	if !strings.Contains(out, "[route] node-a  tcp=87ms udp=95ms http=-  health=ok  conns=3  window n=6 min/avg/max=85/98/140ms fails=0") {
		t.Fatalf("missing node-a row:\n%s", out)
	}
	if !strings.Contains(out, "! [group] node-b") {
		t.Fatalf("missing anomaly marker:\n%s", out)
	}
	if !strings.Contains(out, "health=bad") {
		t.Fatalf("missing bad health:\n%s", out)
	}
	if !strings.Contains(out, "(+5 more)") {
		t.Fatalf("missing (+N more):\n%s", out)
	}
}

func TestRenderLinkStallReportTruncatedTransport(t *testing.T) {
	c := stallReportTestCapture()
	var hops []linkTransportSample
	for i := 0; i < 20; i++ {
		hops = append(hops, linkTransportSample{ID: fmt.Sprintf("t%d", i), HopName: fmt.Sprintf("hop-%d", i), HopProtocol: "test", Layer: "proxy", Received: int64(i)})
	}
	last := c.Samples[len(c.Samples)-1]
	last.Transport = hops
	last.TransportTruncated = true
	c.Samples[len(c.Samples)-1] = last
	out := renderLinkStallReport(c, linkNodesSection{Note: "none (direct route)"})
	if !strings.Contains(out, "#20 test hop-19 proxy") {
		t.Fatalf("truncated transport rows missing:\n%s", out)
	}
}

func TestRenderLinkStallReportZeroSamples(t *testing.T) {
	c := linkStallCapture{
		Event: "e", Server: "s", Protocol: "raknet", Client: "c", Route: "direct",
		Target: "t", TriggeredAt: time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC),
		Phase: "after", Outcome: "session_ended", Reasons: []string{"client_gone"},
	}
	out := renderLinkStallReport(c, linkNodesSection{})
	if !strings.Contains(out, "UDP link stall report | server=s proto=raknet") {
		t.Fatalf("missing header:\n%s", out)
	}
	if !strings.Contains(out, "outcome=session_ended") {
		t.Fatalf("missing outcome:\n%s", out)
	}
	if !strings.Contains(out, "  timeline :") {
		t.Fatalf("missing timeline header:\n%s", out)
	}
	if strings.Contains(out, "  hops     :") {
		t.Fatalf("unexpected hops section with no transport:\n%s", out)
	}
}

// ---------- emit / worker tests ----------

func TestStallReportEmitTwoConsoleRecordsJSONFileOnly(t *testing.T) {
	dir := t.TempDir()
	if err := logger.Configure(&logger.LogConfig{LogDir: dir, EnableFileLog: true, EnableConsoleLog: true}); err != nil {
		t.Fatalf("Configure failed: %v", err)
	}
	defer func() {
		_ = logger.Configure(&logger.LogConfig{EnableConsoleLog: true})
		logger.Close()
	}()

	var console bytes.Buffer
	logger.SetDefaultOutput(&console)
	defer logger.SetDefaultOutput(os.Stdout)

	p := &RawUDPProxy{serverID: "srv1"}
	c := stallReportTestCapture()
	trigger := c
	trigger.Phase, trigger.Outcome, trigger.Before = "before", "collecting", c.Before
	trigger.Samples = nil
	finish := c
	finish.Phase, finish.Outcome = "after", "traffic_resumed"

	p.emitLinkStallCapture(trigger)
	p.emitLinkStallCapture(finish)
	if !flushStallReports(3 * time.Second) {
		t.Fatal("stall report worker did not flush")
	}
	if !logger.FlushDiagnostics(3 * time.Second) {
		t.Fatal("diagnostics did not flush")
	}

	consoleOut := console.String()
	// Exactly two console records: trigger line + report (multi-line, one record).
	var warnRecords int
	for _, line := range strings.Split(consoleOut, "\n") {
		if strings.Contains(line, "[WARN]") {
			warnRecords++
		}
	}
	if warnRecords != 2 {
		t.Fatalf("expected exactly 2 console records, got %d:\n%s", warnRecords, consoleOut)
	}
	if !strings.Contains(consoleOut, "UDP link stall: server=srv1 proto=raknet client=1.2.3.4:5000 route=direct target=5.6.7.8:19132 reasons=both_silent,target_gap_observed (collecting 5s)") {
		t.Fatalf("missing trigger line:\n%s", consoleOut)
	}
	if !strings.Contains(consoleOut, "UDP link stall report | server=srv1") {
		t.Fatalf("missing report:\n%s", consoleOut)
	}
	if strings.Contains(consoleOut, "stall_capture") {
		t.Fatalf("JSON leaked to console:\n%s", consoleOut)
	}

	// JSON must be in the file only.
	files, err := filepath.Glob(filepath.Join(dir, "proxy_*.log"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no proxy log files: %v", err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	content := string(data)
	// writeLinkStallCapture emits one JSON line per capture header plus one per
	// sample: 1 (before) + 2 (after samples) = 3 lines for this fixture.
	if strings.Count(content, "UDP stall_capture ") != 3 {
		t.Fatalf("expected 3 JSON lines in file, got:\n%s", content)
	}
	if !strings.Contains(content, `"phase":"before"`) || !strings.Contains(content, `"phase":"after"`) {
		t.Fatalf("JSON missing before/after phases:\n%s", content)
	}
	if !strings.Contains(content, `"event":"evt-1"`) {
		t.Fatalf("JSON content missing event key:\n%s", content)
	}
}

func TestLinkStallAdaptiveFlowDetectionAndWake(t *testing.T) {
	p := &RawUDPProxy{serverID: "srv1"}
	if p.hasLinkTrackedFlows() {
		t.Fatal("expected no tracked flows on a fresh proxy")
	}
	wake := make(chan struct{}, 1)
	p.linkStallWake.Store(&wake)
	defer p.linkStallWake.Store(nil)

	// Wake is non-blocking and coalesces into the buffered slot.
	p.signalLinkStallWake()
	p.signalLinkStallWake()
	select {
	case <-wake:
	default:
		t.Fatal("wake signal was not delivered")
	}
	select {
	case <-wake:
		t.Fatal("wake signals should coalesce, not queue")
	default:
	}

	// Pending placeholders and kicked clients are skipped by
	// collectLinkSamples, so they must not count as tracked flows either.
	pending := &rawUDPClientInfo{}
	pending.pending.Store(true)
	p.clients.Store("pending", pending)
	if p.hasLinkTrackedFlows() {
		t.Fatal("pending placeholder must not count as a tracked flow")
	}

	active := &rawUDPClientInfo{}
	p.clients.Store("active", active)
	if !p.hasLinkTrackedFlows() {
		t.Fatal("active client should count as a tracked flow")
	}
	p.clients.Delete("active")
	p.clients.Delete("pending")
	if p.hasLinkTrackedFlows() {
		t.Fatal("flows should clear after clients are removed")
	}
}

func TestStallReportNilManagerDirectRoute(t *testing.T) {
	p := &RawUDPProxy{serverID: "srv1"}
	section := p.gatherStallNodes(context.Background(), stallReportTestCapture())
	if section.Note != "none (direct route)" {
		t.Fatalf("expected direct-route note, got %+v", section)
	}
}

func TestStallReportNodeBudgetTimeout(t *testing.T) {
	slow := func(ctx context.Context, c linkStallCapture) linkNodesSection {
		time.Sleep(500 * time.Millisecond)
		return linkNodesSection{}
	}
	start := time.Now()
	section := gatherStallNodesWithBudget(slow, stallReportTestCapture(), 50*time.Millisecond)
	elapsed := time.Since(start)
	if section.Note != "unavailable (timeout)" {
		t.Fatalf("expected timeout note, got %+v", section)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("budget not enforced, took %v", elapsed)
	}
}

// ---------- node gathering with fake manager ----------

type stallNodeFakeManager struct {
	OutboundManager
	health map[string]*HealthStatus
	lat    map[string]int64
	hist   map[string][]ServerNodeLatencySample
	conns  map[string]int64
	groups map[string][]*config.ProxyOutbound
}

func (m *stallNodeFakeManager) GetHealthStatus(name string) *HealthStatus { return m.health[name] }
func (m *stallNodeFakeManager) GetOutboundConnectionCount(name string) int64 {
	return m.conns[name]
}
func (m *stallNodeFakeManager) GetServerNodeLatency(serverID, nodeName, sortBy string) (int64, bool) {
	v, ok := m.lat[nodeName+"|"+sortBy]
	return v, ok
}
func (m *stallNodeFakeManager) GetServerNodeLatencyHistory(serverID, nodeName, sortBy string) []ServerNodeLatencySample {
	return m.hist[nodeName+"|"+sortBy]
}
func (m *stallNodeFakeManager) GetOutboundsByGroup(group string) []*config.ProxyOutbound {
	return m.groups[group]
}

func TestGatherStallNodesRouteAndGroup(t *testing.T) {
	base := time.Date(2026, 3, 1, 8, 13, 50, 0, time.UTC)
	trig := base.Add(6 * time.Second)
	c := linkStallCapture{
		Server: "srv1", Route: "@lb-group", TriggeredAt: trig,
		Protocol: "nethernet",
	}
	// latest sample names the route hop; window = [trig-10s, trig+5s]
	s := stallReportTestSample(trig.Add(time.Second), 1, 1, 1, 1)
	s.Transport = []linkTransportSample{{HopName: "hy2-a", HopProtocol: "hysteria2"}}
	c.Samples = []linkSample{s}

	mgr := &stallNodeFakeManager{
		health: map[string]*HealthStatus{
			"hy2-a":   {Healthy: true, ConnCount: 2},
			"node-g1": {Healthy: false, ConnCount: 0},
			"node-g2": {Healthy: true, ConnCount: 1},
			"node-g3": {Healthy: true, ConnCount: 0},
			"node-g4": {Healthy: true, ConnCount: 0},
			"node-g5": {Healthy: true, ConnCount: 0},
			"node-g6": {Healthy: true, ConnCount: 0},
			"node-g7": {Healthy: true, ConnCount: 0},
			"node-g8": {Healthy: true, ConnCount: 0},
			"node-g9": {Healthy: true, ConnCount: 0},
		},
		lat: map[string]int64{
			"hy2-a|udp": 90,
		},
		hist: map[string][]ServerNodeLatencySample{
			"node-g1|udp": {
				{Timestamp: trig.Add(-30 * time.Second).UnixMilli(), LatencyMs: 100, OK: true},
				{Timestamp: trig.Add(-5 * time.Second).UnixMilli(), LatencyMs: 110, OK: true},
				{Timestamp: trig.Add(-1 * time.Second).UnixMilli(), LatencyMs: 500, OK: true}, // in-window max 500 > 2*105
				{Timestamp: trig.Add(1 * time.Second).UnixMilli(), LatencyMs: 0, OK: false},   // fail in window
			},
		},
		conns: map[string]int64{"hy2-a": 3},
		groups: map[string][]*config.ProxyOutbound{
			"lb-group": {
				{Name: "node-g1"}, {Name: "node-g2"}, {Name: "node-g3"}, {Name: "node-g4"},
				{Name: "node-g5"}, {Name: "node-g6"}, {Name: "node-g7"}, {Name: "node-g8"}, {Name: "node-g9"},
			},
		},
	}

	p := &RawUDPProxy{serverID: "srv1", outboundMgr: mgr}
	p.cfgPtr.Store(&config.ServerConfig{ProxyOutbound: "@lb-group"})
	section := p.gatherStallNodes(context.Background(), c)
	if section.Note != "" {
		t.Fatalf("unexpected note: %q", section.Note)
	}
	// hy2-a (route) + 9 group candidates = 10 refs, cap 8 -> More=2
	if len(section.Rows) != 8 {
		t.Fatalf("expected 8 rows, got %d", len(section.Rows))
	}
	if section.More != 2 {
		t.Fatalf("expected More=2, got %d", section.More)
	}
	if section.Rows[0].Name != "hy2-a" || section.Rows[0].Kind != "route" {
		t.Fatalf("first row should be route hop hy2-a: %+v", section.Rows[0])
	}
	if section.Rows[0].UDPms != 90 || section.Rows[0].Conns != 3 || !section.Rows[0].Healthy {
		t.Fatalf("route row data wrong: %+v", section.Rows[0])
	}
	g1 := section.Rows[1]
	if g1.Name != "node-g1" || !g1.Anomaly {
		t.Fatalf("node-g1 should be anomalous: %+v", g1)
	}
	if g1.Window.N != 3 || g1.Window.Fails != 1 || g1.Window.Max != 500 {
		t.Fatalf("node-g1 window stats wrong: %+v", g1.Window)
	}
}

func TestStallReportWorkerDropsWhenSaturated(t *testing.T) {
	// Ensure the worker is running so the test measures steady-state drops.
	_ = flushStallReports(2 * time.Second)

	logger.SetDefaultOutput(io.Discard)
	defer logger.SetDefaultOutput(os.Stdout)

	before := stallReportDropped.Load()
	start := time.Now()
	var accepted, rejected int
	for i := 0; i < 500; i++ {
		job := stallReportJob{kind: stallReportTrigger, capture: linkStallCapture{Server: "s", Protocol: "raknet"}}
		if submitStallReport(job) {
			accepted++
		} else {
			rejected++
		}
	}
	elapsed := time.Since(start)
	if rejected == 0 {
		t.Fatal("expected some submissions to be dropped under saturation")
	}
	if stallReportDropped.Load() != before+uint64(rejected) {
		t.Fatalf("drop counter mismatch: before=%d rejected=%d now=%d", before, rejected, stallReportDropped.Load())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("submit blocked under saturation: %v", elapsed)
	}
	if !flushStallReports(5 * time.Second) {
		t.Fatal("worker did not drain after saturation")
	}
	_ = accepted
}
