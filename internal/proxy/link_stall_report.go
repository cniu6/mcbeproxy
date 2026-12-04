package proxy

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mcpeserverproxy/internal/config"
	"mcpeserverproxy/internal/logger"
)

// 卡顿报告的控制台渲染与节点快照采集。采样协程只负责入队；渲染、节点查询和
// 日志写入都在有界 worker 上进行，慢磁盘或慢节点查询不会反压转发线程。

const (
	stallReportQueueSize  = 16
	stallReportNodeBudget = 50 * time.Millisecond
	stallReportMaxNodes   = 8
)

type stallReportKind int

const (
	stallReportTrigger stallReportKind = iota
	stallReportFinish
	stallReportFlush
)

type stallReportJob struct {
	kind    stallReportKind
	capture linkStallCapture
	gather  func(context.Context, linkStallCapture) linkNodesSection
	flushed chan struct{}
}

var (
	stallReportJobs       = make(chan stallReportJob, stallReportQueueSize)
	stallReportDropped    atomic.Uint64
	stallReportWarnAt     atomic.Int64
	stallReportWorkerOnce sync.Once
)

func startStallReportWorker() {
	go func() {
		for job := range stallReportJobs {
			stallReportRun(job)
		}
	}()
}

// submitStallReport never blocks the caller; a saturated queue drops the job
// and counts it, with a rate-limited warning.
func submitStallReport(job stallReportJob) bool {
	stallReportWorkerOnce.Do(startStallReportWorker)
	select {
	case stallReportJobs <- job:
		return true
	default:
		dropped := stallReportDropped.Add(1)
		now := time.Now().UnixNano()
		last := stallReportWarnAt.Load()
		if now-last >= int64(5*time.Second) && stallReportWarnAt.CompareAndSwap(last, now) {
			logger.Warn("UDP stall report queue full, dropped %d reports", dropped)
		}
		return false
	}
}

// flushStallReports waits until all previously submitted jobs were processed.
// It exists for tests and shutdown paths.
func flushStallReports(timeout time.Duration) bool {
	stallReportWorkerOnce.Do(startStallReportWorker)
	done := make(chan struct{})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case stallReportJobs <- stallReportJob{kind: stallReportFlush, flushed: done}:
	case <-timer.C:
		return false
	}
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func stallReportRun(job stallReportJob) {
	defer func() {
		if job.flushed != nil {
			close(job.flushed)
		}
	}()
	switch job.kind {
	case stallReportTrigger:
		c := job.capture
		logger.Warn("UDP link stall: server=%s proto=%s client=%s route=%s target=%s reasons=%s (collecting 5s)",
			c.Server, c.Protocol, c.Client, c.Route, c.Target, strings.Join(c.Reasons, ","))
	case stallReportFinish:
		var section linkNodesSection
		if job.gather != nil {
			section = gatherStallNodesWithBudget(job.gather, job.capture, stallReportNodeBudget)
		}
		logger.Warn("%s", renderLinkStallReport(job.capture, section))
	}
}

func gatherStallNodesWithBudget(gather func(context.Context, linkStallCapture) linkNodesSection, c linkStallCapture, budget time.Duration) (section linkNodesSection) {
	type result struct{ section linkNodesSection }
	done := make(chan result, 1)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	go func() { done <- result{gather(ctx, c)} }()
	select {
	case r := <-done:
		return r.section
	case <-ctx.Done():
		return linkNodesSection{Note: "unavailable (timeout)"}
	}
}

// emitLinkStallCapture is the monitor emit target: structured JSON goes to
// the file-only diagnostic sink, console records go through the bounded
// report worker. Called on the sampling goroutine and must stay cheap.
func (p *RawUDPProxy) emitLinkStallCapture(c linkStallCapture) {
	writeLinkStallCapture(c)
	switch c.Phase {
	case "before":
		submitStallReport(stallReportJob{kind: stallReportTrigger, capture: c})
	case "after":
		submitStallReport(stallReportJob{kind: stallReportFinish, capture: c, gather: p.gatherStallNodes})
	}
}

// ---------- node snapshots ----------

type linkNodeLatencyWindow struct {
	N     int
	Min   int64
	Avg   int64
	Max   int64
	Fails int
}

type linkNodeSnapshot struct {
	Name      string
	Kind      string // "route" or "group"
	TCPms     int64  // -1 = no sample
	UDPms     int64
	HTTPms    int64
	Healthy   bool
	HasHealth bool
	Conns     int64
	Window    linkNodeLatencyWindow
	HasWindow bool
	Anomaly   bool
}

type linkNodesSection struct {
	Rows []linkNodeSnapshot
	More int
	Note string // "", "none (direct route)", "unavailable (timeout)"
}

type linkNodeRef struct {
	name string
	kind string
}

var linkLatencySorts = []struct {
	key string
	dst func(*linkNodeSnapshot) *int64
}{
	{config.LoadBalanceSortTCP, func(s *linkNodeSnapshot) *int64 { return &s.TCPms }},
	{config.LoadBalanceSortUDP, func(s *linkNodeSnapshot) *int64 { return &s.UDPms }},
	{config.LoadBalanceSortHTTP, func(s *linkNodeSnapshot) *int64 { return &s.HTTPms }},
}

// gatherStallNodes collects per-node latency/health data for the report.
// It runs inside the report worker under a 50 ms budget.
func (p *RawUDPProxy) gatherStallNodes(ctx context.Context, c linkStallCapture) linkNodesSection {
	mgr := p.outboundMgr
	if mgr == nil {
		return linkNodesSection{Note: "none (direct route)"}
	}
	route := strings.TrimSpace(c.Route)
	if route == "" || strings.EqualFold(route, "direct") {
		return linkNodesSection{Note: "none (direct route)"}
	}

	refs := p.stallNodeRefs(ctx, c, mgr)
	if len(refs) == 0 {
		return linkNodesSection{Note: "none (direct route)"}
	}
	section := linkNodesSection{}
	shown := refs
	if len(shown) > stallReportMaxNodes {
		section.More = len(shown) - stallReportMaxNodes
		shown = shown[:stallReportMaxNodes]
	}
	windowStart := c.TriggeredAt.Add(-10 * time.Second).UnixMilli()
	windowEnd := c.TriggeredAt.Add(linkAfterWindow).UnixMilli()
	sortBy := config.LoadBalanceSortUDP
	if sc := p.conf(); sc != nil {
		sortBy = normalizeSortBy(sc.GetLoadBalanceSort())
	}
	for _, ref := range shown {
		if ctx.Err() != nil {
			section.Note = "unavailable (timeout)"
			section.Rows = nil
			section.More = 0
			return section
		}
		section.Rows = append(section.Rows, p.stallNodeSnapshot(ctx, mgr, ref, c, sortBy, windowStart, windowEnd))
	}
	return section
}

// stallNodeRefs lists the nodes involved in the event: the hops named by the
// latest transport diagnostics first (kind "route"), then the server's
// load-balance candidates (kind "group"). Deduplicated, order preserved.
func (p *RawUDPProxy) stallNodeRefs(ctx context.Context, c linkStallCapture, mgr OutboundManager) []linkNodeRef {
	var refs []linkNodeRef
	seen := make(map[string]bool)
	add := func(name, kind string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		refs = append(refs, linkNodeRef{name: name, kind: kind})
	}

	latest := latestLinkStallSample(c)
	for _, t := range latest.Transport {
		if t.HopName != "" {
			add(t.HopName, "route")
		}
	}
	// The configured route may itself be a single node not visible in transport.
	confRoute := ""
	if sc := p.conf(); sc != nil {
		confRoute = strings.TrimSpace(sc.GetProxyOutbound())
	}
	switch {
	case confRoute == "" || strings.EqualFold(confRoute, "direct"):
	case strings.HasPrefix(confRoute, "@"):
		group := strings.TrimPrefix(confRoute, "@")
		for _, o := range mgr.GetOutboundsByGroup(group) {
			if ctx.Err() != nil {
				return refs
			}
			add(o.Name, "group")
		}
	case strings.Contains(confRoute, ","):
		for _, name := range strings.Split(confRoute, ",") {
			add(name, "group")
		}
	default:
		add(confRoute, "route")
	}
	return refs
}

func (p *RawUDPProxy) stallNodeSnapshot(ctx context.Context, mgr OutboundManager, ref linkNodeRef, c linkStallCapture, sortBy string, windowStart, windowEnd int64) linkNodeSnapshot {
	s := linkNodeSnapshot{Name: ref.name, Kind: ref.kind, TCPms: -1, UDPms: -1, HTTPms: -1}
	if hs := mgr.GetHealthStatus(ref.name); hs != nil {
		s.HasHealth = true
		s.Healthy = hs.Healthy
		s.Conns = hs.ConnCount
	}
	if conns := mgr.GetOutboundConnectionCount(ref.name); conns > 0 {
		s.Conns = conns
	}
	for _, ls := range linkLatencySorts {
		if v, ok := mgr.GetServerNodeLatency(p.serverID, ref.name, ls.key); ok && v > 0 {
			*ls.dst(&s) = v
		}
	}
	history := mgr.GetServerNodeLatencyHistory(p.serverID, ref.name, sortBy)
	s.Window, s.HasWindow = linkWindowStats(history, windowStart, windowEnd)
	s.Anomaly = (!s.HasHealth || !s.Healthy) || s.Window.Fails > 0 || linkWindowAnomaly(history, windowStart, windowEnd, s.Window)
	return s
}

// linkWindowStats summarizes OK samples inside [windowStart, windowEnd];
// Fails counts !OK samples in the same window. n counts every sample.
func linkWindowStats(history []ServerNodeLatencySample, windowStart, windowEnd int64) (linkNodeLatencyWindow, bool) {
	var w linkNodeLatencyWindow
	var sum int64
	for _, smp := range history {
		if smp.Timestamp < windowStart || smp.Timestamp > windowEnd {
			continue
		}
		w.N++
		if !smp.OK || smp.LatencyMs <= 0 {
			w.Fails++
			continue
		}
		if w.Min == 0 || smp.LatencyMs < w.Min {
			w.Min = smp.LatencyMs
		}
		if smp.LatencyMs > w.Max {
			w.Max = smp.LatencyMs
		}
		sum += smp.LatencyMs
	}
	if w.N == 0 {
		return w, false
	}
	okCount := w.N - w.Fails
	if okCount > 0 {
		w.Avg = sum / int64(okCount)
	}
	return w, true
}

// linkWindowAnomaly reports whether the in-window max exceeds twice the
// median of the OK samples recorded before the window.
func linkWindowAnomaly(history []ServerNodeLatencySample, windowStart, windowEnd int64, w linkNodeLatencyWindow) bool {
	if w.Max <= 0 {
		return false
	}
	var before []int64
	for _, smp := range history {
		if smp.Timestamp >= windowStart || !smp.OK || smp.LatencyMs <= 0 {
			continue
		}
		before = append(before, smp.LatencyMs)
	}
	if len(before) == 0 {
		return false
	}
	sort.Slice(before, func(i, j int) bool { return before[i] < before[j] })
	median := before[len(before)/2]
	if len(before)%2 == 0 {
		median = (before[len(before)/2-1] + before[len(before)/2]) / 2
	}
	return median > 0 && w.Max > 2*median
}

// ---------- report rendering ----------

func latestLinkStallSample(c linkStallCapture) linkSample {
	if len(c.Samples) > 0 {
		return c.Samples[len(c.Samples)-1]
	}
	if len(c.Before) > 0 {
		return c.Before[len(c.Before)-1]
	}
	return linkSample{}
}

func linkStallRouteHops(c linkStallCapture) []string {
	seen := make(map[string]bool)
	var hops []string
	for _, t := range latestLinkStallSample(c).Transport {
		name := strings.TrimSpace(t.HopName)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		hops = append(hops, name)
	}
	return hops
}

func linkStallTimeline(c linkStallCapture) []linkSample {
	all := make([]linkSample, 0, len(c.Before)+len(c.Samples))
	all = append(all, c.Before...)
	all = append(all, c.Samples...)
	return all
}

func linkStallTriggerIndex(c linkStallCapture) int {
	if len(c.Before) == 0 {
		return -1
	}
	return len(c.Before) - 1
}

// renderLinkStallReport renders the finish-of-window console report. All
// sampling-derived values come from the capture; node rows come from section.
func renderLinkStallReport(c linkStallCapture, section linkNodesSection) string {
	var b strings.Builder
	fmt.Fprintf(&b, "UDP link stall report | server=%s proto=%s client=%s target=%s id=%s\n",
		c.Server, c.Protocol, c.Client, c.Target, c.ID)

	// route line: actual hop names when known, else the configured route.
	route := strings.Join(linkStallRouteHops(c), " > ")
	if route == "" {
		route = strings.TrimSpace(c.Route)
		if route == "" {
			route = "direct"
		}
	}
	fmt.Fprintf(&b, "  route    : %s\n", route)

	triggerAt := c.TriggeredAt
	if triggerAt.IsZero() && len(c.Before) > 0 {
		triggerAt = c.Before[len(c.Before)-1].At
	}
	window := "-10s..+5s"
	fmt.Fprintf(&b, "  trigger  : %s  reasons=%s  outcome=%s  window=%s\n",
		triggerAt.Format("15:04:05.000"), strings.Join(c.Reasons, ","), c.Outcome, window)

	renderLinkStallTimeline(&b, c)
	renderLinkStallHops(&b, c)
	renderLinkStallNodes(&b, section)
	b.WriteString("  note     : transport counters may be shared with other players\n")
	return strings.TrimRight(b.String(), "\n")
}

func renderLinkStallTimeline(b *strings.Builder, c linkStallCapture) {
	all := linkStallTimeline(c)
	triggerIdx := linkStallTriggerIndex(c)
	b.WriteString("  timeline : t(s)    up_pps  dn_pps up_KB/s dn_KB/s cli_idle tgt_idle cli_gap tgt_gap  queue/cap drops  wr_ms(t/c) errs\n")
	if len(all) == 0 {
		return
	}
	var prev *linkSample
	for i := range all {
		s := &all[i]
		ts := 0.0
		if !c.TriggeredAt.IsZero() && !s.At.IsZero() {
			ts = s.At.Sub(c.TriggeredAt).Seconds()
		}
		mark := " "
		if i == triggerIdx {
			mark = "*"
		}
		var upPPS, dnPPS, upKB, dnKB, drops, errs string
		if prev == nil {
			upPPS, dnPPS, upKB, dnKB, drops, errs = "-", "-", "-", "-", "-", "-"
		} else {
			dt := s.At.Sub(prev.At).Seconds()
			if dt <= 0 {
				upPPS, dnPPS, upKB, dnKB, drops, errs = "-", "-", "-", "-", "-", "-"
			} else {
				upPPS = fmt.Sprintf("%.1f", float64(max(s.UpPackets-prev.UpPackets, 0))/dt)
				dnPPS = fmt.Sprintf("%.1f", float64(max(s.DownPackets-prev.DownPackets, 0))/dt)
				upKB = fmt.Sprintf("%.1f", float64(max(s.UpBytes-prev.UpBytes, 0))/dt/1024)
				dnKB = fmt.Sprintf("%.1f", float64(max(s.DownBytes-prev.DownBytes, 0))/dt/1024)
				drops = fmt.Sprintf("%d", max(int64(s.QueueDrops-prev.QueueDrops), 0))
				errDelta := (s.WriteTargetErrors - prev.WriteTargetErrors) + (s.WriteClientErrors - prev.WriteClientErrors) +
					(s.WriteTargetTimeouts - prev.WriteTargetTimeouts) + (s.WriteClientTimeouts - prev.WriteClientTimeouts) +
					(s.ReadTimeouts - prev.ReadTimeouts)
				errs = fmt.Sprintf("%d", max(errDelta, 0))
			}
		}
		queue := "-"
		if s.QueueCap > 0 {
			queue = fmt.Sprintf("%d/%d", s.Queue, s.QueueCap)
		}
		fmt.Fprintf(b, "             %s %+5.1f %8s %8s %8s %8s %7d %7d %7d %7d %9s %5s %6d/%-4d %3s\n",
			mark, ts, upPPS, dnPPS, upKB, dnKB,
			s.SinceClientMs, s.SinceTargetMs, s.ClientGapMs, s.TargetGapMs,
			queue, drops, s.WriteTargetMs, s.WriteClientMs, errs)
		prev = s
	}
}

func renderLinkStallHops(b *strings.Builder, c linkStallCapture) {
	latest := latestLinkStallSample(c)
	if len(latest.Transport) == 0 {
		return
	}
	b.WriteString("  hops     :\n")
	for i, t := range latest.Transport {
		proto := t.HopProtocol
		if proto == "" {
			proto = "-"
		}
		name := t.HopName
		if name == "" {
			name = "-"
		}
		layer := t.Layer
		if layer == "" {
			layer = "-"
		}
		var flags []string
		if t.Reconnecting {
			flags = append(flags, "reconnecting")
		}
		if t.RemoteClosed {
			flags = append(flags, "remote_closed")
		}
		flagStr := ""
		if len(flags) > 0 {
			flagStr = " [" + strings.Join(flags, " ") + "]"
		}
		errStr := ""
		if t.Error != "" {
			age := ""
			if !t.ErrorAt.IsZero() && !latest.At.IsZero() {
				age = fmt.Sprintf(" (%.0fs)", latest.At.Sub(t.ErrorAt).Seconds())
			}
			errStr = fmt.Sprintf(" err=%s: %s%s", t.Operation, t.Error, age)
		}
		fmt.Fprintf(b, "           #%d %s %s %s recv=%d deliv=%d drop=%d queue=%d%s%s\n",
			i+1, proto, name, layer, t.Received, t.Delivered, t.Dropped, t.Queue, flagStr, errStr)
	}
}

func renderLinkStallNodes(b *strings.Builder, section linkNodesSection) {
	if section.Note != "" {
		fmt.Fprintf(b, "  nodes    : %s\n", section.Note)
		return
	}
	if len(section.Rows) == 0 {
		return
	}
	b.WriteString("  nodes    :\n")
	for _, n := range section.Rows {
		mark := " "
		if n.Anomaly {
			mark = "!"
		}
		health := "-"
		if n.HasHealth {
			if n.Healthy {
				health = "ok"
			} else {
				health = "bad"
			}
		}
		window := "n=0"
		if n.HasWindow {
			window = fmt.Sprintf("n=%d min/avg/max=%d/%d/%dms fails=%d", n.Window.N, n.Window.Min, n.Window.Avg, n.Window.Max, n.Window.Fails)
		}
		fmt.Fprintf(b, "         %s [%s] %s  tcp=%s udp=%s http=%s  health=%s  conns=%d  window %s\n",
			mark, n.Kind, n.Name,
			msOrDash(n.TCPms), msOrDash(n.UDPms), msOrDash(n.HTTPms),
			health, n.Conns, window)
	}
	if section.More > 0 {
		fmt.Fprintf(b, "             (+%d more)\n", section.More)
	}
}

func msOrDash(v int64) string {
	if v < 0 {
		return "-"
	}
	return fmt.Sprintf("%dms", v)
}
