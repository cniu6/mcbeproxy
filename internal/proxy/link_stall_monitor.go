package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	"mcpeserverproxy/internal/logger"
	"mcpeserverproxy/internal/session"
)

const (
	linkSampleInterval = time.Second
	linkBeforeSamples  = 10
	linkAfterWindow    = 5 * time.Second
	linkEventCooldown  = 30 * time.Second
	linkSilenceLimit   = 2 * time.Second
	linkMonitorLimit   = 64
)

// 只读已有计数；不保存包内容、玩家身份或认证数据。传输计数可能由多人共享。
type linkTransportSample struct {
	ID                    string    `json:"id"`
	Layer                 string    `json:"layer"`
	HopIndex              int       `json:"hop_index,omitempty"`
	HopName               string    `json:"hop_name,omitempty"`
	HopProtocol           string    `json:"hop_protocol,omitempty"`
	CreatedAt             time.Time `json:"created_at,omitzero"`
	CauseScope            string    `json:"cause_scope,omitempty"`
	AssociationGeneration uint64    `json:"association_generation,omitempty"`
	Received              int64     `json:"received,omitempty"`
	Delivered             int64     `json:"delivered,omitempty"`
	Dropped               int64     `json:"dropped,omitempty"`
	Queue                 int       `json:"queue,omitempty"`
	QueueBytes            int       `json:"queue_bytes,omitempty"`
	RemoteClosed          bool      `json:"remote_closed,omitempty"`
	Reconnecting          bool      `json:"reconnecting,omitempty"`
	ErrorAt               time.Time `json:"error_at,omitzero"`
	Operation             string    `json:"operation,omitempty"`
	Error                 string    `json:"error,omitempty"`
}

type linkSample struct {
	At            time.Time `json:"at"`
	SampleGapMs   int64     `json:"sample_gap_ms"`
	UpPackets     int64     `json:"up_packets"`
	DownPackets   int64     `json:"down_packets"`
	UpBytes       int64     `json:"up_bytes"`
	DownBytes     int64     `json:"down_bytes"`
	SinceClientMs int64     `json:"since_client_ms"`
	SinceTargetMs int64     `json:"since_target_ms"`
	// 本采样周期内结束的最大包间隔。max_*_gap_ms 是会话累计最大值，只在被刷新
	// 时变化；每次都一样长的周期性卡顿要看这两个值。
	ClientGapMs         int64 `json:"client_gap_ms"`
	TargetGapMs         int64 `json:"target_gap_ms"`
	MaxClientGapMs      int64 `json:"max_client_gap_ms"`
	MaxTargetGapMs      int64 `json:"max_target_gap_ms"`
	WriteTargetMs       int64 `json:"write_target_ms"`
	WriteClientMs       int64 `json:"write_client_ms"`
	MaxWriteTargetMs    int64 `json:"max_write_target_ms"`
	MaxWriteClientMs    int64 `json:"max_write_client_ms"`
	WriteTargetErrors   int64 `json:"write_target_errors"`
	WriteClientErrors   int64 `json:"write_client_errors"`
	WriteTargetTimeouts int64 `json:"write_target_timeouts"`
	WriteClientTimeouts int64 `json:"write_client_timeouts"`
	ReadTimeouts        int64 `json:"read_timeouts"`
	SlowWriteTarget     int64 `json:"slow_write_target"`
	SlowWriteClient     int64 `json:"slow_write_client"`
	Queue               int   `json:"queue"`
	QueueCap            int   `json:"queue_cap"`
	QueueDrops          int64 `json:"queue_drops"`
	// NetherNet 中继的客户端路径（nethernet_relay_paths.go）：通过认证的地址数、
	// 媒体开始后的换路次数、没有打断媒体的备用对保活次数。
	ClientPaths        int                   `json:"client_paths,omitempty"`
	PathSwitches       int64                 `json:"path_switches,omitempty"`
	BackupChecks       int64                 `json:"backup_checks,omitempty"`
	Transport          []linkTransportSample `json:"transport,omitempty"`
	TransportTruncated bool                  `json:"transport_truncated,omitempty"`
	// 同一批传输层计数的增长量；可包含其它玩家或同包经过多跳，不能判定根因。
	TransportDelivered int64 `json:"transport_delivered_delta,omitempty"`
}

type linkObservation struct {
	ID, Protocol, Client, Route, Target string
	Sample                              linkSample
}

type linkStallCapture struct {
	Event         string       `json:"event"`
	Server        string       `json:"server"`
	ID            string       `json:"id"`
	Protocol      string       `json:"protocol"`
	Client        string       `json:"client"`
	Route         string       `json:"route"`
	Target        string       `json:"target"`
	TriggeredAt   time.Time    `json:"triggered_at"`
	Reasons       []string     `json:"reasons"`
	Phase         string       `json:"phase"`
	Outcome       string       `json:"outcome"`
	TrackingLimit int          `json:"tracking_limit"`
	Skipped       int          `json:"skipped_connections"`
	Samples       []linkSample `json:"-"`
	// Before retains the before-window samples (including the trigger sample)
	// for report rendering; it is excluded from the JSON records.
	Before []linkSample `json:"-"`
}

type linkHistory struct {
	last     linkSample
	before   [linkBeforeSamples]linkSample
	next     int
	count    int
	armed    bool
	cooldown time.Time
	seen     time.Time
	pending  *linkStallCapture
}

// 单个采样协程拥有所有状态；既不借用转发锁，也不为每个玩家创建协程。
type linkStallMonitor struct {
	server  string
	states  map[string]*linkHistory
	skipped int
	emit    func(linkStallCapture)
}

func newLinkStallMonitor(server string, emit func(linkStallCapture)) *linkStallMonitor {
	return &linkStallMonitor{server: server, states: make(map[string]*linkHistory), emit: emit}
}

func linkTrafficRecent(s linkSample) bool {
	return s.UpPackets > 0 && s.DownPackets > 0 && s.SinceClientMs < 1000 && s.SinceTargetMs < 1000
}

// linkFlowActive 判断 baseline 到 current 之间该方向是否原本有流量（平均至少
// 2 包/秒）。只剩 ICE 保活的空闲会话包间隔本来就有 2.5s，不是卡顿。
func linkFlowActive(baseline, current linkSample, packets func(linkSample) int64) bool {
	span := current.At.Sub(baseline.At).Seconds()
	return span > 0 && float64(packets(current)-packets(baseline)) >= 2*span
}

// baseline 是前窗口里最早的样本，用来判断间隔出现前该方向是否有流量。
func linkAnomalies(previous, current, baseline linkSample) []string {
	var reasons []string
	limit := linkSilenceLimit.Milliseconds()
	switch {
	case current.SinceClientMs >= limit && current.SinceTargetMs >= limit:
		reasons = append(reasons, "both_silent")
	case current.SinceTargetMs >= limit:
		reasons = append(reasons, "target_silent")
	case current.SinceClientMs >= limit:
		reasons = append(reasons, "client_silent")
	}
	// 累计最大值被刷新只说明“出现过更长的间隔”；本周期的间隔让等长的重复卡顿
	// 每次都能触发。
	clientGap := current.ClientGapMs >= limit && linkFlowActive(baseline, current, func(s linkSample) int64 { return s.UpPackets })
	if clientGap || (current.MaxClientGapMs > previous.MaxClientGapMs && current.MaxClientGapMs >= limit) {
		reasons = append(reasons, "client_gap_observed")
	}
	targetGap := current.TargetGapMs >= limit && linkFlowActive(baseline, current, func(s linkSample) int64 { return s.DownPackets })
	if targetGap || (current.MaxTargetGapMs > previous.MaxTargetGapMs && current.MaxTargetGapMs >= limit) {
		reasons = append(reasons, "target_gap_observed")
	}
	if current.PathSwitches > previous.PathSwitches {
		reasons = append(reasons, "client_path_switched")
	}
	if current.SampleGapMs >= limit {
		reasons = append(reasons, "monitor_delayed")
	}
	if current.QueueDrops > previous.QueueDrops {
		reasons = append(reasons, "upstream_queue_drop")
	}
	if current.WriteTargetErrors > previous.WriteTargetErrors || current.WriteClientErrors > previous.WriteClientErrors ||
		current.WriteTargetTimeouts > previous.WriteTargetTimeouts || current.WriteClientTimeouts > previous.WriteClientTimeouts || current.ReadTimeouts > previous.ReadTimeouts {
		reasons = append(reasons, "io_error_increased")
	}
	if current.SlowWriteTarget > previous.SlowWriteTarget || current.SlowWriteClient > previous.SlowWriteClient ||
		(current.MaxWriteTargetMs > previous.MaxWriteTargetMs && current.MaxWriteTargetMs >= 250) ||
		(current.MaxWriteClientMs > previous.MaxWriteClientMs && current.MaxWriteClientMs >= 250) {
		reasons = append(reasons, "slow_write")
	}
	if len(previous.Transport) != len(current.Transport) {
		return append(reasons, "transport_changed")
	}
	for _, c := range current.Transport {
		found := false
		for _, p := range previous.Transport {
			if c.ID != p.ID {
				continue
			}
			found = true
			if c.AssociationGeneration != p.AssociationGeneration || c.Dropped > p.Dropped || (!p.RemoteClosed && c.RemoteClosed) || (!p.Reconnecting && c.Reconnecting) || c.ErrorAt.After(p.ErrorAt) {
				return append(reasons, "transport_changed")
			}
			break
		}
		if !found {
			return append(reasons, "transport_changed")
		}
	}
	return reasons
}

func deliveredDelta(previous, current []linkTransportSample) int64 {
	var n int64
	for _, c := range current {
		for _, p := range previous {
			if c.ID != "" && c.ID == p.ID && c.Layer == p.Layer && c.CreatedAt.Equal(p.CreatedAt) {
				n += max(c.Delivered-p.Delivered, 0)
				break
			}
		}
	}
	return n
}

func (m *linkStallMonitor) observe(o linkObservation) {
	s := o.Sample
	// 历史窗口拥有自己的副本，诊断提供者复用切片也不能改写先前证据。
	s.Transport = append([]linkTransportSample(nil), s.Transport...)
	h := m.states[o.ID]
	if h == nil {
		if len(m.states) >= linkMonitorLimit {
			m.skipped++
			return
		}
		h = &linkHistory{}
		m.states[o.ID] = h
	}
	if !h.last.At.IsZero() {
		s.TransportDelivered = deliveredDelta(h.last.Transport, s.Transport)
	}
	h.seen = s.At
	if !h.last.At.IsZero() {
		s.SampleGapMs = s.At.Sub(h.last.At).Milliseconds()
	}
	if h.pending != nil {
		h.pending.Samples = append(h.pending.Samples, s)
		if !s.At.Before(h.pending.TriggeredAt.Add(linkAfterWindow)) || len(h.pending.Samples) >= int(linkAfterWindow/linkSampleInterval) {
			outcome := "still_degraded"
			if linkTrafficRecent(s) {
				outcome = "traffic_resumed"
			}
			m.finish(h, outcome)
		}
	} else if h.armed && !s.At.Before(h.cooldown) {
		baseline := h.last
		if h.count > 0 {
			baseline = h.before[(h.next-h.count+linkBeforeSamples)%linkBeforeSamples]
		}
		if reasons := linkAnomalies(h.last, s, baseline); len(reasons) > 0 {
			capture := linkStallCapture{
				Event: fmt.Sprintf("%s-%d", o.ID, s.At.UnixNano()), Server: m.server,
				ID: o.ID, Protocol: o.Protocol, Client: o.Client, Route: o.Route, Target: o.Target,
				TriggeredAt: s.At, Reasons: reasons, Phase: "before", Outcome: "collecting",
				TrackingLimit: linkMonitorLimit, Skipped: m.skipped,
			}
			for i := 0; i < h.count; i++ {
				p := h.before[(h.next-h.count+i+linkBeforeSamples)%linkBeforeSamples]
				if s.At.Sub(p.At) <= linkBeforeSamples*linkSampleInterval {
					capture.Samples = append(capture.Samples, p)
				}
			}
			capture.Samples = append(capture.Samples, s)
			capture.Before = capture.Samples
			m.emit(capture)
			capture.Phase, capture.Samples = "after", nil
			h.pending = &capture
			h.cooldown = s.At.Add(linkEventCooldown)
			h.armed = false
		}
	}
	// 空闲只触发一次；必须再次观察到双向近期流量，才重新武装。
	if h.pending == nil && linkTrafficRecent(s) {
		h.armed = true
	}
	h.before[h.next] = s
	h.next = (h.next + 1) % linkBeforeSamples
	if h.count < linkBeforeSamples {
		h.count++
	}
	h.last = s
}

func (m *linkStallMonitor) finish(h *linkHistory, outcome string) {
	if h.pending != nil {
		h.pending.Outcome = outcome
		m.emit(*h.pending)
		h.pending = nil
	}
}

func (m *linkStallMonitor) endTick(now time.Time) {
	for id, h := range m.states {
		if !h.seen.Equal(now) {
			m.finish(h, "session_ended")
			delete(m.states, id)
		}
	}
	m.skipped = 0
}

func (m *linkStallMonitor) stop() {
	for id, h := range m.states {
		m.finish(h, "listener_stopped")
		delete(m.states, id)
	}
}

// 每行一个样本且重复事件键，避开诊断写入者的16KiB单条限制；before/after
// 分开写，进程突停时至少已有前窗口。磁盘积压沿用Diagnostic的有界覆盖计数。
// 结构化 JSON 只进日志文件，不上控制台；控制台记录由 link_stall_report.go 渲染。
func writeLinkStallCapture(c linkStallCapture) {
	type record struct {
		linkStallCapture
		Sample *linkSample `json:"sample,omitempty"`
		Scope  string      `json:"scope"`
	}
	write := func(s *linkSample) {
		const prefix = "UDP stall_capture "
		r := record{linkStallCapture: c, Sample: s, Scope: "local_observation_only; transport_counters_may_be_shared"}
		for {
			data, err := json.Marshal(r)
			if err != nil {
				return
			}
			if len(prefix)+len(data) <= logger.DiagnosticMessageLimit {
				logger.DiagnosticFileOnly(prefix + string(data))
				return
			}
			if r.Sample == nil || len(r.Sample.Transport) == 0 {
				return
			}
			shorter := *r.Sample
			shorter.Transport = shorter.Transport[:len(shorter.Transport)-1]
			shorter.TransportTruncated = true
			r.Sample = &shorter
		}
	}
	if len(c.Samples) == 0 {
		write(nil)
	}
	for i := range c.Samples {
		write(&c.Samples[i])
	}
}

// rawUDPRecordPacketGapWindow 在 rawUDPRecordPacketGap 之外，另记一个由采样协程
// 每秒取走并清零的最大间隔。累计最大值只会被更长的间隔刷新，周期性出现的等长
// 卡顿只触发第一次；按采样周期看才能每次都抓到。
func rawUDPRecordPacketGapWindow(last, maxGap, windowGap *atomic.Int64, now time.Time) {
	previous := last.Swap(now.UnixNano())
	if previous > 0 {
		gap := rawUDPDurationMs(now.Sub(time.Unix(0, previous)))
		atomicMaxInt64(maxGap, gap)
		atomicMaxInt64(windowGap, gap)
	}
}

func monitorText(s string, limit int) string {
	if len(s) > limit {
		return s[:limit]
	}
	return s
}

func sampleLinkTransport(conn connectionDiagnosticProvider) ([]linkTransportSample, bool) {
	if conn == nil {
		return nil, false
	}
	var result []linkTransportSample
	for _, d := range conn.ConnectionDiagnostics() {
		if len(result) == rawUDPDiagnosticLimit {
			return result, true
		}
		s := linkTransportSample{ID: monitorText(d.ID, 64), Layer: monitorText(d.Layer, 48), RemoteClosed: d.RemoteClosed, Reconnecting: d.Reconnecting,
			HopIndex: d.HopIndex, HopName: monitorText(d.HopName, 128), HopProtocol: monitorText(d.HopProtocol, 32), CreatedAt: d.CreatedAt, CauseScope: d.CauseScope,
			AssociationGeneration: d.AssociationGeneration,
			ErrorAt:               d.LastError.At, Operation: monitorText(d.LastError.Operation, 32), Error: monitorText(d.LastError.Error, 128)}
		if b := d.PacketBuffer; b != nil {
			s.Received, s.Delivered, s.Dropped = b.ReceivedPackets, b.DeliveredPackets, b.DroppedPackets
			s.Queue, s.QueueBytes = b.QueuePackets, b.QueueBytes
		}
		result = append(result, s)
	}
	return result, false
}

func (p *RawUDPProxy) collectLinkSamples(m *linkStallMonitor, now time.Time) {
	p.clients.Range(func(_, value any) bool {
		c := value.(*rawUDPClientInfo)
		if c.pending.Load() || c.kicked.Load() {
			return true
		}
		c.diagnostic.io.initialize()
		id, _, _, _ := c.diagnostic.io.snapshot()
		if len(m.states) >= linkMonitorLimit && m.states[id] == nil {
			m.skipped++
			return true
		}
		s := linkSample{At: now, UpPackets: c.packetsUp.Load(), DownPackets: c.packetsDown.Load(), UpBytes: c.bytesUp.Load(), DownBytes: c.bytesDown.Load(),
			SinceClientMs: rawUDPStatAgeMsOrSince(c.lastClientPacket.Load(), c.startTime, now), SinceTargetMs: rawUDPStatAgeMsOrSince(c.lastObservedTargetPacket(), c.startTime, now),
			ClientGapMs: c.windowClientGapMs.Swap(0), TargetGapMs: c.windowTargetGapMs.Swap(0),
			MaxClientGapMs: c.maxClientPacketGapMs.Load(), MaxTargetGapMs: c.maxTargetPacketGapMs.Load(),
			WriteTargetMs: c.lastWriteTargetMs.Load(), WriteClientMs: c.lastWriteClientMs.Load(), MaxWriteTargetMs: c.maxWriteTargetMs.Load(), MaxWriteClientMs: c.maxWriteClientMs.Load(),
			WriteTargetErrors: c.writeTargetErrors.Load(), WriteClientErrors: c.writeClientErrors.Load(), WriteTargetTimeouts: c.writeTargetTimeouts.Load(), WriteClientTimeouts: c.writeClientTimeouts.Load(), ReadTimeouts: c.readTargetTimeouts.Load(), QueueDrops: c.upstreamQueueDrops.Load(),
			SlowWriteTarget: c.slowWriteTargetCount.Load(), SlowWriteClient: c.slowWriteClientCount.Load()}
		if c.upstreamWriteCh != nil {
			s.Queue, s.QueueCap = len(c.upstreamWriteCh), cap(c.upstreamWriteCh)
		}
		if provider, ok := c.targetConn.(connectionDiagnosticProvider); ok {
			s.Transport, s.TransportTruncated = sampleLinkTransport(provider)
		}
		m.observe(linkObservation{ID: id, Protocol: "raknet", Client: rawUDPAddrString(c.clientAddr), Route: monitorText(rawUDPRouteName(c.proxyNode), 256), Target: monitorText(rawUDPAddrString(c.targetAddr), 256), Sample: s})
		return true
	})
	if r := p.nnRelay.Load(); r != nil {
		r.sessions.Range(func(_, value any) bool {
			c := value.(*netherNetSession)
			addr := c.client.Load()
			if !c.bound.Load() || addr == nil {
				return true
			}
			select {
			case <-c.done:
				return true
			default:
			}
			id := "nethernet-" + c.id
			if len(m.states) >= linkMonitorLimit && m.states[id] == nil {
				m.skipped++
				return true
			}
			s := linkSample{At: now, UpPackets: c.packetsUp.Load(), DownPackets: c.packetsDown.Load(), UpBytes: c.bytesUp.Load(), DownBytes: c.bytesDown.Load(),
				SinceClientMs: rawUDPStatAgeMsOrSince(c.lastClientPacket.Load(), c.created, now), SinceTargetMs: rawUDPStatAgeMsOrSince(c.lastTargetPacket.Load(), c.created, now),
				ClientGapMs: c.windowClientGap.Swap(0), TargetGapMs: c.windowTargetGap.Swap(0),
				ClientPaths: c.pathCount(), PathSwitches: c.pathSwitches.Load(), BackupChecks: c.secondaryChecks.Load(),
				MaxClientGapMs: c.maxClientGap.Load(), MaxTargetGapMs: c.maxTargetGap.Load(), WriteTargetMs: c.lastWriteTarget.Load(), WriteClientMs: c.lastWriteClient.Load(),
				MaxWriteTargetMs: c.maxWriteTarget.Load(), MaxWriteClientMs: c.maxWriteClient.Load(), WriteTargetErrors: c.writeErrors.Load(), WriteClientErrors: c.clientWriteErrors.Load(),
				WriteTargetTimeouts: c.writeTimeouts.Load(), WriteClientTimeouts: c.clientWriteTimeouts.Load(), ReadTimeouts: c.readTimeouts.Load(), Queue: len(c.writeCh), QueueCap: cap(c.writeCh), QueueDrops: c.queueDrops.Load(),
				SlowWriteTarget: c.slowWriteTarget.Load(), SlowWriteClient: c.slowWriteClient.Load()}
			if provider, ok := c.upstream.(connectionDiagnosticProvider); ok {
				s.Transport, s.TransportTruncated = sampleLinkTransport(provider)
			}
			m.observe(linkObservation{ID: id, Protocol: "nethernet", Client: session.NormalizeClientAddress(addr.String()), Route: monitorText(c.route, 256), Target: monitorText(rawUDPAddrString(c.mediaAddr), 256), Sample: s})
			return true
		})
	}
	m.endTick(now)
}

// linkStallIdleInterval is the sampling period while no tracked flow exists;
// active flows keep the 1s linkSampleInterval cadence.
const linkStallIdleInterval = 5 * time.Second

// signalLinkStallWake nudges the monitor goroutine without blocking; safe to
// call before the monitor starts (the pointer is nil then) and from any path.
func (p *RawUDPProxy) signalLinkStallWake() {
	if ch := p.linkStallWake.Load(); ch != nil {
		select {
		case *ch <- struct{}{}:
		default:
		}
	}
}

// hasLinkTrackedFlows reports whether any samplable flow exists, mirroring
// the filters in collectLinkSamples. It early-exits on the first active flow.
func (p *RawUDPProxy) hasLinkTrackedFlows() bool {
	active := false
	p.clients.Range(func(_, value any) bool {
		c := value.(*rawUDPClientInfo)
		if !c.pending.Load() && !c.kicked.Load() {
			active = true
			return false
		}
		return true
	})
	if active {
		return true
	}
	if r := p.nnRelay.Load(); r != nil {
		r.sessions.Range(func(_, value any) bool {
			c := value.(*netherNetSession)
			if !c.bound.Load() || c.client.Load() == nil {
				return true
			}
			select {
			case <-c.done:
				return true
			default:
			}
			active = true
			return false
		})
	}
	return active
}

// monitorLinkStalls samples link counters every second while flows are
// tracked and every linkStallIdleInterval while idle. A wake signal (first
// client/session creation) shortens the current idle sleep so the
// idle->active transition does not lose up to 5s of samples.
func (p *RawUDPProxy) monitorLinkStalls(ctx context.Context) {
	defer p.wg.Done()
	monitor := newLinkStallMonitor(monitorText(p.serverID, 128), p.emitLinkStallCapture)
	defer monitor.stop()
	wake := make(chan struct{}, 1)
	p.linkStallWake.Store(&wake)
	defer p.linkStallWake.Store(nil)
	for {
		idle := !p.hasLinkTrackedFlows()
		delay := linkStallIdleInterval
		if !idle {
			delay = linkSampleInterval
		}
		timer := time.NewTimer(delay)
	wait:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				p.collectLinkSamples(monitor, time.Now())
				break wait
			case <-wake:
				if !idle {
					// Already at the active cadence: keep the current timer
					// untouched so join bursts cannot starve sampling.
					continue
				}
				// A flow just appeared: re-evaluate the cadence now instead
				// of sleeping out the remaining idle interval.
				timer.Stop()
				break wait
			}
		}
	}
}
