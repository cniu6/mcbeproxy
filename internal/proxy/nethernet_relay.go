package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"mcpeserverproxy/internal/config"
	"mcpeserverproxy/internal/logger"
	"mcpeserverproxy/internal/netroute"
	"mcpeserverproxy/internal/session"
)

// NetherNet transparent relay.
//
// Minecraft 26.x clients first try NetherNet: GET /v1/join on the TCP twin of
// the server port (https, then http), then POST /v1/join/{id} with a full SDP
// offer; the answer carries the server's ICE candidates and everything after
// that is WebRTC (STUN + DTLS/SCTP) over UDP. The server's a=identity
// assertion only signs the DTLS fingerprints, so the relay can:
//
//  1. forward the offer to the upstream signaling endpoint (via the outbound),
//  2. replace the answer's candidates with our own public ip:port — the same
//     UDP port the RakNet listener already owns,
//  3. relay the still-encrypted media between that port and the upstream
//     candidate, demultiplexed by the STUN USERNAME ufrag.
//
// No decryption, no extra port, one UDP hop added — the same cost as raw_udp.
// The trade-off: the Login packet is inside DTLS, so player names are not
// visible on this path.

const (
	netherNetRelayIdleTimeout        = 60 * time.Second
	netherNetRelayUnboundTimeout     = 30 * time.Second
	netherNetRelaySweepInterval      = 5 * time.Second
	netherNetRelayMaxSessions        = 16384
	netherNetRelayUpstreamOKTTL      = 5 * time.Minute
	netherNetRelayUpstreamBadTTL     = 30 * time.Second
	netherNetRelayProbeTimeout       = 4 * time.Second
	netherNetRelayInitialProbeWait   = 200 * time.Millisecond
	netherNetRelayOfferTimeout       = 15 * time.Second
	netherNetRelayFailureThreshold   = 3
	netherNetRelayFailureWindow      = 10 * time.Minute
	netherNetRelayDegradeMin         = time.Minute
	netherNetRelayDegradeMax         = 5 * time.Minute
	netherNetRelayProbeGrace         = 2 * time.Minute
	netherNetRelayProbeRetry         = 10 * time.Second
	netherNetRelayWriteQueue         = 128
	netherNetRelayPacketSize         = 2048
	netherNetMaxSDPSize              = 1 << 20
	netherNetRelayMaxAddrsPerSession = 16

	stunMagicCookie        = 0x2112A442
	stunBindingRequest     = 0x0001
	stunAttrUsername       = 0x0006
	stunHeaderSize         = 20
	tlsRecordTypeHandshake = 0x16
)

var netherNetPacketPool = sync.Pool{New: func() any {
	b := make([]byte, netherNetRelayPacketSize)
	return &b
}}

type netherNetRelayDependencies struct {
	verifier   netherNetIdentityVerifier
	sessionMgr *session.SessionManager
	// accessChecker is an optional offer-time ACL gate (nil = allow), set the
	// same late-bound way as verifier. Only RawUDPProxy's automatic relay
	// supplies it; PlainUDPProxy's relay keeps no ACL.
	accessChecker func(netherNetIdentityObservation) (allowed bool, reason string)
	// stallWake nudges the owning proxy's link-stall sampler when a session is
	// created, so the idle->active transition does not wait out the idle tick.
	stallWake func()
}

type netherNetBridgeInfo struct {
	offer    []byte
	identity netherNetIdentityObservation
}

type netherNetRelay struct {
	netherNetRelayDependencies
	ctx         context.Context
	cancel      context.CancelFunc
	serverID    string
	conf        func() *config.ServerConfig // live server config of the owning proxy (hot-reloaded)
	outboundMgr OutboundManager
	udp         *net.UDPConn // the RakNet listener socket, shared for media
	listenPort  uint16

	tcp        net.Listener
	httpServer *http.Server
	httpClient *http.Client

	sessions sync.Map // server ufrag -> *netherNetSession
	byAddr   sync.Map // client netip.AddrPort -> *netherNetSession
	count    atomic.Int32
	offers   chan struct{} // 在读取 SDP 和观察身份前限制并发半连接

	upstreamMu      sync.Mutex
	upstreamBase    string
	upstreamErr     error
	upstreamChecked time.Time
	upstreamProbe   netherNetProbeResult
	probing         atomic.Bool

	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	lifeMu    sync.Mutex // guards stopped vs. wg.Add so no goroutine starts after Close waits
	draining  bool       // 重建前阻止新 offer 发布，活动连接检查和标记使用同一锁
	stopped   bool

	firstProbe     chan struct{} // closed when the first upstream probe has finished
	firstProbeOnce sync.Once

	healthMu      sync.Mutex
	failStreak    int
	lastFailAt    time.Time
	degradeStreak int
	degradedUntil time.Time
	lastGoodAt    time.Time
	retryAt       time.Time
}

type netherNetSession struct {
	id                                                               string
	identity                                                         netherNetIdentityObservation
	route                                                            string // 会话创建时选定的出口，不随配置热更新改写
	lastClientPacket, lastTargetPacket                               atomic.Int64
	maxClientGap, maxTargetGap                                       atomic.Int64
	lastWriteTarget, maxWriteTarget, slowWriteTarget                 atomic.Int64
	lastWriteClient, maxWriteClient, slowWriteClient                 atomic.Int64
	clientWriteErrors, clientWriteTimeouts, readTimeouts, queueDrops atomic.Int64
	rateAt                                                           time.Time // 以下速率快照由 syncMu 保护，只在管理读取时计算
	rateUp, rateDown, upRate, downRate                               int64
	binding                                                          netherNetICEBinding
	ingressMu                                                        sync.Mutex // 单会话入队与关停互斥，防止 drain 后仍归还不了缓冲
	syncMu                                                           sync.Mutex // 保护统一会话注册、累计同步与关闭，不能复活已关闭的会话
	activeSession                                                    *session.Session
	closed                                                           bool
	closeReason                                                      string
	workers                                                          sync.WaitGroup
	ufrag                                                            string
	upstream                                                         net.PacketConn
	mediaAddr                                                        net.Addr
	created                                                          time.Time
	lastActive                                                       atomic.Int64
	client                                                           atomic.Pointer[netip.AddrPort] // 下行目的地址：客户端媒体所在的路径
	bound                                                            atomic.Bool

	// 客户端路径（nethernet_relay_paths.go）。pathMu 保护路径表与检查事务；
	// 当前路径的两个时钟由热路径无锁刷新。
	pathMu           sync.Mutex
	paths            []netherNetClientPath
	transactions     map[[12]byte]netip.AddrPort
	transactionRing  [netherNetRelayTransactions][12]byte
	transactionNext  int
	currentMedia     atomic.Int64 // 当前路径最后一个媒体（非 STUN）包，UnixNano
	currentCheck     atomic.Int64 // 当前路径最后一个 STUN 包，UnixNano
	pathCarriedMedia atomic.Bool  // 当前路径被选中后承载过媒体
	pathSwitches     atomic.Int64 // 媒体开始后的换路次数
	secondaryChecks  atomic.Int64 // 非当前路径的已认证检查，下行未动（备用对保活）
	secondaryPackets atomic.Int64 // 非当前路径来的其它报文，已转发
	// 上次采样以来结束的最大包间隔；累计最大值只动一次，等长的重复卡顿靠它发现。
	windowClientGap, windowTargetGap atomic.Int64

	writeCh   chan *netherNetPacket
	done      chan struct{}
	closeOnce sync.Once

	packetsUp   atomic.Int64
	packetsDown atomic.Int64
	bytesUp     atomic.Int64
	bytesDown   atomic.Int64
	// Upstream write failures: timeouts mean the outbound blocked past the
	// write deadline (the datagram is dropped, as UDP would be).
	writeTimeouts atomic.Int64
	writeErrors   atomic.Int64
}

type netherNetPacket struct {
	buf *[]byte
	n   int
}

// 能力响应属于目标服；只缓存完整快照，不推测或伪造游戏版本及扩展字段。
type netherNetProbeResult struct {
	status      int
	contentType string
	body        []byte
}

// newNetherNetRelay starts the signaling listener on the TCP twin of udp's
// port. The caller routes datagrams through handleDatagram.
func newNetherNetRelay(serverID string, conf func() *config.ServerConfig, outboundMgr OutboundManager, udp *net.UDPConn, deps ...netherNetRelayDependencies) (*netherNetRelay, error) {
	if !conf().IsDirectConnection() && outboundMgr == nil {
		return nil, fmt.Errorf("nethernet relay: outbound manager unavailable for %s", serverID)
	}
	udpAddr, ok := udp.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, fmt.Errorf("nethernet relay: unexpected udp address %v", udp.LocalAddr())
	}
	tcpAddr := &net.TCPAddr{IP: udpAddr.IP, Port: udpAddr.Port, Zone: udpAddr.Zone}
	tcpNetwork := listenNetworkForAddress("tcp", tcpAddr.String())
	ln, err := net.Listen(tcpNetwork, tcpAddr.String())
	if err != nil {
		return nil, fmt.Errorf("nethernet relay: listen tcp %s: %w", tcpAddr, err)
	}
	r := &netherNetRelay{
		serverID:    serverID,
		conf:        conf,
		outboundMgr: outboundMgr,
		udp:         udp,
		listenPort:  uint16(udpAddr.Port),
		tcp:         ln,
		done:        make(chan struct{}),
		firstProbe:  make(chan struct{}),
		offers:      make(chan struct{}, 256),
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	if len(deps) > 0 {
		r.netherNetRelayDependencies = deps[0]
	}
	r.httpClient = &http.Client{
		Transport: &http.Transport{
			DialContext:           r.dialSignaling,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // trust comes from the SDP a=identity, not the TLS chain
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: netherNetRelayOfferTimeout,
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/join", r.handleProbe)
	mux.HandleFunc("POST /v1/join/{networkID}", r.handleOffer)
	r.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      netherNetRelayOfferTimeout + 5*time.Second,
		IdleTimeout:       30 * time.Second,
	}
	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		_ = r.httpServer.Serve(plainHTTPOnlyListener{ln})
	}()
	go func() {
		defer r.wg.Done()
		r.sweep()
	}()
	_, _ = r.upstream(context.Background()) // start the first probe now
	logger.Info("NetherNet relay started: server=%s signaling=tcp/%d media=udp/%d", serverID, udpAddr.Port, udpAddr.Port)
	return r, nil
}

func (r *netherNetRelay) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		close(r.done)
		r.cancel()
		r.lifeMu.Lock()
		r.stopped = true
		r.lifeMu.Unlock()
		_ = r.httpServer.Close()
		r.sessions.Range(func(_, v any) bool {
			r.closeSession(v.(*netherNetSession), "relay stopped")
			return true
		})
	})
	r.wg.Wait()
	return nil
}

// handleDatagram reports whether pkt belongs to a relayed NetherNet session;
// if so it has been queued upstream and the caller must not treat it as
// RakNet. It must run before RakNet dispatch: a STUN success response starts
// with 0x01, the same byte as a RakNet unconnected ping.
func (r *netherNetRelay) handleDatagram(pkt []byte, from netip.AddrPort) bool {
	if r == nil || r.count.Load() == 0 {
		return false
	}
	// 在接收边界统一端点表示，使会话键、日志、NAT重绑定与API保持一致。
	// Unmap只去除IPv4映射前缀，不改变真正的IPv6地址。
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	ufrag, isBinding := stunRequestServerUfrag(pkt)
	if !isBinding {
		v, ok := r.byAddr.Load(from)
		if !ok {
			return false
		}
		s := v.(*netherNetSession)
		if event := s.fromClientDatagram(pkt, from); event.switched {
			r.logPathSwitch(s, from, event)
		}
		return true
	}
	v, ok := r.sessions.Load(ufrag)
	if !ok {
		return false
	}
	s := v.(*netherNetSession)
	if s.binding.CheckClientBinding(pkt) != nil {
		return true
	}
	r.lifeMu.Lock()
	defer r.lifeMu.Unlock()
	select {
	case <-s.done:
		return true
	default:
	}
	if r.stopped {
		return true
	}
	if owner, occupied := r.byAddr.Load(from); occupied && owner != s {
		return true
	}
	now := time.Now()
	// 每个通过认证的地址是客户端的一条路径（每对 ICE 候选一条，外加 NAT 重绑定）；
	// 哪条路径接收下行由 authenticatedCheck 决定，不是“最后发检查的那条”。
	event := s.authenticatedCheck(pkt, from, now)
	if !event.forward {
		return true // 跨地址重放的事务：是本会话的，丢弃
	}
	if event.evicted.IsValid() {
		r.byAddr.CompareAndDelete(event.evicted, s)
	}
	r.byAddr.Store(from, s)
	switch {
	case s.bound.CompareAndSwap(false, true):
		logger.Info("NetherNet relay: client bound server=%s client=%s ufrag=%s media=%s", r.serverID, from, ufrag, s.mediaAddr)
	case event.added:
		// 多路径客户端的直接证据：同一会话从第二个地址通过了认证。
		logger.Info("NetherNet relay: additional client path server=%s session=%s path=%s paths=%d downstream=%s",
			r.serverID, s.id, from, s.pathCount(), netherNetAddrText(s.client.Load()))
	}
	if event.switched {
		r.logPathSwitch(s, from, event)
	}
	s.enqueueUpstream(pkt, now)
	r.registerMediaSession(s, from)
	return true
}

func netherNetAddrText(addr *netip.AddrPort) string {
	if addr == nil {
		return "-"
	}
	return addr.String()
}

// logPathSwitch 只记录媒体开始后的换路；检查阶段的选路每个多网卡客户端都会有。
func (r *netherNetRelay) logPathSwitch(s *netherNetSession, to netip.AddrPort, event netherNetPathEvent) {
	if !event.handover {
		return
	}
	// 换路本应罕见；万一某个客户端来回切，日志量仍有上限。
	if n := s.pathSwitches.Load(); n > 16 && n%64 != 0 {
		return
	}
	logger.Info("NetherNet relay: client path switched server=%s session=%s from=%s to=%s reason=%s switches=%d",
		r.serverID, s.id, event.previous, to, event.reason, s.pathSwitches.Load())
}

// enqueueUpstream 把客户端报文排入上行队列；选路已由调用方完成。
func (s *netherNetSession) enqueueUpstream(pkt []byte, now time.Time) {
	s.ingressMu.Lock()
	defer s.ingressMu.Unlock()
	select {
	case <-s.done:
		return
	default:
	}
	s.lastActive.Store(now.UnixNano())
	rawUDPRecordPacketGapWindow(&s.lastClientPacket, &s.maxClientGap, &s.windowClientGap, now)
	buf := netherNetPacketPool.Get().(*[]byte)
	if len(pkt) > len(*buf) {
		netherNetPacketPool.Put(buf)
		return
	}
	n := copy(*buf, pkt)
	select {
	case s.writeCh <- &netherNetPacket{buf: buf, n: n}:
	default:
		s.queueDrops.Add(1)
		netherNetPacketPool.Put(buf) // UDP semantics: drop under congestion rather than stall the listener
	}
}

func (r *netherNetRelay) forwardUpstream(s *netherNetSession) {
	defer r.wg.Done()
	defer s.workers.Done()
	defer func() {
		for {
			select {
			case packet := <-s.writeCh:
				netherNetPacketPool.Put(packet.buf)
			default:
				return
			}
		}
	}()
	var writeDeadlineAt time.Time // refreshed only when under half the timeout is left
	for {
		select {
		case <-s.done:
			return
		case p := <-s.writeCh:
			select {
			case <-s.done:
				netherNetPacketPool.Put(p.buf)
				return
			default:
			}
			if now := time.Now(); writeDeadlineAt.Sub(now) < 125*time.Millisecond {
				writeDeadlineAt = now.Add(250 * time.Millisecond)
				_ = s.upstream.SetWriteDeadline(writeDeadlineAt)
			}
			started := time.Now()
			_, err := writePacketConn(s.upstream, (*p.buf)[:p.n], s.mediaAddr)
			rawUDPRecordWriteLatency(&s.lastWriteTarget, &s.maxWriteTarget, &s.slowWriteTarget, time.Since(started))
			if err == nil {
				s.packetsUp.Add(1)
				s.bytesUp.Add(int64(p.n))
			} else if isTimeoutError(err) {
				s.writeTimeouts.Add(1)
			} else {
				s.writeErrors.Add(1)
			}
			netherNetPacketPool.Put(p.buf)
		}
	}
}

func (r *netherNetRelay) forwardDownstream(s *netherNetSession) {
	defer r.wg.Done()
	defer s.workers.Done()
	defer r.closeSession(s, "upstream closed")
	buf := make([]byte, netherNetRelayPacketSize)
	for {
		_ = s.upstream.SetReadDeadline(time.Now().Add(netherNetRelaySweepInterval))
		n, err := readPacketConn(s.upstream, buf)
		if err != nil {
			select {
			case <-s.done:
				return
			case <-r.done:
				return // relay closing: never outlive it, even for a session it missed
			default:
			}
			if isTimeoutError(err) || isRecoverableConnError(err) {
				s.readTimeouts.Add(1)
				continue
			}
			return
		}
		now := time.Now()
		s.lastActive.Store(now.UnixNano())
		rawUDPRecordPacketGapWindow(&s.lastTargetPacket, &s.maxTargetGap, &s.windowTargetGap, now)
		dst := s.client.Load()
		if dst == nil {
			continue // client has not reached us yet; ICE will retransmit
		}
		to := *dst
		// 检查的应答只对发起它的候选对有意义：送到别的路径会被客户端按未知
		// 事务丢弃，那条路径随后就被判为不可写。
		if path, ok := s.bindingResponsePath(buf[:n]); ok {
			to = path
		}
		started := time.Now()
		_, err = r.udp.WriteToUDPAddrPort(buf[:n], to)
		rawUDPRecordWriteLatency(&s.lastWriteClient, &s.maxWriteClient, &s.slowWriteClient, time.Since(started))
		if err == nil {
			if s.packetsDown.Add(1) == 1 {
				r.recordMediaOK()
			}
			s.bytesDown.Add(int64(n))
		} else if isTimeoutError(err) {
			s.clientWriteTimeouts.Add(1)
		} else {
			s.clientWriteErrors.Add(1)
		}
	}
}

func (r *netherNetRelay) sweep() {
	t := time.NewTicker(netherNetRelaySweepInterval)
	defer t.Stop()
	for {
		select {
		case <-r.done:
			return
		case now := <-t.C:
			r.sessions.Range(func(_, v any) bool {
				s := v.(*netherNetSession)
				r.syncSessionStats(s, now)
				switch {
				case !s.bound.Load() && now.Sub(s.created) > netherNetRelayUnboundTimeout:
					r.closeSession(s, "client never reached the relay")
				case now.Sub(time.Unix(0, s.lastActive.Load())) > netherNetRelayIdleTimeout:
					r.closeSession(s, "idle")
				}
				return true
			})
		}
	}
}

func (r *netherNetRelay) closeSession(s *netherNetSession, reason string) {
	s.closeOnce.Do(func() {
		s.syncMu.Lock()
		s.closed = true
		s.closeReason = reason
		s.ingressMu.Lock()
		close(s.done)
		s.ingressMu.Unlock()
		s.syncMu.Unlock()
		_ = s.upstream.Close()
		r.lifeMu.Lock()
		r.sessions.CompareAndDelete(s.ufrag, s)
		s.pathMu.Lock()
		paths := len(s.paths)
		for _, p := range s.paths {
			r.byAddr.CompareAndDelete(p.addr, s)
		}
		s.pathMu.Unlock()
		r.count.Add(-1)
		r.lifeMu.Unlock()
		// 最终快照由发布时已注册的回收器等待双向转发退出后写入。
		// paths>1 即多路径客户端；backup_checks 是没有再打断媒体的备用对保活次数。
		logger.Info("NetherNet relay: session closed server=%s client=%s reason=%s duration=%v up_packets=%d down_packets=%d up_bytes=%d down_bytes=%d up_write_timeouts=%d up_write_errors=%d paths=%d path_switches=%d backup_checks=%d",
			r.serverID, netherNetAddrText(s.client.Load()), reason, time.Since(s.created).Round(time.Second),
			s.packetsUp.Load(), s.packetsDown.Load(), s.bytesUp.Load(), s.bytesDown.Load(),
			s.writeTimeouts.Load(), s.writeErrors.Load(), paths, s.pathSwitches.Load(), s.secondaryChecks.Load())
		if s.packetsDown.Load() == 0 && (reason == "client never reached the relay" || reason == "upstream closed" || reason == "idle") {
			r.recordSetupFailure(reason)
		}
	})
}

// handleProbe answers GET /v1/join. A non-2xx makes the client fall back to
// RakNet, so only say yes when the upstream really speaks NetherNet.
func (r *netherNetRelay) handleProbe(w http.ResponseWriter, req *http.Request) {
	if r.degraded(time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, err := r.upstream(req.Context())
	if errors.Is(err, errNetherNetUpstreamUnknown) {
		// 客户端可能只做一次能力探测。首次请求允许快目标完成初探，但不
		// 跟随上游数秒的超时；未探测完成不冒充目标支持 NetherNet。
		timer := time.NewTimer(netherNetRelayInitialProbeWait)
		defer timer.Stop()
		select {
		case <-r.firstProbe:
		case <-timer.C:
		case <-req.Context().Done():
		case <-r.done:
		}
		_, err = r.upstream(req.Context())
	}
	r.upstreamMu.Lock()
	probe := r.upstreamProbe
	probeErr := r.upstreamErr
	r.upstreamMu.Unlock()
	if err != nil || probeErr != nil || probe.status < 200 || probe.status >= 300 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if probe.contentType != "" {
		w.Header().Set("Content-Type", probe.contentType)
	}
	w.WriteHeader(probe.status)
	_, _ = w.Write(probe.body)
}

func (r *netherNetRelay) handleOffer(w http.ResponseWriter, req *http.Request) {
	if !r.track(1) {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer r.wg.Done()
	select {
	case r.offers <- struct{}{}:
		defer func() { <-r.offers }()
	default:
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	req.Close = true
	if r.degraded(time.Now()) {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	networkID := req.PathValue("networkID")
	// 新版规范将 NetworkID 定义为不透明字符串；校验交给目标服，不能
	// 因旧库使用十进制 uint64 就在透明代理额外拒绝 GUID 等合法形式。
	if networkID == "" {
		http.Error(w, "Missing Network ID", http.StatusBadRequest)
		return
	}
	offer, err := io.ReadAll(http.MaxBytesReader(w, req.Body, netherNetMaxSDPSize))
	if err != nil || len(offer) == 0 {
		http.Error(w, "Missing SDP offer in request body", http.StatusBadRequest)
		return
	}
	if r.count.Load() >= netherNetRelayMaxSessions {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), netherNetRelayOfferTimeout)
	defer cancel()

	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()
	identity := netherNetIdentityObservation{Status: "unavailable", ReasonCode: "verifier_unavailable"}
	if r.verifier != nil {
		observed, verifyErr := r.verifier.VerifyOffer(ctx, offer)
		if verifyErr == nil {
			identity = observed
		}
	}

	// Offer-time ACL gate, before any upstream contact. A denial answers
	// exactly like an unhealthy relay (503) so the client falls back to
	// RakNet, where the login-based ACL applies and shows the kick message.
	// It must not call recordSetupFailure or influence degrade/health, and
	// no relay lock is held while the (possibly SQLite-backed) checker runs.
	if r.accessChecker != nil {
		if allowed, reason := r.accessChecker(identity); !allowed {
			// Never log an unverified claimed name: only a verified
			// signaling identity carries a trustworthy DisplayName.
			player := ""
			if identity.Status == "verified_signaling" && identity.DisplayName != "" {
				player = identity.DisplayName
			}
			identityTag := identity.Status
			if identity.ReasonCode != "" {
				identityTag += ":" + identity.ReasonCode
			}
			logger.Info("NetherNet ACL denied: server=%s player=%q reason=%s identity=%s", r.serverID, player, reason, identityTag)
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
			return
		}
	}

	base, err := r.upstream(ctx)
	if errors.Is(err, errNetherNetUpstreamUnknown) {
		// An offer right after start: wait for the first probe instead of failing.
		select {
		case <-r.firstProbe:
		case <-ctx.Done():
		}
		base, err = r.upstream(ctx)
	}
	if err != nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/join/"+url.PathEscape(networkID), bytes.NewReader(offer))
	if err != nil {
		http.Error(w, "Bad upstream", http.StatusBadGateway)
		return
	}
	upReq.Header.Set("Content-Type", "application/sdp")
	if ua := req.Header.Get("User-Agent"); ua != "" {
		upReq.Header.Set("User-Agent", ua)
	}
	resp, err := r.httpClient.Do(upReq)
	if err != nil {
		r.recordSetupFailure("offer_transport")
		logger.Warn("NetherNet relay: offer to upstream failed server=%s upstream=%s err=%v", r.serverID, base, err)
		http.Error(w, "Timed out waiting for answer", http.StatusBadGateway)
		return
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, netherNetMaxSDPSize+1))
	resp.Body.Close()
	if err != nil || len(answer) > netherNetMaxSDPSize {
		r.recordSetupFailure("answer_read")
		http.Error(w, "Bad upstream answer", http.StatusBadGateway)
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !bytes.HasPrefix(answer, []byte("v=0")) {
		if resp.StatusCode >= 500 || resp.StatusCode/100 == 2 {
			r.recordSetupFailure("upstream_answer")
		}
		// Error codes and non-SDP bodies are the client's business.
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(answer)
		return
	}

	rewritten, err := r.bridge(ctx, req, string(answer), netherNetBridgeInfo{offer: offer, identity: identity})
	if err != nil {
		r.recordSetupFailure("bridge")
		logger.Warn("NetherNet relay: cannot bridge answer server=%s err=%v", r.serverID, err)
		http.Error(w, "An error has occurred while handling this request", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/sdp")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write([]byte(rewritten))
}

// bridge opens the upstream media leg for an SDP answer and returns the
// answer with its candidates replaced by the relay's public address.
func (r *netherNetRelay) bridge(ctx context.Context, req *http.Request, answer string, infos ...netherNetBridgeInfo) (string, error) {
	var binding netherNetICEBinding
	identity := netherNetIdentityObservation{Status: "missing", ReasonCode: "identity_missing"}
	if len(infos) > 0 {
		var err error
		if binding, err = newNetherNetICEBinding(infos[0].offer, []byte(answer)); err != nil {
			return "", err
		}
		identity = infos[0].identity
	}
	ufrag, candidates := parseSDPICE(answer)
	if ufrag == "" {
		return "", errors.New("answer has no ice-ufrag")
	}
	signalingIP := r.upstreamIP(ctx)
	media, ok := pickNetherNetMediaCandidate(candidates, signalingIP)
	if !ok {
		return "", errors.New("answer has no usable UDP candidate")
	}
	public, err := r.advertisedAddr(ctx, req)
	if err != nil {
		return "", err
	}
	upstream, mediaAddr, err := r.dialMedia(ctx, media)
	if err != nil {
		return "", fmt.Errorf("dial media %s: %w", media, err)
	}
	s := &netherNetSession{
		id:        uuid.NewString(),
		identity:  identity,
		route:     r.routeName(),
		binding:   binding,
		ufrag:     ufrag,
		upstream:  upstream,
		mediaAddr: mediaAddr,
		created:   time.Now(),
		writeCh:   make(chan *netherNetPacket, netherNetRelayWriteQueue),
		done:      make(chan struct{}),
	}
	s.lastActive.Store(time.Now().UnixNano())
	// Register the goroutines and publish the session under one lock: Close
	// sets stopped and then sweeps r.sessions, so a session is either refused
	// here or seen (and closed) by that sweep. Publishing it after the check
	// let Close miss it and hang in wg.Wait on its forwarders.
	r.lifeMu.Lock()
	if r.stopped || r.draining {
		r.lifeMu.Unlock()
		_ = upstream.Close()
		return "", errors.New("relay stopped")
	}
	// ufrag 冲突或重复 offer 不能替换现存连接，也不能转移地址所有权。
	if r.count.Load() >= netherNetRelayMaxSessions {
		r.lifeMu.Unlock()
		_ = upstream.Close()
		return "", errors.New("relay full")
	}
	if _, loaded := r.sessions.LoadOrStore(ufrag, s); loaded {
		r.lifeMu.Unlock()
		_ = upstream.Close()
		return "", errors.New("ICE session collision")
	}
	if r.stallWake != nil {
		r.stallWake()
	}
	r.wg.Add(3)
	s.workers.Add(2)
	r.count.Add(1)
	r.lifeMu.Unlock()
	go r.forwardUpstream(s)
	go r.forwardDownstream(s)
	go func() {
		defer r.wg.Done()
		s.workers.Wait()
		s.syncMu.Lock()
		reason := s.closeReason
		s.syncMu.Unlock()
		r.finishMediaSession(s, reason)
	}()
	logger.Info("NetherNet relay: session created server=%s ufrag=%s media=%s advertised=%s route=%s",
		r.serverID, ufrag, media, public, r.routeName())
	return rewriteSDPCandidates(answer, public), nil
}

func (r *netherNetRelay) routeName() string {
	if r.conf().IsDirectConnection() {
		return DirectNodeName
	}
	return r.conf().GetProxyOutbound()
}

// advertisedAddr is where the client should send media: the configured public
// address, or else the host it used for signaling on our (shared) port.
func (r *netherNetRelay) advertisedAddr(ctx context.Context, req *http.Request) (netip.AddrPort, error) {
	hostport := strings.TrimSpace(r.conf().NetherNetPublicAddr)
	if hostport == "" {
		hostport = req.Host
	}
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		host, portStr = hostport, ""
	}
	port := r.listenPort
	if portStr != "" {
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("bad advertised port %q", portStr)
		}
		port = uint16(p)
	}
	ip, err := resolveNetherNetHost(ctx, strings.Trim(host, "[]"))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve advertised host %q: %w", host, err)
	}
	// HTTP 能经回环访问，不代表 ICE 会在回环接口收集可配对的候选。
	// 自动、全接口监听时改用真正的本机网卡地址；仅本机可用，绝不把它
	// 作为远程公网地址猜测，也不覆盖用户明确指定的映射或仅回环监听。
	if r.conf().NetherNetPublicAddr == "" && ip.IsLoopback() && r.udp != nil {
		if local, ok := r.udp.LocalAddr().(*net.UDPAddr); ok && local.IP.IsUnspecified() {
			ip, err = r.localMediaIPv4(ctx)
			if err != nil {
				return netip.AddrPort{}, err
			}
		}
	}
	return netip.AddrPortFrom(ip, port), nil
}

// 优先沿用到目标的路由网卡，UDP connect 只查询系统路由，不发送报文。
// 目标本身在回环（本机中继链/测试）时复用现有接口缓存，不查询公网IP服务。
func (r *netherNetRelay) localMediaIPv4(ctx context.Context) (netip.Addr, error) {
	if target := r.upstreamIP(ctx); target.IsValid() && target.Is4() && !target.IsLoopback() {
		conn, err := netroute.DialUDP(net.UDPAddrFromAddrPort(netip.AddrPortFrom(target, 1)))
		if err == nil {
			local, _ := netip.AddrFromSlice(conn.LocalAddr().(*net.UDPAddr).IP)
			_ = conn.Close()
			if local = local.Unmap(); local.IsGlobalUnicast() && local.Is4() {
				return local, nil
			}
		}
	}
	interfaces, _, err := netroute.ListInterfaces(false)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("enumerate local media interfaces: %w", err)
	}
	for _, iface := range interfaces {
		if !iface.Up || iface.Loopback {
			continue
		}
		for _, address := range iface.IPv4 {
			if local, err := netip.ParseAddr(address); err == nil && local.IsGlobalUnicast() {
				return local, nil
			}
		}
	}
	return netip.Addr{}, errors.New("no non-loopback IPv4 interface for local NetherNet media")
}

func resolveNetherNetHost(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(ips) == 0 {
		return netip.Addr{}, errors.New("no IPv4 address")
	}
	return ips[0].Unmap(), nil
}

func (r *netherNetRelay) upstreamHostPort() (host string, port int) {
	return r.conf().Target, r.conf().Port
}

func (r *netherNetRelay) upstreamIP(ctx context.Context) netip.Addr {
	host := strings.TrimSpace(r.conf().TargetIP)
	if host == "" {
		host, _ = r.upstreamHostPort()
	}
	ip, _ := resolveNetherNetHost(ctx, host)
	return ip
}

var errNetherNetUpstreamUnknown = errors.New("upstream signaling not probed yet")

// upstream 返回缓存的目标信令地址，不在这里同步访问网络；过期时触发后台探测。
// GET 初次请求在 handleProbe 中有独立的短等待上限，慢目标仍明确返回不可用。
// 是否能回退 RakNet 由客户端/目标的实际支持决定，不保证所有26.60构建都能回退。
func (r *netherNetRelay) upstream(context.Context) (string, error) {
	r.upstreamMu.Lock()
	defer r.upstreamMu.Unlock()
	ttl := netherNetRelayUpstreamOKTTL
	if r.upstreamErr != nil {
		ttl = netherNetRelayUpstreamBadTTL
	}
	due := time.Since(r.upstreamChecked) >= ttl || (!r.retryAt.IsZero() && !time.Now().Before(r.retryAt))
	if due && r.probing.CompareAndSwap(false, true) {
		if r.track(1) {
			go r.probeUpstream()
		} else {
			r.probing.Store(false)
		}
	}
	if r.upstreamBase != "" && r.upstreamErr == nil {
		return r.upstreamBase, nil
	}
	if r.upstreamErr == nil {
		return "", errNetherNetUpstreamUnknown
	}
	return "", r.upstreamErr
}

// probeUpstream checks the upstream signaling endpoint the way the Minecraft
// client does (https first, then http) and caches the result.
func (r *netherNetRelay) probeUpstream() {
	defer r.wg.Done()
	defer r.probing.Store(false)
	var bases []string
	if u := strings.TrimRight(strings.TrimSpace(r.conf().NetherNetUpstream), "/"); u != "" {
		bases = []string{u}
	} else {
		host, port := r.upstreamHostPort()
		hp := net.JoinHostPort(host, strconv.Itoa(port))
		bases = []string{"https://" + hp, "http://" + hp}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-r.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	base, err := "", error(nil)
	var probe netherNetProbeResult
	for _, b := range bases {
		if probe, err = r.probeBase(ctx, b); err == nil {
			base = b
			break
		}
	}
	if base == "" && err == nil {
		err = errors.New("no upstream signaling endpoint")
	}

	now := time.Now()
	r.upstreamMu.Lock()
	defer r.upstreamMu.Unlock()
	if err != nil && r.upstreamErr == nil && r.upstreamBase != "" && now.Sub(r.lastGoodAt) < netherNetRelayProbeGrace {
		r.upstreamChecked, r.retryAt = now, now.Add(netherNetRelayProbeRetry)
		logger.Info("NetherNet relay: upstream probe failed, keeping last good signaling: server=%s err=%v", r.serverID, err)
		return
	}
	switch {
	case err == nil && (r.upstreamBase != base || r.upstreamErr != nil || r.upstreamChecked.IsZero()):
		logger.Info("NetherNet relay: upstream signaling server=%s base=%s", r.serverID, base)
	case err != nil && r.upstreamErr == nil:
		logger.Info("NetherNet relay: upstream has no NetherNet signaling, clients fall back to RakNet: server=%s err=%v", r.serverID, err)
	}
	r.upstreamBase, r.upstreamErr, r.upstreamChecked, r.retryAt = base, err, now, time.Time{}
	r.upstreamProbe = probe
	if err == nil {
		r.lastGoodAt = now
	}
	r.firstProbeOnce.Do(func() { close(r.firstProbe) })
}

// configChanged drops the cached upstream probe so a changed target or
// nethernet_upstream is picked up on the next request instead of after the
// cache TTL. Everything else reads the live config through r.conf.
func (r *netherNetRelay) configChanged() {
	if r == nil {
		return
	}
	r.upstreamMu.Lock()
	r.upstreamChecked = time.Time{}
	r.upstreamMu.Unlock()
}

func (r *netherNetRelay) degraded(now time.Time) bool {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	return now.Before(r.degradedUntil)
}

func (r *netherNetRelay) recordSetupFailure(reason string) {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	now := time.Now()
	if now.Before(r.degradedUntil) {
		return
	}
	if now.Sub(r.lastFailAt) > netherNetRelayFailureWindow {
		r.failStreak = 0
	}
	r.lastFailAt = now
	r.failStreak++
	if r.failStreak < netherNetRelayFailureThreshold {
		return
	}
	cooldown := netherNetRelayDegradeMax
	if r.degradeStreak < 3 {
		cooldown = netherNetRelayDegradeMin << r.degradeStreak
	}
	r.failStreak = 0
	r.degradeStreak++
	r.degradedUntil = now.Add(cooldown)
	logger.Warn("NetherNet degraded: server=%s reason=%s, clients fall back to RakNet for %v", r.serverID, reason, cooldown)
}

func (r *netherNetRelay) recordMediaOK() {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	if time.Now().Before(r.degradedUntil) {
		return
	}
	if r.degradeStreak > 0 {
		logger.Info("NetherNet recovered: server=%s", r.serverID)
	}
	r.failStreak, r.degradeStreak = 0, 0
}

// track registers n goroutines with the relay unless it is closing.
func (r *netherNetRelay) track(n int) bool {
	r.lifeMu.Lock()
	defer r.lifeMu.Unlock()
	if r.stopped {
		return false
	}
	r.wg.Add(n)
	return true
}

func (r *netherNetRelay) probeBase(ctx context.Context, base string) (netherNetProbeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, netherNetRelayProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/join", nil)
	if err != nil {
		return netherNetProbeResult{}, err
	}
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return netherNetProbeResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return netherNetProbeResult{}, fmt.Errorf("%s/v1/join: %s", base, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, netherNetMaxSDPSize+1))
	if err != nil {
		return netherNetProbeResult{}, fmt.Errorf("read upstream capability response: %w", err)
	}
	if len(body) > netherNetMaxSDPSize {
		return netherNetProbeResult{}, errors.New("upstream capability response too large")
	}
	return netherNetProbeResult{status: resp.StatusCode, contentType: resp.Header.Get("Content-Type"), body: body}, nil
}

type netherNetTCPDialer interface {
	DialTCPContext(ctx context.Context, outboundName, destination string) (net.Conn, error)
}

func (r *netherNetRelay) dialSignaling(ctx context.Context, network, address string) (net.Conn, error) {
	if pinned := strings.TrimSpace(r.conf().TargetIP); pinned != "" {
		if _, port, err := net.SplitHostPort(address); err == nil {
			address = net.JoinHostPort(pinned, port)
		}
	}
	if !r.conf().IsDirectConnection() {
		if d, ok := r.outboundMgr.(netherNetTCPDialer); ok {
			return d.DialTCPContext(ctx, r.conf().GetProxyOutbound(), address)
		}
	}
	return netroute.Dialer(10*time.Second, address).DialContext(ctx, network, address)
}

func (r *netherNetRelay) dialMedia(ctx context.Context, media netip.AddrPort) (net.PacketConn, net.Addr, error) {
	dest := net.UDPAddrFromAddrPort(media)
	if r.conf().IsDirectConnection() {
		conn, err := netroute.DialUDP(dest)
		if err != nil {
			return nil, nil, err
		}
		tuneUDPSocketForServer(conn, r.conf(), "nethernet_relay:"+media.String())
		return conn, dest, nil
	}
	outbound := r.conf().GetProxyOutbound()
	if r.conf().IsGroupSelection() || r.conf().IsMultiNodeSelection() {
		selected, err := r.outboundMgr.SelectOutboundWithFailoverForServer(r.serverID, outbound, r.conf().GetLoadBalance(), r.conf().GetLoadBalanceSort(), nil)
		if err != nil {
			return nil, nil, err
		}
		if IsDirectSelection(selected) {
			conn, err := netroute.DialUDP(dest)
			if err != nil {
				return nil, nil, err
			}
			return conn, dest, nil
		}
		outbound = selected.Name
	}
	conn, err := dialPacketConnForFailover(ctx, r.outboundMgr, outbound, media.String())
	if err != nil {
		return nil, nil, err
	}
	tunePacketConnBuffersForNode(conn, r.conf(), r.outboundMgr, outbound, "nethernet_relay:"+r.serverID+":"+outbound)
	return conn, dest, nil
}

// stunRequestServerUfrag returns the answerer's ufrag from a STUN Binding
// Request's USERNAME ("<server ufrag>:<client ufrag>", RFC 8445 §7.2.2).
func stunRequestServerUfrag(pkt []byte) (string, bool) {
	if len(pkt) < stunHeaderSize ||
		binary.BigEndian.Uint16(pkt[0:2]) != stunBindingRequest ||
		binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return "", false
	}
	end := stunHeaderSize + int(binary.BigEndian.Uint16(pkt[2:4]))
	if end > len(pkt) {
		return "", false
	}
	for off := stunHeaderSize; off+4 <= end; {
		typ := binary.BigEndian.Uint16(pkt[off : off+2])
		l := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		v := off + 4
		if v+l > end {
			return "", false
		}
		if typ == stunAttrUsername {
			if i := bytes.IndexByte(pkt[v:v+l], ':'); i > 0 {
				return string(pkt[v : v+i]), true
			}
			return "", false
		}
		off = v + (l+3)&^3
	}
	return "", false
}

type sdpCandidate struct {
	addr netip.AddrPort
	typ  string
}

// parseSDPICE extracts the ice-ufrag and the UDP candidates of an SDP.
func parseSDPICE(sdp string) (string, []sdpCandidate) {
	var ufrag string
	var cands []sdpCandidate
	for _, line := range strings.Split(sdp, "\n") {
		line = strings.TrimRight(line, "\r")
		if v, ok := strings.CutPrefix(line, "a=ice-ufrag:"); ok && ufrag == "" {
			ufrag = strings.TrimSpace(v)
			continue
		}
		v, ok := strings.CutPrefix(line, "a=candidate:")
		if !ok {
			continue
		}
		// foundation component transport priority address port typ type ...
		f := strings.Fields(v)
		if len(f) < 8 || !strings.EqualFold(f[2], "udp") || f[6] != "typ" {
			continue
		}
		ip, err := netip.ParseAddr(f[4])
		if err != nil {
			continue // mDNS .local names are not reachable from the relay
		}
		port, err := strconv.ParseUint(f[5], 10, 16)
		if err != nil || port == 0 {
			continue
		}
		cands = append(cands, sdpCandidate{addr: netip.AddrPortFrom(ip.Unmap(), uint16(port)), typ: f[7]})
	}
	return ufrag, cands
}

// teredoPrefix is 2001::/32: a tunnelled IPv6 that looks public but is a poor
// (often unreachable) media path.
var teredoPrefix = netip.MustParsePrefix("2001::/32")

// pickNetherNetMediaCandidate picks the upstream candidate the relay should
// send media to: the signaling host itself, then public IPv4 (srflx, host,
// relay), then public IPv6. Private addresses only qualify when the upstream
// itself is on a private network (LAN deployments, tests).
func pickNetherNetMediaCandidate(cands []sdpCandidate, signalingIP netip.Addr) (netip.AddrPort, bool) {
	upstreamIsPrivate := signalingIP.IsValid() && (signalingIP.IsPrivate() || signalingIP.IsLoopback())
	rank := func(c sdpCandidate) int {
		ip := c.addr.Addr()
		public := ip.IsGlobalUnicast() && !ip.IsPrivate()
		switch {
		case signalingIP.IsValid() && ip == signalingIP:
			return 0
		case public && ip.Is4() && c.typ == "srflx":
			return 1
		case public && ip.Is4() && c.typ == "host":
			return 2
		case public && ip.Is4():
			return 3
		case upstreamIsPrivate && ip.Is4() && ip.IsPrivate():
			return 4
		case public && !teredoPrefix.Contains(ip):
			return 5
		case public:
			return 6
		default:
			return 7 // private address of a public upstream: unreachable
		}
	}
	best, bestRank := netip.AddrPort{}, 7
	for _, c := range cands {
		if r := rank(c); r < bestRank {
			best, bestRank = c.addr, r
		}
	}
	return best, bestRank < 7
}

// rewriteSDPCandidates replaces every candidate with a single host candidate
// at addr, placed where the first one was.
func rewriteSDPCandidates(sdp string, addr netip.AddrPort) string {
	nl := "\r\n"
	if !strings.Contains(sdp, "\r\n") {
		nl = "\n"
	}
	lines := strings.Split(strings.TrimRight(sdp, "\r\n"), nl)
	out := make([]string, 0, len(lines))
	inserted := false
	for _, line := range lines {
		if strings.HasPrefix(line, "a=candidate:") {
			if !inserted {
				out = append(out, fmt.Sprintf("a=candidate:1 1 udp 2130706431 %s %d typ host", addr.Addr(), addr.Port()))
				inserted = true
			}
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, nl) + nl
}

// plainHTTPOnlyListener closes TLS connections on their first byte so a
// client that probes https:// first moves on to http:// without waiting for
// a timeout. The check happens on the connection's first Read, not in
// Accept, so a slow client cannot stall the accept loop.
type plainHTTPOnlyListener struct{ net.Listener }

func (l plainHTTPOnlyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &rejectTLSConn{Conn: c}, nil
}

type rejectTLSConn struct {
	net.Conn
	checked bool
}

func (c *rejectTLSConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.checked && n > 0 {
		c.checked = true
		if p[0] == tlsRecordTypeHandshake {
			_ = c.Conn.Close()
			return 0, io.EOF
		}
	}
	return n, err
}

const netherNetRelayRecoveryFirstDelay = 5 * time.Second
const netherNetRelayRecoveryMaxDelay = 60 * time.Second

// netherNetRelayRecovery tracks only the retry schedule for a signaling TCP
// twin that failed to bind. Healthy relays are untouched: neither the UDP
// socket nor the upstream probe is reopened by these retries.
type netherNetRelayRecovery struct {
	mu       sync.Mutex
	nextTry  time.Time
	delay    time.Duration
	disabled bool // proxy stopped or tcp_udp owns the TCP port
}

// disable stops future relay retries without disturbing a relay already live.
func (r *netherNetRelayRecovery) disable() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.disabled = true
	r.nextTry = time.Time{}
	r.delay = 0
	r.mu.Unlock()
}

// failed schedules the next retry with exponential backoff and reports
// whether this failure was the one that started the retry schedule.
func (r *netherNetRelayRecovery) failed(now time.Time) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.disabled {
		return false
	}
	first := r.delay == 0
	if first {
		r.delay = netherNetRelayRecoveryFirstDelay
	} else if r.delay < netherNetRelayRecoveryMaxDelay {
		r.delay *= 2
		if r.delay > netherNetRelayRecoveryMaxDelay {
			r.delay = netherNetRelayRecoveryMaxDelay
		}
	}
	r.nextTry = now.Add(r.delay)
	return first
}

// claimDue returns true when a retry is due, marking it in-flight so only one
// retry runs per tick even with concurrent recovery callers.
func (r *netherNetRelayRecovery) claimDue(now time.Time) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.disabled || r.delay == 0 || r.nextTry.After(now) {
		return false
	}
	// Re-arm only after the attempt reports its outcome via failed/succeeded.
	// A zero nextTry here prevents a second caller from claiming the same retry.
	r.nextTry = time.Time{}
	return true
}

func (r *netherNetRelayRecovery) succeeded() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.nextTry = time.Time{}
	r.delay = 0
	r.mu.Unlock()
}

// tcp_udp owns the TCP listener on the shared port: a NetherNet signaling
// twin there would conflict with PlainTCPProxy. Standalone udp (and auto on
// raw UDP) keep their automatic relay.
func netherNetRelayAllowed(cfg *config.ServerConfig) bool {
	if cfg == nil || cfg.ListenAddr == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Protocol), "tcp_udp") {
		return false
	}
	return cfg.SupportsNetherNetRelay()
}

// plainUDPRelayAllowed applies the same tcp_udp gate to plain UDP, which
// otherwise always offers automatic NetherNet signaling alongside UDP.
func plainUDPRelayAllowed(cfg *config.ServerConfig) bool {
	if cfg == nil || cfg.ListenAddr == "" {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(cfg.Protocol), "tcp_udp")
}

// syncNetherNetRelayWithRecovery reports the attempt outcome to the caller's
// retry tracker so a missing TCP twin can be retried at a bounded rate.
func syncNetherNetRelayWithRecovery(slot *atomic.Pointer[netherNetRelay], serverID string, conf func() *config.ServerConfig,
	outboundMgr OutboundManager, udp *net.UDPConn, closed func() bool, recovery *netherNetRelayRecovery, deps ...netherNetRelayDependencies) {
	if udp == nil || closed() {
		return
	}
	if cur := slot.Load(); cur != nil {
		cur.configChanged()
		recovery.succeeded()
		return
	}
	r := startNetherNetRelay(serverID, conf, outboundMgr, udp, deps...)
	if r == nil {
		if !closed() {
			recovery.failed(time.Now())
		}
		return
	}
	if !slot.CompareAndSwap(nil, r) || closed() {
		slot.CompareAndSwap(r, nil)
		_ = r.Close()
		return
	}
	recovery.succeeded()
}

// 透明UDP监听自动附带同号TCP信令；端口冲突只影响NetherNet入口，不关闭原UDP。
func startNetherNetRelay(serverID string, conf func() *config.ServerConfig, outboundMgr OutboundManager, udp *net.UDPConn, deps ...netherNetRelayDependencies) *netherNetRelay {
	if conf() == nil || udp == nil {
		return nil
	}
	r, err := newNetherNetRelay(serverID, conf, outboundMgr, udp, deps...)
	if err != nil {
		logger.Warn("NetherNet relay unavailable for server %s: %v", serverID, err)
		return nil
	}
	return r
}
