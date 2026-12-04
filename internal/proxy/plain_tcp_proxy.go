package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"mcpeserverproxy/internal/config"
	"mcpeserverproxy/internal/logger"
	"mcpeserverproxy/internal/netroute"
)

const (
	plainTCPDialTimeout = 10 * time.Second
)

type PlainTCPProxy struct {
	serverID    string
	config      *config.ServerConfig
	outboundMgr OutboundManager
	listener    net.Listener
	closed      atomic.Bool
	wg          sync.WaitGroup
	dialerPool  *proxyPortDialerPool
	conns       sync.Map
}

func NewPlainTCPProxy(serverID string, cfg *config.ServerConfig) *PlainTCPProxy {
	return &PlainTCPProxy{
		serverID:   serverID,
		config:     cfg,
		dialerPool: newProxyPortDialerPool(nil),
	}
}

func (p *PlainTCPProxy) SetOutboundManager(outboundMgr OutboundManager) {
	p.outboundMgr = outboundMgr
	// Replace dialer pool with one that supports chain proxy outbounds
	if outboundMgr != nil {
		p.dialerPool = newProxyPortDialerPool(NewChainFactory(NewSingboxCoreFactory(), outboundMgr))
	}
}

func (p *PlainTCPProxy) UpdateConfig(cfg *config.ServerConfig) {
	p.config = cfg
}

func (p *PlainTCPProxy) Start() error {
	network := listenNetworkForAddress("tcp", p.config.ListenAddr)
	ln, err := net.Listen(network, p.config.ListenAddr)
	if err != nil {
		return err
	}
	p.listener = ln
	p.closed.Store(false)
	logger.Info("Plain TCP listener started: id=%s, listen=%s, bound=%s, network=%s", p.serverID, p.config.ListenAddr, ln.Addr(), network)
	return nil
}

func (p *PlainTCPProxy) Listen(ctx context.Context) error {
	if p.listener == nil {
		return fmt.Errorf("listener not started")
	}

	var retry acceptRetryState
	backoff := 5 * time.Millisecond
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		conn, err := p.listener.Accept()
		if err != nil {
			if p.closed.Load() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if !sleepAcceptRetry(ctx, 50*time.Millisecond) {
					return ctx.Err()
				}
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log, giveUp := retry.fail(time.Now())
			if log {
				logger.Warn("PlainTCPProxy: accept failed for %s, retrying in %v: %v", p.listener.Addr(), backoff, err)
			}
			if giveUp {
				return err
			}
			if !sleepAcceptRetry(ctx, backoff) {
				return ctx.Err()
			}
			backoff = min(backoff*2, time.Second)
			continue
		}
		retry.succeed()
		backoff = 5 * time.Millisecond

		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.handleConn(ctx, c)
		}(conn)
	}
}

func (p *PlainTCPProxy) Stop() error {
	p.closed.Store(true)
	if p.listener != nil {
		_ = p.listener.Close()
	}
	p.conns.Range(func(key, value interface{}) bool {
		if conn, ok := value.(net.Conn); ok {
			_ = conn.Close()
		}
		p.conns.Delete(key)
		return true
	})
	p.wg.Wait()
	if p.dialerPool != nil {
		p.dialerPool.CloseAll()
	}
	return nil
}

func (p *PlainTCPProxy) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	p.conns.Store(client, client)
	defer p.conns.Delete(client)

	dialCtx, cancel := context.WithTimeout(ctx, plainTCPDialTimeout)
	defer cancel()

	remote, _, err := p.dialOutbound(dialCtx, p.config.GetTargetAddr())
	if err != nil {
		logger.Debug("PlainTCPProxy: dial failed for %s: %v", p.serverID, err)
		return
	}
	defer remote.Close()
	p.conns.Store(remote, remote)
	defer p.conns.Delete(remote)

	relayStream(client, client, remote)
}

func (p *PlainTCPProxy) dialOutbound(ctx context.Context, address string) (net.Conn, string, error) {
	if p.config == nil {
		return nil, "", fmt.Errorf("plain tcp proxy configuration is nil")
	}
	if p.config.IsDirectConnection() {
		dialer := netroute.Dialer(plainTCPDialTimeout, "")
		conn, err := dialer.DialContext(ctx, "tcp", address)
		return conn, DirectNodeName, err
	}
	if p.outboundMgr == nil {
		return nil, "", fmt.Errorf("proxy outbound manager unavailable for plain tcp server %s", p.serverID)
	}

	exclude := make([]string, 0, 4)
	attempts := proxySelectionAttemptLimit(p.config, p.outboundMgr)

	for i := 0; i < attempts; i++ {
		selected, err := p.outboundMgr.SelectOutboundWithFailoverForServer(p.serverID, p.config.ProxyOutbound, p.config.GetLoadBalance(), p.config.GetLoadBalanceSort(), exclude)
		if err != nil {
			return nil, "", err
		}
		if IsDirectSelection(selected) {
			dialer := netroute.Dialer(plainTCPDialTimeout, "")
			conn, derr := dialer.DialContext(ctx, "tcp", address)
			if derr != nil {
				exclude = append(exclude, DirectNodeName)
				continue
			}
			return conn, DirectNodeName, nil
		}
		dialer, err := p.dialerPool.Get(selected)
		if err != nil {
			exclude = append(exclude, selected.Name)
			continue
		}
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			exclude = append(exclude, selected.Name)
			continue
		}
		return conn, selected.Name, nil
	}
	return nil, "", fmt.Errorf("all proxy outbounds failed")
}

// relayStream copies both ways until both sides finish and returns the bytes
// sent upstream (local -> remote) and downstream.
func relayStream(local net.Conn, localReader io.Reader, remote net.Conn) (up, down int64) {
	type relayResult struct {
		err        error
		halfClosed bool
		n          int64
		upstream   bool
	}

	done := make(chan relayResult, 2)
	go func() {
		n, err := relayCopyAdaptive(remote, localReader)
		done <- relayResult{err: err, halfClosed: closeWriteSide(remote), n: n, upstream: true}
	}()
	go func() {
		n, err := relayCopyAdaptive(local, remote)
		done <- relayResult{err: err, halfClosed: closeWriteSide(local), n: n}
	}()

	first := <-done
	if first.err != nil || !first.halfClosed {
		_ = local.Close()
		_ = remote.Close()
	}
	second := <-done
	_ = local.Close()
	_ = remote.Close()
	for _, r := range [2]relayResult{first, second} {
		if r.upstream {
			up = r.n
		} else {
			down = r.n
		}
	}
	return up, down
}

// relayBufPool holds the copy buffers for TCP relays: io.Copy allocated a
// fresh 32 KiB buffer per direction per connection.
var relayBufPool = sync.Pool{New: func() any { return new([32 << 10]byte) }}

// relaySmallBufSize is the buffer an idle or low-rate relay direction holds.
const relaySmallBufSize = 4 << 10

var relaySmallBufPool = sync.Pool{New: func() any { return new([relaySmallBufSize]byte) }}

// relayCopyAdaptive copies src to dst like io.Copy, but a direction only
// keeps a 4 KiB pooled buffer while the stream is quiet: a read that fills it
// promotes the next read to the 32 KiB pooled buffer and a short read demotes
// it again, so an idle connection costs 4 KiB per direction instead of two
// 32 KiB buffers (io.CopyBuffer ignores the buffer for TCP sources/targets and
// allocates its own). TCP-to-TCP on Linux keeps the kernel splice path, which
// holds no userspace buffer at all.
func relayCopyAdaptive(dst io.Writer, src io.Reader) (int64, error) {
	if _, ok := dst.(*net.TCPConn); ok && runtime.GOOS == "linux" {
		if _, ok := src.(*net.TCPConn); ok {
			return io.Copy(dst, src)
		}
	}
	small := relaySmallBufPool.Get().(*[relaySmallBufSize]byte)
	var big *[32 << 10]byte
	defer func() {
		relaySmallBufPool.Put(small)
		if big != nil {
			relayBufPool.Put(big)
		}
	}()
	buf := small[:]
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			nw, werr := dst.Write(buf[:n])
			if nw < n && werr == nil {
				werr = io.ErrShortWrite
			}
			if nw > 0 {
				total += int64(nw)
			}
			if werr != nil {
				return total, werr
			}
			switch {
			case big == nil && n == len(buf):
				big = relayBufPool.Get().(*[32 << 10]byte)
				buf = big[:]
			case big != nil && n <= relaySmallBufSize:
				relayBufPool.Put(big)
				big = nil
				buf = small[:]
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

func closeWriteSide(conn net.Conn) bool {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := conn.(closeWriter); ok {
		return cw.CloseWrite() == nil
	}
	return false
}
