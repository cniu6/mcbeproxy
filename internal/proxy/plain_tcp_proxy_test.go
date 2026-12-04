package proxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// tcpPair returns a connected client/server TCP pair; the client side is the
// *net.TCPConn used as the copy source.
func tcpPair(t *testing.T) (client *net.TCPConn, server net.Conn, addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	tcpClient, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatalf("expected *net.TCPConn, got %T", c)
	}
	t.Cleanup(func() { tcpClient.Close() })

	select {
	case server = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("accept timed out")
	}
	return tcpClient, server, ln.Addr().String()
}

// TestRelayCopyAdaptiveTCPConnCopies verifies a TCP source is copied in full
// and EOF is reported as a clean finish (matching io.Copy semantics).
func TestRelayCopyAdaptiveTCPConnCopies(t *testing.T) {
	client, server, _ := tcpPair(t)
	defer server.Close()

	payload := bytes.Repeat([]byte("adaptive-relay-"), 3000) // ~45 KiB: crosses the small->big promotion
	go func() {
		_, _ = server.Write(payload)
		if cw, ok := server.(*net.TCPConn); ok {
			_ = cw.CloseWrite()
		} else {
			_ = server.Close()
		}
	}()

	var dst bytes.Buffer
	n, err := relayCopyAdaptive(&dst, client)
	if err != nil {
		t.Fatalf("relayCopyAdaptive: %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("copied %d bytes, want %d", n, len(payload))
	}
	if !bytes.Equal(dst.Bytes(), payload) {
		t.Fatal("copied payload mismatch")
	}
}

// TestRelayCopyAdaptiveWaitsWithoutData proves the copy blocks while the
// connection is idle and completes once the peer finishes.
func TestRelayCopyAdaptiveWaitsWithoutData(t *testing.T) {
	client, server, _ := tcpPair(t)
	defer server.Close()

	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 1)
	var dst bytes.Buffer
	go func() {
		n, err := relayCopyAdaptive(&dst, client)
		done <- result{n, err}
	}()

	select {
	case r := <-done:
		t.Fatalf("copy returned while idle: n=%d err=%v", r.n, r.err)
	case <-time.After(150 * time.Millisecond):
	}

	if _, err := server.Write([]byte("wake")); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case <-done:
		t.Fatal("copy returned after partial data without EOF")
	case <-time.After(150 * time.Millisecond):
	}

	if cw, ok := server.(*net.TCPConn); ok {
		_ = cw.CloseWrite()
	} else {
		_ = server.Close()
	}
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("relayCopyAdaptive: %v", r.err)
		}
		if r.n != 4 || dst.String() != "wake" {
			t.Fatalf("copied n=%d dst=%q", r.n, dst.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("copy did not finish after close")
	}
}

// TestRelayCopyAdaptiveNonTCPSource covers sources that are not *net.TCPConn.
func TestRelayCopyAdaptiveNonTCPSource(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	done := make(chan struct{})
	var dst bytes.Buffer
	go func() {
		defer close(done)
		_, _ = relayCopyAdaptive(&dst, a)
	}()

	msg := []byte("pipe-payload")
	if _, err := b.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = b.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pipe copy did not finish")
	}
	if dst.String() != string(msg) {
		t.Fatalf("dst=%q", dst.String())
	}
}

// TestRelayCopyAdaptiveTCPToTCP exercises the TCP->TCP direction pair used by
// relayStream (the dst is a real *net.TCPConn; Linux takes the splice path).
func TestRelayCopyAdaptiveTCPToTCP(t *testing.T) {
	srcClient, srcServer, _ := tcpPair(t)
	defer srcServer.Close()
	dstLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dst: %v", err)
	}
	defer dstLn.Close()

	var dstServer net.Conn
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := dstLn.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	dstClient, err := net.Dial("tcp", dstLn.Addr().String())
	if err != nil {
		t.Fatalf("dial dst: %v", err)
	}
	defer dstClient.Close()
	select {
	case dstServer = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("dst accept timed out")
	}
	defer dstServer.Close()

	payload := []byte("tcp-to-tcp")
	go func() {
		_, _ = srcServer.Write(payload)
		if cw, ok := srcServer.(*net.TCPConn); ok {
			_ = cw.CloseWrite()
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = relayCopyAdaptive(dstClient, srcClient)
	}()

	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(dstServer, buf); err != nil {
		t.Fatalf("read on dst server: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("got %q", buf)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("copy did not finish")
	}
}

type scriptedReader struct {
	chunks []int
	lens   []int
	pos    int
}

func (r *scriptedReader) Read(p []byte) (int, error) {
	r.lens = append(r.lens, len(p))
	if r.pos >= len(r.chunks) {
		return 0, io.EOF
	}
	n := r.chunks[r.pos]
	r.pos++
	if n > len(p) {
		n = len(p)
	}
	for i := 0; i < n; i++ {
		p[i] = byte('a' + i%26)
	}
	return n, nil
}

// TestRelayCopyAdaptiveBufferPolicy pins the promotion/demotion rule: the
// read buffer is 4 KiB, a read that fills it promotes the next read to 32 KiB,
// and a read of at most 4 KiB demotes it again, so a quiet direction never
// parks inside Read holding the large buffer.
func TestRelayCopyAdaptiveBufferPolicy(t *testing.T) {
	src := &scriptedReader{chunks: []int{4096, 20000, 100, 4096, 4096}}
	var dst bytes.Buffer
	n, err := relayCopyAdaptive(&dst, src)
	if err != nil {
		t.Fatalf("relayCopyAdaptive: %v", err)
	}
	if want := int64(4096 + 20000 + 100 + 4096 + 4096); n != want || int64(dst.Len()) != want {
		t.Fatalf("copied n=%d len=%d, want %d", n, dst.Len(), want)
	}
	want := []int{4096, 32768, 32768, 4096, 32768, 4096}
	if len(src.lens) != len(want) {
		t.Fatalf("read buffer sizes = %v, want %v", src.lens, want)
	}
	for i := range want {
		if src.lens[i] != want[i] {
			t.Fatalf("read buffer sizes = %v, want %v", src.lens, want)
		}
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write(p []byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestRelayCopyAdaptiveWriteErrors(t *testing.T) {
	boom := errors.New("boom")
	if _, err := relayCopyAdaptive(failingWriter{err: boom}, bytes.NewReader([]byte("data"))); !errors.Is(err, boom) {
		t.Fatalf("write error = %v, want %v", err, boom)
	}
	n, err := relayCopyAdaptive(shortWriter{}, bytes.NewReader([]byte("data")))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write error = %v, want %v", err, io.ErrShortWrite)
	}
	if n != 3 {
		t.Fatalf("short write counted %d bytes, want 3", n)
	}
}
