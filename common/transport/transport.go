// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package transport gives the server and agent one session/stream interface
// over QUIC (quic-go) and over a TCP connection multiplexed with yamux
// (TLS 1.3 for the fallback, plain TCP for the unencrypted data mode).
// Flow control and backpressure come from QUIC or yamux, never from
// unbounded buffers here.
package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

// Stream is one bidirectional logical stream.
type Stream interface {
	io.Reader
	io.Writer
	// CloseWrite half-closes: the peer reads EOF, this side can still read.
	CloseWrite() error
	// Close tears the stream down in both directions.
	Close() error
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// Session is a multiplexed connection between agent and server.
type Session interface {
	OpenStream(ctx context.Context) (Stream, error)
	AcceptStream(ctx context.Context) (Stream, error)
	Close() error
	Done() <-chan struct{}
	RemoteAddr() net.Addr
	Kind() string // "quic", "tls" or "tcp"
}

// Limits shared by both transports.
const (
	StreamWindow     = 4 << 20  // per-stream receive window
	ConnectionWindow = 32 << 20 // per-session receive window (QUIC)
	MaxStreams       = 100000   // concurrent streams a peer may open (one per proxied connection)
)

// QUICConfig returns the QUIC settings used by both sides.
func QUICConfig(keepAlive time.Duration) *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:       10 * time.Second,
		MaxIdleTimeout:             3 * keepAlive,
		KeepAlivePeriod:            keepAlive,
		InitialStreamReceiveWindow: 512 << 10,
		MaxStreamReceiveWindow:     StreamWindow,
		MaxConnectionReceiveWindow: ConnectionWindow,
		MaxIncomingStreams:         MaxStreams,
		MaxIncomingUniStreams:      -1,
	}
}

// YamuxConfig returns the yamux settings used by both sides.
func YamuxConfig(keepAlive time.Duration) *yamux.Config {
	c := yamux.DefaultConfig()
	c.AcceptBacklog = 16384
	c.EnableKeepAlive = true
	c.KeepAliveInterval = keepAlive
	c.ConnectionWriteTimeout = 30 * time.Second
	c.MaxStreamWindowSize = StreamWindow
	c.StreamOpenTimeout = 30 * time.Second
	c.StreamCloseTimeout = 2 * time.Minute
	c.LogOutput = io.Discard
	return c
}

// ---- QUIC -----------------------------------------------------------------

type quicSession struct{ c *quic.Conn }

// NewQUIC wraps an established QUIC connection.
func NewQUIC(c *quic.Conn) Session { return &quicSession{c: c} }

func (s *quicSession) OpenStream(ctx context.Context) (Stream, error) {
	st, err := s.c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStream{st}, nil
}

func (s *quicSession) AcceptStream(ctx context.Context) (Stream, error) {
	st, err := s.c.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStream{st}, nil
}

func (s *quicSession) Close() error             { return s.c.CloseWithError(0, "closed") }
func (s *quicSession) Done() <-chan struct{}    { return s.c.Context().Done() }
func (s *quicSession) RemoteAddr() net.Addr     { return s.c.RemoteAddr() }
func (s *quicSession) Kind() string             { return "quic" }
func (s *quicSession) TLS() tls.ConnectionState { return s.c.ConnectionState().TLS }

type quicStream struct{ s *quic.Stream }

func (q *quicStream) Read(p []byte) (int, error)  { return q.s.Read(p) }
func (q *quicStream) Write(p []byte) (int, error) { return q.s.Write(p) }
func (q *quicStream) CloseWrite() error           { return q.s.Close() }
func (q *quicStream) Close() error {
	q.s.CancelRead(0)
	return q.s.Close()
}
func (q *quicStream) SetDeadline(t time.Time) error      { return q.s.SetDeadline(t) }
func (q *quicStream) SetReadDeadline(t time.Time) error  { return q.s.SetReadDeadline(t) }
func (q *quicStream) SetWriteDeadline(t time.Time) error { return q.s.SetWriteDeadline(t) }

// ---- yamux over TCP / TLS -------------------------------------------------

type yamuxSession struct {
	s    *yamux.Session
	conn net.Conn
	kind string
}

// NewYamuxServer runs the yamux server side over conn ("tls" or "tcp").
func NewYamuxServer(conn net.Conn, kind string, keepAlive time.Duration) (Session, error) {
	s, err := yamux.Server(conn, YamuxConfig(keepAlive))
	if err != nil {
		return nil, err
	}
	return &yamuxSession{s: s, conn: conn, kind: kind}, nil
}

// NewYamuxClient runs the yamux client side over conn.
func NewYamuxClient(conn net.Conn, kind string, keepAlive time.Duration) (Session, error) {
	s, err := yamux.Client(conn, YamuxConfig(keepAlive))
	if err != nil {
		return nil, err
	}
	return &yamuxSession{s: s, conn: conn, kind: kind}, nil
}

func (y *yamuxSession) OpenStream(ctx context.Context) (Stream, error) {
	type res struct {
		st  *yamux.Stream
		err error
	}
	ch := make(chan res, 1)
	go func() {
		st, err := y.s.OpenStream()
		ch <- res{st, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return &yamuxStream{r.st}, nil
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.st != nil {
				r.st.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func (y *yamuxSession) AcceptStream(ctx context.Context) (Stream, error) {
	type res struct {
		st  *yamux.Stream
		err error
	}
	ch := make(chan res, 1)
	go func() {
		st, err := y.s.AcceptStream()
		ch <- res{st, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return &yamuxStream{r.st}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (y *yamuxSession) Close() error          { return y.s.Close() }
func (y *yamuxSession) Done() <-chan struct{} { return y.s.CloseChan() }
func (y *yamuxSession) RemoteAddr() net.Addr  { return y.conn.RemoteAddr() }
func (y *yamuxSession) Kind() string          { return y.kind }

// TLS returns the TLS state for "tls" sessions.
func (y *yamuxSession) TLS() tls.ConnectionState {
	if tc, ok := y.conn.(*tls.Conn); ok {
		return tc.ConnectionState()
	}
	return tls.ConnectionState{}
}

type yamuxStream struct{ s *yamux.Stream }

func (y *yamuxStream) Read(p []byte) (int, error)  { return y.s.Read(p) }
func (y *yamuxStream) Write(p []byte) (int, error) { return y.s.Write(p) }
func (y *yamuxStream) CloseWrite() error           { return y.s.Close() }
func (y *yamuxStream) Close() error                { return y.s.Close() }
func (y *yamuxStream) SetDeadline(t time.Time) error {
	return y.s.SetDeadline(t)
}
func (y *yamuxStream) SetReadDeadline(t time.Time) error  { return y.s.SetReadDeadline(t) }
func (y *yamuxStream) SetWriteDeadline(t time.Time) error { return y.s.SetWriteDeadline(t) }

// TLSState returns the TLS connection state of a session, if it has one.
func TLSState(s Session) (tls.ConnectionState, bool) {
	type tlsStater interface{ TLS() tls.ConnectionState }
	if t, ok := s.(tlsStater); ok {
		st := t.TLS()
		return st, st.HandshakeComplete
	}
	return tls.ConnectionState{}, false
}

// ---- relay ----------------------------------------------------------------

// HalfCloser is anything with a write half-close: Stream, *net.TCPConn,
// *tls.Conn.
type HalfCloser interface {
	io.ReadWriter
	CloseWrite() error
	Close() error
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// Limiter throttles bytes; nil means unlimited.
type Limiter interface {
	WaitN(ctx context.Context, n int) error
	Burst() int
}

// Counter receives byte counts as they are copied.
type Counter func(n int64)

// Relay copies a<->b until both directions finish, propagating half-closes.
// It returns the bytes copied a->b and b->a. idle closes both ends when no
// byte moves in either direction for that long (0 = never).
func Relay(ctx context.Context, a, b HalfCloser, lim Limiter, ab, ba Counter, idle time.Duration) (int64, int64) {
	var wg sync.WaitGroup
	var nab, nba int64
	act := newActivity()
	wg.Add(2)
	go func() { defer wg.Done(); nab = pipe(ctx, b, a, lim, ab, act) }()
	go func() { defer wg.Done(); nba = pipe(ctx, a, b, lim, ba, act) }()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	var tick <-chan time.Time
	if idle > 0 {
		t := time.NewTicker(idle / 4)
		defer t.Stop()
		tick = t.C
	}
	ctxDone := ctx.Done()
	for {
		select {
		case <-done:
			a.Close()
			b.Close()
			return nab, nba
		case <-ctxDone:
			ctxDone, tick = nil, nil
			a.Close()
			b.Close()
		case <-tick:
			if act.idleFor() > idle {
				tick = nil
				a.Close()
				b.Close()
			}
		}
	}
}

func pipe(ctx context.Context, dst, src HalfCloser, lim Limiter, cnt Counter, act *activity) int64 {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	if lim != nil && lim.Burst() > 0 && lim.Burst() < len(buf) {
		buf = buf[:lim.Burst()]
	}
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			act.touch()
			if lim != nil {
				if err := lim.WaitN(ctx, n); err != nil {
					break
				}
			}
			w, werr := dst.Write(buf[:n])
			total += int64(w)
			if cnt != nil {
				cnt(int64(w))
			}
			if werr != nil {
				src.Close()
				break
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				dst.Close()
			}
			break
		}
	}
	dst.CloseWrite()
	return total
}

type activity struct {
	mu   sync.Mutex
	last time.Time
}

func newActivity() *activity { return &activity{last: time.Now()} }
func (a *activity) touch() {
	a.mu.Lock()
	a.last = time.Now()
	a.mu.Unlock()
}
func (a *activity) idleFor() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Since(a.last)
}

// ConnStream adapts a net.Conn to HalfCloser.
func ConnStream(c net.Conn) HalfCloser {
	if h, ok := c.(HalfCloser); ok {
		return h
	}
	return &connHalf{c}
}

type connHalf struct{ net.Conn }

func (c *connHalf) CloseWrite() error { return c.Conn.Close() }
