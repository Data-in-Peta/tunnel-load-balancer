// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/transport"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/lb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// Errors returned when no backend can take a connection.
var (
	ErrNoService  = errors.New("unknown or disabled service")
	ErrNoBackends = errors.New("no healthy backend available")
)

// errOpen marks a failure before any payload was committed: safe to retry
// on another instance.
type errOpen struct{ err error }

func (e errOpen) Error() string { return "stream open: " + e.err.Error() }
func (e errOpen) Unwrap() error { return e.err }

// session is one connected agent.
type session struct {
	id          string
	clientID    string
	denied      sync.Map // service -> last service-token refusal (audited once)
	clientName  string
	ctrl        transport.Session // mutual-TLS session (QUIC or TLS+yamux)
	ctrlStream  transport.Stream
	writeMu     sync.Mutex
	mode        string
	transport   string
	cipher      string // negotiated TLS cipher of the control session (QUIC or TLS)
	kex         string // negotiated key-exchange group
	hello       proto.Hello
	peer        string
	connectedAt time.Time

	dataMu       sync.RWMutex
	plain        transport.Session // plain data connection (services in mode none), once attached
	plainAllowed bool              // the client may use mode none and the server has a plain listener
	ticket       string
	limiter      *rate.Limiter

	lastSeen   atomic.Int64 // unix nano of last control message
	rttNanos   atomic.Int64
	streams    atomic.Int64
	maxStreams atomic.Int64
	bytesIn    atomic.Int64 // from public clients to the agent
	bytesOut   atomic.Int64
	draining   atomic.Bool

	// requested is the agent's last REGISTER_SERVICE set; it is re-evaluated
	// when grants change.
	reqMu     sync.Mutex
	requested []proto.ServiceRegistration

	closeOnce sync.Once
	closed    chan struct{}
}

func (s *session) send(typ string, body any) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.ctrlStream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return proto.WriteMsg(s.ctrlStream, typ, body)
}

func (s *session) plainSession() transport.Session {
	s.dataMu.RLock()
	defer s.dataMu.RUnlock()
	return s.plain
}

// dataFor returns the session that carries streams of a data mode: the
// mutual-TLS session, or for mode none the plain connection (nil until the
// agent attaches it).
func (s *session) dataFor(mode string) transport.Session {
	if mode == proto.ModeNone {
		return s.plainSession()
	}
	return s.ctrl
}

func (s *session) close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.ctrl.Close()
		if d := s.plainSession(); d != nil {
			d.Close()
		}
	})
}

func (s *session) alive() bool {
	select {
	case <-s.closed:
		return false
	default:
		return true
	}
}

// instance is one client serving one service.
type instance struct {
	id      string // clientID/serviceID: stable across reconnects (affinity)
	svc     *serviceState
	sess    *session
	target  string            // guarded by hmu
	labels  map[string]string // guarded by hmu
	mode    string            // data mode of this service's streams; guarded by hmu
	weight  atomic.Int64
	maxConn atomic.Int64
	drain   atomic.Bool // grant-level drain

	active   atomic.Int64
	total    atomic.Int64
	failures atomic.Int64
	bytesIn  atomic.Int64
	bytesOut atomic.Int64

	hmu          sync.Mutex
	healthy      bool
	okRun        int
	failRun      int
	lastCheck    time.Time
	lastErr      string
	healthySince time.Time
	agentHealthy *bool

	stop    chan struct{}
	stopped sync.Once
	httpT   atomic.Pointer[http.Transport]
}

func (in *instance) dataMode() string {
	in.hmu.Lock()
	defer in.hmu.Unlock()
	return in.mode
}

func (in *instance) isHealthy() bool {
	in.hmu.Lock()
	defer in.hmu.Unlock()
	return in.healthy
}

func (in *instance) remove() {
	in.stopped.Do(func() {
		close(in.stop)
		if t := in.httpT.Load(); t != nil {
			t.CloseIdleConnections()
		}
	})
}

// serviceState is the live view of one service.
type serviceState struct {
	def       atomic.Pointer[store.Service]
	bal       *lb.Balancer
	mu        sync.RWMutex
	instances map[string]*instance
	active    atomic.Int64
	total     atomic.Int64
	failures  atomic.Int64
	noBackend atomic.Int64
}

func (sv *serviceState) list() []*instance {
	sv.mu.RLock()
	defer sv.mu.RUnlock()
	out := make([]*instance, 0, len(sv.instances))
	for _, in := range sv.instances {
		out = append(out, in)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// registry holds all live state.
type registry struct {
	mu       sync.RWMutex
	services map[string]*serviceState // by service name
	byID     map[string]*serviceState // by service ID
	sessions map[string]*session      // by client ID
}

func newRegistry() *registry {
	return &registry{services: map[string]*serviceState{}, byID: map[string]*serviceState{}, sessions: map[string]*session{}}
}

func (r *registry) service(name string) *serviceState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if sv, ok := r.services[name]; ok {
		return sv
	}
	return r.byID[name]
}

func (r *registry) sessionList() []*session {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*session, 0, len(r.sessions))
	for _, s := range r.sessions {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].clientName < out[j].clientName })
	return out
}

func (r *registry) serviceList() []*serviceState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*serviceState, 0, len(r.services))
	for _, sv := range r.services {
		out = append(out, sv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].def.Load().Name < out[j].def.Load().Name })
	return out
}

// syncServices makes the live services match the store definitions.
func (r *registry) syncServices(defs []*store.Service) (removed []*serviceState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]bool{}
	for _, d := range defs {
		seen[d.ID] = true
		sv, ok := r.byID[d.ID]
		if !ok {
			sv = &serviceState{bal: lb.New(), instances: map[string]*instance{}}
			r.byID[d.ID] = sv
		}
		if old := sv.def.Load(); old != nil && old.Name != d.Name {
			delete(r.services, old.Name)
		}
		sv.def.Store(d)
		r.services[d.Name] = sv
	}
	for id, sv := range r.byID {
		if !seen[id] {
			delete(r.byID, id)
			delete(r.services, sv.def.Load().Name)
			removed = append(removed, sv)
		}
	}
	return removed
}

// eligible returns the instances that may take a new connection.
func (s *Server) eligible(sv *serviceState, exclude map[string]bool) []*instance {
	var out []*instance
	for _, in := range sv.list() {
		if exclude[in.id] || !in.sess.alive() || in.sess.dataFor(in.dataMode()) == nil {
			continue
		}
		if in.drain.Load() || in.sess.draining.Load() || !in.isHealthy() {
			continue
		}
		if m := in.maxConn.Load(); m > 0 && in.active.Load() >= m {
			continue
		}
		if ms := in.sess.maxStreams.Load(); ms > 0 && in.sess.streams.Load() >= ms {
			continue
		}
		out = append(out, in)
	}
	return out
}

// pick chooses an instance with the service's algorithm.
func (s *Server) pick(sv *serviceState, key string, exclude map[string]bool) *instance {
	def := sv.def.Load()
	cands := s.eligible(sv, exclude)
	if len(cands) == 0 {
		return nil
	}
	backs := make([]*lb.Backend, len(cands))
	byID := make(map[string]*instance, len(cands))
	for i, in := range cands {
		in.hmu.Lock()
		hs := in.healthySince
		in.hmu.Unlock()
		backs[i] = &lb.Backend{ID: in.id, Weight: int(in.weight.Load()), Active: &in.active, HealthySince: hs}
		byID[in.id] = in
	}
	b := sv.bal.Pick(def.Algorithm, backs, key, time.Duration(def.SlowStartS)*time.Second)
	if b == nil {
		return nil
	}
	return byID[b.ID]
}

// openStream opens a data stream to one instance and waits for the agent to
// reach the local target. Only a successful reply commits the stream.
func (s *Server) openStream(ctx context.Context, in *instance, kind, clientAddr string, timeout time.Duration) (transport.Stream, error) {
	ds := in.sess.dataFor(in.dataMode())
	if ds == nil {
		return nil, errOpen{errors.New("data session not attached")}
	}
	if timeout <= 0 {
		timeout = s.cfg.Tunnel.StreamOpenTimeout
	}
	octx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	st, err := ds.OpenStream(octx)
	if err != nil {
		return nil, errOpen{err}
	}
	st.SetDeadline(time.Now().Add(timeout))
	hdr := proto.StreamOpen{Kind: kind, Service: in.svc.def.Load().Name, InstanceID: in.id,
		ClientAddr: clientAddr, TimeoutMS: int(timeout / time.Millisecond)}
	if err := proto.WriteFrame(st, hdr); err != nil {
		st.Close()
		return nil, errOpen{err}
	}
	var rep proto.StreamReply
	if err := proto.ReadFrame(st, &rep); err != nil {
		st.Close()
		return nil, errOpen{err}
	}
	if !rep.OK {
		st.Close()
		return nil, errOpen{fmt.Errorf("agent: %s", rep.Error)}
	}
	st.SetDeadline(time.Time{})
	return st, nil
}

// dial picks an instance and opens a proxy stream, retrying other instances
// within the service's retry budget. The returned release func must be
// called when the connection ends.
func (s *Server) dial(ctx context.Context, svcName, key, clientAddr string, ti *txInfo) (transport.Stream, *instance, func(), error) {
	sv := s.reg.service(svcName)
	if sv == nil || !sv.def.Load().Enabled {
		ti.err = ErrNoService
		return nil, nil, nil, ErrNoService
	}
	def := sv.def.Load()
	if def.MaxConns > 0 && sv.active.Load() >= int64(def.MaxConns) {
		sv.noBackend.Add(1)
		ti.err = fmt.Errorf("service %s at max connections", def.Name)
		return nil, nil, nil, ti.err
	}
	exclude := map[string]bool{}
	var lastErr error
	for attempt := 0; attempt <= def.RetryBudget; attempt++ {
		in := s.pick(sv, key, exclude)
		if in == nil {
			break
		}
		in.active.Add(1)
		start := time.Now()
		st, err := s.openStream(ctx, in, proto.StreamProxy, clientAddr, 0)
		s.met.observeOpen(time.Since(start))
		ti.attempts++
		ti.openMS = float64(time.Since(start).Microseconds()) / 1000
		ti.in = in
		if err != nil {
			in.active.Add(-1)
			in.failures.Add(1)
			sv.failures.Add(1)
			exclude[in.id] = true
			lastErr = err
			s.log.Debug("stream open failed", "service", def.Name, "instance", in.id, "err", err)
			continue
		}
		in.total.Add(1)
		sv.total.Add(1)
		sv.active.Add(1)
		in.sess.streams.Add(1)
		var once sync.Once
		release := func() {
			once.Do(func() {
				in.active.Add(-1)
				sv.active.Add(-1)
				in.sess.streams.Add(-1)
			})
		}
		ti.err = nil
		return st, in, release, nil
	}
	sv.noBackend.Add(1)
	ti.in = nil
	if lastErr != nil {
		ti.err = fmt.Errorf("%w (last error: %v)", ErrNoBackends, lastErr)
		return nil, nil, nil, ti.err
	}
	ti.err = ErrNoBackends
	return nil, nil, nil, ErrNoBackends
}

// streamConn adapts a stream to net.Conn for the HTTP transport and counts
// bytes for the instance and session.
type streamConn struct {
	transport.Stream
	in      *instance
	local   net.Addr
	remote  net.Addr
	release func()
	lim     *rate.Limiter
	ctx     context.Context
	met     *metrics
}

func (c *streamConn) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	if n > 0 {
		c.in.bytesOut.Add(int64(n))
		c.in.sess.bytesOut.Add(int64(n))
		if c.met != nil {
			c.met.bytesOut.Add(int64(n))
		}
		if c.lim != nil {
			c.lim.WaitN(c.ctx, min(n, c.lim.Burst()))
		}
	}
	return n, err
}

func (c *streamConn) Write(p []byte) (int, error) {
	if c.lim != nil {
		c.lim.WaitN(c.ctx, min(len(p), c.lim.Burst()))
	}
	n, err := c.Stream.Write(p)
	if n > 0 {
		c.in.bytesIn.Add(int64(n))
		c.in.sess.bytesIn.Add(int64(n))
		if c.met != nil {
			c.met.bytesIn.Add(int64(n))
		}
	}
	return n, err
}

func (c *streamConn) Close() error {
	err := c.Stream.Close()
	if c.release != nil {
		c.release()
	}
	return err
}

func (c *streamConn) LocalAddr() net.Addr  { return c.local }
func (c *streamConn) RemoteAddr() net.Addr { return c.remote }

type tunnelAddr string

func (a tunnelAddr) Network() string { return "tunnel" }
func (a tunnelAddr) String() string  { return string(a) }
