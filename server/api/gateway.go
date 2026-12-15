// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/transport"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/webguard"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/lb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// gateway serves the public listeners: one port per service endpoint. The
// port decides the service; the endpoint's kind decides how the port is
// served (http, https, ssh or tcp).
type gateway struct {
	s *Server

	mu    sync.Mutex
	ports map[int]*portListener // open public listeners
	want  atomic.Pointer[map[int]*endpoint]

	proxies sync.Map // service name -> *httputil.ReverseProxy

	certMu sync.Mutex
	certs  map[string]*fileCert

	ssh *sshGateway

	ctxv atomic.Pointer[context.Context]
}

// endpoint is one enabled public port of a service.
type endpoint struct {
	*store.Route
	svc string
}

// kind is how the port is served: http | https | ssh | tcp.
func (e *endpoint) kind() string { return e.Listener }

// portListener is one open public port.
type portListener struct {
	port   int
	kind   string
	ln     net.Listener
	ep     atomic.Pointer[endpoint]
	srv    *http.Server
	since  time.Time
	closed chan struct{}
}

// PortStatus is shown in the GUI next to each endpoint.
type PortStatus struct {
	Port    int    `json:"port"`
	Kind    string `json:"kind"`
	Service string `json:"service"`
	State   string `json:"state"` // listening | error | off
	Error   string `json:"error,omitempty"`
	Since   int64  `json:"since,omitempty"`
}

type fileCert struct {
	cert    *tls.Certificate
	modTime time.Time
	loaded  time.Time
}

func (g *gateway) context() context.Context {
	if p := g.ctxv.Load(); p != nil {
		return *p
	}
	return nil
}

func newGateway(s *Server) (*gateway, error) {
	g := &gateway{s: s, ports: map[int]*portListener{}, certs: map[string]*fileCert{}}
	empty := map[int]*endpoint{}
	g.want.Store(&empty)
	sg, err := newSSHGateway(g)
	if err != nil {
		return nil, err
	}
	g.ssh = sg
	return g, nil
}

// reload rebuilds the endpoint table from the store and opens or closes
// public ports to match.
func (g *gateway) reload() error {
	routes, err := g.s.st.ListRoutes()
	if err != nil {
		return err
	}
	svcs, err := g.s.st.ListServices()
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, v := range svcs {
		names[v.ID] = v.Name
	}
	want := map[int]*endpoint{}
	for _, r := range routes {
		if !r.Enabled || names[r.ServiceID] == "" || r.Port < 1 {
			continue
		}
		want[r.Port] = &endpoint{Route: r, svc: names[r.ServiceID]}
	}
	g.want.Store(&want)
	if g.context() != nil {
		g.reconcile()
	}
	return nil
}

// portErrors remembers why a port could not be opened.
var portErrors sync.Map // int -> string

func (g *gateway) reconcile() {
	ctx := g.context()
	if ctx == nil || ctx.Err() != nil {
		return
	}
	want := *g.want.Load()
	g.mu.Lock()
	defer g.mu.Unlock()
	for port, pl := range g.ports {
		ep, ok := want[port]
		if ok && ep.kind() == pl.kind {
			pl.ep.Store(ep) // same kind: swap the definition in place
			continue
		}
		pl.close()
		delete(g.ports, port)
		g.s.log.Info("public port closed", "port", port, "kind", pl.kind)
	}
	for port, ep := range want {
		if _, ok := g.ports[port]; ok {
			continue
		}
		if err := g.reservedPort(port); err != nil {
			portErrors.Store(port, err.Error())
			continue
		}
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
		if err != nil {
			portErrors.Store(port, err.Error())
			g.s.log.Error("public port failed", "port", port, "service", ep.svc, "kind", ep.kind(), "err", err)
			continue
		}
		portErrors.Delete(port)
		pl := &portListener{port: port, kind: ep.kind(), ln: ln, since: time.Now(), closed: make(chan struct{})}
		pl.ep.Store(ep)
		g.ports[port] = pl
		g.s.log.Info("public port listening", "port", port, "service", ep.svc, "kind", ep.kind())
		go g.serve(ctx, pl)
	}
}

// reservedPort refuses the server's own ports.
func (g *gateway) reservedPort(port int) error {
	if name := g.s.ownPort(port); name != "" {
		return fmt.Errorf("port %d is used by the server's %s listener", port, name)
	}
	return nil
}

func (pl *portListener) close() {
	select {
	case <-pl.closed:
		return
	default:
	}
	close(pl.closed)
	pl.ln.Close()
	if pl.srv != nil {
		pl.srv.Close()
	}
}

// portStatus lists every wanted endpoint with its listening state.
func (g *gateway) portStatus() map[int]PortStatus {
	out := map[int]PortStatus{}
	running := g.context() != nil && g.context().Err() == nil
	g.mu.Lock()
	defer g.mu.Unlock()
	for port, ep := range *g.want.Load() {
		st := PortStatus{Port: port, Kind: ep.kind(), Service: ep.svc, State: "off"}
		if pl, ok := g.ports[port]; ok {
			st.State, st.Since = "listening", pl.since.Unix()
		} else if e, ok := portErrors.Load(port); ok {
			st.State, st.Error = "error", e.(string)
		} else if running {
			st.State = "error"
		}
		out[port] = st
	}
	return out
}

func (g *gateway) run(ctx context.Context) error {
	g.ctxv.Store(&ctx)
	g.reconcile()
	<-ctx.Done()
	g.mu.Lock()
	for p, pl := range g.ports {
		pl.close()
		delete(g.ports, p)
	}
	g.mu.Unlock()
	return ctx.Err()
}

// serve accepts on one public port.
func (g *gateway) serve(ctx context.Context, pl *portListener) {
	fl := &filterListener{Listener: pl.ln, g: g, kind: pl.kind}
	switch pl.kind {
	case "http", "https":
		srv := &http.Server{
			Handler:           g.handler(pl),
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    int(g.s.cfg.Gateway.MaxRequestBytes),
			ErrorLog:          log.New(io.Discard, "", 0),
			BaseContext:       func(net.Listener) context.Context { return ctx },
		}
		g.mu.Lock()
		pl.srv = srv
		g.mu.Unlock()
		var ln net.Listener = fl
		if pl.kind == "https" {
			ln = tls.NewListener(fl, &tls.Config{
				MinVersion:     tls.VersionTLS12,
				NextProtos:     []string{"h2", "http/1.1"},
				GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return g.certificate(pl, h) },
			})
		}
		srv.Serve(ln)
	default:
		for {
			c, err := fl.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				time.Sleep(20 * time.Millisecond)
				continue
			}
			ep := pl.ep.Load()
			setKeepAlive(c)
			if pl.kind == "ssh" {
				go g.ssh.serveConn(ctx, c, ep)
			} else {
				go g.relayTCP(ctx, c, ep.svc, "tcp", "")
			}
		}
	}
}

// certificate picks the HTTPS endpoint's certificate: its own files, or one
// issued by the server's CA for the requested name.
func (g *gateway) certificate(pl *portListener, h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	ep := pl.ep.Load()
	if ep != nil && ep.TLSCertFile != "" {
		c, err := g.fileCertificate(ep.TLSCertFile, ep.TLSKeyFile)
		if err == nil {
			return c, nil
		}
		g.s.log.Warn("endpoint certificate unavailable, using the CA's", "port", pl.port, "err", err)
	}
	name := strings.ToLower(h.ServerName)
	if name == "" && h.Conn != nil {
		// No SNI: the client used an IP address; certify the one it reached.
		if ip, _, err := net.SplitHostPort(h.Conn.LocalAddr().String()); err == nil && !net.ParseIP(ip).IsUnspecified() {
			name = ip
		}
	}
	if name == "" {
		name = g.s.publicName()
	}
	return g.s.ca.HostCert(name)
}

func (g *gateway) fileCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	g.certMu.Lock()
	defer g.certMu.Unlock()
	fc := g.certs[certFile]
	if fc != nil && time.Since(fc.loaded) < 30*time.Second {
		return fc.cert, nil
	}
	fi, err := os.Stat(certFile)
	if err != nil {
		return nil, err
	}
	if fc != nil && fi.ModTime().Equal(fc.modTime) {
		fc.loaded = time.Now()
		return fc.cert, nil
	}
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	g.certs[certFile] = &fileCert{cert: &c, modTime: fi.ModTime(), loaded: time.Now()}
	return &c, nil
}

// ---- HTTP -----------------------------------------------------------------------

type ctxKey int

const (
	txKey   ctxKey = 2
	openKey ctxKey = 3
)

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

// countingBody counts request body bytes.
type countingBody struct {
	io.ReadCloser
	n int64
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n += int64(n)
	return n, err
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}

func (g *gateway) handler(pl *portListener) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ep := pl.ep.Load()
		host := strings.ToLower(stripPort(r.Host))
		cip, cport := splitHostPort(r.RemoteAddr)
		row := logdb.TransactionRow{TS: logdb.TS(start), Kind: pl.kind, Host: host, Method: r.Method,
			Path: r.URL.Path, ClientIP: cip, ClientPort: cport, Service: ep.svc}
		ti := &txInfo{}
		var reqBytes countingBody
		if r.Body != nil && r.Body != http.NoBody {
			reqBytes.ReadCloser = r.Body
			r.Body = &reqBytes
		}
		rec := &statusRecorder{ResponseWriter: w, code: 200}
		ctx := context.WithValue(r.Context(), txKey, ti)
		g.proxyFor(ep.svc).ServeHTTP(rec, r.WithContext(ctx))
		g.s.met.countHTTP(ep.svc, rec.code)
		row.Status, row.DurationMS = uint16(rec.code), msSince(start)
		row.BytesIn, row.BytesOut = uint64(reqBytes.n), uint64(rec.n)
		switch {
		case ti.err != nil:
			row.Result = ti.result()
		case rec.code >= 500:
			row.Result = "http_error"
		default:
			row.Result = "ok"
		}
		g.s.tx(row, ti)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	code int
	n    int64
}

func (s *statusRecorder) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }
func (s *statusRecorder) Write(p []byte) (int, error) {
	n, err := s.ResponseWriter.Write(p)
	s.n += int64(n)
	return n, err
}
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gateway) proxyFor(svc string) *httputil.ReverseProxy {
	if p, ok := g.proxies.Load(svc); ok {
		return p.(*httputil.ReverseProxy)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = svc
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		},
		Transport:     &tunnelRoundTripper{g: g, svc: svc},
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			code := http.StatusBadGateway
			if errors.Is(err, ErrNoBackends) || errors.Is(err, ErrNoService) {
				code = http.StatusServiceUnavailable
			}
			g.s.log.Debug("proxy error", "service", svc, "err", err)
			http.Error(w, http.StatusText(code), code)
		},
	}
	p, _ := g.proxies.LoadOrStore(svc, rp)
	return p.(*httputil.ReverseProxy)
}

// tunnelRoundTripper selects an instance per request and sends the request
// over a pooled tunnel stream to it. Failed stream opens are retried on other
// instances when the request can be replayed.
type tunnelRoundTripper struct {
	g   *gateway
	svc string
}

func (t *tunnelRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	s := t.g.s
	sv := s.reg.service(t.svc)
	if sv == nil || !sv.def.Load().Enabled {
		return nil, ErrNoService
	}
	def := sv.def.Load()
	ti, _ := req.Context().Value(txKey).(*txInfo)
	if ti == nil {
		ti = &txInfo{}
	}
	if def.MaxConns > 0 && sv.active.Load() >= int64(def.MaxConns) {
		sv.noBackend.Add(1)
		ti.err = fmt.Errorf("service %s at max connections", def.Name)
		return nil, ErrNoBackends
	}
	key := ""
	switch def.Algorithm {
	case "consistent-hash":
		key = affinityKey(def.HashKey, req)
	case "ip-port-modulo":
		// source and destination IP:port of the public connection
		local := ""
		if a, ok := req.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			local = a.String()
		}
		key = lb.FlowKey(req.RemoteAddr, local)
	}
	exclude := map[string]bool{}
	var lastErr error
	for attempt := 0; attempt <= def.RetryBudget; attempt++ {
		if attempt > 0 {
			if req.Body != nil && req.Body != http.NoBody {
				if req.GetBody == nil {
					break
				}
				b, err := req.GetBody()
				if err != nil {
					break
				}
				req.Body = b
			}
		}
		in := s.pick(sv, key, exclude)
		if in == nil {
			break
		}
		in.active.Add(1)
		sv.active.Add(1)
		ti.attempts++
		ti.in = in
		resp, err := in.transport(s).RoundTrip(req.WithContext(context.WithValue(req.Context(), openKey, &ti.openMS)))
		if err != nil {
			in.active.Add(-1)
			sv.active.Add(-1)
			in.failures.Add(1)
			sv.failures.Add(1)
			lastErr = err
			var oe errOpen
			if errors.As(err, &oe) {
				exclude[in.id] = true
				continue
			}
			ti.err = err
			return nil, err
		}
		ti.err = nil
		in.total.Add(1)
		sv.total.Add(1)
		resp.Body = &releaseBody{ReadCloser: resp.Body, release: func() { in.active.Add(-1); sv.active.Add(-1) }}
		return resp, nil
	}
	sv.noBackend.Add(1)
	ti.in = nil
	if lastErr != nil {
		ti.err = fmt.Errorf("%w: %v", ErrNoBackends, lastErr)
		return nil, ti.err
	}
	ti.err = ErrNoBackends
	return nil, ErrNoBackends
}

type releaseBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *releaseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

// Write lets protocol upgrades (WebSocket) use the body as a connection.
func (b *releaseBody) Write(p []byte) (int, error) {
	if w, ok := b.ReadCloser.(io.Writer); ok {
		return w.Write(p)
	}
	return 0, errors.New("body is not writable")
}

func affinityKey(spec string, r *http.Request) string {
	switch {
	case strings.HasPrefix(spec, "header:"):
		return r.Header.Get(strings.TrimPrefix(spec, "header:"))
	case strings.HasPrefix(spec, "cookie:"):
		if c, err := r.Cookie(strings.TrimPrefix(spec, "cookie:")); err == nil {
			return c.Value
		}
		return ""
	default:
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		return host
	}
}

func (in *instance) transport(s *Server) *http.Transport {
	if t := in.httpT.Load(); t != nil {
		return t
	}
	t := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			start := time.Now()
			st, err := s.openStream(ctx, in, "proxy", "", 0)
			s.met.observeOpen(time.Since(start))
			if p, ok := ctx.Value(openKey).(*float64); ok {
				*p = float64(time.Since(start).Microseconds()) / 1000
			}
			if err != nil {
				return nil, err
			}
			in.sess.streams.Add(1)
			return &streamConn{Stream: st, in: in, local: tunnelAddr("gateway"), remote: tunnelAddr(in.id),
				release: func() { in.sess.streams.Add(-1) }, lim: in.sess.currentLimiter(), ctx: context.Background(), met: s.met}, nil
		},
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 0,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
	}
	if in.httpT.CompareAndSwap(nil, t) {
		return t
	}
	return in.httpT.Load()
}

// ---- admission ------------------------------------------------------------------------

// filterListener applies IP rules and per-IP limits.
type filterListener struct {
	net.Listener
	g    *gateway
	kind string
}

func (l *filterListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if release := l.g.admit(c, l.kind); release != nil {
			return &releaseConn{Conn: c, release: release}, nil
		}
	}
}

type releaseConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *releaseConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func (c *releaseConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// admit applies IP rules and per-IP limits; nil means rejected (and closed).
func (g *gateway) admit(c net.Conn, kind string) func() {
	reject := func(why string) func() {
		g.s.met.rejected.Add(1)
		cip, cport := splitHostPort(c.RemoteAddr().String())
		g.s.tx(logdb.TransactionRow{TS: logdb.TS(time.Now()), Kind: kind, ClientIP: cip, ClientPort: cport,
			Result: "rejected", Error: why}, nil)
		c.Close()
		return nil
	}
	if !g.s.permitted("public", c.RemoteAddr()) {
		return reject("ip rule")
	}
	release := g.s.perIP.acquire(c.RemoteAddr())
	if release == nil {
		return reject("per-ip limit")
	}
	return release
}

// ---- raw TCP ----------------------------------------------------------------------------

// relayTCP connects a public connection to a service through a tunnel.
func (g *gateway) relayTCP(ctx context.Context, c net.Conn, svc, kind, sni string) {
	g.relay(ctx, transport.ConnStream(c), c.RemoteAddr().String(), c.LocalAddr().String(), svc, kind, sni)
}

// relay connects any byte stream (TCP connection, SSH channel) to a
// service. remote is the public client's IP:port, local the gateway's
// IP:port that client connected to.
func (g *gateway) relay(ctx context.Context, c transport.HalfCloser, remote, local, svc, kind, sni string) {
	s := g.s
	start := time.Now()
	host, port := splitHostPort(remote)
	row := logdb.TransactionRow{TS: logdb.TS(start), Kind: kind, Service: svc, Host: sni, ClientIP: host, ClientPort: port}
	ti := &txInfo{}
	key := host
	if sv := s.reg.service(svc); sv != nil && sv.def.Load().Algorithm == "ip-port-modulo" {
		key = lb.FlowKey(remote, local)
	}
	st, in, release, err := s.dial(ctx, svc, key, remote, ti)
	if err != nil {
		s.log.Debug("dial failed", "service", svc, "kind", kind, "err", err)
		c.Close()
		row.DurationMS = msSince(start)
		s.tx(row, ti)
		return
	}
	defer release()
	def := in.svc.def.Load()
	idle := time.Duration(def.IdleTimeoutS) * time.Second
	ab := func(n int64) { in.bytesIn.Add(n); in.sess.bytesIn.Add(n); s.met.bytesIn.Add(n) }
	ba := func(n int64) { in.bytesOut.Add(n); in.sess.bytesOut.Add(n); s.met.bytesOut.Add(n) }
	var lim transport.Limiter
	if l := in.sess.currentLimiter(); l != nil {
		lim = l
	}
	nin, nout := transport.Relay(ctx, c, st, lim, ab, ba, idle)
	row.BytesIn, row.BytesOut, row.DurationMS = uint64(nin), uint64(nout), msSince(start)
	s.tx(row, ti)
}

// ---- endpoints: validation shared by the API and approvals ------------------------------

// endpointKind maps a catalog protocol to how the gateway serves it.
func endpointKind(protocol string) (string, error) {
	p, ok := proto.ProtocolByName(protocol)
	if !ok {
		return "", fmt.Errorf("unknown protocol %q", protocol)
	}
	if !p.Supported {
		return "", fmt.Errorf("protocol %s is not supported: %s", p.Label, p.Note)
	}
	return p.Kind, nil
}

// checkEndpointPorts verifies that ports are free for a service: inside
// the allowed range, not the server's own, not used by another service.
func (s *Server) checkEndpointPorts(serviceID string, eps []proto.Endpoint) error {
	g := s.cfg.Gateway
	routes, err := s.st.ListRoutes()
	if err != nil {
		return err
	}
	seen := map[int]bool{}
	for _, e := range eps {
		if _, err := endpointKind(e.Protocol); err != nil {
			return badRequest("%v", err)
		}
		if e.Port < 1 || e.Port > 65535 || e.Port < g.TCPPortMin || e.Port > g.TCPPortMax {
			return badRequest("port %d is outside the allowed public port range %d..%d", e.Port, g.TCPPortMin, g.TCPPortMax)
		}
		if seen[e.Port] {
			return badRequest("port %d is listed twice", e.Port)
		}
		seen[e.Port] = true
		if name := s.ownPort(e.Port); name != "" {
			return conflict("port %d is used by the server's %s listener", e.Port, name)
		}
		for _, r := range routes {
			if r.Port == e.Port && r.ServiceID != serviceID {
				owner := r.ServiceID
				if sv, err := s.st.GetService(r.ServiceID); err == nil {
					owner = sv.Name
				}
				return conflict("port %d is already used by service %s", e.Port, owner)
			}
		}
	}
	return nil
}

// ownPort names the server listener using a port, or "".
func (s *Server) ownPort(port int) string {
	l := s.lis()
	for _, x := range []struct{ name, addr string }{{"tunnel", l.TunnelListen}, {"plain data", l.PlainListen},
		{"GUI/API", l.APIListen}, {"metrics", s.cfg.API.MetricsListen}} {
		if x.addr != "" && portOf(x.addr) == port {
			return x.name
		}
	}
	return ""
}

// serviceEndpoints returns a service's endpoints, sorted by port.
func (s *Server) serviceEndpoints(serviceID string) ([]proto.Endpoint, error) {
	routes, err := s.st.ListRoutes()
	if err != nil {
		return nil, err
	}
	out := []proto.Endpoint{}
	for _, r := range routes {
		if r.ServiceID == serviceID && r.Port > 0 {
			out = append(out, proto.Endpoint{Protocol: r.Protocol, Port: r.Port})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out, nil
}

func sameEndpoints(a, b []proto.Endpoint) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]proto.Endpoint(nil), a...)
	sort.Slice(x, func(i, j int) bool { return x[i].Port < x[j].Port })
	for i := range x {
		if x[i] != b[i] {
			return false
		}
	}
	return true
}

func describeEndpoints(eps []proto.Endpoint) string {
	parts := make([]string, 0, len(eps))
	for _, e := range eps {
		parts = append(parts, fmt.Sprintf("%s:%d", e.Protocol, e.Port))
	}
	return strings.Join(parts, ", ")
}

// sshThrottle limits SSH gateway password guessing per IP and per service.
var sshThrottle = webguard.NewLoginThrottle()
