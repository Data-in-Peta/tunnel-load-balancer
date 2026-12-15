// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package server is the TunnelLB gateway: tunnel listeners (QUIC, TLS/TCP,
// plain data), the live service registry, health checks, the public HTTP/
// HTTPS/TCP gateway and the management API.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/pki"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/webguard"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// Version is set at build time.
var Version = "dev"

// Server is the running gateway.
type Server struct {
	cfg   *Config
	log   *slog.Logger
	st    *store.Store
	ca    *pki.CA
	cert  tls.Certificate
	reg   *registry
	met   *metrics
	gw    *gateway
	start time.Time

	revoked   atomic.Pointer[map[string]bool]
	rules     atomic.Pointer[ipRules]
	perIP     *ipLimiter
	hist      *history
	apiGuard  *webguard.Guard
	logins    *webguard.LoginThrottle
	ldbv      atomic.Pointer[ldbHolder] // current log store (switchable from Settings)
	fileLogDB logdb.Config              // log_db as in server.yaml

	reloadMu sync.Mutex

	lisMu     sync.RWMutex // guards the listener fields of cfg
	fileLis   Listeners    // listener values from server.yaml
	root      context.Context
	comps     map[string]*component
	restartMu sync.Mutex
}

// New prepares a server: opens the store and PKI.
func New(cfg *Config, log *slog.Logger) (*Server, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	ca, err := pki.LoadOrCreateCA(cfg.PKIDir(), cfg.Org)
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("CA: %w", err)
	}
	cert, err := ca.ServerCert(cfg.PublicNames)
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("server certificate: %w", err)
	}
	s := &Server{cfg: cfg, log: log, st: st, ca: ca, cert: cert, reg: newRegistry(), met: newMetrics(), start: time.Now()}
	s.hist = newHistory(360)
	s.apiGuard = webguard.New(webguard.Limits{MaxConns: cfg.API.MaxConns, MaxConnsPerIP: cfg.API.MaxConnsPerIP,
		RatePerIP: cfg.API.RatePerIP, BurstPerIP: cfg.API.BurstPerIP})
	s.logins = webguard.NewLoginThrottle()
	s.perIP = newIPLimiter(cfg.Gateway.MaxConnsPerIP, cfg.Gateway.ConnRatePerIP, cfg.Gateway.ConnBurstPerIP)
	empty := map[string]bool{}
	s.revoked.Store(&empty)
	s.rules.Store(&ipRules{})
	if s.gw, err = newGateway(s); err != nil {
		st.Close()
		return nil, err
	}
	return s, nil
}

// Store exposes the store (for the init/admin commands).
func (s *Server) Store() *store.Store { return s.st }

// CA exposes the certificate authority.
func (s *Server) CA() *pki.CA { return s.ca }

// Close releases resources.
func (s *Server) Close() error {
	if l := s.logStore(); l != nil {
		l.Close()
	}
	return s.st.Close()
}

// Run starts every listener and blocks until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	s.applySavedListeners()
	s.applySavedLogDB()
	if err := s.openLogDB(ctx); err != nil {
		return err
	}
	if err := s.Reload(); err != nil {
		return err
	}

	errc := make(chan error, 8)
	run := func(name string, f func(context.Context) error) {
		go func() {
			if err := f(ctx); err != nil && !errors.Is(err, context.Canceled) {
				errc <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}
	// Tunnel, gateway and API listeners can each be restarted from the GUI.
	// A failing tunnel or gateway listener is reported, not fatal; the API
	// must come up, since it is how the server is managed.
	s.initComponents(ctx)
	for _, n := range []string{CompTunnel, CompGateway} {
		go func(n string) {
			if err := s.startComponent(s.comps[n], 300*time.Millisecond); err != nil {
				s.log.Error("listener group failed to start; fix it in Settings", "component", n, "err", err)
			}
		}(n)
	}
	if err := s.startComponent(s.comps[CompAPI], 300*time.Millisecond); err != nil {
		return fmt.Errorf("api: %w", err)
	}
	if s.cfg.API.MetricsListen != "" {
		run("metrics", s.serveMetrics)
	}
	go s.housekeeping(ctx)
	go s.sampleHistory(ctx, s.cfg.HealthSample)

	l := s.lis()
	s.log.Info("tunnellb server started", "version", Version, "tunnel", l.TunnelListen,
		"quic", !s.cfg.Tunnel.DisableQUIC, "plain", l.PlainListen,
		"api", l.APIListen, "ca_pin", s.ca.Pin())
	select {
	case <-ctx.Done():
		for _, se := range s.reg.sessionList() {
			se.close()
		}
		return nil
	case err := <-errc:
		return err
	}
}

// Reload re-reads dynamic configuration from the store and applies it to
// live state: service definitions, grants, client policy, revocations,
// IP rules and gateway routes.
func (s *Server) Reload() error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	rev, err := s.st.RevokedSerials()
	if err != nil {
		return err
	}
	s.revoked.Store(&rev)

	rules, err := s.st.ListIPRules()
	if err != nil {
		return err
	}
	s.rules.Store(compileRules(rules, s.log))

	defs, err := s.st.ListServices()
	if err != nil {
		return err
	}
	for _, sv := range s.reg.syncServices(defs) {
		for _, in := range sv.list() {
			in.remove()
		}
	}

	// Client policy: disconnect clients that are no longer allowed, update
	// drain flags, limits and re-evaluate registrations.
	for _, se := range s.reg.sessionList() {
		c, err := s.st.GetClient(se.clientID)
		if err != nil || c.Status != "active" {
			s.log.Info("closing session of removed/disabled client", "client", se.clientName)
			se.send("ERROR", map[string]any{"code": "client_disabled", "message": "client disabled or removed", "fatal": true})
			se.close()
			continue
		}
		wasDraining := se.draining.Load()
		se.draining.Store(c.Draining)
		ms := int64(c.MaxStreams)
		if ms == 0 {
			ms = int64(s.cfg.Limits.MaxStreamsPerTunnel)
		}
		se.maxStreams.Store(ms)
		se.dataMu.Lock()
		se.limiter = newBandwidthLimiter(c.BandwidthBps)
		se.dataMu.Unlock()
		if wasDraining != c.Draining {
			se.send("CONFIG_UPDATE", map[string]any{"draining": c.Draining})
		}
		if res := s.applyRegistrations(se); res != nil {
			se.send(proto.TypeRegisterResult, proto.RegisterResult{Results: res})
		}
	}
	return s.gw.reload()
}

func (s *Server) housekeeping(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.st.PurgeExpiredTokens()
			if d := s.cfg.Audit.RetentionDays; d > 0 {
				s.st.PurgeAudit(time.Now().AddDate(0, 0, -d).Unix())
			}
			s.perIP.gc()
		}
	}
}

func newBandwidthLimiter(bps int64) *rate.Limiter {
	if bps <= 0 {
		return nil
	}
	burst := int(bps / 10)
	if burst < 64<<10 {
		burst = 64 << 10
	}
	return rate.NewLimiter(rate.Limit(bps), burst)
}

// ---- IP rules -------------------------------------------------------------------

type ipRules struct {
	allow map[string][]netip.Prefix // scope -> prefixes
	deny  map[string][]netip.Prefix
}

func compileRules(rs []*store.IPRule, log *slog.Logger) *ipRules {
	r := &ipRules{allow: map[string][]netip.Prefix{}, deny: map[string][]netip.Prefix{}}
	for _, x := range rs {
		p, err := netip.ParsePrefix(x.CIDR)
		if err != nil {
			a, err2 := netip.ParseAddr(x.CIDR)
			if err2 != nil {
				log.Warn("ignoring bad IP rule", "cidr", x.CIDR)
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if x.Action == "allow" {
			r.allow[x.Scope] = append(r.allow[x.Scope], p.Masked())
		} else {
			r.deny[x.Scope] = append(r.deny[x.Scope], p.Masked())
		}
	}
	return r
}

// permitted applies deny rules, then (if any allow rules exist for the scope)
// requires an allow match.
func (s *Server) permitted(scope string, addr net.Addr) bool {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return true
	}
	ip := ap.Addr().Unmap()
	r := s.rules.Load()
	for _, p := range r.deny[scope] {
		if p.Contains(ip) {
			return false
		}
	}
	if al := r.allow[scope]; len(al) > 0 {
		for _, p := range al {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	return true
}

// ---- per-IP connection limits ------------------------------------------------------

type ipLimiter struct {
	maxConns int
	rate     rate.Limit
	burst    int
	mu       sync.Mutex
	m        map[netip.Addr]*ipState
}

type ipState struct {
	conns int
	lim   *rate.Limiter
	seen  time.Time
}

func newIPLimiter(maxConns int, perSec float64, burst int) *ipLimiter {
	if burst <= 0 {
		burst = 50
	}
	return &ipLimiter{maxConns: maxConns, rate: rate.Limit(perSec), burst: burst, m: map[netip.Addr]*ipState{}}
}

// acquire returns a release func, or nil if the IP is over its limits.
func (l *ipLimiter) acquire(addr net.Addr) func() {
	if l.maxConns <= 0 && l.rate <= 0 {
		return func() {}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return func() {}
	}
	ip := ap.Addr().Unmap()
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.m[ip]
	if st == nil {
		st = &ipState{}
		if l.rate > 0 {
			st.lim = rate.NewLimiter(l.rate, l.burst)
		}
		l.m[ip] = st
	}
	st.seen = time.Now()
	if st.lim != nil && !st.lim.Allow() {
		return nil
	}
	if l.maxConns > 0 && st.conns >= l.maxConns {
		return nil
	}
	st.conns++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			st.conns--
			l.mu.Unlock()
		})
	}
}

func (l *ipLimiter) gc() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, st := range l.m {
		if st.conns == 0 && time.Since(st.seen) > 10*time.Minute {
			delete(l.m, ip)
		}
	}
}

// publicName is the name users reach the gateway by.
func (s *Server) publicName() string {
	if s.cfg.Gateway.PublicHost != "" {
		return s.cfg.Gateway.PublicHost
	}
	if len(s.cfg.PublicNames) > 0 && s.cfg.PublicNames[0] != "" {
		return s.cfg.PublicNames[0]
	}
	if s.cfg.Node != "" {
		return s.cfg.Node
	}
	return "localhost"
}

// ldbHolder boxes the log store for the atomic pointer.
type ldbHolder struct{ s logdb.Store }

// logStore returns the current log store, or nil when logging is off.
func (s *Server) logStore() logdb.Store {
	if h := s.ldbv.Load(); h != nil {
		return h.s
	}
	return nil
}
