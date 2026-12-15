// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package webguard protects the management API and the GUIs against
// floods and brute force:
//
//   - a listener that caps concurrent connections in total and per source IP
//     (excess connections are closed at once, before TLS);
//   - per-IP request rate limiting (token bucket) answering 429 with
//     Retry-After;
//   - a login throttle with growing lockouts per source IP and per account.
//
// HTTP servers using it also set strict timeouts and header limits (see
// Server) so slow-loris style connections cannot pile up.
package webguard

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// Limits configures a Guard. Zero values select the defaults.
type Limits struct {
	MaxConns      int     // concurrent connections in total (default 4096)
	MaxConnsPerIP int     // concurrent connections per source IP (default 64)
	RatePerIP     float64 // requests per second per source IP (default 20)
	BurstPerIP    int     // request burst per source IP (default 100)
}

func (l *Limits) defaults() {
	if l.MaxConns <= 0 {
		l.MaxConns = 4096
	}
	if l.MaxConnsPerIP <= 0 {
		l.MaxConnsPerIP = 64
	}
	if l.RatePerIP <= 0 {
		l.RatePerIP = 20
	}
	if l.BurstPerIP <= 0 {
		l.BurstPerIP = 100
	}
}

// Guard holds the per-IP state.
type Guard struct {
	lim      Limits
	total    atomic.Int64
	mu       sync.Mutex
	ips      map[netip.Addr]*ipState
	Rejected atomic.Int64 // connections and requests turned away
}

type ipState struct {
	conns int
	rl    *rate.Limiter
	seen  time.Time
}

// New returns a Guard and starts its cleanup.
func New(l Limits) *Guard {
	l.defaults()
	g := &Guard{lim: l, ips: map[netip.Addr]*ipState{}}
	go func() {
		for range time.Tick(time.Minute) {
			g.gc()
		}
	}()
	return g
}

func ipOf(addr string) netip.Addr {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		h, _, _ := net.SplitHostPort(addr)
		a, _ := netip.ParseAddr(h)
		return a.Unmap()
	}
	return ap.Addr().Unmap()
}

func (g *Guard) state(ip netip.Addr) *ipState {
	st := g.ips[ip]
	if st == nil {
		st = &ipState{rl: rate.NewLimiter(rate.Limit(g.lim.RatePerIP), g.lim.BurstPerIP)}
		g.ips[ip] = st
	}
	st.seen = time.Now()
	return st
}

func (g *Guard) gc() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for ip, st := range g.ips {
		if st.conns == 0 && time.Since(st.seen) > 10*time.Minute {
			delete(g.ips, ip)
		}
	}
}

// Listener wraps ln with the connection caps.
func (g *Guard) Listener(ln net.Listener) net.Listener { return &guardListener{Listener: ln, g: g} }

type guardListener struct {
	net.Listener
	g *Guard
}

func (l *guardListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		g := l.g
		ip := ipOf(c.RemoteAddr().String())
		if g.total.Load() >= int64(g.lim.MaxConns) {
			g.Rejected.Add(1)
			c.Close()
			continue
		}
		g.mu.Lock()
		st := g.state(ip)
		if st.conns >= g.lim.MaxConnsPerIP {
			g.mu.Unlock()
			g.Rejected.Add(1)
			c.Close()
			continue
		}
		st.conns++
		g.mu.Unlock()
		g.total.Add(1)
		return &guardConn{Conn: c, g: g, ip: ip}, nil
	}
}

type guardConn struct {
	net.Conn
	g    *Guard
	ip   netip.Addr
	once sync.Once
}

func (c *guardConn) Close() error {
	c.once.Do(func() {
		c.g.total.Add(-1)
		c.g.mu.Lock()
		if st := c.g.ips[c.ip]; st != nil {
			st.conns--
		}
		c.g.mu.Unlock()
	})
	return c.Conn.Close()
}

// Middleware rate-limits requests per source IP.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := ipOf(r.RemoteAddr)
		g.mu.Lock()
		ok := g.state(ip).rl.Allow()
		g.mu.Unlock()
		if !ok {
			g.Rejected.Add(1)
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error":"too many requests"}` + "\n"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Server returns an http.Server with strict timeouts and header limits.
func Server(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// ---- login throttle -----------------------------------------------------------------

// LoginThrottle locks out a source IP or an account after repeated
// failures: 5 failures lock for 1 minute, and each further 5 double the
// lockout, up to 30 minutes. A success clears the account's counter.
type LoginThrottle struct {
	mu sync.Mutex
	m  map[string]*fail
}

type fail struct {
	n     int
	until time.Time
	last  time.Time
}

// NewLoginThrottle returns an empty throttle.
func NewLoginThrottle() *LoginThrottle { return &LoginThrottle{m: map[string]*fail{}} }

// Blocked reports whether the IP or the account is locked, and for how long.
func (t *LoginThrottle) Blocked(ip, user string) (bool, time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	var wait time.Duration
	for _, k := range []string{"ip:" + ip, "user:" + user} {
		if f := t.m[k]; f != nil && now.Before(f.until) && f.until.Sub(now) > wait {
			wait = f.until.Sub(now)
		}
	}
	return wait > 0, wait
}

// Failed records a failure for the IP and the account.
func (t *LoginThrottle) Failed(ip, user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	for _, k := range []string{"ip:" + ip, "user:" + user} {
		f := t.m[k]
		if f == nil || now.Sub(f.last) > time.Hour {
			f = &fail{}
			t.m[k] = f
		}
		f.n++
		f.last = now
		if f.n%5 == 0 {
			d := time.Minute << uint(min(f.n/5-1, 5))
			if d > 30*time.Minute {
				d = 30 * time.Minute
			}
			f.until = now.Add(d)
		}
	}
	if len(t.m) > 100000 { // bound memory under a spray of usernames
		for k, f := range t.m {
			if now.Sub(f.last) > 10*time.Minute {
				delete(t.m, k)
			}
		}
	}
}

// Succeeded clears the account's failures (the IP keeps its history).
func (t *LoginThrottle) Succeeded(user string) {
	t.mu.Lock()
	delete(t.m, "user:"+user)
	t.mu.Unlock()
}

// RetryAfter formats a lockout for the Retry-After header.
func RetryAfter(d time.Duration) string { return strconv.Itoa(int(d.Seconds()) + 1) }
