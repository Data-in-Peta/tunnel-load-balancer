// Organization: Data in Peta
// Author: Arpana Shrivastva

package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	agentgui "github.com/Data-in-Peta/tunnel-load-balancer/agent/gui"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/webguard"
)

// The agent GUI is the embedded web app, always served over HTTPS (default
// 0.0.0.0:11111). It uses the same handlers as the local API.
//
// TLS: the agent creates its own certificate (state_dir/gui.crt, gui.key)
// for localhost, the host name and every local IP address, and renews it
// before it expires or when the addresses change.
//
// Access: at every start the agent writes a random login token to
// state_dir/gui.token (0600, so only root / Administrators can read it);
// `tunnellb-agent gui` reads it and prints https://<host>:11111/#login=<token>.
// Logging in sets an HttpOnly Secure SameSite=Strict session cookie; every
// change also needs the session's CSRF token. gui_allow limits the source
// addresses; on a loopback-only listener foreign Host headers are refused
// (DNS rebinding).

const defaultGUIListen = "0.0.0.0:11111"

// GUIListen returns the GUI address ("" when disabled).
func (c *Config) GUIListen() string {
	switch c.GUI {
	case "off", "false", "disabled":
		return ""
	case "":
		return defaultGUIListen
	}
	return c.GUI
}

func (c *Config) guiTokenPath() string { return filepath.Join(c.StateDir, "gui.token") }

// GUIToken reads the current GUI login token (requires the same rights as
// the agent's state directory).
func GUIToken(c *Config) (string, error) {
	b, err := os.ReadFile(c.guiTokenPath())
	return strings.TrimSpace(string(b)), err
}

type guiSession struct {
	csrf       string
	user       string
	mustChange bool
	viaToken   bool
	expires    time.Time
	lastSeen   time.Time // last request: the session ends after GUIIdleTimeout without one
}

// GUIIdleTimeout ends an agent GUI session left without activity this long
// (the GUI also signs out an open tab after as long without user input).
const GUIIdleTimeout = 60 * time.Minute

type guiAuth struct {
	token    string
	mu       sync.Mutex
	sessions map[string]*guiSession
	throttle *webguard.LoginThrottle
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ServeGUI serves the GUI until ctx ends (no-op when disabled).
func (a *Agent) ServeGUI(ctx context.Context) error {
	addr := a.cfg.GUIListen()
	if addr == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	loopbackOnly := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopbackOnly = true
	}
	allow, err := parseAllow(a.cfg.GUIAllow)
	if err != nil {
		return err
	}
	auth := &guiAuth{token: randHex(24), sessions: map[string]*guiSession{}, throttle: webguard.NewLoginThrottle()}
	guard := webguard.New(webguard.Limits{MaxConns: 512, MaxConnsPerIP: 32, RatePerIP: 20, BurstPerIP: 100})
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		return err
	}
	cert, err := guiCertificate(a.cfg.StateDir)
	if err != nil {
		return fmt.Errorf("gui certificate: %w", err)
	}
	if _, err := loadGUIAdmin(a.cfg); err != nil {
		return fmt.Errorf("gui admin: %w", err)
	}
	raw, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	// Publish the login token only once the listener is up.
	if err := writeFile(a.cfg.guiTokenPath(), []byte(auth.token+"\n"), 0o600); err != nil {
		raw.Close()
		return err
	}
	// Always HTTPS, loopback included.
	ln := tls.NewListener(guard.Listener(&allowListener{Listener: raw, allow: allow}),
		&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
	allowedHosts := map[string]bool{
		net.JoinHostPort("127.0.0.1", port): true, net.JoinHostPort("localhost", port): true,
		net.JoinHostPort("::1", port): true,
	}
	api := a.localMux()
	files := agentgui.Files()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /gui/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Token    string `json:"token"`
			Username string `json:"username"`
			Password string `json:"password"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
		ip := remoteIP(r)
		acct := req.Username
		if req.Token != "" {
			acct = "(token)"
		}
		if blocked, wait := auth.throttle.Blocked(ip, acct); blocked {
			w.Header().Set("Retry-After", webguard.RetryAfter(wait))
			jsonErr(w, 429, fmt.Sprintf("too many failed sign-ins; try again in %s", wait.Round(time.Second)))
			return
		}
		sess := &guiSession{csrf: randHex(16), expires: time.Now().Add(12 * time.Hour), lastSeen: time.Now()}
		if req.Token != "" {
			if subtle.ConstantTimeCompare([]byte(req.Token), []byte(auth.token)) != 1 {
				auth.throttle.Failed(ip, acct)
				a.log.Warn("agent GUI sign-in failed", "ip", ip, "method", "token")
				jsonErr(w, 401, "invalid or expired login link; run `tunnellb-agent gui` again")
				return
			}
			adm, _ := loadGUIAdmin(a.cfg)
			sess.user, sess.viaToken = adm.Username, true
		} else {
			adm, err := loadGUIAdmin(a.cfg)
			hash := guiDummyHash
			if err == nil && req.Username == adm.Username {
				hash = []byte(adm.Hash)
			}
			ok := bcrypt.CompareHashAndPassword(hash, []byte(req.Password)) == nil && len(req.Password) <= 256
			if err != nil || req.Username != adm.Username || !ok {
				auth.throttle.Failed(ip, acct)
				a.log.Warn("agent GUI sign-in failed", "ip", ip, "user", req.Username)
				jsonErr(w, 401, "invalid user name or password")
				return
			}
			sess.user, sess.mustChange = adm.Username, adm.MustChange
		}
		auth.throttle.Succeeded(acct)
		auth.mu.Lock()
		sid, s := randHex(24), sess
		for k, v := range auth.sessions {
			if time.Now().After(v.expires) {
				delete(auth.sessions, k)
			}
		}
		auth.sessions[sid] = s
		auth.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "tlb_agent", Value: sid, Path: "/", HttpOnly: true, Secure: true,
			SameSite: http.SameSiteStrictMode, Expires: s.expires})
		a.log.Info("agent GUI sign-in", "ip", ip, "user", s.user, "token", s.viaToken)
		writeJSONResp(w, map[string]any{"csrf": s.csrf, "user": s.user, "must_change": s.mustChange})
	})
	session := func(r *http.Request) *guiSession {
		c, err := r.Cookie("tlb_agent")
		if err != nil {
			return nil
		}
		auth.mu.Lock()
		defer auth.mu.Unlock()
		s := auth.sessions[c.Value]
		if s == nil || time.Now().After(s.expires) {
			return nil
		}
		if !s.lastSeen.IsZero() && time.Since(s.lastSeen) > GUIIdleTimeout {
			delete(auth.sessions, c.Value)
			return nil
		}
		s.lastSeen = time.Now()
		return s
	}
	mux.HandleFunc("GET /gui/session", func(w http.ResponseWriter, r *http.Request) {
		s := session(r)
		if s == nil {
			jsonErr(w, 401, "not signed in")
			return
		}
		writeJSONResp(w, map[string]any{"csrf": s.csrf, "user": s.user, "must_change": s.mustChange})
	})
	mux.HandleFunc("POST /gui/password", func(w http.ResponseWriter, r *http.Request) {
		s := session(r)
		if s == nil {
			jsonErr(w, 401, "not signed in")
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrf)) != 1 {
			jsonErr(w, 403, "missing or invalid CSRF token")
			return
		}
		var req struct {
			Current string `json:"current_password"`
			New     string `json:"new_password"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
		adm, err := loadGUIAdmin(a.cfg)
		if err != nil {
			jsonErr(w, 500, "cannot read the GUI account")
			return
		}
		// A token sign-in proves local administrator access; otherwise the
		// current password is required.
		if !s.viaToken && bcrypt.CompareHashAndPassword([]byte(adm.Hash), []byte(req.Current)) != nil {
			auth.throttle.Failed(remoteIP(r), adm.Username)
			jsonErr(w, 403, "current password is wrong")
			return
		}
		if err := SetGUIPassword(a.cfg, req.New); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		auth.mu.Lock()
		for _, x := range auth.sessions {
			x.mustChange = false
		}
		auth.mu.Unlock()
		a.log.Info("agent GUI password changed", "ip", remoteIP(r))
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /gui/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("tlb_agent"); err == nil {
			auth.mu.Lock()
			delete(auth.sessions, c.Value)
			auth.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: "tlb_agent", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		w.WriteHeader(204)
	})
	mux.Handle("/tlb_api/v1/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := session(r)
		if s == nil {
			jsonErr(w, 401, "not signed in")
			return
		}
		if s.mustChange {
			jsonErr(w, 403, "change the default password first")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrf)) != 1 {
			jsonErr(w, 403, "missing or invalid CSRF token")
			return
		}
		api.ServeHTTP(w, r)
	}))
	fileServer := http.FileServerFS(files)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p != "" {
			if fi, err := fs.Stat(files, p); err == nil && !fi.IsDir() {
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		f, err := files.Open("index.html")
		if err != nil {
			http.Error(w, "the agent GUI is not built into this binary (make agent-gui build)", 503)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		io.Copy(w, f)
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if loopbackOnly && !allowedHosts[r.Host] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
			"script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
	srv := webguard.Server(guard.Middleware(handler))
	go func() { <-ctx.Done(); srv.Close(); os.Remove(a.cfg.guiTokenPath()) }()
	a.log.Info("agent GUI listening", "url", "https://"+addr+"/")
	if err := srv.Serve(ln); err != http.ErrServerClosed {
		return err
	}
	return nil
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeJSONResp(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// guiCertificate loads or (re)creates the GUI's self-signed certificate for
// localhost, the host name and every local IP address.
func guiCertificate(dir string) (tls.Certificate, error) {
	crtPath, keyPath := filepath.Join(dir, "gui.crt"), filepath.Join(dir, "gui.key")
	names, ips := localNames()
	if c, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour &&
			coversAll(leaf, names, ips) {
			return c, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "TunnelLB agent GUI " + host, Organization: []string{"Data in Peta"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(crtPath, keyPath)
}

func localNames() ([]string, []net.IP) {
	names := []string{"localhost"}
	if h, err := os.Hostname(); err == nil && h != "" {
		names = append(names, h)
	}
	ips := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				ips = append(ips, n.IP)
			}
		}
	}
	return names, ips
}

func coversAll(c *x509.Certificate, names []string, ips []net.IP) bool {
	for _, n := range names {
		if c.VerifyHostname(n) != nil {
			return false
		}
	}
	for _, ip := range ips {
		if c.VerifyHostname(ip.String()) != nil {
			return false
		}
	}
	return true
}

// LocalGUIURLs returns the GUI addresses to offer for a listen address.
func LocalGUIURLs(listen string) []string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil
	}
	if host != "0.0.0.0" && host != "::" && host != "" {
		return []string{"https://" + net.JoinHostPort(host, port) + "/"}
	}
	out := []string{"https://127.0.0.1:" + port + "/"}
	_, ips := localNames()
	for _, ip := range ips {
		if !ip.IsLoopback() && ip.To4() != nil {
			out = append(out, "https://"+net.JoinHostPort(ip.String(), port)+"/")
		}
	}
	return out
}

func parseAllow(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, fmt.Errorf("gui_allow: %q is not an IP or CIDR", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// allowListener drops connections from addresses outside gui_allow
// (loopback is always allowed).
type allowListener struct {
	net.Listener
	allow []netip.Prefix
}

func (l *allowListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if len(l.allow) == 0 {
			return c, nil
		}
		ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err != nil {
			c.Close()
			continue
		}
		ip := ap.Addr().Unmap()
		ok := ip.IsLoopback()
		for _, p := range l.allow {
			if p.Contains(ip) {
				ok = true
			}
		}
		if ok {
			return c, nil
		}
		c.Close()
	}
}

// ---- GUI account ---------------------------------------------------------------------

// DefaultGUIPassword is the agent GUI's first password (user admin); it must
// be changed at the first sign-in.
const DefaultGUIPassword = "12345678"

var guiDummyHash, _ = bcrypt.GenerateFromPassword([]byte("tunnellb-agent-timing"), 12)

type guiAdmin struct {
	Username   string `json:"username"`
	Hash       string `json:"hash"`
	MustChange bool   `json:"must_change"`
}

func (c *Config) guiAdminPath() string { return filepath.Join(c.StateDir, "gui-admin.json") }

// loadGUIAdmin reads the GUI account, creating admin / DefaultGUIPassword
// (to be changed at first sign-in) when there is none.
func loadGUIAdmin(c *Config) (*guiAdmin, error) {
	b, err := os.ReadFile(c.guiAdminPath())
	if errors.Is(err, os.ErrNotExist) {
		return ResetGUIPassword(c)
	}
	if err != nil {
		return nil, err
	}
	var g guiAdmin
	if err := json.Unmarshal(b, &g); err != nil || g.Username == "" || g.Hash == "" {
		return nil, errors.New("damaged " + c.guiAdminPath() + "; reset it with `tunnellb-agent gui-password -reset`")
	}
	return &g, nil
}

// ResetGUIPassword sets admin / DefaultGUIPassword, to be changed at the
// next sign-in.
func ResetGUIPassword(c *Config) (*guiAdmin, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(DefaultGUIPassword), 12)
	if err != nil {
		return nil, err
	}
	g := &guiAdmin{Username: "admin", Hash: string(h), MustChange: true}
	b, _ := json.MarshalIndent(g, "", "  ")
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	if err := writeFile(c.guiAdminPath(), b, 0o600); err != nil {
		return nil, err
	}
	return g, matchOwner(c.guiAdminPath(), c.StateDir)
}

// CheckPassword applies the password rules shared with the server GUI.
func CheckPassword(pw string) error {
	if len(pw) < 10 || len(pw) > 256 {
		return errors.New("password must be 10 to 256 characters")
	}
	if pw == DefaultGUIPassword {
		return errors.New("choose a password other than the default")
	}
	classes := 0
	for _, f := range []func(rune) bool{unicode.IsLower, unicode.IsUpper, unicode.IsDigit,
		func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }} {
		if strings.IndexFunc(pw, f) >= 0 {
			classes++
		}
	}
	if classes < 3 {
		return errors.New("password needs at least three of: lower case, upper case, digits, symbols")
	}
	return nil
}

// SetGUIPassword stores a new GUI password for admin.
func SetGUIPassword(c *Config, pw string) error {
	if err := CheckPassword(pw); err != nil {
		return err
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(&guiAdmin{Username: "admin", Hash: string(h)}, "", "  ")
	if err := writeFile(c.guiAdminPath(), b, 0o600); err != nil {
		return err
	}
	return matchOwner(c.guiAdminPath(), c.StateDir)
}

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}
