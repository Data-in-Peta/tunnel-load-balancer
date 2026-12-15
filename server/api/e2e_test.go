// Organization: Data in Peta
// Author: Arpana Shrivastva

package server_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Data-in-Peta/tunnel-load-balancer/agent/api"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/lb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func addr(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }

func waitFor(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

type env struct {
	srv     *server.Server
	st      *store.Store
	cfg     *server.Config
	tcpPort int
	cancel  context.CancelFunc
	log     *slog.Logger
	dir     string
}

func startServer(t *testing.T, mods ...func(*server.Config)) *env {
	t.Helper()
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.PublicNames = []string{"127.0.0.1"}
	cfg.Tunnel.Listen = addr(freePort(t))
	cfg.Tunnel.PlainListen = addr(freePort(t))
	cfg.Tunnel.Heartbeat = 2 * time.Second
	cfg.Gateway.HTTPListen = addr(freePort(t))
	cfg.Gateway.HTTPSListen = addr(freePort(t))
	cfg.API.Listen = addr(freePort(t))
	for _, m := range mods {
		m(cfg)
	}
	lvl := slog.LevelWarn
	if os.Getenv("TLB_DEBUG") != "" {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	s, err := server.New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		if err := s.Run(ctx); err != nil {
			t.Errorf("server: %v", err)
		}
	}()
	waitFor(t, "tunnel and API listeners", 5*time.Second, func() bool {
		for _, a := range []string{cfg.Tunnel.Listen, cfg.API.Listen} {
			c, err := net.Dial("tcp", a)
			if err != nil {
				return false
			}
			c.Close()
		}
		return true
	})
	e := &env{srv: s, st: s.Store(), cfg: cfg, tcpPort: freePort(t), cancel: cancel, log: log, dir: cfg.DataDir}
	t.Cleanup(func() { cancel(); time.Sleep(100 * time.Millisecond); s.Close() })
	return e
}

func (e *env) client(t *testing.T, name string, modes ...string) (*store.Client, string) {
	t.Helper()
	c := &store.Client{Name: name, AllowedModes: modes}
	if err := e.st.CreateClient(c); err != nil {
		t.Fatal(err)
	}
	en, secret, err := e.st.CreateEnrollment(c.ID, "test", 10*time.Minute, 1)
	if err != nil {
		t.Fatal(err)
	}
	return c, server.FormatToken(en.ID, secret, e.srv.CA().Pin())
}

func (e *env) startAgent(t *testing.T, name, token, transport, mode string, svcs []agent.ServiceConfig) context.CancelFunc {
	t.Helper()
	dir := t.TempDir()
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: transport, DataMode: mode, StateDir: dir, Services: svcs}
	if _, err := e.enroll(cfg, token); err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := agent.New(cfg, dir+"/agent.yaml", e.log.With("agent", name))
	go a.Run(ctx)
	t.Cleanup(cancel)
	return cancel
}

func backend(t *testing.T, name string, healthy *atomic.Bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && !healthy.Load() {
			w.WriteHeader(503)
			return
		}
		fmt.Fprintf(w, "%s %s %s", name, r.URL.Path, r.Header.Get("X-Forwarded-For"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func echoServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String()
}

// enroll enrolls an agent config with the "default" server and gives each of
// its services the service token of the client's grant (if any).
func (e *env) enroll(cfg *agent.Config, tok string) (*proto.EnrollResponse, error) {
	return e.enrollServer(cfg, "", tok)
}

func (e *env) enrollServer(cfg *agent.Config, name, tok string) (*proto.EnrollResponse, error) {
	var resp *proto.EnrollResponse
	var err error
	if name == "" {
		resp, err = agent.Enroll(context.Background(), cfg, tok)
		name = "default"
	} else {
		resp, err = agent.EnrollServer(context.Background(), cfg, name, tok)
	}
	if err != nil {
		return resp, err
	}
	e.fillTokens(cfg, name, resp.ClientID)
	return resp, nil
}

// fillTokens sets the service tokens of existing grants into cfg.
func (e *env) fillTokens(cfg *agent.Config, server, clientID string) {
	for i := range cfg.Services {
		sv, err := e.st.GetService(cfg.Services[i].Name)
		if err != nil {
			continue
		}
		if key, err := e.st.GrantKey(sv.ID, clientID); err == nil && key != "" {
			if cfg.Services[i].Tokens == nil {
				cfg.Services[i].Tokens = map[string]string{}
			}
			cfg.Services[i].Tokens[server] = proto.FormatServiceToken(sv.Name, key)
		}
	}
}

// pt is the port of a host:port.
func pt(a string) int {
	_, p, _ := net.SplitHostPort(a)
	n, _ := strconv.Atoi(p)
	return n
}

func get(t *testing.T, gw, host, path string) (string, int) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+gw+path, nil)
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err.Error(), 0
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), resp.StatusCode
}

func TestEndToEnd(t *testing.T) {
	e := startServer(t)

	// Two clients serving one HTTP service, plus a raw TCP service.
	ca, tokA := e.client(t, "branch-a", "encrypt")
	cb, tokB := e.client(t, "branch-b", "encrypt", "none")
	web := store.DefaultService("web")
	web.Algorithm = "round-robin"
	web.Protocol, web.HealthType, web.HealthPath = "http", "http", "/healthz"
	web.HealthIntervalMS, web.HealthTimeoutMS, web.HealthRise, web.HealthFall = 500, 400, 1, 1
	if err := e.st.CreateService(web); err != nil {
		t.Fatal(err)
	}
	echo := store.DefaultService("echo")
	echo.HealthIntervalMS, echo.HealthRise = 500, 1
	if err := e.st.CreateService(echo); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*store.Client{ca, cb} {
		if err := e.st.PutGrant(&store.Grant{ServiceID: web.ID, ClientID: c.ID, Weight: 1, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	e.st.PutGrant(&store.Grant{ServiceID: echo.ID, ClientID: cb.ID, Weight: 1, Enabled: true})
	e.st.CreateRoute(&store.Route{ServiceID: web.ID, Listener: "http", Port: pt(e.cfg.Gateway.HTTPListen), Enabled: true})
	e.st.CreateRoute(&store.Route{ServiceID: web.ID, Listener: "https", Port: pt(e.cfg.Gateway.HTTPSListen), Enabled: true, TLSMode: "terminate"})
	e.st.CreateRoute(&store.Route{ServiceID: echo.ID, Listener: "tcp", Port: e.tcpPort, Enabled: true})
	if err := e.srv.Reload(); err != nil {
		t.Fatal(err)
	}

	var healthyA, healthyB atomic.Bool
	healthyA.Store(true)
	healthyB.Store(true)
	ba, bb := backend(t, "A", &healthyA), backend(t, "B", &healthyB)
	echoAddr := echoServer(t)

	// Agent A: QUIC, encrypted. Agent B: TLS/TCP with the unencrypted data mode.
	e.startAgent(t, "a", tokA, "quic", "encrypt", []agent.ServiceConfig{{Name: "web", Target: strings.TrimPrefix(ba.URL, "http://")}})
	stopB := e.startAgent(t, "b", tokB, "tls", "none", []agent.ServiceConfig{
		{Name: "web", Target: strings.TrimPrefix(bb.URL, "http://")},
		{Name: "echo", Target: echoAddr},
		{Name: "not-granted", Target: echoAddr},
	})

	gw := e.cfg.Gateway.HTTPListen
	waitFor(t, "both web instances healthy", 15*time.Second, func() bool {
		seen := map[string]bool{}
		for i := 0; i < 10; i++ {
			body, code := get(t, gw, "app.test", "/")
			if code == 200 {
				seen[body[:1]] = true
			}
		}
		return seen["A"] && seen["B"]
	})

	// Round robin: even split.
	counts := map[string]int{}
	for i := 0; i < 40; i++ {
		body, code := get(t, gw, "app.test", "/x")
		if code != 200 {
			t.Fatalf("request %d: %d %s", i, code, body)
		}
		counts[body[:1]]++
	}
	if counts["A"] != 20 || counts["B"] != 20 {
		t.Fatalf("round robin split %v, want 20/20", counts)
	}

	// Paths pass unchanged; X-Forwarded-For is set.
	body, code := get(t, gw, "app.test", "/tlb_api/v1/items")
	if code != 200 || !strings.Contains(body, " /tlb_api/v1/items ") || !strings.Contains(body, "127.0.0.1") {
		t.Fatalf("path: %d %q", code, body)
	}

	// HTTPS termination with the fallback certificate signed by the CA.
	pool := x509.NewCertPool()
	pool.AddCert(e.srv.CA().Cert)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "secure.test"}}}
	hreq, _ := http.NewRequest("GET", "https://"+e.cfg.Gateway.HTTPSListen+"/", nil)
	hreq.Host = "secure.test"
	resp, err := hc.Do(hreq)
	if err != nil {
		t.Fatalf("https: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || (b[0] != 'A' && b[0] != 'B') {
		t.Fatalf("https: %d %q", resp.StatusCode, b)
	}

	// Raw TCP through the plain-data client.
	c, err := net.Dial("tcp", addr(e.tcpPort))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "hello tunnel\n")
	line, err := bufio.NewReader(c).ReadString('\n')
	c.Close()
	if err != nil || line != "hello tunnel\n" {
		t.Fatalf("tcp echo: %q %v", line, err)
	}

	// Management API: the un-granted service was rejected, so exactly three
	// instances exist (web on A and B, echo on B).
	insts := apiGet(t, e, "/tlb_api/v1/instances")
	if n := strings.Count(insts, `"service": `); n != 3 || strings.Contains(insts, "not-granted") {
		t.Fatalf("instances: %d\n%s", n, insts)
	}
	// The audit trail is written in batches: wait for it.
	waitFor(t, "audit events (service.register, client.enroll)", 10*time.Second, func() bool {
		a := apiGet(t, e, "/tlb_api/v1/audit?since=1h")
		return strings.Contains(a, "service.register") && strings.Contains(a, "client.enroll")
	})

	// Health: A's application fails -> all traffic to B, no errors.
	healthyA.Store(false)
	time.Sleep(1500 * time.Millisecond)
	for i := 0; i < 20; i++ {
		body, code := get(t, gw, "app.test", "/")
		if code != 200 || body[0] != 'B' {
			t.Fatalf("after A unhealthy: %d %q", code, body)
		}
	}
	healthyA.Store(true)
	waitFor(t, "A healthy again", 10*time.Second, func() bool {
		for i := 0; i < 6; i++ {
			if body, _ := get(t, gw, "app.test", "/"); strings.HasPrefix(body, "A") {
				return true
			}
		}
		return false
	})

	// Weighted round robin 3:1.
	web.Algorithm = "weighted-round-robin"
	e.st.UpdateService(web)
	e.st.PutGrant(&store.Grant{ServiceID: web.ID, ClientID: ca.ID, Weight: 3, Enabled: true})
	e.srv.Reload()
	counts = map[string]int{}
	for i := 0; i < 40; i++ {
		body, _ := get(t, gw, "app.test", "/")
		counts[body[:1]]++
	}
	if counts["A"] != 30 || counts["B"] != 10 {
		t.Fatalf("weighted split %v, want 30/10", counts)
	}

	// Drain client A: no new requests to A.
	full, _ := e.st.GetClient(ca.ID)
	full.Draining = true
	e.st.UpdateClientPolicy(full)
	e.srv.Reload()
	for i := 0; i < 10; i++ {
		if body, _ := get(t, gw, "app.test", "/"); body[0] != 'B' {
			t.Fatalf("drained A still got traffic")
		}
	}
	full.Draining = false
	e.st.UpdateClientPolicy(full)
	e.srv.Reload()

	// Disconnect agent B: only A serves, no failures.
	stopB()
	time.Sleep(500 * time.Millisecond)
	for i := 0; i < 10; i++ {
		body, code := get(t, gw, "app.test", "/")
		if code != 200 || body[0] != 'A' {
			t.Fatalf("after B disconnect: %d %q", code, body)
		}
	}

	// Revoke A: its tunnel is closed and the service has no backends.
	fullA, _ := e.st.GetClient(ca.ID)
	e.st.RevokeSerials(fullA)
	e.st.SetClientStatus(ca.ID, "revoked")
	e.srv.Reload()
	waitFor(t, "503 after revocation", 5*time.Second, func() bool {
		_, code := get(t, gw, "app.test", "/")
		return code == 503
	})
}

func TestEnrollmentTokenSingleUse(t *testing.T) {
	e := startServer(t)
	_, tok := e.client(t, "once", "encrypt")
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, StateDir: t.TempDir()}
	if _, err := e.enroll(cfg, tok); err != nil {
		t.Fatal(err)
	}
	cfg2 := &agent.Config{Server: e.cfg.Tunnel.Listen, StateDir: t.TempDir()}
	if _, err := agent.Enroll(context.Background(), cfg2, tok); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("second use: %v", err)
	}
	// A token pinned to another CA is refused by the agent before sending anything.
	parts := strings.Split(tok, ".")
	parts[3] = strings.Repeat("0", 64)
	cfg3 := &agent.Config{Server: e.cfg.Tunnel.Listen, StateDir: t.TempDir()}
	if _, err := agent.Enroll(context.Background(), cfg3, strings.Join(parts, ".")); err == nil {
		t.Fatal("wrong CA pin accepted")
	}
}

func TestModeNotAllowed(t *testing.T) {
	e := startServer(t)
	_, tok := e.client(t, "enc-only", "encrypt")
	svc := store.DefaultService("x")
	e.st.CreateService(svc)
	e.srv.Reload()
	dir := t.TempDir()
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", DataMode: "none", StateDir: dir}
	if _, err := e.enroll(cfg, tok); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.New(cfg, dir+"/a.yaml", e.log).Run(ctx)
	// tunnel-only asked, encrypt-only client: the tunnel stays up encrypted,
	// and the agent says its unencrypted services stay unavailable
	waitFor(t, "connected encrypted, plain refused", 10*time.Second, func() bool {
		b, err := os.ReadFile(cfg.StatusPath())
		return err == nil && strings.Contains(string(b), `"state": "connected"`) && strings.Contains(string(b), `"data_mode": "encrypt"`) &&
			strings.Contains(string(b), "does not allow unencrypted")
	})
}

// apiGet calls the management API as a freshly created admin.
func apiGet(t *testing.T, e *env, path string) string {
	t.Helper()
	u, err := e.st.GetUser("tester")
	if err != nil {
		h, _ := server.HashPassword("Tester-password1")
		u = &store.User{Username: "tester", PwHash: h, Role: "admin"}
		if err := e.st.CreateUser(u); err != nil {
			t.Fatal(err)
		}
	}
	_, tok, err := e.st.CreateToken(u.ID, "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(e.srv.CA().Cert)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}}
	req, _ := http.NewRequest("GET", "https://"+e.cfg.API.Listen+path, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d %s", path, resp.StatusCode, b)
	}
	return string(b)
}

// UDP blocked (no QUIC listener): an "auto" agent falls back to TLS/TCP.
// TLS passthrough: the backend's own certificate reaches the client.
func TestFallbackAndPassthrough(t *testing.T) {
	e := startServer(t, func(c *server.Config) { c.Tunnel.DisableQUIC = true })
	c, tok := e.client(t, "nat-host", "encrypt")
	svc := store.DefaultService("secure")
	svc.HealthIntervalMS, svc.HealthRise = 500, 1
	e.st.CreateService(svc)
	e.st.PutGrant(&store.Grant{ServiceID: svc.ID, ClientID: c.ID, Weight: 1, Enabled: true})
	e.st.CreateRoute(&store.Route{ServiceID: svc.ID, Listener: "tcp", Protocol: "tls", Port: pt(e.cfg.Gateway.HTTPSListen), Enabled: true})
	e.srv.Reload()

	be := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "backend-tls") }))
	t.Cleanup(be.Close)
	dir := t.TempDir()
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "auto", StateDir: dir,
		Services: []agent.ServiceConfig{{Name: "secure", Target: strings.TrimPrefix(be.URL, "https://")}}}
	if _, err := e.enroll(cfg, tok); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.New(cfg, dir+"/a.yaml", e.log).Run(ctx)

	waitFor(t, "agent connected over tls", 20*time.Second, func() bool {
		b, err := os.ReadFile(cfg.StatusPath())
		return err == nil && strings.Contains(string(b), `"transport": "tls"`) && strings.Contains(string(b), `"connected"`)
	})
	var got string
	waitFor(t, "passthrough response", 10*time.Second, func() bool {
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "pass.test", InsecureSkipVerify: true}}}
		req, _ := http.NewRequest("GET", "https://"+e.cfg.Gateway.HTTPSListen+"/", nil)
		req.Host = "pass.test"
		resp, err := hc.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		got = string(b)
		// The certificate must be the backend's (httptest), not the gateway's CA.
		return got == "backend-tls" && resp.TLS.PeerCertificates[0].Issuer.CommonName != e.srv.CA().Cert.Subject.CommonName
	})
}

// The agent's local API: hot-add a service (registered without reconnect),
// pause/resume the tunnel, read logs.
func TestAgentLocalAPI(t *testing.T) {
	e := startServer(t)
	c, tok := e.client(t, "local-api", "encrypt")
	svc := store.DefaultService("hot")
	svc.HealthIntervalMS, svc.HealthRise = 500, 1
	e.st.CreateService(svc)
	e.st.PutGrant(&store.Grant{ServiceID: svc.ID, ClientID: c.ID, Weight: 1, Enabled: true})
	e.st.CreateRoute(&store.Route{ServiceID: svc.ID, Listener: "tcp", Port: e.tcpPort, Enabled: true})
	e.srv.Reload()
	echoAddr := echoServer(t)

	dir := t.TempDir()
	cfgPath := dir + "/agent.yaml"
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", StateDir: dir}
	if _, err := e.enroll(cfg, tok); err != nil {
		t.Fatal(err)
	}
	cfg.Save(cfgPath)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := agent.New(cfg, cfgPath, e.log)
	go a.ServeLocalAPI(ctx)
	go a.Run(ctx)
	hc := agent.LocalClient(cfg.LocalAPIPath())
	call := func(method, path, body string) string {
		req, _ := http.NewRequest(method, "http://agent"+path, strings.NewReader(body))
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
		}
		return string(b)
	}
	waitFor(t, "connected", 10*time.Second, func() bool {
		resp, err := hc.Get("http://agent/tlb_api/v1/status")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return strings.Contains(string(b), `"connected"`)
	})
	sess := a.Snapshot().SessionID

	key, _ := e.st.GrantKey(svc.ID, c.ID)
	call("POST", "/tlb_api/v1/services", fmt.Sprintf(`{"name":"hot","target":%q,"tokens":{"default":%q}}`, echoAddr, proto.FormatServiceToken("hot", key)))
	if out := call("GET", "/tlb_api/v1/services", ""); strings.Contains(out, key) || !strings.Contains(out, `"tokens_set":["default"]`) {
		t.Fatalf("service tokens must be write-only: %s", out)
	}
	waitFor(t, "hot service reachable", 10*time.Second, func() bool {
		conn, err := net.Dial("tcp", addr(e.tcpPort))
		if err != nil {
			return false
		}
		defer conn.Close()
		fmt.Fprintf(conn, "ping\n")
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		l, _ := bufio.NewReader(conn).ReadString('\n')
		return l == "ping\n"
	})
	if a.Snapshot().SessionID != sess {
		t.Fatal("hot add caused a reconnect")
	}
	// Disable: unregistered (no instance on the server), kept in the config;
	// enable: registered again.
	instances := func() string { return apiGet(t, e, "/tlb_api/v1/instances") }
	call("POST", "/tlb_api/v1/services/hot/disable", "")
	waitFor(t, "instance gone after disable", 10*time.Second, func() bool { return !strings.Contains(instances(), `"service": "hot"`) })
	if out := call("GET", "/tlb_api/v1/services", ""); !strings.Contains(out, `"disabled":true`) {
		t.Fatalf("disabled not shown: %s", out)
	}
	call("POST", "/tlb_api/v1/services/hot/enable", "")
	waitFor(t, "instance back after enable", 10*time.Second, func() bool { return strings.Contains(instances(), `"service": "hot"`) })
	saved, _ := agent.LoadConfig(cfgPath)
	if len(saved.Services) != 1 || saved.Services[0].Name != "hot" {
		t.Fatalf("config not saved: %+v", saved.Services)
	}

	call("POST", "/tlb_api/v1/disconnect", "")
	waitFor(t, "paused", 5*time.Second, func() bool { return strings.Contains(call("GET", "/tlb_api/v1/status", ""), `"paused"`) })
	call("POST", "/tlb_api/v1/connect", "")
	waitFor(t, "reconnected", 10*time.Second, func() bool { return strings.Contains(call("GET", "/tlb_api/v1/status", ""), `"connected"`) })
	if !strings.Contains(call("GET", "/tlb_api/v1/logs?tail=50", ""), "tunnel paused") {
		t.Fatal("logs missing pause event")
	}
	call("DELETE", "/tlb_api/v1/services/hot", "")
	waitFor(t, "instance removed", 5*time.Second, func() bool {
		return !strings.Contains(apiGet(t, e, "/tlb_api/v1/instances"), `"service": "hot"`)
	})
}

// Browser sessions: HttpOnly cookie, CSRF required for changes, GUI served.
func TestGUISessionCSRF(t *testing.T) {
	e := startServer(t)
	h, _ := server.HashPassword("Gui-password-1")
	e.st.CreateUser(&store.User{Username: "gui", PwHash: h, Role: "admin"})
	pool := x509.NewCertPool()
	pool.AddCert(e.srv.CA().Cert)
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	base := "https://" + e.cfg.API.Listen
	do := func(method, path, body, csrf string) (int, string) {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, body := do("POST", "/tlb_api/v1/auth/login", `{"username":"gui","password":"Gui-password-1","cookie":true}`, "")
	if code != 200 || strings.Contains(body, `"token"`) || !strings.Contains(body, `"csrf"`) {
		t.Fatalf("cookie login: %d %s", code, body)
	}
	var lr struct{ CSRF string }
	json.Unmarshal([]byte(body), &lr)
	if code, _ := do("GET", "/tlb_api/v1/clients", "", ""); code != 200 {
		t.Fatalf("GET with cookie: %d", code)
	}
	if code, body := do("GET", "/tlb_api/v1/ip-rules", "", ""); code != 200 || strings.TrimSpace(body) != "[]" {
		t.Fatalf("empty list: %d %q", code, body)
	}
	if code, _ := do("POST", "/tlb_api/v1/clients", `{"name":"x1"}`, ""); code != 403 {
		t.Fatalf("POST without CSRF: %d, want 403", code)
	}
	if code, _ := do("POST", "/tlb_api/v1/clients", `{"name":"x1"}`, "wrong"); code != 403 {
		t.Fatalf("POST with bad CSRF: %d, want 403", code)
	}
	if code, b := do("POST", "/tlb_api/v1/clients", `{"name":"x1"}`, lr.CSRF); code != 200 {
		t.Fatalf("POST with CSRF: %d %s", code, b)
	}
	if code, b := do("GET", "/tlb_api/v1/auth/me", "", ""); code != 200 || !strings.Contains(b, lr.CSRF) {
		t.Fatalf("me: %d %s", code, b)
	}
	// The GUI (or the not-built notice) is served with a strict CSP; deep links get index.html.
	req, _ := http.NewRequest("GET", base+"/services/abc", nil)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("CSP missing: %v", resp.Header)
	}
	do("POST", "/tlb_api/v1/auth/logout", "", lr.CSRF)
	if code, _ := do("GET", "/tlb_api/v1/clients", "", ""); code != 401 {
		t.Fatalf("after logout: %d", code)
	}
}

// startClickHouse runs a throwaway ClickHouse server; the test is skipped
// when the clickhouse binary is not installed.
func startClickHouse(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("clickhouse")
	if err != nil {
		t.Skip("clickhouse not installed")
	}
	dir := t.TempDir()
	port, tcp := freePort(t), freePort(t)
	cfg := fmt.Sprintf(`<clickhouse><logger><level>error</level><console>1</console></logger>
<http_port>%d</http_port><tcp_port>%d</tcp_port><listen_host>127.0.0.1</listen_host>
<path>%s/data/</path><tmp_path>%s/tmp/</tmp_path><user_files_path>%s/uf/</user_files_path>
<mark_cache_size>134217728</mark_cache_size>
<users><tunnellb><password>test-pass</password><networks><ip>127.0.0.1</ip></networks><profile>default</profile><quota>default</quota><access_management>1</access_management></tunnellb></users>
<profiles><default/></profiles><quotas><default/></quotas></clickhouse>`, port, tcp, dir, dir, dir)
	os.WriteFile(dir+"/config.xml", []byte(cfg), 0o600)
	cmd := exec.Command(bin, "server", "--config-file="+dir+"/config.xml")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	url := fmt.Sprintf("http://127.0.0.1:%d", port)
	waitFor(t, "clickhouse", 30*time.Second, func() bool {
		r, err := http.Get(url + "/ping")
		if r != nil {
			r.Body.Close()
		}
		return err == nil && r.StatusCode == 200
	})
	return url
}

// Transactions (success and failure), the audit trail, server health and
// instance health all land in the ClickHouse LOG-DB.
func TestLogDB(t *testing.T) {
	chURL := startClickHouse(t)
	pwFile := t.TempDir() + "/pw"
	os.WriteFile(pwFile, []byte("test-pass\n"), 0o600)
	e := startServer(t, func(c *server.Config) {
		c.LogDB.URL, c.LogDB.PasswordFile, c.LogDB.Database = chURL, pwFile, "tlb_test"
		c.HealthSample = time.Second
	})
	exerciseLogs(t, e, "clickhouse")
}

// CSV log mode: the same scenario with one CSV file per partition per table.
func TestLogCSV(t *testing.T) {
	dir := t.TempDir()
	e := startServer(t, func(c *server.Config) {
		c.LogDB.Mode, c.LogDB.Dir = "csv", dir
		c.HealthSample = time.Second
	})
	exerciseLogs(t, e, "csv")
	day := time.Now().UTC().Format("20060102")
	month := time.Now().UTC().Format("200601")
	for _, f := range []string{"tlb_transactions/tlb_transactions-" + day + ".csv", "tlb_audit/tlb_audit-" + month + ".csv",
		"tlb_health/tlb_health-" + month + ".csv", "tlb_instance_health/tlb_instance_health-" + month + ".csv"} {
		b, err := os.ReadFile(dir + "/" + f)
		if err != nil || !strings.HasPrefix(string(b), "ts,node,") || strings.Count(string(b), "\n") < 2 {
			t.Fatalf("%s: %v (%d bytes)", f, err, len(b))
		}
	}
}

func exerciseLogs(t *testing.T, e *env, mode string) {
	c, tok := e.client(t, "logger", "encrypt")
	web := store.DefaultService("web")
	web.HealthIntervalMS, web.HealthRise, web.HealthFall = 500, 1, 1
	e.st.CreateService(web)
	e.st.PutGrant(&store.Grant{ServiceID: web.ID, ClientID: c.ID, Weight: 1, Enabled: true})
	e.st.CreateRoute(&store.Route{ServiceID: web.ID, Listener: "http", Port: pt(e.cfg.Gateway.HTTPListen), Enabled: true})
	e.st.CreateRoute(&store.Route{ServiceID: web.ID, Listener: "tcp", Port: e.tcpPort, Enabled: true})
	e.srv.Reload()
	var ok atomic.Bool
	ok.Store(true)
	be := backend(t, "A", &ok)
	stop := e.startAgent(t, "a", tok, "tls", "encrypt", []agent.ServiceConfig{{Name: "web", Target: strings.TrimPrefix(be.URL, "http://")}})
	gw := e.cfg.Gateway.HTTPListen
	waitFor(t, "web up", 10*time.Second, func() bool { _, code := get(t, gw, "log.test", "/"); return code == 200 })
	for i := 0; i < 5; i++ {
		get(t, gw, "log.test", "/page")
	}
	conn, _ := net.Dial("tcp", addr(e.tcpPort))
	conn.Close() // a tcp transaction
	stop()
	waitFor(t, "503 after agent stop", 10*time.Second, func() bool { _, code := get(t, gw, "log.test", "/"); return code == 503 })

	waitFor(t, "transactions in clickhouse", 15*time.Second, func() bool {
		s := apiGet(t, e, "/tlb_api/v1/transactions/summary?range=15m")
		return strings.Contains(s, `"key": "ok"`) && strings.Contains(s, `"key": "no_backend"`)
	})
	txs := apiGet(t, e, "/tlb_api/v1/transactions?range=15m&service=web&result=ok")
	if n := strings.Count(txs, `"result": "ok"`); n < 6 || !strings.Contains(txs, `"backend": "logger"`) || !strings.Contains(txs, `"path": "/page"`) {
		t.Fatalf("ok transactions: %d\n%s", n, txs[:min(len(txs), 1500)])
	}
	failed := apiGet(t, e, "/tlb_api/v1/transactions?range=15m&result=failed")
	if strings.Contains(failed, `"result": "ok"`) || !strings.Contains(failed, `"no_backend"`) {
		t.Fatalf("failed filter: %s", failed)
	}
	waitFor(t, "audit in clickhouse", 10*time.Second, func() bool {
		a := apiGet(t, e, "/tlb_api/v1/audit?since=1h")
		return strings.Contains(a, "client.enroll") && strings.Contains(a, "tunnel.connect")
	})
	waitFor(t, "health samples", 10*time.Second, func() bool {
		h := apiGet(t, e, "/tlb_api/v1/health/history?range=15m")
		return strings.Count(h, `"cpu_pct"`) >= 2
	})
	waitFor(t, "instance health events", 10*time.Second, func() bool {
		return strings.Contains(apiGet(t, e, "/tlb_api/v1/health/instances?range=1h"), `"state": "healthy"`)
	})
	if hist := apiGet(t, e, "/tlb_api/v1/stats/history?range=1h"); !strings.Contains(hist, `"connections_total"`) {
		t.Fatalf("history: %s", hist)
	}
	if sys := apiGet(t, e, "/tlb_api/v1/system"); !strings.Contains(sys, `"healthy": true`) || !strings.Contains(sys, `"mode": "`+mode+`"`) {
		t.Fatalf("logdb status: %s", sys)
	}
}

// Encryption per service: one tunnel carries an encrypted and an
// unencrypted service; a client not allowed plain data gets only the
// unencrypted service rejected.
func TestPerServiceDataMode(t *testing.T) {
	e := startServer(t)
	mixed, tokM := e.client(t, "mixed", "encrypt", "none")
	strict, tokS := e.client(t, "strict", "encrypt")
	enc := store.DefaultService("enc-svc")
	plain := store.DefaultService("plain-svc")
	for _, v := range []*store.Service{enc, plain} {
		v.HealthIntervalMS, v.HealthRise = 500, 1
		e.st.CreateService(v)
		for _, c := range []*store.Client{mixed, strict} {
			e.st.PutGrant(&store.Grant{ServiceID: v.ID, ClientID: c.ID, Weight: 1, Enabled: true})
		}
	}
	encPort, plainPort := e.tcpPort, freePort(t)
	e.st.CreateRoute(&store.Route{ServiceID: enc.ID, Listener: "tcp", Port: encPort, Enabled: true})
	e.st.CreateRoute(&store.Route{ServiceID: plain.ID, Listener: "tcp", Port: plainPort, Enabled: true})
	e.srv.Reload()
	echo := echoServer(t)
	svcs := []agent.ServiceConfig{{Name: "enc-svc", Target: echo}, {Name: "plain-svc", Target: echo, DataMode: "none"}}
	e.startAgent(t, "mixed", tokM, "tls", "encrypt", svcs)

	ping := func(port int) bool {
		c, err := net.Dial("tcp", addr(port))
		if err != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		fmt.Fprintf(c, "hi\n")
		l, _ := bufio.NewReader(c).ReadString('\n')
		return l == "hi\n"
	}
	waitFor(t, "both services through one tunnel", 15*time.Second, func() bool { return ping(encPort) && ping(plainPort) })
	insts := apiGet(t, e, "/tlb_api/v1/instances")
	if !strings.Contains(insts, `"data_mode": "none"`) || !strings.Contains(insts, `"data_mode": "encrypt"`) {
		t.Fatalf("instance modes: %s", insts)
	}
	if tun := apiGet(t, e, "/tlb_api/v1/tunnels"); !strings.Contains(tun, `"plain_ready": true`) {
		t.Fatalf("plain channel not attached: %s", tun)
	}

	// The strict client: plain-svc is refused at registration, enc-svc works.
	dir := t.TempDir()
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", StateDir: dir, Services: svcs}
	if _, err := e.enroll(cfg, tokS); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.New(cfg, dir+"/a.yaml", e.log).Run(ctx)
	waitFor(t, "strict client registration result", 10*time.Second, func() bool {
		b, _ := os.ReadFile(cfg.StatusPath())
		return strings.Contains(string(b), "not allowed for this client") && strings.Contains(string(b), `"enc-svc": "accepted (encrypt)"`)
	})
}

// The agent GUI: loopback only, login token, session cookie, CSRF and
// Host-header checks.
func TestAgentGUI(t *testing.T) {
	e := startServer(t)
	_, tok := e.client(t, "gui-agent", "encrypt")
	dir := t.TempDir()
	guiAddr := addr(freePort(t))
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", StateDir: dir, GUI: guiAddr}
	if _, err := e.enroll(cfg, tok); err != nil {
		t.Fatal(err)
	}
	cfg.Save(dir + "/agent.yaml")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := agent.New(cfg, dir+"/agent.yaml", e.log)
	go a.ServeGUI(ctx)
	go a.Run(ctx)
	var loginTok string
	waitFor(t, "gui token", 5*time.Second, func() bool { loginTok, _ = agent.GUIToken(cfg); return loginTok != "" })
	if fi, _ := os.Stat(dir + "/gui.token"); fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode %v", fi.Mode().Perm())
	}
	jar, _ := cookiejar.New(nil)
	// The agent GUI is always HTTPS with its own certificate.
	hc := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	base := "https://" + guiAddr
	req := func(method, path, body, csrf, host string) (int, string) {
		r, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		if host != "" {
			r.Host = host
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		resp, err := hc.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := req("GET", "/tlb_api/v1/status", "", "", "evil.example:80"); code != 403 {
		t.Fatalf("foreign Host header: %d, want 403", code)
	}
	if code, _ := req("GET", "/tlb_api/v1/status", "", "", ""); code != 401 {
		t.Fatalf("no session: %d, want 401", code)
	}
	if code, _ := req("POST", "/gui/login", `{"token":"wrong"}`, "", ""); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	// Default account admin / 12345678: signs in, but must change the
	// password before anything else.
	code, body := req("POST", "/gui/login", `{"username":"admin","password":"12345678"}`, "", "")
	if code != 200 || !strings.Contains(body, `"must_change":true`) {
		t.Fatalf("default login: %d %s", code, body)
	}
	var dl struct{ CSRF string }
	json.Unmarshal([]byte(body), &dl)
	if code, _ := req("GET", "/tlb_api/v1/status", "", "", ""); code != 403 {
		t.Fatalf("API before password change: %d, want 403", code)
	}
	if code, b := req("POST", "/gui/password", `{"current_password":"12345678","new_password":"weak"}`, dl.CSRF, ""); code != 400 {
		t.Fatalf("weak password accepted: %d %s", code, b)
	}
	if code, b := req("POST", "/gui/password", `{"current_password":"12345678","new_password":"Agent-Pass-2026"}`, dl.CSRF, ""); code != 204 {
		t.Fatalf("change password: %d %s", code, b)
	}
	if code, _ := req("GET", "/tlb_api/v1/status", "", "", ""); code != 200 {
		t.Fatalf("API after change: %d", code)
	}
	if code, _ := req("POST", "/gui/login", `{"username":"admin","password":"12345678"}`, "", ""); code != 401 {
		t.Fatalf("old default still works: %d", code)
	}
	code, body = req("POST", "/gui/login", `{"token":"`+loginTok+`"}`, "", "")
	if code != 200 {
		t.Fatalf("login: %d %s", code, body)
	}
	var lr struct{ CSRF string }
	json.Unmarshal([]byte(body), &lr)
	if code, b := req("GET", "/tlb_api/v1/status", "", "", ""); code != 200 || !strings.Contains(b, `"state"`) {
		t.Fatalf("status: %d %s", code, b)
	}
	if code, _ := req("PUT", "/tlb_api/v1/settings", `{"transport":"auto"}`, "", ""); code != 403 {
		t.Fatalf("change without CSRF: %d, want 403", code)
	}
	if code, b := req("POST", "/tlb_api/v1/services", `{"name":"web","target":"127.0.0.1:9","data_mode":"none"}`, lr.CSRF, ""); code != 200 {
		t.Fatalf("add service: %d %s", code, b)
	}
	if code, b := req("GET", "/tlb_api/v1/services", "", "", ""); code != 200 || !strings.Contains(b, `"data_mode":"none"`) {
		t.Fatalf("services: %d %s", code, b)
	}
	saved, _ := agent.LoadConfig(dir + "/agent.yaml")
	if len(saved.Services) != 1 || saved.Services[0].DataMode != "none" {
		t.Fatalf("not saved: %+v", saved.Services)
	}
}

// nameServer answers every TCP connection with its name.
func nameServer(t *testing.T, name string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "%s\n", name)
			c.Close()
		}
	}()
	return l.Addr().String()
}

// The server port decides the service; within it the backend is
// hash(source IP:port, destination IP:port) % active tunnels, and a tunnel going down
// shrinks the set at once.
func TestIPPortModulo(t *testing.T) {
	e := startServer(t)
	svc := store.DefaultService("cat-a") // default algorithm: ip-port-modulo
	svc.HealthIntervalMS, svc.HealthRise = 500, 1
	e.st.CreateService(svc)
	e.st.CreateRoute(&store.Route{ServiceID: svc.ID, Listener: "tcp", Port: e.tcpPort, Enabled: true})
	names := []string{"t0", "t1", "t2"}
	stops := map[string]context.CancelFunc{}
	ids := map[string]string{}
	for _, n := range names {
		c, tok := e.client(t, n, "encrypt")
		ids[n] = c.ID
		e.st.PutGrant(&store.Grant{ServiceID: svc.ID, ClientID: c.ID, Weight: 1, Enabled: true})
		e.srv.Reload()
		stops[n] = e.startAgent(t, n, tok, "tls", "encrypt", []agent.ServiceConfig{{Name: "cat-a", Target: nameServer(t, n)}})
	}
	// connect from a fixed client port and read which tunnel answered
	from := func(port int) string {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}}
		c, err := d.Dial("tcp", addr(e.tcpPort))
		if err != nil {
			return "dial: " + err.Error()
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		l, _ := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSpace(l)
	}
	expected := func(port int, up []string) string {
		// eligible instances are ordered by instance ID (client ID/service ID)
		sorted := append([]string(nil), up...)
		sort.Slice(sorted, func(i, j int) bool { return ids[sorted[i]] < ids[sorted[j]] })
		v, _ := lb.IPPortHash(lb.FlowKey(fmt.Sprintf("127.0.0.1:%d", port), addr(e.tcpPort)))
		return sorted[v%uint64(len(sorted))]
	}
	waitFor(t, "three tunnels healthy", 15*time.Second, func() bool {
		return strings.Count(apiGet(t, e, "/tlb_api/v1/instances"), `"eligible": true`) == 3
	})
	// check runs 12 connections from free source ports starting at base.
	check := func(base int, up []string) {
		t.Helper()
		done := 0
		for p := base; done < 12 && p < base+200; p++ {
			got := from(p)
			if strings.Contains(got, "address already in use") {
				continue // that source port is busy on this host; try the next
			}
			if want := expected(p, up); got != want {
				t.Fatalf("port %d with %v up: got %s, want %s", p, up, got, want)
			}
			done++
		}
		if done < 12 {
			t.Fatalf("only %d source ports were free", done)
		}
	}
	base := 40000 + int(time.Now().UnixNano()%5000)
	check(base, names)
	// t1 goes down: N becomes 2 and the mapping follows.
	stops["t1"]()
	waitFor(t, "t1 out of the set", 10*time.Second, func() bool {
		return strings.Count(apiGet(t, e, "/tlb_api/v1/instances"), `"eligible": true`) == 2
	})
	check(base+300, []string{"t0", "t2"})
}

// Brute force, default password, request floods and connection floods on
// the management API.
func TestAPIHardening(t *testing.T) {
	e := startServer(t, func(c *server.Config) {
		c.API.RatePerIP, c.API.BurstPerIP, c.API.MaxConnsPerIP = 5, 10, 8
	})
	h, _ := bcryptHash(server.DefaultAdminPassword)
	e.st.CreateUser(&store.User{Username: "admin", PwHash: h, Role: "admin", MustChange: true})
	base := "https://" + e.cfg.API.Listen
	pool := x509.NewCertPool()
	pool.AddCert(e.srv.CA().Cert)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}
	hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	post := func(path, body, bearer string) (int, string) {
		req, _ := http.NewRequest("POST", base+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	getWith := func(path, bearer string) int {
		req, _ := http.NewRequest("GET", base+path, nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := hc.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// Default password: login works, everything except the password change is refused.
	code, body := post("/tlb_api/v1/auth/login", `{"username":"admin","password":"12345678"}`, "")
	if code != 200 || !strings.Contains(body, `"must_change": true`) {
		t.Fatalf("default login: %d %s", code, body)
	}
	var lr struct{ Token string }
	json.Unmarshal([]byte(body), &lr)
	if c := getWith("/tlb_api/v1/clients", lr.Token); c != 403 {
		t.Fatalf("API before password change: %d, want 403", c)
	}
	if c, b := post("/tlb_api/v1/auth/password", `{"current_password":"12345678","new_password":"password12"}`, lr.Token); c != 400 {
		t.Fatalf("weak password accepted: %d %s", c, b)
	}
	if c, b := post("/tlb_api/v1/auth/password", `{"current_password":"12345678","new_password":"Strong-Pass-2026"}`, lr.Token); c != 204 {
		t.Fatalf("password change: %d %s", c, b)
	}
	if c := getWith("/tlb_api/v1/clients", lr.Token); c != 200 {
		t.Fatalf("API after change: %d", c)
	}
	time.Sleep(2 * time.Second) // refill the request bucket

	// Brute force: after 5 failures the account and the address are locked out,
	// even for the right password.
	for i := 0; i < 5; i++ {
		post("/tlb_api/v1/auth/login", `{"username":"admin","password":"guess`+fmt.Sprint(i)+`"}`, "")
		time.Sleep(250 * time.Millisecond)
	}
	if c, b := post("/tlb_api/v1/auth/login", `{"username":"admin","password":"Strong-Pass-2026"}`, ""); c != 429 || !strings.Contains(b, "try again") {
		t.Fatalf("after 5 failures: %d %s, want 429", c, b)
	}

	// Request flood from one address: beyond the burst, 429.
	got429 := 0
	for i := 0; i < 40; i++ {
		if getWith("/tlb_api/v1/status", lr.Token) == 429 {
			got429++
		}
	}
	if got429 == 0 {
		t.Fatal("request flood never limited")
	}

	// Connection flood: idle connections beyond the per-IP cap are closed.
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < 8; i++ {
		c, err := net.Dial("tcp", e.cfg.API.Listen)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	time.Sleep(200 * time.Millisecond)
	extra, err := net.Dial("tcp", e.cfg.API.Listen)
	if err == nil {
		extra.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rerr := extra.Read(make([]byte, 1))
		extra.Close()
		if rerr == nil || strings.Contains(rerr.Error(), "timeout") {
			t.Fatalf("connection beyond the per-IP cap was kept open: %v", rerr)
		}
	}
	if m := apiMetric(t, e, "tunnellb_api_rejected_total"); m == "" || m == "0" {
		t.Fatalf("rejections not counted: %q", m)
	}
}

func bcryptHash(pw string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 4)
	return string(h), err
}

// apiMetric reads one metric value straight from the server (no API call,
// so the rate limiter does not interfere).
func apiMetric(t *testing.T, e *env, name string) string {
	var b strings.Builder
	e.srv.WriteMetrics(&b)
	for _, l := range strings.Split(b.String(), "\n") {
		if v, ok := strings.CutPrefix(l, name+" "); ok {
			return v
		}
	}
	return ""
}

// Listener settings from the GUI: change, restart one group, roll back on a
// port in use, move the API itself, persist across restarts. Also: lists
// nested in API objects are [] (not null).
func TestListenerSettings(t *testing.T) {
	dir := t.TempDir()
	e := startServer(t, func(c *server.Config) { c.DataDir = dir })
	h, _ := server.HashPassword("Settings-Pass-1")
	e.st.CreateUser(&store.User{Username: "root1", PwHash: h, Role: "admin"})
	_, tok, _ := e.st.CreateToken(func() string { u, _ := e.st.GetUser("root1"); return u.ID }(), "t", time.Hour)
	pool := x509.NewCertPool()
	pool.AddCert(e.srv.CA().Cert)
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}}
	call := func(base, method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, "https://"+base+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	api := e.srv.CurrentListeners().APIListen
	l := e.srv.CurrentListeners()

	// A service without grants: "grants" is [] (the GUI used to crash on null).
	svc := store.DefaultService("lonely")
	e.st.CreateService(svc)
	e.srv.Reload()
	if code, b := call(api, "GET", "/tlb_api/v1/services/"+svc.ID, ""); code != 200 || !strings.Contains(b, `"grants": []`) {
		t.Fatalf("grants not []: %d %s", code, b)
	}

	// Move the plain data port and restart only the tunnel listeners.
	dial := func(a string) bool {
		c, err := net.DialTimeout("tcp", a, time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	}
	oldPlain, newPlain := l.PlainListen, addr(freePort(t))
	body := fmt.Sprintf(`{"tunnel_listen":%q,"plain_listen":%q,"api_listen":%q}`, l.TunnelListen, newPlain, l.APIListen)
	if code, b := call(api, "PUT", "/tlb_api/v1/settings/listeners", body); code != 200 || !strings.Contains(b, `"restart_needed": true`) {
		t.Fatalf("save: %d %s", code, b)
	}
	if code, b := call(api, "POST", "/tlb_api/v1/system/restart/tunnel", ""); code != 200 {
		t.Fatalf("restart tunnel: %d %s", code, b)
	}
	if !dial(newPlain) {
		t.Fatal("new plain port not listening")
	}
	if dial(oldPlain) {
		t.Fatal("old plain port still open")
	}

	// A port that is already in use: the restart is refused and the tunnel
	// listeners keep running on their previous addresses.
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	body2 := strings.Replace(body, newPlain, busy.Addr().String(), 1)
	call(api, "PUT", "/tlb_api/v1/settings/listeners", body2)
	if code, b := call(api, "POST", "/tlb_api/v1/system/restart/tunnel", ""); code != 409 || !strings.Contains(b, "previous address") {
		t.Fatalf("busy port: %d %s", code, b)
	}
	if !dial(newPlain) {
		t.Fatal("tunnel not back on the previous plain port")
	}
	call(api, "PUT", "/tlb_api/v1/settings/listeners", body)

	// Bad input is rejected.
	if code, _ := call(api, "PUT", "/tlb_api/v1/settings/listeners", strings.Replace(body, newPlain, "nonsense", 1)); code != 400 {
		t.Fatalf("invalid address accepted: %d", code)
	}

	// Move the API itself.
	newAPI := addr(freePort(t))
	body3 := strings.Replace(body, l.APIListen, newAPI, 1)
	if code, b := call(api, "PUT", "/tlb_api/v1/settings/listeners", body3); code != 200 {
		t.Fatalf("save api: %d %s", code, b)
	}
	if code, b := call(api, "POST", "/tlb_api/v1/system/restart/api", ""); code != 200 {
		t.Fatalf("restart api: %d %s", code, b)
	}
	waitFor(t, "API on its new port", 10*time.Second, func() bool {
		code, _ := call(newAPI, "GET", "/tlb_api/v1/settings/listeners", "")
		return code == 200
	})
	code, b := call(newAPI, "GET", "/tlb_api/v1/settings/listeners", "")
	if code != 200 || !strings.Contains(b, `"overridden": true`) || strings.Contains(b, `"restart_needed": true`) {
		t.Fatalf("after api move: %d %s", code, b)
	}
	if c, err := net.DialTimeout("tcp", api, time.Second); err == nil {
		c.Close()
		t.Fatal("old API port still open")
	}

	// Saved values survive a restart of the server process.
	e.cancel()
	time.Sleep(300 * time.Millisecond)
	e.srv.Close()
	cfg2 := server.DefaultConfig()
	cfg2.DataDir, cfg2.PublicNames = dir, []string{"127.0.0.1"}
	cfg2.Tunnel.Listen, cfg2.Tunnel.PlainListen = l.TunnelListen, oldPlain
	cfg2.API.Listen = api // the file still says the old ports
	s2, err := server.New(cfg2, e.log)
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer func() { cancel2(); time.Sleep(200 * time.Millisecond); s2.Close() }()
	go s2.Run(ctx2)
	waitFor(t, "restarted server on the saved ports", 10*time.Second, func() bool {
		code, _ := call(newAPI, "GET", "/tlb_api/v1/settings/listeners", "")
		return code == 200 && dial(newPlain)
	})
}

// The agent's weight is used unless the administrator sets the grant's
// weight (grant weight 0 = the agent's weight).
func TestAgentWeightHint(t *testing.T) {
	e := startServer(t)
	svc := store.DefaultService("wsvc")
	svc.Algorithm = "weighted-round-robin"
	svc.HealthIntervalMS, svc.HealthRise = 500, 1
	e.st.CreateService(svc)
	e.st.CreateRoute(&store.Route{ServiceID: svc.ID, Listener: "tcp", Port: e.tcpPort, Enabled: true})
	ids := map[string]string{}
	for _, n := range []string{"heavy", "light"} {
		c, tok := e.client(t, n, "encrypt")
		ids[n] = c.ID
		e.st.PutGrant(&store.Grant{ServiceID: svc.ID, ClientID: c.ID, Weight: 0, Enabled: true})
		e.srv.Reload()
		w := 1
		if n == "heavy" {
			w = 3
		}
		e.startAgent(t, n, tok, "tls", "encrypt", []agent.ServiceConfig{{Name: "wsvc", Target: nameServer(t, n), Weight: w}})
	}
	waitFor(t, "two instances", 15*time.Second, func() bool {
		return strings.Count(apiGet(t, e, "/tlb_api/v1/instances"), `"eligible": true`) == 2
	})
	split := func() map[string]int {
		got := map[string]int{}
		for i := 0; i < 40; i++ {
			c, err := net.Dial("tcp", addr(e.tcpPort))
			if err != nil {
				t.Fatal(err)
			}
			c.SetDeadline(time.Now().Add(3 * time.Second))
			l, _ := bufio.NewReader(c).ReadString('\n')
			c.Close()
			got[strings.TrimSpace(l)]++
		}
		return got
	}
	if got := split(); got["heavy"] != 30 || got["light"] != 10 {
		t.Fatalf("agent weights 3:1 gave %v, want 30/10", got)
	}
	// the administrator overrides: both weight 1
	e.st.PutGrant(&store.Grant{ServiceID: svc.ID, ClientID: ids["heavy"], Weight: 1, Enabled: true})
	e.srv.Reload()
	waitFor(t, "override applied", 10*time.Second, func() bool {
		return strings.Count(apiGet(t, e, "/tlb_api/v1/instances"), `"weight": 3`) == 0
	})
	if got := split(); got["heavy"] != 20 || got["light"] != 20 {
		t.Fatalf("grant weight 1 override gave %v, want 20/20", got)
	}
}

// Settings > Load balancing: the default algorithm of new services, and
// switching every service at once.
func TestDefaultAlgorithmSetting(t *testing.T) {
	e := startServer(t)
	code, body := apiDo(t, e, "GET", "/tlb_api/v1/settings/lb", "")
	if code != 200 || !strings.Contains(body, `"default_algorithm": "ip-port-modulo"`) {
		t.Fatalf("built-in default: %d %s", code, body)
	}
	if code, body := apiDo(t, e, "POST", "/tlb_api/v1/services", `{"name":"a1","protocol":"http"}`); code != 200 || !strings.Contains(body, `"algorithm": "ip-port-modulo"`) {
		t.Fatalf("new http service: %d %s", code, body)
	}
	if code, body := apiDo(t, e, "PUT", "/tlb_api/v1/settings/lb", `{"default_algorithm":"bogus"}`); code != 400 {
		t.Fatalf("bogus algorithm: %d %s", code, body)
	}
	if code, body := apiDo(t, e, "PUT", "/tlb_api/v1/settings/lb", `{"default_algorithm":"round-robin"}`); code != 200 {
		t.Fatalf("set default: %d %s", code, body)
	}
	if code, body := apiDo(t, e, "POST", "/tlb_api/v1/services", `{"name":"a2"}`); code != 200 || !strings.Contains(body, `"algorithm": "round-robin"`) {
		t.Fatalf("new service after the change: %d %s", code, body)
	}
	code, body = apiDo(t, e, "POST", "/tlb_api/v1/settings/lb/apply", `{"algorithm":"least-connections"}`)
	if code != 200 || !strings.Contains(body, `"changed": 2`) {
		t.Fatalf("apply to all: %d %s", code, body)
	}
	for _, n := range []string{"a1", "a2"} {
		if v, err := e.st.GetService(n); err != nil || v.Algorithm != "least-connections" {
			t.Fatalf("%s after apply: %+v %v", n, v, err)
		}
	}
}

// The encryption profile chosen per server at registration decides the
// key exchange of the tunnel (QUIC and TLS); both ends report what was
// negotiated, the cipher and how it is accelerated.
func TestSecurityProfiles(t *testing.T) {
	e := startServer(t)
	for _, c := range []struct {
		name, transport, profile, wantKEX string
	}{
		{"fast-quic", "quic", "", "X25519MLKEM768"},
		{"fast-tls", "tls", "fast", "X25519MLKEM768"},
		{"pq-quic", "quic", "pq1024", "SecP384r1MLKEM1024"},
		{"pq-tls", "tls", "pq1024", "SecP384r1MLKEM1024"},
	} {
		_, tok := e.client(t, c.name, "encrypt")
		dir := t.TempDir()
		cfg := &agent.Config{Servers: []agent.ServerConfig{{Name: agent.DefaultServer, Address: e.cfg.Tunnel.Listen, Security: c.profile}},
			Transport: c.transport, DataMode: "encrypt", StateDir: dir}
		if _, err := e.enroll(cfg, tok); err != nil {
			t.Fatalf("%s enroll: %v", c.name, err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go agent.New(cfg, dir+"/agent.yaml", e.log.With("agent", c.name)).Run(ctx)
		waitFor(t, c.name+" agent reports "+c.wantKEX, 15*time.Second, func() bool {
			b, _ := os.ReadFile(cfg.StatusPath())
			return strings.Contains(string(b), `"key_exchange": "`+c.wantKEX+`"`) && strings.Contains(string(b), `"cipher": "`)
		})
		waitFor(t, c.name+" server reports "+c.wantKEX, 10*time.Second, func() bool {
			body := apiGet(t, e, "/tlb_api/v1/tunnels")
			return strings.Contains(body, `"client_name": "`+c.name+`"`) && strings.Contains(body, `"key_exchange": "`+c.wantKEX+`"`)
		})
		cancel()
	}
	// profile none (tunnel only) on an agent whose own default is encrypt:
	// the session is tunnel-only and a service without its own setting
	// runs over the plain data connection
	svc := store.DefaultService("plainsvc")
	svc.HealthIntervalMS, svc.HealthRise = 500, 1
	e.st.CreateService(svc)
	cl, tok := e.client(t, "tunnel-only", "encrypt", "none")
	e.st.PutGrant(&store.Grant{ServiceID: svc.ID, ClientID: cl.ID, Enabled: true})
	e.srv.Reload()
	dir := t.TempDir()
	cfg := &agent.Config{Servers: []agent.ServerConfig{{Name: agent.DefaultServer, Address: e.cfg.Tunnel.Listen, Security: "none"}},
		Transport: "tls", DataMode: "encrypt", StateDir: dir, Services: []agent.ServiceConfig{{Name: "plainsvc", Target: echoServer(t)}}}
	if _, err := e.enroll(cfg, tok); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.New(cfg, dir+"/agent.yaml", e.log.With("agent", "tunnel-only")).Run(ctx)
	waitFor(t, "tunnel-only service runs plain", 15*time.Second, func() bool {
		b, _ := os.ReadFile(cfg.StatusPath())
		return strings.Contains(string(b), `"plainsvc": "accepted (none)"`) && strings.Contains(string(b), `"plain_data": true`) &&
			strings.Contains(string(b), `"security": "none"`)
	})
	waitFor(t, "server sees a tunnel-only session", 10*time.Second, func() bool {
		body := apiGet(t, e, "/tlb_api/v1/tunnels")
		i := strings.Index(body, `"client_name": "tunnel-only"`)
		return i >= 0 && strings.Contains(body[i:min(len(body), i+900)], `"data_mode": "none"`)
	})
	// server/agent communication is post-quantum only: a client offering
	// only classical key exchange (X25519) is refused on the tunnel port
	conn, err := tls.Dial("tcp", e.cfg.Tunnel.Listen, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519}, NextProtos: []string{proto.ALPNEnroll}})
	if err == nil {
		conn.Close()
		t.Fatal("classical-only key exchange was accepted on the tunnel port")
	}
	// AES-256-GCM needs IPsec/ESP: refused with the reason
	bad := &agent.Config{Servers: []agent.ServerConfig{{Name: "x", Address: "127.0.0.1:1", Security: "pq1024-aes256"}}, StateDir: t.TempDir()}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "IPsec/ESP") {
		t.Fatalf("pq1024-aes256 on a QUIC/TLS tunnel: %v", err)
	}
}
