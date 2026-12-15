// Organization: Data in Peta
// Author: Arpana Shrivastva

package server_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	agent "github.com/Data-in-Peta/tunnel-load-balancer/agent/api"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

func apiDo(t *testing.T, e *env, method, path, body string) (int, string) {
	t.Helper()
	apiGet(t, e, "/tlb_api/v1/status") // makes sure the tester user exists
	u, _ := e.st.GetUser("tester")
	_, tok, _ := e.st.CreateToken(u.ID, "test", time.Hour)
	pool := x509.NewCertPool()
	pool.AddCert(e.srv.CA().Cert)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}}
	req, _ := http.NewRequest(method, "https://"+e.cfg.API.Listen+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

type agentRun struct {
	cfg *agent.Config
	a   *agent.Agent
}

// setToken enters a service token at the agent (as the GUI does).
func (r *agentRun) setToken(t *testing.T, service, token string) {
	t.Helper()
	svcs := r.a.Services()
	for i := range svcs {
		if svcs[i].Name == service {
			svcs[i].Tokens = map[string]string{"default": token}
		}
	}
	if err := r.a.SetServices(svcs); err != nil {
		t.Fatal(err)
	}
}

func (e *env) runAgent(t *testing.T, token string, svcs []agent.ServiceConfig) *agentRun {
	t.Helper()
	dir := t.TempDir()
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", DataMode: "encrypt", StateDir: dir, Services: svcs}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.enroll(cfg, token); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a := agent.New(cfg, dir+"/agent.yaml", e.log)
	go a.Run(ctx)
	return &agentRun{cfg: cfg, a: a}
}

func (a *agentRun) tokenState(name string) string {
	st := a.a.Snapshot()
	if len(st.Servers) == 0 {
		return ""
	}
	return st.Servers[0].TokenStates[name]
}

func (a *agentRun) service(name string) string {
	b, _ := os.ReadFile(a.cfg.StatusPath())
	var st agent.Status
	json.Unmarshal(b, &st)
	return st.Services[name]
}

// Services and ports defined at the agent: the request waits for the
// administrator, then the service runs on its own ports; a second agent
// asking for other ports is refused; one asking for none joins by request;
// a client with an auto-approve range needs no approval.
func TestAgentDefinedServices(t *testing.T) {
	e := startServer(t, func(c *server.Config) { c.Tunnel.ManualServiceTokens = true })
	var up atomic.Bool
	up.Store(true)
	be := backend(t, "A", &up)
	httpPort, httpsPort := freePort(t), freePort(t)

	_, tok1 := e.client(t, "site1", "encrypt")
	a1 := e.runAgent(t, tok1, []agent.ServiceConfig{{Name: "shop", Target: strings.TrimPrefix(be.URL, "http://"),
		Endpoints: []proto.Endpoint{{Protocol: "http", Port: httpPort}, {Protocol: "https", Port: httpsPort}}}})

	var reqs []map[string]any
	waitFor(t, "pending request", 10*time.Second, func() bool {
		json.Unmarshal([]byte(apiGet(t, e, "/tlb_api/v1/requests?status=pending")), &reqs)
		return len(reqs) == 1
	})
	if !strings.Contains(a1.service("shop"), "pending") {
		t.Fatalf("agent status: %q", a1.service("shop"))
	}
	if _, code := get(t, addr(httpPort), "x", "/"); code != 0 {
		t.Fatalf("port open before approval: %d", code)
	}
	code, b := apiDo(t, e, "POST", "/tlb_api/v1/requests/"+reqs[0]["id"].(string)+"/approve", "")
	var appr struct {
		ServiceToken string `json:"service_token"`
	}
	if json.Unmarshal([]byte(b), &appr); code != 200 || !strings.HasPrefix(appr.ServiceToken, "tlbs1.shop.") {
		t.Fatalf("approve: %d %s", code, b)
	}
	// Approved, but nothing is served until the agent has the service token.
	waitFor(t, "token required", 10*time.Second, func() bool { return strings.Contains(a1.service("shop"), "token required") })
	if _, code := get(t, addr(httpPort), "x", "/"); code != 503 {
		t.Fatalf("served without a service token: %d", code)
	}
	wrong := "tlbs1.shop." + strings.Repeat("ab", 32)
	a1.setToken(t, "shop", wrong)
	waitFor(t, "wrong token refused", 10*time.Second, func() bool { return strings.Contains(a1.service("shop"), "does not match") })
	if ts := a1.tokenState("shop"); ts != "mismatch" {
		t.Fatalf("token state with a wrong token: %q", ts)
	}
	a1.setToken(t, "shop", appr.ServiceToken)
	waitFor(t, "shop over http", 20*time.Second, func() bool { b, code := get(t, addr(httpPort), "x", "/"); return code == 200 && b[0] == 'A' })
	waitFor(t, "agent accepted", 10*time.Second, func() bool { return strings.Contains(a1.service("shop"), "accepted") })
	if ts := a1.tokenState("shop"); ts != "verified" {
		t.Fatalf("token state: %q", ts)
	}
	// The administrator can copy the current token again (audited).
	shop, _ := e.st.GetService("shop")
	cl1, _ := e.st.GetClient("site1")
	code, b = apiDo(t, e, "GET", "/tlb_api/v1/services/shop/grants/"+cl1.ID+"/token", "")
	if code != 200 || !strings.Contains(b, appr.ServiceToken) || shop == nil {
		t.Fatalf("copy token: %d %s", code, b)
	}
	waitFor(t, "token read audited", 10*time.Second, func() bool { return strings.Contains(apiGet(t, e, "/tlb_api/v1/audit?since=1h"), "grant.token_read") })
	// The agent checks the local target itself.
	waitFor(t, "local target health", 15*time.Second, func() bool { h := a1.a.TargetHealthOf("shop"); return h != nil && h.OK })
	pool := x509.NewCertPool()
	pool.AddCert(e.srv.CA().Cert)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}}}
	resp, err := hc.Get("https://" + addr(httpsPort) + "/")
	if err != nil {
		t.Fatalf("https: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("https: %d", resp.StatusCode)
	}

	// Another agent asks for the same service on other ports: refused.
	_, tok2 := e.client(t, "site2", "encrypt")
	a2 := e.runAgent(t, tok2, []agent.ServiceConfig{{Name: "shop", Target: strings.TrimPrefix(be.URL, "http://"),
		Endpoints: []proto.Endpoint{{Protocol: "http", Port: freePort(t)}}}})
	waitFor(t, "conflict reported", 10*time.Second, func() bool { return strings.Contains(a2.service("shop"), "already exists") })

	// A third agent without ports joins by request.
	c3, tok3 := e.client(t, "site3", "encrypt")
	a3 := e.runAgent(t, tok3, []agent.ServiceConfig{{Name: "shop", Target: strings.TrimPrefix(be.URL, "http://")}})
	waitFor(t, "grant request", 10*time.Second, func() bool {
		json.Unmarshal([]byte(apiGet(t, e, "/tlb_api/v1/requests?status=pending")), &reqs)
		return len(reqs) == 1 && reqs[0]["kind"] == "grant" && reqs[0]["client_id"] == c3.ID
	})
	if code, b := apiDo(t, e, "POST", "/tlb_api/v1/requests/"+reqs[0]["id"].(string)+"/reject", `{"reason":"not this one"}`); code != 200 && code != 204 {
		t.Fatalf("reject: %d %s", code, b)
	}
	waitFor(t, "rejection reported", 10*time.Second, func() bool { return strings.Contains(a3.service("shop"), "not this one") })

	// Auto-approval within the client's port range, with an SSH endpoint.
	sshPort, tcpPort := freePort(t), freePort(t)
	c4, tok4 := e.client(t, "site4", "encrypt")
	c4.AutoPorts = "1024-65535"
	e.st.UpdateClientPolicy(c4)
	hash, _ := bcrypt.GenerateFromPassword([]byte("gateway-pass-1"), 10)
	echo := echoServer(t)
	a4 := e.runAgent(t, tok4, []agent.ServiceConfig{{Name: "box", Target: echo,
		Endpoints: []proto.Endpoint{{Protocol: "ssh", Port: sshPort}, {Protocol: "postgresql", Port: tcpPort}},
		SSHUser:   "jump", SSHPasswordHash: string(hash)}})
	waitFor(t, "auto-approved, token required", 15*time.Second, func() bool { return strings.Contains(a4.service("box"), "token required") })
	code, b = apiDo(t, e, "POST", "/tlb_api/v1/services/box/grants/"+c4.ID+"/token", "")
	var rot struct {
		ServiceToken string `json:"service_token"`
	}
	if json.Unmarshal([]byte(b), &rot); code != 200 || rot.ServiceToken == "" {
		t.Fatalf("new token: %d %s", code, b)
	}
	a4.setToken(t, "box", rot.ServiceToken)
	waitFor(t, "box accepted", 15*time.Second, func() bool { return strings.Contains(a4.service("box"), "accepted") })

	// SSH jump host: wrong password refused, right one forwards to the service.
	dialSSH := func(pw string) (*ssh.Client, error) {
		return ssh.Dial("tcp", addr(sshPort), &ssh.ClientConfig{User: "jump", Auth: []ssh.AuthMethod{ssh.Password(pw)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	}
	if c, err := dialSSH("wrong-password"); err == nil {
		c.Close()
		t.Fatal("wrong gateway password accepted")
	}
	var cl *ssh.Client
	waitFor(t, "ssh gateway login", 10*time.Second, func() bool { cl, err = dialSSH("gateway-pass-1"); return err == nil })
	defer cl.Close()
	// The new instance turns healthy after its first health checks.
	waitFor(t, "echo through the jump host", 20*time.Second, func() bool {
		conn, err := cl.Dial("tcp", "box:22")
		if err != nil {
			return false
		}
		defer conn.Close()
		conn.Write([]byte("through the jump host"))
		buf := make([]byte, 21)
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = io.ReadFull(conn, buf)
		return err == nil && string(buf) == "through the jump host"
	})

	// The service record lists its endpoints.
	svc, err := e.st.GetService("box")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	routes, _ := e.st.ListRoutes()
	for _, r := range routes {
		if r.ServiceID == svc.ID {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("box endpoints: %d", n)
	}
	_ = store.Route{}
}

// The log store can be switched from the API: a new CSV folder takes the
// next records at once; an unreachable ClickHouse is refused and the current
// store stays; the choice survives in the database.
func TestLogStoreSwitch(t *testing.T) {
	e := startServer(t, func(c *server.Config) { c.LogDB.Mode = "csv" })
	newDir := t.TempDir()
	body := `{"mode":"csv","dir":"` + newDir + `","transactions_days":30,"audit_days":60,"health_days":7}`
	if code, b := apiDo(t, e, "PUT", "/tlb_api/v1/settings/logstore", body); code != 200 || !strings.Contains(b, newDir) {
		t.Fatalf("switch: %d %s", code, b)
	}
	// The switch itself is audited, into the new store.
	waitFor(t, "audit in the new CSV folder", 10*time.Second, func() bool {
		m, _ := filepath.Glob(filepath.Join(newDir, "tlb_audit", "*.csv"))
		for _, f := range m {
			if b, _ := os.ReadFile(f); strings.Contains(string(b), "settings.log_store") {
				return true
			}
		}
		return false
	})
	bad := `{"mode":"clickhouse","url":"http://127.0.0.1:1","database":"x","user":"u","password":"p","transactions_days":30,"audit_days":60,"health_days":7}`
	if code, b := apiDo(t, e, "POST", "/tlb_api/v1/settings/logstore/test", bad); code != 200 || !strings.Contains(b, `"ok": false`) {
		t.Fatalf("test of a bad store: %d %s", code, b)
	}
	if code, b := apiDo(t, e, "PUT", "/tlb_api/v1/settings/logstore", bad); code != 400 || !strings.Contains(b, "current one stays") {
		t.Fatalf("bad store accepted: %d %s", code, b)
	}
	if b := apiGet(t, e, "/tlb_api/v1/settings/logstore"); !strings.Contains(b, newDir) || !strings.Contains(b, `"overridden": true`) || strings.Contains(b, `"password": "p"`) {
		t.Fatalf("after refused switch: %s", b)
	}
	if b := apiGet(t, e, "/tlb_api/v1/settings/logstore"); !strings.Contains(b, `"audit_days": 60`) {
		t.Fatalf("retention not kept: %s", b)
	}
}

// By default the server sends an approved service's token to the agent: no
// copying, the service is served right after approval.
func TestServiceTokenAutoDelivered(t *testing.T) {
	e := startServer(t)
	var up atomic.Bool
	up.Store(true)
	be := backend(t, "A", &up)
	httpPort := freePort(t)
	_, tok := e.client(t, "site-auto", "encrypt")
	a := e.runAgent(t, tok, []agent.ServiceConfig{{Name: "auto", Target: strings.TrimPrefix(be.URL, "http://"),
		Endpoints: []proto.Endpoint{{Protocol: "http", Port: httpPort}}}})
	var reqs []map[string]any
	waitFor(t, "pending request", 10*time.Second, func() bool {
		json.Unmarshal([]byte(apiGet(t, e, "/tlb_api/v1/requests?status=pending")), &reqs)
		return len(reqs) == 1
	})
	if code, b := apiDo(t, e, "POST", "/tlb_api/v1/requests/"+reqs[0]["id"].(string)+"/approve", ""); code != 200 {
		t.Fatalf("approve: %d %s", code, b)
	}
	waitFor(t, "served with the delivered token", 15*time.Second, func() bool {
		return strings.HasPrefix(a.service("auto"), "accepted") && a.tokenState("auto") == "verified"
	})
	waitFor(t, "HTTP 200 through the tunnel", 15*time.Second, func() bool {
		body, code := get(t, addr(httpPort), "x", "/")
		return code == 200 && strings.Contains(body, "A")
	})
}

// The only agent serving a service changes its public ports: a "ports"
// request; approving it moves the service. A second agent asking for other
// ports is told to use another name.
func TestServicePortChange(t *testing.T) {
	e := startServer(t)
	var up atomic.Bool
	up.Store(true)
	be := backend(t, "P", &up)
	p1, p2, p3 := freePort(t), freePort(t), freePort(t)
	_, tok := e.client(t, "mover", "encrypt")
	a := e.runAgent(t, tok, []agent.ServiceConfig{{Name: "mv", Target: strings.TrimPrefix(be.URL, "http://"),
		Endpoints: []proto.Endpoint{{Protocol: "http", Port: p1}}}})
	approveOne := func(kind string) {
		t.Helper()
		var reqs []map[string]any
		waitFor(t, kind+" request", 10*time.Second, func() bool {
			json.Unmarshal([]byte(apiGet(t, e, "/tlb_api/v1/requests?status=pending")), &reqs)
			return len(reqs) == 1 && reqs[0]["kind"] == kind
		})
		if code, b := apiDo(t, e, "POST", "/tlb_api/v1/requests/"+reqs[0]["id"].(string)+"/approve", ""); code != 200 {
			t.Fatalf("approve %s: %d %s", kind, code, b)
		}
	}
	approveOne("service")
	waitFor(t, "served on the first port", 15*time.Second, func() bool { _, c := get(t, addr(p1), "x", "/"); return c == 200 })

	svcs := a.a.Services()
	svcs[0].Endpoints = []proto.Endpoint{{Protocol: "http", Port: p2}}
	if err := a.a.SetServices(svcs); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "agent waits for the port change", 10*time.Second, func() bool { return strings.Contains(a.service("mv"), "new public ports") })
	approveOne("ports")
	waitFor(t, "served on the new port", 15*time.Second, func() bool { _, c := get(t, addr(p2), "x", "/"); return c == 200 })
	waitFor(t, "old port closed", 10*time.Second, func() bool { _, c := get(t, addr(p1), "x", "/"); return c == 0 })

	// Another agent joins mv, then asks for other ports: refused with a hint.
	_, tok2 := e.client(t, "other", "encrypt")
	b := e.runAgent(t, tok2, []agent.ServiceConfig{{Name: "mv", Target: strings.TrimPrefix(be.URL, "http://")}})
	approveOne("grant")
	waitFor(t, "second agent joined", 10*time.Second, func() bool { return strings.HasPrefix(b.service("mv"), "accepted") })
	svcs = b.a.Services()
	svcs[0].Endpoints = []proto.Endpoint{{Protocol: "http", Port: p3}}
	b.a.SetServices(svcs)
	waitFor(t, "rename hint", 10*time.Second, func() bool { return strings.Contains(b.service("mv"), "give it another name") })
}
