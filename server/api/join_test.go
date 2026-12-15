// Organization: Data in Peta
// Author: Arpana Shrivastva

package server_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	agent "github.com/Data-in-Peta/tunnel-load-balancer/agent/api"
	server "github.com/Data-in-Peta/tunnel-load-balancer/server/api"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// An agent joins without a token: it asks, waits showing the pairing code,
// the administrator approves, and the agent connects by itself.
func TestJoinRequestApprove(t *testing.T) {
	e := startServer(t)
	dir := t.TempDir()
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", StateDir: dir}
	resp, err := agent.RequestJoin(context.Background(), cfg, agent.DefaultServer)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Pending || len(resp.Code) != 9 {
		t.Fatalf("want pending with a code, got %+v", resp)
	}
	// Asking again with the same key is the same request, not a new one.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.New(cfg, dir+"/agent.yaml", e.log).Run(ctx)
	waitFor(t, "agent shows the pairing code", 10*time.Second, func() bool {
		b, err := os.ReadFile(cfg.StatusPath())
		return err == nil && strings.Contains(string(b), `"pair_code": "`+resp.Code) && strings.Contains(string(b), "awaiting_approval")
	})
	code, body := apiDo(t, e, "GET", "/tlb_api/v1/join-requests?status=pending", "")
	var list []struct {
		ID, Code, Hostname, Status string
		Suggested                  string `json:"suggested_name"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list) != 1 || list[0].Code != resp.Code {
		t.Fatalf("pending list: %d %s", code, body)
	}
	if code, body := apiDo(t, e, "POST", "/tlb_api/v1/join-requests/"+list[0].ID+"/approve", `{"name":"joined"}`); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	if code, _ := apiDo(t, e, "POST", "/tlb_api/v1/join-requests/"+list[0].ID+"/approve", `{"name":"joined2"}`); code != 409 {
		t.Fatalf("second approve: %d, want 409", code)
	}
	waitFor(t, "agent connected after approval", 20*time.Second, func() bool {
		b, err := os.ReadFile(cfg.StatusPath())
		return err == nil && strings.Contains(string(b), `"state": "connected"`) && strings.Contains(string(b), `"client_name": "joined"`)
	})
	if _, err := os.Stat(dir + "/join.json"); err == nil {
		t.Fatal("join.json left behind after approval")
	}
	if c, err := e.st.GetClient("joined"); err != nil || c.Status != "active" {
		t.Fatalf("client: %+v %v", c, err)
	}
}

func TestJoinRequestRejectAndDisabled(t *testing.T) {
	e := startServer(t)
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, StateDir: t.TempDir()}
	resp, err := agent.RequestJoin(context.Background(), cfg, agent.DefaultServer)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := apiDo(t, e, "POST", "/tlb_api/v1/join-requests/"+resp.RequestID+"/reject", `{"reason":"unknown machine"}`); code != 204 {
		t.Fatalf("reject: %d %s", code, body)
	}
	if _, err := agent.CheckJoin(context.Background(), cfg, agent.DefaultServer); err == nil || !strings.Contains(err.Error(), "unknown machine") {
		t.Fatalf("after reject: %v", err)
	}

	e2 := startServer(t, func(c *server.Config) { c.Tunnel.DisableJoinRequests = true })
	cfg2 := &agent.Config{Server: e2.cfg.Tunnel.Listen, StateDir: t.TempDir()}
	if _, err := agent.RequestJoin(context.Background(), cfg2, agent.DefaultServer); err == nil || !strings.Contains(err.Error(), "enrollment token") {
		t.Fatalf("join with requests disabled: %v", err)
	}
}

// A client deleted on the server: the agent says so in plain words.
func TestDeletedClientMessage(t *testing.T) {
	e := startServer(t)
	_, tok := e.client(t, "gone", "encrypt")
	dir := t.TempDir()
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", StateDir: dir}
	if _, err := e.enroll(cfg, tok); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := agent.New(cfg, dir+"/agent.yaml", e.log)
	go a.Run(ctx)
	waitFor(t, "connected", 10*time.Second, func() bool {
		b, _ := os.ReadFile(cfg.StatusPath())
		return strings.Contains(string(b), `"state": "connected"`)
	})
	if code, body := apiDo(t, e, "DELETE", "/tlb_api/v1/clients/gone", ""); code != 204 {
		t.Fatalf("delete client: %d %s", code, body)
	}
	a.Reconnect()
	waitFor(t, "plain-words error", 15*time.Second, func() bool {
		b, _ := os.ReadFile(cfg.StatusPath())
		return strings.Contains(string(b), "no longer accepts this machine")
	})
}

// The plain data port is unreachable: the encrypted services stay up and
// the agent says why the mode-none ones wait (it used to drop the tunnel).
func TestPlainUnreachableKeepsTunnel(t *testing.T) {
	dead := freePort(t)
	e := startServer(t, func(c *server.Config) { c.Tunnel.PlainAdvertise = addr(dead) })
	mixed, tok := e.client(t, "mixed2", "encrypt", "none")
	enc := store.DefaultService("enc2")
	plain := store.DefaultService("plain2")
	for _, v := range []*store.Service{enc, plain} {
		v.HealthIntervalMS, v.HealthRise = 500, 1
		e.st.CreateService(v)
		e.st.PutGrant(&store.Grant{ServiceID: v.ID, ClientID: mixed.ID, Weight: 1, Enabled: true})
	}
	encPort := e.tcpPort
	e.st.CreateRoute(&store.Route{ServiceID: enc.ID, Listener: "tcp", Port: encPort, Enabled: true})
	e.srv.Reload()
	echo := echoServer(t)
	dir := t.TempDir()
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", StateDir: dir,
		Services: []agent.ServiceConfig{{Name: "enc2", Target: echo}, {Name: "plain2", Target: echo, DataMode: "none"}}}
	if _, err := e.enroll(cfg, tok); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.New(cfg, dir+"/a.yaml", e.log).Run(ctx)
	waitFor(t, "connected with a plain-data warning", 15*time.Second, func() bool {
		b, _ := os.ReadFile(cfg.StatusPath())
		return strings.Contains(string(b), `"state": "connected"`) && strings.Contains(string(b), "plain data connection failed")
	})
	waitFor(t, "encrypted service served", 15*time.Second, func() bool {
		c, err := net.Dial("tcp", addr(encPort))
		if err != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		fmt.Fprintf(c, "hi\n")
		l, _ := bufio.NewReader(c).ReadString('\n')
		return l == "hi\n"
	})
}

// A server added to the configuration without enrolling: the running agent
// asks to join by itself and connects once approved.
func TestAutoJoinConfiguredServer(t *testing.T) {
	e := startServer(t)
	dir := t.TempDir()
	cfg := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", StateDir: dir}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.New(cfg, dir+"/agent.yaml", e.log).Run(ctx)
	var id string
	waitFor(t, "join request from the agent", 15*time.Second, func() bool {
		_, body := apiDo(t, e, "GET", "/tlb_api/v1/join-requests?status=pending", "")
		var l []struct{ ID string }
		json.Unmarshal([]byte(body), &l)
		if len(l) == 1 {
			id = l[0].ID
		}
		return id != ""
	})
	if code, body := apiDo(t, e, "POST", "/tlb_api/v1/join-requests/"+id+"/approve", `{"name":"auto"}`); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	waitFor(t, "connected", 20*time.Second, func() bool {
		b, _ := os.ReadFile(cfg.StatusPath())
		return strings.Contains(string(b), `"state": "connected"`)
	})
}

// Editing an enrolled server's address to another TunnelLB server: the
// agent drops the old identity and asks the new server to join.
func TestAddressChangeToOtherServer(t *testing.T) {
	e1, e2 := startServer(t), startServer(t)
	_, tok := e1.client(t, "mover", "encrypt")
	dir := t.TempDir()
	cfg := &agent.Config{Server: e1.cfg.Tunnel.Listen, Transport: "tls", StateDir: dir}
	if _, err := e1.enroll(cfg, tok); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := agent.New(cfg, dir+"/agent.yaml", e1.log)
	go a.Run(ctx)
	waitFor(t, "connected to the first server", 10*time.Second, func() bool {
		b, _ := os.ReadFile(cfg.StatusPath())
		return strings.Contains(string(b), `"state": "connected"`)
	})
	if err := a.UpdateServer(agent.DefaultServer, e2.cfg.Tunnel.Listen, "", ""); err != nil {
		t.Fatal(err)
	}
	var id string
	waitFor(t, "join request at the second server", 20*time.Second, func() bool {
		_, body := apiDo(t, e2, "GET", "/tlb_api/v1/join-requests?status=pending", "")
		var l []struct{ ID string }
		json.Unmarshal([]byte(body), &l)
		if len(l) == 1 {
			id = l[0].ID
		}
		return id != ""
	})
	if code, body := apiDo(t, e2, "POST", "/tlb_api/v1/join-requests/"+id+"/approve", `{"name":"moved"}`); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	waitFor(t, "connected to the second server", 20*time.Second, func() bool {
		b, _ := os.ReadFile(cfg.StatusPath())
		return strings.Contains(string(b), `"state": "connected"`) && strings.Contains(string(b), `"client_name": "moved"`)
	})
}

// A join request is open with one server and the address is changed to
// another: the agent stops waiting and asks the new one.
func TestAddressChangeWhileWaiting(t *testing.T) {
	e1, e2 := startServer(t), startServer(t)
	dir := t.TempDir()
	cfg := &agent.Config{Server: e1.cfg.Tunnel.Listen, Transport: "tls", StateDir: dir}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := agent.New(cfg, dir+"/agent.yaml", e1.log)
	go a.Run(ctx)
	pending := func(e *env) int {
		_, body := apiDo(t, e, "GET", "/tlb_api/v1/join-requests?status=pending", "")
		var l []struct{ ID string }
		json.Unmarshal([]byte(body), &l)
		return len(l)
	}
	waitFor(t, "join request at the first server", 15*time.Second, func() bool { return pending(e1) == 1 })
	if err := a.UpdateServer(agent.DefaultServer, e2.cfg.Tunnel.Listen, "", ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "join request at the second server", 30*time.Second, func() bool { return pending(e2) == 1 })
}

// A full join queue does not lose the server at the agent: it keeps it and
// asks again until the request is taken.
func TestJoinQueueFullAgentRetries(t *testing.T) {
	e := startServer(t, func(c *server.Config) { c.Tunnel.JoinMaxPendingPerIP = 1 })
	// agent A takes the only slot for 127.0.0.1
	cfgA := &agent.Config{Server: e.cfg.Tunnel.Listen, Transport: "tls", StateDir: t.TempDir()}
	ra, err := agent.RequestJoin(context.Background(), cfgA, agent.DefaultServer)
	if err != nil || !ra.Pending {
		t.Fatalf("first join: %+v %v", ra, err)
	}
	// agent B adds the server while the queue is full
	dir := t.TempDir()
	cfgB := &agent.Config{Transport: "tls", StateDir: dir}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := agent.New(cfgB, dir+"/agent.yaml", e.log)
	go b.Run(ctx)
	rb, err := b.AddServer(ctx, agent.ServerConfig{Name: "primary", Address: e.cfg.Tunnel.Listen}, "")
	if err != nil || !rb.Pending || rb.Code != "" || !strings.Contains(rb.Error, "join queue full") {
		t.Fatalf("join with a full queue: %+v %v (want pending, no code, a note)", rb, err)
	}
	// the slot frees up: B's own request shows up by itself
	if code, body := apiDo(t, e, "POST", "/tlb_api/v1/join-requests/"+ra.RequestID+"/approve", `{"name":"a"}`); code != 200 {
		t.Fatalf("approve A: %d %s", code, body)
	}
	var idB string
	waitFor(t, "B asks again by itself", 30*time.Second, func() bool {
		_, body := apiDo(t, e, "GET", "/tlb_api/v1/join-requests?status=pending", "")
		var list []struct{ ID string }
		json.Unmarshal([]byte(body), &list)
		if len(list) == 1 {
			idB = list[0].ID
		}
		return idB != ""
	})
	if code, body := apiDo(t, e, "POST", "/tlb_api/v1/join-requests/"+idB+"/approve", `{"name":"b"}`); code != 200 {
		t.Fatalf("approve B: %d %s", code, body)
	}
	waitFor(t, "B connected", 30*time.Second, func() bool {
		st, _ := os.ReadFile(cfgB.StatusPath())
		return strings.Contains(string(st), `"state": "connected"`) && strings.Contains(string(st), `"client_name": "b"`)
	})
}
