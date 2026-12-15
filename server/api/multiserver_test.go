// Organization: Data in Peta
// Author: Arpana Shrivastva

package server_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/agent/api"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// One agent, two independent TunnelLB servers (own CA and public address
// each): "web" is published through both (HA), "api" only through dr
// (its own public IP). Pausing one server leaves web reachable on the other.
func TestAgentMultipleServers(t *testing.T) {
	eA, eB := startServer(t), startServer(t)
	var up atomic.Bool
	up.Store(true)
	webB, apiB := backend(t, "WEB", &up), backend(t, "API", &up)

	ep := map[string]string{} // "a/web" -> public address
	setup := func(e *env, prefix string) string {
		c, tok := e.client(t, "site", "encrypt")
		for _, name := range []string{"web", "api"} {
			svc := store.DefaultService(name)
			svc.Protocol = "http"
			svc.HealthIntervalMS, svc.HealthRise = 500, 1
			if err := e.st.CreateService(svc); err != nil {
				t.Fatal(err)
			}
			e.st.PutGrant(&store.Grant{ServiceID: svc.ID, ClientID: c.ID, Weight: 1, Enabled: true})
			port := freePort(t)
			ep[prefix+"/"+name] = addr(port)
			e.st.CreateRoute(&store.Route{ServiceID: svc.ID, Listener: "http", Port: port, Enabled: true})
		}
		if err := e.srv.Reload(); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	tokA, tokB := setup(eA, "a"), setup(eB, "b")

	dir := t.TempDir()
	cfg := &agent.Config{
		Servers:  []agent.ServerConfig{{Name: "primary", Address: eA.cfg.Tunnel.Listen}, {Name: "dr", Address: eB.cfg.Tunnel.Listen}},
		StateDir: dir, Transport: "quic", DataMode: "encrypt",
		Services: []agent.ServiceConfig{
			{Name: "web", Target: strings.TrimPrefix(webB.URL, "http://")},
			{Name: "api", Target: strings.TrimPrefix(apiB.URL, "http://"), Servers: []string{"dr"}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	envOf := map[string]*env{"primary": eA, "dr": eB}
	for name, tok := range map[string]string{"primary": tokA, "dr": tokB} {
		if _, err := envOf[name].enrollServer(cfg, name, tok); err != nil {
			t.Fatalf("enroll %s: %v", name, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a := agent.New(cfg, dir+"/agent.yaml", eA.log.With("agent", "site"))
	go a.Run(ctx)

	ok := func(gw, host, want string) func() bool {
		return func() bool { b, code := get(t, gw, host, "/"); return code == 200 && strings.HasPrefix(b, want) }
	}
	waitFor(t, "web through primary", 10*time.Second, ok(ep["a/web"], "h", "WEB"))
	waitFor(t, "web through dr", 10*time.Second, ok(ep["b/web"], "h", "WEB"))
	waitFor(t, "api through dr", 10*time.Second, ok(ep["b/api"], "h", "API"))
	if b, code := get(t, ep["a/api"], "h", "/"); code == 200 {
		t.Fatalf("api is not published through primary, but primary served it: %q", b)
	}
	st := a.Snapshot()
	if st.State != "connected" || len(st.Servers) != 2 {
		t.Fatalf("status: %s with %d servers", st.State, len(st.Servers))
	}
	if _, has := st.Servers[0].Services["api"]; has {
		t.Fatalf("primary registered api: %v", st.Servers[0].Services)
	}

	// dr is the only server publishing api: it cannot be removed.
	if err := a.RemoveServer("dr", false); err == nil || !strings.Contains(err.Error(), "api") {
		t.Fatalf("removing dr: %v", err)
	}

	// Publish api through both at run time (no reconnect).
	svcs := a.Services()
	svcs[1].Servers = nil
	if err := a.SetServices(svcs); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "api through primary after re-publish", 10*time.Second, ok(ep["a/api"], "h", "API"))

	// HA: primary paused, web still reachable through dr.
	if err := a.ServerAction("primary", "disconnect"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "primary down", 10*time.Second, func() bool { _, code := get(t, ep["a/web"], "h", "/"); return code != 200 })
	if b, code := get(t, ep["b/web"], "h", "/"); code != 200 || !strings.HasPrefix(b, "WEB") {
		t.Fatalf("web through dr while primary paused: %d %q", code, b)
	}
	waitFor(t, "degraded state", 5*time.Second, func() bool { return a.Snapshot().State == "degraded" })

	// Rename dr -> mumbai: identity moves, services follow, it keeps serving.
	svcs = a.Services()
	svcs[1].Servers = []string{"dr"}
	if err := a.SetServices(svcs); err != nil {
		t.Fatal(err)
	}
	if err := a.RenameServer("dr", "primary"); err == nil {
		t.Fatal("renamed onto an existing name")
	}
	if err := a.RenameServer("dr", "mumbai"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "servers", "mumbai", "client.crt")); err != nil {
		t.Fatalf("identity not moved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "servers", "dr")); !os.IsNotExist(err) {
		t.Fatalf("old identity directory left: %v", err)
	}
	if got := a.Services()[1].Servers; len(got) != 1 || got[0] != "mumbai" {
		t.Fatalf("service servers after rename: %v", got)
	}
	waitFor(t, "api through mumbai", 10*time.Second, ok(ep["b/api"], "h", "API"))

	// Edit a server (address unchanged, transport) through the same path the
	// GUI uses: must not block and must reconnect.
	done := make(chan error, 1)
	go func() { done <- a.UpdateServer("mumbai", eB.cfg.Tunnel.Listen, "tls", "") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("UpdateServer blocked")
	}
	waitFor(t, "mumbai over TLS", 10*time.Second, func() bool {
		for _, s := range a.Snapshot().Servers {
			if s.Name == "mumbai" && s.State == "connected" && s.Transport == "tls" {
				return true
			}
		}
		return false
	})

	// Rename the paused primary to default: identity moves into state_dir, still paused.
	if err := a.RenameServer("primary", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "client.crt")); err != nil {
		t.Fatalf("default identity not in state_dir: %v", err)
	}
	st = a.Snapshot()
	if st.Servers[0].Name != "default" || !st.Servers[0].Paused || st.Servers[1].Name != "mumbai" {
		t.Fatalf("after renames: %+v", st.Servers)
	}
	b, _ := os.ReadFile(dir + "/agent.yaml")
	if !strings.Contains(string(b), "name: mumbai") || strings.Contains(string(b), "name: dr") {
		t.Fatalf("saved config:\n%s", b)
	}
}
