// Organization: Data in Peta
// Author: Arpana Shrivastva

package agent

import (
	"context"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/fastpath"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"golang.org/x/crypto/bcrypt"
	"os"

	"encoding/json"
	"errors"
	"fmt"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/pki"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The local management API lets the CLI and a local GUI control the running
// agent. It is never exposed on the network: on Linux it is a Unix socket
// (mode 0660 in the agent's state directory), on Windows a named pipe that
// only SYSTEM and Administrators can open. Access to the socket/pipe is the
// authentication.

// LocalAPIPath returns the socket path or pipe name for a configuration.
func (c *Config) LocalAPIPath() string {
	if c.LocalAPI != "" {
		return c.LocalAPI
	}
	return defaultLocalAPI(c)
}

// ServeLocalAPI serves the local API until ctx ends.
func (a *Agent) ServeLocalAPI(ctx context.Context) error {
	ln, err := listenLocal(a.cfg.LocalAPIPath())
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: a.localMux(), ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	a.log.Info("local API listening", "path", a.cfg.LocalAPIPath())
	if err := srv.Serve(ln); err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (a *Agent) localMux() http.Handler {
	mux := http.NewServeMux()
	j := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, code int, err error) { j(w, code, map[string]string{"error": err.Error()}) }

	mux.HandleFunc("GET /tlb_api/v1/status", func(w http.ResponseWriter, r *http.Request) { j(w, 200, a.Snapshot()) })
	mux.HandleFunc("GET /tlb_api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		path, server, tr, mode := a.ConfigInfo()
		j(w, 200, map[string]any{"path": path, "server": server, "transport": tr, "data_mode": mode,
			"services": a.Services(), "local_api": a.cfg.LocalAPIPath()})
	})
	mux.HandleFunc("GET /tlb_api/v1/services", func(w http.ResponseWriter, r *http.Request) {
		svcs := a.Services()
		for i := range svcs {
			svcs[i].SSHPasswordSet = svcs[i].SSHPasswordHash != ""
			svcs[i].TokensSet = tokenNames(svcs[i].Tokens)
			svcs[i].Health = a.TargetHealthOf(svcs[i].Name)
		}
		j(w, 200, svcs)
	})
	mux.HandleFunc("GET /tlb_api/v1/protocols", func(w http.ResponseWriter, r *http.Request) { j(w, 200, proto.Protocols) })
	mux.HandleFunc("POST /tlb_api/v1/services", func(w http.ResponseWriter, r *http.Request) {
		var sc ServiceConfig
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&sc); err != nil {
			fail(w, 400, err)
			return
		}
		svcs := a.Services()
		// The SSH password arrives in clear text only here; keep its hash.
		if sc.SSHPassword != "" {
			if len(sc.SSHPassword) < 8 || len(sc.SSHPassword) > 256 {
				fail(w, 400, fmt.Errorf("the SSH password must be 8 to 256 characters"))
				return
			}
			h, err := bcrypt.GenerateFromPassword([]byte(sc.SSHPassword), 12)
			if err != nil {
				fail(w, 500, err)
				return
			}
			sc.SSHPasswordHash, sc.SSHPassword = string(h), ""
		}
		replaced := false
		for i := range svcs {
			if svcs[i].Name == sc.Name {
				if sc.SSHPasswordHash == "" && sc.SSHUser == svcs[i].SSHUser {
					sc.SSHPasswordHash = svcs[i].SSHPasswordHash // unchanged
				}
				sc.Tokens = svcs[i].Tokens // kept unless changed below
				svcs[i], replaced = sc, true
			}
		}
		if len(sc.TokensIn) > 0 {
			merged := map[string]string{}
			for k, v := range sc.Tokens {
				merged[k] = v
			}
			for srv, tok := range sc.TokensIn {
				if tok = strings.TrimSpace(tok); tok == "" {
					delete(merged, srv)
				} else {
					merged[srv] = tok
				}
			}
			sc.Tokens, sc.TokensIn = merged, nil
			for i := range svcs {
				if svcs[i].Name == sc.Name {
					svcs[i] = sc
				}
			}
		}
		if !replaced {
			svcs = append(svcs, sc)
		}
		if err := a.SetServices(svcs); err != nil {
			fail(w, 400, err)
			return
		}
		a.log.Info("service configured via local API", "service", sc.Name, "target", sc.Target)
		sc.SSHPasswordSet = sc.SSHPasswordHash != ""
		sc.TokensSet = tokenNames(sc.Tokens)
		j(w, 200, sc)
	})
	for _, act := range []string{"enable", "disable"} {
		on := act == "enable"
		mux.HandleFunc("POST /tlb_api/v1/services/{name}/"+act, func(w http.ResponseWriter, r *http.Request) {
			if err := a.SetServiceEnabled(r.PathValue("name"), on); err != nil {
				fail(w, 404, err)
				return
			}
			j(w, 200, map[string]any{"name": r.PathValue("name"), "disabled": !on})
		})
	}
	mux.HandleFunc("DELETE /tlb_api/v1/services/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		var keep []ServiceConfig
		found := false
		for _, s := range a.Services() {
			if s.Name == name {
				found = true
				continue
			}
			keep = append(keep, s)
		}
		if !found {
			fail(w, 404, fmt.Errorf("service %s not configured", name))
			return
		}
		if err := a.SetServices(keep); err != nil {
			fail(w, 400, err)
			return
		}
		a.log.Info("service removed via local API", "service", name)
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /tlb_api/v1/services/{name}/test", func(w http.ResponseWriter, r *http.Request) {
		s := a.service(r.PathValue("name"))
		if s == nil {
			fail(w, 404, fmt.Errorf("service not configured"))
			return
		}
		j(w, 200, TestTarget(s.Target))
	})
	mux.HandleFunc("GET /tlb_api/v1/settings", func(w http.ResponseWriter, r *http.Request) { j(w, 200, a.settings()) })
	mux.HandleFunc("PUT /tlb_api/v1/settings", func(w http.ResponseWriter, r *http.Request) {
		var st Settings
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&st); err != nil {
			fail(w, 400, err)
			return
		}
		if err := a.SetSettings(st); err != nil {
			fail(w, 400, err)
			return
		}
		a.log.Info("settings changed via local API", "server", st.Server, "transport", st.Transport, "data_mode", st.DataMode, "name_changed", st.Name != nil)
		j(w, 200, a.settings())
	})
	// Fast path (DPDK/VPP) on this host: the agent saves the choice in
	// state_dir/fastpath/; the fast-path package's root helper applies it.
	mux.HandleFunc("GET /tlb_api/v1/fastpath", func(w http.ResponseWriter, r *http.Request) {
		j(w, 200, fastpath.GetView(fastpath.DataDir(a.cfg.StateDir)))
	})
	mux.HandleFunc("PUT /tlb_api/v1/fastpath", func(w http.ResponseWriter, r *http.Request) {
		var v fastpath.Settings
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&v); err != nil {
			fail(w, 400, err)
			return
		}
		if v.Enabled && !fastpath.Installed() {
			fail(w, 400, fmt.Errorf("the fast-path package is not installed on this host (tlb-fastpath bundle)"))
			return
		}
		dir := fastpath.DataDir(a.cfg.StateDir)
		saved, err := fastpath.Save(dir, v, fastpath.Inventory(fastpath.ReadStatus()), "agent:admin")
		if err != nil {
			fail(w, 400, err)
			return
		}
		a.log.Info("fast-path settings saved via local API", "enabled", saved.Enabled, "pci", saved.PCI,
			"address", saved.Address, "gateway", saved.Gateway, "workers", saved.Workers, "rx_queues", saved.RxQueues)
		j(w, 200, fastpath.GetView(dir))
	})
	mux.HandleFunc("POST /tlb_api/v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Server string `json:"server"`
			Token  string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			fail(w, 400, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
		defer cancel()
		resp, err := a.ImportToken(ctx, req.Server, strings.TrimSpace(req.Token))
		if err != nil {
			fail(w, 400, err)
			return
		}
		j(w, 200, map[string]any{"client_id": resp.ClientID, "client_name": resp.ClientName, "server": req.Server,
			"pending": resp.Pending, "code": resp.Code})
	})
	mux.HandleFunc("GET /tlb_api/v1/identity", func(w http.ResponseWriter, r *http.Request) { j(w, 200, a.Identity()) })

	// Servers: one tunnel and one identity each.
	mux.HandleFunc("GET /tlb_api/v1/servers", func(w http.ResponseWriter, r *http.Request) { j(w, 200, a.Servers()) })
	mux.HandleFunc("POST /tlb_api/v1/servers", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ServerConfig
			Token string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			fail(w, 400, err)
			return
		}
		req.Name = strings.TrimSpace(strings.ToLower(req.Name))
		req.Address = strings.TrimSpace(req.Address)
		if req.Name == "" && req.Address != "" {
			req.Name = a.nameFor(req.Address)
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
		defer cancel()
		resp, err := a.AddServer(ctx, req.ServerConfig, strings.TrimSpace(req.Token))
		if err != nil {
			fail(w, 400, err)
			return
		}
		j(w, 200, map[string]any{"name": req.Name, "client_id": resp.ClientID, "client_name": resp.ClientName,
			"pending": resp.Pending, "code": resp.Code, "note": resp.Error})
	})
	mux.HandleFunc("PUT /tlb_api/v1/servers/{name}", func(w http.ResponseWriter, r *http.Request) {
		var req ServerConfig
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			fail(w, 400, err)
			return
		}
		name := r.PathValue("name")
		if req.Name != "" && req.Name != name {
			if err := a.RenameServer(name, req.Name); err != nil {
				fail(w, 400, err)
				return
			}
			name = strings.TrimSpace(strings.ToLower(req.Name))
		}
		if err := a.UpdateServer(name, strings.TrimSpace(req.Address), req.Transport, req.Security); err != nil {
			fail(w, 400, err)
			return
		}
		a.log.Info("server changed via local API", "server_name", name, "server", req.Address, "transport", req.Transport)
		j(w, 200, map[string]string{"status": "reconnecting"})
	})
	mux.HandleFunc("DELETE /tlb_api/v1/servers/{name}", func(w http.ResponseWriter, r *http.Request) {
		err := a.RemoveServer(r.PathValue("name"), r.URL.Query().Get("disable_services") == "1")
		var oe *OrphanError
		if errors.As(err, &oe) {
			j(w, 409, map[string]any{"error": err.Error(), "orphans": oe.Services})
			return
		}
		if err != nil {
			fail(w, 400, err)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /tlb_api/v1/servers/{name}/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			fail(w, 400, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
		defer cancel()
		resp, err := a.EnrollExisting(ctx, r.PathValue("name"), strings.TrimSpace(req.Token))
		if err != nil {
			fail(w, 400, err)
			return
		}
		j(w, 200, map[string]any{"client_id": resp.ClientID, "client_name": resp.ClientName, "pending": resp.Pending, "code": resp.Code})
	})
	mux.HandleFunc("POST /tlb_api/v1/servers/{name}/{action}", func(w http.ResponseWriter, r *http.Request) {
		if err := a.ServerAction(r.PathValue("name"), r.PathValue("action")); err != nil {
			fail(w, 400, err)
			return
		}
		a.log.Info("server "+r.PathValue("action")+" via local API", "server_name", r.PathValue("name"))
		j(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /tlb_api/v1/reconnect", func(w http.ResponseWriter, r *http.Request) {
		a.Reconnect()
		j(w, 200, map[string]string{"status": "reconnecting"})
	})
	mux.HandleFunc("POST /tlb_api/v1/disconnect", func(w http.ResponseWriter, r *http.Request) {
		a.log.Info("tunnel paused via local API")
		a.SetPaused(true)
		j(w, 200, map[string]string{"status": "paused"})
	})
	mux.HandleFunc("POST /tlb_api/v1/connect", func(w http.ResponseWriter, r *http.Request) {
		a.log.Info("tunnel resumed via local API")
		a.SetPaused(false)
		j(w, 200, map[string]string{"status": "connecting"})
	})
	mux.HandleFunc("GET /tlb_api/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("tail"))
		if n <= 0 {
			n = 200
		}
		j(w, 200, a.Logs(n))
	})
	mux.HandleFunc("GET /tlb_api/v1/diagnostics", func(w http.ResponseWriter, r *http.Request) {
		a.cfgMu.RLock()
		c := *a.cfg
		a.cfgMu.RUnlock()
		j(w, 200, Diagnose(&c))
	})
	return mux
}

// TestResult is the outcome of dialling a local target.
type TestResult struct {
	Target string  `json:"target"`
	OK     bool    `json:"ok"`
	Error  string  `json:"error,omitempty"`
	Millis float64 `json:"ms"`
}

// TestTarget dials a target once.
func TestTarget(target string) TestResult {
	start := time.Now()
	c, err := net.DialTimeout("tcp", target, 3*time.Second)
	r := TestResult{Target: target, Millis: float64(time.Since(start).Microseconds()) / 1000}
	if err != nil {
		r.Error = err.Error()
		return r
	}
	c.Close()
	r.OK = true
	return r
}

// Check is one diagnostic result.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Diagnose checks identity files, DNS, TCP reachability and local targets.
func Diagnose(cfg *Config) []Check {
	var out []Check
	add := func(name string, err error, detail string) {
		c := Check{Name: name, OK: err == nil, Detail: detail}
		if err != nil {
			c.Detail = err.Error()
		}
		out = append(out, c)
	}
	if len(cfg.Servers) == 0 {
		add("servers", fmt.Errorf("no TLB server configured"), "")
	}
	for _, sv := range cfg.Servers {
		id := cfg.identity(sv.Name)
		var ierr error
		if !id.Enrolled {
			ierr = fmt.Errorf("not enrolled (identity in %s)", cfg.ServerDir(sv.Name))
		}
		add(sv.Name+": identity", ierr, cfg.ServerDir(sv.Name))
		host, port, _ := net.SplitHostPort(sv.Address)
		ips, err := net.LookupHost(host)
		add(sv.Name+": resolve "+host, err, fmt.Sprint(ips))
		start := time.Now()
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 5*time.Second)
		if c != nil {
			c.Close()
		}
		add(sv.Name+": tcp reach "+sv.Address, err, time.Since(start).Round(time.Millisecond).String())
	}
	for _, s := range cfg.Services {
		t := TestTarget(s.Target)
		var e error
		if !t.OK {
			e = fmt.Errorf("%s", t.Error)
		}
		add("local service "+s.Name+" "+s.Target, e, fmt.Sprintf("%.1f ms", t.Millis))
	}
	return out
}

// LocalClient returns an HTTP client that talks to the local API.
func LocalClient(path string) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialLocal(ctx, path)
		}},
	}
}

// Identity describes the enrolled client certificate.
// Identity is this machine's identity with one server.
type Identity struct {
	Server   string `json:"server,omitempty"`
	Address  string `json:"address,omitempty"`
	Enrolled bool   `json:"enrolled"`
	ClientID string `json:"client_id,omitempty"`
	NotAfter int64  `json:"not_after,omitempty"`
	CAPin    string `json:"ca_pin,omitempty"`
	StateDir string `json:"state_dir"`
}

func (c *Config) identity(server string) Identity {
	id := Identity{Server: server, StateDir: c.ServerDir(server)}
	if sv, ok := c.ServerByName(server); ok {
		id.Address = sv.Address
	}
	_, leaf, _, err := c.loadIdentity(server)
	if err != nil {
		return id
	}
	id.Enrolled, id.ClientID, id.NotAfter = true, leaf.Subject.CommonName, leaf.NotAfter.Unix()
	if b, err := os.ReadFile(c.caPath(server)); err == nil {
		if ca, err := pki.ParseCertPEM(b); err == nil {
			id.CAPin = pki.SPKIPin(ca)
		}
	}
	return id
}

// Identities are the first server's identity at the top level (for
// single-server tools) and every server's in Servers.
type Identities struct {
	Identity
	Servers []Identity `json:"servers"`
}

// Identity returns this machine's identity with every configured server.
func (a *Agent) Identity() Identities {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	out := Identities{Identity: Identity{StateDir: a.cfg.StateDir}, Servers: []Identity{}}
	for i, sv := range a.cfg.Servers {
		id := a.cfg.identity(sv.Name)
		out.Servers = append(out.Servers, id)
		if i == 0 {
			out.Identity = id
		}
	}
	return out
}

func tokenNames(m map[string]string) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
