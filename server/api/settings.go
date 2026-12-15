// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Listeners are the server's own listening addresses. server.yaml provides
// the defaults; values saved from the GUI (Settings) are kept in the
// database and override the file, because the service cannot write
// /etc/tunnellb/server.yaml.
type Listeners struct {
	TunnelListen string `json:"tunnel_listen"` // agents: TLS/TCP and QUIC/UDP
	PlainListen  string `json:"plain_listen"`  // unencrypted data connections ("" = off)
	APIListen    string `json:"api_listen"`    // this GUI and the API
}

const metaListeners = "listeners_override"

// Components that can be restarted on their own.
const (
	CompTunnel  = "tunnel"
	CompGateway = "gateway"
	CompAPI     = "api"
)

// lis returns the current listener addresses.
func (s *Server) lis() Listeners {
	s.lisMu.RLock()
	defer s.lisMu.RUnlock()
	return Listeners{TunnelListen: s.cfg.Tunnel.Listen, PlainListen: s.cfg.Tunnel.PlainListen,
		APIListen: s.cfg.API.Listen}
}

func (s *Server) setLis(l Listeners) {
	s.lisMu.Lock()
	s.cfg.Tunnel.Listen, s.cfg.Tunnel.PlainListen = l.TunnelListen, l.PlainListen
	s.cfg.API.Listen = l.APIListen
	s.lisMu.Unlock()
}

// applySavedListeners overrides the file values with those saved from the
// GUI (called once at start-up).
func (s *Server) applySavedListeners() {
	s.fileLis = s.lis()
	v, err := s.st.GetMeta(metaListeners)
	if err != nil || v == "" {
		return
	}
	var l Listeners
	if json.Unmarshal([]byte(v), &l) != nil || validateListeners(l) != nil {
		s.log.Warn("ignoring invalid saved listener settings")
		return
	}
	s.setLis(l)
	s.log.Info("listener settings from the GUI override server.yaml", "tunnel", l.TunnelListen, "plain", l.PlainListen,
		"api", l.APIListen)
}

func portOfAddr(a string) (int, error) {
	host, p, err := net.SplitHostPort(a)
	if err != nil {
		return 0, fmt.Errorf("%q is not host:port (for all addresses use :PORT or 0.0.0.0:PORT)", a)
	}
	if host != "" && net.ParseIP(host) == nil && host != "localhost" {
		return 0, fmt.Errorf("%q: the host must be an IP address", a)
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%q: port must be 1..65535", a)
	}
	return n, nil
}

func validateListeners(l Listeners) error {
	seen := map[int]string{}
	for _, f := range []struct{ name, addr string }{{"tunnel", l.TunnelListen}, {"plain data", l.PlainListen},
		{"GUI/API", l.APIListen}} {
		if f.addr == "" {
			if f.name == "tunnel" || f.name == "GUI/API" {
				return fmt.Errorf("the %s listener is required", f.name)
			}
			continue // plain data may be turned off
		}
		p, err := portOfAddr(f.addr)
		if err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		if other, dup := seen[p]; dup {
			return fmt.Errorf("%s and %s both use port %d", other, f.name, p)
		}
		seen[p] = f.name
	}
	return nil
}

// ---- restartable components --------------------------------------------------------

// component is one restartable group of listeners.
type component struct {
	mu        sync.Mutex
	name      string
	start     func(ctx context.Context) []func(context.Context) error
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	state     string // running | error | restarting | off
	lastErr   string
	since     time.Time
	appliedAt Listeners
}

// CompStatus is reported to the GUI.
type CompStatus struct {
	Name           string `json:"name"`
	State          string `json:"state"`
	Error          string `json:"error,omitempty"`
	Since          int64  `json:"since"`
	RestartNeeded  bool   `json:"restart_needed"`
	ListeningOn    string `json:"listening_on"`
	ConfiguredAddr string `json:"configured"`
}

func (s *Server) initComponents(root context.Context) {
	s.root = root
	s.comps = map[string]*component{
		CompTunnel: {name: CompTunnel, start: func(ctx context.Context) []func(context.Context) error {
			fs := []func(context.Context) error{s.serveTunnelTLS}
			if !s.cfg.Tunnel.DisableQUIC {
				fs = append(fs, s.serveTunnelQUIC)
			}
			if s.lis().PlainListen != "" {
				fs = append(fs, s.servePlainData)
			}
			return fs
		}},
		CompGateway: {name: CompGateway, start: func(ctx context.Context) []func(context.Context) error {
			return []func(context.Context) error{s.gw.run}
		}},
		CompAPI: {name: CompAPI, start: func(ctx context.Context) []func(context.Context) error {
			return []func(context.Context) error{s.serveAPI}
		}},
	}
}

// startComponent runs a component's listeners; a listener that fails
// (e.g. port in use) marks the component as error instead of stopping the
// whole server. It reports the first error seen within settle.
func (s *Server) startComponent(c *component, settle time.Duration) error {
	ctx, cancel := context.WithCancel(s.root)
	c.mu.Lock()
	c.cancel, c.state, c.lastErr, c.since, c.appliedAt = cancel, "running", "", time.Now(), s.lis()
	c.mu.Unlock()
	errc := make(chan error, 4)
	for _, f := range c.start(ctx) {
		c.wg.Add(1)
		go func(f func(context.Context) error) {
			defer c.wg.Done()
			if err := f(ctx); err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
				c.mu.Lock()
				c.state, c.lastErr = "error", err.Error()
				c.mu.Unlock()
				s.log.Error("listener failed", "component", c.name, "err", err)
				select {
				case errc <- err:
				default:
				}
			}
		}(f)
	}
	select {
	case err := <-errc:
		return err
	case <-time.After(settle):
		return nil
	}
}

func (s *Server) stopComponent(c *component) {
	c.mu.Lock()
	cancel := c.cancel
	c.state = "restarting"
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() { c.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		s.log.Warn("component did not stop in time", "component", c.name)
	}
}

// restartComponent stops and starts one component with the current
// addresses. If the new addresses cannot be bound, it goes back to the
// addresses it ran with before (so a typo cannot lock out the GUI).
func (s *Server) restartComponent(name string) error {
	c := s.comps[name]
	if c == nil {
		return fmt.Errorf("unknown component %q", name)
	}
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	c.mu.Lock()
	prev := c.appliedAt
	c.mu.Unlock()
	s.stopComponent(c)
	err := s.startComponent(c, 1500*time.Millisecond)
	if err == nil {
		s.log.Info("component restarted", "component", name)
		return nil
	}
	// Roll back this component's addresses and start it again.
	cur := s.lis()
	saved := cur
	switch name {
	case CompTunnel:
		cur.TunnelListen, cur.PlainListen = prev.TunnelListen, prev.PlainListen
	case CompAPI:
		cur.APIListen = prev.APIListen
	}
	s.setLis(cur)
	s.stopComponent(c)
	if err2 := s.startComponent(c, 1500*time.Millisecond); err2 != nil {
		return fmt.Errorf("%v; rolling back also failed: %v", err, err2)
	}
	s.setLis(saved) // keep the saved values on record; the component runs on the previous ones
	c.mu.Lock()
	c.appliedAt = prev
	c.lastErr = "new address failed (" + err.Error() + "); still running on the previous address"
	c.mu.Unlock()
	return fmt.Errorf("could not listen on the new address (%v); %s is still running on its previous address", err, name)
}

func compAddr(name string, l Listeners) string {
	switch name {
	case CompTunnel:
		if l.PlainListen != "" {
			return l.TunnelListen + " (plain " + l.PlainListen + ")"
		}
		return l.TunnelListen
	case CompGateway:
		return "each service's own ports"
	default:
		return l.APIListen
	}
}

func orOff(a string) string {
	if a == "" {
		return "off"
	}
	return a
}

func (s *Server) compStatus() []CompStatus {
	cur := s.lis()
	var out []CompStatus
	for _, n := range []string{CompTunnel, CompGateway, CompAPI} {
		c := s.comps[n]
		c.mu.Lock()
		out = append(out, CompStatus{Name: n, State: c.state, Error: c.lastErr, Since: c.since.Unix(),
			ListeningOn: compAddr(n, c.appliedAt), ConfiguredAddr: compAddr(n, cur),
			RestartNeeded: compAddr(n, c.appliedAt) != compAddr(n, cur)})
		c.mu.Unlock()
	}
	return out
}

// underSystemd reports whether a whole-server restart will be done by systemd.
func underSystemd() bool { return os.Getenv("INVOCATION_ID") != "" }

// ---- API ------------------------------------------------------------------------------

func (s *Server) apiGetListeners(w http.ResponseWriter, r *http.Request) (any, error) {
	_, overridden := s.st.GetMeta(metaListeners)
	return map[string]any{"listeners": s.lis(), "file": s.fileLis, "overridden": overridden == nil,
		"components": s.compStatus(), "server_restart_available": underSystemd()}, nil
}

func (s *Server) apiPutListeners(w http.ResponseWriter, r *http.Request) (any, error) {
	var l Listeners
	if err := decode(r, &l); err != nil {
		return nil, err
	}
	if err := validateListeners(l); err != nil {
		return nil, badRequest("%v", err)
	}
	// TCP routes and the metrics endpoint must not collide with the new ports.
	routes, _ := s.st.ListRoutes()
	for _, a := range []string{l.TunnelListen, l.PlainListen, l.APIListen} {
		if a == "" {
			continue
		}
		p, _ := portOfAddr(a)
		for _, rt := range routes {
			if rt.Port == p {
				return nil, conflict("port %d is a service endpoint's public port", p)
			}
		}
		if mp, err := portOfAddr(s.cfg.API.MetricsListen); err == nil && mp == p {
			return nil, conflict("port %d is the metrics listener", p)
		}
	}
	b, _ := json.Marshal(l)
	if err := s.st.SetMeta(metaListeners, string(b)); err != nil {
		return nil, err
	}
	s.setLis(l)
	s.auditReq(r, "settings.listeners", "system", "", string(b))
	return s.apiGetListeners(w, r)
}

func (s *Server) apiResetListeners(w http.ResponseWriter, r *http.Request) (any, error) {
	if err := s.st.DeleteMeta(metaListeners); err != nil {
		return nil, err
	}
	s.setLis(s.fileLis)
	s.auditReq(r, "settings.listeners_reset", "system", "", "back to server.yaml")
	return s.apiGetListeners(w, r)
}

func (s *Server) apiRestart(w http.ResponseWriter, r *http.Request) (any, error) {
	name := r.PathValue("component")
	switch name {
	case CompTunnel, CompGateway:
		s.auditReq(r, "system.restart", "component", name, "")
		if err := s.restartComponent(name); err != nil {
			return nil, &apiError{409, err.Error()}
		}
		return map[string]any{"restarted": name, "components": s.compStatus()}, nil
	case CompAPI:
		// Answer first, then restart this very listener.
		s.auditReq(r, "system.restart", "component", name, "")
		go func() {
			time.Sleep(700 * time.Millisecond)
			if err := s.restartComponent(CompAPI); err != nil {
				s.log.Error("api restart", "err", err)
			}
		}()
		return map[string]any{"restarting": name, "api_listen": s.lis().APIListen}, nil
	case "server":
		if !underSystemd() {
			return nil, conflict("the whole server can only be restarted when it runs as the systemd service")
		}
		s.auditReq(r, "system.restart", "component", "server", "")
		go func() {
			time.Sleep(700 * time.Millisecond)
			s.log.Info("restarting the server on request (systemd starts it again)")
			syscall.Kill(os.Getpid(), syscall.SIGTERM)
		}()
		return map[string]any{"restarting": "server"}, nil
	}
	return nil, badRequest("component must be tunnel, gateway, api or server")
}

// CurrentListeners returns the listener addresses in use (for tools and tests).
func (s *Server) CurrentListeners() Listeners { return s.lis() }
