// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package agent is the TunnelLB client agent. It runs on the same host as
// the services it publishes, keeps an outbound tunnel to each configured
// TunnelLB server, and relays each stream a server opens to an explicitly
// configured local target published through that server. It never dials
// anything that is not in its configuration.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/cryptoinfo"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/pki"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
)

// Version is set at build time.
var Version = "dev"

// ServerStatus is the state of the tunnel to one server.
type ServerStatus struct {
	Name        string `json:"name"`
	Server      string `json:"server"` // host:port
	State       string `json:"state"`  // starting | connecting | connected | backoff | paused | stopped
	Enrolled    bool   `json:"enrolled"`
	Paused      bool   `json:"paused"`
	Transport   string `json:"transport,omitempty"`
	Cipher      string `json:"cipher,omitempty"`       // negotiated TLS cipher of the tunnel
	Offload     string `json:"offload,omitempty"`      // how this host accelerates it (CPU AES instructions / software)
	KeyExchange string `json:"key_exchange,omitempty"` // negotiated TLS key-exchange group (e.g. X25519MLKEM768)
	Security    string `json:"security,omitempty"`     // chosen profile (fast / pq1024)
	DataMode    string `json:"data_mode,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	ClientName  string `json:"client_name,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
	// TokenStates: per service, the service-token check with this server:
	// verified | missing | mismatch | server_unproven | pending | n/a
	TokenStates   map[string]string `json:"token_states,omitempty"`
	ConnectedAt   int64             `json:"connected_at,omitempty"`
	RTTMS         float64           `json:"rtt_ms,omitempty"`
	LastError     string            `json:"last_error,omitempty"`
	Draining      bool              `json:"draining"`
	PlainData     bool              `json:"plain_data"`
	Services      map[string]string `json:"services,omitempty"` // name -> accepted (...) | rejected: ...
	ActiveStreams int64             `json:"active_streams"`
	CertNotAfter  int64             `json:"cert_not_after,omitempty"`
	// Join: "waiting" for the administrator to approve this agent's join
	// request, or "rejected"; PairCode is the code the server shows too.
	Join     string `json:"join,omitempty"`
	PairCode string `json:"pair_code,omitempty"`
}

// Status is the whole agent. The ServerStatus fields at the top level are
// the first server's (what single-server tools read); State is the overall
// state and Services combines every server.
type Status struct {
	ServerStatus
	State         string         `json:"state"`      // connected | degraded | connecting | backoff | paused | stopped | unconfigured
	AgentName     string         `json:"agent_name"` // Config.Name, or the host name
	Servers       []ServerStatus `json:"servers"`
	ActiveStreams int64          `json:"active_streams"`
	Version       string         `json:"version"`
	UpdatedAt     int64          `json:"updated_at"`
}

// Agent is a running agent: the configuration and one link per server.
type Agent struct {
	cfg     *Config
	cfgPath string
	log     *slog.Logger
	logs    *LogRing

	cfgMu sync.RWMutex // guards cfg

	linkMu sync.Mutex
	links  map[string]*link
	order  []string // server order, as configured
	runCtx context.Context

	pubMu sync.Mutex // serialises status.json writes

	health sync.Map // service name -> *TargetHealth (local target probe)
}

// TargetHealth is the result of the agent's own periodic check that a
// service's local target accepts TCP connections.
type TargetHealth struct {
	OK      bool    `json:"ok"`
	Millis  float64 `json:"ms"`
	Error   string  `json:"error,omitempty"`
	Checked int64   `json:"checked"` // unix seconds
	Since   int64   `json:"since"`   // when it last changed between up and down
}

// healthEvery is how often local targets are probed.
const healthEvery = 10 * time.Second

func (a *Agent) probeTargets(ctx context.Context) {
	t := time.NewTicker(healthEvery)
	defer t.Stop()
	for {
		var wg sync.WaitGroup
		seen := map[string]bool{}
		for _, s := range a.Services() {
			if s.Disabled {
				continue // not probed while disabled
			}
			seen[s.Name] = true
			wg.Add(1)
			go func(name, target string) {
				defer wg.Done()
				r := TestTarget(target)
				now := time.Now().Unix()
				h := &TargetHealth{OK: r.OK, Millis: r.Millis, Error: r.Error, Checked: now, Since: now}
				if old, ok := a.health.Load(name); ok && old.(*TargetHealth).OK == r.OK {
					h.Since = old.(*TargetHealth).Since
				} else if ok && !r.OK {
					a.log.Warn("local target unreachable", "service", name, "target", target, "err", r.Error)
				}
				a.health.Store(name, h)
			}(s.Name, s.Target)
		}
		wg.Wait()
		a.health.Range(func(k, _ any) bool {
			if !seen[k.(string)] {
				a.health.Delete(k)
			}
			return true
		})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SetServiceEnabled enables or disables one service (saved, re-registered).
func (a *Agent) SetServiceEnabled(name string, on bool) error {
	svcs := a.Services()
	found := false
	for i := range svcs {
		if svcs[i].Name == name {
			svcs[i].Disabled, found = !on, true
		}
	}
	if !found {
		return fmt.Errorf("service %q is not configured", name)
	}
	if err := a.SetServices(svcs); err != nil {
		return err
	}
	a.log.Info("service "+map[bool]string{true: "enabled", false: "disabled"}[on], "service", name)
	return nil
}

// TargetHealthOf returns the last local probe of a service (nil = not yet).
func (a *Agent) TargetHealthOf(name string) *TargetHealth {
	if v, ok := a.health.Load(name); ok {
		return v.(*TargetHealth)
	}
	return nil
}

// New creates an agent.
func New(cfg *Config, cfgPath string, log *slog.Logger) *Agent {
	cfg.normalize()
	ring := NewLogRing(500)
	a := &Agent{cfg: cfg, cfgPath: cfgPath, log: slog.New(ring.Wrap(log.Handler())), logs: ring, links: map[string]*link{}}
	for _, sv := range cfg.Servers {
		a.links[sv.Name] = newLink(a, sv)
		a.order = append(a.order, sv.Name)
	}
	return a
}

// Run keeps a tunnel to every configured server until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	a.linkMu.Lock()
	a.runCtx = ctx
	for _, n := range a.order {
		a.startLocked(a.links[n])
	}
	a.linkMu.Unlock()
	if len(a.order) == 0 {
		a.log.Warn("no TunnelLB server configured yet; add one (GUI Servers page or `tunnellb-agent enroll`)")
	}
	a.publish()
	go a.probeTargets(ctx)
	<-ctx.Done()
	a.linkMu.Lock()
	ls := make([]*link, 0, len(a.links))
	for _, l := range a.links {
		ls = append(ls, l)
	}
	a.linkMu.Unlock()
	for _, l := range ls {
		<-l.done
	}
	a.publish()
	return nil
}

func (a *Agent) startLocked(l *link) {
	if a.runCtx == nil || l.stop != nil {
		return
	}
	lctx, cancel := context.WithCancel(a.runCtx)
	l.stop = cancel
	go func() {
		defer close(l.done)
		l.run(lctx)
	}()
}

func (a *Agent) link(name string) (*link, error) {
	a.linkMu.Lock()
	defer a.linkMu.Unlock()
	l := a.links[name]
	if l == nil {
		return nil, fmt.Errorf("server %q is not configured", name)
	}
	return l, nil
}

func (a *Agent) allLinks() []*link {
	a.linkMu.Lock()
	defer a.linkMu.Unlock()
	out := make([]*link, 0, len(a.order))
	for _, n := range a.order {
		out = append(out, a.links[n])
	}
	return out
}

// publish writes the combined status for the CLI.
func (a *Agent) publish() {
	st := a.Snapshot()
	b, _ := json.MarshalIndent(st, "", "  ")
	a.pubMu.Lock()
	writeFile(a.cfg.StatusPath(), b, 0o644)
	a.pubMu.Unlock()
}

// Snapshot returns the current status of every server and the overall state.
func (a *Agent) Snapshot() Status {
	a.cfgMu.RLock()
	st := Status{Version: Version, UpdatedAt: time.Now().Unix(), AgentName: a.cfg.AgentName()}
	a.cfgMu.RUnlock()
	for _, l := range a.allLinks() {
		st.Servers = append(st.Servers, l.snapshot())
	}
	if st.Servers == nil {
		st.Servers = []ServerStatus{}
	}
	up, paused, connecting, waiting := 0, 0, 0, 0
	for _, s := range st.Servers {
		st.ActiveStreams += s.ActiveStreams
		switch {
		case s.State == "connected":
			up++
		case s.Paused || s.State == "paused":
			paused++
		case s.State == "connecting" || s.State == "starting":
			connecting++
		case s.State == "awaiting_approval":
			waiting++
		}
	}
	n := len(st.Servers)
	switch {
	case n == 0:
		st.State = "unconfigured"
	case up == n:
		st.State = "connected"
	case up > 0:
		st.State = "degraded"
	case paused == n:
		st.State = "paused"
	case connecting > 0:
		st.State = "connecting"
	case waiting > 0:
		st.State = "awaiting_approval"
	default:
		st.State = "backoff"
	}
	if n > 0 {
		st.ServerStatus = st.Servers[0]
	}
	st.ServerStatus.State = st.State
	// Combined service view: one server -> its own words; several -> per server.
	st.ServerStatus.Services = map[string]string{}
	for _, svc := range a.Services() {
		var parts []string
		for _, s := range st.Servers {
			if !svc.OnServer(s.Name) {
				continue
			}
			v := s.Services[svc.Name]
			if v == "" {
				v = "not registered"
			}
			if n == 1 {
				parts = append(parts, v)
			} else {
				parts = append(parts, s.Name+": "+v)
			}
		}
		st.ServerStatus.Services[svc.Name] = strings.Join(parts, "; ")
	}
	return st
}

// ---- services ------------------------------------------------------------------------

func (a *Agent) service(name string) *ServiceConfig {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	for i := range a.cfg.Services {
		if a.cfg.Services[i].Name == name {
			c := a.cfg.Services[i]
			return &c
		}
	}
	return nil
}

// Services returns a copy of the configured services.
func (a *Agent) Services() []ServiceConfig {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	return slices.Clone(a.cfg.Services)
}

// SetServices replaces the service set, saves the configuration and
// re-registers on every live session (no reconnect needed).
func (a *Agent) SetServices(svcs []ServiceConfig) error {
	if err := a.updateConfig(func(c *Config) { c.Services = svcs }); err != nil {
		return err
	}
	var errs []error
	for _, l := range a.allLinks() {
		if err := l.servicesChanged(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", l.name, err))
		}
	}
	return errors.Join(errs...)
}

// updateConfig applies f, validates and saves; on failure nothing changes.
func (a *Agent) updateConfig(f func(c *Config)) error {
	a.cfgMu.Lock()
	defer a.cfgMu.Unlock()
	next := *a.cfg
	next.Servers = slices.Clone(a.cfg.Servers)
	next.Services = slices.Clone(a.cfg.Services)
	f(&next)
	if err := next.Validate(); err != nil {
		return err
	}
	if a.cfgPath != "" {
		if err := next.Save(a.cfgPath); err != nil {
			return err
		}
	}
	*a.cfg = next
	return nil
}

// ---- settings ------------------------------------------------------------------------

// Settings are the agent's connection defaults. Server is the first
// server's address (kept for single-server tools).
type Settings struct {
	// Name is the agent's own label; nil = unchanged, "" = back to the host name.
	Name      *string `json:"name,omitempty"`
	Server    string  `json:"server"`
	Transport string  `json:"transport"`
	DataMode  string  `json:"data_mode"`
}

func (a *Agent) settings() Settings {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	name := a.cfg.Name
	st := Settings{Name: &name, Transport: a.cfg.Transport, DataMode: a.cfg.DataMode}
	if len(a.cfg.Servers) > 0 {
		st.Server = a.cfg.Servers[0].Address
	}
	return st
}

// SetSettings changes the default transport and data mode (and, for
// single-server tools, the first server's address), saves and reconnects.
func (a *Agent) SetSettings(st Settings) error {
	first := ""
	cur := a.settings()
	reconnect := (st.Transport != "" && st.Transport != cur.Transport) || (st.DataMode != "" && st.DataMode != cur.DataMode) ||
		(st.Server != "" && st.Server != cur.Server)
	err := a.updateConfig(func(c *Config) {
		if st.Name != nil {
			c.Name = strings.TrimSpace(*st.Name)
		}
		if st.Transport != "" {
			c.Transport = st.Transport
		}
		if st.DataMode != "" {
			c.DataMode = st.DataMode
		}
		if st.Server != "" {
			if len(c.Servers) == 0 {
				c.Servers = []ServerConfig{{Name: DefaultServer, Address: st.Server}}
			} else {
				c.Servers[0].Address = st.Server
			}
			first = c.Servers[0].Name
		}
	})
	if err != nil {
		return err
	}
	if first != "" {
		a.ensureLink(first)
	}
	if reconnect {
		a.Reconnect()
	} else {
		a.publish()
	}
	return nil
}

// ---- servers -------------------------------------------------------------------------

// ServerView is a configured server with its identity.
type ServerView struct {
	ServerConfig
	Enrolled bool     `json:"enrolled"`
	ClientID string   `json:"client_id,omitempty"`
	NotAfter int64    `json:"not_after,omitempty"`
	CAPin    string   `json:"ca_pin,omitempty"`
	Dir      string   `json:"dir"`
	Services []string `json:"services"` // published through this server
}

// Servers lists the configured servers.
func (a *Agent) Servers() []ServerView {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	out := []ServerView{}
	for _, sv := range a.cfg.Servers {
		v := ServerView{ServerConfig: sv, Dir: a.cfg.ServerDir(sv.Name), Services: []string{}}
		if id := a.cfg.identity(sv.Name); id.Enrolled {
			v.Enrolled, v.ClientID, v.NotAfter, v.CAPin = true, id.ClientID, id.NotAfter, id.CAPin
		}
		for _, s := range a.cfg.Services {
			if s.OnServer(sv.Name) {
				v.Services = append(v.Services, s.Name)
			}
		}
		out = append(out, v)
	}
	return out
}

// ensureLink creates (and, when running, starts) the link of a configured server.
func (a *Agent) ensureLink(name string) {
	sv, ok := func() (ServerConfig, bool) {
		a.cfgMu.RLock()
		defer a.cfgMu.RUnlock()
		return a.cfg.ServerByName(name)
	}()
	if !ok {
		return
	}
	a.linkMu.Lock()
	l := a.links[name]
	created := l == nil
	if created {
		l = newLink(a, sv)
		a.links[name] = l
		a.order = append(a.order, name)
	}
	a.startLocked(l)
	a.linkMu.Unlock()
	// setStatus publishes, which takes linkMu: never call it with linkMu held.
	if !created {
		l.setStatus(func(s *ServerStatus) { s.Server = sv.Address })
	}
}

// AddServer enrolls with a new server using its one-time token, saves it
// and connects. Services published to "every server" use it at once.
func (a *Agent) AddServer(ctx context.Context, sv ServerConfig, token string) (*proto.EnrollResponse, error) {
	a.cfgMu.RLock()
	tmp := *a.cfg
	tmp.Servers = append(slices.Clone(a.cfg.Servers), sv)
	tmp.Services = slices.Clone(a.cfg.Services)
	_, exists := a.cfg.ServerByName(sv.Name)
	a.cfgMu.RUnlock()
	if exists {
		return nil, fmt.Errorf("a server named %q exists", sv.Name)
	}
	if err := tmp.Validate(); err != nil {
		return nil, err
	}
	var resp *proto.EnrollResponse
	var err error
	if token == "" {
		resp, err = RequestJoin(ctx, &tmp, sv.Name)
		if err != nil && strings.Contains(err.Error(), proto.JoinBusy) {
			// The server's approval queue is full: keep the server; its
			// link asks again with backoff until the request is taken.
			a.log.Warn("join queue of the server is full; will ask again", "server_name", sv.Name, "err", err)
			resp, err = &proto.EnrollResponse{Pending: true, Error: err.Error()}, nil
		}
	} else {
		resp, err = EnrollServer(ctx, &tmp, sv.Name, token)
	}
	if err != nil {
		return nil, err
	}
	if err := a.updateConfig(func(c *Config) { c.Servers = append(c.Servers, sv) }); err != nil {
		return resp, err
	}
	if resp.Pending {
		a.log.Info("server added; join request waiting for approval", "server_name", sv.Name, "server", sv.Address, "code", resp.Code)
	} else {
		a.log.Info("server added", "server_name", sv.Name, "server", sv.Address, "client", resp.ClientName)
	}
	a.ensureLink(sv.Name)
	return resp, nil
}

// UpdateServer changes a server's address or transport and reconnects it.
func (a *Agent) UpdateServer(name string, address, transport, security string) error {
	if _, err := cryptoinfo.NormProfile(security); err != nil {
		return err
	}
	a.cfgMu.RLock()
	old, _ := a.cfg.ServerByName(name)
	tmp := *a.cfg
	a.cfgMu.RUnlock()
	if address != "" && !strings.EqualFold(address, old.Address) {
		a.forgetIfOtherServer(&tmp, name, address)
	}
	err := a.updateConfig(func(c *Config) {
		if i := c.serverIndex(name); i >= 0 {
			if address != "" {
				c.Servers[i].Address = address
			}
			c.Servers[i].Transport = transport
			c.Servers[i].Security = security
		}
	})
	if err != nil {
		return err
	}
	l, err := a.link(name)
	if err != nil {
		return err
	}
	a.ensureLink(name)
	l.reconnect()
	return nil
}

// forgetIfOtherServer: the server's new address answers with another CA,
// so it is another TunnelLB server. The identity (and any open join request)
// belonged to the old one; drop them so the link asks the new one to join.
func (a *Agent) forgetIfOtherServer(c *Config, name, address string) {
	pin := ""
	if b, err := os.ReadFile(c.caPath(name)); err == nil {
		if ca, err := pki.ParseCertPEM(b); err == nil {
			pin = pki.SPKIPin(ca)
		}
	}
	if j, err := c.readJoin(name); err == nil && pin == "" {
		pin = j.CAPin
	}
	if pin == "" {
		return // nothing to keep or drop
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, newPin, err := enrollDial(ctx, address, "")
	if err != nil {
		a.log.Warn("new server address not reachable; keeping the identity", "server_name", name, "address", address, "err", err)
		return
	}
	conn.Close()
	if strings.EqualFold(newPin, pin) {
		return // same server, new address
	}
	for _, p := range []string{c.certPath(name), c.caPath(name), c.joinPath(name)} {
		os.Remove(p)
	}
	a.log.Info("new address is another server: identity dropped, asking it to join", "server_name", name, "address", address)
}

// RenameServer gives a server a new local name: its identity files move to
// the new name's directory, services that list it are updated, and only
// that server's tunnel restarts. "default" keeps its identity in state_dir.
func (a *Agent) RenameServer(oldName, newName string) error {
	newName = strings.TrimSpace(strings.ToLower(newName))
	if newName == oldName {
		return nil
	}
	if !serverName.MatchString(newName) {
		return fmt.Errorf("server name %q: use 1-32 lower-case letters, digits or '-'", newName)
	}
	a.cfgMu.RLock()
	_, exists := a.cfg.ServerByName(newName)
	_, found := a.cfg.ServerByName(oldName)
	c := *a.cfg
	a.cfgMu.RUnlock()
	if !found {
		return fmt.Errorf("server %q is not configured", oldName)
	}
	if exists {
		return fmt.Errorf("a server named %q exists", newName)
	}
	files := func(name string) []string { return []string{c.keyPath(name), c.certPath(name), c.caPath(name)} }
	for _, f := range files(newName) {
		if _, err := os.Stat(f); err == nil {
			return fmt.Errorf("identity files for %q are already in %s; remove them first", newName, c.ServerDir(newName))
		}
	}

	// Stop the tunnel, move the identity, then save; undo the move if saving fails.
	a.linkMu.Lock()
	l := a.links[oldName]
	a.linkMu.Unlock()
	paused := false
	if l != nil {
		paused = l.paused.Load()
		if l.stop != nil {
			l.stop()
			<-l.done
		}
	}
	if err := os.MkdirAll(c.ServerDir(newName), 0o700); err != nil {
		a.relink(oldName, oldName, paused)
		return err
	}
	var moved [][2]string
	undo := func() {
		for i := len(moved) - 1; i >= 0; i-- {
			os.Rename(moved[i][1], moved[i][0])
		}
	}
	for i, from := range files(oldName) {
		to := files(newName)[i]
		if _, err := os.Stat(from); err != nil {
			continue // not enrolled yet
		}
		if err := os.Rename(from, to); err != nil {
			undo()
			return fmt.Errorf("moving the identity: %w", err)
		}
		moved = append(moved, [2]string{from, to})
	}
	err := a.updateConfig(func(c *Config) {
		if i := c.serverIndex(oldName); i >= 0 {
			c.Servers[i].Name = newName
		}
		for i := range c.Services {
			for j, n := range c.Services[i].Servers {
				if n == oldName {
					c.Services[i].Servers[j] = newName
				}
			}
			if t, ok := c.Services[i].Tokens[oldName]; ok {
				delete(c.Services[i].Tokens, oldName)
				c.Services[i].Tokens[newName] = t
			}
		}
	})
	if err != nil {
		undo()
		a.relink(oldName, oldName, paused)
		return err
	}
	if oldName != DefaultServer {
		os.Remove(c.ServerDir(oldName))
	}
	a.relink(oldName, newName, paused)
	a.log.Info("server renamed", "from", oldName, "to", newName)
	a.publish()
	return nil
}

// relink replaces the link of oldName, in the same position, with a fresh
// one for name (the new name after a rename, or oldName after a failed one).
func (a *Agent) relink(oldName, name string, paused bool) {
	a.cfgMu.RLock()
	sv, ok := a.cfg.ServerByName(name)
	a.cfgMu.RUnlock()
	a.linkMu.Lock()
	delete(a.links, oldName)
	idx := slices.Index(a.order, oldName)
	if ok {
		l := newLink(a, sv)
		l.paused.Store(paused)
		a.links[name] = l
		if idx >= 0 {
			a.order[idx] = name
		} else {
			a.order = append(a.order, name)
		}
		a.startLocked(l)
	} else if idx >= 0 {
		a.order = slices.Delete(a.order, idx, idx+1)
	}
	a.linkMu.Unlock()
	a.publish()
}

// EnrollExisting re-enrolls a configured server with a new token (a new
// identity for that server only) and reconnects it.
func (a *Agent) EnrollExisting(ctx context.Context, name, token string) (*proto.EnrollResponse, error) {
	a.cfgMu.RLock()
	tmp := *a.cfg
	a.cfgMu.RUnlock()
	var resp *proto.EnrollResponse
	var err error
	if token == "" {
		// Ask to join again: a new key; this server is unusable until approved.
		resp, err = RequestJoin(ctx, &tmp, name)
	} else {
		resp, err = EnrollServer(ctx, &tmp, name, token)
		if err == nil {
			os.Remove(tmp.joinPath(name))
		}
	}
	if err != nil {
		return nil, err
	}
	a.log.Info("server re-enrolled", "server_name", name, "client", resp.ClientName, "pending", resp.Pending)
	if l, err := a.link(name); err == nil {
		l.reconnect()
	}
	return resp, nil
}

// RemoveServer disconnects and forgets a server and deletes its identity.
// A service published only through it must be moved or removed first.
//
// A service published only through that server would be published through
// every server once its list is empty, so it is refused unless
// disableOrphans: then such services are kept but disabled.
func (a *Agent) RemoveServer(name string, disableOrphans bool) error {
	var orphans []string
	for _, s := range a.Services() {
		if len(s.Servers) == 1 && s.Servers[0] == name {
			orphans = append(orphans, s.Name)
		}
	}
	if len(orphans) > 0 && !disableOrphans {
		return &OrphanError{Server: name, Services: orphans}
	}
	err := a.updateConfig(func(c *Config) {
		if i := c.serverIndex(name); i >= 0 {
			c.Servers = slices.Delete(c.Servers, i, i+1)
		}
		for i := range c.Services {
			if slices.Contains(orphans, c.Services[i].Name) {
				c.Services[i].Disabled = true
			}
			c.Services[i].Servers = slices.DeleteFunc(slices.Clone(c.Services[i].Servers), func(n string) bool { return n == name })
		}
	})
	if err != nil {
		return err
	}
	a.linkMu.Lock()
	l := a.links[name]
	delete(a.links, name)
	a.order = slices.DeleteFunc(a.order, func(n string) bool { return n == name })
	a.linkMu.Unlock()
	if l != nil && l.stop != nil {
		l.stop()
		<-l.done
	}
	for _, p := range []string{a.cfg.keyPath(name), a.cfg.certPath(name), a.cfg.caPath(name), a.cfg.joinPath(name)} {
		os.Remove(p)
	}
	if name != DefaultServer {
		os.Remove(a.cfg.ServerDir(name))
	}
	a.log.Info("server removed", "server_name", name)
	a.publish()
	return nil
}

// OrphanError: removing the server would leave these services without one.
type OrphanError struct {
	Server   string
	Services []string
}

func (e *OrphanError) Error() string {
	return fmt.Sprintf("service %s is published only through %s; publish it elsewhere, remove it, or remove the server and disable it",
		strings.Join(e.Services, ", "), e.Server)
}

var nameClean = regexp.MustCompile(`[^a-z0-9-]+`)

// nameFor proposes a server name from its address.
func (a *Agent) nameFor(address string) string {
	host, _, _ := net.SplitHostPort(address)
	base := strings.Trim(nameClean.ReplaceAllString(strings.ToLower(strings.SplitN(host, ".", 2)[0]), "-"), "-")
	if net.ParseIP(host) != nil || base == "" {
		base = "server"
	}
	if len(base) > 28 {
		base = base[:28]
	}
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	name := base
	for i := 2; ; i++ {
		if _, ok := a.cfg.ServerByName(name); !ok {
			return name
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
}

// ImportToken is the single-server enrollment: it re-enrolls the server
// with that address (or the first one when no address is given), or adds
// a new server ("default" when none exists yet).
func (a *Agent) ImportToken(ctx context.Context, server, token string) (*proto.EnrollResponse, error) {
	a.cfgMu.RLock()
	name := ""
	for _, sv := range a.cfg.Servers {
		if server == "" || strings.EqualFold(sv.Address, server) {
			name = sv.Name
			break
		}
	}
	empty := len(a.cfg.Servers) == 0
	a.cfgMu.RUnlock()
	if name != "" {
		return a.EnrollExisting(ctx, name, token)
	}
	if server == "" {
		return nil, errors.New("server address is required")
	}
	name = DefaultServer
	if !empty {
		name = a.nameFor(server)
	}
	return a.AddServer(ctx, ServerConfig{Name: name, Address: server}, token)
}

// ---- control -------------------------------------------------------------------------

// Reconnect drops every session and connects again at once.
func (a *Agent) Reconnect() {
	for _, l := range a.allLinks() {
		l.reconnect()
	}
}

// SetPaused disconnects (true) or resumes (false) every tunnel.
func (a *Agent) SetPaused(p bool) {
	for _, l := range a.allLinks() {
		l.setPaused(p)
	}
}

// ServerAction connects, disconnects or reconnects one server.
func (a *Agent) ServerAction(name, action string) error {
	l, err := a.link(name)
	if err != nil {
		return err
	}
	switch action {
	case "connect":
		l.setPaused(false)
	case "disconnect":
		l.setPaused(true)
	case "reconnect":
		l.reconnect()
	default:
		return fmt.Errorf("unknown action %q", action)
	}
	return nil
}

// Logs returns the most recent log lines.
func (a *Agent) Logs(n int) []string { return a.logs.Tail(n) }

// ConfigInfo returns the configuration path, first server and defaults.
func (a *Agent) ConfigInfo() (path, server, transport, mode string) {
	st := a.settings()
	return a.cfgPath, st.Server, st.Transport, st.DataMode
}
