// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// Services and their public ports are defined at the agent. The first agent
// that offers a service name asks for its endpoints (protocol + port); the
// administrator approves the request, or it is approved at once when every
// port lies in the client's auto-approve range. Agents that offer an
// existing service join it (also by request) and must ask for the same
// endpoints or none: the first definition wins.

var sshUserRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)

// portSet is a parsed "10000-10999,2222" list; "*" means any port.
type portSet struct {
	any    bool
	ranges [][2]int
}

func parsePortSet(v string) (portSet, error) {
	var ps portSet
	if v == "" {
		return ps, nil
	}
	if v == "*" {
		ps.any = true
		return ps, nil
	}
	for _, part := range strings.Split(v, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return ps, fmt.Errorf("%q is not a port or range", part)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				return ps, fmt.Errorf("%q is not a port or range", part)
			}
		}
		if a < 1 || b > 65535 || a > b {
			return ps, fmt.Errorf("%q: ports must be 1..65535, low-high", part)
		}
		ps.ranges = append(ps.ranges, [2]int{a, b})
	}
	return ps, nil
}

func (ps portSet) covers(eps []proto.Endpoint) bool {
	if ps.any {
		return len(eps) > 0
	}
	if len(ps.ranges) == 0 || len(eps) == 0 {
		return false
	}
	for _, e := range eps {
		in := false
		for _, r := range ps.ranges {
			if e.Port >= r[0] && e.Port <= r[1] {
				in = true
				break
			}
		}
		if !in {
			return false
		}
	}
	return true
}

// validateAgentSSH checks the SSH login an agent sends with ssh endpoints.
func validateAgentSSH(eps []proto.Endpoint, user, hash string) error {
	hasSSH := false
	for _, e := range eps {
		if k, _ := endpointKind(e.Protocol); k == "ssh" {
			hasSSH = true
		}
	}
	if !hasSSH {
		return nil
	}
	if !sshUserRe.MatchString(user) {
		return errors.New("an SSH endpoint needs a gateway user (letters, digits, . _ -)")
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil || cost < 10 {
		return errors.New("an SSH endpoint needs a gateway password (bcrypt, cost 10 or more)")
	}
	return nil
}

// registrationRequest handles a requested service that the registry does
// not know or that the client has no grant for. It returns the result for
// the agent, and whether the store changed (the caller reloads).
func (s *Server) registrationRequest(se *session, r proto.ServiceRegistration, existing *store.Service) (proto.RegisterItem, bool) {
	item := proto.RegisterItem{Service: r.Service}
	kind := "grant"
	eps := r.Endpoints
	if existing == nil {
		if len(eps) == 0 {
			item.Error = "unknown service (give it public ports at the agent, or ask the administrator to create it)"
			return item, false
		}
		if !nameRe.MatchString(r.Service) {
			item.Error = "invalid service name"
			return item, false
		}
		if err := validateAgentSSH(eps, r.SSHUser, r.SSHPassHash); err != nil {
			item.Error = err.Error()
			return item, false
		}
		kind = "service"
	} else {
		cur, _ := s.serviceEndpoints(existing.ID)
		eps = cur
	}
	old, oldErr := s.st.GetRequestFor(se.clientID, r.Service)
	if oldErr == nil && old.Status == "rejected" {
		item.Error = "rejected by the administrator"
		if old.Detail != "" {
			item.Error += ": " + old.Detail
		}
		return item, false
	}
	b, _ := json.Marshal(eps)
	q := &store.Request{ClientID: se.clientID, ServiceName: r.Service, Kind: kind, Endpoints: string(b),
		Target: r.Target, SSHUser: r.SSHUser, SSHPwHash: r.SSHPassHash}

	// Auto-approval: every port inside the client's range.
	if cl, err := s.st.GetClient(se.clientID); err == nil {
		if ps, _ := parsePortSet(cl.AutoPorts); ps.covers(eps) {
			stored, err := s.st.UpsertRequest(q)
			if err == nil {
				if err = s.approve(stored, "auto:"+se.clientName); err == nil {
					item.Pending, item.Error = true, "approved automatically; starting"
					return item, true
				}
				s.st.SetRequestStatus(stored.ID, "pending", "auto-approval failed: "+err.Error())
			}
			item.Pending, item.Error = true, "waiting for the administrator ("+err.Error()+")"
			return item, false
		}
	}
	unchanged := oldErr == nil && old.Status == "pending" && old.Endpoints == q.Endpoints && old.Kind == kind &&
		old.Target == q.Target && old.SSHUser == q.SSHUser && old.SSHPwHash == q.SSHPwHash
	if !unchanged {
		stored, err := s.st.UpsertRequest(q)
		if err != nil {
			item.Error = "internal error"
			return item, false
		}
		what := "join service " + r.Service
		if kind == "service" {
			what = "new service " + r.Service + " with " + describeEndpoints(eps)
		}
		s.audit("agent:"+se.clientName, "request.create", "request", stored.ID, se.peer, "ok", what)
		s.log.Info("service request waits for approval", "client", se.clientName, "service", r.Service, "kind", kind)
	}
	item.Pending, item.Error = true, "waiting for the administrator to approve it in the server GUI (Requests)"
	return item, false
}

// portsRequest: the only agent serving an existing service asks for other
// public ports. That is a "ports" request: approving it moves the service.
func (s *Server) portsRequest(se *session, r proto.ServiceRegistration, def *store.Service, cur []proto.Endpoint) (proto.RegisterItem, bool) {
	item := proto.RegisterItem{Service: r.Service}
	if err := validateAgentSSH(r.Endpoints, r.SSHUser, r.SSHPassHash); err != nil {
		item.Error = err.Error()
		return item, false
	}
	b, _ := json.Marshal(r.Endpoints)
	old, oldErr := s.st.GetRequestFor(se.clientID, r.Service)
	if oldErr == nil && old.Status == "rejected" {
		if old.Kind == "ports" && old.Endpoints == string(b) {
			item.Error = "the new public ports were rejected by the administrator"
			if old.Detail != "" {
				item.Error += ": " + old.Detail
			}
			return item, false
		}
		s.st.DeleteRequest(old.ID) // a different change asks again
		oldErr = errors.New("gone")
	}
	q := &store.Request{ClientID: se.clientID, ServiceName: r.Service, Kind: "ports", Endpoints: string(b),
		Target: r.Target, SSHUser: r.SSHUser, SSHPwHash: r.SSHPassHash}
	if cl, err := s.st.GetClient(se.clientID); err == nil {
		if ps, _ := parsePortSet(cl.AutoPorts); ps.covers(r.Endpoints) {
			if stored, err := s.st.UpsertRequest(q); err == nil {
				if err = s.approve(stored, "auto:"+se.clientName); err == nil {
					item.Pending, item.Error = true, "new ports approved automatically; starting"
					return item, true
				}
				s.st.SetRequestStatus(stored.ID, "pending", "auto-approval failed: "+err.Error())
			}
		}
	}
	if !(oldErr == nil && old.Status == "pending" && old.Kind == "ports" && old.Endpoints == q.Endpoints) {
		stored, err := s.st.UpsertRequest(q)
		if err != nil {
			item.Error = "internal error"
			return item, false
		}
		s.audit("agent:"+se.clientName, "request.create", "request", stored.ID, se.peer, "ok",
			"change ports of "+r.Service+" from "+describeEndpoints(cur)+" to "+describeEndpoints(r.Endpoints))
		s.log.Info("port change waits for approval", "client", se.clientName, "service", r.Service)
	}
	item.Pending = true
	item.Error = fmt.Sprintf("waiting for the administrator to approve the new public ports %s (now %s) in the server GUI (Requests)",
		describeEndpoints(r.Endpoints), describeEndpoints(cur))
	return item, false
}

// approve carries out a request: creates the service with its endpoints
// (kind service) and grants the client. The caller reloads.
func (s *Server) approve(q *store.Request, who string) error {
	var eps []proto.Endpoint
	if err := json.Unmarshal([]byte(q.Endpoints), &eps); err != nil {
		return badRequest("request has bad endpoints")
	}
	svc, err := s.st.GetService(q.ServiceName)
	switch {
	case err == nil && q.Kind == "service":
		cur, _ := s.serviceEndpoints(svc.ID)
		if !sameEndpoints(eps, cur) {
			return conflict("service %s already exists with %s (first definition wins)", svc.Name, describeEndpoints(cur))
		}
	case err != nil && (q.Kind == "grant" || q.Kind == "ports"):
		return notFoundErr("service " + q.ServiceName)
	case q.Kind == "ports":
		if err := s.checkEndpointPorts(svc.ID, eps); err != nil {
			return err
		}
		if err := validateAgentSSH(eps, q.SSHUser, q.SSHPwHash); err != nil {
			return badRequest("%v", err)
		}
		cur, _ := s.serviceEndpoints(svc.ID)
		routes, _ := s.st.ListRoutes()
		for _, rt := range routes {
			if rt.ServiceID == svc.ID {
				s.st.DeleteRoute(rt.ID)
			}
		}
		svcProto := "tcp"
		for _, e := range eps {
			k, _ := endpointKind(e.Protocol)
			if k == "http" || k == "https" {
				svcProto = "http"
			}
			rt := &store.Route{ServiceID: svc.ID, Listener: k, Protocol: e.Protocol, Port: e.Port, Enabled: true}
			if k == "https" {
				rt.TLSMode = "terminate"
			}
			if err := s.st.CreateRoute(rt); err != nil {
				return conflict("port %d: %v", e.Port, err)
			}
		}
		if svc.Protocol != svcProto {
			svc.Protocol = svcProto
			s.st.UpdateService(svc)
		}
		if q.SSHUser != "" {
			s.st.SetServiceSSH(svc.ID, q.SSHUser, q.SSHPwHash)
		}
		s.audit(who, "service.ports", "service", svc.ID, "", "ok", describeEndpoints(cur)+" -> "+describeEndpoints(eps))
	case err != nil:
		if err := s.checkEndpointPorts("", eps); err != nil {
			return err
		}
		if err := validateAgentSSH(eps, q.SSHUser, q.SSHPwHash); err != nil {
			return badRequest("%v", err)
		}
		svc = s.newService(q.ServiceName)
		for _, e := range eps {
			if k, _ := endpointKind(e.Protocol); k == "http" || k == "https" {
				svc.Protocol = "http"
			}
		}
		if err := s.st.CreateService(svc); err != nil {
			return err
		}
		for _, e := range eps {
			k, _ := endpointKind(e.Protocol)
			rt := &store.Route{ServiceID: svc.ID, Listener: k, Protocol: e.Protocol, Port: e.Port, Enabled: true}
			if k == "https" {
				rt.TLSMode = "terminate"
			}
			if err := s.st.CreateRoute(rt); err != nil {
				s.st.DeleteService(svc.ID)
				return conflict("port %d: %v", e.Port, err)
			}
		}
		if q.SSHUser != "" {
			s.st.SetServiceSSH(svc.ID, q.SSHUser, q.SSHPwHash)
		}
		s.audit(who, "service.create", "service", svc.ID, "", "ok", "from agent request: "+describeEndpoints(eps))
	}
	if _, err := s.st.GetGrant(svc.ID, q.ClientID); err != nil {
		if err := s.st.PutGrant(&store.Grant{ServiceID: svc.ID, ClientID: q.ClientID, Weight: 0, Enabled: true}); err != nil {
			return err
		}
	}
	if err := s.st.SetRequestStatus(q.ID, "approved", "by "+who); err != nil {
		return err
	}
	s.audit(who, "request.approve", "request", q.ID, "", "ok", q.Kind+" "+q.ServiceName)
	return nil
}

// ---- API ---------------------------------------------------------------------------------

type requestView struct {
	*store.Request
	ClientName string           `json:"client_name"`
	Ports      []proto.Endpoint `json:"ports"`
	Problem    string           `json:"problem,omitempty"` // why approval would fail now
	Current    []proto.Endpoint `json:"current,omitempty"` // kind ports: the service's ports now
}

func (s *Server) apiListRequests(w http.ResponseWriter, r *http.Request) (any, error) {
	rs, err := s.st.ListRequests(r.URL.Query().Get("status"))
	if err != nil {
		return nil, err
	}
	out := make([]requestView, 0, len(rs))
	for _, q := range rs {
		v := requestView{Request: q, Ports: []proto.Endpoint{}}
		if c, err := s.st.GetClient(q.ClientID); err == nil {
			v.ClientName = c.Name
		}
		json.Unmarshal([]byte(q.Endpoints), &v.Ports)
		if q.Status == "pending" && q.Kind == "service" {
			if svc, err := s.st.GetService(q.ServiceName); err == nil {
				cur, _ := s.serviceEndpoints(svc.ID)
				if !sameEndpoints(v.Ports, cur) {
					v.Problem = "service exists with " + describeEndpoints(cur)
				}
			} else if err := s.checkEndpointPorts("", v.Ports); err != nil {
				v.Problem = err.Error()
			}
		}
		if q.Kind == "ports" {
			if svc, err := s.st.GetService(q.ServiceName); err == nil {
				v.Current, _ = s.serviceEndpoints(svc.ID)
				if q.Status == "pending" {
					if err := s.checkEndpointPorts(svc.ID, v.Ports); err != nil {
						v.Problem = err.Error()
					}
				}
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Server) apiApproveRequest(w http.ResponseWriter, r *http.Request) (any, error) {
	q, err := s.st.GetRequest(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("request")
	}
	if q.Status == "approved" {
		return q, nil
	}
	if err := s.approve(q, actor(r)); err != nil {
		return nil, err
	}
	q, _ = s.st.GetRequest(q.ID)
	// token_auto: the server sends the token to the agent; nothing to copy.
	out := map[string]any{"request": q, "token_auto": !s.cfg.Tunnel.ManualServiceTokens}
	if svc, err := s.st.GetService(q.ServiceName); err == nil && s.cfg.Tunnel.ManualServiceTokens {
		if key, err := s.st.GrantKey(svc.ID, q.ClientID); err == nil && key != "" {
			out["service_token"] = proto.FormatServiceToken(svc.Name, key)
		}
	}
	return out, s.Reload()
}

func (s *Server) apiRejectRequest(w http.ResponseWriter, r *http.Request) (any, error) {
	q, err := s.st.GetRequest(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("request")
	}
	var p struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &p); err != nil {
			return nil, err
		}
	}
	if len(p.Reason) > 200 {
		return nil, badRequest("reason is limited to 200 characters")
	}
	if err := s.st.SetRequestStatus(q.ID, "rejected", p.Reason); err != nil {
		return nil, err
	}
	s.auditReq(r, "request.reject", "request", q.ID, q.Kind+" "+q.ServiceName+" "+p.Reason)
	return nil, s.Reload()
}

// apiDeleteRequest forgets a request; the agent's next registration asks
// again (this is how a rejection is undone).
func (s *Server) apiDeleteRequest(w http.ResponseWriter, r *http.Request) (any, error) {
	id := r.PathValue("id")
	if err := s.st.DeleteRequest(id); err != nil {
		return nil, notFoundErr("request")
	}
	s.auditReq(r, "request.delete", "request", id, "")
	return nil, s.Reload()
}

// apiPutServiceSSH sets a service's SSH gateway login from the server GUI.
func (s *Server) apiPutServiceSSH(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetService(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("service")
	}
	var p struct {
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	if !sshUserRe.MatchString(p.User) {
		return nil, badRequest("user: letters, digits, . _ - (up to 32)")
	}
	_, hash, _ := s.st.ServiceSSH(v.ID)
	if p.Password != "" {
		if len(p.Password) < 8 || len(p.Password) > 256 {
			return nil, badRequest("password must be 8..256 characters")
		}
		b, err := bcrypt.GenerateFromPassword([]byte(p.Password), 12)
		if err != nil {
			return nil, err
		}
		hash = string(b)
	}
	if hash == "" {
		return nil, badRequest("password is required")
	}
	if err := s.st.SetServiceSSH(v.ID, p.User, hash); err != nil {
		return nil, err
	}
	s.auditReq(r, "service.ssh_login", "service", v.ID, "user "+p.User)
	return map[string]any{"user": p.User, "password_set": true}, nil
}

// updateDefinerSSH lets the agent that defined a service (its approved
// "service" request) change the SSH gateway login from its own GUI.
func (s *Server) updateDefinerSSH(se *session, r proto.ServiceRegistration, def *store.Service) {
	if r.SSHUser == "" || r.SSHPassHash == "" {
		return
	}
	q, err := s.st.GetRequestFor(se.clientID, def.Name)
	if err != nil || q.Kind != "service" || q.Status != "approved" {
		return
	}
	if q.SSHUser == r.SSHUser && q.SSHPwHash == r.SSHPassHash {
		return // the agent has not changed it (an administrator's change stays)
	}
	eps, _ := s.serviceEndpoints(def.ID)
	if validateAgentSSH(eps, r.SSHUser, r.SSHPassHash) != nil {
		return
	}
	if s.st.SetServiceSSH(def.ID, r.SSHUser, r.SSHPassHash) == nil && s.st.SetRequestSSH(q.ID, r.SSHUser, r.SSHPassHash) == nil {
		s.audit("agent:"+se.clientName, "service.ssh_login", "service", def.ID, se.peer, "ok", "user "+r.SSHUser)
	}
}
