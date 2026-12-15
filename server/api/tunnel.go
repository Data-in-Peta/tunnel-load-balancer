// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/cryptoinfo"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/pki"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/transport"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// tunnelTLS returns the TLS config for the tunnel port. requireCert is set
// for QUIC (which has no enrollment ALPN).
func (s *Server) tunnelTLS(requireCert bool) *tls.Config {
	c := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// post-quantum key exchange only (cryptoinfo.PQGroups)
		CurvePreferences: cryptoinfo.PQGroups,
		Certificates:     []tls.Certificate{s.cert},
		ClientCAs:        s.ca.Pool(),
		NextProtos:       []string{proto.ALPNTunnel},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		// Only certificates signed by this CA get through the handshake. Whether
		// that client is still active is checked in handleSession, which can
		// tell the agent why it is refused (a TLS alert cannot).
	}
	if !requireCert {
		c.NextProtos = []string{proto.ALPNTunnel, proto.ALPNEnroll}
		c.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return c
}

// checkClientCert maps a verified client certificate to an active client and
// rejects revoked or superseded certificates.
func (s *Server) checkClientCert(cert *x509.Certificate) (*store.Client, error) {
	serial := pki.SerialHex(cert)
	if (*s.revoked.Load())[serial] {
		return nil, errors.New("certificate revoked")
	}
	c, err := s.st.GetClient(cert.Subject.CommonName)
	if err != nil {
		return nil, errors.New("unknown client")
	}
	if c.Status != "active" {
		return nil, fmt.Errorf("client %s is %s", c.Name, c.Status)
	}
	switch serial {
	case c.CertSerial:
	case c.PrevCertSerial:
		if time.Now().Unix() > c.PrevSerialUntil {
			return nil, errors.New("certificate superseded")
		}
	default:
		return nil, errors.New("certificate superseded")
	}
	return c, nil
}

func (s *Server) serveTunnelTLS(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.lis().TunnelListen)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	cfg := s.tunnelTLS(false)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.log.Warn("tunnel accept", "err", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go s.handleTLSConn(ctx, c, cfg)
	}
}

func (s *Server) handleTLSConn(ctx context.Context, raw net.Conn, cfg *tls.Config) {
	if !s.permitted("tunnel", raw.RemoteAddr()) {
		raw.Close()
		return
	}
	setKeepAlive(raw)
	tc := tls.Server(raw, cfg)
	tc.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.HandshakeContext(ctx); err != nil {
		s.met.authFailures.Add(1)
		s.log.Info("tunnel handshake failed", "peer", raw.RemoteAddr().String(), "err", err)
		raw.Close()
		return
	}
	tc.SetDeadline(time.Time{})
	cs := tc.ConnectionState()
	switch cs.NegotiatedProtocol {
	case proto.ALPNEnroll:
		s.handleEnroll(tc)
	case proto.ALPNTunnel:
		if len(cs.PeerCertificates) == 0 {
			s.met.authFailures.Add(1)
			tc.Close()
			return
		}
		sess, err := transport.NewYamuxServer(tc, "tls", s.cfg.Tunnel.Heartbeat)
		if err != nil {
			tc.Close()
			return
		}
		s.handleSession(ctx, sess, cs.PeerCertificates[0])
	default:
		tc.Close()
	}
}

func (s *Server) serveTunnelQUIC(ctx context.Context) error {
	ln, err := quic.ListenAddr(s.lis().TunnelListen, s.tunnelTLS(true), transport.QUICConfig(s.cfg.Tunnel.Heartbeat))
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go func() {
			if !s.permitted("tunnel", c.RemoteAddr()) {
				c.CloseWithError(1, "forbidden")
				return
			}
			certs := c.ConnectionState().TLS.PeerCertificates
			if len(certs) == 0 {
				c.CloseWithError(1, "client certificate required")
				return
			}
			s.handleSession(ctx, transport.NewQUIC(c), certs[0])
		}()
	}
}

// ---- enrollment -------------------------------------------------------------------

// ParseToken splits "tlb1.<enrollment-id>.<secret>.<ca-pin>".
func ParseToken(tok string) (id, secret, pin string, err error) {
	p := strings.Split(strings.TrimSpace(tok), ".")
	if len(p) != 4 || p[0] != "tlb1" {
		return "", "", "", errors.New("malformed enrollment token")
	}
	return p[1], p[2], p[3], nil
}

// FormatToken builds the token string handed to operators.
func FormatToken(id, secret, pin string) string {
	return "tlb1." + id + "." + secret + "." + pin
}

func (s *Server) handleEnroll(c *tls.Conn) {
	defer c.Close()
	peer := c.RemoteAddr().String()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	var req proto.EnrollRequest
	if err := proto.ReadFrame(c, &req); err != nil {
		return
	}
	fail := func(msg, detail string) {
		s.met.authFailures.Add(1)
		s.audit("agent", "client.enroll", "enrollment", "", peer, "denied", detail)
		proto.WriteFrame(c, proto.EnrollResponse{Error: msg})
	}
	if req.Token == "" {
		s.handleJoin(c, req, peer, fail)
		return
	}
	id, secret, _, err := ParseToken(req.Token)
	if err != nil {
		fail(err.Error(), "malformed token")
		return
	}
	en, err := s.st.ConsumeEnrollment(id, secret)
	if err != nil {
		fail(err.Error(), "enrollment "+id+": "+err.Error())
		return
	}
	cl, err := s.st.GetClient(en.ClientID)
	if err != nil {
		fail("client no longer exists", "enrollment "+id)
		return
	}
	if cl.Status == "disabled" || cl.Status == "revoked" {
		fail("client is "+cl.Status, "enrollment "+id)
		return
	}
	cert, certPEM, err := s.ca.SignClientCSR([]byte(req.CSR), cl.ID, s.cfg.Tunnel.ClientCertTTL)
	if err != nil {
		fail("bad CSR: "+err.Error(), "enrollment "+id+": bad CSR")
		return
	}
	// Re-enrollment replaces the identity: revoke the old certificates.
	if cl.CertSerial != "" {
		s.st.RevokeSerials(cl)
	}
	if err := s.st.SetClientCert(cl.ID, pki.SerialHex(cert), cert.NotAfter.Unix(), 0); err != nil {
		fail("internal error", "store: "+err.Error())
		return
	}
	s.st.SetClientStatus(cl.ID, "active")
	s.st.TouchClient(cl.ID, req.Hostname, req.OS, req.Arch, "", peer)
	if cl.Platform == "" {
		cl.Platform = req.OS
		s.st.UpdateClientPolicy(cl)
	}
	s.Reload()
	s.audit("agent:"+cl.Name, "client.enroll", "client", cl.ID, peer, "ok", "enrollment "+id+" serial "+pki.SerialHex(cert))
	s.log.Info("client enrolled", "client", cl.Name, "peer", peer)
	proto.WriteFrame(c, proto.EnrollResponse{ClientID: cl.ID, ClientName: cl.Name, Cert: string(certPEM), CA: string(s.ca.CertPEM)})
}

// handleJoin answers a token-less enrollment: a new join request, or the
// agent asking again about one (RequestID) to collect its certificate.
func (s *Server) handleJoin(c *tls.Conn, req proto.EnrollRequest, peer string, fail func(msg, detail string)) {
	if s.cfg.Tunnel.DisableJoinRequests {
		fail("this server accepts agents only with an enrollment token (Clients → Enroll)", "join request refused: disabled")
		return
	}
	keyPin, err := pki.CSRKeyPin([]byte(req.CSR))
	if err != nil {
		fail("bad CSR: "+err.Error(), "join request: bad CSR")
		return
	}
	ip, _, _ := net.SplitHostPort(peer)
	var j *store.JoinRequest
	if req.RequestID != "" {
		if j, err = s.st.GetJoinRequest(req.RequestID); err != nil || j.KeyPin != keyPin {
			proto.WriteFrame(c, proto.EnrollResponse{Error: "join request not found (forgotten on the server); ask again"})
			return
		}
		s.st.TouchJoinRequest(j.ID, ip)
	} else {
		var created bool
		j, created, err = s.st.UpsertJoinRequest(&store.JoinRequest{KeyPin: keyPin, CSR: req.CSR,
			Code: pki.PairCode(s.ca.Pin(), keyPin), Hostname: trunc(req.Hostname, 64), OS: trunc(req.OS, 16),
			Arch: trunc(req.Arch, 16), Peer: ip}, s.cfg.Tunnel.JoinMaxPending, s.cfg.Tunnel.JoinMaxPendingPerIP)
		if err != nil {
			fail(err.Error(), "join request: "+err.Error())
			return
		}
		if created {
			s.audit("agent", "client.join_request", "join_request", j.ID, peer, "ok", "host "+j.Hostname+" code "+j.Code)
			s.log.Info("agent asks to join", "host", j.Hostname, "peer", peer, "code", j.Code)
		}
	}
	switch j.Status {
	case "approved":
		cl, err := s.st.GetClient(j.ClientID)
		if err != nil {
			proto.WriteFrame(c, proto.EnrollResponse{Error: "the approved client was deleted; ask again"})
			return
		}
		proto.WriteFrame(c, proto.EnrollResponse{ClientID: cl.ID, ClientName: cl.Name, Cert: j.Cert, CA: string(s.ca.CertPEM), RequestID: j.ID, Code: j.Code})
	case "rejected":
		msg := "rejected by the server administrator"
		if j.Detail != "" {
			msg += ": " + j.Detail
		}
		proto.WriteFrame(c, proto.EnrollResponse{Error: msg, RequestID: j.ID, Code: j.Code})
	default:
		proto.WriteFrame(c, proto.EnrollResponse{Pending: true, RequestID: j.ID, Code: j.Code})
	}
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- sessions ------------------------------------------------------------------------

// refuseSession tells an agent whose certificate this CA signed, but whose
// client is gone, revoked or disabled, why it cannot connect, then closes.
func (s *Server) refuseSession(ctx context.Context, ts transport.Session, why error) {
	defer ts.Close()
	actx, cancel := context.WithTimeout(ctx, 10*time.Second)
	ctrl, err := ts.AcceptStream(actx)
	cancel()
	if err != nil {
		return
	}
	ctrl.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := proto.ReadMsg(ctrl); err != nil {
		return
	}
	msg := "this server no longer accepts this machine's certificate (" + why.Error() + "): use Re-enroll to ask to join again"
	if strings.HasPrefix(why.Error(), "client ") { // disabled / pending by the administrator
		msg = "this server refuses this machine: " + why.Error()
	}
	proto.WriteMsg(ctrl, proto.TypeError, proto.ErrorMsg{Code: "identity", Fatal: true, Message: msg})
	time.Sleep(200 * time.Millisecond) // let the message leave before the close
}

func (s *Server) handleSession(ctx context.Context, ts transport.Session, cert *x509.Certificate) {
	peer := ts.RemoteAddr().String()
	cl, err := s.checkClientCert(cert)
	if err != nil {
		s.met.authFailures.Add(1)
		s.audit("agent", "tunnel.connect", "client", cert.Subject.CommonName, peer, "denied", err.Error())
		s.refuseSession(ctx, ts, err)
		return
	}
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	ctrl, err := ts.AcceptStream(actx)
	cancel()
	if err != nil {
		ts.Close()
		return
	}
	ctrl.SetReadDeadline(time.Now().Add(15 * time.Second))
	env, err := proto.ReadMsg(ctrl)
	if err != nil || env.Type != proto.TypeHello {
		ts.Close()
		return
	}
	var hello proto.Hello
	if err := env.Decode(&hello); err != nil || hello.Version != proto.Version {
		proto.WriteMsg(ctrl, proto.TypeError, proto.ErrorMsg{Code: "version", Fatal: true,
			Message: fmt.Sprintf("unsupported protocol version %d (server speaks %d)", hello.Version, proto.Version)})
		ts.Close()
		return
	}
	if len(s.reg.sessionList()) >= s.cfg.Limits.MaxClients && s.cfg.Limits.MaxClients > 0 {
		proto.WriteMsg(ctrl, proto.TypeError, proto.ErrorMsg{Code: "capacity", Message: "server at max clients"})
		ts.Close()
		return
	}
	mode := hello.DataMode
	if mode == "" {
		mode = proto.ModeEncrypt
	}
	allowed := false
	for _, m := range cl.AllowedModes {
		if m == mode {
			allowed = true
		}
	}
	plainAllowed := s.lis().PlainListen != ""
	if plainAllowed {
		plainAllowed = false
		for _, m := range cl.AllowedModes {
			if m == proto.ModeNone {
				plainAllowed = true
			}
		}
	}
	if mode == proto.ModeNone && !plainAllowed {
		allowed = false
	}
	// An agent asking for tunnel-only (none) on a client that may only
	// encrypt keeps its tunnel, encrypted: only its plain services are
	// refused (at registration, with the reason), not the whole session.
	if !allowed && mode == proto.ModeNone && slices.Contains(cl.AllowedModes, proto.ModeEncrypt) {
		mode, allowed = proto.ModeEncrypt, true
	}
	if !allowed {
		msg := fmt.Sprintf("data mode %q not allowed for this client (allowed: %s)", mode, strings.Join(cl.AllowedModes, ","))
		if mode == proto.ModeNone && s.lis().PlainListen == "" {
			msg = "data mode none needs the server's plain-data listener, which is off (server Settings > Listeners)"
		}
		proto.WriteMsg(ctrl, proto.TypeError, proto.ErrorMsg{Code: "mode", Fatal: true, Message: msg})
		s.audit("agent:"+cl.Name, "tunnel.connect", "client", cl.ID, peer, "denied", "data mode "+mode)
		ts.Close()
		return
	}

	se := &session{
		id: newSessionID(), clientID: cl.ID, clientName: cl.Name, ctrl: ts, ctrlStream: ctrl, mode: mode,
		transport: ts.Kind(), hello: hello, peer: peer, connectedAt: time.Now(), closed: make(chan struct{}),
		limiter: newBandwidthLimiter(cl.BandwidthBps), plainAllowed: plainAllowed,
	}
	if t, ok := ts.(interface{ TLS() tls.ConnectionState }); ok {
		se.cipher, se.kex = cryptoinfo.TLSCipher(t.TLS()), cryptoinfo.KeyExchange(t.TLS())
	}
	se.maxStreams.Store(int64(cl.MaxStreams))
	if se.maxStreams.Load() == 0 {
		se.maxStreams.Store(int64(s.cfg.Limits.MaxStreamsPerTunnel))
	}
	se.draining.Store(cl.Draining)
	se.lastSeen.Store(time.Now().UnixNano())
	ok := proto.HelloOK{SessionID: se.id, ClientID: cl.ID, ClientName: cl.Name,
		HeartbeatInterval: int(s.cfg.Tunnel.Heartbeat / time.Millisecond), DataMode: mode}
	// The plain data connection serves services in mode none: all of them
	// when the tunnel mode is none, or those an agent marks per service.
	if plainAllowed && (mode == proto.ModeNone || hello.PlainData) {
		se.ticket = store.NewSecret(24)
		ok.DataTicket = se.ticket
		ok.DataAddr = s.cfg.Tunnel.PlainAdvertise
		if ok.DataAddr == "" {
			_, port, _ := net.SplitHostPort(s.lis().PlainListen)
			ok.DataAddr = ":" + port // agent fills in the server host
		}
	}

	// Replace any previous session of this client.
	s.reg.mu.Lock()
	old := s.reg.sessions[cl.ID]
	s.reg.sessions[cl.ID] = se
	s.reg.mu.Unlock()
	if old != nil {
		s.log.Info("replacing previous session", "client", cl.Name, "old", old.id)
		s.dropSession(old)
	}

	ctrl.SetReadDeadline(time.Time{})
	if err := se.send(proto.TypeHelloOK, ok); err != nil {
		s.dropSession(se)
		return
	}
	s.st.TouchClient(cl.ID, hello.Hostname, hello.OS, hello.Arch, hello.AgentVersion, peer)
	s.met.sessionsTotal.Add(1)
	s.audit("agent:"+cl.Name, "tunnel.connect", "session", se.id, peer, "ok",
		fmt.Sprintf("transport=%s mode=%s agent=%s", se.transport, mode, hello.AgentVersion))
	s.log.Info("tunnel connected", "client", cl.Name, "session", se.id, "transport", se.transport,
		"mode", mode, "peer", peer, "agent", hello.AgentVersion)

	go s.heartbeatLoop(se)
	s.controlLoop(se)

	s.dropSession(se)
	s.log.Info("tunnel disconnected", "client", cl.Name, "session", se.id)
	s.audit("agent:"+cl.Name, "tunnel.disconnect", "session", se.id, peer, "ok", "")
}

// dropSession closes a session and removes its instances.
func (s *Server) dropSession(se *session) {
	se.close()
	s.reg.mu.Lock()
	if s.reg.sessions[se.clientID] == se {
		delete(s.reg.sessions, se.clientID)
	}
	s.reg.mu.Unlock()
	for _, sv := range s.reg.serviceList() {
		sv.mu.Lock()
		for id, in := range sv.instances {
			if in.sess == se {
				delete(sv.instances, id)
				in.remove()
			}
		}
		sv.mu.Unlock()
	}
	s.st.SeenClient(se.clientID)
}

func (s *Server) heartbeatLoop(se *session) {
	iv := s.cfg.Tunnel.Heartbeat
	t := time.NewTicker(iv)
	defer t.Stop()
	var seq uint64
	for {
		select {
		case <-se.closed:
			return
		case <-t.C:
			if time.Since(time.Unix(0, se.lastSeen.Load())) > 3*iv {
				s.log.Warn("tunnel heartbeat timeout", "client", se.clientName, "session", se.id)
				se.close()
				return
			}
			seq++
			if err := se.send(proto.TypeHeartbeat, proto.Heartbeat{Seq: seq, SentUnix: time.Now().UnixNano()}); err != nil {
				se.close()
				return
			}
		}
	}
}

func (s *Server) controlLoop(se *session) {
	for {
		env, err := proto.ReadMsg(se.ctrlStream)
		if err != nil {
			return
		}
		se.lastSeen.Store(time.Now().UnixNano())
		switch env.Type {
		case proto.TypeHeartbeat:
			var hb proto.Heartbeat
			if env.Decode(&hb) == nil {
				se.send(proto.TypeHeartbeatAck, proto.HeartbeatAck(hb))
			}
		case proto.TypeHeartbeatAck:
			var ack proto.HeartbeatAck
			if env.Decode(&ack) == nil {
				se.rttNanos.Store(time.Now().UnixNano() - ack.SentUnix)
			}
		case proto.TypeRegister:
			var reg proto.Register
			if err := env.Decode(&reg); err != nil {
				se.send(proto.TypeError, proto.ErrorMsg{Code: "bad_request", Message: err.Error()})
				continue
			}
			if len(reg.Services) > 256 {
				se.send(proto.TypeError, proto.ErrorMsg{Code: "limit", Message: "too many services"})
				continue
			}
			se.reqMu.Lock()
			se.requested = reg.Services
			se.reqMu.Unlock()
			res := s.applyRegistrations(se)
			se.send(proto.TypeRegisterResult, proto.RegisterResult{Results: res})
		case proto.TypeRenew:
			var rn proto.Renew
			if err := env.Decode(&rn); err != nil {
				continue
			}
			se.send(proto.TypeRenewResult, s.renew(se, rn))
		case proto.TypeHealthReport:
			var hr proto.HealthReport
			if env.Decode(&hr) == nil {
				s.agentHealth(se, hr)
			}
		case proto.TypeError:
			var em proto.ErrorMsg
			env.Decode(&em)
			s.log.Warn("agent error", "client", se.clientName, "code", em.Code, "msg", em.Message)
		default:
			se.send(proto.TypeError, proto.ErrorMsg{Code: "unknown_type", Message: env.Type})
		}
	}
}

func (s *Server) renew(se *session, rn proto.Renew) proto.RenewResult {
	cl, err := s.st.GetClient(se.clientID)
	if err != nil || cl.Status != "active" {
		return proto.RenewResult{Error: "client not active"}
	}
	cert, certPEM, err := s.ca.SignClientCSR([]byte(rn.CSR), cl.ID, s.cfg.Tunnel.ClientCertTTL)
	if err != nil {
		return proto.RenewResult{Error: err.Error()}
	}
	// The current certificate stays valid for an hour so the agent can
	// reconnect with either.
	if err := s.st.SetClientCert(cl.ID, pki.SerialHex(cert), cert.NotAfter.Unix(), time.Hour); err != nil {
		return proto.RenewResult{Error: "internal error"}
	}
	s.audit("agent:"+cl.Name, "client.cert_renew", "client", cl.ID, se.peer, "ok", "serial "+pki.SerialHex(cert))
	return proto.RenewResult{Cert: string(certPEM)}
}

// applyRegistrations (re)evaluates the session's requested services against
// the grants and creates, updates or removes instances.
func (s *Server) applyRegistrations(se *session) []proto.RegisterItem {
	if !se.alive() {
		return nil
	}
	se.reqMu.Lock()
	req := append([]proto.ServiceRegistration(nil), se.requested...)
	se.reqMu.Unlock()

	var results []proto.RegisterItem
	keep := map[string]bool{}
	changed := false
	for _, r := range req {
		item := proto.RegisterItem{Service: r.Service}
		sv := s.reg.service(r.Service)
		if sv == nil {
			it, ch := s.registrationRequest(se, r, nil)
			changed = changed || ch
			results = append(results, it)
			continue
		}
		def := sv.def.Load()
		// First definition wins: an agent that asks for other public
		// ports than the service has is refused.
		if len(r.Endpoints) > 0 {
			cur, _ := s.serviceEndpoints(def.ID)
			if !sameEndpoints(r.Endpoints, cur) {
				var others []string
				grants, _ := s.st.ListGrants(def.ID, "")
				for _, g := range grants {
					if g.ClientID == se.clientID {
						continue
					}
					name := g.ClientID
					if c, err := s.st.GetClient(g.ClientID); err == nil {
						name = c.Name
					}
					others = append(others, name)
				}
				if len(others) == 0 {
					// Only this agent serves it: the new ports are a request
					// for the administrator to move the service.
					it, ch := s.portsRequest(se, r, def, cur)
					changed = changed || ch
					results = append(results, it)
					continue
				}
				item.Error = fmt.Sprintf("service %s already exists on this server with public ports %s, served by %s; this agent asks for %s. "+
					"To publish this machine's service on its own ports, give it another name (e.g. %s-%s); to serve %s as well, use the same ports or none.",
					def.Name, describeEndpoints(cur), strings.Join(others, ", "), describeEndpoints(r.Endpoints), def.Name, se.clientName, def.Name)
				results = append(results, item)
				continue
			}
		}
		g, err := s.st.GetGrant(def.ID, se.clientID)
		if err != nil {
			it, ch := s.registrationRequest(se, r, def)
			changed = changed || ch
			results = append(results, it)
			continue
		}
		if !g.Enabled {
			item.Error = "this client is disabled for the service by the administrator"
			results = append(results, item)
			continue
		}
		// The agent must prove it holds this grant's service token.
		key, _ := s.st.GrantKey(def.ID, se.clientID)
		if key == "" || !proto.ProofEqual(r.Proof, proto.ServiceProof(key, "agent", se.id, se.clientID, r.Service)) {
			item.TokenRequired = true
			if r.Proof == "" {
				item.Error = "enter the service token the server administrator gives you for this service and server"
			} else {
				item.Error = "the service token does not match (it was renewed on the server, or belongs to another client or service)"
			}
			if key != "" && !s.cfg.Tunnel.ManualServiceTokens {
				// Approved: hand the agent its token over this authenticated session.
				item.ServiceToken = proto.FormatServiceToken(r.Service, key)
				item.Error = "service token sent to the agent"
				if prev, _ := se.denied.Swap(r.Service, item.Error); prev != item.Error {
					s.audit("agent:"+se.clientName, "service.token_sent", "service", def.Name, se.peer, "ok", "service token delivered to the agent")
				}
			} else if prev, _ := se.denied.Swap(r.Service, item.Error); prev != item.Error {
				s.audit("agent:"+se.clientName, "service.token", "service", def.Name, se.peer, "denied", item.Error)
			}
			results = append(results, item)
			continue
		}
		se.denied.Delete(r.Service)
		item.ServerProof = proto.ServiceProof(key, "server", se.id, se.clientID, r.Service)
		s.updateDefinerSSH(se, r, def)
		if _, _, err := net.SplitHostPort(r.Target); err != nil {
			item.Error = "invalid target: " + err.Error()
			results = append(results, item)
			continue
		}
		mode := r.DataMode
		if mode == "" {
			mode = se.mode
		}
		switch mode {
		case proto.ModeEncrypt, proto.ModeIntegrity:
			mode = proto.ModeEncrypt // the proxy engine carries integrity like encrypt (TLS)
		case proto.ModeNone:
			if !se.plainAllowed {
				item.Error = "unencrypted data (mode none) is not allowed for this client (server Clients > allowed modes)"
				if s.lis().PlainListen == "" {
					item.Error = "unencrypted data (mode none) needs the server's plain-data listener, which is off (server Settings > Listeners)"
				}
				results = append(results, item)
				s.audit("agent:"+se.clientName, "service.register", "service", def.Name, se.peer, "denied", "data mode none not allowed")
				continue
			}
		default:
			item.Error = "unknown data mode " + mode
			results = append(results, item)
			continue
		}
		id := se.clientID + "/" + def.ID
		keep[id] = true
		sv.mu.Lock()
		in, exists := sv.instances[id]
		if !exists || in.sess != se {
			if exists {
				in.remove()
			}
			in = &instance{id: id, svc: sv, sess: se, stop: make(chan struct{})}
			sv.instances[id] = in
			go s.healthLoop(in)
			s.log.Info("instance registered", "service", def.Name, "client", se.clientName, "target", r.Target)
			s.audit("agent:"+se.clientName, "service.register", "service", def.Name, se.peer, "ok", "target "+r.Target)
		}
		in.hmu.Lock()
		in.target = r.Target
		in.labels = r.Labels
		in.mode = mode
		in.hmu.Unlock()
		in.weight.Store(int64(effectiveWeight(g.Weight, r.Weight)))
		in.maxConn.Store(int64(g.MaxConns))
		in.drain.Store(g.Draining)
		sv.mu.Unlock()
		item.Accepted, item.InstanceID, item.DataMode = true, id, mode
		results = append(results, item)
	}
	// Remove instances of this session that are no longer requested/granted.
	for _, sv := range s.reg.serviceList() {
		sv.mu.Lock()
		for id, in := range sv.instances {
			if in.sess == se && !keep[id] {
				delete(sv.instances, id)
				in.remove()
				s.log.Info("instance removed", "service", sv.def.Load().Name, "client", se.clientName)
			}
		}
		sv.mu.Unlock()
	}
	if changed {
		go s.Reload() // services or grants were created by auto-approval
	}
	return results
}

func (s *Server) agentHealth(se *session, hr proto.HealthReport) {
	sv := s.reg.service(hr.Service)
	if sv == nil {
		return
	}
	sv.mu.RLock()
	in := sv.instances[se.clientID+"/"+sv.def.Load().ID]
	sv.mu.RUnlock()
	if in == nil || in.sess != se {
		return
	}
	v := hr.Healthy
	in.hmu.Lock()
	in.agentHealthy = &v
	if !v {
		in.lastErr = "agent: " + hr.Detail
	}
	in.hmu.Unlock()
}

// ---- plain data connections (mode none) ---------------------------------------------

func (s *Server) servePlainData(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.lis().PlainListen)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go s.handlePlain(c)
	}
}

func (s *Server) handlePlain(c net.Conn) {
	if !s.permitted("tunnel", c.RemoteAddr()) {
		c.Close()
		return
	}
	setKeepAlive(c)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	env, err := proto.ReadMsg(c)
	if err != nil || env.Type != proto.TypeDataAttach {
		c.Close()
		return
	}
	var da proto.DataAttach
	if env.Decode(&da) != nil {
		c.Close()
		return
	}
	var se *session
	for _, x := range s.reg.sessionList() {
		if x.id == da.SessionID {
			se = x
		}
	}
	if se == nil || se.ticket == "" ||
		subtle.ConstantTimeCompare([]byte(se.ticket), []byte(da.Ticket)) != 1 {
		s.met.authFailures.Add(1)
		s.audit("agent", "tunnel.data_attach", "session", da.SessionID, c.RemoteAddr().String(), "denied", "bad ticket")
		c.Close()
		return
	}
	// One attach per ticket. A reconnecting agent gets a new session.
	se.dataMu.Lock()
	if se.plain != nil {
		se.dataMu.Unlock()
		c.Close()
		return
	}
	se.ticket = ""
	// Confirm before yamux owns the connection, so the agent reads the
	// reply ahead of any yamux frame.
	if err := proto.WriteMsg(c, proto.TypeDataAttachOK, nil); err != nil {
		se.dataMu.Unlock()
		c.Close()
		return
	}
	c.SetDeadline(time.Time{})
	ys, err := transport.NewYamuxServer(c, "tcp", s.cfg.Tunnel.Heartbeat)
	if err != nil {
		se.dataMu.Unlock()
		c.Close()
		return
	}
	se.plain = ys
	se.dataMu.Unlock()
	c.SetDeadline(time.Time{})
	s.log.Info("plain data connection attached", "client", se.clientName, "session", se.id)
	go func() {
		select {
		case <-ys.Done():
			se.close()
		case <-se.closed:
			ys.Close()
		}
	}()
}

func newSessionID() string { return store.NewID("ss_") }

func setKeepAlive(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(30 * time.Second)
		tc.SetNoDelay(true)
	}
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}

// effectiveWeight is the instance weight used for load balancing: the
// administrator's grant weight when set (1..1000), otherwise the weight the
// agent asks for (clamped to 1..1000), otherwise 1.
func effectiveWeight(grant, agent int) int {
	w := grant
	if w <= 0 {
		w = agent
	}
	return max(1, min(w, 1000))
}
