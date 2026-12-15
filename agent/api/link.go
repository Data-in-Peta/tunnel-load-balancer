// Organization: Data in Peta
// Author: Arpana Shrivastva

package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/cryptoinfo"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/pki"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/transport"
)

// link is the tunnel to one TunnelLB server. Each server has its own
// identity, session and service set; a stream that arrives from a server is
// only ever relayed to a service published through that server.
type link struct {
	a    *Agent
	name string
	log  *slog.Logger

	mu       sync.Mutex
	status   ServerStatus
	lastGood string // transport that last worked (auto mode)
	sessID   string
	clientID string
	verified sync.Map // service -> true once the server proved the service token (this session)

	ctlMu       sync.Mutex
	curSend     func(string, any) error // control-stream sender of the live session
	sessCancel  context.CancelFunc
	paused      atomic.Bool
	connectedAt atomic.Int64 // UnixNano of the last session that got as far as "connected"
	plainActive atomic.Bool
	plainWanted atomic.Bool
	wake        chan struct{}

	stop context.CancelFunc
	done chan struct{}
}

func newLink(a *Agent, sv ServerConfig) *link {
	return &link{a: a, name: sv.Name, log: a.log.With("server_name", sv.Name),
		status: ServerStatus{Name: sv.Name, Server: sv.Address, State: "starting"}, wake: make(chan struct{}, 1),
		done: make(chan struct{})}
}

func (l *link) setStatus(f func(*ServerStatus)) {
	l.mu.Lock()
	f(&l.status)
	l.mu.Unlock()
	l.a.publish()
}

func (l *link) snapshot() ServerStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.status
	st.Paused = l.paused.Load()
	st.Services = make(map[string]string, len(l.status.Services))
	for k, v := range l.status.Services {
		st.Services[k] = v
	}
	return st
}

// conf is this link's server entry with the agent defaults applied.
func (l *link) conf() (address, transport, dataMode string) {
	l.a.cfgMu.RLock()
	defer l.a.cfgMu.RUnlock()
	sv, _ := l.a.cfg.ServerByName(l.name)
	transport = sv.Transport
	if transport == "" {
		transport = l.a.cfg.Transport
	}
	return sv.Address, transport, l.a.cfg.DataMode
}

// security: the encryption profile of the tunnel to this server: the one
// chosen for it, else from the agent's default data mode (none -> tunnel
// only; encrypt or unset -> fast, as before).
func (l *link) security() string {
	l.a.cfgMu.RLock()
	defer l.a.cfgMu.RUnlock()
	sv, _ := l.a.cfg.ServerByName(l.name)
	if p, err := cryptoinfo.NormProfile(sv.Security); err == nil && p != "" {
		return p
	}
	if l.a.cfg.DataMode == proto.ModeNone {
		return cryptoinfo.ProfileNone
	}
	return cryptoinfo.ProfileFast
}

// effMode: a service's data mode through this server. Its own setting
// wins; otherwise the server's profile decides (none = tunnel only).
func (l *link) effMode(s *ServiceConfig) string {
	switch s.DataMode {
	case proto.ModeNone:
		return proto.ModeNone
	case proto.ModeEncrypt, proto.ModeIntegrity:
		return proto.ModeEncrypt
	}
	if l.security() == cryptoinfo.ProfileNone {
		return proto.ModeNone
	}
	return proto.ModeEncrypt
}

// services published through this server (enabled ones only).
func (l *link) services() []ServiceConfig {
	var out []ServiceConfig
	for _, s := range l.a.Services() {
		if s.OnServer(l.name) && !s.Disabled {
			out = append(out, s)
		}
	}
	return out
}

func (l *link) service(name string) *ServiceConfig {
	for _, s := range l.services() {
		if s.Name == name {
			return &s
		}
	}
	return nil
}

func (l *link) wantPlain() bool {
	for _, s := range l.services() {
		if l.effMode(&s) == proto.ModeNone {
			return true
		}
	}
	return l.security() == cryptoinfo.ProfileNone
}

func (l *link) tlsConfig() (*tls.Config, *x509.Certificate, error) {
	l.a.cfgMu.RLock()
	cert, leaf, pool, err := l.a.cfg.loadIdentity(l.name)
	l.a.cfgMu.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	addr, _, _ := l.conf()
	host, _, _ := net.SplitHostPort(addr)
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: cryptoinfo.CurvesFor(l.security()),
		Certificates:     []tls.Certificate{cert},
		RootCAs:          pool,
		ServerName:       host,
		NextProtos:       []string{proto.ALPNTunnel},
	}, leaf, nil
}

// run keeps the tunnel up until ctx ends, reconnecting with exponential
// backoff and jitter.
func (l *link) run(ctx context.Context) {
	backoff := time.Second
	for {
		if l.paused.Load() {
			l.setStatus(func(s *ServerStatus) { s.State = "paused"; s.Transport = "" })
			select {
			case <-ctx.Done():
				l.setStatus(func(s *ServerStatus) { s.State = "stopped" })
				return
			case <-l.wake:
			}
			continue
		}
		_, noCert := os.Stat(l.a.cfg.certPath(l.name))
		_, noJoin := os.Stat(l.a.cfg.joinPath(l.name))
		if noCert != nil && noJoin != nil {
			// No identity with this server yet: ask to join (no token); its
			// administrator approves this machine under Requests.
			l.a.cfgMu.RLock()
			cfg := *l.a.cfg
			l.a.cfgMu.RUnlock()
			rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			resp, err := RequestJoin(rctx, &cfg, l.name)
			cancel()
			if err == nil {
				l.log.Info("asked the server to let this machine join", "code", resp.Code)
				noJoin = nil
			} else {
				l.setStatus(func(s *ServerStatus) {
					s.State, s.LastError = "backoff", "not enrolled; asking the server to let this machine join failed: "+err.Error()
				})
				select {
				case <-ctx.Done():
					l.setStatus(func(s *ServerStatus) { s.State = "stopped" })
					return
				case <-l.wake:
				case <-time.After(backoff):
				}
				if backoff < time.Minute {
					backoff *= 2
				}
				continue
			}
		}
		if noJoin == nil {
			if !l.awaitJoin(ctx) {
				l.setStatus(func(s *ServerStatus) { s.State = "stopped" })
				return
			}
			backoff = time.Second
			continue
		}
		start := time.Now()
		sctx, cancel := context.WithCancel(ctx)
		l.ctlMu.Lock()
		l.sessCancel = cancel
		l.ctlMu.Unlock()
		err := l.session(sctx)
		if err != nil && strings.Contains(err.Error(), "certificate signed by unknown authority") {
			err = fatalError{"this address answers with another server's certificate authority: it is a different TunnelLB server " +
				"than the one this machine enrolled with; use Re-enroll to ask it to let this machine join"}
		} else if err != nil && certRefused(err) {
			// The server checks its client list during the TLS handshake and
			// can only answer "bad certificate": say what that means.
			err = fatalError{"the server no longer accepts this machine's certificate (its client was deleted, revoked " +
				"or re-enrolled elsewhere on that server): use Re-enroll to ask to join again"}
		}
		requested := ctx.Err() == nil && sctx.Err() != nil
		cancel()
		if requested {
			backoff = time.Second // reconnect or pause asked for
			continue
		}
		if ctx.Err() != nil {
			l.setStatus(func(s *ServerStatus) { s.State = "stopped" })
			return
		}
		var fatal fatalError
		switch {
		case errors.As(err, &fatal):
			l.log.Error("server refused the agent", "err", err)
			backoff = 5 * time.Minute
		case l.connectedAt.Load() >= start.UnixNano() || time.Since(start) > time.Minute:
			// This session worked: start again from the shortest wait. A
			// long wait left over from earlier failures (e.g. 5 minutes
			// after a refused certificate, then a re-enroll) must not delay
			// the reconnect after a server restart.
			backoff = time.Second
		}
		wait := backoff/2 + time.Duration(rand.Int64N(int64(backoff/2)+1))
		l.log.Warn("tunnel down, reconnecting", "err", err, "in", wait.Round(time.Millisecond))
		l.setStatus(func(s *ServerStatus) {
			s.State, s.LastError, s.Transport, s.ActiveStreams = "backoff", fmt.Sprint(err), "", 0
			s.Cipher, s.Offload, s.KeyExchange = "", "", ""
		})
		select {
		case <-ctx.Done():
			l.setStatus(func(s *ServerStatus) { s.State = "stopped" })
			return
		case <-l.wake:
		case <-time.After(wait):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

// certRefused: the server rejected our client certificate in the handshake.
func certRefused(err error) bool {
	m := err.Error()
	return strings.Contains(m, "tls: bad certificate") || strings.Contains(m, "tls: certificate revoked") ||
		strings.Contains(m, "tls: unknown certificate")
}

type fatalError struct{ msg string }

func (f fatalError) Error() string { return f.msg }

// connect establishes the mutual-TLS session (QUIC first in auto mode).
func (l *link) connect(ctx context.Context, tc *tls.Config, hb time.Duration) (transport.Session, error) {
	addr, tr, _ := l.conf()
	order := []string{"quic", "tls"}
	switch tr {
	case "quic":
		order = []string{"quic"}
	case "tls":
		order = []string{"tls"}
	default:
		if l.lastGood == "tls" {
			order = []string{"tls", "quic"}
		}
	}
	var errs []string
	for _, t := range order {
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		var s transport.Session
		var err error
		if t == "quic" {
			var c *quic.Conn
			c, err = quic.DialAddr(dctx, addr, tc.Clone(), transport.QUICConfig(hb))
			if err == nil {
				s = transport.NewQUIC(c)
			}
		} else {
			d := &tls.Dialer{NetDialer: &net.Dialer{KeepAlive: 30 * time.Second}, Config: tc.Clone()}
			var nc net.Conn
			nc, err = d.DialContext(dctx, "tcp", addr)
			if err == nil {
				s, err = transport.NewYamuxClient(nc, "tls", hb)
			}
		}
		cancel()
		if err == nil {
			l.lastGood = t
			return s, nil
		}
		errs = append(errs, t+": "+err.Error())
	}
	return nil, errors.New(strings.Join(errs, "; "))
}

func (l *link) session(ctx context.Context) error {
	l.setStatus(func(s *ServerStatus) { s.State = "connecting" })
	tc, leaf, err := l.tlsConfig()
	if err != nil {
		l.setStatus(func(s *ServerStatus) { s.Enrolled = false })
		return err
	}
	l.setStatus(func(s *ServerStatus) {
		s.Enrolled, s.CertNotAfter, s.ClientID = true, leaf.NotAfter.Unix(), leaf.Subject.CommonName
	})
	hb := 10 * time.Second
	ts, err := l.connect(ctx, tc, hb)
	if err != nil {
		return err
	}
	defer ts.Close()

	ctrl, err := ts.OpenStream(ctx)
	if err != nil {
		return err
	}
	hostname, _ := os.Hostname()
	addr, _, _ := l.conf()
	// session data mode: the server's profile (none = tunnel only)
	mode := proto.ModeEncrypt
	if l.security() == cryptoinfo.ProfileNone {
		mode = proto.ModeNone
	}
	wantPlain := l.wantPlain()
	if err := proto.WriteMsg(ctrl, proto.TypeHello, proto.Hello{Version: proto.Version, AgentVersion: Version,
		Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH, Transport: ts.Kind(), DataMode: mode,
		PreviousSession: l.sessID, PlainData: wantPlain}); err != nil {
		return err
	}
	ctrl.SetReadDeadline(time.Now().Add(15 * time.Second))
	env, err := proto.ReadMsg(ctrl)
	if err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	if env.Type == proto.TypeError {
		var em proto.ErrorMsg
		env.Decode(&em)
		if em.Fatal {
			if em.Code == "identity" {
				return fatalError{em.Message}
			}
			return fatalError{em.Code + ": " + em.Message}
		}
		return errors.New(em.Message)
	}
	var ok proto.HelloOK
	if env.Type != proto.TypeHelloOK || env.Decode(&ok) != nil {
		return errors.New("unexpected reply to HELLO")
	}
	ctrl.SetReadDeadline(time.Time{})
	l.mu.Lock()
	l.sessID, l.clientID = ok.SessionID, ok.ClientID
	l.mu.Unlock()
	l.verified.Clear()
	if ok.HeartbeatInterval > 0 {
		hb = time.Duration(ok.HeartbeatInterval) * time.Millisecond
	}

	// The plain data connection carries the services in mode none.
	var plain transport.Session
	var plainDone <-chan struct{}
	plainNote := ""
	retryPlain := false
	defer func() {
		if plain != nil {
			plain.Close()
		}
	}()
	if ok.DataTicket != "" {
		plain, err = l.attachPlain(ctx, ok)
		if err != nil {
			// Keep the encrypted services up; only the mode-none ones wait.
			plainNote = fmt.Sprintf("plain data connection failed (%v): services in mode none are unavailable until it works; retrying", err)
			l.log.Warn("plain data connection failed; encrypted services stay up", "err", err)
			plain, retryPlain = nil, true
		} else {
			plainDone = plain.Done()
		}
	} else if wantPlain {
		plainNote = "the server does not allow unencrypted services for this client; they stay unavailable"
		l.log.Warn(plainNote)
	}
	l.plainActive.Store(plain != nil)
	l.plainWanted.Store(wantPlain)

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wmu sync.Mutex
	send := func(typ string, body any) error {
		wmu.Lock()
		defer wmu.Unlock()
		ctrl.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return proto.WriteMsg(ctrl, typ, body)
	}

	l.connectedAt.Store(time.Now().UnixNano())
	l.log.Info("tunnel connected", "server", addr, "transport", ts.Kind(), "mode", ok.DataMode, "plain", plain != nil,
		"session", ok.SessionID, "client", ok.ClientName)
	cipher, kex := "", ""
	if t, ok := ts.(interface{ TLS() tls.ConnectionState }); ok {
		cipher, kex = cryptoinfo.TLSCipher(t.TLS()), cryptoinfo.KeyExchange(t.TLS())
	}
	l.setStatus(func(s *ServerStatus) {
		s.State, s.Transport, s.DataMode, s.SessionID = "connected", ts.Kind(), ok.DataMode, ok.SessionID
		s.Cipher, s.Offload, s.KeyExchange = cipher, cryptoinfo.TunnelOffload(cipher), kex
		s.Security = l.security()
		s.ClientName, s.ClientID, s.ConnectedAt, s.LastError = ok.ClientName, ok.ClientID, time.Now().Unix(), plainNote
		s.PlainData = plain != nil
	})

	if err := l.register(send); err != nil {
		return err
	}
	l.ctlMu.Lock()
	l.curSend = send
	l.ctlMu.Unlock()
	defer func() {
		l.ctlMu.Lock()
		l.curSend = nil
		l.ctlMu.Unlock()
	}()

	var streams atomic.Int64
	go l.acceptStreams(sctx, ts, &streams, proto.ModeEncrypt)
	if plain != nil {
		go l.acceptStreams(sctx, plain, &streams, proto.ModeNone)
	}
	go l.heartbeats(sctx, send, hb)
	go l.healthReports(sctx, send)
	go l.renewLoop(sctx, send, leaf)

	lastSeen := time.Now()
	errc := make(chan error, 1)
	msgs := make(chan proto.Envelope, 16)
	go func() {
		for {
			env, err := proto.ReadMsg(ctrl)
			if err != nil {
				errc <- err
				return
			}
			msgs <- env
		}
	}()
	plainCh := make(chan transport.Session, 1)
	if retryPlain {
		go func() {
			for {
				select {
				case <-sctx.Done():
					return
				case <-time.After(20 * time.Second):
				}
				if p, err := l.attachPlain(sctx, ok); err == nil {
					plainCh <- p
					return
				}
			}
		}()
	}
	tick := time.NewTicker(hb)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ts.Done():
			return errors.New("tunnel closed")
		case <-plainDone:
			return errors.New("plain data connection closed")
		case p := <-plainCh:
			plain, plainDone = p, p.Done()
			l.plainActive.Store(true)
			go l.acceptStreams(sctx, p, &streams, proto.ModeNone)
			l.log.Info("plain data connection attached")
			l.setStatus(func(s *ServerStatus) { s.PlainData, s.LastError = true, "" })
		case err := <-errc:
			return err
		case <-tick.C:
			if time.Since(lastSeen) > 3*hb {
				return errors.New("server heartbeat timeout")
			}
			l.setStatus(func(s *ServerStatus) { s.ActiveStreams = streams.Load() })
		case env := <-msgs:
			lastSeen = time.Now()
			if err := l.handle(env, send); err != nil {
				return err
			}
		}
	}
}

func (l *link) handle(env proto.Envelope, send func(string, any) error) error {
	switch env.Type {
	case proto.TypeHeartbeat:
		var hb proto.Heartbeat
		if env.Decode(&hb) == nil {
			send(proto.TypeHeartbeatAck, proto.HeartbeatAck(hb))
		}
	case proto.TypeHeartbeatAck:
		var ack proto.HeartbeatAck
		if env.Decode(&ack) == nil {
			rtt := float64(time.Now().UnixNano()-ack.SentUnix) / 1e6
			l.setStatus(func(s *ServerStatus) { s.RTTMS = rtt })
		}
	case proto.TypeRegisterResult:
		var rr proto.RegisterResult
		if env.Decode(&rr) == nil {
			m := map[string]string{}
			l.mu.Lock()
			prev := l.status.Services
			l.mu.Unlock()
			sess, client := l.ids()
			ts := map[string]string{}
			got := map[string]string{} // service tokens the server sent
			for i := range rr.Results {
				it := &rr.Results[i]
				if it.ServiceToken != "" {
					if svcName, _, err := proto.ParseServiceToken(it.ServiceToken); err == nil && svcName == it.Service {
						if svc := l.service(it.Service); svc != nil && svc.Tokens[l.name] != it.ServiceToken {
							got[it.Service] = it.ServiceToken
						}
					}
				}
				haveTok := false
				if svc := l.service(it.Service); svc != nil {
					haveTok = svc.Tokens[l.name] != ""
				}
				if it.Accepted {
					// Mutual check: the server must prove the same service token.
					key := ""
					if svc := l.service(it.Service); svc != nil {
						if _, k, err := proto.ParseServiceToken(svc.Tokens[l.name]); err == nil {
							key = k
						}
					}
					if key == "" || !proto.ProofEqual(it.ServerProof, proto.ServiceProof(key, "server", sess, client, it.Service)) {
						it.Accepted = false
						it.Error = "the server did not prove the service token; not serving this service through it"
						l.verified.Delete(it.Service)
						ts[it.Service] = "server_unproven"
						if !haveTok {
							ts[it.Service] = "missing"
						}
					} else {
						l.verified.Store(it.Service, true)
						ts[it.Service] = "verified"
					}
				} else {
					l.verified.Delete(it.Service)
					switch {
					case it.TokenRequired && haveTok:
						ts[it.Service] = "mismatch"
					case it.TokenRequired:
						ts[it.Service] = "missing"
					case it.Pending:
						ts[it.Service] = "pending"
					default:
						ts[it.Service] = "n/a"
					}
				}
				switch {
				case it.Accepted:
					m[it.Service] = "accepted (" + it.DataMode + ")"
				case it.Pending:
					m[it.Service] = "pending approval: " + it.Error
				case it.TokenRequired:
					m[it.Service] = "token required: " + it.Error
				default:
					m[it.Service] = "rejected: " + it.Error
				}
				if prev[it.Service] == m[it.Service] {
					continue // the server re-sends results on every reload; log changes only
				}
				switch {
				case it.Accepted:
					l.log.Info("service registered", "service", it.Service)
				case it.Pending:
					l.log.Info("service waiting for approval", "service", it.Service, "detail", it.Error)
				case it.TokenRequired:
					l.log.Warn("service waits for its service token", "service", it.Service, "detail", it.Error)
				default:
					l.log.Warn("service rejected", "service", it.Service, "reason", it.Error)
				}
			}
			l.setStatus(func(s *ServerStatus) { s.Services, s.TokenStates = m, ts })
			if len(got) > 0 {
				go l.saveServiceTokens(got)
			}
		}
	case proto.TypeConfigUpdate:
		var cu proto.ConfigUpdate
		if env.Decode(&cu) == nil {
			l.log.Info("server config update", "draining", cu.Draining, "message", cu.Message)
			l.setStatus(func(s *ServerStatus) { s.Draining = cu.Draining })
		}
	case proto.TypeRenewResult:
		var rr proto.RenewResult
		if env.Decode(&rr) == nil {
			if rr.Error != "" {
				l.log.Warn("certificate renewal failed", "err", rr.Error)
			} else if err := l.installRenewed(rr.Cert); err != nil {
				l.log.Error("installing renewed certificate", "err", err)
			} else {
				l.log.Info("client certificate renewed")
			}
		}
	case proto.TypeError:
		var em proto.ErrorMsg
		env.Decode(&em)
		l.log.Warn("server error", "code", em.Code, "msg", em.Message)
		if em.Fatal {
			return fatalError{em.Code + ": " + em.Message}
		}
	}
	return nil
}

func (l *link) attachPlain(ctx context.Context, ok proto.HelloOK) (transport.Session, error) {
	addr := ok.DataAddr
	if strings.HasPrefix(addr, ":") {
		srv, _, _ := l.conf()
		host, _, _ := net.SplitHostPort(srv)
		addr = net.JoinHostPort(host, addr[1:])
	}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := proto.WriteMsg(c, proto.TypeDataAttach, proto.DataAttach{SessionID: ok.SessionID, Ticket: ok.DataTicket}); err != nil {
		c.Close()
		return nil, err
	}
	env, err := proto.ReadMsg(c)
	if err != nil || env.Type != proto.TypeDataAttachOK {
		c.Close()
		return nil, fmt.Errorf("attach refused: %v", err)
	}
	c.SetDeadline(time.Time{})
	return transport.NewYamuxClient(c, "tcp", 10*time.Second)
}

func (l *link) heartbeats(ctx context.Context, send func(string, any) error, iv time.Duration) {
	t := time.NewTicker(iv)
	defer t.Stop()
	var seq uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			seq++
			send(proto.TypeHeartbeat, proto.Heartbeat{Seq: seq, SentUnix: time.Now().UnixNano()})
		}
	}
}

// saveServiceTokens stores the service tokens this server sent for its
// approved services and registers again with them.
func (l *link) saveServiceTokens(got map[string]string) {
	err := l.a.updateConfig(func(c *Config) {
		for i := range c.Services {
			tok, ok := got[c.Services[i].Name]
			if !ok {
				continue
			}
			m := make(map[string]string, len(c.Services[i].Tokens)+1)
			for k, v := range c.Services[i].Tokens {
				m[k] = v
			}
			m[l.name] = tok
			c.Services[i].Tokens = m
		}
	})
	if err != nil {
		l.log.Error("saving service tokens from the server", "err", err)
		return
	}
	for name := range got {
		l.log.Info("service token received from the server", "service", name)
	}
	if err := l.servicesChanged(); err != nil {
		l.log.Warn("re-register after receiving service tokens", "err", err)
	}
}

// register sends this server's service set on the control stream.
func (l *link) register(send func(string, any) error) error {
	regs := []proto.ServiceRegistration{}
	sess, client := l.ids()
	for _, s := range l.services() {
		proof := ""
		if tok := s.Tokens[l.name]; tok != "" {
			if _, key, err := proto.ParseServiceToken(tok); err == nil {
				proof = proto.ServiceProof(key, "agent", sess, client, s.Name)
			}
		}
		regs = append(regs, proto.ServiceRegistration{Service: s.Name, Target: s.Target, Protocol: "tcp",
			Weight: s.Weight, Labels: s.Labels, DataMode: l.effMode(&s), Endpoints: s.Endpoints,
			SSHUser: s.SSHUser, SSHPassHash: s.SSHPasswordHash, Proof: proof})
	}
	return send(proto.TypeRegister, proto.Register{Services: regs})
}

// servicesChanged re-registers on the live session, or reconnects when the
// need for the plain data connection changed.
func (l *link) servicesChanged() error {
	if l.wantPlain() != l.plainWanted.Load() {
		l.reconnect()
		return nil
	}
	l.ctlMu.Lock()
	send := l.curSend
	l.ctlMu.Unlock()
	if send != nil {
		return l.register(send)
	}
	return nil
}

func (l *link) reconnect() {
	l.ctlMu.Lock()
	if l.sessCancel != nil {
		l.sessCancel()
	}
	l.ctlMu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func (l *link) setPaused(p bool) {
	l.paused.Store(p)
	l.reconnect()
}

func (l *link) acceptStreams(ctx context.Context, data transport.Session, n *atomic.Int64, channel string) {
	for {
		st, err := data.AcceptStream(ctx)
		if err != nil {
			return
		}
		go l.handleStream(ctx, st, n, channel)
	}
}

// handleStream serves one stream. channel is the data mode of the
// connection it arrived on; a service configured for encryption is never
// served over the plain connection, and a service is only served to the
// servers it is published through.
func (l *link) handleStream(ctx context.Context, st transport.Stream, n *atomic.Int64, channel string) {
	st.SetReadDeadline(time.Now().Add(15 * time.Second))
	var hdr proto.StreamOpen
	if err := proto.ReadFrame(st, &hdr); err != nil {
		st.Close()
		return
	}
	reply := func(r proto.StreamReply) error {
		st.SetWriteDeadline(time.Now().Add(10 * time.Second))
		err := proto.WriteFrame(st, r)
		st.SetWriteDeadline(time.Time{})
		return err
	}
	svc := l.service(hdr.Service)
	if svc == nil {
		reply(proto.StreamReply{Error: "service not published to this server by the agent"})
		st.Close()
		return
	}
	// The server may open a stream (its first health check) right after it
	// accepted the registration, before its answer has been processed here.
	verified := false
	for i := 0; i < 60 && !verified; i++ {
		if _, ok := l.verified.Load(svc.Name); ok {
			verified = true
		} else {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !verified {
		reply(proto.StreamReply{Error: "service token not verified with this server"})
		st.Close()
		return
	}
	if channel == proto.ModeNone && l.effMode(svc) != proto.ModeNone {
		l.log.Warn("refused a stream for an encrypted service on the plain connection", "service", svc.Name)
		reply(proto.StreamReply{Error: "service requires the encrypted channel"})
		st.Close()
		return
	}
	timeout := svc.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if hdr.TimeoutMS > 0 && time.Duration(hdr.TimeoutMS)*time.Millisecond < timeout {
		timeout = time.Duration(hdr.TimeoutMS) * time.Millisecond
	}
	start := time.Now()
	c, err := net.DialTimeout("tcp", svc.Target, timeout)
	if err != nil {
		reply(proto.StreamReply{Error: err.Error()})
		st.Close()
		return
	}
	if err := reply(proto.StreamReply{OK: true, DialMS: time.Since(start).Milliseconds()}); err != nil || hdr.Kind == proto.StreamHealth {
		c.Close()
		st.Close()
		return
	}
	st.SetReadDeadline(time.Time{})
	n.Add(1)
	defer n.Add(-1)
	transport.Relay(ctx, st, transport.ConnStream(c), nil, nil, nil, 0)
}

// healthReports probes this server's services with health_report enabled.
func (l *link) healthReports(ctx context.Context, send func(string, any) error) {
	last := map[string]bool{}
	lastSent := map[string]time.Time{}
	for {
		next := 30 * time.Second
		for _, s := range l.services() {
			if !s.HealthReport {
				continue
			}
			iv := s.HealthInterval
			if iv <= 0 {
				iv = 5 * time.Second
			}
			if iv < next {
				next = iv
			}
			c, err := net.DialTimeout("tcp", s.Target, 2*time.Second)
			ok := err == nil
			if c != nil {
				c.Close()
			}
			prev, seen := last[s.Name]
			if !seen || prev != ok || time.Since(lastSent[s.Name]) > 30*time.Second {
				detail := ""
				if err != nil {
					detail = err.Error()
				}
				send(proto.TypeHealthReport, proto.HealthReport{Service: s.Name, Healthy: ok, Detail: detail})
				last[s.Name], lastSent[s.Name] = ok, time.Now()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}

// renewLoop asks for a new certificate when a third of its lifetime is left.
func (l *link) renewLoop(ctx context.Context, send func(string, any) error, leaf *x509.Certificate) {
	for {
		life := leaf.NotAfter.Sub(leaf.NotBefore)
		at := leaf.NotAfter.Add(-life / 3)
		wait := time.Until(at)
		if wait < 0 {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		key, err := pki.ReadKey(l.a.cfg.keyPath(l.name))
		if err != nil {
			return
		}
		csr, err := pki.CSRForKey(key, leaf.Subject.CommonName)
		if err != nil {
			return
		}
		send(proto.TypeRenew, proto.Renew{CSR: string(csr)})
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
		if _, lf, err := l.tlsConfig(); err == nil {
			leaf = lf
		}
	}
}

func (l *link) installRenewed(certPEM string) error {
	c, err := pki.ParseCertPEM([]byte(certPEM))
	if err != nil {
		return err
	}
	key, err := pki.ReadKey(l.a.cfg.keyPath(l.name))
	if err != nil {
		return err
	}
	if _, err := tls.X509KeyPair([]byte(certPEM), pemKey(key)); err != nil {
		return fmt.Errorf("renewed certificate does not match the key: %w", err)
	}
	if err := writeFile(l.a.cfg.certPath(l.name), []byte(certPEM), 0o644); err != nil {
		return err
	}
	l.setStatus(func(s *ServerStatus) { s.CertNotAfter = c.NotAfter.Unix() })
	return nil
}

// ids returns the live session's ID and this agent's client ID there.
func (l *link) ids() (session, client string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sessID, l.clientID
}
