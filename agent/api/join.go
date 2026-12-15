// Organization: Data in Peta
// Author: Arpana Shrivastva

package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/cryptoinfo"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/pki"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
)

// Joining without a token: the agent sends a certificate request, the
// server's administrator approves it, and the agent collects its
// certificate. The server's CA is trusted on first use and pinned from then
// on; both sides show a pairing code over that CA and the agent's key, so
// the administrator can tell the request really came from this agent.

// joinState is ServerDir/join.json while a join request is open.
type joinState struct {
	RequestID string `json:"request_id"`
	CAPin     string `json:"ca_pin"`
	Code      string `json:"code"`
	Address   string `json:"address"`
	Rejected  string `json:"rejected,omitempty"` // the server's reason, once rejected
	AskedAt   int64  `json:"asked_at"`
}

// errJoinRejected: the administrator refused the request.
var errJoinRejected = errors.New("join request rejected")

func (c *Config) joinPath(server string) string {
	return filepath.Join(c.ServerDir(server), "join.json")
}

func (c *Config) readJoin(server string) (*joinState, error) {
	b, err := os.ReadFile(c.joinPath(server))
	if err != nil {
		return nil, err
	}
	var j joinState
	return &j, json.Unmarshal(b, &j)
}

func (c *Config) writeJoin(server string, j *joinState) error {
	b, _ := json.MarshalIndent(j, "", "  ")
	return writeFile(c.joinPath(server), b, 0o600)
}

// enrollDial opens an enrollment connection. With pin "" the server's CA is
// taken on first use; its pin is returned either way.
func enrollDial(ctx context.Context, address, pin string) (*tls.Conn, string, error) {
	host, _, _ := net.SplitHostPort(address)
	seen := ""
	tc := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   cryptoinfo.PQGroups,
		NextProtos:         []string{proto.ALPNEnroll},
		ServerName:         host,
		InsecureSkipVerify: true, // replaced by the pinned verification below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			want := pin
			if want == "" { // first use: the CA the server presents
				for _, r := range raw[min(1, len(raw)):] {
					if c, err := x509.ParseCertificate(r); err == nil && c.IsCA {
						want = pki.SPKIPin(c)
					}
				}
			}
			ca, err := pki.VerifyPinnedChain(raw, want, host)
			if err == nil {
				seen = pki.SPKIPin(ca)
			}
			return err
		},
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second}, Config: tc}
	nc, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, "", fmt.Errorf("connect %s: %w", address, err)
	}
	conn := nc.(*tls.Conn)
	if conn.ConnectionState().NegotiatedProtocol != proto.ALPNEnroll {
		conn.Close()
		return nil, "", errors.New("server does not support enrollment")
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	return conn, seen, nil
}

// RequestJoin asks the named server to let this agent join (no token). It
// makes a new key, drops any identity the agent had with that server, and
// returns the pairing code to compare with the server's Requests page.
func RequestJoin(ctx context.Context, cfg *Config, name string) (*proto.EnrollResponse, error) {
	cfg.normalize()
	sv, ok := cfg.ServerByName(name)
	if !ok {
		return nil, fmt.Errorf("server %q is not configured", name)
	}
	if err := os.MkdirAll(cfg.ServerDir(name), 0o700); err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	key, csr, err := pki.NewKeyAndCSR(hostname)
	if err != nil {
		return nil, err
	}
	conn, caPin, err := enrollDial(ctx, sv.Address, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	req := proto.EnrollRequest{CSR: string(csr), Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH}
	if err := proto.WriteFrame(conn, req); err != nil {
		return nil, err
	}
	var resp proto.EnrollResponse
	if err := proto.ReadFrame(conn, &resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New("server: " + resp.Error)
	}
	keyPin, _ := pki.PublicKeyPin(key.Public())
	if want := pki.PairCode(caPin, keyPin); resp.Code != want {
		return nil, fmt.Errorf("server pairing code %s does not match ours (%s): not the server it claims to be", resp.Code, want)
	}
	for _, p := range []string{cfg.certPath(name), cfg.caPath(name)} {
		os.Remove(p)
	}
	if err := pki.WriteKey(cfg.keyPath(name), key); err != nil {
		return nil, err
	}
	if err := cfg.writeJoin(name, &joinState{RequestID: resp.RequestID, CAPin: caPin, Code: resp.Code,
		Address: sv.Address, AskedAt: time.Now().Unix()}); err != nil {
		return nil, err
	}
	if !resp.Pending && resp.Cert != "" { // approved already (same key asked before)
		return &resp, collectJoin(cfg, name, caPin, &resp)
	}
	return &resp, nil
}

// CheckJoin asks the server about the open join request. It returns the
// response with Pending set while waiting, installs the certificate once
// approved, and errJoinRejected when refused.
func CheckJoin(ctx context.Context, cfg *Config, name string) (*proto.EnrollResponse, error) {
	cfg.normalize()
	j, err := cfg.readJoin(name)
	if err != nil {
		return nil, err
	}
	if j.Rejected != "" {
		return nil, fmt.Errorf("%w: %s", errJoinRejected, j.Rejected)
	}
	key, err := pki.ReadKey(cfg.keyPath(name))
	if err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	csr, err := pki.CSRForKey(key, hostname)
	if err != nil {
		return nil, err
	}
	sv, ok := cfg.ServerByName(name)
	if !ok {
		return nil, fmt.Errorf("server %q is not configured", name)
	}
	conn, _, err := enrollDial(ctx, sv.Address, j.CAPin)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	req := proto.EnrollRequest{RequestID: j.RequestID, CSR: string(csr), Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH}
	if err := proto.WriteFrame(conn, req); err != nil {
		return nil, err
	}
	var resp proto.EnrollResponse
	if err := proto.ReadFrame(conn, &resp); err != nil {
		return nil, err
	}
	switch {
	case strings.HasPrefix(resp.Error, "rejected"):
		j.Rejected = strings.TrimPrefix(strings.TrimPrefix(resp.Error, "rejected by the server administrator"), ": ")
		if j.Rejected == "" {
			j.Rejected = "no reason given"
		}
		cfg.writeJoin(name, j)
		return &resp, fmt.Errorf("%w: %s", errJoinRejected, j.Rejected)
	case resp.Error != "":
		return &resp, errors.New("server: " + resp.Error)
	case resp.Pending:
		return &resp, nil
	}
	return &resp, collectJoin(cfg, name, j.CAPin, &resp)
}

// collectJoin checks and installs the certificate of an approved request.
func collectJoin(cfg *Config, name, caPin string, resp *proto.EnrollResponse) error {
	ca, err := pki.ParseCertPEM([]byte(resp.CA))
	if err != nil || !strings.EqualFold(pki.SPKIPin(ca), caPin) {
		return errors.New("server returned a CA that does not match the one pinned when asking to join")
	}
	if _, err := tls.X509KeyPair([]byte(resp.Cert), mustRead(cfg.keyPath(name))); err != nil {
		return fmt.Errorf("server returned a certificate for another key: %w", err)
	}
	if err := writeFile(cfg.certPath(name), []byte(resp.Cert), 0o644); err != nil {
		return err
	}
	if err := writeFile(cfg.caPath(name), []byte(resp.CA), 0o644); err != nil {
		return err
	}
	os.Remove(cfg.joinPath(name))
	return nil
}

func mustRead(p string) []byte {
	b, _ := os.ReadFile(p)
	return b
}

// awaitJoin blocks while this link's join request is open: it asks the
// server every 10 s and shows the pairing code. It returns true once the
// certificate is installed or the request was dropped, false when ctx ends.
func (l *link) awaitJoin(ctx context.Context) bool {
	for {
		l.a.cfgMu.RLock()
		cfg := *l.a.cfg
		l.a.cfgMu.RUnlock()
		if _, err := os.Stat(cfg.joinPath(l.name)); err != nil {
			// The request was dropped (address changed to another server,
			// re-enrolled with a token, ...): back to the link loop.
			return true
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		resp, err := CheckJoin(cctx, &cfg, l.name)
		cancel()
		code := ""
		if j, e := cfg.readJoin(l.name); e == nil {
			code = j.Code
		}
		switch {
		case err == nil && !resp.Pending:
			l.log.Info("join request approved", "client", resp.ClientName)
			l.setStatus(func(s *ServerStatus) {
				s.Join, s.PairCode, s.LastError, s.ClientName, s.ClientID = "", "", "", resp.ClientName, resp.ClientID
			})
			return true
		case errors.Is(err, errJoinRejected):
			l.setStatus(func(s *ServerStatus) {
				s.State, s.Join, s.PairCode, s.LastError = "rejected", "rejected", code, err.Error()
				s.ClientName, s.ClientID, s.SessionID, s.Transport = "", "", "", ""
			})
		default:
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			l.setStatus(func(s *ServerStatus) {
				s.State, s.Join, s.PairCode, s.LastError = "awaiting_approval", "waiting", code, msg
				s.ClientName, s.ClientID, s.SessionID, s.Transport = "", "", "", ""
			})
		}
		wait := 10 * time.Second
		if errors.Is(err, errJoinRejected) {
			wait = 24 * time.Hour // until asked again (wake)
		}
		select {
		case <-ctx.Done():
			return false
		case <-l.wake:
		case <-time.After(wait):
		}
	}
}
