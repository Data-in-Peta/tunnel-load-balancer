// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package proto defines the TunnelLB control protocol and the header that
// opens every proxied stream.
//
// Control messages travel on the first stream of a tunnel session (stream 0)
// as length-prefixed JSON envelopes: a 4-byte big-endian length followed by
// {"type": "...", "body": {...}}. Each proxied connection opens a new stream
// that starts with one length-prefixed StreamOpen header, answered by one
// StreamReply, after which the stream carries raw bytes in both directions.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Version is the control protocol version. A server accepts agents whose
// major version matches.
const Version = 1

// ALPN protocol IDs on the tunnel TLS/QUIC port.
const (
	ALPNTunnel = "tunnellb/1"        // control + data session (mutual TLS)
	ALPNEnroll = "tunnellb-enroll/1" // one-time enrollment (server-auth TLS only)
)

// MaxFrame bounds one control message or stream header.
const MaxFrame = 1 << 20

// Message types.
const (
	TypeHello          = "HELLO"
	TypeHelloOK        = "HELLO_OK"
	TypeRegister       = "REGISTER_SERVICE"
	TypeRegisterResult = "REGISTER_RESULT"
	TypeHeartbeat      = "HEARTBEAT"
	TypeHeartbeatAck   = "HEARTBEAT_ACK"
	TypeConfigUpdate   = "CONFIG_UPDATE"
	TypeRenew          = "CERT_RENEW"
	TypeRenewResult    = "CERT_RENEW_RESULT"
	TypeHealthReport   = "HEALTH_REPORT"
	TypeError          = "ERROR"
	TypeDataAttach     = "DATA_ATTACH" // first frame on a plain (unencrypted) data connection
	TypeDataAttachOK   = "DATA_ATTACH_OK"
)

// Data modes for the proxy engine.
const (
	ModeEncrypt   = "encrypt"   // data streams on the mutual-TLS/QUIC session
	ModeIntegrity = "integrity" // proxy engine: same as encrypt (TLS); fast path: ESP NULL+auth
	ModeNone      = "none"      // data streams on a separate plain TCP connection
)

// Envelope is the wire form of a control message.
type Envelope struct {
	Type string          `json:"type"`
	Body json.RawMessage `json:"body,omitempty"`
}

// Hello is the agent's first message after the TLS handshake.
type Hello struct {
	Version      int    `json:"version"`
	AgentVersion string `json:"agent_version"`
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Transport    string `json:"transport"` // quic | tls
	DataMode     string `json:"data_mode"`
	// PreviousSession lets the server log a resumed registration. The agent
	// is always re-authenticated by the TLS handshake.
	PreviousSession string `json:"previous_session,omitempty"`
	// PlainData asks for the plain data connection in addition to the
	// encrypted session, because some services use data mode "none".
	PlainData bool `json:"plain_data,omitempty"`
}

// HelloOK accepts the session.
type HelloOK struct {
	SessionID         string `json:"session_id"`
	ClientID          string `json:"client_id"`
	ClientName        string `json:"client_name"`
	HeartbeatInterval int    `json:"heartbeat_interval_ms"`
	DataMode          string `json:"data_mode"`
	// For ModeNone: where to open the plain data connection, and the
	// one-session ticket that binds it to this authenticated session.
	DataAddr   string `json:"data_addr,omitempty"`
	DataTicket string `json:"data_ticket,omitempty"`
}

// ServiceRegistration announces one local service instance.
type ServiceRegistration struct {
	Service  string            `json:"service"` // service name on the server
	Target   string            `json:"target"`  // local host:port the agent dials
	Protocol string            `json:"protocol,omitempty"`
	Weight   int               `json:"weight,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	// DataMode overrides the tunnel's data mode for this service
	// (encrypt | integrity | none; empty = the tunnel's mode).
	DataMode string `json:"data_mode,omitempty"`
	// Endpoints are the public ports this agent asks for (protocol + port).
	// Empty: use the server's definition of the service.
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	// SSHUser / SSHPassHash (bcrypt) are the SSH jump-host login for ssh
	// endpoints; the password itself never leaves the agent's host.
	SSHUser     string `json:"ssh_user,omitempty"`
	SSHPassHash string `json:"ssh_pass_hash,omitempty"`
	// Proof is ServiceProof(service token, "agent", ...) when the agent has
	// a token for this service and server.
	Proof string `json:"proof,omitempty"`
}

// Register is REGISTER_SERVICE: the full set of services the agent offers.
type Register struct {
	Services []ServiceRegistration `json:"services"`
}

// RegisterResult reports per-service acceptance.
type RegisterResult struct {
	Results []RegisterItem `json:"results"`
}

type RegisterItem struct {
	Service    string `json:"service"`
	Accepted   bool   `json:"accepted"`
	Pending    bool   `json:"pending,omitempty"` // waiting for the administrator's approval
	InstanceID string `json:"instance_id,omitempty"`
	DataMode   string `json:"data_mode,omitempty"`
	Error      string `json:"error,omitempty"`
	// ServerProof is ServiceProof(service token, "server", ...) on an
	// accepted service: the agent checks it before serving any stream.
	ServerProof string `json:"server_proof,omitempty"`
	// TokenRequired: the service waits only for the operator to enter its
	// service token at the agent.
	TokenRequired bool `json:"token_required,omitempty"`
	// ServiceToken: the grant's service token, sent to the agent of an
	// approved service that has none (or an old one) so nobody copies it by
	// hand; the agent saves it and registers again.
	ServiceToken string `json:"service_token,omitempty"`
}

// Heartbeat carries the sender's clock for RTT measurement.
type Heartbeat struct {
	Seq      uint64 `json:"seq"`
	SentUnix int64  `json:"sent_unix_nano"`
}

// HeartbeatAck echoes a heartbeat.
type HeartbeatAck struct {
	Seq      uint64 `json:"seq"`
	SentUnix int64  `json:"sent_unix_nano"`
}

// ConfigUpdate tells the agent about server-side state changes.
type ConfigUpdate struct {
	Draining bool     `json:"draining"`
	Services []string `json:"services,omitempty"`
	Message  string   `json:"message,omitempty"`
}

// Renew asks for a new client certificate.
type Renew struct {
	CSR string `json:"csr_pem"`
}

// RenewResult returns the new certificate.
type RenewResult struct {
	Cert  string `json:"cert_pem,omitempty"`
	Error string `json:"error,omitempty"`
}

// HealthReport is an agent-side probe result for one service.
type HealthReport struct {
	Service string `json:"service"`
	Healthy bool   `json:"healthy"`
	Detail  string `json:"detail,omitempty"`
}

// ErrorMsg is a fatal or informational error.
type ErrorMsg struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Fatal   bool   `json:"fatal"`
}

// DataAttach binds a plain data connection to an authenticated session.
type DataAttach struct {
	SessionID string `json:"session_id"`
	Ticket    string `json:"ticket"`
}

// EnrollRequest is sent on an ALPNEnroll connection. With a Token the
// server signs the CSR at once. Without one it is a join request: the server
// records it for an administrator to approve and answers Pending; the agent
// then asks again with RequestID until it gets its certificate.
type EnrollRequest struct {
	Token     string `json:"token,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	CSR       string `json:"csr_pem"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

// EnrollResponse returns the signed identity.
// JoinBusy starts the error a server returns when its queue of join
// requests waiting for approval is full (overall or for the agent's source
// address). The agent keeps the server and asks again later.
const JoinBusy = "join queue full"

type EnrollResponse struct {
	ClientID   string `json:"client_id,omitempty"`
	ClientName string `json:"client_name,omitempty"`
	Cert       string `json:"cert_pem,omitempty"`
	CA         string `json:"ca_pem,omitempty"`
	Error      string `json:"error,omitempty"`
	// Join requests: still waiting for an administrator.
	Pending   bool   `json:"pending,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Code      string `json:"code,omitempty"` // pairing code to compare on both sides
}

// Stream kinds.
const (
	StreamProxy  = "proxy"  // relay a client connection to the service target
	StreamHealth = "health" // dial the target and report, no relay (TCP check)
)

// StreamOpen is the header the server writes on every new data stream.
type StreamOpen struct {
	Kind       string `json:"kind"`
	Service    string `json:"service"`
	InstanceID string `json:"instance_id"`
	ClientAddr string `json:"client_addr,omitempty"`
	TimeoutMS  int    `json:"timeout_ms,omitempty"`
}

// StreamReply is the agent's answer once it has (or has not) reached the
// local target. Only after OK=true is any payload byte sent, so a failed open
// can be retried on another instance.
type StreamReply struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	DialMS int64  `json:"dial_ms,omitempty"`
}

// WriteFrame writes one length-prefixed JSON value.
func WriteFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > MaxFrame {
		return fmt.Errorf("frame too large: %d", len(b))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	buf := make([]byte, 0, 4+len(b))
	buf = append(buf, hdr[:]...)
	buf = append(buf, b...)
	_, err = w.Write(buf)
	return err
}

// ErrFrameTooLarge is returned for frames above MaxFrame.
var ErrFrameTooLarge = errors.New("frame too large")

// ReadFrame reads one length-prefixed JSON value into v.
func ReadFrame(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return ErrFrameTooLarge
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// WriteMsg wraps body in an envelope of the given type.
func WriteMsg(w io.Writer, typ string, body any) error {
	env := Envelope{Type: typ}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		env.Body = b
	}
	return WriteFrame(w, env)
}

// ReadMsg reads one envelope.
func ReadMsg(r io.Reader) (Envelope, error) {
	var env Envelope
	err := ReadFrame(r, &env)
	return env, err
}

// Decode unmarshals an envelope body.
func (e Envelope) Decode(v any) error {
	if len(e.Body) == 0 {
		return fmt.Errorf("%s: empty body", e.Type)
	}
	return json.Unmarshal(e.Body, v)
}

// Deadline returns a write/read deadline helper used by both sides.
func Deadline(d time.Duration) time.Time { return time.Now().Add(d) }
