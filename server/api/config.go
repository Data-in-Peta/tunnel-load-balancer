// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
)

// Config is the server's static configuration (YAML). Dynamic configuration
// (clients, services, routes, users) lives in the SQLite store.
type Config struct {
	DataDir string `yaml:"data_dir"`
	// PublicNames are the DNS names and IPs agents use to reach the tunnel
	// port; they go into the server certificate.
	PublicNames []string `yaml:"public_names"`
	Org         string   `yaml:"org"`
	LogLevel    string   `yaml:"log_level"`
	LogFormat   string   `yaml:"log_format"` // json | text

	Tunnel  TunnelConfig  `yaml:"tunnel"`
	Gateway GatewayConfig `yaml:"gateway"`
	API     APIConfig     `yaml:"api"`
	Limits  LimitsConfig  `yaml:"limits"`
	Audit   AuditConfig   `yaml:"audit"`
	// LogDB is the ClickHouse LOG-DB for transactions, audit trail and
	// server health. Empty url = not configured (audit stays in SQLite).
	LogDB logdb.Config `yaml:"log_db"`
	// Node names this gateway in log records (default: host name).
	Node string `yaml:"node"`
	// HealthSample is the server-health sampling interval (default 10s).
	HealthSample time.Duration `yaml:"health_sample"`
}

// TunnelConfig controls the agent-facing listeners.
type TunnelConfig struct {
	// Listen is the TLS/TCP and QUIC/UDP address (same port, both protocols).
	Listen string `yaml:"listen"`
	// DisableQUIC turns off the UDP listener.
	DisableQUIC bool `yaml:"disable_quic"`
	// PlainListen accepts unencrypted data connections (data mode "none").
	// Empty disables mode "none" entirely.
	PlainListen string `yaml:"plain_listen"`
	// PlainAdvertise is the host:port agents dial for plain data
	// connections (default: the agent's server host + PlainListen port).
	PlainAdvertise    string        `yaml:"plain_advertise"`
	Heartbeat         time.Duration `yaml:"heartbeat"`
	ClientCertTTL     time.Duration `yaml:"client_cert_ttl"`
	StreamOpenTimeout time.Duration `yaml:"stream_open_timeout"`
	// DisableJoinRequests: agents must bring an enrollment token; without it
	// (default) an agent may ask to join and an administrator approves it.
	DisableJoinRequests bool `yaml:"disable_join_requests"`
	// ManualServiceTokens: the administrator copies each approved service's
	// token to the agent by hand. Default (false): the server sends it to
	// the agent over the tunnel once the service is approved.
	ManualServiceTokens bool `yaml:"manual_service_tokens"`
	// JoinMaxPending bounds join requests waiting for approval (all
	// together), JoinMaxPendingPerIP those from one source address. Many
	// agents of one site share a NAT address, so the per-address bound
	// must allow a whole site to ask at once. An agent refused for a full
	// queue keeps asking.
	JoinMaxPending      int `yaml:"join_max_pending"`
	JoinMaxPendingPerIP int `yaml:"join_max_pending_per_ip"`
}

// GatewayConfig controls the public listeners.
type GatewayConfig struct {
	// PublicHost is the name users reach the gateway by (endpoint links,
	// the default HTTPS certificate, SSH usage text). Default: node name.
	PublicHost string `yaml:"public_host"`
	// Deprecated and ignored since per-service ports: every service endpoint
	// has its own public port. Kept so old server.yaml files still load.
	HTTPListen    string `yaml:"http_listen"`
	HTTPSListen   string `yaml:"https_listen"`
	ACMEEmail     string `yaml:"acme_email"`
	ACMEDirectory string `yaml:"acme_directory"`
	// Per source-IP abuse controls on public listeners (0 = off).
	MaxConnsPerIP   int     `yaml:"max_conns_per_ip"`
	ConnRatePerIP   float64 `yaml:"conn_rate_per_ip"`
	ConnBurstPerIP  int     `yaml:"conn_burst_per_ip"`
	MaxRequestBytes int64   `yaml:"max_request_header_bytes"`
	// The public ports service endpoints may use (any protocol).
	TCPPortMin int `yaml:"tcp_port_min"`
	TCPPortMax int `yaml:"tcp_port_max"`
}

// APIConfig controls the management API.
type APIConfig struct {
	Listen string `yaml:"listen"`
	// MetricsListen serves /metrics without authentication (empty = only
	// the authenticated /metrics on the API).
	MetricsListen string        `yaml:"metrics_listen"`
	SessionTTL    time.Duration `yaml:"session_ttl"`
	// Flood protection for the API/GUI port (0 = defaults: 4096 connections,
	// 64 per IP, 20 requests/s per IP with a burst of 100).
	MaxConns      int     `yaml:"max_conns"`
	MaxConnsPerIP int     `yaml:"max_conns_per_ip"`
	RatePerIP     float64 `yaml:"rate_per_ip"`
	BurstPerIP    int     `yaml:"burst_per_ip"`
}

// LimitsConfig bounds resource use.
type LimitsConfig struct {
	MaxClients          int `yaml:"max_clients"`
	MaxStreamsPerTunnel int `yaml:"max_streams_per_tunnel"`
}

// AuditConfig controls audit retention.
type AuditConfig struct {
	RetentionDays int `yaml:"retention_days"`
}

// DefaultConfig returns a configuration with sensible defaults.
func DefaultConfig() *Config {
	host, _ := os.Hostname()
	c := &Config{
		Node:      host,
		DataDir:   "/var/lib/tunnellb",
		Org:       "Data in Peta",
		LogLevel:  "info",
		LogFormat: "json",
		Tunnel: TunnelConfig{
			Listen:              ":7443",
			PlainListen:         "",
			Heartbeat:           10 * time.Second,
			ClientCertTTL:       30 * 24 * time.Hour,
			StreamOpenTimeout:   10 * time.Second,
			JoinMaxPending:      1000,
			JoinMaxPendingPerIP: 200,
		},
		Gateway: GatewayConfig{
			ConnBurstPerIP:  50,
			MaxRequestBytes: 1 << 20,
			TCPPortMin:      1,
			TCPPortMax:      65535,
		},
		API: APIConfig{
			Listen:     "0.0.0.0:22222",
			SessionTTL: 12 * time.Hour,
		},
		Limits:       LimitsConfig{MaxClients: 10000, MaxStreamsPerTunnel: 100000},
		HealthSample: 10 * time.Second,
		Audit:        AuditConfig{RetentionDays: 365},
	}
	c.LogDB.Defaults()
	return c
}

// LoadConfig reads a YAML file over the defaults.
func LoadConfig(path string) (*Config, error) {
	c := DefaultConfig()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if c.Tunnel.Heartbeat < time.Second {
		c.Tunnel.Heartbeat = 10 * time.Second
	}
	if c.Tunnel.ClientCertTTL < time.Hour {
		c.Tunnel.ClientCertTTL = 30 * 24 * time.Hour
	}
	if c.Tunnel.StreamOpenTimeout <= 0 {
		c.Tunnel.StreamOpenTimeout = 10 * time.Second
	}
	if c.Tunnel.JoinMaxPending <= 0 {
		c.Tunnel.JoinMaxPending = 1000
	}
	if c.Tunnel.JoinMaxPendingPerIP <= 0 {
		c.Tunnel.JoinMaxPendingPerIP = 200
	}
	c.Tunnel.JoinMaxPendingPerIP = min(c.Tunnel.JoinMaxPendingPerIP, c.Tunnel.JoinMaxPending)
	if c.API.SessionTTL <= 0 {
		c.API.SessionTTL = 12 * time.Hour
	}
	if c.HealthSample <= 0 {
		c.HealthSample = 10 * time.Second
	}
	if c.Node == "" {
		c.Node, _ = os.Hostname()
	}
	c.LogDB.Defaults()
	return c, nil
}

// DBPath is the SQLite file.
func (c *Config) DBPath() string { return filepath.Join(c.DataDir, "tunnellb.db") }

// PKIDir holds the CA and server certificate.
func (c *Config) PKIDir() string { return filepath.Join(c.DataDir, "pki") }

// ACMEDir caches ACME certificates.
func (c *Config) ACMEDir() string { return filepath.Join(c.DataDir, "acme") }
