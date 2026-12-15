// Organization: Data in Peta
// Author: Arpana Shrivastva

package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/cryptoinfo"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/pki"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
)

// DefaultServer is the name the single `server:` of older configurations
// gets. Its identity stays in state_dir itself, where it always was.
const DefaultServer = "default"

// Config is the agent configuration file.
type Config struct {
	// Name is this agent's own label (GUI, status); empty = the host name.
	// Each server also has a client name for it, set by that server's admin.
	Name string `yaml:"name,omitempty"`
	// Server is the older single-server form; on load it becomes the server
	// named "default" in Servers.
	Server string `yaml:"server,omitempty"`
	// Servers are the TunnelLB servers this agent keeps a tunnel to. Each has
	// its own enrollment (identity) and its own public address.
	Servers   []ServerConfig  `yaml:"servers,omitempty"`
	Transport string          `yaml:"transport"` // default for every server: auto | quic | tls
	DataMode  string          `yaml:"data_mode"` // encrypt | integrity | none
	StateDir  string          `yaml:"state_dir"`
	Services  []ServiceConfig `yaml:"services"`
	LogLevel  string          `yaml:"log_level"`
	// LocalAPI is the management socket (Unix) or pipe name (Windows);
	// empty = state_dir/agent.sock or \\.\pipe\tunnellb-agent.
	LocalAPI string `yaml:"local_api,omitempty"`
	// GUI is the web GUI address (always HTTPS): "" = 0.0.0.0:11111,
	// "off" disables. GUIAllow limits the source addresses (IPs or CIDRs;
	// loopback is always allowed); empty = any.
	GUI      string   `yaml:"gui,omitempty"`
	GUIAllow []string `yaml:"gui_allow,omitempty"`
	// LogFile is used when running as a Windows service (default
	// ProgramData\TunnelLB\agent.log).
	LogFile string `yaml:"log_file,omitempty"`
}

// ServerConfig is one TunnelLB server the agent connects to.
type ServerConfig struct {
	Name      string `yaml:"name" json:"name"`                               // local label, e.g. primary, dr, mumbai
	Address   string `yaml:"address" json:"address"`                         // host:port of its tunnel listener
	Transport string `yaml:"transport,omitempty" json:"transport,omitempty"` // "" = the agent default
	// Security: encryption profile of the tunnel to this server, chosen when
	// the agent registers ("" / fast = fastest; pq1024 = ML-KEM-1024 key
	// exchange). See cryptoinfo.Profiles.
	Security string `yaml:"security,omitempty" json:"security,omitempty"`
}

// ServiceConfig is one local service the agent may publish.
type ServiceConfig struct {
	Name   string `yaml:"name" json:"name"`
	Target string `yaml:"target" json:"target"`
	// Disabled keeps the service configured but unpublished: it is not
	// registered with any server and its streams are refused.
	Disabled bool              `yaml:"disabled,omitempty" json:"disabled"`
	Weight   int               `yaml:"weight,omitempty" json:"weight,omitempty"`
	Labels   map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
	// Servers publishing this service (names from Config.Servers); empty =
	// every server. Several servers give the service several public entry
	// points (HA); one server per service gives each its own public IP.
	Servers []string `yaml:"servers,omitempty" json:"servers,omitempty"`
	// DataMode: encrypt (default) or none (unencrypted data connection; the
	// server must allow it for this client). Empty = the agent's data_mode.
	DataMode string `yaml:"data_mode,omitempty" json:"data_mode,omitempty"`
	// Endpoints: the public ports this service asks for on the server, one
	// per protocol (from the fixed protocol list). The server opens them
	// after the administrator approves (or within the client's allowed
	// port range). The first definition of a service name wins.
	Endpoints []proto.Endpoint `yaml:"endpoints,omitempty" json:"endpoints,omitempty"`
	// SSH jump-host login for ssh endpoints. Only the bcrypt hash is kept;
	// SSHPassword is accepted from the GUI/CLI and hashed at once.
	SSHUser         string `yaml:"ssh_user,omitempty" json:"ssh_user,omitempty"`
	SSHPasswordHash string `yaml:"ssh_password_hash,omitempty" json:"-"`
	SSHPassword     string `yaml:"-" json:"ssh_password,omitempty"`
	SSHPasswordSet  bool   `yaml:"-" json:"ssh_password_set"`
	// Tokens: the service token (tlbs1.<service>.<key>) per server name,
	// created by that server when it granted the service. It is never sent;
	// the agent proves it knows it. Tokens are write-only in the API:
	// TokensIn sets them ("" removes one), TokensSet lists which are set.
	Tokens    map[string]string `yaml:"tokens,omitempty" json:"-"`
	TokensIn  map[string]string `yaml:"-" json:"tokens,omitempty"`
	TokensSet []string          `yaml:"-" json:"tokens_set"`
	// Health is the agent's own probe of Target (API output only).
	Health *TargetHealth `yaml:"-" json:"health,omitempty"`
	// HealthReport makes the agent probe the target itself (TCP connect)
	// and report to the server; used with the service health_type "agent".
	HealthReport   bool          `yaml:"health_report,omitempty" json:"health_report,omitempty"`
	HealthInterval time.Duration `yaml:"health_interval,omitempty" json:"health_interval,omitempty"`
	DialTimeout    time.Duration `yaml:"dial_timeout,omitempty" json:"dial_timeout,omitempty"`
}

// OnServer reports whether the service is published through server name.
func (s *ServiceConfig) OnServer(name string) bool {
	return len(s.Servers) == 0 || slices.Contains(s.Servers, name)
}

// DefaultStateDir is where keys and certificates live.
func DefaultStateDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "TunnelLB", "agent")
	}
	return "/var/lib/tunnellb-agent"
}

// LoadConfig reads the YAML configuration.
func LoadConfig(path string) (*Config, error) {
	c := &Config{Transport: "auto", DataMode: proto.ModeNone, StateDir: DefaultStateDir(), LogLevel: "info"}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

// normalize folds the single-server `server:` into Servers as "default".
func (c *Config) normalize() {
	if c.Server == "" {
		return
	}
	if i := c.serverIndex(DefaultServer); i >= 0 {
		c.Servers[i].Address = c.Server
	} else {
		c.Servers = append([]ServerConfig{{Name: DefaultServer, Address: c.Server}}, c.Servers...)
	}
	c.Server = ""
}

func (c *Config) serverIndex(name string) int {
	for i := range c.Servers {
		if c.Servers[i].Name == name {
			return i
		}
	}
	return -1
}

// ServerByName returns a copy of the named server.
func (c *Config) ServerByName(name string) (ServerConfig, bool) {
	if i := c.serverIndex(name); i >= 0 {
		return c.Servers[i], true
	}
	return ServerConfig{}, false
}

// UpsertServer adds a server or changes the address of an existing one.
func (c *Config) UpsertServer(name, address string) {
	if i := c.serverIndex(name); i >= 0 {
		c.Servers[i].Address = address
		return
	}
	c.Servers = append(c.Servers, ServerConfig{Name: name, Address: address})
}

var serverName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Validate checks the configuration.
func (c *Config) Validate() error {
	c.normalize()
	if len(c.Name) > 64 || strings.ContainsAny(c.Name, "\r\n\t") {
		return errors.New("agent name: at most 64 characters on one line")
	}
	names, addrs := map[string]bool{}, map[string]bool{}
	for _, s := range c.Servers {
		if !serverName.MatchString(s.Name) {
			return fmt.Errorf("server name %q: use 1-32 lower-case letters, digits or '-'", s.Name)
		}
		if names[s.Name] {
			return fmt.Errorf("server name %q is used twice", s.Name)
		}
		names[s.Name] = true
		if _, _, err := net.SplitHostPort(s.Address); err != nil {
			return fmt.Errorf("server %s: address must be host:port: %w", s.Name, err)
		}
		if addrs[strings.ToLower(s.Address)] {
			return fmt.Errorf("server address %s is configured twice", s.Address)
		}
		addrs[strings.ToLower(s.Address)] = true
		switch s.Transport {
		case "", "auto", "quic", "tls":
		default:
			return fmt.Errorf("server %s: transport must be auto, quic or tls", s.Name)
		}
		if _, err := cryptoinfo.NormProfile(s.Security); err != nil {
			return fmt.Errorf("server %s: %v", s.Name, err)
		}
	}
	switch c.Transport {
	case "", "auto", "quic", "tls":
	default:
		return errors.New("transport must be auto, quic or tls")
	}
	switch c.DataMode {
	case "", proto.ModeEncrypt, proto.ModeIntegrity, proto.ModeNone:
	default:
		return errors.New("data_mode must be encrypt, integrity or none")
	}
	seen := map[string]bool{}
	for _, s := range c.Services {
		if s.Name == "" || seen[s.Name] {
			return fmt.Errorf("service names must be unique and non-empty (%q)", s.Name)
		}
		seen[s.Name] = true
		if _, _, err := net.SplitHostPort(s.Target); err != nil {
			return fmt.Errorf("service %s: target must be host:port: %w", s.Name, err)
		}
		switch s.DataMode {
		case "", proto.ModeEncrypt, proto.ModeIntegrity, proto.ModeNone:
		default:
			return fmt.Errorf("service %s: data_mode must be encrypt or none", s.Name)
		}
		for srv, tok := range s.Tokens {
			name, _, err := proto.ParseServiceToken(tok)
			if err != nil {
				return fmt.Errorf("service %s, server %s: %w", s.Name, srv, err)
			}
			if name != s.Name {
				return fmt.Errorf("service %s, server %s: the token is for service %q", s.Name, srv, name)
			}
		}
		if err := ValidateEndpoints(s.Name, s.Endpoints, s.SSHUser, s.SSHPasswordHash); err != nil {
			return err
		}
		for _, n := range s.Servers {
			if !names[n] {
				return fmt.Errorf("service %s: server %q is not configured", s.Name, n)
			}
		}
	}
	return nil
}

// Save writes the configuration back (used by enroll and service add).
func (c *Config) Save(path string) error {
	c.normalize()
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// 0600: the file holds service tokens and the SSH gateway hash.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			// Installed agents run as their own user in a root-owned
			// directory (/etc/tunnellb is shared with the server): no temp
			// file there, but the agent owns the file itself.
			return rewriteInPlace(path, b)
		}
		return err
	}
	return os.Rename(tmp, path)
}

// rewriteInPlace replaces an existing file's content, keeping its owner and mode.
func rewriteInPlace(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// AgentName is the configured name, or the host name.
func (c *Config) AgentName() string {
	if c.Name != "" {
		return c.Name
	}
	h, _ := os.Hostname()
	return h
}

// ServerDir holds a server's identity: state_dir itself for "default"
// (where the single-server agent always kept it), state_dir/servers/<name>
// for the others.
func (c *Config) ServerDir(name string) string {
	if name == DefaultServer {
		return c.StateDir
	}
	return filepath.Join(c.StateDir, "servers", name)
}

func (c *Config) keyPath(server string) string {
	return filepath.Join(c.ServerDir(server), "client.key")
}
func (c *Config) certPath(server string) string {
	return filepath.Join(c.ServerDir(server), "client.crt")
}
func (c *Config) caPath(server string) string { return filepath.Join(c.ServerDir(server), "ca.crt") }

// StatusPath is where the running agent publishes its state.
func (c *Config) StatusPath() string { return filepath.Join(c.StateDir, "status.json") }

// ---- enrollment ----------------------------------------------------------------------

// Enroll enrolls the server the older single-server commands mean: the one
// named "default", or the only one configured.
func Enroll(ctx context.Context, cfg *Config, token string) (*proto.EnrollResponse, error) {
	cfg.normalize()
	name := DefaultServer
	if cfg.serverIndex(name) < 0 && len(cfg.Servers) == 1 {
		name = cfg.Servers[0].Name
	}
	return EnrollServer(ctx, cfg, name, token)
}

// EnrollServer exchanges a one-time token from the named server for a
// client certificate. The private key is generated here and never leaves
// this host.
func EnrollServer(ctx context.Context, cfg *Config, name, token string) (*proto.EnrollResponse, error) {
	sv, ok := cfg.ServerByName(name)
	if !ok {
		return nil, fmt.Errorf("server %q is not configured", name)
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 4 || parts[0] != "tlb1" {
		return nil, errors.New("malformed enrollment token")
	}
	pin := parts[3]
	host, _, _ := net.SplitHostPort(sv.Address)
	if err := os.MkdirAll(cfg.ServerDir(name), 0o700); err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	key, csr, err := pki.NewKeyAndCSR(hostname)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   cryptoinfo.PQGroups,
		NextProtos:         []string{proto.ALPNEnroll},
		ServerName:         host,
		InsecureSkipVerify: true, // replaced by the pinned verification below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			_, err := pki.VerifyPinnedChain(raw, pin, host)
			return err
		},
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second}, Config: tc}
	nc, err := d.DialContext(ctx, "tcp", sv.Address)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", sv.Address, err)
	}
	conn := nc.(*tls.Conn)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if conn.ConnectionState().NegotiatedProtocol != proto.ALPNEnroll {
		return nil, errors.New("server does not support enrollment")
	}
	req := proto.EnrollRequest{Token: token, CSR: string(csr), Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH}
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
	ca, err := pki.ParseCertPEM([]byte(resp.CA))
	if err != nil || !strings.EqualFold(pki.SPKIPin(ca), pin) {
		return nil, errors.New("server returned a CA that does not match the token")
	}
	if err := pki.WriteKey(cfg.keyPath(name), key); err != nil {
		return nil, err
	}
	if err := writeFile(cfg.certPath(name), []byte(resp.Cert), 0o644); err != nil {
		return nil, err
	}
	if err := writeFile(cfg.caPath(name), []byte(resp.CA), 0o644); err != nil {
		return nil, err
	}
	return &resp, nil
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// loadIdentity reads a server's client certificate, key and CA.
func (c *Config) loadIdentity(server string) (tls.Certificate, *x509.Certificate, *x509.CertPool, error) {
	cert, err := tls.LoadX509KeyPair(c.certPath(server), c.keyPath(server))
	if err != nil {
		return cert, nil, nil, fmt.Errorf("not enrolled with server %s (Re-enroll asks it to let this machine join): %w", server, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return cert, nil, nil, err
	}
	caPEM, err := os.ReadFile(c.caPath(server))
	if err != nil {
		return cert, nil, nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return cert, nil, nil, errors.New("bad CA file")
	}
	return cert, leaf, pool, nil
}

// ValidateEndpoints checks a service's requested public ports.
func ValidateEndpoints(name string, eps []proto.Endpoint, sshUser, sshHash string) error {
	ports := map[int]bool{}
	hasSSH := false
	for _, e := range eps {
		p, ok := proto.ProtocolByName(e.Protocol)
		if !ok {
			return fmt.Errorf("service %s: unknown protocol %q", name, e.Protocol)
		}
		if !p.Supported {
			return fmt.Errorf("service %s: %s is not supported (%s)", name, p.Label, p.Note)
		}
		if e.Port < 1 || e.Port > 65535 {
			return fmt.Errorf("service %s: %s port must be 1..65535", name, p.Label)
		}
		if ports[e.Port] {
			return fmt.Errorf("service %s: public port %d is used twice", name, e.Port)
		}
		ports[e.Port] = true
		if p.Kind == "ssh" {
			hasSSH = true
		}
	}
	if hasSSH && (sshUser == "" || sshHash == "") {
		return fmt.Errorf("service %s: an SSH endpoint needs the jump-host user and password", name)
	}
	return nil
}
