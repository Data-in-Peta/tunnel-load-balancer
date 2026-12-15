// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package store is the gateway's persistent configuration: clients,
// enrollments, services, grants (which client may serve which service),
// routes, users, API tokens, IP rules and the audit log. It uses SQLite
// (pure Go, no cgo). Live tunnel state is kept in memory by the server.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// Store wraps the database.
type Store struct{ db *sql.DB }

// Open opens (and migrates) the database at path.
func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: one writer; reads are fast enough for the control plane
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	// The database holds service-token keys and password/session hashes:
	// owner-only, whatever the umask was (also the WAL and shared-memory files).
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(f, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			db.Close()
			return nil, fmt.Errorf("protect %s: %w", f, err)
		}
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Backup writes a consistent copy of the database to path.
func (s *Store) Backup(path string) error {
	if _, err := s.db.Exec(`VACUUM INTO ?`, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600) // a backup holds the same secrets
}

var migrations = []string{
	`CREATE TABLE clients (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		platform TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		tags TEXT NOT NULL DEFAULT '{}',
		allowed_modes TEXT NOT NULL DEFAULT 'encrypt',
		bandwidth_bps INTEGER NOT NULL DEFAULT 0,
		max_streams INTEGER NOT NULL DEFAULT 0,
		draining INTEGER NOT NULL DEFAULT 0,
		cert_serial TEXT NOT NULL DEFAULT '',
		cert_not_after INTEGER NOT NULL DEFAULT 0,
		prev_cert_serial TEXT NOT NULL DEFAULT '',
		prev_serial_until INTEGER NOT NULL DEFAULT 0,
		hostname TEXT NOT NULL DEFAULT '',
		os TEXT NOT NULL DEFAULT '',
		arch TEXT NOT NULL DEFAULT '',
		agent_version TEXT NOT NULL DEFAULT '',
		last_peer TEXT NOT NULL DEFAULT '',
		last_seen INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE revoked_serials (
		serial TEXT PRIMARY KEY,
		client_id TEXT NOT NULL,
		revoked_at INTEGER NOT NULL
	);
	CREATE TABLE enrollments (
		id TEXT PRIMARY KEY,
		client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
		token_hash TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		max_uses INTEGER NOT NULL DEFAULT 1,
		uses INTEGER NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		consumed_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE services (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		protocol TEXT NOT NULL DEFAULT 'tcp',
		enabled INTEGER NOT NULL DEFAULT 1,
		algorithm TEXT NOT NULL DEFAULT 'round-robin',
		hash_key TEXT NOT NULL DEFAULT 'source-ip',
		retry_budget INTEGER NOT NULL DEFAULT 2,
		slow_start_s INTEGER NOT NULL DEFAULT 0,
		max_conns INTEGER NOT NULL DEFAULT 0,
		idle_timeout_s INTEGER NOT NULL DEFAULT 3600,
		health_type TEXT NOT NULL DEFAULT 'tcp',
		health_path TEXT NOT NULL DEFAULT '/',
		health_expect TEXT NOT NULL DEFAULT '200-399',
		health_interval_ms INTEGER NOT NULL DEFAULT 5000,
		health_timeout_ms INTEGER NOT NULL DEFAULT 2000,
		health_rise INTEGER NOT NULL DEFAULT 2,
		health_fall INTEGER NOT NULL DEFAULT 2,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE grants (
		service_id TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
		client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
		weight INTEGER NOT NULL DEFAULT 1,
		max_conns INTEGER NOT NULL DEFAULT 0,
		enabled INTEGER NOT NULL DEFAULT 1,
		draining INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (service_id, client_id)
	);
	CREATE TABLE routes (
		id TEXT PRIMARY KEY,
		service_id TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
		listener TEXT NOT NULL,
		hostname TEXT NOT NULL DEFAULT '',
		path_prefix TEXT NOT NULL DEFAULT '',
		strip_prefix INTEGER NOT NULL DEFAULT 0,
		port INTEGER NOT NULL DEFAULT 0,
		tls_mode TEXT NOT NULL DEFAULT 'terminate',
		tls_cert_file TEXT NOT NULL DEFAULT '',
		tls_key_file TEXT NOT NULL DEFAULT '',
		acme INTEGER NOT NULL DEFAULT 0,
		redirect_https INTEGER NOT NULL DEFAULT 0,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		pw_hash TEXT NOT NULL,
		role TEXT NOT NULL,
		disabled INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE api_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		token_hash TEXT NOT NULL UNIQUE,
		name TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		last_used INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE ip_rules (
		id TEXT PRIMARY KEY,
		cidr TEXT NOT NULL,
		action TEXT NOT NULL,
		scope TEXT NOT NULL,
		note TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);
	CREATE TABLE audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts INTEGER NOT NULL,
		actor TEXT NOT NULL,
		action TEXT NOT NULL,
		object_type TEXT NOT NULL DEFAULT '',
		object_id TEXT NOT NULL DEFAULT '',
		source_ip TEXT NOT NULL DEFAULT '',
		result TEXT NOT NULL DEFAULT 'ok',
		detail TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX audit_ts ON audit(ts);
	CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);`,
	// 2: users must change a default or administrator-set password.
	`ALTER TABLE users ADD COLUMN must_change INTEGER NOT NULL DEFAULT 0;`,
	// 3: one public port per service endpoint, chosen by the agent and
	// approved by the administrator; SSH jump-host login per service.
	`ALTER TABLE routes ADD COLUMN protocol TEXT NOT NULL DEFAULT '';
	ALTER TABLE services ADD COLUMN ssh_user TEXT NOT NULL DEFAULT '';
	ALTER TABLE services ADD COLUMN ssh_pw_hash TEXT NOT NULL DEFAULT '';
	ALTER TABLE clients ADD COLUMN auto_ports TEXT NOT NULL DEFAULT '';
	UPDATE routes SET protocol = listener WHERE protocol = '';
	DELETE FROM routes WHERE listener IN ('http','https') AND port = 0;
	CREATE TABLE service_requests (
		id TEXT PRIMARY KEY,
		client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
		service_name TEXT NOT NULL,
		kind TEXT NOT NULL,
		endpoints TEXT NOT NULL DEFAULT '[]',
		target TEXT NOT NULL DEFAULT '',
		ssh_user TEXT NOT NULL DEFAULT '',
		ssh_pw_hash TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		detail TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE(client_id, service_name)
	);`,
	// 4: a service token (pre-shared key) per grant.
	`ALTER TABLE grants ADD COLUMN psk TEXT NOT NULL DEFAULT '';
	ALTER TABLE grants ADD COLUMN psk_at INTEGER NOT NULL DEFAULT 0;
	UPDATE grants SET psk = lower(hex(randomblob(32))), psk_at = CAST(strftime('%s','now') AS INTEGER) WHERE psk = '';`,
	// 5: agents ask to join without a token; an administrator approves.
	`CREATE TABLE join_requests (
		id TEXT PRIMARY KEY,
		key_pin TEXT NOT NULL UNIQUE,
		csr TEXT NOT NULL,
		code TEXT NOT NULL,
		hostname TEXT NOT NULL DEFAULT '',
		os TEXT NOT NULL DEFAULT '',
		arch TEXT NOT NULL DEFAULT '',
		peer TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		client_id TEXT NOT NULL DEFAULT '',
		cert TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		decided_by TEXT NOT NULL DEFAULT '',
		decided_at INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		seen_at INTEGER NOT NULL
	);`,
	// 6: grant weight 0 = the agent's weight. Until now every grant was
	// created with 1 and the agent's weight was ignored, so a 1 never
	// overrode anything: hand those to the agents.
	`UPDATE grants SET weight = 0 WHERE weight = 1;`,
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL)`); err != nil {
		return err
	}
	var v int
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(v),0) FROM schema_version`).Scan(&v); err != nil {
		return err
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_version(v) VALUES (?)`, i+1); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// ---- helpers ----------------------------------------------------------------

// NewID returns prefix + 16 random hex characters.
func NewID(prefix string) string {
	b := make([]byte, 8)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// NewSecret returns a random URL-safe secret.
func NewSecret(nbytes int) string {
	b := make([]byte, nbytes)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// HashSecret is the stored form of tokens (they are high-entropy, so a fast
// hash is appropriate).
func HashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func now() int64 { return time.Now().Unix() }

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// IsUnique reports a UNIQUE constraint violation.
func IsUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// ---- meta -------------------------------------------------------------------

// GetMeta reads a metadata value.
func (s *Store) GetMeta(k string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT v FROM meta WHERE k=?`, k).Scan(&v)
	return v, notFound(err)
}

// DeleteMeta removes a metadata value.
func (s *Store) DeleteMeta(k string) error {
	_, err := s.db.Exec(`DELETE FROM meta WHERE k=?`, k)
	return err
}

// SetMeta writes a metadata value.
func (s *Store) SetMeta(k, v string) error {
	_, err := s.db.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

// ---- clients ------------------------------------------------------------------

// Client is an enrolled (or pending) agent installation.
type Client struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Platform     string            `json:"platform"`
	Status       string            `json:"status"` // pending | active | disabled | revoked
	Tags         map[string]string `json:"tags"`
	AllowedModes []string          `json:"allowed_modes"`
	BandwidthBps int64             `json:"bandwidth_bps"`
	// AutoPorts: public ports this client's services may open without an
	// administrator's approval, e.g. "10000-10999,2222" ("" = always ask).
	AutoPorts       string `json:"auto_ports"`
	MaxStreams      int    `json:"max_streams"`
	Draining        bool   `json:"draining"`
	CertSerial      string `json:"cert_serial,omitempty"`
	CertNotAfter    int64  `json:"cert_not_after,omitempty"`
	PrevCertSerial  string `json:"-"`
	PrevSerialUntil int64  `json:"-"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	AgentVersion    string `json:"agent_version"`
	LastPeer        string `json:"last_peer"`
	LastSeen        int64  `json:"last_seen"`
	CreatedAt       int64  `json:"created_at"`
}

const clientCols = `id,name,platform,status,tags,allowed_modes,bandwidth_bps,max_streams,draining,
	cert_serial,cert_not_after,prev_cert_serial,prev_serial_until,hostname,os,arch,agent_version,
	last_peer,last_seen,created_at,auto_ports`

func scanClient(r interface{ Scan(...any) error }) (*Client, error) {
	var c Client
	var tags, modes string
	var draining int
	err := r.Scan(&c.ID, &c.Name, &c.Platform, &c.Status, &tags, &modes, &c.BandwidthBps, &c.MaxStreams,
		&draining, &c.CertSerial, &c.CertNotAfter, &c.PrevCertSerial, &c.PrevSerialUntil, &c.Hostname,
		&c.OS, &c.Arch, &c.AgentVersion, &c.LastPeer, &c.LastSeen, &c.CreatedAt, &c.AutoPorts)
	if err != nil {
		return nil, err
	}
	c.Draining = draining == 1
	_ = json.Unmarshal([]byte(tags), &c.Tags)
	if c.Tags == nil {
		c.Tags = map[string]string{}
	}
	for _, m := range strings.Split(modes, ",") {
		if m = strings.TrimSpace(m); m != "" {
			c.AllowedModes = append(c.AllowedModes, m)
		}
	}
	return &c, nil
}

// CreateClient inserts a new client in status "pending".
func (s *Store) CreateClient(c *Client) error {
	if c.ID == "" {
		c.ID = NewID("cl_")
	}
	if c.Status == "" {
		c.Status = "pending"
	}
	if len(c.AllowedModes) == 0 {
		// agents default to tunnel-only (no encryption): allow it, an
		// administrator can restrict a client to encrypt
		c.AllowedModes = []string{"encrypt", "none"}
	}
	if c.Tags == nil {
		c.Tags = map[string]string{}
	}
	c.CreatedAt = now()
	tags, _ := json.Marshal(c.Tags)
	_, err := s.db.Exec(`INSERT INTO clients(id,name,platform,status,tags,allowed_modes,bandwidth_bps,max_streams,created_at)
		VALUES(?,?,?,?,?,?,?,?,?)`, c.ID, c.Name, c.Platform, c.Status, string(tags),
		strings.Join(c.AllowedModes, ","), c.BandwidthBps, c.MaxStreams, c.CreatedAt)
	return err
}

// GetClient finds a client by ID or name.
func (s *Store) GetClient(idOrName string) (*Client, error) {
	c, err := scanClient(s.db.QueryRow(`SELECT `+clientCols+` FROM clients WHERE id=? OR name=?`, idOrName, idOrName))
	if err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

// ListClients returns all clients.
func (s *Store) ListClients() ([]*Client, error) {
	rows, err := s.db.Query(`SELECT ` + clientCols + ` FROM clients ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Client{}
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateClientPolicy writes the operator-editable fields.
func (s *Store) UpdateClientPolicy(c *Client) error {
	tags, _ := json.Marshal(c.Tags)
	_, err := s.db.Exec(`UPDATE clients SET name=?,platform=?,tags=?,allowed_modes=?,bandwidth_bps=?,max_streams=?,draining=?,auto_ports=? WHERE id=?`,
		c.Name, c.Platform, string(tags), strings.Join(c.AllowedModes, ","), c.BandwidthBps, c.MaxStreams, b2i(c.Draining), c.AutoPorts, c.ID)
	return err
}

// SetClientStatus changes status (active, disabled, revoked).
func (s *Store) SetClientStatus(id, status string) error {
	_, err := s.db.Exec(`UPDATE clients SET status=? WHERE id=?`, status, id)
	return err
}

// SetClientCert records a newly issued certificate. The previous serial stays
// valid for grace (certificate rotation).
func (s *Store) SetClientCert(id, serial string, notAfter int64, grace time.Duration) error {
	_, err := s.db.Exec(`UPDATE clients SET prev_cert_serial=cert_serial, prev_serial_until=?,
		cert_serial=?, cert_not_after=?, status=CASE WHEN status='pending' THEN 'active' ELSE status END WHERE id=?`,
		time.Now().Add(grace).Unix(), serial, notAfter, id)
	return err
}

// TouchClient records the agent's facts on connect/heartbeat.
func (s *Store) TouchClient(id, hostname, os, arch, version, peer string) error {
	_, err := s.db.Exec(`UPDATE clients SET hostname=?,os=?,arch=?,agent_version=?,last_peer=?,last_seen=? WHERE id=?`,
		hostname, os, arch, version, peer, now(), id)
	return err
}

// SeenClient updates last_seen only.
func (s *Store) SeenClient(id string) error {
	_, err := s.db.Exec(`UPDATE clients SET last_seen=? WHERE id=?`, now(), id)
	return err
}

// DeleteClient removes a client and revokes its certificates.
func (s *Store) DeleteClient(id string) error {
	c, err := s.GetClient(id)
	if err != nil {
		return err
	}
	if err := s.RevokeSerials(c); err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM clients WHERE id=?`, c.ID)
	return err
}

// RevokeSerials adds a client's current and previous serials to the revocation list.
func (s *Store) RevokeSerials(c *Client) error {
	for _, sn := range []string{c.CertSerial, c.PrevCertSerial} {
		if sn == "" {
			continue
		}
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO revoked_serials(serial,client_id,revoked_at) VALUES(?,?,?)`,
			sn, c.ID, now()); err != nil {
			return err
		}
	}
	return nil
}

// RevokedSerials returns the full revocation list.
func (s *Store) RevokedSerials() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT serial FROM revoked_serials`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var sn string
		if err := rows.Scan(&sn); err != nil {
			return nil, err
		}
		out[sn] = true
	}
	return out, rows.Err()
}

// ---- enrollments --------------------------------------------------------------

// Enrollment is a one-time (or few-time) token for a client.
type Enrollment struct {
	ID         string `json:"id"`
	ClientID   string `json:"client_id"`
	ExpiresAt  int64  `json:"expires_at"`
	MaxUses    int    `json:"max_uses"`
	Uses       int    `json:"uses"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  int64  `json:"created_at"`
	ConsumedAt int64  `json:"consumed_at"`
}

// CreateEnrollment stores a token (hashed) and returns the secret.
func (s *Store) CreateEnrollment(clientID, createdBy string, ttl time.Duration, maxUses int) (*Enrollment, string, error) {
	if maxUses < 1 {
		maxUses = 1
	}
	e := &Enrollment{ID: NewID("en_"), ClientID: clientID, ExpiresAt: time.Now().Add(ttl).Unix(),
		MaxUses: maxUses, CreatedBy: createdBy, CreatedAt: now()}
	secret := NewSecret(24)
	_, err := s.db.Exec(`INSERT INTO enrollments(id,client_id,token_hash,expires_at,max_uses,created_by,created_at)
		VALUES(?,?,?,?,?,?,?)`, e.ID, e.ClientID, HashSecret(secret), e.ExpiresAt, e.MaxUses, e.CreatedBy, e.CreatedAt)
	return e, secret, err
}

// ConsumeEnrollment validates id+secret and counts one use atomically.
func (s *Store) ConsumeEnrollment(id, secret string) (*Enrollment, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var e Enrollment
	var hash string
	err = tx.QueryRow(`SELECT id,client_id,token_hash,expires_at,max_uses,uses FROM enrollments WHERE id=?`, id).
		Scan(&e.ID, &e.ClientID, &hash, &e.ExpiresAt, &e.MaxUses, &e.Uses)
	if err != nil {
		return nil, errors.New("invalid enrollment token")
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(HashSecret(secret))) != 1 {
		return nil, errors.New("invalid enrollment token")
	}
	if time.Now().Unix() > e.ExpiresAt {
		return nil, errors.New("enrollment token expired")
	}
	if e.Uses >= e.MaxUses {
		return nil, errors.New("enrollment token already used")
	}
	if _, err := tx.Exec(`UPDATE enrollments SET uses=uses+1, consumed_at=? WHERE id=?`, now(), id); err != nil {
		return nil, err
	}
	return &e, tx.Commit()
}

// ListEnrollments returns all enrollments (without secrets).
func (s *Store) ListEnrollments() ([]*Enrollment, error) {
	rows, err := s.db.Query(`SELECT id,client_id,expires_at,max_uses,uses,created_by,created_at,consumed_at FROM enrollments ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Enrollment{}
	for rows.Next() {
		var e Enrollment
		if err := rows.Scan(&e.ID, &e.ClientID, &e.ExpiresAt, &e.MaxUses, &e.Uses, &e.CreatedBy, &e.CreatedAt, &e.ConsumedAt); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// DeleteEnrollment removes a token.
func (s *Store) DeleteEnrollment(id string) error {
	r, err := s.db.Exec(`DELETE FROM enrollments WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- services -------------------------------------------------------------------

// Service is a published service with its LB and health policy.
type Service struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Protocol         string `json:"protocol"` // tcp | http
	Enabled          bool   `json:"enabled"`
	Algorithm        string `json:"algorithm"`
	HashKey          string `json:"hash_key"`
	RetryBudget      int    `json:"retry_budget"`
	SlowStartS       int    `json:"slow_start_s"`
	MaxConns         int    `json:"max_conns"`
	IdleTimeoutS     int    `json:"idle_timeout_s"`
	HealthType       string `json:"health_type"` // tcp | http | agent | none
	HealthPath       string `json:"health_path"`
	HealthExpect     string `json:"health_expect"`
	HealthIntervalMS int    `json:"health_interval_ms"`
	HealthTimeoutMS  int    `json:"health_timeout_ms"`
	HealthRise       int    `json:"health_rise"`
	HealthFall       int    `json:"health_fall"`
	CreatedAt        int64  `json:"created_at"`
}

const serviceCols = `id,name,protocol,enabled,algorithm,hash_key,retry_budget,slow_start_s,max_conns,idle_timeout_s,
	health_type,health_path,health_expect,health_interval_ms,health_timeout_ms,health_rise,health_fall,created_at`

func scanService(r interface{ Scan(...any) error }) (*Service, error) {
	var v Service
	var en int
	err := r.Scan(&v.ID, &v.Name, &v.Protocol, &en, &v.Algorithm, &v.HashKey, &v.RetryBudget, &v.SlowStartS,
		&v.MaxConns, &v.IdleTimeoutS, &v.HealthType, &v.HealthPath, &v.HealthExpect, &v.HealthIntervalMS,
		&v.HealthTimeoutMS, &v.HealthRise, &v.HealthFall, &v.CreatedAt)
	v.Enabled = en == 1
	return &v, err
}

// DefaultService returns a service with default policy.
func DefaultService(name string) *Service {
	return &Service{Name: name, Protocol: "tcp", Enabled: true, Algorithm: "ip-port-modulo", HashKey: "source-ip",
		RetryBudget: 2, IdleTimeoutS: 3600, HealthType: "tcp", HealthPath: "/", HealthExpect: "200-399",
		HealthIntervalMS: 5000, HealthTimeoutMS: 2000, HealthRise: 2, HealthFall: 2}
}

// CreateService inserts a service.
func (s *Store) CreateService(v *Service) error {
	if v.ID == "" {
		v.ID = NewID("svc_")
	}
	v.CreatedAt = now()
	_, err := s.db.Exec(`INSERT INTO services(`+serviceCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		v.ID, v.Name, v.Protocol, b2i(v.Enabled), v.Algorithm, v.HashKey, v.RetryBudget, v.SlowStartS, v.MaxConns,
		v.IdleTimeoutS, v.HealthType, v.HealthPath, v.HealthExpect, v.HealthIntervalMS, v.HealthTimeoutMS,
		v.HealthRise, v.HealthFall, v.CreatedAt)
	return err
}

// UpdateService rewrites all policy fields.
func (s *Store) UpdateService(v *Service) error {
	_, err := s.db.Exec(`UPDATE services SET name=?,protocol=?,enabled=?,algorithm=?,hash_key=?,retry_budget=?,
		slow_start_s=?,max_conns=?,idle_timeout_s=?,health_type=?,health_path=?,health_expect=?,health_interval_ms=?,
		health_timeout_ms=?,health_rise=?,health_fall=? WHERE id=?`,
		v.Name, v.Protocol, b2i(v.Enabled), v.Algorithm, v.HashKey, v.RetryBudget, v.SlowStartS, v.MaxConns,
		v.IdleTimeoutS, v.HealthType, v.HealthPath, v.HealthExpect, v.HealthIntervalMS, v.HealthTimeoutMS,
		v.HealthRise, v.HealthFall, v.ID)
	return err
}

// GetService finds a service by ID or name.
func (s *Store) GetService(idOrName string) (*Service, error) {
	v, err := scanService(s.db.QueryRow(`SELECT `+serviceCols+` FROM services WHERE id=? OR name=?`, idOrName, idOrName))
	if err != nil {
		return nil, notFound(err)
	}
	return v, nil
}

// ListServices returns all services.
func (s *Store) ListServices() ([]*Service, error) {
	rows, err := s.db.Query(`SELECT ` + serviceCols + ` FROM services ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Service{}
	for rows.Next() {
		v, err := scanService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// DeleteService removes a service with its grants and routes.
func (s *Store) DeleteService(id string) error {
	r, err := s.db.Exec(`DELETE FROM services WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- grants -------------------------------------------------------------------------

// Grant authorizes one client to serve one service.
type Grant struct {
	ServiceID string `json:"service_id"`
	ClientID  string `json:"client_id"`
	// Weight 1..1000 is set by the administrator; 0 means "use the weight
	// the agent asks for" (agent service setting weight, default 1).
	Weight   int  `json:"weight"`
	MaxConns int  `json:"max_conns"`
	Enabled  bool `json:"enabled"`
	Draining bool `json:"draining"`
	// TokenAt is when the grant's service token was created (the key
	// itself is never listed).
	TokenAt int64 `json:"token_created_at"`
}

// PutGrant inserts or updates a grant.
func (s *Store) PutGrant(g *Grant) error {
	if g.Weight < 0 {
		g.Weight = 0
	}
	_, err := s.db.Exec(`INSERT INTO grants(service_id,client_id,weight,max_conns,enabled,draining,psk,psk_at)
		VALUES(?,?,?,?,?,?,lower(hex(randomblob(32))),CAST(strftime('%s','now') AS INTEGER))
		ON CONFLICT(service_id,client_id) DO UPDATE SET weight=excluded.weight,max_conns=excluded.max_conns,
		enabled=excluded.enabled,draining=excluded.draining`,
		g.ServiceID, g.ClientID, g.Weight, g.MaxConns, b2i(g.Enabled), b2i(g.Draining))
	return err
}

// GetGrant reads one grant.
func (s *Store) GetGrant(serviceID, clientID string) (*Grant, error) {
	var g Grant
	var en, dr int
	err := s.db.QueryRow(`SELECT service_id,client_id,weight,max_conns,enabled,draining,psk_at FROM grants WHERE service_id=? AND client_id=?`,
		serviceID, clientID).Scan(&g.ServiceID, &g.ClientID, &g.Weight, &g.MaxConns, &en, &dr, &g.TokenAt)
	if err != nil {
		return nil, notFound(err)
	}
	g.Enabled, g.Draining = en == 1, dr == 1
	return &g, nil
}

// ListGrants returns grants, optionally filtered by service or client ID.
func (s *Store) ListGrants(serviceID, clientID string) ([]*Grant, error) {
	q := `SELECT service_id,client_id,weight,max_conns,enabled,draining,psk_at FROM grants WHERE 1=1`
	var args []any
	if serviceID != "" {
		q += ` AND service_id=?`
		args = append(args, serviceID)
	}
	if clientID != "" {
		q += ` AND client_id=?`
		args = append(args, clientID)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Grant{}
	for rows.Next() {
		var g Grant
		var en, dr int
		if err := rows.Scan(&g.ServiceID, &g.ClientID, &g.Weight, &g.MaxConns, &en, &dr, &g.TokenAt); err != nil {
			return nil, err
		}
		g.Enabled, g.Draining = en == 1, dr == 1
		out = append(out, &g)
	}
	return out, rows.Err()
}

// DeleteGrant removes a grant.
func (s *Store) DeleteGrant(serviceID, clientID string) error {
	r, err := s.db.Exec(`DELETE FROM grants WHERE service_id=? AND client_id=?`, serviceID, clientID)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- routes -----------------------------------------------------------------------------

// Route maps a public listener/host/path or port to a service.
type Route struct {
	ID            string `json:"id"`
	ServiceID     string `json:"service_id"`
	Listener      string `json:"listener"` // gateway kind: http | https | tcp | ssh
	Protocol      string `json:"protocol"` // protocol name from the catalog (e.g. rdp, mysql)
	Hostname      string `json:"hostname"`
	PathPrefix    string `json:"path_prefix"`
	StripPrefix   bool   `json:"strip_prefix"`
	Port          int    `json:"port"`
	TLSMode       string `json:"tls_mode"` // terminate | passthrough (https)
	TLSCertFile   string `json:"tls_cert_file"`
	TLSKeyFile    string `json:"tls_key_file"`
	ACME          bool   `json:"acme"`
	RedirectHTTPS bool   `json:"redirect_https"`
	Enabled       bool   `json:"enabled"`
	CreatedAt     int64  `json:"created_at"`
}

const routeCols = `id,service_id,listener,hostname,path_prefix,strip_prefix,port,tls_mode,tls_cert_file,tls_key_file,acme,redirect_https,enabled,created_at,protocol`

func scanRoute(r interface{ Scan(...any) error }) (*Route, error) {
	var v Route
	var strip, acme, redir, en int
	err := r.Scan(&v.ID, &v.ServiceID, &v.Listener, &v.Hostname, &v.PathPrefix, &strip, &v.Port, &v.TLSMode,
		&v.TLSCertFile, &v.TLSKeyFile, &acme, &redir, &en, &v.CreatedAt, &v.Protocol)
	v.StripPrefix, v.ACME, v.RedirectHTTPS, v.Enabled = strip == 1, acme == 1, redir == 1, en == 1
	return &v, err
}

// CreateRoute inserts a route.
func (s *Store) CreateRoute(v *Route) error {
	if v.ID == "" {
		v.ID = NewID("rt_")
	}
	v.CreatedAt = now()
	if v.Protocol == "" {
		v.Protocol = v.Listener
	}
	_, err := s.db.Exec(`INSERT INTO routes(`+routeCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		v.ID, v.ServiceID, v.Listener, v.Hostname, v.PathPrefix, b2i(v.StripPrefix), v.Port, v.TLSMode,
		v.TLSCertFile, v.TLSKeyFile, b2i(v.ACME), b2i(v.RedirectHTTPS), b2i(v.Enabled), v.CreatedAt, v.Protocol)
	return err
}

// UpdateRoute rewrites a route.
func (s *Store) UpdateRoute(v *Route) error {
	_, err := s.db.Exec(`UPDATE routes SET service_id=?,listener=?,hostname=?,path_prefix=?,strip_prefix=?,port=?,
		tls_mode=?,tls_cert_file=?,tls_key_file=?,acme=?,redirect_https=?,enabled=?,protocol=? WHERE id=?`,
		v.ServiceID, v.Listener, v.Hostname, v.PathPrefix, b2i(v.StripPrefix), v.Port, v.TLSMode, v.TLSCertFile,
		v.TLSKeyFile, b2i(v.ACME), b2i(v.RedirectHTTPS), b2i(v.Enabled), v.Protocol, v.ID)
	return err
}

// GetRoute reads one route.
func (s *Store) GetRoute(id string) (*Route, error) {
	v, err := scanRoute(s.db.QueryRow(`SELECT `+routeCols+` FROM routes WHERE id=?`, id))
	if err != nil {
		return nil, notFound(err)
	}
	return v, nil
}

// ListRoutes returns all routes.
func (s *Store) ListRoutes() ([]*Route, error) {
	rows, err := s.db.Query(`SELECT ` + routeCols + ` FROM routes ORDER BY listener, hostname, path_prefix`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Route{}
	for rows.Next() {
		v, err := scanRoute(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// DeleteRoute removes a route.
func (s *Store) DeleteRoute(id string) error {
	r, err := s.db.Exec(`DELETE FROM routes WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- users and tokens --------------------------------------------------------------

// User is a management account.
type User struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	PwHash   string `json:"-"`
	Role     string `json:"role"` // admin | operator | viewer
	Disabled bool   `json:"disabled"`
	// MustChange: the password is a default or was set by an administrator;
	// the user must change it before doing anything else.
	MustChange bool  `json:"must_change"`
	CreatedAt  int64 `json:"created_at"`
}

// CreateUser inserts a user.
func (s *Store) CreateUser(u *User) error {
	if u.ID == "" {
		u.ID = NewID("us_")
	}
	u.CreatedAt = now()
	_, err := s.db.Exec(`INSERT INTO users(id,username,pw_hash,role,disabled,must_change,created_at) VALUES(?,?,?,?,?,?,?)`,
		u.ID, u.Username, u.PwHash, u.Role, b2i(u.Disabled), b2i(u.MustChange), u.CreatedAt)
	return err
}

// UpdateUser rewrites password hash, role and disabled flag.
func (s *Store) UpdateUser(u *User) error {
	_, err := s.db.Exec(`UPDATE users SET pw_hash=?,role=?,disabled=?,must_change=? WHERE id=?`,
		u.PwHash, u.Role, b2i(u.Disabled), b2i(u.MustChange), u.ID)
	return err
}

// GetUser finds a user by ID or username.
func (s *Store) GetUser(idOrName string) (*User, error) {
	var u User
	var dis, mc int
	err := s.db.QueryRow(`SELECT id,username,pw_hash,role,disabled,must_change,created_at FROM users WHERE id=? OR username=?`,
		idOrName, idOrName).Scan(&u.ID, &u.Username, &u.PwHash, &u.Role, &dis, &mc, &u.CreatedAt)
	if err != nil {
		return nil, notFound(err)
	}
	u.Disabled, u.MustChange = dis == 1, mc == 1
	return &u, nil
}

// ListUsers returns all users.
func (s *Store) ListUsers() ([]*User, error) {
	rows, err := s.db.Query(`SELECT id,username,role,disabled,must_change,created_at FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		var u User
		var dis, mc int
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &dis, &mc, &u.CreatedAt); err != nil {
			return nil, err
		}
		u.Disabled, u.MustChange = dis == 1, mc == 1
		out = append(out, &u)
	}
	return out, rows.Err()
}

// CountUsers returns the number of users.
func (s *Store) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// DeleteUser removes a user and its tokens.
func (s *Store) DeleteUser(id string) error {
	r, err := s.db.Exec(`DELETE FROM users WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Token is an API session/token.
type Token struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	Name      string `json:"name"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	LastUsed  int64  `json:"last_used"`
}

// CreateToken issues a bearer token; the secret is returned once.
func (s *Store) CreateToken(userID, name string, ttl time.Duration) (*Token, string, error) {
	t := &Token{ID: NewID("tk_"), UserID: userID, Name: name, CreatedAt: now(), ExpiresAt: time.Now().Add(ttl).Unix()}
	secret := "tlbk_" + NewSecret(24)
	_, err := s.db.Exec(`INSERT INTO api_tokens(id,user_id,token_hash,name,created_at,expires_at) VALUES(?,?,?,?,?,?)`,
		t.ID, t.UserID, HashSecret(secret), t.Name, t.CreatedAt, t.ExpiresAt)
	return t, secret, err
}

// ResolveToken returns the active user for a bearer token.
func (s *Store) ResolveToken(secret string) (*User, *Token, error) {
	var t Token
	err := s.db.QueryRow(`SELECT id,user_id,name,created_at,expires_at,last_used FROM api_tokens WHERE token_hash=?`,
		HashSecret(secret)).Scan(&t.ID, &t.UserID, &t.Name, &t.CreatedAt, &t.ExpiresAt, &t.LastUsed)
	if err != nil {
		return nil, nil, ErrNotFound
	}
	if time.Now().Unix() > t.ExpiresAt {
		return nil, nil, errors.New("token expired")
	}
	u, err := s.GetUser(t.UserID)
	if err != nil || u.Disabled {
		return nil, nil, errors.New("user disabled")
	}
	if time.Now().Unix()-t.LastUsed > 60 {
		s.db.Exec(`UPDATE api_tokens SET last_used=? WHERE id=?`, now(), t.ID)
	}
	return u, &t, nil
}

// DeleteToken revokes a token by ID.
func (s *Store) DeleteToken(id string) error {
	_, err := s.db.Exec(`DELETE FROM api_tokens WHERE id=?`, id)
	return err
}

// PurgeExpiredTokens removes expired tokens.
func (s *Store) PurgeExpiredTokens() error {
	_, err := s.db.Exec(`DELETE FROM api_tokens WHERE expires_at < ?`, now())
	return err
}

// ---- IP rules ---------------------------------------------------------------------------

// IPRule allows or denies a CIDR on a scope (public, tunnel, api).
type IPRule struct {
	ID        string `json:"id"`
	CIDR      string `json:"cidr"`
	Action    string `json:"action"` // allow | deny
	Scope     string `json:"scope"`  // public | tunnel | api
	Note      string `json:"note"`
	CreatedAt int64  `json:"created_at"`
}

// CreateIPRule inserts a rule.
func (s *Store) CreateIPRule(r *IPRule) error {
	if r.ID == "" {
		r.ID = NewID("ip_")
	}
	r.CreatedAt = now()
	_, err := s.db.Exec(`INSERT INTO ip_rules(id,cidr,action,scope,note,created_at) VALUES(?,?,?,?,?,?)`,
		r.ID, r.CIDR, r.Action, r.Scope, r.Note, r.CreatedAt)
	return err
}

// ListIPRules returns all rules.
func (s *Store) ListIPRules() ([]*IPRule, error) {
	rows, err := s.db.Query(`SELECT id,cidr,action,scope,note,created_at FROM ip_rules ORDER BY scope, created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*IPRule{}
	for rows.Next() {
		var r IPRule
		if err := rows.Scan(&r.ID, &r.CIDR, &r.Action, &r.Scope, &r.Note, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// DeleteIPRule removes a rule.
func (s *Store) DeleteIPRule(id string) error {
	r, err := s.db.Exec(`DELETE FROM ip_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- audit -------------------------------------------------------------------------------

// AuditEvent is one audit record.
type AuditEvent struct {
	ID         int64  `json:"id"`
	TS         int64  `json:"ts"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	ObjectType string `json:"object_type"`
	ObjectID   string `json:"object_id"`
	SourceIP   string `json:"source_ip"`
	Result     string `json:"result"`
	Detail     string `json:"detail"`
}

// Audit appends an event. Callers must never put secrets in detail.
func (s *Store) Audit(e AuditEvent) error {
	if e.TS == 0 {
		e.TS = now()
	}
	if e.Result == "" {
		e.Result = "ok"
	}
	_, err := s.db.Exec(`INSERT INTO audit(ts,actor,action,object_type,object_id,source_ip,result,detail) VALUES(?,?,?,?,?,?,?,?)`,
		e.TS, e.Actor, e.Action, e.ObjectType, e.ObjectID, e.SourceIP, e.Result, e.Detail)
	return err
}

// ListAudit returns events since a time, newest first.
func (s *Store) ListAudit(ctx context.Context, since int64, limit int) ([]*AuditEvent, error) {
	if limit <= 0 || limit > 500000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,ts,actor,action,object_type,object_id,source_ip,result,detail
		FROM audit WHERE ts >= ? ORDER BY id DESC LIMIT ?`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.ObjectType, &e.ObjectID, &e.SourceIP, &e.Result, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// PurgeAudit removes events older than the cutoff.
func (s *Store) PurgeAudit(before int64) error {
	_, err := s.db.Exec(`DELETE FROM audit WHERE ts < ?`, before)
	return err
}

// ---- SSH jump-host login of a service --------------------------------------------

// ServiceSSH returns a service's SSH gateway user and bcrypt hash.
func (s *Store) ServiceSSH(serviceID string) (user, hash string, err error) {
	err = s.db.QueryRow(`SELECT ssh_user, ssh_pw_hash FROM services WHERE id=?`, serviceID).Scan(&user, &hash)
	return user, hash, notFound(err)
}

// SetServiceSSH stores a service's SSH gateway login.
func (s *Store) SetServiceSSH(serviceID, user, hash string) error {
	_, err := s.db.Exec(`UPDATE services SET ssh_user=?, ssh_pw_hash=? WHERE id=?`, user, hash, serviceID)
	return err
}

// ---- service requests (agent asks, administrator approves) --------------------------

// Request is an agent's request to publish a service (kind "service": a
// new service with its endpoints) or to join an existing one ("grant").
type Request struct {
	ID          string `json:"id"`
	ClientID    string `json:"client_id"`
	ServiceName string `json:"service_name"`
	Kind        string `json:"kind"`      // service | grant
	Endpoints   string `json:"endpoints"` // JSON [{protocol,port}]
	Target      string `json:"target"`
	SSHUser     string `json:"ssh_user"`
	SSHPwHash   string `json:"-"`
	Status      string `json:"status"` // pending | approved | rejected
	Detail      string `json:"detail"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

const reqCols = `id,client_id,service_name,kind,endpoints,target,ssh_user,ssh_pw_hash,status,detail,created_at,updated_at`

func scanRequest(r interface{ Scan(...any) error }) (*Request, error) {
	var q Request
	err := r.Scan(&q.ID, &q.ClientID, &q.ServiceName, &q.Kind, &q.Endpoints, &q.Target, &q.SSHUser, &q.SSHPwHash,
		&q.Status, &q.Detail, &q.CreatedAt, &q.UpdatedAt)
	return &q, err
}

// UpsertRequest records (or refreshes) a pending request. A rejected
// request stays rejected until it is deleted. It returns the stored row.
func (s *Store) UpsertRequest(q *Request) (*Request, error) {
	old, err := s.GetRequestFor(q.ClientID, q.ServiceName)
	if err == nil {
		if old.Status == "rejected" {
			return old, nil
		}
		_, err = s.db.Exec(`UPDATE service_requests SET kind=?,endpoints=?,target=?,ssh_user=?,ssh_pw_hash=?,status='pending',updated_at=? WHERE id=?`,
			q.Kind, q.Endpoints, q.Target, q.SSHUser, q.SSHPwHash, now(), old.ID)
		if err != nil {
			return nil, err
		}
		return s.GetRequest(old.ID)
	}
	q.ID, q.Status, q.CreatedAt, q.UpdatedAt = NewID("rq_"), "pending", now(), now()
	_, err = s.db.Exec(`INSERT INTO service_requests(`+reqCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		q.ID, q.ClientID, q.ServiceName, q.Kind, q.Endpoints, q.Target, q.SSHUser, q.SSHPwHash, q.Status, q.Detail,
		q.CreatedAt, q.UpdatedAt)
	return q, err
}

// GetRequest reads one request.
func (s *Store) GetRequest(id string) (*Request, error) {
	q, err := scanRequest(s.db.QueryRow(`SELECT `+reqCols+` FROM service_requests WHERE id=?`, id))
	if err != nil {
		return nil, notFound(err)
	}
	return q, nil
}

// GetRequestFor reads the request of a client for a service name.
func (s *Store) GetRequestFor(clientID, service string) (*Request, error) {
	q, err := scanRequest(s.db.QueryRow(`SELECT `+reqCols+` FROM service_requests WHERE client_id=? AND service_name=?`, clientID, service))
	if err != nil {
		return nil, notFound(err)
	}
	return q, nil
}

// ListRequests returns requests, optionally only those with a status.
func (s *Store) ListRequests(status string) ([]*Request, error) {
	q := `SELECT ` + reqCols + ` FROM service_requests`
	var args []any
	if status != "" {
		q += ` WHERE status=?`
		args = append(args, status)
	}
	rows, err := s.db.Query(q+` ORDER BY updated_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Request{}
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetRequestStatus marks a request approved or rejected.
func (s *Store) SetRequestStatus(id, status, detail string) error {
	_, err := s.db.Exec(`UPDATE service_requests SET status=?, detail=?, updated_at=? WHERE id=?`, status, detail, now(), id)
	return err
}

// DeleteRequest removes a request (an agent may then ask again).
func (s *Store) DeleteRequest(id string) error {
	r, err := s.db.Exec(`DELETE FROM service_requests WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetRequestSSH records the SSH login an agent last sent with its request.
func (s *Store) SetRequestSSH(id, user, hash string) error {
	_, err := s.db.Exec(`UPDATE service_requests SET ssh_user=?, ssh_pw_hash=?, updated_at=? WHERE id=?`, user, hash, now(), id)
	return err
}

// GrantKey returns the service-token key (hex) of a grant.
func (s *Store) GrantKey(serviceID, clientID string) (string, error) {
	var k string
	err := s.db.QueryRow(`SELECT psk FROM grants WHERE service_id=? AND client_id=?`, serviceID, clientID).Scan(&k)
	return k, notFound(err)
}

// RotateGrantKey replaces a grant's service-token key and returns it.
func (s *Store) RotateGrantKey(serviceID, clientID string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	k := hex.EncodeToString(b)
	r, err := s.db.Exec(`UPDATE grants SET psk=?, psk_at=? WHERE service_id=? AND client_id=?`, k, now(), serviceID, clientID)
	if err != nil {
		return "", err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return "", ErrNotFound
	}
	return k, nil
}
