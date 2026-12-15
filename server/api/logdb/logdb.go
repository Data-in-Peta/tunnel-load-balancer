// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package logdb is TunnelLB's LOG-DB: every server-side log record (proxied
// transactions with their outcome, the audit trail, server-health samples
// and instance health changes).
//
// Two back ends implement the same Store interface:
//
//   - clickhouse: tables in a ClickHouse database (dip_tunnellb).
//   - csv: one CSV file per partition per table under a directory, with the
//     same partitioning as the ClickHouse tables (transactions by day, the
//     others by month), so a host without ClickHouse still keeps every log.
//
// Writes are batched and never block the data path. When the back end
// cannot be written, records wait in a bounded in-memory queue and are
// retried; records that overflow the queue go to the process log (journald)
// as JSON and are counted, so nothing disappears silently.
package logdb

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"
)

// Back-end modes.
const (
	ModeClickHouse = "clickhouse"
	ModeCSV        = "csv"
	ModeOff        = "off"
)

// Config selects the back end and retention.
type Config struct {
	// Mode is clickhouse, csv or off. Empty: clickhouse when URL is set,
	// otherwise csv.
	Mode string `yaml:"mode"`

	// ClickHouse.
	URL          string `yaml:"url"`           // e.g. http://127.0.0.1:8123
	Database     string `yaml:"database"`      // default dip_tunnellb
	User         string `yaml:"user"`          // default tunnellb
	PasswordFile string `yaml:"password_file"` // default /etc/tunnellb/logdb.password
	// Password, when set (from the GUI settings), is used instead of the file.
	Password string `yaml:"-" json:"-"`

	// CSV: directory holding <table>/<table>-<partition>.csv
	// (default <data_dir>/logs).
	Dir string `yaml:"dir"`

	// Retention in days per record kind.
	TransactionsDays int `yaml:"transactions_days"`
	AuditDays        int `yaml:"audit_days"`
	HealthDays       int `yaml:"health_days"`
	// Queue bound (records across all tables) before overflow to the journal.
	MaxQueue int `yaml:"max_queue"`
}

// Defaults fills unset fields.
func (c *Config) Defaults() {
	if c.Database == "" {
		c.Database = "dip_tunnellb"
	}
	if c.User == "" {
		c.User = "tunnellb"
	}
	if c.PasswordFile == "" {
		c.PasswordFile = "/etc/tunnellb/logdb.password"
	}
	if c.TransactionsDays <= 0 {
		c.TransactionsDays = 90
	}
	if c.AuditDays <= 0 {
		c.AuditDays = 365
	}
	if c.HealthDays <= 0 {
		c.HealthDays = 30
	}
	if c.MaxQueue <= 0 {
		c.MaxQueue = 200000
	}
}

// EffectiveMode resolves an empty mode.
func (c *Config) EffectiveMode() string {
	switch {
	case c.Mode != "":
		return c.Mode
	case c.URL != "":
		return ModeClickHouse
	default:
		return ModeCSV
	}
}

func (c *Config) retention(table string) int {
	switch table {
	case TTransactions:
		return c.TransactionsDays
	case TAudit:
		return c.AuditDays
	default:
		return c.HealthDays
	}
}

// Table names.
const (
	TAudit          = "tlb_audit"
	TTransactions   = "tlb_transactions"
	THealth         = "tlb_health"
	TInstanceHealth = "tlb_instance_health"
)

// Tables lists every log table.
var Tables = []string{TTransactions, TAudit, THealth, TInstanceHealth}

// Store is a LOG-DB back end.
type Store interface {
	// Insert queues one row (a *Row type of this package). Never blocks.
	Insert(table string, row any)
	Status() Status
	Close()

	Transactions(ctx context.Context, f TxFilter) ([]Transaction, error)
	TxSummary(ctx context.Context, f TxFilter) (map[string][]TxGroup, error)
	Dashboard(ctx context.Context, f TxFilter, step int) (*TxDashboard, error)
	History(ctx context.Context, node string, secs, step int) ([]HistPoint, error)
	HealthHistory(ctx context.Context, node string, secs, step int) ([]HealthPoint, error)
	InstanceEvents(ctx context.Context, secs int) ([]InstanceEvent, error)
	Audit(ctx context.Context, f AuditFilter) ([]AuditEvent, error)
}

// Status reports writer health for the GUI and metrics.
type Status struct {
	Mode     string `json:"mode"`
	URL      string `json:"url,omitempty"`
	Database string `json:"database,omitempty"`
	Dir      string `json:"dir,omitempty"`
	Healthy  bool   `json:"healthy"`
	Queued   int    `json:"queued"`
	Written  int64  `json:"written"`
	Dropped  int64  `json:"dropped"`
	LastErr  string `json:"last_error,omitempty"`
}

// Open starts the configured back end. It returns nil (and no error) for
// mode "off".
func Open(ctx context.Context, cfg Config, dataDir string, log *slog.Logger) (Store, error) {
	cfg.Defaults()
	switch cfg.EffectiveMode() {
	case ModeOff:
		return nil, nil
	case ModeCSV:
		if cfg.Dir == "" {
			cfg.Dir = filepath.Join(dataDir, "logs")
		}
		return OpenCSV(cfg, log)
	case ModeClickHouse:
		return OpenClickHouse(ctx, cfg, log)
	default:
		return nil, fmt.Errorf("log_db.mode must be clickhouse, csv or off (got %q)", cfg.Mode)
	}
}

// TSLayout is the timestamp format of every row (UTC, milliseconds).
const TSLayout = "2006-01-02 15:04:05.000"

// TS formats a time for row timestamps (DateTime64(3, 'UTC') in ClickHouse).
func TS(t time.Time) string { return t.UTC().Format(TSLayout) }

// ParseTS parses a row timestamp.
func ParseTS(s string) (time.Time, error) { return time.ParseInLocation(TSLayout, s, time.UTC) }

func identRe(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, r := range s {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
