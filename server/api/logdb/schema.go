// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

import (
	"context"
	"fmt"
	"strings"
)

// Row types. Field names are the column names.

// AuditRow is one audit-trail event.
type AuditRow struct {
	TS         string `json:"ts"`
	Node       string `json:"node"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	ObjectType string `json:"object_type"`
	ObjectID   string `json:"object_id"`
	SourceIP   string `json:"source_ip"`
	Result     string `json:"result"`
	Detail     string `json:"detail"`
}

// TransactionRow is one public connection or HTTP request and its outcome.
type TransactionRow struct {
	TS         string  `json:"ts"`        // when it started
	Node       string  `json:"node"`      // gateway host
	Kind       string  `json:"kind"`      // http | https | tcp | passthrough
	Service    string  `json:"service"`   // service name ("" when no route)
	Host       string  `json:"host"`      // HTTP Host / TLS SNI
	Method     string  `json:"method"`    // HTTP method
	Path       string  `json:"path"`      // HTTP path (no query string)
	Status     uint16  `json:"status"`    // HTTP status
	ClientIP   string  `json:"client_ip"` // public client
	ClientPort uint16  `json:"client_port"`
	Backend    string  `json:"backend"` // TunnelLB client name that served it
	InstanceID string  `json:"instance_id"`
	Target     string  `json:"target"` // agent's local target
	Result     string  `json:"result"` // ok | http_error | no_backend | open_failed | no_route | rejected | error
	Error      string  `json:"error"`
	Attempts   uint8   `json:"attempts"`
	OpenMS     float32 `json:"open_ms"` // time to reach the target through the tunnel
	DurationMS float64 `json:"duration_ms"`
	BytesIn    uint64  `json:"bytes_in"`  // client -> service
	BytesOut   uint64  `json:"bytes_out"` // service -> client
}

// HealthRow is one server-health sample.
type HealthRow struct {
	TS              string  `json:"ts"`
	Node            string  `json:"node"`
	CPUPct          float32 `json:"cpu_pct"`
	RSSBytes        uint64  `json:"rss_bytes"`
	HeapBytes       uint64  `json:"heap_bytes"`
	Goroutines      uint32  `json:"goroutines"`
	OpenFDs         uint32  `json:"open_fds"`
	Load1           float32 `json:"load1"`
	DiskFreeBytes   uint64  `json:"disk_free_bytes"`
	Tunnels         uint32  `json:"tunnels"`
	Healthy         uint32  `json:"instances_healthy"`
	Unhealthy       uint32  `json:"instances_unhealthy"`
	Active          uint32  `json:"active_connections"`
	ConnsTotal      uint64  `json:"connections_total"`
	FailuresTotal   uint64  `json:"failures_total"`
	NoBackendTotal  uint64  `json:"no_backend_total"`
	BytesInTotal    uint64  `json:"bytes_in_total"`
	BytesOutTotal   uint64  `json:"bytes_out_total"`
	AuthFailTotal   uint64  `json:"auth_failures_total"`
	OpenAvgMS       float32 `json:"stream_open_avg_ms"`
	LogQueued       uint32  `json:"logdb_queued"`
	LogDroppedTotal uint64  `json:"logdb_dropped_total"`
}

// InstanceHealthRow is one instance health transition.
type InstanceHealthRow struct {
	TS         string `json:"ts"`
	Node       string `json:"node"`
	Service    string `json:"service"`
	Client     string `json:"client"`
	InstanceID string `json:"instance_id"`
	State      string `json:"state"` // healthy | unhealthy
	Detail     string `json:"detail"`
}

func (d *ClickHouse) migrate(ctx context.Context) error {
	db := d.cfg.Database
	stmts := []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS %s", db),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.%s (
			ts DateTime64(3, 'UTC'),
			node LowCardinality(String),
			actor String,
			action LowCardinality(String),
			object_type LowCardinality(String),
			object_id String,
			source_ip String,
			result LowCardinality(String),
			detail String
		) ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (ts, action)
		TTL toDateTime(ts) + INTERVAL %d DAY`, db, TAudit, d.cfg.AuditDays),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.%s (
			ts DateTime64(3, 'UTC'),
			node LowCardinality(String),
			kind LowCardinality(String),
			service LowCardinality(String),
			host String,
			method LowCardinality(String),
			path String,
			status UInt16,
			client_ip String,
			client_port UInt16,
			backend LowCardinality(String),
			instance_id String,
			target String,
			result LowCardinality(String),
			error String,
			attempts UInt8,
			open_ms Float32,
			duration_ms Float64,
			bytes_in UInt64,
			bytes_out UInt64
		) ENGINE = MergeTree PARTITION BY toYYYYMMDD(ts) ORDER BY (service, ts)
		TTL toDateTime(ts) + INTERVAL %d DAY`, db, TTransactions, d.cfg.TransactionsDays),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.%s (
			ts DateTime64(3, 'UTC'),
			node LowCardinality(String),
			cpu_pct Float32,
			rss_bytes UInt64,
			heap_bytes UInt64,
			goroutines UInt32,
			open_fds UInt32,
			load1 Float32,
			disk_free_bytes UInt64,
			tunnels UInt32,
			instances_healthy UInt32,
			instances_unhealthy UInt32,
			active_connections UInt32,
			connections_total UInt64,
			failures_total UInt64,
			no_backend_total UInt64,
			bytes_in_total UInt64,
			bytes_out_total UInt64,
			auth_failures_total UInt64,
			stream_open_avg_ms Float32,
			logdb_queued UInt32,
			logdb_dropped_total UInt64
		) ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (node, ts)
		TTL toDateTime(ts) + INTERVAL %d DAY`, db, THealth, d.cfg.HealthDays),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.%s (
			ts DateTime64(3, 'UTC'),
			node LowCardinality(String),
			service LowCardinality(String),
			client LowCardinality(String),
			instance_id String,
			state LowCardinality(String),
			detail String
		) ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (service, ts)
		TTL toDateTime(ts) + INTERVAL %d DAY`, db, TInstanceHealth, d.cfg.HealthDays),
	}
	for _, s := range stmts {
		if err := d.Exec(ctx, s, nil); err != nil {
			return fmt.Errorf("log-db schema: %w", err)
		}
	}
	// Keep retention in step with the configuration (no rewrite of old parts).
	want := map[string]int{TAudit: d.cfg.AuditDays, TTransactions: d.cfg.TransactionsDays, THealth: d.cfg.HealthDays, TInstanceHealth: d.cfg.HealthDays}
	type row struct {
		Name string `json:"name"`
		TTL  string `json:"engine_full"`
	}
	rows, err := Query[row](ctx, d, "SELECT name, engine_full FROM system.tables WHERE database = {db:String}", map[string]string{"db": db})
	if err != nil {
		return fmt.Errorf("log-db schema: %w", err)
	}
	for _, r := range rows {
		days, ok := want[r.Name]
		if !ok || strings.Contains(r.TTL, fmt.Sprintf("toIntervalDay(%d)", days)) {
			continue
		}
		q := fmt.Sprintf("ALTER TABLE %s.%s MODIFY TTL toDateTime(ts) + INTERVAL %d DAY SETTINGS materialize_ttl_after_modify = 0", db, r.Name, days)
		if err := d.Exec(ctx, q, nil); err != nil {
			return fmt.Errorf("log-db retention: %w", err)
		}
	}
	return nil
}
