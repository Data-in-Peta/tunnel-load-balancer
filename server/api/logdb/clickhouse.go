// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// ClickHouse stores the logs in ClickHouse tables. Queries use ClickHouse
// HTTP query parameters ({name:Type}), so values are always bound
// server-side, never concatenated into SQL.
type ClickHouse struct {
	cfg  Config
	log  *slog.Logger
	hc   *http.Client
	base string
	pass string
	w    *writer
}

// OpenClickHouse connects, creates the database objects and starts the writer.
func OpenClickHouse(ctx context.Context, cfg Config, log *slog.Logger) (*ClickHouse, error) {
	cfg.Defaults()
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("log_db.url must be http(s)://host:port, got %q", cfg.URL)
	}
	if !identRe(cfg.Database) {
		return nil, fmt.Errorf("log_db.database %q is not a plain identifier", cfg.Database)
	}
	pass := cfg.Password
	if pass == "" && cfg.PasswordFile != "" {
		b, err := os.ReadFile(cfg.PasswordFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("log_db.password_file: %w", err)
		}
		pass = strings.TrimSpace(string(b))
	}
	d := &ClickHouse{cfg: cfg, log: log, hc: &http.Client{Timeout: 30 * time.Second},
		base: strings.TrimSuffix(cfg.URL, "/") + "/", pass: pass}
	if err := d.migrate(ctx); err != nil {
		return nil, err
	}
	d.w = newWriter(log, cfg.MaxQueue, d.insert)
	return d, nil
}

// Database returns the database name.
func (d *ClickHouse) Database() string { return d.cfg.Database }

// Insert queues one row.
func (d *ClickHouse) Insert(table string, row any) { d.w.Insert(table, row) }

// Close flushes and stops the writer.
func (d *ClickHouse) Close() { d.w.close() }

// Status returns the writer state.
func (d *ClickHouse) Status() Status {
	st := d.w.status()
	st.Mode, st.URL, st.Database = ModeClickHouse, d.cfg.URL, d.cfg.Database
	return st
}

func (d *ClickHouse) insert(ctx context.Context, table string, rows []any) error {
	var buf bytes.Buffer
	for _, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return d.execBody(ctx, fmt.Sprintf("INSERT INTO %s.%s FORMAT JSONEachRow", d.cfg.Database, table), &buf)
}

// ---- HTTP -------------------------------------------------------------------------

func (d *ClickHouse) do(ctx context.Context, query string, params map[string]string, body io.Reader) (*http.Response, error) {
	v := url.Values{}
	v.Set("output_format_json_quote_64bit_integers", "0")
	for k, p := range params {
		v.Set("param_"+k, p)
	}
	var rd io.Reader
	if body == nil {
		rd = strings.NewReader(query)
	} else {
		v.Set("query", query)
		rd = body
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base+"?"+v.Encode(), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ClickHouse-User", d.cfg.User)
	if d.pass != "" {
		req.Header.Set("X-ClickHouse-Key", d.pass)
	}
	resp, err := d.hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		resp.Body.Close()
		return nil, fmt.Errorf("clickhouse: %s", strings.TrimSpace(string(b)))
	}
	return resp, nil
}

// Exec runs a statement.
func (d *ClickHouse) Exec(ctx context.Context, query string, params map[string]string) error {
	resp, err := d.do(ctx, query, params, nil)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

func (d *ClickHouse) execBody(ctx context.Context, query string, body io.Reader) error {
	resp, err := d.do(ctx, query, nil, body)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// Query runs a SELECT (FORMAT JSONEachRow is appended) and decodes each row.
func Query[T any](ctx context.Context, d *ClickHouse, query string, params map[string]string) ([]T, error) {
	resp, err := d.do(ctx, query+" FORMAT JSONEachRow", params, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out := []T{}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		var v T
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, sc.Err()
}

// ---- queries ------------------------------------------------------------------------

func (d *ClickHouse) tbl(name string) string { return d.cfg.Database + "." + name }

// History returns traffic counters bucketed by step seconds.
func (d *ClickHouse) History(ctx context.Context, node string, secs, step int) ([]HistPoint, error) {
	q := fmt.Sprintf(`SELECT toInt64(toUnixTimestamp(toStartOfInterval(ts, toIntervalSecond({step:UInt32})))) AS ts,
		toInt64(max(bytes_in_total)) AS bytes_in, toInt64(max(bytes_out_total)) AS bytes_out,
		toInt64(max(connections_total)) AS connections_total, toInt64(max(failures_total)) AS failures_total,
		toInt64(max(no_backend_total)) AS no_backend_total, toInt64(round(avg(active_connections))) AS active_connections,
		toInt64(max(tunnels)) AS tunnels, toInt64(min(instances_healthy)) AS instances_healthy,
		toInt64(max(instances_unhealthy)) AS instances_unhealthy, toInt64(max(auth_failures_total)) AS auth_failures_total,
		avg(stream_open_avg_ms) AS stream_open_avg_ms
		FROM %s WHERE node = {node:String} AND ts >= now64(3) - toIntervalSecond({secs:UInt32})
		GROUP BY ts ORDER BY ts`, d.tbl(THealth))
	return Query[HistPoint](ctx, d, q, map[string]string{"node": node, "secs": strconv.Itoa(secs), "step": strconv.Itoa(step)})
}

// HealthHistory returns process and host health bucketed by step seconds.
func (d *ClickHouse) HealthHistory(ctx context.Context, node string, secs, step int) ([]HealthPoint, error) {
	q := fmt.Sprintf(`SELECT toInt64(toUnixTimestamp(toStartOfInterval(ts, toIntervalSecond({step:UInt32})))) AS ts,
		avg(cpu_pct) AS cpu_pct, toInt64(max(rss_bytes)) AS rss_bytes, toInt64(max(heap_bytes)) AS heap_bytes,
		toInt64(max(goroutines)) AS goroutines, toInt64(max(open_fds)) AS open_fds, avg(load1) AS load1,
		toInt64(min(disk_free_bytes)) AS disk_free_bytes, toInt64(max(logdb_queued)) AS logdb_queued
		FROM %s WHERE node = {node:String} AND ts >= now64(3) - toIntervalSecond({secs:UInt32})
		GROUP BY ts ORDER BY ts`, d.tbl(THealth))
	return Query[HealthPoint](ctx, d, q, map[string]string{"node": node, "secs": strconv.Itoa(secs), "step": strconv.Itoa(step)})
}

// InstanceEvents returns recent instance health changes, newest first.
func (d *ClickHouse) InstanceEvents(ctx context.Context, secs int) ([]InstanceEvent, error) {
	q := fmt.Sprintf(`SELECT toUnixTimestamp64Milli(ts) AS ts_ms, service, client, state, detail, instance_id
		FROM %s WHERE ts >= now64(3) - toIntervalSecond({secs:UInt32}) ORDER BY ts DESC LIMIT 1000`, d.tbl(TInstanceHealth))
	return Query[InstanceEvent](ctx, d, q, map[string]string{"secs": strconv.Itoa(secs)})
}

const txFilterSQL = `ts >= now64(3) - toIntervalSecond({secs:UInt32})
	AND ({service:String} = '' OR service = {service:String})
	AND ({result:String} = '' OR result = {result:String} OR ({result:String} = 'failed' AND result NOT IN ('ok', 'redirect')))
	AND ({ip:String} = '' OR client_ip = {ip:String})
	AND ({backend:String} = '' OR backend = {backend:String})
	AND ({q:String} = '' OR positionCaseInsensitive(concat(host, ' ', path, ' ', error, ' ', target), {q:String}) > 0)`

func txParams(f TxFilter) map[string]string {
	return map[string]string{"secs": strconv.Itoa(f.Secs), "service": f.Service, "result": f.Result,
		"ip": f.ClientIP, "backend": f.Backend, "q": f.Q}
}

// Transactions returns matching transactions, newest first.
func (d *ClickHouse) Transactions(ctx context.Context, f TxFilter) ([]Transaction, error) {
	p := txParams(f)
	p["limit"] = strconv.Itoa(f.Limit)
	q := fmt.Sprintf(`SELECT toUnixTimestamp64Milli(ts) AS ts_ms, node, kind, service, host, method, path, status,
		client_ip, client_port, backend, target, result, error, attempts, open_ms, duration_ms, bytes_in, bytes_out
		FROM %s WHERE %s ORDER BY ts DESC LIMIT {limit:UInt32}`, d.tbl(TTransactions), txFilterSQL)
	return Query[Transaction](ctx, d, q, p)
}

// TxSummary groups matching transactions by result, service, backend and kind.
func (d *ClickHouse) TxSummary(ctx context.Context, f TxFilter) (map[string][]TxGroup, error) {
	out := map[string][]TxGroup{}
	for _, dim := range []string{"result", "service", "backend", "kind"} {
		q := fmt.Sprintf(`SELECT toString(%s) AS key, toInt64(count()) AS count,
			toInt64(countIf(result NOT IN ('ok', 'redirect'))) AS failed,
			toInt64(sum(bytes_in)) AS bytes_in, toInt64(sum(bytes_out)) AS bytes_out,
			quantile(0.5)(duration_ms) AS p50_ms, quantile(0.95)(duration_ms) AS p95_ms
			FROM %s WHERE %s GROUP BY key ORDER BY count DESC LIMIT 50`, dim, d.tbl(TTransactions), txFilterSQL)
		g, err := Query[TxGroup](ctx, d, q, txParams(f))
		if err != nil {
			return nil, err
		}
		out["by_"+dim] = g
	}
	return out, nil
}

// Audit returns matching audit events, newest first.
func (d *ClickHouse) Audit(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	q := fmt.Sprintf(`SELECT toInt64(rowNumberInAllBlocks() + 1) AS id, toInt64(toUnixTimestamp(ts)) AS ts, actor, action,
		object_type, object_id, source_ip, result, detail FROM %s
		WHERE ts >= toDateTime64({since:Int64}, 3)
		AND ({result:String} = '' OR result = {result:String} OR ({result:String} = 'denied' AND result != 'ok'))
		AND ({actor:String} = '' OR actor = {actor:String})
		AND ({action:String} = '' OR startsWith(action, {action:String}))
		ORDER BY ts DESC LIMIT {limit:UInt32}`, d.tbl(TAudit))
	return Query[AuditEvent](ctx, d, q, map[string]string{"since": strconv.FormatInt(f.Since, 10),
		"limit": strconv.Itoa(f.Limit), "result": f.Result, "actor": f.Actor, "action": f.Action})
}
