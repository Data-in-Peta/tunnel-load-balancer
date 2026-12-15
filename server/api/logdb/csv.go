// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CSV stores the logs as CSV files: <dir>/<table>/<table>-<partition>.csv,
// one file per partition per table, partitioned like the ClickHouse tables
// (transactions by day YYYYMMDD, the other tables by month YYYYMM). Every
// file starts with a header row of the column names. Expired partitions are
// deleted whole.
type CSV struct {
	cfg    Config
	log    *slog.Logger
	w      *writer
	fileMu sync.RWMutex // appends exclude readers of the same files
	stop   chan struct{}
	done   chan struct{}
}

var rowTypes = map[string]reflect.Type{
	TTransactions:   reflect.TypeOf(TransactionRow{}),
	TAudit:          reflect.TypeOf(AuditRow{}),
	THealth:         reflect.TypeOf(HealthRow{}),
	TInstanceHealth: reflect.TypeOf(InstanceHealthRow{}),
}

// OpenCSV creates the directories, removes expired partitions and starts
// the writer.
func OpenCSV(cfg Config, log *slog.Logger) (*CSV, error) {
	cfg.Defaults()
	if cfg.Dir == "" {
		return nil, errors.New("log_db.dir is required for csv mode")
	}
	for _, t := range Tables {
		if err := os.MkdirAll(filepath.Join(cfg.Dir, t), 0o750); err != nil {
			return nil, err
		}
	}
	c := &CSV{cfg: cfg, log: log, stop: make(chan struct{}), done: make(chan struct{})}
	c.prune(time.Now())
	c.w = newWriter(log, cfg.MaxQueue, c.append)
	go c.retention()
	return c, nil
}

// Dir returns the log directory.
func (c *CSV) Dir() string { return c.cfg.Dir }

// Insert queues one row.
func (c *CSV) Insert(table string, row any) { c.w.Insert(table, row) }

// Close flushes and stops.
func (c *CSV) Close() {
	c.w.close()
	select {
	case <-c.stop:
	default:
		close(c.stop)
	}
	<-c.done
}

// Status returns the writer state.
func (c *CSV) Status() Status {
	st := c.w.status()
	st.Mode, st.Dir = ModeCSV, c.cfg.Dir
	return st
}

// ---- files --------------------------------------------------------------------------

func daily(table string) bool { return table == TTransactions }

// partition returns YYYYMMDD (transactions) or YYYYMM from a row timestamp.
func partition(table, ts string) string {
	if len(ts) < 10 {
		ts = TS(time.Now())
	}
	if daily(table) {
		return ts[0:4] + ts[5:7] + ts[8:10]
	}
	return ts[0:4] + ts[5:7]
}

func (c *CSV) path(table, part string) string {
	return filepath.Join(c.cfg.Dir, table, table+"-"+part+".csv")
}

// PartitionFile returns the file a row timestamp belongs to.
func (c *CSV) PartitionFile(table string, t time.Time) string {
	return c.path(table, partition(table, TS(t)))
}

type colField struct {
	name string
	idx  int
}

var colCache sync.Map // reflect.Type -> []colField

func columns(t reflect.Type) []colField {
	if v, ok := colCache.Load(t); ok {
		return v.([]colField)
	}
	var cols []colField
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			cols = append(cols, colField{name, i})
		}
	}
	colCache.Store(t, cols)
	return cols
}

func header(t reflect.Type) []string {
	var h []string
	for _, c := range columns(t) {
		h = append(h, c.name)
	}
	return h
}

func encodeRow(row any) []string {
	v := reflect.ValueOf(row)
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	cols := columns(v.Type())
	out := make([]string, len(cols))
	for i, c := range cols {
		f := v.Field(c.idx)
		switch f.Kind() {
		case reflect.String:
			out[i] = f.String()
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			out[i] = strconv.FormatInt(f.Int(), 10)
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			out[i] = strconv.FormatUint(f.Uint(), 10)
		case reflect.Float32:
			out[i] = strconv.FormatFloat(f.Float(), 'f', -1, 32)
		case reflect.Float64:
			out[i] = strconv.FormatFloat(f.Float(), 'f', -1, 64)
		case reflect.Bool:
			out[i] = strconv.FormatBool(f.Bool())
		}
	}
	return out
}

func tsOf(row any) string {
	v := reflect.ValueOf(row)
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if f := v.FieldByName("TS"); f.IsValid() && f.Kind() == reflect.String {
		return f.String()
	}
	return ""
}

// append writes one batch, grouped by partition file, preserving order.
func (c *CSV) append(_ context.Context, table string, rows []any) error {
	if len(rows) == 0 {
		return nil
	}
	t := reflect.TypeOf(rows[0])
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	groups := map[string][]any{}
	var order []string
	for _, r := range rows {
		p := partition(table, tsOf(r))
		if _, ok := groups[p]; !ok {
			order = append(order, p)
		}
		groups[p] = append(groups[p], r)
	}
	c.fileMu.Lock()
	defer c.fileMu.Unlock()
	for _, p := range order {
		if err := c.appendFile(c.path(table, p), t, groups[p]); err != nil {
			return err
		}
	}
	return nil
}

func (c *CSV) appendFile(path string, t reflect.Type, rows []any) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	bw := bufio.NewWriterSize(f, 256<<10)
	cw := csv.NewWriter(bw)
	if fi.Size() == 0 {
		cw.Write(header(t))
	}
	for _, r := range rows {
		cw.Write(encodeRow(r))
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		f.Close()
		return err
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// partitions lists a table's partitions, oldest first.
func (c *CSV) partitions(table string) []string {
	ents, err := os.ReadDir(filepath.Join(c.cfg.Dir, table))
	if err != nil {
		return nil
	}
	var parts []string
	prefix := table + "-"
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, prefix) && strings.HasSuffix(n, ".csv") {
			parts = append(parts, strings.TrimSuffix(strings.TrimPrefix(n, prefix), ".csv"))
		}
	}
	sort.Strings(parts)
	return parts
}

// readRows decodes every row of a table with ts >= from.
func readRows[T any](c *CSV, table string, from time.Time) ([]T, error) {
	fromTS := TS(from)
	fromPart := partition(table, fromTS)
	t := reflect.TypeOf((*T)(nil)).Elem()
	byName := map[string]int{}
	for _, col := range columns(t) {
		byName[col.name] = col.idx
	}
	var out []T
	for _, p := range c.partitions(table) {
		if p < fromPart {
			continue
		}
		rows, err := c.readFile(c.path(table, p), byName, fromTS, t)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out = append(out, r.Interface().(T))
		}
	}
	return out, nil
}

func (c *CSV) readFile(path string, byName map[string]int, fromTS string, t reflect.Type) ([]reflect.Value, error) {
	c.fileMu.RLock()
	defer c.fileMu.RUnlock()
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(bufio.NewReaderSize(f, 256<<10))
	r.FieldsPerRecord = -1
	r.ReuseRecord = true
	hdr, err := r.Read()
	if err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	fieldIdx := make([]int, len(hdr)) // csv column -> struct field (-1 = unknown column)
	tsCol := -1
	for i, h := range hdr {
		fieldIdx[i] = -1
		if idx, ok := byName[h]; ok {
			fieldIdx[i] = idx
		}
		if h == "ts" {
			tsCol = i
		}
	}
	var out []reflect.Value
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rec) != len(hdr) {
			continue // skip a damaged line, keep reading
		}
		if tsCol >= 0 && rec[tsCol] < fromTS {
			continue
		}
		v := reflect.New(t).Elem()
		for i, s := range rec {
			if fieldIdx[i] >= 0 {
				setField(v.Field(fieldIdx[i]), s)
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func setField(f reflect.Value, s string) {
	switch f.Kind() {
	case reflect.String:
		f.SetString(s)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, _ := strconv.ParseInt(s, 10, 64)
		f.SetInt(n)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, _ := strconv.ParseUint(s, 10, 64)
		f.SetUint(n)
	case reflect.Float32, reflect.Float64:
		n, _ := strconv.ParseFloat(s, 64)
		f.SetFloat(n)
	case reflect.Bool:
		b, _ := strconv.ParseBool(s)
		f.SetBool(b)
	}
}

// ---- retention -------------------------------------------------------------------------

func (c *CSV) retention() {
	defer close(c.done)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case now := <-t.C:
			c.prune(now)
		}
	}
}

// prune deletes partitions whose whole period is older than the retention.
func (c *CSV) prune(now time.Time) {
	for _, table := range Tables {
		cutoff := now.UTC().AddDate(0, 0, -c.cfg.retention(table))
		for _, p := range c.partitions(table) {
			var end time.Time
			if daily(table) {
				d, err := time.ParseInLocation("20060102", p, time.UTC)
				if err != nil {
					continue
				}
				end = d.AddDate(0, 0, 1)
			} else {
				m, err := time.ParseInLocation("200601", p, time.UTC)
				if err != nil {
					continue
				}
				end = m.AddDate(0, 1, 0)
			}
			if !end.After(cutoff) {
				c.fileMu.Lock()
				err := os.Remove(c.path(table, p))
				c.fileMu.Unlock()
				if err == nil {
					c.log.Info("expired log partition removed", "table", table, "partition", p)
				}
			}
		}
	}
}

// ---- queries --------------------------------------------------------------------------

func since(secs int) time.Time { return time.Now().Add(-time.Duration(secs) * time.Second) }

func tsMillis(ts string) int64 {
	t, err := ParseTS(ts)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

func matchTx(r *TransactionRow, f TxFilter) bool {
	if f.Service != "" && r.Service != f.Service {
		return false
	}
	if f.Result != "" && r.Result != f.Result && !(f.Result == "failed" && failedResult(r.Result)) {
		return false
	}
	if f.ClientIP != "" && r.ClientIP != f.ClientIP {
		return false
	}
	if f.Backend != "" && r.Backend != f.Backend {
		return false
	}
	if f.Q != "" && !strings.Contains(strings.ToLower(r.Host+" "+r.Path+" "+r.Error+" "+r.Target), strings.ToLower(f.Q)) {
		return false
	}
	return true
}

func (c *CSV) matchingTx(f TxFilter) ([]TransactionRow, error) {
	rows, err := readRows[TransactionRow](c, TTransactions, since(f.Secs))
	if err != nil {
		return nil, err
	}
	out := rows[:0]
	for i := range rows {
		if matchTx(&rows[i], f) {
			out = append(out, rows[i])
		}
	}
	return out, nil
}

// Transactions returns matching transactions, newest first.
func (c *CSV) Transactions(_ context.Context, f TxFilter) ([]Transaction, error) {
	rows, err := c.matchingTx(f)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].TS > rows[j].TS })
	if f.Limit > 0 && len(rows) > f.Limit {
		rows = rows[:f.Limit]
	}
	out := make([]Transaction, 0, len(rows))
	for _, r := range rows {
		out = append(out, Transaction{TSMS: tsMillis(r.TS), Node: r.Node, Kind: r.Kind, Service: r.Service, Host: r.Host,
			Method: r.Method, Path: r.Path, Status: int(r.Status), ClientIP: r.ClientIP, ClientPort: int(r.ClientPort),
			Backend: r.Backend, Target: r.Target, Result: r.Result, Error: r.Error, Attempts: int(r.Attempts),
			OpenMS: float64(r.OpenMS), DurationMS: r.DurationMS, BytesIn: int64(r.BytesIn), BytesOut: int64(r.BytesOut)})
	}
	return out, nil
}

func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(q*float64(len(sorted)))) - 1
	return sorted[max(0, min(i, len(sorted)-1))]
}

// TxSummary groups matching transactions by result, service, backend and kind.
func (c *CSV) TxSummary(_ context.Context, f TxFilter) (map[string][]TxGroup, error) {
	rows, err := c.matchingTx(f)
	if err != nil {
		return nil, err
	}
	dims := map[string]func(*TransactionRow) string{
		"result":  func(r *TransactionRow) string { return r.Result },
		"service": func(r *TransactionRow) string { return r.Service },
		"backend": func(r *TransactionRow) string { return r.Backend },
		"kind":    func(r *TransactionRow) string { return r.Kind },
	}
	out := map[string][]TxGroup{}
	for dim, key := range dims {
		groups := map[string]*TxGroup{}
		durs := map[string][]float64{}
		for i := range rows {
			r := &rows[i]
			k := key(r)
			g := groups[k]
			if g == nil {
				g = &TxGroup{Key: k}
				groups[k] = g
			}
			g.Count++
			if failedResult(r.Result) {
				g.Failed++
			}
			g.BytesIn += int64(r.BytesIn)
			g.BytesOut += int64(r.BytesOut)
			durs[k] = append(durs[k], r.DurationMS)
		}
		list := make([]TxGroup, 0, len(groups))
		for k, g := range groups {
			d := durs[k]
			sort.Float64s(d)
			g.P50MS, g.P95MS = quantile(d, 0.5), quantile(d, 0.95)
			list = append(list, *g)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Count != list[j].Count {
				return list[i].Count > list[j].Count
			}
			return list[i].Key < list[j].Key
		})
		if len(list) > 50 {
			list = list[:50]
		}
		out["by_"+dim] = list
	}
	return out, nil
}

func bucketOf(ts string, step int) int64 {
	t, err := ParseTS(ts)
	if err != nil || step <= 0 {
		return 0
	}
	return t.Unix() / int64(step) * int64(step)
}

func (c *CSV) healthRows(node string, secs int) ([]HealthRow, error) {
	rows, err := readRows[HealthRow](c, THealth, since(secs))
	if err != nil {
		return nil, err
	}
	out := rows[:0]
	for _, r := range rows {
		if r.Node == node {
			out = append(out, r)
		}
	}
	return out, nil
}

// History returns traffic counters bucketed by step seconds (same
// aggregation as the ClickHouse query).
func (c *CSV) History(_ context.Context, node string, secs, step int) ([]HistPoint, error) {
	rows, err := c.healthRows(node, secs)
	if err != nil {
		return nil, err
	}
	type acc struct {
		p                  HistPoint
		n                  int
		activeSum, openSum float64
	}
	buckets := map[int64]*acc{}
	for _, r := range rows {
		b := bucketOf(r.TS, step)
		a := buckets[b]
		if a == nil {
			a = &acc{p: HistPoint{TS: b, Healthy: math.MaxInt64}}
			buckets[b] = a
		}
		a.n++
		p := &a.p
		p.BytesIn = max(p.BytesIn, int64(r.BytesInTotal))
		p.BytesOut = max(p.BytesOut, int64(r.BytesOutTotal))
		p.Conns = max(p.Conns, int64(r.ConnsTotal))
		p.Failures = max(p.Failures, int64(r.FailuresTotal))
		p.NoBackend = max(p.NoBackend, int64(r.NoBackendTotal))
		p.Tunnels = max(p.Tunnels, int64(r.Tunnels))
		p.Healthy = min(p.Healthy, int64(r.Healthy))
		p.Unhealthy = max(p.Unhealthy, int64(r.Unhealthy))
		p.AuthFail = max(p.AuthFail, int64(r.AuthFailTotal))
		a.activeSum += float64(r.Active)
		a.openSum += float64(r.OpenAvgMS)
	}
	out := make([]HistPoint, 0, len(buckets))
	for _, a := range buckets {
		a.p.Active = int64(math.Round(a.activeSum / float64(a.n)))
		a.p.OpenMillis = a.openSum / float64(a.n)
		out = append(out, a.p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, nil
}

// HealthHistory returns process and host health bucketed by step seconds.
func (c *CSV) HealthHistory(_ context.Context, node string, secs, step int) ([]HealthPoint, error) {
	rows, err := c.healthRows(node, secs)
	if err != nil {
		return nil, err
	}
	type acc struct {
		p               HealthPoint
		n               int
		cpuSum, loadSum float64
	}
	buckets := map[int64]*acc{}
	for _, r := range rows {
		b := bucketOf(r.TS, step)
		a := buckets[b]
		if a == nil {
			a = &acc{p: HealthPoint{TS: b, DiskFree: math.MaxInt64}}
			buckets[b] = a
		}
		a.n++
		p := &a.p
		p.RSS = max(p.RSS, int64(r.RSSBytes))
		p.Heap = max(p.Heap, int64(r.HeapBytes))
		p.Gor = max(p.Gor, int64(r.Goroutines))
		p.FDs = max(p.FDs, int64(r.OpenFDs))
		p.DiskFree = min(p.DiskFree, int64(r.DiskFreeBytes))
		p.LogQueued = max(p.LogQueued, int64(r.LogQueued))
		a.cpuSum += float64(r.CPUPct)
		a.loadSum += float64(r.Load1)
	}
	out := make([]HealthPoint, 0, len(buckets))
	for _, a := range buckets {
		a.p.CPUPct = a.cpuSum / float64(a.n)
		a.p.Load1 = a.loadSum / float64(a.n)
		out = append(out, a.p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, nil
}

// InstanceEvents returns recent instance health changes, newest first.
func (c *CSV) InstanceEvents(_ context.Context, secs int) ([]InstanceEvent, error) {
	rows, err := readRows[InstanceHealthRow](c, TInstanceHealth, since(secs))
	if err != nil {
		return nil, err
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].TS > rows[j].TS })
	if len(rows) > 1000 {
		rows = rows[:1000]
	}
	out := make([]InstanceEvent, 0, len(rows))
	for _, r := range rows {
		out = append(out, InstanceEvent{TSMS: tsMillis(r.TS), Service: r.Service, Client: r.Client, State: r.State,
			Detail: r.Detail, Instance: r.InstanceID})
	}
	return out, nil
}

// Audit returns matching audit events, newest first.
func (c *CSV) Audit(_ context.Context, f AuditFilter) ([]AuditEvent, error) {
	rows, err := readRows[AuditRow](c, TAudit, time.Unix(f.Since, 0))
	if err != nil {
		return nil, err
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].TS > rows[j].TS })
	out := []AuditEvent{}
	for _, r := range rows {
		if f.Result != "" && r.Result != f.Result && !(f.Result == "denied" && r.Result != "ok") {
			continue
		}
		if f.Actor != "" && r.Actor != f.Actor {
			continue
		}
		if f.Action != "" && !strings.HasPrefix(r.Action, f.Action) {
			continue
		}
		out = append(out, AuditEvent{ID: int64(len(out) + 1), TS: tsMillis(r.TS) / 1000, Actor: r.Actor, Action: r.Action,
			ObjectType: r.ObjectType, ObjectID: r.ObjectID, SourceIP: r.SourceIP, Result: r.Result, Detail: r.Detail})
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out, nil
}
