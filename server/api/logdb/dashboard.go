// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

import (
	"context"
	"fmt"
	"sort"
	"strconv"
)

// The Overview dashboard: totals, time series and top-N breakdowns of the
// transaction log in one call, computed the same way by both back ends.

// TxTotals are the headline numbers of the window.
type TxTotals struct {
	Count     int64   `json:"count"`
	Failed    int64   `json:"failed"`
	BytesIn   int64   `json:"bytes_in"`
	BytesOut  int64   `json:"bytes_out"`
	ClientIPs int64   `json:"client_ips"`
	Hosts     int64   `json:"hosts"`
	P50MS     float64 `json:"p50_ms"`
	P95MS     float64 `json:"p95_ms"`
	OpenAvgMS float64 `json:"open_avg_ms"`
}

// TxBucket is one time bucket of the transaction log.
type TxBucket struct {
	TS       int64   `json:"ts"`
	Count    int64   `json:"count"`
	Failed   int64   `json:"failed"`
	BytesIn  int64   `json:"bytes_in"`
	BytesOut int64   `json:"bytes_out"`
	P50MS    float64 `json:"p50_ms"`
	P95MS    float64 `json:"p95_ms"`
}

// TxKeyBucket is one (time bucket, key) cell, e.g. transactions per service.
type TxKeyBucket struct {
	TS     int64  `json:"ts"`
	Key    string `json:"key"`
	Count  int64  `json:"count"`
	Failed int64  `json:"failed"`
	Bytes  int64  `json:"bytes"`
}

// TxDashboard is the whole answer of /tlb_api/v1/dashboard.
type TxDashboard struct {
	Step          int64         `json:"step"`
	Totals        TxTotals      `json:"totals"`
	Series        []TxBucket    `json:"series"`
	ByServiceTime []TxKeyBucket `json:"by_service_time"`
	ByService     []TxGroup     `json:"by_service"`
	ByResult      []TxGroup     `json:"by_result"`
	ByBackend     []TxGroup     `json:"by_backend"`
	ByKind        []TxGroup     `json:"by_kind"`
	ByClientIP    []TxGroup     `json:"by_client_ip"`
	ByHost        []TxGroup     `json:"by_host"`
	ByStatus      []TxGroup     `json:"by_status"`
}

// dashTopN caps each breakdown; dashSeriesKeys caps the per-service series
// (the rest folds into "Other").
const (
	dashTopN       = 10
	dashSeriesKeys = 6
)

// foldKeys keeps the busiest keys of cells (by total count) and folds the
// rest into "Other", so a chart never needs a ninth color.
func foldKeys(cells []TxKeyBucket, keep int) []TxKeyBucket {
	tot := map[string]int64{}
	for _, c := range cells {
		tot[c.Key] += c.Count
	}
	keys := make([]string, 0, len(tot))
	for k := range tot {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if tot[keys[i]] != tot[keys[j]] {
			return tot[keys[i]] > tot[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) <= keep {
		return cells
	}
	top := map[string]bool{}
	for _, k := range keys[:keep-1] {
		top[k] = true
	}
	other := map[int64]*TxKeyBucket{}
	out := make([]TxKeyBucket, 0, len(cells))
	for _, c := range cells {
		if top[c.Key] {
			out = append(out, c)
			continue
		}
		o := other[c.TS]
		if o == nil {
			o = &TxKeyBucket{TS: c.TS, Key: "Other"}
			other[c.TS] = o
		}
		o.Count += c.Count
		o.Failed += c.Failed
		o.Bytes += c.Bytes
	}
	for _, o := range other {
		out = append(out, *o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TS != out[j].TS {
			return out[i].TS < out[j].TS
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// ---- CSV -----------------------------------------------------------------------------

// Dashboard computes the Overview dashboard from the CSV partitions.
func (c *CSV) Dashboard(_ context.Context, f TxFilter, step int) (*TxDashboard, error) {
	rows, err := c.matchingTx(f)
	if err != nil {
		return nil, err
	}
	d := &TxDashboard{Step: int64(step)}
	type gacc struct {
		g    TxGroup
		durs []float64
	}
	group := func(key func(*TransactionRow) string) []TxGroup {
		m := map[string]*gacc{}
		for i := range rows {
			r := &rows[i]
			k := key(r)
			if k == "\x00" {
				continue
			}
			a := m[k]
			if a == nil {
				a = &gacc{g: TxGroup{Key: k}}
				m[k] = a
			}
			a.g.Count++
			if failedResult(r.Result) {
				a.g.Failed++
			}
			a.g.BytesIn += int64(r.BytesIn)
			a.g.BytesOut += int64(r.BytesOut)
			a.durs = append(a.durs, r.DurationMS)
		}
		list := make([]TxGroup, 0, len(m))
		for _, a := range m {
			sort.Float64s(a.durs)
			a.g.P50MS, a.g.P95MS = quantile(a.durs, 0.5), quantile(a.durs, 0.95)
			list = append(list, a.g)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Count != list[j].Count {
				return list[i].Count > list[j].Count
			}
			return list[i].Key < list[j].Key
		})
		if len(list) > dashTopN {
			list = list[:dashTopN]
		}
		return list
	}
	d.ByService = group(func(r *TransactionRow) string { return r.Service })
	d.ByResult = group(func(r *TransactionRow) string { return r.Result })
	d.ByBackend = group(func(r *TransactionRow) string { return r.Backend })
	d.ByKind = group(func(r *TransactionRow) string { return r.Kind })
	d.ByClientIP = group(func(r *TransactionRow) string { return r.ClientIP })
	d.ByHost = group(func(r *TransactionRow) string {
		if r.Host == "" {
			return "\x00"
		}
		return r.Host
	})
	d.ByStatus = group(func(r *TransactionRow) string {
		if r.Status == 0 {
			return "\x00"
		}
		return strconv.Itoa(int(r.Status))
	})

	// Totals and time series.
	ips, hosts := map[string]bool{}, map[string]bool{}
	all := make([]float64, 0, len(rows))
	var openSum float64
	buckets := map[int64]*gacc{}
	cells := map[[2]string]*TxKeyBucket{}
	for i := range rows {
		r := &rows[i]
		t := &d.Totals
		t.Count++
		if failedResult(r.Result) {
			t.Failed++
		}
		t.BytesIn += int64(r.BytesIn)
		t.BytesOut += int64(r.BytesOut)
		ips[r.ClientIP] = true
		if r.Host != "" {
			hosts[r.Host] = true
		}
		all = append(all, r.DurationMS)
		openSum += float64(r.OpenMS)

		ts := bucketOf(r.TS, step)
		b := buckets[ts]
		if b == nil {
			b = &gacc{g: TxGroup{}}
			buckets[ts] = b
		}
		b.g.Count++
		if failedResult(r.Result) {
			b.g.Failed++
		}
		b.g.BytesIn += int64(r.BytesIn)
		b.g.BytesOut += int64(r.BytesOut)
		b.durs = append(b.durs, r.DurationMS)

		ck := [2]string{strconv.FormatInt(ts, 10), r.Service}
		cell := cells[ck]
		if cell == nil {
			cell = &TxKeyBucket{TS: ts, Key: r.Service}
			cells[ck] = cell
		}
		cell.Count++
		if failedResult(r.Result) {
			cell.Failed++
		}
		cell.Bytes += int64(r.BytesIn + r.BytesOut)
	}
	d.Totals.ClientIPs, d.Totals.Hosts = int64(len(ips)), int64(len(hosts))
	if len(all) > 0 {
		sort.Float64s(all)
		d.Totals.P50MS, d.Totals.P95MS = quantile(all, 0.5), quantile(all, 0.95)
		d.Totals.OpenAvgMS = openSum / float64(len(all))
	}
	d.Series = make([]TxBucket, 0, len(buckets))
	for ts, b := range buckets {
		sort.Float64s(b.durs)
		d.Series = append(d.Series, TxBucket{TS: ts, Count: b.g.Count, Failed: b.g.Failed, BytesIn: b.g.BytesIn,
			BytesOut: b.g.BytesOut, P50MS: quantile(b.durs, 0.5), P95MS: quantile(b.durs, 0.95)})
	}
	sort.Slice(d.Series, func(i, j int) bool { return d.Series[i].TS < d.Series[j].TS })
	list := make([]TxKeyBucket, 0, len(cells))
	for _, c := range cells {
		list = append(list, *c)
	}
	d.ByServiceTime = foldKeys(list, dashSeriesKeys)
	return d, nil
}

// ---- ClickHouse ----------------------------------------------------------------------

// Dashboard computes the Overview dashboard with aggregate queries.
func (d *ClickHouse) Dashboard(ctx context.Context, f TxFilter, step int) (*TxDashboard, error) {
	p := txParams(f)
	p["step"] = strconv.Itoa(step)
	p["top"] = strconv.Itoa(dashTopN)
	tbl := d.tbl(TTransactions)
	out := &TxDashboard{Step: int64(step)}

	tot, err := Query[TxTotals](ctx, d, fmt.Sprintf(`SELECT toInt64(count()) AS count,
		toInt64(countIf(result NOT IN ('ok', 'redirect'))) AS failed,
		toInt64(sum(bytes_in)) AS bytes_in, toInt64(sum(bytes_out)) AS bytes_out,
		toInt64(uniqExact(client_ip)) AS client_ips, toInt64(uniqExactIf(host, host != '')) AS hosts,
		ifNotFinite(quantile(0.5)(duration_ms), 0) AS p50_ms, ifNotFinite(quantile(0.95)(duration_ms), 0) AS p95_ms,
		ifNotFinite(avg(open_ms), 0) AS open_avg_ms
		FROM %s WHERE %s`, tbl, txFilterSQL), p)
	if err != nil {
		return nil, err
	}
	if len(tot) == 1 {
		out.Totals = tot[0]
	}
	bucket := `toInt64(toUnixTimestamp(toStartOfInterval(ts, toIntervalSecond({step:UInt32}))))`
	if out.Series, err = Query[TxBucket](ctx, d, fmt.Sprintf(`SELECT %s AS ts, toInt64(count()) AS count,
		toInt64(countIf(result NOT IN ('ok', 'redirect'))) AS failed,
		toInt64(sum(bytes_in)) AS bytes_in, toInt64(sum(bytes_out)) AS bytes_out,
		quantile(0.5)(duration_ms) AS p50_ms, quantile(0.95)(duration_ms) AS p95_ms
		FROM %s WHERE %s GROUP BY ts ORDER BY ts`, bucket, tbl, txFilterSQL), p); err != nil {
		return nil, err
	}
	cells, err := Query[TxKeyBucket](ctx, d, fmt.Sprintf(`SELECT %s AS ts, toString(service) AS key, toInt64(count()) AS count,
		toInt64(countIf(result NOT IN ('ok', 'redirect'))) AS failed, toInt64(sum(bytes_in + bytes_out)) AS bytes
		FROM %s WHERE %s GROUP BY ts, key ORDER BY ts, key`, bucket, tbl, txFilterSQL), p)
	if err != nil {
		return nil, err
	}
	out.ByServiceTime = foldKeys(cells, dashSeriesKeys)

	dims := []struct {
		expr, where string
		dst         *[]TxGroup
	}{
		{"toString(service)", "", &out.ByService},
		{"toString(result)", "", &out.ByResult},
		{"toString(backend)", "", &out.ByBackend},
		{"toString(kind)", "", &out.ByKind},
		{"client_ip", "", &out.ByClientIP},
		{"host", "AND host != ''", &out.ByHost},
		{"toString(status)", "AND status != 0", &out.ByStatus},
	}
	for _, dm := range dims {
		g, err := Query[TxGroup](ctx, d, fmt.Sprintf(`SELECT %s AS key, toInt64(count()) AS count,
			toInt64(countIf(result NOT IN ('ok', 'redirect'))) AS failed,
			toInt64(sum(bytes_in)) AS bytes_in, toInt64(sum(bytes_out)) AS bytes_out,
			quantile(0.5)(duration_ms) AS p50_ms, quantile(0.95)(duration_ms) AS p95_ms
			FROM %s WHERE %s %s GROUP BY key ORDER BY count DESC, key LIMIT {top:UInt32}`, dm.expr, tbl, txFilterSQL, dm.where), p)
		if err != nil {
			return nil, err
		}
		*dm.dst = g
	}
	return out, nil
}
