// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

import (
	"bufio"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func newCSV(t *testing.T) (*CSV, string) {
	dir := t.TempDir()
	c, err := OpenCSV(Config{Dir: dir, TransactionsDays: 10, AuditDays: 400, HealthDays: 40}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return c, dir
}

func files(t *testing.T, dir, table string) []string {
	ents, _ := os.ReadDir(filepath.Join(dir, table))
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// One CSV file per partition per table, each with a header row; transactions
// are partitioned by day, the other tables by month.
func TestCSVPartitionsAndQueries(t *testing.T) {
	c, dir := newCSV(t)
	now := time.Now().UTC()
	yday := now.AddDate(0, 0, -1)
	tx := func(ts time.Time, svc, result string, dur float64) TransactionRow {
		return TransactionRow{TS: TS(ts), Node: "n1", Kind: "http", Service: svc, Host: "app.test", Method: "GET",
			Path: "/a,\"b\"", Status: 200, ClientIP: "203.0.113.7", Backend: "branch-a", Result: result,
			DurationMS: dur, BytesIn: 10, BytesOut: 100}
	}
	c.Insert(TTransactions, tx(yday, "web", "ok", 5))
	c.Insert(TTransactions, tx(now.Add(-time.Minute), "web", "ok", 10))
	c.Insert(TTransactions, tx(now.Add(-30*time.Second), "web", "no_backend", 1))
	c.Insert(TTransactions, tx(now.Add(-10*time.Second), "api", "ok", 20))
	c.Insert(TAudit, AuditRow{TS: TS(now), Node: "n1", Actor: "admin", Action: "client.create", Result: "ok", Detail: "x"})
	c.Insert(TAudit, AuditRow{TS: TS(now), Node: "n1", Actor: "agent:a", Action: "tunnel.connect", Result: "denied"})
	for i := 0; i < 6; i++ {
		c.Insert(THealth, HealthRow{TS: TS(now.Add(time.Duration(i-6) * 10 * time.Second)), Node: "n1", CPUPct: float32(i),
			RSSBytes: uint64(100 + i), ConnsTotal: uint64(i * 10), Active: 2, Healthy: 3, DiskFreeBytes: 1000})
	}
	c.Insert(TInstanceHealth, InstanceHealthRow{TS: TS(now), Service: "web", Client: "branch-a", State: "unhealthy", Detail: "refused"})
	time.Sleep(1500 * time.Millisecond) // writer flushes every second

	want := []string{"tlb_transactions-" + yday.Format("20060102") + ".csv", "tlb_transactions-" + now.Format("20060102") + ".csv"}
	if yday.Format("20060102") == now.Format("20060102") {
		want = want[1:]
	}
	if got := files(t, dir, TTransactions); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("transaction files %v, want %v", got, want)
	}
	if got := files(t, dir, TAudit); len(got) != 1 || got[0] != "tlb_audit-"+now.Format("200601")+".csv" {
		t.Fatalf("audit files %v", got)
	}
	f, _ := os.Open(filepath.Join(dir, TTransactions, want[len(want)-1]))
	first, _ := bufio.NewReader(f).ReadString('\n')
	f.Close()
	if !strings.HasPrefix(first, "ts,node,kind,service,host,method,path,status,") {
		t.Fatalf("header: %q", first)
	}

	ctx := context.Background()
	txs, err := c.Transactions(ctx, TxFilter{Secs: 3600, Limit: 10})
	if err != nil || len(txs) != 3 || txs[0].Service != "api" || txs[0].Path != "/a,\"b\"" {
		t.Fatalf("transactions: %v %+v", err, txs)
	}
	if f, _ := c.Transactions(ctx, TxFilter{Secs: 3600, Result: "failed", Limit: 10}); len(f) != 1 || f[0].Result != "no_backend" {
		t.Fatalf("failed filter: %+v", f)
	}
	if q, _ := c.Transactions(ctx, TxFilter{Secs: 3600, Q: "APP.TEST", Service: "web", Limit: 10}); len(q) != 2 {
		t.Fatalf("search: %d", len(q))
	}
	if all, _ := c.Transactions(ctx, TxFilter{Secs: 3 * 86400, Limit: 10}); len(all) != 4 {
		t.Fatalf("3 days: %d", len(all))
	}
	sum, err := c.TxSummary(ctx, TxFilter{Secs: 3600})
	if err != nil || sum["by_service"][0].Key != "web" || sum["by_service"][0].Count != 2 || sum["by_service"][0].Failed != 1 {
		t.Fatalf("summary: %v %+v", err, sum["by_service"])
	}
	if p95 := sum["by_result"][0].P95MS; sum["by_result"][0].Key != "ok" || p95 != 20 {
		t.Fatalf("by_result: %+v", sum["by_result"])
	}
	db, err := c.Dashboard(ctx, TxFilter{Secs: 3600}, 60)
	if err != nil || db.Totals.Count != 3 || db.Totals.Failed != 1 || db.Totals.ClientIPs != 1 || db.Totals.BytesOut != 300 ||
		db.Totals.P95MS != 20 || len(db.Series) == 0 || db.ByStatus[0].Key != "200" || db.ByHost[0].Count != 3 ||
		db.ByClientIP[0].Key != "203.0.113.7" || len(db.ByServiceTime) < 2 {
		t.Fatalf("dashboard: %v %+v", err, db)
	}
	var n int64
	for _, b := range db.Series {
		n += b.Count
	}
	if n != 3 {
		t.Fatalf("dashboard series total %d", n)
	}
	cells := []TxKeyBucket{}
	for i, k := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		cells = append(cells, TxKeyBucket{TS: 60, Key: k, Count: int64(10 - i)})
	}
	if f := foldKeys(cells, 6); len(f) != 6 || f[0].Key != "Other" || f[0].Count != 3+4+5 {
		t.Fatalf("foldKeys: %+v", f)
	}
	hist, _ := c.History(ctx, "n1", 3600, 60)
	if len(hist) == 0 || hist[len(hist)-1].Conns < 30 || hist[0].Active != 2 || hist[0].Healthy != 3 {
		t.Fatalf("history: %+v", hist)
	}
	hh, _ := c.HealthHistory(ctx, "n1", 3600, 3600)
	if len(hh) != 1 || hh[0].RSS != 105 || hh[0].DiskFree != 1000 || hh[0].CPUPct != 2.5 {
		t.Fatalf("health history: %+v", hh)
	}
	if ev, _ := c.InstanceEvents(ctx, 3600); len(ev) != 1 || ev[0].Detail != "refused" {
		t.Fatalf("events: %+v", ev)
	}
	if a, _ := c.Audit(ctx, AuditFilter{Since: now.Add(-time.Hour).Unix(), Result: "denied", Limit: 10}); len(a) != 1 || a[0].Actor != "agent:a" {
		t.Fatalf("audit denied: %+v", a)
	}
	if a, _ := c.Audit(ctx, AuditFilter{Action: "client.", Limit: 10}); len(a) != 1 || a[0].Action != "client.create" {
		t.Fatalf("audit prefix: %+v", a)
	}

	// A damaged line (e.g. a crash mid-write) is skipped; reading continues.
	p := filepath.Join(dir, TAudit, "tlb_audit-"+now.Format("200601")+".csv")
	af, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	af.WriteString("\"broken,line\n")
	af.Close()
	c.Insert(TAudit, AuditRow{TS: TS(now), Actor: "admin", Action: "route.create", Result: "ok"})
	c.Close()
	c2, _ := OpenCSV(Config{Dir: dir}, slog.New(slog.DiscardHandler))
	defer c2.Close()
	if a, _ := c2.Audit(ctx, AuditFilter{Limit: 10}); len(a) < 2 {
		t.Fatalf("after damaged line: %+v", a)
	}
}

// Expired partitions are deleted whole; current ones stay.
func TestCSVRetention(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{
		"tlb_transactions/tlb_transactions-20200101.csv", "tlb_audit/tlb_audit-202001.csv",
		"tlb_health/tlb_health-202001.csv", "tlb_instance_health/tlb_instance_health-202001.csv",
	} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o750)
		os.WriteFile(filepath.Join(dir, f), []byte("ts\n"), 0o640)
	}
	now := time.Now().UTC()
	keep := filepath.Join(dir, "tlb_transactions", "tlb_transactions-"+now.Format("20060102")+".csv")
	os.WriteFile(keep, []byte("ts\n"), 0o640)
	c, err := OpenCSV(Config{Dir: dir}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, table := range Tables {
		for _, f := range files(t, dir, table) {
			if strings.Contains(f, "2020") {
				t.Fatalf("expired partition kept: %s", f)
			}
		}
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("current partition removed")
	}
}
