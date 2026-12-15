// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// openLogDB connects the ClickHouse LOG-DB when configured, and copies any
// audit events still in SQLite into it once.
func (s *Server) openLogDB(ctx context.Context) error {
	octx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	d, err := logdb.Open(octx, s.cfg.LogDB, s.cfg.DataDir, s.log)
	if err != nil {
		return err
	}
	if d == nil {
		s.log.Warn("log_db mode is off: transactions and health are not recorded, audit stays in SQLite")
		return nil
	}
	s.ldbv.Store(&ldbHolder{s: d})
	if v, _ := s.st.GetMeta("audit_moved_to_logdb"); v == "" {
		evs, err := s.st.ListAudit(ctx, 0, 10_000_000)
		if err != nil {
			return err
		}
		for i := len(evs) - 1; i >= 0; i-- {
			e := evs[i]
			d.Insert(logdb.TAudit, logdb.AuditRow{TS: logdb.TS(time.Unix(e.TS, 0)), Node: s.cfg.Node, Actor: e.Actor,
				Action: e.Action, ObjectType: e.ObjectType, ObjectID: e.ObjectID, SourceIP: e.SourceIP, Result: e.Result, Detail: e.Detail})
		}
		s.st.SetMeta("audit_moved_to_logdb", time.Now().UTC().Format(time.RFC3339))
		s.st.PurgeAudit(time.Now().Add(time.Hour).Unix())
		if len(evs) > 0 {
			s.log.Info("audit trail moved from SQLite to the log store", "events", len(evs))
		}
	}
	st := d.Status()
	s.log.Info("log store ready", "mode", st.Mode, "url", st.URL, "database", st.Database, "dir", st.Dir)
	return nil
}

// audit records one audit-trail event (LOG-DB, or SQLite when no LOG-DB).
func (s *Server) audit(actor, action, objType, objID, src, result, detail string) {
	if result == "" {
		result = "ok"
	}
	if ls := s.logStore(); ls != nil {
		ls.Insert(logdb.TAudit, logdb.AuditRow{TS: logdb.TS(time.Now()), Node: s.cfg.Node, Actor: actor, Action: action,
			ObjectType: objType, ObjectID: objID, SourceIP: src, Result: result, Detail: detail})
		return
	}
	if err := s.st.Audit(store.AuditEvent{Actor: actor, Action: action, ObjectType: objType, ObjectID: objID,
		SourceIP: src, Result: result, Detail: detail}); err != nil {
		s.log.Error("audit write failed", "err", err)
	}
}

// txInfo collects what the load balancer did for one transaction.
type txInfo struct {
	in       *instance
	attempts int
	openMS   float64
	err      error
}

func (t *txInfo) result() string {
	switch {
	case t == nil || t.err == nil && t.in != nil:
		return "ok"
	case t.err == ErrNoService:
		return "no_route"
	case t.err != nil && strings.Contains(t.err.Error(), ErrNoBackends.Error()):
		if t.attempts > 0 {
			return "open_failed"
		}
		return "no_backend"
	case t.err != nil && strings.Contains(t.err.Error(), "max connections"):
		return "no_backend"
	default:
		return "error"
	}
}

func splitHostPort(a string) (string, uint16) {
	h, p, err := net.SplitHostPort(a)
	if err != nil {
		return a, 0
	}
	n, _ := strconv.Atoi(p)
	return h, uint16(n)
}

// tx records one transaction in the LOG-DB.
func (s *Server) tx(r logdb.TransactionRow, ti *txInfo) {
	ls := s.logStore()
	if ls == nil {
		return
	}
	r.Node = s.cfg.Node
	if ti != nil {
		if ti.in != nil {
			ti.in.hmu.Lock()
			r.Target = ti.in.target
			ti.in.hmu.Unlock()
			r.Backend, r.InstanceID = ti.in.sess.clientName, ti.in.id
		}
		r.Attempts = uint8(min(ti.attempts, 255))
		r.OpenMS = float32(ti.openMS)
		if ti.err != nil && r.Error == "" {
			r.Error = ti.err.Error()
		}
		if r.Result == "" {
			r.Result = ti.result()
		}
	}
	if r.Result == "" {
		r.Result = "ok"
	}
	ls.Insert(logdb.TTransactions, r)
}

// ---- server health -----------------------------------------------------------------

type cpuSampler struct {
	last     time.Time
	lastTick float64
}

// cpuPct returns this process's CPU use since the previous call (100 = one core).
func (c *cpuSampler) cpuPct() float32 {
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) < 13 {
		return 0
	}
	ut, _ := strconv.ParseFloat(f[11], 64)
	st, _ := strconv.ParseFloat(f[12], 64)
	ticks := ut + st // clock ticks (USER_HZ = 100 on Linux)
	now := time.Now()
	var pct float32
	if !c.last.IsZero() {
		pct = float32((ticks - c.lastTick) / 100 / now.Sub(c.last).Seconds() * 100)
	}
	c.last, c.lastTick = now, ticks
	return pct
}

func rssBytes() uint64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	pages, _ := strconv.ParseUint(f[1], 10, 64)
	return pages * uint64(os.Getpagesize())
}

func load1() float32 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 32)
	return float32(v)
}

func diskFree(path string) uint64 {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0
	}
	return st.Bavail * uint64(st.Bsize)
}

// healthRow builds a server-health sample from a history point.
func (s *Server) healthRow(p Point, cpu *cpuSampler) logdb.HealthRow {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fds, _ := openFDs()
	r := logdb.HealthRow{TS: logdb.TS(time.Unix(p.TS, 0)), Node: s.cfg.Node, CPUPct: cpu.cpuPct(), RSSBytes: rssBytes(),
		HeapBytes: ms.HeapAlloc, Goroutines: uint32(runtime.NumGoroutine()), OpenFDs: uint32(fds), Load1: load1(),
		DiskFreeBytes: diskFree(s.cfg.DataDir), Tunnels: uint32(p.Tunnels), Healthy: uint32(p.Healthy),
		Unhealthy: uint32(p.Unhealthy), Active: uint32(max(p.Active, 0)), ConnsTotal: uint64(p.Conns),
		FailuresTotal: uint64(p.Failures), NoBackendTotal: uint64(p.NoBackend), BytesInTotal: uint64(p.BytesIn),
		BytesOutTotal: uint64(p.BytesOut), AuthFailTotal: uint64(p.AuthFail), OpenAvgMS: float32(p.OpenMillis)}
	if ls := s.logStore(); ls != nil {
		st := ls.Status()
		r.LogQueued, r.LogDroppedTotal = uint32(st.Queued), uint64(st.Dropped)
	}
	return r
}
