// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"net/http"
	"strconv"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// Time ranges the GUI offers, with the bucket size used for charts.
var ranges = map[string]struct{ secs, step int }{
	"15m": {900, 10}, "1h": {3600, 10}, "6h": {21600, 60}, "24h": {86400, 300},
	"7d": {604800, 1800}, "30d": {2592000, 7200},
}

func rangeOf(r *http.Request, def string) (int, int, error) {
	v := r.URL.Query().Get("range")
	if v == "" {
		v = def
	}
	rg, ok := ranges[v]
	if !ok {
		return 0, 0, badRequest("range must be one of 15m, 1h, 6h, 24h, 7d, 30d")
	}
	return rg.secs, rg.step, nil
}

var errNoLogDB = &apiError{503, "the log store is off on this server (log_db.mode: off)"}

// /tlb_api/v1/stats/history: traffic counters for the charts.
func (s *Server) apiHistory(w http.ResponseWriter, r *http.Request) (any, error) {
	secs, step, err := rangeOf(r, "1h")
	if err != nil {
		return nil, err
	}
	ls := s.logStore()
	if ls == nil {
		return s.hist.snapshot(), nil
	}
	return ls.History(r.Context(), s.cfg.Node, secs, step)
}

// /tlb_api/v1/health/history: process and host health.
func (s *Server) apiHealthHistory(w http.ResponseWriter, r *http.Request) (any, error) {
	ls := s.logStore()
	if ls == nil {
		return nil, errNoLogDB
	}
	secs, step, err := rangeOf(r, "1h")
	if err != nil {
		return nil, err
	}
	return ls.HealthHistory(r.Context(), s.cfg.Node, secs, step)
}

// /tlb_api/v1/health/instances: recent instance health changes.
func (s *Server) apiInstanceEvents(w http.ResponseWriter, r *http.Request) (any, error) {
	ls := s.logStore()
	if ls == nil {
		return nil, errNoLogDB
	}
	secs, _, err := rangeOf(r, "24h")
	if err != nil {
		return nil, err
	}
	return ls.InstanceEvents(r.Context(), secs)
}

func txFilter(r *http.Request) (logdb.TxFilter, error) {
	secs, _, err := rangeOf(r, "1h")
	if err != nil {
		return logdb.TxFilter{}, err
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	return logdb.TxFilter{Secs: secs, Service: q.Get("service"), Result: q.Get("result"), ClientIP: q.Get("client_ip"),
		Backend: q.Get("backend"), Q: q.Get("q"), Limit: limit}, nil
}

// /tlb_api/v1/transactions: every connection/request with its outcome.
func (s *Server) apiTransactions(w http.ResponseWriter, r *http.Request) (any, error) {
	ls := s.logStore()
	if ls == nil {
		return nil, errNoLogDB
	}
	f, err := txFilter(r)
	if err != nil {
		return nil, err
	}
	return ls.Transactions(r.Context(), f)
}

// /tlb_api/v1/transactions/summary: counts by result, service, backend and kind.
func (s *Server) apiTxSummary(w http.ResponseWriter, r *http.Request) (any, error) {
	ls := s.logStore()
	if ls == nil {
		return nil, errNoLogDB
	}
	f, err := txFilter(r)
	if err != nil {
		return nil, err
	}
	return ls.TxSummary(r.Context(), f)
}

// /tlb_api/v1/dashboard: totals, series and top-N breakdowns for the Overview.
func (s *Server) apiDashboard(w http.ResponseWriter, r *http.Request) (any, error) {
	ls := s.logStore()
	if ls == nil {
		return nil, errNoLogDB
	}
	f, err := txFilter(r)
	if err != nil {
		return nil, err
	}
	_, step, _ := rangeOf(r, "1h")
	// Transactions are sparse next to the 10 s health samples: at least a minute per bucket.
	return ls.Dashboard(r.Context(), f, max(step, 60))
}

// /tlb_api/v1/audit: the audit trail (log store, or SQLite when it is off).
func (s *Server) apiAudit(w http.ResponseWriter, r *http.Request) (any, error) {
	since := int64(0)
	if v := r.URL.Query().Get("since"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, badRequest("since must be a duration like 24h")
		}
		since = time.Now().Add(-d).Unix()
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	ls := s.logStore()
	if ls == nil {
		evs, err := s.st.ListAudit(r.Context(), since, limit)
		if evs == nil {
			evs = []*store.AuditEvent{}
		}
		return evs, err
	}
	q := r.URL.Query()
	return ls.Audit(r.Context(), logdb.AuditFilter{Since: since, Result: q.Get("result"), Actor: q.Get("actor"),
		Action: q.Get("action"), Limit: limit})
}

// auditSummaryMax bounds how many events one summary reads.
const auditSummaryMax = 500000

// /tlb_api/v1/audit/summary: charts and top-N lists of the audit trail for
// the Security dashboard (the full trail is /tlb_api/v1/audit).
func (s *Server) apiAuditSummary(w http.ResponseWriter, r *http.Request) (any, error) {
	secs, step, err := rangeOf(r, "24h")
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	since := now - int64(secs)
	var evs []logdb.AuditEvent
	if ls := s.logStore(); ls != nil {
		if evs, err = ls.Audit(r.Context(), logdb.AuditFilter{Since: since, Limit: auditSummaryMax}); err != nil {
			return nil, err
		}
	} else {
		rows, err := s.st.ListAudit(r.Context(), since, auditSummaryMax)
		if err != nil {
			return nil, err
		}
		evs = make([]logdb.AuditEvent, 0, len(rows))
		for _, e := range rows {
			evs = append(evs, logdb.AuditEvent{ID: e.ID, TS: e.TS, Actor: e.Actor, Action: e.Action, ObjectType: e.ObjectType,
				ObjectID: e.ObjectID, SourceIP: e.SourceIP, Result: e.Result, Detail: e.Detail})
		}
	}
	sum := logdb.SummarizeAudit(evs, since, now, int64(max(step, 60)), 10)
	sum.Truncated = len(evs) >= auditSummaryMax
	return sum, nil
}
