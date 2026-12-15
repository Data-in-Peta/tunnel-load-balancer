// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// metrics are process-wide counters; per-service and per-instance counters
// live on the registry objects and are read at scrape time.
type metrics struct {
	bytesIn       atomic.Int64
	bytesOut      atomic.Int64
	sessionsTotal atomic.Int64
	authFailures  atomic.Int64
	healthChanges atomic.Int64
	rejected      atomic.Int64

	openMu      sync.Mutex
	openBuckets []float64 // seconds
	openCounts  []int64
	openSum     float64
	openCount   int64

	httpMu sync.Mutex
	http   map[string]*atomic.Int64 // "service|code"
}

func newMetrics() *metrics {
	b := []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}
	return &metrics{openBuckets: b, openCounts: make([]int64, len(b)), http: map[string]*atomic.Int64{}}
}

func (m *metrics) observeOpen(d time.Duration) {
	v := d.Seconds()
	m.openMu.Lock()
	for i, b := range m.openBuckets {
		if v <= b {
			m.openCounts[i]++
		}
	}
	m.openSum += v
	m.openCount++
	m.openMu.Unlock()
}

func (m *metrics) countHTTP(svc string, code int) {
	k := fmt.Sprintf("%s|%d", svc, code)
	m.httpMu.Lock()
	c := m.http[k]
	if c == nil {
		c = new(atomic.Int64)
		m.http[k] = c
	}
	m.httpMu.Unlock()
	c.Add(1)
}

func (se *session) currentLimiter() *rate.Limiter {
	se.dataMu.RLock()
	defer se.dataMu.RUnlock()
	return se.limiter
}

func esc(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// WriteMetrics renders the Prometheus text exposition format.
func (s *Server) WriteMetrics(w io.Writer) { s.writeMetrics(w) }

// writeMetrics renders the Prometheus text exposition format.
func (s *Server) writeMetrics(w io.Writer) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	m := s.met
	sessions := s.reg.sessionList()
	p("# HELP tunnellb_up Server is running.\n# TYPE tunnellb_up gauge\ntunnellb_up 1")
	p("# TYPE tunnellb_uptime_seconds gauge\ntunnellb_uptime_seconds %.0f", time.Since(s.start).Seconds())
	p("# HELP tunnellb_tunnels Connected agent tunnels.\n# TYPE tunnellb_tunnels gauge\ntunnellb_tunnels %d", len(sessions))
	p("# TYPE tunnellb_tunnel_sessions_total counter\ntunnellb_tunnel_sessions_total %d", m.sessionsTotal.Load())
	p("# TYPE tunnellb_auth_failures_total counter\ntunnellb_auth_failures_total %d", m.authFailures.Load())
	p("# TYPE tunnellb_health_changes_total counter\ntunnellb_health_changes_total %d", m.healthChanges.Load())
	p("# TYPE tunnellb_public_rejected_total counter\ntunnellb_public_rejected_total %d", m.rejected.Load())
	p("# TYPE tunnellb_bytes_total counter")
	p(`tunnellb_bytes_total{direction="in"} %d`, m.bytesIn.Load())
	p(`tunnellb_bytes_total{direction="out"} %d`, m.bytesOut.Load())

	p("# TYPE tunnellb_tunnel_rtt_seconds gauge")
	p("# TYPE tunnellb_tunnel_streams gauge")
	for _, se := range sessions {
		l := fmt.Sprintf(`client="%s",transport="%s",mode="%s"`, esc(se.clientName), se.transport, se.mode)
		p("tunnellb_tunnel_rtt_seconds{%s} %g", l, time.Duration(se.rttNanos.Load()).Seconds())
		p("tunnellb_tunnel_streams{%s} %d", l, se.streams.Load())
	}

	p("# TYPE tunnellb_service_active_connections gauge")
	p("# TYPE tunnellb_service_connections_total counter")
	p("# TYPE tunnellb_service_failures_total counter")
	p("# TYPE tunnellb_service_no_backend_total counter")
	p("# TYPE tunnellb_service_healthy_instances gauge")
	p("# TYPE tunnellb_instance_active_connections gauge")
	p("# TYPE tunnellb_instance_connections_total counter")
	p("# TYPE tunnellb_instance_bytes_total counter")
	p("# TYPE tunnellb_instance_healthy gauge")
	for _, sv := range s.reg.serviceList() {
		name := esc(sv.def.Load().Name)
		healthy := 0
		for _, in := range sv.list() {
			l := fmt.Sprintf(`service="%s",client="%s"`, name, esc(in.sess.clientName))
			h := 0
			if in.isHealthy() {
				h = 1
				healthy++
			}
			p("tunnellb_instance_healthy{%s} %d", l, h)
			p("tunnellb_instance_active_connections{%s} %d", l, in.active.Load())
			p("tunnellb_instance_connections_total{%s} %d", l, in.total.Load())
			p(`tunnellb_instance_bytes_total{%s,direction="in"} %d`, l, in.bytesIn.Load())
			p(`tunnellb_instance_bytes_total{%s,direction="out"} %d`, l, in.bytesOut.Load())
		}
		l := fmt.Sprintf(`service="%s"`, name)
		p("tunnellb_service_active_connections{%s} %d", l, sv.active.Load())
		p("tunnellb_service_connections_total{%s} %d", l, sv.total.Load())
		p("tunnellb_service_failures_total{%s} %d", l, sv.failures.Load())
		p("tunnellb_service_no_backend_total{%s} %d", l, sv.noBackend.Load())
		p("tunnellb_service_healthy_instances{%s} %d", l, healthy)
	}

	p("# TYPE tunnellb_http_requests_total counter")
	m.httpMu.Lock()
	keys := make([]string, 0, len(m.http))
	for k := range m.http {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		svc, code, _ := strings.Cut(k, "|")
		p(`tunnellb_http_requests_total{service="%s",code="%s"} %d`, esc(svc), code, m.http[k].Load())
	}
	m.httpMu.Unlock()

	m.openMu.Lock()
	p("# HELP tunnellb_stream_open_seconds Time to open a tunnel stream and reach the local target.")
	p("# TYPE tunnellb_stream_open_seconds histogram")
	for i, b := range m.openBuckets {
		p(`tunnellb_stream_open_seconds_bucket{le="%g"} %d`, b, m.openCounts[i])
	}
	p(`tunnellb_stream_open_seconds_bucket{le="+Inf"} %d`, m.openCount)
	p("tunnellb_stream_open_seconds_sum %g", m.openSum)
	p("tunnellb_stream_open_seconds_count %d", m.openCount)
	m.openMu.Unlock()

	p("# HELP tunnellb_api_rejected_total API/GUI connections and requests refused by the flood limits.\n# TYPE tunnellb_api_rejected_total counter\ntunnellb_api_rejected_total %d", s.apiGuard.Rejected.Load())
	if ls := s.logStore(); ls != nil {
		st := ls.Status()
		up := 0
		if st.Healthy {
			up = 1
		}
		p("# HELP tunnellb_logdb_up The ClickHouse log-db accepted the last write.\n# TYPE tunnellb_logdb_up gauge\ntunnellb_logdb_up %d", up)
		p("# TYPE tunnellb_logdb_queued gauge\ntunnellb_logdb_queued %d", st.Queued)
		p("# TYPE tunnellb_logdb_written_total counter\ntunnellb_logdb_written_total %d", st.Written)
		p("# HELP tunnellb_logdb_dropped_total Records that overflowed the queue (kept only in the journal).\n# TYPE tunnellb_logdb_dropped_total counter\ntunnellb_logdb_dropped_total %d", st.Dropped)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	p("# TYPE tunnellb_go_goroutines gauge\ntunnellb_go_goroutines %d", runtime.NumGoroutine())
	p("# TYPE tunnellb_go_heap_bytes gauge\ntunnellb_go_heap_bytes %d", ms.HeapAlloc)
	if n, err := openFDs(); err == nil {
		p("# TYPE tunnellb_open_fds gauge\ntunnellb_open_fds %d", n)
	}
}

func (s *Server) serveMetrics(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.writeMetrics(w)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	srv := &http.Server{Addr: s.cfg.API.MetricsListen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		return err
	}
	return nil
}
