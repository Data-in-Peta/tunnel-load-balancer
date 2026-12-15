// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"

	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
	"sync"
	"time"
)

// Point is one sample of server-wide counters for the dashboard charts.
// Counters are cumulative; the GUI derives rates from consecutive points.
type Point struct {
	TS         int64   `json:"ts"`
	BytesIn    int64   `json:"bytes_in"`
	BytesOut   int64   `json:"bytes_out"`
	Conns      int64   `json:"connections_total"`
	Failures   int64   `json:"failures_total"`
	NoBackend  int64   `json:"no_backend_total"`
	Active     int64   `json:"active_connections"`
	Tunnels    int     `json:"tunnels"`
	Healthy    int     `json:"instances_healthy"`
	Unhealthy  int     `json:"instances_unhealthy"`
	AuthFail   int64   `json:"auth_failures_total"`
	OpenMillis float64 `json:"stream_open_avg_ms"`
}

type history struct {
	mu            sync.Mutex
	pts           []Point
	max           int
	lastOpenSum   float64
	lastOpenCount int64
}

func newHistory(max int) *history { return &history{max: max} }

func (h *history) add(p Point) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pts = append(h.pts, p)
	if len(h.pts) > h.max {
		h.pts = h.pts[len(h.pts)-h.max:]
	}
}

func (h *history) snapshot() []Point {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Point{}, h.pts...)
}

// sampleHistory records a point every interval (360 points = 1 hour at 10 s).
func (s *Server) sampleHistory(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	cpu := &cpuSampler{}
	cpu.cpuPct()
	for {
		p := s.samplePoint()
		s.hist.add(p)
		if ls := s.logStore(); ls != nil {
			ls.Insert(logdb.THealth, s.healthRow(p, cpu))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) samplePoint() Point {
	p := Point{TS: time.Now().Unix(), BytesIn: s.met.bytesIn.Load(), BytesOut: s.met.bytesOut.Load(),
		Tunnels: len(s.reg.sessionList()), AuthFail: s.met.authFailures.Load()}
	for _, sv := range s.reg.serviceList() {
		p.Conns += sv.total.Load()
		p.Failures += sv.failures.Load()
		p.NoBackend += sv.noBackend.Load()
		p.Active += sv.active.Load()
		for _, in := range sv.list() {
			if in.isHealthy() {
				p.Healthy++
			} else {
				p.Unhealthy++
			}
		}
	}
	// Average stream-open latency since the previous sample.
	s.met.openMu.Lock()
	sum, n := s.met.openSum, s.met.openCount
	s.met.openMu.Unlock()
	s.hist.mu.Lock()
	if dn := n - s.hist.lastOpenCount; dn > 0 {
		p.OpenMillis = (sum - s.hist.lastOpenSum) / float64(dn) * 1000
	}
	s.hist.lastOpenSum, s.hist.lastOpenCount = sum, n
	s.hist.mu.Unlock()
	return p
}
