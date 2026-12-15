// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
)

// healthLoop checks one instance until it is removed. A connected tunnel is
// never enough on its own: the instance becomes healthy only after `rise`
// consecutive successful checks of the service itself (unless the service
// explicitly uses health_type "none").
func (s *Server) healthLoop(in *instance) {
	first := true
	for {
		def := in.svc.def.Load()
		iv := time.Duration(def.HealthIntervalMS) * time.Millisecond
		if iv < 500*time.Millisecond {
			iv = 500 * time.Millisecond
		}
		if !first {
			select {
			case <-in.stop:
				return
			case <-in.sess.closed:
				return
			case <-time.After(iv):
			}
		}
		first = false
		ok, detail := s.checkOnce(in)
		s.recordHealth(in, ok, detail)
	}
}

func (s *Server) checkOnce(in *instance) (bool, string) {
	def := in.svc.def.Load()
	timeout := time.Duration(def.HealthTimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if in.sess.dataFor(in.dataMode()) == nil {
		return false, "data connection not attached"
	}
	switch def.HealthType {
	case "none":
		return true, ""
	case "agent":
		in.hmu.Lock()
		defer in.hmu.Unlock()
		if in.agentHealthy == nil {
			return false, "no agent health report yet"
		}
		return *in.agentHealthy, in.lastErr
	case "http":
		return s.checkHTTP(in, def.HealthPath, def.HealthExpect, timeout)
	default: // tcp
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		st, err := s.openStream(ctx, in, proto.StreamHealth, "", timeout)
		if err != nil {
			return false, err.Error()
		}
		st.Close()
		return true, ""
	}
}

func (s *Server) checkHTTP(in *instance, path, expect string, timeout time.Duration) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	st, err := s.openStream(ctx, in, proto.StreamProxy, "", timeout)
	if err != nil {
		return false, err.Error()
	}
	defer st.Close()
	st.SetDeadline(time.Now().Add(timeout))
	if path == "" {
		path = "/"
	}
	host := in.svc.def.Load().Name
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: tunnellb-health\r\nConnection: close\r\n\r\n", path, host)
	if _, err := st.Write([]byte(req)); err != nil {
		return false, err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(st), nil)
	if err != nil {
		return false, "http: " + err.Error()
	}
	resp.Body.Close()
	if !statusMatches(resp.StatusCode, expect) {
		return false, fmt.Sprintf("http status %d (expect %s)", resp.StatusCode, expect)
	}
	return true, ""
}

// statusMatches checks a status against "200-399" or "200,204" style lists.
func statusMatches(code int, expect string) bool {
	if expect == "" {
		expect = "200-399"
	}
	for _, part := range strings.Split(expect, ",") {
		part = strings.TrimSpace(part)
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			l, e1 := strconv.Atoi(lo)
			h, e2 := strconv.Atoi(hi)
			if e1 == nil && e2 == nil && code >= l && code <= h {
				return true
			}
		} else if n, err := strconv.Atoi(part); err == nil && n == code {
			return true
		}
	}
	return false
}

func (s *Server) recordHealth(in *instance, ok bool, detail string) {
	def := in.svc.def.Load()
	rise, fall := def.HealthRise, def.HealthFall
	if rise < 1 {
		rise = 1
	}
	if fall < 1 {
		fall = 1
	}
	in.hmu.Lock()
	in.lastCheck = time.Now()
	was := in.healthy
	if ok {
		in.okRun++
		in.failRun = 0
		if !in.healthy && in.okRun >= rise {
			in.healthy = true
			in.healthySince = time.Now()
			in.lastErr = ""
		}
	} else {
		in.failRun++
		in.okRun = 0
		in.lastErr = detail
		if in.healthy && in.failRun >= fall {
			in.healthy = false
		}
	}
	now := in.healthy
	in.hmu.Unlock()
	if was != now {
		s.met.healthChanges.Add(1)
		state := "healthy"
		if !now {
			state = "unhealthy"
		}
		s.log.Info("instance health changed", "service", def.Name, "client", in.sess.clientName,
			"state", state, "detail", detail)
		if ls := s.logStore(); ls != nil {
			ls.Insert(logdb.TInstanceHealth, logdb.InstanceHealthRow{TS: logdb.TS(time.Now()), Node: s.cfg.Node,
				Service: def.Name, Client: in.sess.clientName, InstanceID: in.id, State: state, Detail: detail})
		}
	}
}
