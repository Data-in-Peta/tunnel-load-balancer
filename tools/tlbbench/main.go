// Organization: Data in Peta
// Author: Arpana Shrivastva

// tlbbench checks concurrency through TunnelLB.
//
//	tlbbench backend -listen 127.0.0.1:19090 -hold 3s
//	    HTTP backend that holds every request for -hold, so requests really
//	    overlap; GET /_stats reports the peak number of concurrent requests.
//
//	tlbbench load -url http://GATEWAY:8080/ -host app.example.com -n 12000 -ramp 3s
//	    opens -n requests at once (one connection each, spread over -ramp)
//	    and reports status counts and latency percentiles.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: tlbbench backend|load [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "backend":
		backend(os.Args[2:])
	case "load":
		load(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "usage: tlbbench backend|load [flags]")
		os.Exit(2)
	}
}

func backend(args []string) {
	fs := flag.NewFlagSet("backend", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:19090", "address")
	hold := fs.Duration("hold", 3*time.Second, "time each request is held")
	fs.Parse(args)
	var cur, peak, total atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/_stats", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]int64{"current": cur.Load(), "peak": peak.Load(), "total": total.Load()})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		total.Add(1)
		time.Sleep(*hold)
		cur.Add(-1)
		io.WriteString(w, "ok\n")
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 30 * time.Second}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("backend listening on", *listen, "hold", *hold)
	srv.Serve(ln)
}

func load(args []string) {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	url := fs.String("url", "http://127.0.0.1:8080/", "gateway URL")
	host := fs.String("host", "", "Host header")
	n := fs.Int("n", 10000, "concurrent requests")
	ramp := fs.Duration("ramp", 3*time.Second, "spread the connection starts over this time")
	timeout := fs.Duration("timeout", 60*time.Second, "per-request timeout")
	fs.Parse(args)

	tr := &http.Transport{DisableKeepAlives: true, MaxConnsPerHost: 0,
		DialContext: (&net.Dialer{Timeout: 30 * time.Second}).DialContext}
	hc := &http.Client{Transport: tr, Timeout: *timeout}
	var mu sync.Mutex
	codes := map[string]int{}
	var lat []time.Duration
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < *n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			time.Sleep(time.Duration(int64(*ramp) * int64(i) / int64(*n)))
			req, _ := http.NewRequestWithContext(context.Background(), "GET", *url, nil)
			if *host != "" {
				req.Host = *host
			}
			t0 := time.Now()
			resp, err := hc.Do(req)
			d := time.Since(t0)
			key := ""
			if err != nil {
				key = "error: " + shortErr(err)
			} else {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				key = fmt.Sprint(resp.StatusCode)
			}
			mu.Lock()
			codes[key]++
			lat = append(lat, d)
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	q := func(p float64) time.Duration { return lat[int(p*float64(len(lat)-1))] }
	fmt.Printf("requests: %d in %s\n", *n, time.Since(start).Round(time.Millisecond))
	keys := make([]string, 0, len(codes))
	for k := range codes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %-40s %d\n", k, codes[k])
	}
	fmt.Printf("latency p50 %s  p95 %s  p99 %s  max %s\n", q(.5).Round(time.Millisecond), q(.95).Round(time.Millisecond),
		q(.99).Round(time.Millisecond), lat[len(lat)-1].Round(time.Millisecond))
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 60 {
		s = s[len(s)-60:]
	}
	return s
}
