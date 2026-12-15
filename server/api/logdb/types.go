// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

// Query filters and results shared by both back ends. JSON field names are
// the API's.

// TxFilter selects transactions.
type TxFilter struct {
	Secs     int    // look-back window
	Service  string // exact
	Result   string // exact, or "failed" = not ok/redirect
	ClientIP string // exact
	Backend  string // exact
	Q        string // case-insensitive substring of host, path, error, target
	Limit    int
}

// AuditFilter selects audit events.
type AuditFilter struct {
	Since  int64  // unix seconds
	Result string // exact, or "denied" = not ok
	Actor  string // exact
	Action string // prefix
	Limit  int
}

// Transaction is one row of the transaction log.
type Transaction struct {
	TSMS       int64   `json:"ts_ms"`
	Node       string  `json:"node"`
	Kind       string  `json:"kind"`
	Service    string  `json:"service"`
	Host       string  `json:"host"`
	Method     string  `json:"method"`
	Path       string  `json:"path"`
	Status     int     `json:"status"`
	ClientIP   string  `json:"client_ip"`
	ClientPort int     `json:"client_port"`
	Backend    string  `json:"backend"`
	Target     string  `json:"target"`
	Result     string  `json:"result"`
	Error      string  `json:"error"`
	Attempts   int     `json:"attempts"`
	OpenMS     float64 `json:"open_ms"`
	DurationMS float64 `json:"duration_ms"`
	BytesIn    int64   `json:"bytes_in"`
	BytesOut   int64   `json:"bytes_out"`
}

// TxGroup summarises transactions by one dimension.
type TxGroup struct {
	Key      string  `json:"key"`
	Count    int64   `json:"count"`
	Failed   int64   `json:"failed"`
	BytesIn  int64   `json:"bytes_in"`
	BytesOut int64   `json:"bytes_out"`
	P50MS    float64 `json:"p50_ms"`
	P95MS    float64 `json:"p95_ms"`
}

// HistPoint is one bucket of traffic counters for the charts.
type HistPoint struct {
	TS         int64   `json:"ts"`
	BytesIn    int64   `json:"bytes_in"`
	BytesOut   int64   `json:"bytes_out"`
	Conns      int64   `json:"connections_total"`
	Failures   int64   `json:"failures_total"`
	NoBackend  int64   `json:"no_backend_total"`
	Active     int64   `json:"active_connections"`
	Tunnels    int64   `json:"tunnels"`
	Healthy    int64   `json:"instances_healthy"`
	Unhealthy  int64   `json:"instances_unhealthy"`
	AuthFail   int64   `json:"auth_failures_total"`
	OpenMillis float64 `json:"stream_open_avg_ms"`
}

// HealthPoint is one bucket of server-health history.
type HealthPoint struct {
	TS        int64   `json:"ts"`
	CPUPct    float64 `json:"cpu_pct"`
	RSS       int64   `json:"rss_bytes"`
	Heap      int64   `json:"heap_bytes"`
	Gor       int64   `json:"goroutines"`
	FDs       int64   `json:"open_fds"`
	Load1     float64 `json:"load1"`
	DiskFree  int64   `json:"disk_free_bytes"`
	LogQueued int64   `json:"logdb_queued"`
}

// InstanceEvent is one instance health change.
type InstanceEvent struct {
	TSMS     int64  `json:"ts_ms"`
	Service  string `json:"service"`
	Client   string `json:"client"`
	State    string `json:"state"`
	Detail   string `json:"detail"`
	Instance string `json:"instance_id"`
}

// AuditEvent is one audit-trail entry as the API returns it.
type AuditEvent struct {
	ID         int64  `json:"id"`
	TS         int64  `json:"ts"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	ObjectType string `json:"object_type"`
	ObjectID   string `json:"object_id"`
	SourceIP   string `json:"source_ip"`
	Result     string `json:"result"`
	Detail     string `json:"detail"`
}

func failedResult(r string) bool { return r != "ok" && r != "redirect" }
