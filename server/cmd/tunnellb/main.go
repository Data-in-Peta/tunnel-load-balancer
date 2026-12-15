// Organization: Data in Peta
// Author: Arpana Shrivastva

// tunnellb is the TunnelLB administration CLI. It talks to the server's
// management API (HTTPS, bearer token) and prints tables or JSON (-json).
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/brand"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/pki"
)

var version = "dev"

const usage = `usage: tunnellb [-json] <group> <command> [flags]

  login     -api https://127.0.0.1:22222 -user admin [-ca-file f | -ca-pin hex]
  logout
  server    status | system | reload | backup | metrics
  client    list | show <c> | create -name N [-platform linux] [-modes encrypt,none] [-bandwidth BPS] [-auto-ports 10000-10999]
            update <c> [...same flags] | delete <c> | drain <c> | undrain <c> | disable <c> | enable <c> | revoke <c>
  enrollment create -client N [-ttl 15m] | list | delete <id>
  service   list | show <s> | delete <s>
            create -name web [-protocol tcp|http] [-algorithm A] [-health tcp|http|agent|none] [-health-path /p]
            update <s> [same flags] [-enabled=false]
            grant <s> -client C [-weight N] [-max-conns N]   | ungrant <s> -client C
            token <s> -client C   new service token for that client (the old one stops working); a new grant prints its token
            drain <s> -client C | undrain <s> -client C
  lb        set -service S -algorithm A [-hash-key source-ip|header:X|cookie:X] [-retry-budget N] [-slow-start 30s]
  health    set -service S -type http [-path /healthz] [-expect 200-399] [-interval 5s] [-timeout 2s] [-rise 2] [-fall 2]
  port      list | delete <id>        (public ports; "route" also works)
            add -service S -protocol http|https|ssh|rdp|... -port N [-cert f -key f]
  request   list [-all] | approve <id> | reject <id> [-reason text] | forget <id>   (agent-defined services)
  ssh-login -service S -user U      gateway login of an ssh port (password from TUNNELLB_SSH_PASSWORD)
  instance  list
  tunnel    list
  audit     list [-since 24h] [-limit 100]
  user      list | add -name N -role admin|operator|viewer | passwd [-name N] | role -name N -role R | delete -name N
  iprule    list | add -cidr C -action allow|deny -scope public|tunnel|api [-note t] | delete <id>
  version

algorithms: ip-port-modulo (default: (client IP + port) % active tunnels), round-robin, weighted-round-robin, least-connections, weighted-least-connections, consistent-hash, random, p2c
`

type cliConfig struct {
	API    string `json:"api"`
	Token  string `json:"token"`
	CAFile string `json:"ca_file,omitempty"`
	CAPin  string `json:"ca_pin,omitempty"`
	User   string `json:"user"`
}

var jsonOut bool

func main() {
	args := os.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "-json" || args[0] == "--json" {
			jsonOut = true
		}
		args = args[1:]
	}
	if len(args) == 0 {
		brand.Banner(os.Stderr, "tunnellb "+version)
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	group, rest := args[0], args[1:]
	var err error
	switch group {
	case "version":
		brand.Banner(os.Stdout, "tunnellb "+version+" ("+runtime.GOOS+"/"+runtime.GOARCH+")")
	case "login":
		err = login(rest)
	case "logout":
		_, err = call("POST", "/tlb_api/v1/auth/logout", nil)
		if c, e := loadCLI(); e == nil {
			c.Token = ""
			saveCLI(c)
		}
	case "server":
		err = serverCmd(rest)
	case "client":
		err = clientCmd(rest)
	case "enrollment":
		err = enrollmentCmd(rest)
	case "service":
		err = serviceCmd(rest)
	case "lb":
		err = lbCmd(rest)
	case "health":
		err = healthCmd(rest)
	case "route", "port":
		err = routeCmd(rest)
	case "request":
		err = requestCmd(rest)
	case "ssh-login":
		fs := flag.NewFlagSet("ssh-login", flag.ExitOnError)
		svc := fs.String("service", "", "service")
		user := fs.String("user", "", "gateway user")
		fs.Parse(rest)
		pw := os.Getenv("TUNNELLB_SSH_PASSWORD")
		if *svc == "" || *user == "" || pw == "" {
			err = errors.New("need -service, -user and TUNNELLB_SSH_PASSWORD")
			break
		}
		err = done(call("PUT", "/tlb_api/v1/services/"+esc(*svc)+"/ssh", map[string]any{"user": *user, "password": pw}))
	case "instance":
		err = show("/tlb_api/v1/instances", instanceCols)
	case "tunnel":
		err = show("/tlb_api/v1/tunnels", tunnelCols)
	case "audit":
		fs := flag.NewFlagSet("audit", flag.ExitOnError)
		since := fs.String("since", "24h", "time window")
		limit := fs.Int("limit", 200, "max events")
		fs.Parse(skip(rest))
		err = show(fmt.Sprintf("/tlb_api/v1/audit?since=%s&limit=%d", url.QueryEscape(*since), *limit), auditCols)
	case "user":
		err = userCmd(rest)
	case "iprule":
		err = ipruleCmd(rest)
	default:
		brand.Banner(os.Stderr, "tunnellb "+version)
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// skip drops a leading sub-command word.
func skip(a []string) []string {
	if len(a) > 0 && !strings.HasPrefix(a[0], "-") {
		return a[1:]
	}
	return a
}

func sub(a []string) string {
	if len(a) == 0 {
		return ""
	}
	return a[0]
}

// posArg returns the first positional argument after the sub-command and
// the remaining flags.
func posArg(a []string) (string, []string) {
	if len(a) > 1 && !strings.HasPrefix(a[1], "-") {
		return a[1], a[2:]
	}
	return "", skip(a)
}

// ---- config + HTTP ---------------------------------------------------------------

func cliPath() string {
	if p := os.Getenv("TUNNELLB_CLI_CONFIG"); p != "" {
		return p
	}
	d, _ := os.UserConfigDir()
	return filepath.Join(d, "tunnellb", "cli.json")
}

func loadCLI() (*cliConfig, error) {
	b, err := os.ReadFile(cliPath())
	if err != nil {
		return nil, errors.New("not logged in (run `tunnellb login`)")
	}
	var c cliConfig
	return &c, json.Unmarshal(b, &c)
}

func saveCLI(c *cliConfig) error {
	os.MkdirAll(filepath.Dir(cliPath()), 0o700)
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(cliPath(), b, 0o600)
}

func httpClient(c *cliConfig) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case c.CAFile != "":
		b, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(b)
		tc.RootCAs = pool
	case c.CAPin != "":
		u, _ := url.Parse(c.API)
		host := u.Hostname()
		tc.InsecureSkipVerify = true
		tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			_, err := pki.VerifyPinnedChain(raw, c.CAPin, host)
			return err
		}
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}, nil
}

func call(method, path string, body any) ([]byte, error) {
	c, err := loadCLI()
	if err != nil {
		return nil, err
	}
	return doCall(c, method, path, body)
}

func doCall(c *cliConfig, method, path string, body any) ([]byte, error) {
	hc, err := httpClient(c)
	if err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimSuffix(c.API, "/")+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return nil, fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func login(a []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	api := fs.String("api", "https://127.0.0.1:22222", "management API URL")
	user := fs.String("user", "admin", "user name")
	caFile := fs.String("ca-file", "", "CA certificate (default /var/lib/tunnellb/pki/ca.crt if readable)")
	caPin := fs.String("ca-pin", "", "CA fingerprint (tunnellb-server ca-pin)")
	ttl := fs.String("ttl", "12h", "token lifetime")
	fs.Parse(a)
	c := &cliConfig{API: *api, CAFile: *caFile, CAPin: *caPin, User: *user}
	if c.CAFile == "" && c.CAPin == "" {
		if _, err := os.Stat("/var/lib/tunnellb/pki/ca.crt"); err == nil {
			c.CAFile = "/var/lib/tunnellb/pki/ca.crt"
		} else {
			return errors.New("need -ca-file or -ca-pin to verify the server")
		}
	}
	pw := os.Getenv("TUNNELLB_PASSWORD")
	if pw == "" {
		fmt.Fprintf(os.Stderr, "password for %s: ", *user)
		if term.IsTerminal(int(os.Stdin.Fd())) {
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			if err != nil {
				return err
			}
			pw = string(b)
		} else {
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			pw = strings.TrimRight(line, "\r\n")
		}
	}
	host, _ := os.Hostname()
	b, err := doCall(c, "POST", "/tlb_api/v1/auth/login", map[string]string{"username": *user, "password": pw,
		"token_name": "cli@" + host, "ttl": *ttl})
	if err != nil {
		return err
	}
	var r struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
		Role      string `json:"role"`
	}
	json.Unmarshal(b, &r)
	c.Token = r.Token
	if err := saveCLI(c); err != nil {
		return err
	}
	fmt.Printf("logged in as %s (%s), token valid until %s\n", *user, r.Role, time.Unix(r.ExpiresAt, 0).Format(time.RFC3339))
	return nil
}

// ---- output ----------------------------------------------------------------------------

type col struct {
	head string
	key  string // dotted path
	f    func(any) string
}

func get(m map[string]any, path string) any {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

func str(v any) string {
	switch x := v.(type) {
	case nil:
		return "-"
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprint(int64(x))
		}
		return fmt.Sprintf("%.2f", x)
	case []any:
		var s []string
		for _, e := range x {
			s = append(s, str(e))
		}
		return strings.Join(s, ",")
	case map[string]any:
		var s []string
		for k, e := range x {
			s = append(s, k+"="+str(e))
		}
		sort.Strings(s)
		return strings.Join(s, ",")
	case string:
		if x == "" {
			return "-"
		}
		return x
	}
	return fmt.Sprint(v)
}

func ts(v any) string {
	f, ok := v.(float64)
	if !ok || f == 0 {
		return "-"
	}
	return time.Unix(int64(f), 0).Format("2006-01-02 15:04:05")
}

func bytesStr(v any) string {
	f, _ := v.(float64)
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	return fmt.Sprintf("%.1f%s", f, units[i])
}

func table(rows []map[string]any, cols []col) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	var h []string
	for _, c := range cols {
		h = append(h, c.head)
	}
	fmt.Fprintln(w, strings.Join(h, "\t"))
	for _, r := range rows {
		var vals []string
		for _, c := range cols {
			v := get(r, c.key)
			if c.f != nil {
				vals = append(vals, c.f(v))
			} else {
				vals = append(vals, str(v))
			}
		}
		fmt.Fprintln(w, strings.Join(vals, "\t"))
	}
	w.Flush()
}

func printJSON(b []byte) {
	var v any
	if json.Unmarshal(b, &v) == nil {
		out, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(out))
		return
	}
	os.Stdout.Write(b)
}

// show GETs a list endpoint and prints it.
func show(path string, cols []col) error {
	b, err := call("GET", path, nil)
	if err != nil {
		return err
	}
	return render(b, cols)
}

func render(b []byte, cols []col) error {
	if jsonOut || cols == nil {
		printJSON(b)
		return nil
	}
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil {
		var one map[string]any
		if json.Unmarshal(b, &one) != nil {
			printJSON(b)
			return nil
		}
		rows = []map[string]any{one}
	}
	table(rows, cols)
	return nil
}

func done(b []byte, err error) error {
	if err != nil {
		return err
	}
	if len(b) > 0 {
		printJSON(b)
	} else {
		fmt.Println("ok")
	}
	return nil
}

var (
	clientCols = []col{{head: "NAME", key: "name"}, {head: "ID", key: "id"}, {head: "STATUS", key: "status"},
		{head: "ONLINE", key: "online"}, {head: "TRANSPORT", key: "tunnel.transport"}, {head: "MODE", key: "tunnel.data_mode"},
		{head: "PEER", key: "tunnel.peer"}, {head: "RTT_MS", key: "tunnel.rtt_ms"}, {head: "DRAIN", key: "draining"},
		{head: "OS", key: "os"}, {head: "AGENT", key: "agent_version"}, {head: "LAST_SEEN", key: "last_seen", f: ts}}
	serviceCols = []col{{head: "NAME", key: "name"}, {head: "PROTO", key: "protocol"}, {head: "ENABLED", key: "enabled"},
		{head: "ALGORITHM", key: "algorithm"}, {head: "HEALTH", key: "health_type"}, {head: "HEALTHY", key: "healthy_instances"},
		{head: "ACTIVE", key: "active_connections"}, {head: "TOTAL", key: "total_connections"}, {head: "FAIL", key: "failures"},
		{head: "NO_BACKEND", key: "no_backend"}}
	instanceCols = []col{{head: "SERVICE", key: "service"}, {head: "CLIENT", key: "client_name"}, {head: "TARGET", key: "target"},
		{head: "HEALTHY", key: "healthy"}, {head: "ELIGIBLE", key: "eligible"}, {head: "WEIGHT", key: "weight"},
		{head: "DRAIN", key: "draining"}, {head: "ACTIVE", key: "active_connections"}, {head: "TOTAL", key: "total_connections"},
		{head: "IN", key: "bytes_in", f: bytesStr}, {head: "OUT", key: "bytes_out", f: bytesStr}, {head: "LAST_ERROR", key: "last_error"}}
	tunnelCols = []col{{head: "CLIENT", key: "client_name"}, {head: "TRANSPORT", key: "transport"}, {head: "MODE", key: "data_mode"},
		{head: "DATA", key: "data_ready"}, {head: "PEER", key: "peer"}, {head: "RTT_MS", key: "rtt_ms"}, {head: "STREAMS", key: "streams"},
		{head: "IN", key: "bytes_in", f: bytesStr}, {head: "OUT", key: "bytes_out", f: bytesStr}, {head: "SINCE", key: "connected_at", f: ts},
		{head: "AGENT", key: "agent_version"}}
	routeCols = []col{{head: "ID", key: "id"}, {head: "PORT", key: "port"}, {head: "PROTOCOL", key: "protocol"},
		{head: "SERVICE", key: "service"}, {head: "STATE", key: "status.state"}, {head: "ENABLED", key: "enabled"}}
	requestCols = []col{{head: "ID", key: "id"}, {head: "CLIENT", key: "client_name"}, {head: "KIND", key: "kind"},
		{head: "SERVICE", key: "service_name"}, {head: "PORTS", key: "endpoints"}, {head: "STATUS", key: "status"},
		{head: "NOTE", key: "problem"}}
	auditCols = []col{{head: "TIME", key: "ts", f: ts}, {head: "ACTOR", key: "actor"}, {head: "ACTION", key: "action"},
		{head: "OBJECT", key: "object_type"}, {head: "ID", key: "object_id"}, {head: "SOURCE", key: "source_ip"},
		{head: "RESULT", key: "result"}, {head: "DETAIL", key: "detail"}}
	userCols   = []col{{head: "USER", key: "username"}, {head: "ROLE", key: "role"}, {head: "DISABLED", key: "disabled"}, {head: "CREATED", key: "created_at", f: ts}}
	enrollCols = []col{{head: "ID", key: "id"}, {head: "CLIENT", key: "client_id"}, {head: "EXPIRES", key: "expires_at", f: ts},
		{head: "USES", key: "uses"}, {head: "BY", key: "created_by"}}
	ipCols = []col{{head: "ID", key: "id"}, {head: "CIDR", key: "cidr"}, {head: "ACTION", key: "action"}, {head: "SCOPE", key: "scope"}, {head: "NOTE", key: "note"}}
)

// ---- commands -----------------------------------------------------------------------------

func serverCmd(a []string) error {
	switch sub(a) {
	case "status", "":
		b, err := call("GET", "/tlb_api/v1/status", nil)
		if err != nil {
			return err
		}
		printJSON(b)
	case "system":
		b, err := call("GET", "/tlb_api/v1/system", nil)
		if err != nil {
			return err
		}
		printJSON(b)
	case "reload":
		return done(call("POST", "/tlb_api/v1/reload", nil))
	case "backup":
		return done(call("POST", "/tlb_api/v1/system/backup", nil))
	case "metrics":
		b, err := call("GET", "/metrics", nil)
		if err != nil {
			return err
		}
		os.Stdout.Write(b)
	default:
		return fmt.Errorf("unknown server command %q", sub(a))
	}
	return nil
}

func esc(s string) string { return url.PathEscape(s) }

func clientFlags(name string, a []string) (map[string]any, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	n := fs.String("name", "", "client name")
	platform := fs.String("platform", "", "linux | windows | ios")
	modes := fs.String("modes", "", "allowed data modes, comma separated (encrypt,integrity,none)")
	bw := fs.Int64("bandwidth", -1, "bandwidth limit in bytes/s (0 = unlimited)")
	ms := fs.Int("max-streams", -1, "max concurrent streams (0 = server default)")
	tags := fs.String("tags", "", "k=v,k=v")
	auto := fs.String("auto-ports", "-", "ports this client's agent may open without approval: 10000-10999,2222 | * | \"\" (always ask)")
	fs.Parse(a)
	body := map[string]any{}
	if *auto != "-" {
		body["auto_ports"] = *auto
	}
	if *n != "" {
		body["name"] = *n
	}
	if *platform != "" {
		body["platform"] = *platform
	}
	if *modes != "" {
		body["allowed_modes"] = strings.Split(*modes, ",")
	}
	if *bw >= 0 {
		body["bandwidth_bps"] = *bw
	}
	if *ms >= 0 {
		body["max_streams"] = *ms
	}
	if *tags != "" {
		t := map[string]string{}
		for _, kv := range strings.Split(*tags, ",") {
			k, v, _ := strings.Cut(kv, "=")
			t[k] = v
		}
		body["tags"] = t
	}
	return body, nil
}

func clientCmd(a []string) error {
	id, rest := posArg(a)
	switch sub(a) {
	case "list", "":
		return show("/tlb_api/v1/clients", clientCols)
	case "show":
		b, err := call("GET", "/tlb_api/v1/clients/"+esc(id), nil)
		if err != nil {
			return err
		}
		printJSON(b)
	case "create":
		body, _ := clientFlags("client create", skip(a))
		if body["name"] == nil {
			return errors.New("need -name")
		}
		return done(call("POST", "/tlb_api/v1/clients", body))
	case "update":
		body, _ := clientFlags("client update", rest)
		return done(call("PATCH", "/tlb_api/v1/clients/"+esc(id), body))
	case "delete":
		return done(call("DELETE", "/tlb_api/v1/clients/"+esc(id), nil))
	case "drain", "undrain", "disable", "enable", "revoke":
		if id == "" {
			return errors.New("need a client name or ID")
		}
		b, err := call("POST", "/tlb_api/v1/clients/"+esc(id)+"/"+sub(a), nil)
		if err != nil {
			return err
		}
		return render(b, clientCols)
	default:
		return fmt.Errorf("unknown client command %q", sub(a))
	}
	return nil
}

func enrollmentCmd(a []string) error {
	id, _ := posArg(a)
	switch sub(a) {
	case "list", "":
		return show("/tlb_api/v1/enrollments", enrollCols)
	case "create":
		fs := flag.NewFlagSet("enrollment create", flag.ExitOnError)
		cl := fs.String("client", "", "client name")
		ttl := fs.String("ttl", "15m", "token lifetime")
		fs.Parse(skip(a))
		b, err := call("POST", "/tlb_api/v1/enrollments", map[string]any{"client": *cl, "ttl": *ttl})
		if err != nil {
			return err
		}
		if jsonOut {
			printJSON(b)
			return nil
		}
		var r map[string]any
		json.Unmarshal(b, &r)
		fmt.Printf("one-time token for %s (expires %s):\n\n  %s\n\non the client host:\n  tunnellb-agent enroll -server <tunnel-host>:<port> -token %s\n",
			r["client"], ts(r["expires_at"]), r["token"], r["token"])
	case "delete":
		return done(call("DELETE", "/tlb_api/v1/enrollments/"+esc(id), nil))
	default:
		return fmt.Errorf("unknown enrollment command %q", sub(a))
	}
	return nil
}

func serviceBody(name string, a []string) (map[string]any, string, string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	n := fs.String("name", "", "service name")
	protocol := fs.String("protocol", "", "tcp | http")
	alg := fs.String("algorithm", "", "load-balancing algorithm")
	health := fs.String("health", "", "tcp | http | agent | none")
	hpath := fs.String("health-path", "", "HTTP health path")
	enabled := fs.String("enabled", "", "true | false")
	maxc := fs.Int("max-conns", -1, "service-wide connection limit (0 = none)")
	idle := fs.Duration("idle-timeout", 0, "idle timeout for TCP connections")
	client := fs.String("client", "", "client (grant/ungrant/drain)")
	weight := fs.Int("weight", 0, "instance weight (grant)")
	fs.Parse(a)
	b := map[string]any{}
	if *n != "" {
		b["name"] = *n
	}
	if *protocol != "" {
		b["protocol"] = *protocol
	}
	if *alg != "" {
		b["algorithm"] = *alg
	}
	if *health != "" {
		b["health_type"] = *health
	}
	if *hpath != "" {
		b["health_path"] = *hpath
	}
	if *enabled != "" {
		b["enabled"] = *enabled == "true"
	}
	if *maxc >= 0 {
		b["max_conns"] = *maxc
	}
	if *idle > 0 {
		b["idle_timeout_s"] = int(idle.Seconds())
	}
	w := ""
	if *weight > 0 {
		w = fmt.Sprint(*weight)
	}
	return b, *client, w
}

func serviceCmd(a []string) error {
	id, rest := posArg(a)
	switch sub(a) {
	case "list", "":
		return show("/tlb_api/v1/services", serviceCols)
	case "show":
		b, err := call("GET", "/tlb_api/v1/services/"+esc(id), nil)
		if err != nil {
			return err
		}
		printJSON(b)
	case "create":
		body, _, _ := serviceBody("service create", skip(a))
		return done(call("POST", "/tlb_api/v1/services", body))
	case "update":
		body, _, _ := serviceBody("service update", rest)
		return done(call("PATCH", "/tlb_api/v1/services/"+esc(id), body))
	case "delete":
		return done(call("DELETE", "/tlb_api/v1/services/"+esc(id), nil))
	case "grant", "ungrant", "drain", "undrain", "token":
		fs := flag.NewFlagSet("service grant", flag.ExitOnError)
		cl := fs.String("client", "", "client name")
		w := fs.Int("weight", 0, "weight 1..1000")
		mc := fs.Int("max-conns", -1, "per-instance connection limit")
		fs.Parse(rest)
		if id == "" || *cl == "" {
			return errors.New("usage: service " + sub(a) + " <service> -client <client>")
		}
		p := "/tlb_api/v1/services/" + esc(id) + "/grants/" + esc(*cl)
		switch sub(a) {
		case "ungrant":
			return done(call("DELETE", p, nil))
		case "drain", "undrain":
			return done(call("POST", p+"/"+sub(a), nil))
		case "token":
			b, err := call("POST", p+"/token", nil)
			if err != nil {
				return err
			}
			var r struct {
				ServiceToken string `json:"service_token"`
			}
			json.Unmarshal(b, &r)
			fmt.Println(r.ServiceToken)
			fmt.Fprintln(os.Stderr, "Give this service token to the agent's operator (shown once; the previous token stopped working).")
			return nil
		}
		body := map[string]any{"enabled": true}
		if *w > 0 {
			body["weight"] = *w
		}
		if *mc >= 0 {
			body["max_conns"] = *mc
		}
		return done(call("PUT", p, body))
	default:
		return fmt.Errorf("unknown service command %q", sub(a))
	}
	return nil
}

func lbCmd(a []string) error {
	fs := flag.NewFlagSet("lb set", flag.ExitOnError)
	svc := fs.String("service", "", "service")
	alg := fs.String("algorithm", "", "algorithm")
	hk := fs.String("hash-key", "", "source-ip | header:<name> | cookie:<name>")
	rb := fs.Int("retry-budget", -1, "retries on stream-open failure")
	ss := fs.Duration("slow-start", -1, "weight ramp after recovery")
	fs.Parse(skip(a))
	if *svc == "" {
		return errors.New("need -service")
	}
	b := map[string]any{}
	if *alg != "" {
		b["algorithm"] = *alg
	}
	if *hk != "" {
		b["hash_key"] = *hk
	}
	if *rb >= 0 {
		b["retry_budget"] = *rb
	}
	if *ss >= 0 {
		b["slow_start_s"] = int(ss.Seconds())
	}
	return done(call("PATCH", "/tlb_api/v1/services/"+esc(*svc), b))
}

func healthCmd(a []string) error {
	fs := flag.NewFlagSet("health set", flag.ExitOnError)
	svc := fs.String("service", "", "service")
	typ := fs.String("type", "", "tcp | http | agent | none")
	path := fs.String("path", "", "HTTP path")
	expect := fs.String("expect", "", "status list, e.g. 200-399")
	iv := fs.Duration("interval", 0, "interval")
	to := fs.Duration("timeout", 0, "timeout")
	rise := fs.Int("rise", 0, "successes to become healthy")
	fall := fs.Int("fall", 0, "failures to become unhealthy")
	fs.Parse(skip(a))
	if *svc == "" {
		return errors.New("need -service")
	}
	b := map[string]any{}
	if *typ != "" {
		b["health_type"] = *typ
	}
	if *path != "" {
		b["health_path"] = *path
	}
	if *expect != "" {
		b["health_expect"] = *expect
	}
	if *iv > 0 {
		b["health_interval_ms"] = iv.Milliseconds()
	}
	if *to > 0 {
		b["health_timeout_ms"] = to.Milliseconds()
	}
	if *rise > 0 {
		b["health_rise"] = *rise
	}
	if *fall > 0 {
		b["health_fall"] = *fall
	}
	return done(call("PATCH", "/tlb_api/v1/services/"+esc(*svc), b))
}

func routeCmd(a []string) error {
	id, _ := posArg(a)
	switch sub(a) {
	case "list", "":
		return show("/tlb_api/v1/routes", routeCols)
	case "delete":
		return done(call("DELETE", "/tlb_api/v1/routes/"+esc(id), nil))
	case "add":
		fs := flag.NewFlagSet("port add", flag.ExitOnError)
		svc := fs.String("service", "", "service")
		protocol := fs.String("protocol", "", "protocol (tunnellb-agent protocols lists them)")
		port := fs.Int("port", 0, "public port")
		cert := fs.String("cert", "", "certificate file on the server (https)")
		key := fs.String("key", "", "key file on the server (https)")
		fs.Parse(skip(a))
		return done(call("POST", "/tlb_api/v1/routes", map[string]any{"service": *svc, "protocol": *protocol, "port": *port,
			"tls_cert_file": *cert, "tls_key_file": *key}))
	default:
		return fmt.Errorf("unknown route command %q", sub(a))
	}
}

func userCmd(a []string) error {
	fs := flag.NewFlagSet("user", flag.ExitOnError)
	name := fs.String("name", "", "user name")
	role := fs.String("role", "", "admin | operator | viewer")
	fs.Parse(skip(a))
	readPW := func(prompt string) (string, error) {
		if pw := os.Getenv("TUNNELLB_NEW_PASSWORD"); pw != "" {
			return pw, nil
		}
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	switch sub(a) {
	case "list", "":
		return show("/tlb_api/v1/users", userCols)
	case "add":
		pw, err := readPW("password for new user: ")
		if err != nil {
			return err
		}
		return done(call("POST", "/tlb_api/v1/users", map[string]any{"username": *name, "password": pw, "role": *role}))
	case "passwd":
		if *name == "" {
			cur, err := readPW("current password: ")
			if err != nil {
				return err
			}
			os.Unsetenv("TUNNELLB_NEW_PASSWORD")
			nw, err := readPW("new password: ")
			if err != nil {
				return err
			}
			return done(call("POST", "/tlb_api/v1/auth/password", map[string]any{"current_password": cur, "new_password": nw}))
		}
		pw, err := readPW("new password for " + *name + ": ")
		if err != nil {
			return err
		}
		return done(call("PATCH", "/tlb_api/v1/users/"+esc(*name), map[string]any{"password": pw}))
	case "role":
		return done(call("PATCH", "/tlb_api/v1/users/"+esc(*name), map[string]any{"role": *role}))
	case "delete":
		return done(call("DELETE", "/tlb_api/v1/users/"+esc(*name), nil))
	default:
		return fmt.Errorf("unknown user command %q", sub(a))
	}
}

func ipruleCmd(a []string) error {
	id, _ := posArg(a)
	switch sub(a) {
	case "list", "":
		return show("/tlb_api/v1/ip-rules", ipCols)
	case "add":
		fs := flag.NewFlagSet("iprule add", flag.ExitOnError)
		cidr := fs.String("cidr", "", "IP or CIDR")
		action := fs.String("action", "deny", "allow | deny")
		scope := fs.String("scope", "public", "public | tunnel | api")
		note := fs.String("note", "", "note")
		fs.Parse(skip(a))
		return done(call("POST", "/tlb_api/v1/ip-rules", map[string]any{"cidr": *cidr, "action": *action, "scope": *scope, "note": *note}))
	case "delete":
		return done(call("DELETE", "/tlb_api/v1/ip-rules/"+esc(id), nil))
	default:
		return fmt.Errorf("unknown iprule command %q", sub(a))
	}
}

func requestCmd(a []string) error {
	id, _ := posArg(a)
	switch sub(a) {
	case "list", "":
		path := "/tlb_api/v1/requests?status=pending"
		if len(a) > 1 && (a[1] == "-all" || a[1] == "--all") {
			path = "/tlb_api/v1/requests"
		}
		return show(path, requestCols)
	case "approve":
		return done(call("POST", "/tlb_api/v1/requests/"+esc(id)+"/approve", nil))
	case "reject":
		fs := flag.NewFlagSet("request reject", flag.ExitOnError)
		reason := fs.String("reason", "", "reason shown at the agent")
		fs.Parse(skip(skip(a)))
		return done(call("POST", "/tlb_api/v1/requests/"+esc(id)+"/reject", map[string]any{"reason": *reason}))
	case "forget":
		return done(call("DELETE", "/tlb_api/v1/requests/"+esc(id), nil))
	default:
		return fmt.Errorf("unknown request command %q", sub(a))
	}
}
