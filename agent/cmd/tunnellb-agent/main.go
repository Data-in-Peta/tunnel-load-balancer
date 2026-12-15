// Organization: Data in Peta
// Author: Arpana Shrivastva

// tunnellb-agent runs on a service host and publishes configured local
// services through an outbound tunnel to the TunnelLB server.
//
// Management commands talk to the running agent over its local API (Unix
// socket / named pipe), so changes apply without a restart; when the agent
// is not running they edit the configuration file instead.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/brand"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Data-in-Peta/tunnel-load-balancer/agent/api"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/cryptoinfo"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
)

const usage = `usage: tunnellb-agent <command> [flags]

  run                       connect and serve (foreground, or under systemd / the Windows SCM)
  enroll                    -server host:port -token <one-time-token> [-server-name primary] [-data-mode encrypt|none]
  status                    state of the running agent, every server (-json)
  join                      -server host:port [-server-name dr] [-security fast|pq1024]   ask the server to let this agent join (no token); its
                            administrator approves it under Requests. Compare the pairing code printed here with theirs.
  token import              -token <one-time-token> [-server host:port] [-server-name dr]   (add or re-enroll a server, also while running)
  server list               configured servers and their identities
  server set                -server-name dr [-server host:port] [-transport auto|quic|tls] [-security fast|pq1024]
                            -security: tunnel encryption to that server. fast (default) = X25519+ML-KEM-768 key exchange and
                            the cipher both CPUs run fastest (AES-128-GCM / ChaCha20); pq1024 = ML-KEM-1024 key exchange.
                            (enroll, token import and join take -security too)
  server remove             -server-name dr [-disable-services]   (disconnects and deletes that server's identity;
                            -disable-services: services published only through it are disabled instead of refusing)
  service add               -name web -target 127.0.0.1:8080 [-ports http:1080,https:10443] [-ssh-user jump] [-servers primary,dr]
                            [-data-mode encrypt|none] [-weight N] [-health-report]
  service set               -name web [-target host:port] [-ports ssh:1022 | -ports none] [-ssh-user jump] [-servers primary,dr | -servers all]
                            [-data-mode encrypt|none] [-weight N]
                            -ports: public ports asked of the server (protocol:port; "tunnellb-agent protocols" lists them); the
                            administrator approves them once. No -ports: join a service the server already has.
                            SSH ports need -ssh-user and the gateway password in TUNNELLB_SSH_PASSWORD.
                            -service-token tlbs1...: the token the server administrator gives you once the service is
                            approved (per server; add -server-name when there are several). Nothing is served without it.
  protocols                 the protocols a public port can use
  service remove            -name web
  service enable | disable  -name web   (disabled: kept, but not published and no traffic)
  service list [-json]
  settings                  [-agent-name "Mumbai branch"] [-server host:port] [-transport auto|quic|tls] [-data-mode encrypt|none]
  gui-password              [-reset]   set (TUNNELLB_NEW_PASSWORD) or reset the GUI admin password
  gui                       open the agent web GUI (https://<host>:11111) with a login link
  service test              [-name web]
  connect | disconnect      resume / pause the tunnels [-server-name dr: only that server]
  reconnect                 drop and re-establish the tunnels now [-server-name dr]
  logs                      recent log lines from the running agent [-tail N]
  diagnose                  identity, DNS, reachability and local targets
  service-install           register as a Windows service (LocalService account, auto start)
  service-uninstall | service-start | service-stop      (Windows)
  version

  -config path   (default /etc/tunnellb/agent.yaml; Windows: %ProgramData%\TunnelLB\agent.yaml)
`

func main() {
	if len(os.Args) < 2 {
		if isService() { // the SCM starts the binary with the configured args; be safe
			os.Args = append(os.Args, "run")
		} else {
			brand.Banner(os.Stderr, "tunnellb-agent "+agent.Version)
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "service" || cmd == "token" || cmd == "server" {
		if len(args) == 0 {
			brand.Banner(os.Stderr, "tunnellb-agent "+agent.Version)
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		cmd, args = cmd+" "+args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfig(), "agent configuration file")
	srv := fs.String("server", "", "server host:port (enroll)")
	token := fs.String("token", "", "enrollment token (enroll)")
	mode := fs.String("data-mode", "", "encrypt | none (enroll, service, settings)")
	transportFlag := fs.String("transport", "", "auto | quic | tls (settings)")
	securityFlag := fs.String("security", "", "fast | pq1024: tunnel encryption to the server (enroll, join, server set)")
	name := fs.String("name", "", "service name")
	target := fs.String("target", "", "local target host:port")
	weight := fs.Int("weight", 0, "instance weight hint")
	hr := fs.Bool("health-report", false, "agent probes the target and reports health")
	asJSON := fs.Bool("json", false, "JSON output")
	tail := fs.Int("tail", 100, "log lines")
	disableServices := fs.Bool("disable-services", false, "server remove: also disable services published only through that server")
	reset := fs.Bool("reset", false, "gui-password: back to the default admin password")
	agentName := fs.String("agent-name", "\x00", "settings: this agent's own name (\"\" = host name)")
	serverName := fs.String("server-name", "", "server label (enroll, token import, server, connect)")
	serversFlag := fs.String("servers", "", "servers publishing the service: comma-separated names, or all")
	portsFlag := fs.String("ports", "", "public ports: protocol:port,... (none = clear)")
	sshUser := fs.String("ssh-user", "", "SSH gateway user for ssh ports (password from TUNNELLB_SSH_PASSWORD)")
	svcToken := fs.String("service-token", "", "service token from the server administrator (tlbs1.<service>.<key>); none = remove")
	fs.Parse(args)

	switch cmd {
	case "version":
		brand.Banner(os.Stdout, "tunnellb-agent "+agent.Version+" ("+runtime.GOOS+"/"+runtime.GOARCH+")")
	case "enroll":
		cfg, err := agent.LoadConfig(*cfgPath)
		if err != nil {
			cfg = &agent.Config{Transport: "auto", DataMode: proto.ModeNone, StateDir: agent.DefaultStateDir(), LogLevel: "info"}
		}
		if *mode != "" {
			cfg.DataMode = *mode
		}
		resp, sn := enrollOffline(cfg, *serverName, *srv, *token)
		if err := cfg.Save(*cfgPath); err != nil {
			fatal(err)
		}
		if err := agent.FixOwnership(cfg, *cfgPath); err != nil {
			fatal(err)
		}
		fmt.Printf("enrolled with server %s as %q (%s); identity in %s; config %s\n", sn, resp.ClientName, resp.ClientID, cfg.ServerDir(sn), *cfgPath)
	case "run":
		cfg, err := agent.LoadConfig(*cfgPath)
		if err != nil {
			fatal(err)
		}
		var out io.Writer = os.Stderr
		if isService() {
			out = serviceLogWriter(cfg.LogFile)
		}
		log := newLogger(cfg.LogLevel, out)
		a := agent.New(cfg, *cfgPath, log)
		run := func(ctx context.Context) error {
			go func() {
				if err := a.ServeLocalAPI(ctx); err != nil {
					log.Error("local API unavailable", "err", err)
				}
			}()
			go func() {
				if err := a.ServeGUI(ctx); err != nil {
					log.Error("agent GUI unavailable", "err", err)
				}
			}()
			return a.Run(ctx)
		}
		if isService() {
			if err := runService(run); err != nil {
				fatal(err)
			}
			return
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := run(ctx); err != nil {
			fatal(err)
		}
	case "status":
		cfg := mustCfg(*cfgPath)
		b, err := local(cfg, "GET", "/tlb_api/v1/status", nil)
		if err != nil {
			// Not running (or no access): show the last published status.
			if b, err = os.ReadFile(cfg.StatusPath()); err != nil {
				fatal(fmt.Errorf("agent not reachable and no status file: %w", err))
			}
			fmt.Fprintln(os.Stderr, "(agent not reachable over the local API; showing the last saved status)")
		}
		if *asJSON {
			os.Stdout.Write(b)
			return
		}
		printStatus(b)
	case "service add":
		if *name == "" || *target == "" {
			fatal(errors.New("need -name and -target"))
		}
		sc := agent.ServiceConfig{Name: *name, Target: *target, Weight: *weight, HealthReport: *hr, DataMode: *mode, Servers: splitServers(*serversFlag)}
		applyPorts(&sc, *portsFlag, *sshUser)
		cfg := mustCfg(*cfgPath)
		applyToken(&sc, cfg, *svcToken, *serverName)
		if _, err := local(cfg, "POST", "/tlb_api/v1/services", sc); err == nil {
			fmt.Println("added and registered with the server")
			return
		} else if !isUnreachable(err) {
			fatal(err)
		}
		for _, s := range cfg.Services {
			if s.Name == *name {
				fatal(fmt.Errorf("service %s exists", *name))
			}
		}
		cfg.Services = append(cfg.Services, sc)
		saveCfg(cfg, *cfgPath)
		fmt.Println("added to the configuration (agent not running; it registers on start)")
	case "service set":
		cfg := mustCfg(*cfgPath)
		svcs := cfg.Services
		if b, err := local(cfg, "GET", "/tlb_api/v1/services", nil); err == nil {
			json.Unmarshal(b, &svcs)
		}
		var sc *agent.ServiceConfig
		for i := range svcs {
			if svcs[i].Name == *name {
				sc = &svcs[i]
			}
		}
		if sc == nil {
			fatal(fmt.Errorf("service %q is not configured", *name))
		}
		if *target != "" {
			sc.Target = *target
		}
		if *mode != "" {
			sc.DataMode = *mode
		}
		if *weight > 0 {
			sc.Weight = *weight
		}
		if *serversFlag != "" {
			sc.Servers = splitServers(*serversFlag)
		}
		applyPorts(sc, *portsFlag, *sshUser)
		applyToken(sc, cfg, *svcToken, *serverName)
		if _, err := local(cfg, "POST", "/tlb_api/v1/services", sc); err == nil {
			fmt.Println("updated and re-registered")
			return
		} else if !isUnreachable(err) {
			fatal(err)
		}
		cfg.Services = svcs
		saveCfg(cfg, *cfgPath)
		fmt.Println("updated in the configuration (agent not running)")
	case "protocols":
		for _, p := range proto.Protocols {
			state := ""
			if !p.Supported {
				state = "  (not supported: " + p.Note + ")"
			}
			fmt.Printf("  %-14s %-28s default %5d%s\n", p.Name, p.Label, p.DefaultPort, state)
		}
	case "token import":
		if *token == "" {
			fatal(errors.New("need -token"))
		}
		cfg, err := agent.LoadConfig(*cfgPath)
		if err == nil {
			var b []byte
			var lerr error
			if *serverName != "" {
				if _, ok := cfg.ServerByName(*serverName); ok {
					b, lerr = local(cfg, "POST", "/tlb_api/v1/servers/"+url.PathEscape(*serverName)+"/enroll", map[string]string{"token": *token})
				} else {
					b, lerr = local(cfg, "POST", "/tlb_api/v1/servers", map[string]string{"name": *serverName, "address": *srv, "token": *token})
				}
			} else {
				b, lerr = local(cfg, "POST", "/tlb_api/v1/enroll", map[string]string{"server": *srv, "token": *token})
			}
			if lerr == nil {
				var r map[string]any
				json.Unmarshal(b, &r)
				setSecurity(*cfgPath, *serverName, *srv, *securityFlag)
				fmt.Printf("enrolled as %q; connecting\n", r["client_name"])
				return
			} else if !isUnreachable(lerr) {
				fatal(lerr)
			}
		} else {
			cfg = &agent.Config{Transport: "auto", DataMode: proto.ModeNone, StateDir: agent.DefaultStateDir(), LogLevel: "info"}
		}
		resp, sn := enrollOffline(cfg, *serverName, *srv, *token)
		securityOffline(cfg, sn, *securityFlag)
		saveCfg(cfg, *cfgPath)
		fmt.Printf("enrolled with server %s as %q (%s); start the agent to connect\n", sn, resp.ClientName, resp.ClientID)
	case "join":
		if *srv == "" && *serverName == "" {
			fatal(errors.New("need -server host:port (and -server-name for a further server)"))
		}
		cfg, err := agent.LoadConfig(*cfgPath)
		if err == nil {
			var b []byte
			var lerr error
			if _, ok := cfg.ServerByName(*serverName); ok && *serverName != "" {
				b, lerr = local(cfg, "POST", "/tlb_api/v1/servers/"+url.PathEscape(*serverName)+"/enroll", map[string]string{})
			} else if *serverName != "" {
				b, lerr = local(cfg, "POST", "/tlb_api/v1/servers", map[string]string{"name": *serverName, "address": *srv})
			} else {
				b, lerr = local(cfg, "POST", "/tlb_api/v1/enroll", map[string]string{"server": *srv})
			}
			if lerr == nil {
				var r struct {
					Code       string `json:"code"`
					Pending    bool   `json:"pending"`
					ClientName string `json:"client_name"`
					Note       string `json:"note"`
				}
				json.Unmarshal(b, &r)
				setSecurity(*cfgPath, *serverName, *srv, *securityFlag)
				if r.Pending && r.Code == "" {
					fmt.Printf("server added, but it is not taking join requests right now (%s).\nThe agent keeps asking; `tunnellb-agent status` shows the pairing code once the request is in.\n", r.Note)
				} else if r.Pending {
					fmt.Printf("join request sent; pairing code %s\nAsk the server administrator to approve it (Requests) and check the code matches.\nThe agent connects by itself once approved (tunnellb-agent status).\n", r.Code)
				} else {
					fmt.Printf("approved as %q; connecting\n", r.ClientName)
				}
				return
			} else if !isUnreachable(lerr) {
				fatal(lerr)
			}
		} else {
			cfg = &agent.Config{Transport: "auto", DataMode: proto.ModeNone, StateDir: agent.DefaultStateDir(), LogLevel: "info"}
		}
		resp, sn := joinOffline(cfg, *serverName, *srv)
		securityOffline(cfg, sn, *securityFlag)
		saveCfg(cfg, *cfgPath)
		fmt.Printf("join request sent to server %s; pairing code %s\nAsk its administrator to approve it (Requests); start the agent and it connects once approved.\n", sn, resp.Code)
	case "server list":
		cfg := mustCfg(*cfgPath)
		var views []agent.ServerView
		if b, err := local(cfg, "GET", "/tlb_api/v1/servers", nil); err == nil {
			json.Unmarshal(b, &views)
		} else {
			for _, sv := range cfg.Servers {
				views = append(views, agent.ServerView{ServerConfig: sv, Dir: cfg.ServerDir(sv.Name)})
			}
		}
		for _, v := range views {
			tr := v.Transport
			if tr == "" {
				tr = "default"
			}
			en := "not enrolled"
			if v.Enrolled {
				en = "enrolled " + v.ClientID + " until " + time.Unix(v.NotAfter, 0).Format("2006-01-02")
			}
			fmt.Printf("%-12s %-28s transport=%-7s %s  services=%s\n", v.Name, v.Address, tr, en, strings.Join(v.Services, ","))
		}
	case "server set":
		cfg := mustCfg(*cfgPath)
		if *serverName == "" {
			fatal(errors.New("need -server-name"))
		}
		sv, ok := cfg.ServerByName(*serverName)
		if !ok {
			fatal(fmt.Errorf("server %q is not configured", *serverName))
		}
		if *srv != "" {
			sv.Address = *srv
		}
		if *transportFlag != "" {
			sv.Transport = *transportFlag
			if sv.Transport == "default" {
				sv.Transport = ""
			}
		}
		if *securityFlag != "" {
			p, err := cryptoinfo.NormProfile(strings.Replace(*securityFlag, "default", "", 1))
			if err != nil {
				fatal(err)
			}
			sv.Security = p
		}
		if _, err := local(cfg, "PUT", "/tlb_api/v1/servers/"+url.PathEscape(sv.Name), sv); err == nil {
			fmt.Println("saved; reconnecting")
			return
		} else if !isUnreachable(err) {
			fatal(err)
		}
		cfg.UpsertServer(sv.Name, sv.Address)
		for i := range cfg.Servers {
			if cfg.Servers[i].Name == sv.Name {
				cfg.Servers[i].Transport = sv.Transport
			}
		}
		saveCfg(cfg, *cfgPath)
		fmt.Println("saved in the configuration (agent not running)")
	case "server remove":
		cfg := mustCfg(*cfgPath)
		if *serverName == "" {
			fatal(errors.New("need -server-name"))
		}
		q := ""
		if *disableServices {
			q = "?disable_services=1"
		}
		if _, err := local(cfg, "DELETE", "/tlb_api/v1/servers/"+url.PathEscape(*serverName)+q, nil); err == nil {
			fmt.Println("server removed")
			return
		} else if !isUnreachable(err) {
			fatal(err)
		}
		fatal(errors.New("the agent is not running; start it, or edit servers: in the configuration"))
	case "settings":
		cfg := mustCfg(*cfgPath)
		st := agent.Settings{Server: *srv, Transport: *transportFlag, DataMode: *mode}
		if *agentName != "\x00" {
			st.Name = agentName
		}
		changing := st.Name != nil || st.Server != "" || st.Transport != "" || st.DataMode != ""
		if changing {
			if _, err := local(cfg, "PUT", "/tlb_api/v1/settings", st); err == nil {
				fmt.Println("saved")
			} else if isUnreachable(err) {
				if st.Server != "" {
					cfg.Server = st.Server
				}
				if st.Transport != "" {
					cfg.Transport = st.Transport
				}
				if st.DataMode != "" {
					cfg.DataMode = st.DataMode
				}
				if st.Name != nil {
					cfg.Name = *st.Name
				}
				saveCfg(cfg, *cfgPath)
				fmt.Println("saved in the configuration (agent not running)")
			} else {
				fatal(err)
			}
			cfg = mustCfg(*cfgPath)
		}
		dm := cfg.DataMode
		if dm == "" {
			dm = "encrypt"
		}
		fmt.Printf("agent name: %s\n", cfg.AgentName())
		for _, sv := range cfg.Servers {
			fmt.Printf("server:     %-12s %s\n", sv.Name, sv.Address)
		}
		fmt.Printf("transport:  %s (default for servers)\ndata mode:  %s (default for services)\nlocal API:  %s\ngui:        %s\n",
			cfg.Transport, dm, cfg.LocalAPIPath(), orOff(cfg.GUIListen()))
	case "gui":
		cfg := mustCfg(*cfgPath)
		addr := cfg.GUIListen()
		if addr == "" {
			fatal(errors.New("the GUI is turned off (gui: off in the configuration)"))
		}
		tok, err := agent.GUIToken(cfg)
		if err != nil {
			fatal(fmt.Errorf("cannot read the GUI login token (is the agent running, and are you root/Administrator?): %w", err))
		}
		urls := agent.LocalGUIURLs(addr)
		fmt.Println("Agent GUI (HTTPS with the agent's own certificate; accept it once in the browser):")
		for _, u := range urls {
			fmt.Println("  " + u + "#login=" + tok)
		}
		fmt.Println("The login link is valid until the agent restarts. Keep it private.")
		if len(urls) > 0 {
			openBrowser(urls[0] + "#login=" + tok)
		}
	case "gui-password":
		cfg := mustCfg(*cfgPath)
		if *reset {
			if _, err := agent.ResetGUIPassword(cfg); err != nil {
				fatal(err)
			}
			fmt.Printf("agent GUI account reset to admin / %s; it must be changed at the next sign-in\n", agent.DefaultGUIPassword)
			return
		}
		pw := os.Getenv("TUNNELLB_NEW_PASSWORD")
		if pw == "" {
			fatal(errors.New("set TUNNELLB_NEW_PASSWORD, or use -reset to go back to the default (change at next sign-in)"))
		}
		if err := agent.SetGUIPassword(cfg, pw); err != nil {
			fatal(err)
		}
		fmt.Println("agent GUI password changed")
	case "service remove":
		cfg := mustCfg(*cfgPath)
		if _, err := local(cfg, "DELETE", "/tlb_api/v1/services/"+url.PathEscape(*name), nil); err == nil {
			fmt.Println("removed and unregistered")
			return
		} else if !isUnreachable(err) {
			fatal(err)
		}
		var keep []agent.ServiceConfig
		for _, s := range cfg.Services {
			if s.Name != *name {
				keep = append(keep, s)
			}
		}
		cfg.Services = keep
		saveCfg(cfg, *cfgPath)
		fmt.Println("removed from the configuration")
	case "service enable", "service disable":
		if *name == "" {
			fatal(errors.New("need -name"))
		}
		on := cmd == "service enable"
		cfg := mustCfg(*cfgPath)
		act := map[bool]string{true: "enable", false: "disable"}[on]
		if _, err := local(cfg, "POST", "/tlb_api/v1/services/"+url.PathEscape(*name)+"/"+act, nil); err == nil {
			fmt.Printf("%sd\n", act)
			return
		} else if !isUnreachable(err) {
			fatal(err)
		}
		found := false
		for i := range cfg.Services {
			if cfg.Services[i].Name == *name {
				cfg.Services[i].Disabled, found = !on, true
			}
		}
		if !found {
			fatal(fmt.Errorf("service %q is not configured", *name))
		}
		saveCfg(cfg, *cfgPath)
		fmt.Printf("%sd in the configuration (agent not running)\n", act)
	case "service list":
		cfg := mustCfg(*cfgPath)
		svcs := cfg.Services
		if b, err := local(cfg, "GET", "/tlb_api/v1/services", nil); err == nil {
			json.Unmarshal(b, &svcs)
		}
		if *asJSON {
			if svcs == nil {
				svcs = []agent.ServiceConfig{}
			}
			out, _ := json.MarshalIndent(svcs, "", "  ")
			fmt.Println(string(out))
			return
		}
		for _, s := range svcs {
			dm := s.DataMode
			if dm == "" {
				dm = "default"
			}
			on := "all"
			if len(s.Servers) > 0 {
				on = strings.Join(s.Servers, ",")
			}
			state := ""
			if s.Disabled {
				state = "  DISABLED"
			}
			fmt.Printf("%-16s %-24s servers=%-16s data_mode=%-8s weight=%d health_report=%v%s\n", s.Name, s.Target, on, dm, s.Weight, s.HealthReport, state)
		}
	case "service test":
		cfg := mustCfg(*cfgPath)
		for _, s := range cfg.Services {
			if s.Name == *name || *name == "" {
				r := agent.TestTarget(s.Target)
				if r.OK {
					fmt.Printf("%-16s %-24s OK (%.1f ms)\n", s.Name, s.Target, r.Millis)
				} else {
					fmt.Printf("%-16s %-24s FAIL %s\n", s.Name, s.Target, r.Error)
				}
			}
		}
	case "connect", "disconnect", "reconnect":
		cfg := mustCfg(*cfgPath)
		path := "/tlb_api/v1/" + cmd
		if *serverName != "" {
			path = "/tlb_api/v1/servers/" + url.PathEscape(*serverName) + "/" + cmd
		}
		b, err := local(cfg, "POST", path, nil)
		if err != nil {
			fatal(err)
		}
		os.Stdout.Write(b)
	case "logs":
		cfg := mustCfg(*cfgPath)
		b, err := local(cfg, "GET", fmt.Sprintf("/tlb_api/v1/logs?tail=%d", *tail), nil)
		if err != nil {
			fatal(fmt.Errorf("%w (on Linux the full log is in `journalctl -u tunnellb-agent`)", err))
		}
		var lines []string
		json.Unmarshal(b, &lines)
		for _, l := range lines {
			fmt.Println(l)
		}
	case "diagnose":
		cfg, err := agent.LoadConfig(*cfgPath)
		if err != nil {
			fatal(err)
		}
		for _, c := range agent.Diagnose(cfg) {
			mark := "[ OK ]"
			if !c.OK {
				mark = "[FAIL]"
			}
			fmt.Printf("%s %-44s %s\n", mark, c.Name, c.Detail)
		}
		if b, err := local(cfg, "GET", "/tlb_api/v1/status", nil); err == nil {
			var st agent.Status
			json.Unmarshal(b, &st)
			fmt.Printf("[ OK ] running agent: state=%s\n", st.State)
			for _, s := range st.Servers {
				fmt.Printf("       %-12s %-10s %-6s rtt=%.1fms\n", s.Name, s.State, s.Transport, s.RTTMS)
			}
		} else {
			fmt.Printf("[FAIL] running agent: %v\n", err)
		}
	case "service-install":
		if err := installService(*cfgPath); err != nil {
			fatal(err)
		}
		fmt.Println("service installed; start it with: tunnellb-agent service-start")
	case "service-uninstall":
		if err := uninstallService(); err != nil {
			fatal(err)
		}
		fmt.Println("service removed")
	case "service-start", "service-stop":
		if err := controlService(cmd == "service-start"); err != nil {
			fatal(err)
		}
		fmt.Println("ok")
	default:
		brand.Banner(os.Stderr, "tunnellb-agent "+agent.Version)
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

type unreachable struct{ error }

func isUnreachable(err error) bool {
	var u unreachable
	return errors.As(err, &u)
}

// local calls the running agent's local API.
func local(cfg *agent.Config, method, path string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://agent"+path, rd)
	resp, err := agent.LocalClient(cfg.LocalAPIPath()).Do(req)
	if err != nil {
		return nil, unreachable{err}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		json.Unmarshal(b, &e)
		return nil, fmt.Errorf("agent: %s (HTTP %d)", e.Error, resp.StatusCode)
	}
	return b, nil
}

func printStatus(b []byte) {
	var st agent.Status
	json.Unmarshal(b, &st)
	fmt.Printf("agent:      %s\nstate:      %s (%d server(s), %d active streams)\n", st.AgentName, st.State, len(st.Servers), st.ActiveStreams)
	for _, s := range st.Servers {
		fmt.Printf("\nserver %s  %s\n", s.Name, s.Server)
		client := s.ClientName
		if s.ClientID != "" {
			client += " (" + s.ClientID + ")"
		}
		fmt.Printf("  state:      %s\n  transport:  %s\n  data mode:  %s\n  client:     %s\n  session:    %s\n",
			s.State, s.Transport, s.DataMode, client, s.SessionID)
		if s.Cipher != "" {
			fmt.Printf("  encryption: %s key exchange, %s, %s (profile %s)\n", s.KeyExchange, s.Cipher, s.Offload, s.Security)
		}
		if s.Join == "waiting" {
			fmt.Printf("  join:       waiting for the server administrator (Requests); pairing code %s\n", s.PairCode)
		} else if s.Join == "rejected" {
			fmt.Printf("  join:       rejected; ask again with: tunnellb-agent join -server-name %s\n", s.Name)
		}
		if s.ConnectedAt > 0 {
			fmt.Printf("  connected:  %s\n", time.Unix(s.ConnectedAt, 0).Format(time.RFC3339))
		}
		fmt.Printf("  rtt:        %.1f ms\n  streams:    %d\n  draining:   %v\n", s.RTTMS, s.ActiveStreams, s.Draining)
		if s.CertNotAfter > 0 {
			fmt.Printf("  cert until: %s\n", time.Unix(s.CertNotAfter, 0).Format(time.RFC3339))
		}
		if s.LastError != "" {
			fmt.Printf("  last error: %s\n", s.LastError)
		}
		names := make([]string, 0, len(s.Services))
		for n := range s.Services {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Printf("  service %-12s %s\n", n, s.Services[n])
		}
	}
	fmt.Printf("\nversion:    %s\n", st.Version)
}

// joinOffline adds or updates a server in cfg and sends it a join request.
func joinOffline(cfg *agent.Config, name, address string) (*proto.EnrollResponse, string) {
	if name == "" {
		name = agent.DefaultServer
		for _, sv := range cfg.Servers {
			if strings.EqualFold(sv.Address, address) {
				name = sv.Name
			}
		}
	}
	if address != "" {
		cfg.UpsertServer(name, address)
	}
	if err := cfg.Validate(); err != nil {
		fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	resp, err := agent.RequestJoin(ctx, cfg, name)
	if err != nil {
		fatal(err)
	}
	return resp, name
}

// enrollOffline adds or updates a server in cfg and enrolls with it.
func enrollOffline(cfg *agent.Config, name, address, token string) (*proto.EnrollResponse, string) {
	if err := cfg.Validate(); err != nil {
		fatal(err)
	}
	if name == "" {
		switch {
		case len(cfg.Servers) == 1 && address == "":
			name = cfg.Servers[0].Name
		default:
			name = agent.DefaultServer
			for _, sv := range cfg.Servers {
				if strings.EqualFold(sv.Address, address) {
					name = sv.Name
				}
			}
		}
	}
	if address != "" {
		cfg.UpsertServer(name, address)
	}
	if _, ok := cfg.ServerByName(name); !ok || token == "" {
		fatal(errors.New("need -server host:port and -token (and -server-name for a further server)"))
	}
	if err := cfg.Validate(); err != nil {
		fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	resp, err := agent.EnrollServer(ctx, cfg, name, token)
	if err != nil {
		fatal(err)
	}
	return resp, name
}

// applyPorts sets a service's public ports from -ports and the SSH login
// from -ssh-user and TUNNELLB_SSH_PASSWORD. The running agent hashes the
// password; when the agent is not running the hash is made here.
func applyPorts(sc *agent.ServiceConfig, ports, sshUser string) {
	switch ports {
	case "":
	case "none":
		sc.Endpoints = nil
	default:
		sc.Endpoints = nil
		for _, part := range strings.Split(ports, ",") {
			pr, po, ok := strings.Cut(strings.TrimSpace(part), ":")
			n, err := strconv.Atoi(po)
			if !ok || err != nil {
				fatal(fmt.Errorf("-ports: %q is not protocol:port", part))
			}
			sc.Endpoints = append(sc.Endpoints, proto.Endpoint{Protocol: strings.ToLower(pr), Port: n})
		}
	}
	if sshUser != "" {
		sc.SSHUser = sshUser
	}
	if pw := os.Getenv("TUNNELLB_SSH_PASSWORD"); pw != "" {
		sc.SSHPassword = pw
		h, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
		if err != nil {
			fatal(err)
		}
		sc.SSHPasswordHash = string(h)
	}
	if err := agent.ValidateEndpoints(sc.Name, sc.Endpoints, sc.SSHUser, sc.SSHPasswordHash); err != nil {
		fatal(err)
	}
}

// applyToken sets the service token for one server (-server-name, or the
// only server). The running agent receives it as write-only "tokens".
func applyToken(sc *agent.ServiceConfig, cfg *agent.Config, tok, server string) {
	if tok == "" {
		return
	}
	if server == "" {
		if len(cfg.Servers) > 1 {
			fatal(errors.New("several servers are configured: say which one with -server-name"))
		}
		server = "default"
		if len(cfg.Servers) == 1 {
			server = cfg.Servers[0].Name
		}
	}
	if tok == "none" {
		tok = ""
	} else if name, _, err := proto.ParseServiceToken(tok); err != nil {
		fatal(err)
	} else if name != sc.Name {
		fatal(fmt.Errorf("this token is for service %q, not %q", name, sc.Name))
	}
	sc.TokensIn = map[string]string{server: tok}
	if sc.Tokens == nil {
		sc.Tokens = map[string]string{}
	}
	if tok == "" {
		delete(sc.Tokens, server)
	} else {
		sc.Tokens[server] = tok
	}
}

func splitServers(v string) []string {
	if v == "" || v == "all" {
		return nil
	}
	var out []string
	for _, n := range strings.Split(v, ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func mustCfg(path string) *agent.Config {
	cfg, err := agent.LoadConfig(path)
	if err != nil {
		fatal(err)
	}
	return cfg
}

func saveCfg(cfg *agent.Config, path string) {
	if err := cfg.Validate(); err != nil {
		fatal(err)
	}
	if err := cfg.Save(path); err != nil {
		fatal(err)
	}
	// Run as root while the service is stopped: leave nothing it cannot read.
	if err := agent.FixOwnership(cfg, path); err != nil {
		fatal(err)
	}
}

func defaultConfig() string {
	if runtime.GOOS == "windows" {
		return os.Getenv("ProgramData") + `\TunnelLB\agent.yaml`
	}
	return "/etc/tunnellb/agent.yaml"
}

func newLogger(level string, w io.Writer) *slog.Logger {
	var l slog.Level
	l.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l}))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func orOff(s string) string {
	if s == "" {
		return "off"
	}
	return "https://" + s + "/"
}

// openBrowser tries the desktop's URL handler; failures are ignored (the
// URL is printed anyway).
func openBrowser(u string) {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		c = exec.Command("open", u)
	default:
		c = exec.Command("xdg-open", u)
	}
	c.Start()
}

// setSecurity sets the encryption profile of a server the running agent
// just added (by name, or by its address).
func setSecurity(cfgPath, name, address, security string) {
	if security == "" {
		return
	}
	p, err := cryptoinfo.NormProfile(security)
	if err != nil {
		fatal(err)
	}
	cfg := mustCfg(cfgPath)
	for _, sv := range cfg.Servers {
		if (name != "" && sv.Name == name) || (name == "" && strings.EqualFold(sv.Address, address)) {
			sv.Security = p
			if _, err := local(cfg, "PUT", "/tlb_api/v1/servers/"+url.PathEscape(sv.Name), sv); err != nil {
				fatal(err)
			}
			fmt.Printf("encryption to %s: %s\n", sv.Name, p)
			return
		}
	}
}

// securityOffline sets the profile in a configuration the agent is not running with.
func securityOffline(cfg *agent.Config, name, security string) {
	if security == "" {
		return
	}
	p, err := cryptoinfo.NormProfile(security)
	if err != nil {
		fatal(err)
	}
	for i := range cfg.Servers {
		if cfg.Servers[i].Name == name {
			cfg.Servers[i].Security = p
		}
	}
}
