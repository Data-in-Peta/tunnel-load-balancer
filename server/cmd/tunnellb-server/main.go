// Organization: Data in Peta
// Author: Arpana Shrivastva

// tunnellb-server is the TunnelLB gateway: tunnel listeners, public gateway,
// load balancer, health checks and management API.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/brand"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Data-in-Peta/tunnel-load-balancer/server/api"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

const usage = `usage: tunnellb-server <command> [flags]

commands:
  run       start the server
  init      create the database, CA and the first admin user
  passwd    set a user's password (creates an admin user if missing);
            -default resets it to 12345678, to be changed at the next sign-in
  backup    write a consistent database backup
  ca-pin    print the CA fingerprint used in enrollment tokens
  version   print the version

common flags:
  -config path   configuration file (default /etc/tunnellb/server.yaml)
`

func main() {
	if len(os.Args) < 2 {
		brand.Banner(os.Stderr, "tunnellb-server "+server.Version)
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/tunnellb/server.yaml", "configuration file")
	user := fs.String("user", "admin", "user name (init, passwd)")
	out := fs.String("out", "", "backup file (default: data_dir/backups/...)")
	toDefault := fs.Bool("default", false, "passwd: reset to the default password (must be changed at next sign-in)")
	fs.Parse(args)

	if cmd == "version" {
		brand.Banner(os.Stdout, "tunnellb-server "+server.Version+" ("+runtime.GOOS+"/"+runtime.GOARCH+")")
		return
	}
	cfg, err := loadCfg(*cfgPath)
	if err != nil {
		fatal(err)
	}
	log := newLogger(cfg.LogLevel, cfg.LogFormat)

	switch cmd {
	case "run":
		s, err := server.New(cfg, log)
		if err != nil {
			fatal(err)
		}
		defer s.Close()
		if n, _ := s.Store().CountUsers(); n == 0 {
			log.Warn("no management users exist; run `tunnellb-server init` to create the first admin")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		go func() {
			hup := make(chan os.Signal, 1)
			signal.Notify(hup, syscall.SIGHUP)
			for range hup {
				if err := s.Reload(); err != nil {
					log.Error("reload failed", "err", err)
				} else {
					log.Info("configuration reloaded")
				}
			}
		}()
		if err := s.Run(ctx); err != nil {
			fatal(err)
		}
	case "init":
		s, err := server.New(cfg, log)
		if err != nil {
			fatal(err)
		}
		defer s.Close()
		if n, _ := s.Store().CountUsers(); n > 0 {
			fmt.Println("already initialised (users exist); use `tunnellb-server passwd` to reset a password")
		} else {
			h, err := bcrypt.GenerateFromPassword([]byte(server.DefaultAdminPassword), 12)
			if err != nil {
				fatal(err)
			}
			if err := s.Store().CreateUser(&store.User{Username: *user, PwHash: string(h), Role: "admin", MustChange: true}); err != nil {
				fatal(err)
			}
			fmt.Printf("created admin user %q with the default password %q\n", *user, server.DefaultAdminPassword)
			fmt.Println("It must be changed at the first login (GUI or `tunnellb login`).")
		}
		fmt.Println("data dir:", cfg.DataDir)
		fmt.Println("CA pin:  ", s.CA().Pin())
	case "passwd":
		s, err := server.New(cfg, log)
		if err != nil {
			fatal(err)
		}
		defer s.Close()
		detail := "password set"
		if *toDefault {
			// Back to the default password; it must be changed at the next sign-in.
			h, err := bcrypt.GenerateFromPassword([]byte(server.DefaultAdminPassword), 12)
			if err != nil {
				fatal(err)
			}
			u, err := s.Store().GetUser(*user)
			if err == store.ErrNotFound {
				err = s.Store().CreateUser(&store.User{Username: *user, PwHash: string(h), Role: "admin", MustChange: true})
			} else if err == nil {
				u.PwHash, u.MustChange, u.Disabled = string(h), true, false
				err = s.Store().UpdateUser(u)
			}
			if err != nil {
				fatal(err)
			}
			detail = "reset to the default password"
			fmt.Printf("%q reset to the default password %q; it must be changed at the next sign-in.\n", *user, server.DefaultAdminPassword)
			fmt.Println("Restart the server (systemctl restart tunnellb-server) to clear any sign-in lockout.")
		} else {
			pw := os.Getenv("TUNNELLB_PASSWORD")
			if pw == "" {
				pw = randomPassword()
				defer fmt.Printf("new password for %q: %s\n", *user, pw)
			}
			if err := setPassword(s.Store(), *user, pw, "admin"); err != nil {
				fatal(err)
			}
		}
		// Record it in the audit trail (log store when configured).
		ev := logdb.AuditRow{TS: logdb.TS(time.Now()), Node: cfg.Node, Actor: "local-root", Action: "user.password_reset",
			ObjectType: "user", ObjectID: *user, Result: "ok", Detail: detail}
		if ls, err := logdb.Open(context.Background(), cfg.LogDB, cfg.DataDir, log); err == nil && ls != nil {
			ls.Insert(logdb.TAudit, ev)
			ls.Close()
		} else {
			s.Store().Audit(store.AuditEvent{Actor: ev.Actor, Action: ev.Action, ObjectType: ev.ObjectType, ObjectID: ev.ObjectID, Detail: detail})
		}
	case "backup":
		s, err := server.New(cfg, log)
		if err != nil {
			fatal(err)
		}
		defer s.Close()
		p := *out
		if p == "" {
			p, err = s.BackupTo()
		} else {
			err = s.Store().Backup(p)
		}
		if err != nil {
			fatal(err)
		}
		fmt.Println(p)
	case "ca-pin":
		s, err := server.New(cfg, log)
		if err != nil {
			fatal(err)
		}
		defer s.Close()
		fmt.Println(s.CA().Pin())
	default:
		brand.Banner(os.Stderr, "tunnellb-server "+server.Version)
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func loadCfg(path string) (*server.Config, error) {
	if _, err := os.Stat(path); err != nil && os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "note: %s not found, using defaults\n", path)
		return server.LoadConfig("")
	}
	return server.LoadConfig(path)
}

func setPassword(st *store.Store, user, pw, role string) error {
	h, err := server.HashPassword(pw)
	if err != nil {
		return err
	}
	u, err := st.GetUser(user)
	if err == store.ErrNotFound {
		return st.CreateUser(&store.User{Username: user, PwHash: h, Role: role})
	}
	if err != nil {
		return err
	}
	// Set by root on this machine: deliberate, no forced change at sign-in.
	u.PwHash, u.Disabled, u.MustChange = h, false, false
	return st.UpdateUser(u)
}

func randomPassword() string {
	b := make([]byte, 15)
	rand.Read(b)
	return strings.NewReplacer("+", "x", "/", "y").Replace(base64.StdEncoding.EncodeToString(b))
}

func newLogger(level, format string) *slog.Logger {
	var l slog.Level
	l.UnmarshalText([]byte(level))
	opts := &slog.HandlerOptions{Level: l}
	if format == "text" {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
