// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
)

// The log data store (where transactions, the audit trail and health go)
// can be chosen in the GUI: ClickHouse or CSV files. The choice is saved in
// the database and overrides log_db in server.yaml, like the listeners.

const metaLogDB = "logdb_override"

// LogStoreSettings is what the GUI edits. Password is write-only.
type LogStoreSettings struct {
	Mode             string `json:"mode"` // clickhouse | csv
	URL              string `json:"url"`
	Database         string `json:"database"`
	User             string `json:"user"`
	Password         string `json:"password,omitempty"`
	PasswordSet      bool   `json:"password_set"`
	PasswordFile     string `json:"password_file"`
	Dir              string `json:"dir"`
	TransactionsDays int    `json:"transactions_days"`
	AuditDays        int    `json:"audit_days"`
	HealthDays       int    `json:"health_days"`
}

func settingsFromConfig(c logdb.Config, dataDir string) LogStoreSettings {
	c.Defaults()
	st := LogStoreSettings{Mode: c.EffectiveMode(), URL: c.URL, Database: c.Database, User: c.User,
		PasswordSet: c.Password != "", PasswordFile: c.PasswordFile, Dir: c.Dir,
		TransactionsDays: c.TransactionsDays, AuditDays: c.AuditDays, HealthDays: c.HealthDays}
	if st.Dir == "" {
		st.Dir = filepath.Join(dataDir, "logs")
	}
	return st
}

// toConfig merges the settings into a copy of base (keeps queue size etc.).
func (v LogStoreSettings) toConfig(base logdb.Config) logdb.Config {
	c := base
	c.Mode, c.URL, c.Database, c.User = v.Mode, v.URL, v.Database, v.User
	c.Password, c.PasswordFile, c.Dir = v.Password, v.PasswordFile, v.Dir
	c.TransactionsDays, c.AuditDays, c.HealthDays = v.TransactionsDays, v.AuditDays, v.HealthDays
	if c.Mode == logdb.ModeCSV {
		c.URL = ""
	}
	return c
}

func (v *LogStoreSettings) validate() error {
	v.URL, v.Dir = strings.TrimSpace(v.URL), strings.TrimSpace(v.Dir)
	switch v.Mode {
	case logdb.ModeClickHouse:
		if !strings.HasPrefix(v.URL, "http://") && !strings.HasPrefix(v.URL, "https://") {
			return fmt.Errorf("ClickHouse URL must be http(s)://host:port, e.g. http://127.0.0.1:8123")
		}
	case logdb.ModeCSV:
		if v.Dir == "" || !filepath.IsAbs(v.Dir) {
			return fmt.Errorf("the CSV folder must be an absolute path")
		}
	default:
		return fmt.Errorf("mode must be clickhouse or csv")
	}
	for _, d := range []struct {
		name string
		n    int
	}{{"transactions", v.TransactionsDays}, {"audit", v.AuditDays}, {"health", v.HealthDays}} {
		if d.n < 1 || d.n > 3650 {
			return fmt.Errorf("%s retention must be 1..3650 days", d.name)
		}
	}
	return nil
}

// applySavedLogDB overrides log_db with the GUI's saved choice (start-up).
func (s *Server) applySavedLogDB() {
	s.fileLogDB = s.cfg.LogDB
	raw, err := s.st.GetMeta(metaLogDB)
	if err != nil || raw == "" {
		return
	}
	var v LogStoreSettings
	if json.Unmarshal([]byte(raw), &v) != nil || v.validate() != nil {
		s.log.Warn("ignoring invalid saved log store settings")
		return
	}
	s.cfg.LogDB = v.toConfig(s.cfg.LogDB)
	s.log.Info("log store settings from the GUI override server.yaml", "mode", v.Mode)
}

// openStore opens (and for ClickHouse, connects to and prepares) a store.
func (s *Server) openStore(ctx context.Context, c logdb.Config) (logdb.Store, error) {
	octx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	st, err := logdb.Open(octx, c, s.cfg.DataDir, s.log)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("log store is off")
	}
	return st, nil
}

// switchLogStore makes st the live store; the old one is flushed and closed
// after a short grace period (writers may still hold it).
func (s *Server) switchLogStore(st logdb.Store, c logdb.Config) {
	old := s.ldbv.Swap(&ldbHolder{s: st})
	s.lisMu.Lock()
	s.cfg.LogDB = c
	s.lisMu.Unlock()
	if old != nil && old.s != nil {
		go func() { time.Sleep(3 * time.Second); old.s.Close() }()
	}
}

func (s *Server) currentLogSettings() LogStoreSettings {
	s.lisMu.RLock()
	c := s.cfg.LogDB
	s.lisMu.RUnlock()
	return settingsFromConfig(c, s.cfg.DataDir)
}

func (s *Server) apiGetLogStore(w http.ResponseWriter, r *http.Request) (any, error) {
	out := map[string]any{"settings": s.currentLogSettings(), "file": settingsFromConfig(s.fileLogDB, s.cfg.DataDir)}
	_, err := s.st.GetMeta(metaLogDB)
	out["overridden"] = err == nil
	if l := s.logStore(); l != nil {
		out["status"] = l.Status()
	}
	return out, nil
}

// readLogSettings decodes the request; an empty password keeps the saved one.
func (s *Server) readLogSettings(r *http.Request) (LogStoreSettings, logdb.Config, error) {
	var v LogStoreSettings
	if err := decode(r, &v); err != nil {
		return v, logdb.Config{}, err
	}
	if err := v.validate(); err != nil {
		return v, logdb.Config{}, badRequest("%v", err)
	}
	s.lisMu.RLock()
	cur := s.cfg.LogDB
	s.lisMu.RUnlock()
	if v.Password == "" && v.Mode == logdb.ModeClickHouse {
		v.Password = cur.Password
	}
	return v, v.toConfig(cur), nil
}

// apiTestLogStore opens the chosen store and closes it again.
func (s *Server) apiTestLogStore(w http.ResponseWriter, r *http.Request) (any, error) {
	_, c, err := s.readLogSettings(r)
	if err != nil {
		return nil, err
	}
	st, err := s.openStore(r.Context(), c)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}, nil
	}
	status := st.Status()
	st.Close()
	return map[string]any{"ok": true, "status": status}, nil
}

// apiPutLogStore tests, saves and switches to the chosen store. When the new
// store cannot be opened nothing changes.
func (s *Server) apiPutLogStore(w http.ResponseWriter, r *http.Request) (any, error) {
	v, c, err := s.readLogSettings(r)
	if err != nil {
		return nil, err
	}
	st, err := s.openStore(r.Context(), c)
	if err != nil {
		return nil, badRequest("cannot use this log store: %v (the current one stays)", err)
	}
	v.PasswordSet = false
	b, _ := json.Marshal(v)
	if err := s.st.SetMeta(metaLogDB, string(b)); err != nil {
		st.Close()
		return nil, err
	}
	s.switchLogStore(st, c)
	detail := "mode=" + v.Mode
	if v.Mode == logdb.ModeClickHouse {
		detail += " url=" + v.URL + " database=" + v.Database + " user=" + v.User
	} else {
		detail += " dir=" + v.Dir
	}
	s.auditReq(r, "settings.log_store", "system", "", detail)
	s.log.Info("log store switched from the GUI", "mode", v.Mode)
	return s.apiGetLogStore(w, r)
}

// apiResetLogStore goes back to log_db from server.yaml.
func (s *Server) apiResetLogStore(w http.ResponseWriter, r *http.Request) (any, error) {
	st, err := s.openStore(r.Context(), s.fileLogDB)
	if err != nil {
		return nil, badRequest("cannot use the server.yaml log store: %v (the current one stays)", err)
	}
	if err := s.st.DeleteMeta(metaLogDB); err != nil {
		st.Close()
		return nil, err
	}
	s.switchLogStore(st, s.fileLogDB)
	s.auditReq(r, "settings.log_store_reset", "system", "", "back to server.yaml")
	return s.apiGetLogStore(w, r)
}
