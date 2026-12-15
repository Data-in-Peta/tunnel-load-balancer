// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"
	"unicode"

	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/webguard"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/cryptoinfo"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/pki"
	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/lb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// Roles, lowest to highest.
var roleRank = map[string]int{"viewer": 1, "operator": 2, "admin": 3}

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool { _, ok := roleRank[r]; return ok }

type apiCtxKey int

const userKey apiCtxKey = 1

type apiError struct {
	code int
	msg  string
}

func (e *apiError) Error() string { return e.msg }

func badRequest(f string, a ...any) error { return &apiError{400, fmt.Sprintf(f, a...)} }
func notFoundErr(what string) error       { return &apiError{404, what + " not found"} }
func conflict(f string, a ...any) error   { return &apiError{409, fmt.Sprintf(f, a...)} }

type handlerFunc func(w http.ResponseWriter, r *http.Request) (any, error)

func (s *Server) serveAPI(ctx context.Context) error {
	mux := http.NewServeMux()
	h := func(pattern, role string, fn handlerFunc) { mux.Handle(pattern, s.apiHandler(role, fn)) }

	mux.Handle("POST /tlb_api/v1/auth/login", s.apiHandler("", s.apiLogin))
	h("POST /tlb_api/v1/auth/logout", "viewer", s.apiLogout)
	h("GET /tlb_api/v1/auth/me", "viewer", func(w http.ResponseWriter, r *http.Request) (any, error) { return userOf(r), nil })
	h("POST /tlb_api/v1/auth/password", "viewer", s.apiChangePassword)

	h("GET /tlb_api/v1/status", "viewer", s.apiStatus)
	h("GET /tlb_api/v1/stats/history", "viewer", s.apiHistory)
	h("GET /tlb_api/v1/health/history", "viewer", s.apiHealthHistory)
	h("GET /tlb_api/v1/health/instances", "viewer", s.apiInstanceEvents)
	h("GET /tlb_api/v1/transactions", "operator", s.apiTransactions)
	h("GET /tlb_api/v1/transactions/summary", "viewer", s.apiTxSummary)
	h("GET /tlb_api/v1/dashboard", "viewer", s.apiDashboard)
	h("GET /tlb_api/v1/system", "viewer", s.apiSystem)
	h("POST /tlb_api/v1/system/backup", "admin", s.apiBackup)
	h("POST /tlb_api/v1/reload", "operator", s.apiReload)
	h("GET /tlb_api/v1/settings/listeners", "admin", s.apiGetListeners)
	h("PUT /tlb_api/v1/settings/listeners", "admin", s.apiPutListeners)
	h("POST /tlb_api/v1/settings/listeners/reset", "admin", s.apiResetListeners)
	h("POST /tlb_api/v1/system/restart/{component}", "admin", s.apiRestart)
	h("GET /tlb_api/v1/settings/logstore", "admin", s.apiGetLogStore)
	h("PUT /tlb_api/v1/settings/logstore", "admin", s.apiPutLogStore)
	h("POST /tlb_api/v1/settings/logstore/test", "admin", s.apiTestLogStore)
	h("POST /tlb_api/v1/settings/logstore/reset", "admin", s.apiResetLogStore)
	h("GET /tlb_api/v1/settings/lb", "admin", s.apiGetLBSettings)
	h("PUT /tlb_api/v1/settings/lb", "admin", s.apiPutLBSettings)
	h("POST /tlb_api/v1/settings/lb/apply", "admin", s.apiApplyLBAlgorithm)
	h("GET /tlb_api/v1/settings/fastpath", "admin", s.apiGetFastpath)
	h("PUT /tlb_api/v1/settings/fastpath", "admin", s.apiPutFastpath)

	h("GET /tlb_api/v1/clients", "viewer", s.apiListClients)
	h("POST /tlb_api/v1/clients", "admin", s.apiCreateClient)
	h("GET /tlb_api/v1/clients/{id}", "viewer", s.apiGetClient)
	h("PATCH /tlb_api/v1/clients/{id}", "admin", s.apiPatchClient)
	h("DELETE /tlb_api/v1/clients/{id}", "admin", s.apiDeleteClient)
	h("POST /tlb_api/v1/clients/{id}/drain", "operator", s.apiClientAction("drain"))
	h("POST /tlb_api/v1/clients/{id}/undrain", "operator", s.apiClientAction("undrain"))
	h("POST /tlb_api/v1/clients/{id}/disable", "admin", s.apiClientAction("disable"))
	h("POST /tlb_api/v1/clients/{id}/enable", "admin", s.apiClientAction("enable"))
	h("POST /tlb_api/v1/clients/{id}/revoke", "admin", s.apiClientAction("revoke"))

	h("GET /tlb_api/v1/enrollments", "operator", s.apiListEnrollments)
	h("POST /tlb_api/v1/enrollments", "operator", s.apiCreateEnrollment)
	h("DELETE /tlb_api/v1/enrollments/{id}", "operator", s.apiDeleteEnrollment)
	h("GET /tlb_api/v1/join-requests", "viewer", s.apiListJoins)
	h("POST /tlb_api/v1/join-requests/{id}/approve", "admin", s.apiApproveJoin)
	h("POST /tlb_api/v1/join-requests/{id}/reject", "admin", s.apiRejectJoin)
	h("DELETE /tlb_api/v1/join-requests/{id}", "admin", s.apiDeleteJoin)

	h("GET /tlb_api/v1/services", "viewer", s.apiListServices)
	h("POST /tlb_api/v1/services", "admin", s.apiCreateService)
	h("GET /tlb_api/v1/services/{id}", "viewer", s.apiGetService)
	h("PATCH /tlb_api/v1/services/{id}", "admin", s.apiPatchService)
	h("DELETE /tlb_api/v1/services/{id}", "admin", s.apiDeleteService)
	h("GET /tlb_api/v1/services/{id}/grants", "viewer", s.apiListGrants)
	h("PUT /tlb_api/v1/services/{id}/grants/{client}", "admin", s.apiPutGrant)
	h("DELETE /tlb_api/v1/services/{id}/grants/{client}", "admin", s.apiDeleteGrant)
	h("POST /tlb_api/v1/services/{id}/grants/{client}/token", "admin", s.apiRotateToken)
	h("GET /tlb_api/v1/services/{id}/grants/{client}/token", "admin", s.apiGetToken)
	h("POST /tlb_api/v1/services/{id}/grants/{client}/drain", "operator", s.apiGrantDrain(true))
	h("POST /tlb_api/v1/services/{id}/grants/{client}/undrain", "operator", s.apiGrantDrain(false))

	h("GET /tlb_api/v1/instances", "viewer", s.apiInstances)
	h("GET /tlb_api/v1/tunnels", "viewer", s.apiTunnels)

	h("GET /tlb_api/v1/routes", "viewer", s.apiListRoutes)
	h("POST /tlb_api/v1/routes", "admin", s.apiCreateRoute)
	h("GET /tlb_api/v1/routes/{id}", "viewer", s.apiGetRoute)
	h("PATCH /tlb_api/v1/routes/{id}", "admin", s.apiPatchRoute)
	h("DELETE /tlb_api/v1/routes/{id}", "admin", s.apiDeleteRoute)

	h("GET /tlb_api/v1/protocols", "viewer", func(w http.ResponseWriter, r *http.Request) (any, error) { return proto.Protocols, nil })
	h("PUT /tlb_api/v1/services/{id}/ssh", "admin", s.apiPutServiceSSH)
	h("GET /tlb_api/v1/requests", "viewer", s.apiListRequests)
	h("POST /tlb_api/v1/requests/{id}/approve", "admin", s.apiApproveRequest)
	h("POST /tlb_api/v1/requests/{id}/reject", "admin", s.apiRejectRequest)
	h("DELETE /tlb_api/v1/requests/{id}", "admin", s.apiDeleteRequest)

	h("GET /tlb_api/v1/users", "admin", s.apiListUsers)
	h("POST /tlb_api/v1/users", "admin", s.apiCreateUser)
	h("PATCH /tlb_api/v1/users/{id}", "admin", s.apiPatchUser)
	h("DELETE /tlb_api/v1/users/{id}", "admin", s.apiDeleteUser)

	h("GET /tlb_api/v1/ip-rules", "viewer", s.apiListIPRules)
	h("POST /tlb_api/v1/ip-rules", "admin", s.apiCreateIPRule)
	h("DELETE /tlb_api/v1/ip-rules/{id}", "admin", s.apiDeleteIPRule)

	h("GET /tlb_api/v1/audit", "operator", s.apiAudit)
	h("GET /tlb_api/v1/audit/summary", "operator", s.apiAuditSummary)
	mux.Handle("GET /metrics", s.apiHandler("viewer", func(w http.ResponseWriter, r *http.Request) (any, error) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.writeMetrics(w)
		return nil, nil
	}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.Handle("/", guiHandler())

	// Flood protection: connection caps (total and per IP) before TLS,
	// per-IP request rate limits, strict timeouts and header limits.
	srv := webguard.Server(securityHeaders(s.apiGuard.Middleware(mux)))
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{s.cert}}
	ln, err := net.Listen("tcp", s.lis().APIListen)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.ServeTLS(s.apiGuard.Listener(&apiFilterListener{Listener: ln, s: s}), "", ""); err != http.ErrServerClosed {
		return err
	}
	return nil
}

type apiFilterListener struct {
	net.Listener
	s *Server
}

func (l *apiFilterListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.s.permitted("api", c.RemoteAddr()) {
			return c, nil
		}
		c.Close()
	}
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// apiHandler authenticates (bearer token), checks the role, decodes errors
// into JSON and audits writes. The API uses bearer tokens only (no cookies),
// so cross-site request forgery does not apply.
func (s *Server) apiHandler(minRole string, fn handlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if minRole != "" {
			tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			viaCookie := false
			if !ok || tok == "" {
				// Browser session: HttpOnly cookie plus a CSRF header on changes.
				if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
					tok, viaCookie = c.Value, true
				} else {
					writeJSON(w, 401, map[string]string{"error": "authentication required"})
					return
				}
			}
			if viaCookie && r.Method != http.MethodGet && r.Method != http.MethodHead &&
				subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(csrfFor(tok))) != 1 {
				writeJSON(w, 403, map[string]string{"error": "missing or invalid CSRF token"})
				return
			}
			u, t, err := s.st.ResolveToken(tok)
			if err != nil {
				writeJSON(w, 401, map[string]string{"error": "invalid or expired token"})
				return
			}
			// GUI sessions end after GUIIdleTimeout without any request (a
			// closed or sleeping tab); the GUI itself signs out an open tab
			// left without user activity for as long.
			if viaCookie && time.Since(time.Unix(max(t.LastUsed, t.CreatedAt), 0)) > GUIIdleTimeout {
				s.st.DeleteToken(t.ID)
				writeJSON(w, 401, map[string]string{"error": "session ended after 60 minutes without activity"})
				return
			}
			if roleRank[u.Role] < roleRank[minRole] {
				s.audit(u.Username, "api.denied", "", r.Method+" "+r.URL.Path, clientIP(r), "denied", "role "+u.Role)
				writeJSON(w, 403, map[string]string{"error": "requires role " + minRole})
				return
			}
			au := &authUser{User: u, TokenID: t.ID}
			if viaCookie {
				au.CSRF = csrfFor(tok)
				au.ExpiresAt = t.ExpiresAt
			}
			if u.MustChange && !mustChangeAllowed[r.URL.Path] {
				writeJSON(w, 403, map[string]any{"error": "change your password first", "must_change": true})
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), userKey, au))
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		v, err := fn(w, r)
		if err != nil {
			var ae *apiError
			code := 500
			msg := "internal error"
			switch {
			case errors.As(err, &ae):
				code, msg = ae.code, ae.msg
			case errors.Is(err, store.ErrNotFound):
				code, msg = 404, "not found"
			case store.IsUnique(err):
				code, msg = 409, "already exists"
			default:
				s.log.Error("api error", "path", r.URL.Path, "err", err)
			}
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		if v == nil {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.WriteHeader(204)
			}
			return
		}
		writeJSON(w, 200, v)
	})
}

type authUser struct {
	*store.User
	TokenID   string `json:"-"`
	CSRF      string `json:"csrf,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

const sessionCookie = "tlb_session"

// GUIIdleTimeout ends a GUI session left without activity this long.
const GUIIdleTimeout = 60 * time.Minute

// csrfFor derives the CSRF token bound to a session secret.
func csrfFor(secret string) string {
	h := sha256.Sum256([]byte("tlb-csrf:" + secret))
	return hex.EncodeToString(h[:16])
}

func userOf(r *http.Request) *authUser {
	u, _ := r.Context().Value(userKey).(*authUser)
	return u
}

func actor(r *http.Request) string {
	if u := userOf(r); u != nil {
		return u.Username
	}
	return "anonymous"
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	// Empty lists are [] (not null) for API clients.
	if rv := reflect.ValueOf(v); rv.Kind() == reflect.Slice && rv.IsNil() {
		v = []struct{}{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badRequest("invalid JSON: %v", err)
	}
	return nil
}

func (s *Server) auditReq(r *http.Request, action, objType, objID, detail string) {
	s.audit(actor(r), action, objType, objID, clientIP(r), "ok", detail)
}

// ---- auth -------------------------------------------------------------------------

// DefaultAdminPassword is the first admin's password on a new install; it
// must be changed at the first login.
const DefaultAdminPassword = "12345678"

// dummyHash makes a login for an unknown user cost the same bcrypt time as
// a known one, so user names cannot be probed by timing.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("tunnellb-timing-equaliser"), 12)

// mustChangeAllowed lists what a user with a default/administrator-set
// password may still do.
var mustChangeAllowed = map[string]bool{
	"/tlb_api/v1/auth/me": true, "/tlb_api/v1/auth/password": true, "/tlb_api/v1/auth/logout": true,
}

func (s *Server) apiLogin(w http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Name     string `json:"token_name"`
		TTL      string `json:"ttl"`
		Cookie   bool   `json:"cookie"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	ip := clientIP(r)
	if len(req.Username) > 64 || len(req.Password) > 256 {
		return nil, &apiError{401, "invalid username or password"}
	}
	if blocked, wait := s.logins.Blocked(ip, req.Username); blocked {
		s.audit(req.Username, "auth.login", "user", req.Username, ip, "denied", "locked out after repeated failures")
		w.Header().Set("Retry-After", webguard.RetryAfter(wait))
		return nil, &apiError{429, fmt.Sprintf("too many failed logins; try again in %s", wait.Round(time.Second))}
	}
	u, err := s.st.GetUser(req.Username)
	hash := dummyHash
	if err == nil {
		hash = []byte(u.PwHash)
	}
	pwOK := bcrypt.CompareHashAndPassword(hash, []byte(req.Password)) == nil
	if err != nil || u.Disabled || !pwOK {
		s.logins.Failed(ip, req.Username)
		s.met.authFailures.Add(1)
		s.audit(req.Username, "auth.login", "user", req.Username, ip, "denied", "bad credentials")
		return nil, &apiError{401, "invalid username or password"}
	}
	s.logins.Succeeded(req.Username)
	ttl := s.cfg.API.SessionTTL
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 || d > 90*24*time.Hour {
			return nil, badRequest("ttl must be a duration up to 2160h")
		}
		ttl = d
	}
	t, secret, err := s.st.CreateToken(u.ID, req.Name, ttl)
	if err != nil {
		return nil, err
	}
	s.audit(u.Username, "auth.login", "user", u.ID, ip, "ok", "token "+t.ID)
	if req.Cookie {
		// GUI: the secret goes only into an HttpOnly cookie.
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: secret, Path: "/", Expires: time.Unix(t.ExpiresAt, 0),
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		return map[string]any{"csrf": csrfFor(secret), "expires_at": t.ExpiresAt, "username": u.Username, "role": u.Role,
			"id": u.ID, "must_change": u.MustChange}, nil
	}
	return map[string]any{"token": secret, "expires_at": t.ExpiresAt, "username": u.Username, "role": u.Role,
		"must_change": u.MustChange}, nil
}

func (s *Server) apiLogout(w http.ResponseWriter, r *http.Request) (any, error) {
	u := userOf(r)
	s.st.DeleteToken(u.TokenID)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode})
	s.auditReq(r, "auth.logout", "user", u.ID, "")
	return nil, nil
}

// HashPassword bcrypts a chosen password after the strength checks.
func HashPassword(pw string) (string, error) {
	if len(pw) < 10 || len(pw) > 256 {
		return "", badRequest("password must be 10 to 256 characters")
	}
	if pw == DefaultAdminPassword {
		return "", badRequest("choose a password other than the default")
	}
	classes := 0
	for _, f := range []func(rune) bool{unicode.IsLower, unicode.IsUpper, unicode.IsDigit, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }} {
		if strings.IndexFunc(pw, f) >= 0 {
			classes++
		}
	}
	if classes < 3 {
		return "", badRequest("password needs at least three of: lower case, upper case, digits, symbols")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(h), err
}

func (s *Server) apiChangePassword(w http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	u := userOf(r)
	full, err := s.st.GetUser(u.ID)
	if err != nil {
		return nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(full.PwHash), []byte(req.Current)) != nil {
		s.logins.Failed(clientIP(r), full.Username)
		return nil, &apiError{403, "current password is wrong"}
	}
	if req.New == req.Current {
		return nil, badRequest("the new password must differ from the current one")
	}
	h, err := HashPassword(req.New)
	if err != nil {
		return nil, err
	}
	full.PwHash, full.MustChange = h, false
	if err := s.st.UpdateUser(full); err != nil {
		return nil, err
	}
	s.auditReq(r, "user.password", "user", u.ID, "")
	return nil, nil
}

// ---- status / system ----------------------------------------------------------------

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) (any, error) {
	clients, err := s.st.ListClients()
	if err != nil {
		return nil, err
	}
	healthy, unhealthy := 0, 0
	svcs := s.reg.serviceList()
	for _, sv := range svcs {
		for _, in := range sv.list() {
			if in.isHealthy() {
				healthy++
			} else {
				unhealthy++
			}
		}
	}
	return map[string]any{
		"version":             Version,
		"uptime_s":            int64(time.Since(s.start).Seconds()),
		"ca_pin":              s.ca.Pin(),
		"tunnel_listen":       s.lis().TunnelListen,
		"quic":                !s.cfg.Tunnel.DisableQUIC,
		"plain_listen":        s.lis().PlainListen,
		"public_names":        s.cfg.PublicNames,
		"public_host":         s.publicHost(),
		"clients_total":       len(clients),
		"tunnels":             len(s.reg.sessionList()),
		"services":            len(svcs),
		"instances_healthy":   healthy,
		"instances_unhealthy": unhealthy,
		"bytes_in":            s.met.bytesIn.Load(),
		"bytes_out":           s.met.bytesOut.Load(),
		"auth_failures":       s.met.authFailures.Load(),
	}, nil
}

func (s *Server) apiSystem(w http.ResponseWriter, r *http.Request) (any, error) {
	out := map[string]any{"goroutines": 0}
	var buf strings.Builder
	s.writeMetrics(&buf)
	for _, line := range strings.Split(buf.String(), "\n") {
		for _, k := range []string{"tunnellb_go_goroutines", "tunnellb_go_heap_bytes", "tunnellb_open_fds", "tunnellb_uptime_seconds"} {
			if v, ok := strings.CutPrefix(line, k+" "); ok {
				n, _ := strconv.ParseFloat(v, 64)
				out[strings.TrimPrefix(k, "tunnellb_")] = n
			}
		}
	}
	if fi, err := os.Stat(s.cfg.DBPath()); err == nil {
		out["db_bytes"] = fi.Size()
	}
	if v, err := s.st.GetMeta("last_backup"); err == nil {
		out["last_backup"] = v
	}
	out["data_dir"] = s.cfg.DataDir
	out["node"] = s.cfg.Node
	out["crypto"] = cryptoinfo.Detect()
	if ls := s.logStore(); ls != nil {
		out["logdb"] = ls.Status()
	}
	if la, err := os.ReadFile("/proc/loadavg"); err == nil {
		out["loadavg"] = strings.TrimSpace(string(la))
	}
	return out, nil
}

// BackupTo writes a database backup into data_dir/backups and records it.
func (s *Server) BackupTo() (string, error) {
	dir := filepath.Join(s.cfg.DataDir, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(dir, "tunnellb-"+time.Now().UTC().Format("20060102T150405Z")+".db")
	if err := s.st.Backup(p); err != nil {
		return "", err
	}
	s.st.SetMeta("last_backup", p)
	return p, nil
}

func (s *Server) apiBackup(w http.ResponseWriter, r *http.Request) (any, error) {
	p, err := s.BackupTo()
	if err != nil {
		return nil, err
	}
	s.auditReq(r, "system.backup", "system", "", p)
	return map[string]string{"path": p}, nil
}

func (s *Server) apiReload(w http.ResponseWriter, r *http.Request) (any, error) {
	if err := s.Reload(); err != nil {
		return nil, err
	}
	s.auditReq(r, "system.reload", "system", "", "")
	return map[string]string{"status": "reloaded"}, nil
}

// ---- clients -----------------------------------------------------------------------

type tunnelView struct {
	SessionID   string  `json:"session_id"`
	ClientID    string  `json:"client_id"`
	ClientName  string  `json:"client_name"`
	Transport   string  `json:"transport"`
	DataMode    string  `json:"data_mode"`
	DataReady   bool    `json:"data_ready"`
	PlainReady  bool    `json:"plain_ready"`
	Peer        string  `json:"peer"`
	ConnectedAt int64   `json:"connected_at"`
	LastSeen    int64   `json:"last_heartbeat"`
	RTTMS       float64 `json:"rtt_ms"`
	Streams     int64   `json:"streams"`
	BytesIn     int64   `json:"bytes_in"`
	BytesOut    int64   `json:"bytes_out"`
	Draining    bool    `json:"draining"`
	Agent       string  `json:"agent_version"`
	Hostname    string  `json:"hostname"`
	OS          string  `json:"os"`
	Arch        string  `json:"arch"`
	Cipher      string  `json:"cipher,omitempty"`
	Offload     string  `json:"offload,omitempty"` // how this server accelerates that cipher
	KeyExchange string  `json:"key_exchange,omitempty"`
}

func viewSession(se *session) *tunnelView {
	return &tunnelView{SessionID: se.id, ClientID: se.clientID, ClientName: se.clientName, Transport: se.transport,
		DataMode: se.mode, DataReady: se.mode != proto.ModeNone || se.plainSession() != nil,
		PlainReady: se.plainSession() != nil, Peer: se.peer, ConnectedAt: se.connectedAt.Unix(),
		LastSeen: se.lastSeen.Load() / 1e9, RTTMS: float64(se.rttNanos.Load()) / 1e6, Streams: se.streams.Load(),
		BytesIn: se.bytesIn.Load(), BytesOut: se.bytesOut.Load(), Draining: se.draining.Load(),
		Agent: se.hello.AgentVersion, Hostname: se.hello.Hostname, OS: se.hello.OS, Arch: se.hello.Arch, Cipher: se.cipher,
		Offload: cryptoinfo.TunnelOffload(se.cipher), KeyExchange: se.kex}
}

type clientView struct {
	*store.Client
	Online bool        `json:"online"`
	Tunnel *tunnelView `json:"tunnel,omitempty"`
}

func (s *Server) clientView(c *store.Client) *clientView {
	v := &clientView{Client: c}
	s.reg.mu.RLock()
	se := s.reg.sessions[c.ID]
	s.reg.mu.RUnlock()
	if se != nil && se.alive() {
		v.Online, v.Tunnel = true, viewSession(se)
	}
	return v
}

func (s *Server) apiListClients(w http.ResponseWriter, r *http.Request) (any, error) {
	cs, err := s.st.ListClients()
	if err != nil {
		return nil, err
	}
	out := make([]*clientView, 0, len(cs))
	for _, c := range cs {
		out = append(out, s.clientView(c))
	}
	return out, nil
}

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)

func validModes(ms []string) error {
	for _, m := range ms {
		if m != proto.ModeEncrypt && m != proto.ModeIntegrity && m != proto.ModeNone {
			return badRequest("unknown data mode %q (encrypt, integrity, none)", m)
		}
	}
	return nil
}

func (s *Server) apiCreateClient(w http.ResponseWriter, r *http.Request) (any, error) {
	var c store.Client
	var req struct {
		Name         string            `json:"name"`
		Platform     string            `json:"platform"`
		Tags         map[string]string `json:"tags"`
		AllowedModes []string          `json:"allowed_modes"`
		BandwidthBps int64             `json:"bandwidth_bps"`
		MaxStreams   int               `json:"max_streams"`
		AutoPorts    string            `json:"auto_ports"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	req.AutoPorts = strings.ReplaceAll(req.AutoPorts, " ", "")
	if _, err := parsePortSet(req.AutoPorts); err != nil {
		return nil, badRequest("auto_ports: %v", err)
	}
	if !nameRe.MatchString(req.Name) {
		return nil, badRequest("name must match %s", nameRe)
	}
	if err := validModes(req.AllowedModes); err != nil {
		return nil, err
	}
	c = store.Client{Name: req.Name, Platform: req.Platform, Tags: req.Tags, AllowedModes: req.AllowedModes,
		BandwidthBps: req.BandwidthBps, MaxStreams: req.MaxStreams}
	if err := s.st.CreateClient(&c); err != nil {
		return nil, err
	}
	if req.AutoPorts != "" {
		c.AutoPorts = req.AutoPorts
		if err := s.st.UpdateClientPolicy(&c); err != nil {
			return nil, err
		}
	}
	s.auditReq(r, "client.create", "client", c.ID, c.Name)
	return s.clientView(&c), nil
}

func (s *Server) apiGetClient(w http.ResponseWriter, r *http.Request) (any, error) {
	c, err := s.st.GetClient(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("client")
	}
	grants, _ := s.st.ListGrants("", c.ID)
	return map[string]any{"client": s.clientView(c), "grants": grants}, nil
}

func (s *Server) apiPatchClient(w http.ResponseWriter, r *http.Request) (any, error) {
	c, err := s.st.GetClient(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("client")
	}
	var p struct {
		Name         *string           `json:"name"`
		Platform     *string           `json:"platform"`
		Tags         map[string]string `json:"tags"`
		AllowedModes []string          `json:"allowed_modes"`
		BandwidthBps *int64            `json:"bandwidth_bps"`
		MaxStreams   *int              `json:"max_streams"`
		AutoPorts    *string           `json:"auto_ports"`
	}
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	if p.Name != nil {
		if !nameRe.MatchString(*p.Name) {
			return nil, badRequest("invalid name")
		}
		c.Name = *p.Name
	}
	if p.Platform != nil {
		c.Platform = *p.Platform
	}
	if p.Tags != nil {
		c.Tags = p.Tags
	}
	if p.AllowedModes != nil {
		if err := validModes(p.AllowedModes); err != nil {
			return nil, err
		}
		c.AllowedModes = p.AllowedModes
	}
	if p.BandwidthBps != nil {
		c.BandwidthBps = *p.BandwidthBps
	}
	if p.MaxStreams != nil {
		c.MaxStreams = *p.MaxStreams
	}
	if p.AutoPorts != nil {
		v := strings.ReplaceAll(*p.AutoPorts, " ", "")
		if _, err := parsePortSet(v); err != nil {
			return nil, badRequest("auto_ports: %v", err)
		}
		c.AutoPorts = v
	}
	if err := s.st.UpdateClientPolicy(c); err != nil {
		return nil, err
	}
	s.auditReq(r, "client.update", "client", c.ID, c.Name)
	return s.clientView(c), s.Reload()
}

func (s *Server) apiDeleteClient(w http.ResponseWriter, r *http.Request) (any, error) {
	c, err := s.st.GetClient(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("client")
	}
	if err := s.st.DeleteClient(c.ID); err != nil {
		return nil, err
	}
	s.auditReq(r, "client.delete", "client", c.ID, c.Name)
	return nil, s.Reload()
}

func (s *Server) apiClientAction(action string) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) (any, error) {
		c, err := s.st.GetClient(r.PathValue("id"))
		if err != nil {
			return nil, notFoundErr("client")
		}
		switch action {
		case "drain", "undrain":
			c.Draining = action == "drain"
			err = s.st.UpdateClientPolicy(c)
		case "disable":
			err = s.st.SetClientStatus(c.ID, "disabled")
		case "enable":
			st := "active"
			if c.CertSerial == "" {
				st = "pending"
			}
			if c.Status == "revoked" {
				return nil, conflict("a revoked client must be re-enrolled with a new token")
			}
			err = s.st.SetClientStatus(c.ID, st)
		case "revoke":
			if err = s.st.RevokeSerials(c); err == nil {
				err = s.st.SetClientStatus(c.ID, "revoked")
			}
		}
		if err != nil {
			return nil, err
		}
		s.auditReq(r, "client."+action, "client", c.ID, c.Name)
		if err := s.Reload(); err != nil {
			return nil, err
		}
		c, _ = s.st.GetClient(c.ID)
		return s.clientView(c), nil
	}
}

// ---- enrollments --------------------------------------------------------------------

func (s *Server) apiListEnrollments(w http.ResponseWriter, r *http.Request) (any, error) {
	return s.st.ListEnrollments()
}

func (s *Server) apiCreateEnrollment(w http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		Client  string `json:"client"`
		TTL     string `json:"ttl"`
		MaxUses int    `json:"max_uses"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c, err := s.st.GetClient(req.Client)
	if err != nil {
		return nil, notFoundErr("client")
	}
	if c.Status == "disabled" {
		return nil, conflict("client is disabled")
	}
	ttl := 15 * time.Minute
	if req.TTL != "" {
		if ttl, err = time.ParseDuration(req.TTL); err != nil || ttl <= 0 || ttl > 7*24*time.Hour {
			return nil, badRequest("ttl must be a duration up to 168h")
		}
	}
	if req.MaxUses > 1 {
		return nil, badRequest("enrollment tokens are single-use")
	}
	if c.Status == "revoked" {
		s.st.SetClientStatus(c.ID, "pending")
	}
	e, secret, err := s.st.CreateEnrollment(c.ID, actor(r), ttl, 1)
	if err != nil {
		return nil, err
	}
	s.auditReq(r, "enrollment.create", "client", c.ID, "enrollment "+e.ID+" ttl "+ttl.String())
	return map[string]any{"id": e.ID, "client": c.Name, "expires_at": e.ExpiresAt,
		"token": FormatToken(e.ID, secret, s.ca.Pin())}, nil
}

// ---- join requests (agents asking to join without a token) ----------------------------

func (s *Server) apiListJoins(w http.ResponseWriter, r *http.Request) (any, error) {
	type view struct {
		*store.JoinRequest
		ClientName string `json:"client_name,omitempty"`
		Suggested  string `json:"suggested_name"` // client name proposed for approval
		Exists     bool   `json:"exists"`         // a client with that name exists
	}
	js, err := s.st.ListJoinRequests(r.URL.Query().Get("status"))
	if err != nil {
		return nil, err
	}
	out := make([]view, 0, len(js))
	for _, j := range js {
		v := view{JoinRequest: j, Suggested: joinName(j.Hostname)}
		if c, err := s.st.GetClient(j.ClientID); err == nil && j.ClientID != "" {
			v.ClientName = c.Name
		}
		_, err := s.st.GetClient(v.Suggested)
		v.Exists = err == nil
		out = append(out, v)
	}
	return out, nil
}

var joinNameClean = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// joinName proposes a client name from the agent's host name.
func joinName(host string) string {
	n := strings.Trim(joinNameClean.ReplaceAllString(strings.ToLower(host), "-"), "-._")
	if n == "" {
		n = "agent"
	}
	if len(n) > 63 {
		n = n[:63]
	}
	return n
}

func (s *Server) apiApproveJoin(w http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		Name         string   `json:"name"`
		Replace      bool     `json:"replace"` // give an existing client of that name this new identity
		AllowedModes []string `json:"allowed_modes"`
		AutoPorts    string   `json:"auto_ports"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	j, err := s.st.GetJoinRequest(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("join request")
	}
	if j.Status != "pending" {
		return nil, conflict("request is %s already", j.Status)
	}
	if req.Name == "" {
		req.Name = joinName(j.Hostname)
	}
	if !nameRe.MatchString(req.Name) {
		return nil, badRequest("name must match %s", nameRe)
	}
	req.AutoPorts = strings.ReplaceAll(req.AutoPorts, " ", "")
	if _, err := parsePortSet(req.AutoPorts); err != nil {
		return nil, badRequest("auto_ports: %v", err)
	}
	if len(req.AllowedModes) > 0 {
		if err := validModes(req.AllowedModes); err != nil {
			return nil, err
		}
	}
	cl, err := s.st.GetClient(req.Name)
	switch {
	case err == nil && !req.Replace:
		return nil, conflict("a client named %s exists: choose another name, or replace its identity", req.Name)
	case err == nil:
		if cl.Status == "disabled" {
			return nil, conflict("client %s is disabled", cl.Name)
		}
	default:
		cl = &store.Client{Name: req.Name, Platform: j.OS, AllowedModes: req.AllowedModes}
		if err := s.st.CreateClient(cl); err != nil {
			return nil, err
		}
		if req.AutoPorts != "" {
			cl.AutoPorts = req.AutoPorts
			if err := s.st.UpdateClientPolicy(cl); err != nil {
				return nil, err
			}
		}
		s.auditReq(r, "client.create", "client", cl.ID, cl.Name+" (join request "+j.ID+")")
	}
	cert, certPEM, err := s.ca.SignClientCSR([]byte(j.CSR), cl.ID, s.cfg.Tunnel.ClientCertTTL)
	if err != nil {
		return nil, badRequest("bad CSR: %v", err)
	}
	if cl.CertSerial != "" {
		s.st.RevokeSerials(cl) // a new identity replaces the old one
	}
	if err := s.st.SetClientCert(cl.ID, pki.SerialHex(cert), cert.NotAfter.Unix(), 0); err != nil {
		return nil, err
	}
	s.st.SetClientStatus(cl.ID, "active")
	s.st.TouchClient(cl.ID, j.Hostname, j.OS, j.Arch, "", j.Peer)
	if err := s.st.DecideJoinRequest(j.ID, "approved", cl.ID, string(certPEM), "", actor(r)); err != nil {
		return nil, conflict("%v", err)
	}
	s.auditReq(r, "client.join_approve", "client", cl.ID, "join request "+j.ID+" host "+j.Hostname+" code "+j.Code+" serial "+pki.SerialHex(cert))
	if err := s.Reload(); err != nil {
		return nil, err
	}
	cl, _ = s.st.GetClient(cl.ID)
	return s.clientView(cl), nil
}

func (s *Server) apiRejectJoin(w http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	if err := s.st.DecideJoinRequest(id, "rejected", "", "", trunc(req.Reason, 200), actor(r)); err != nil {
		return nil, conflict("%v", err)
	}
	s.auditReq(r, "client.join_reject", "join_request", id, req.Reason)
	return nil, nil
}

func (s *Server) apiDeleteJoin(w http.ResponseWriter, r *http.Request) (any, error) {
	id := r.PathValue("id")
	if err := s.st.DeleteJoinRequest(id); err != nil {
		return nil, notFoundErr("join request")
	}
	s.auditReq(r, "client.join_forget", "join_request", id, "")
	return nil, nil
}

func (s *Server) apiDeleteEnrollment(w http.ResponseWriter, r *http.Request) (any, error) {
	id := r.PathValue("id")
	if err := s.st.DeleteEnrollment(id); err != nil {
		return nil, notFoundErr("enrollment")
	}
	s.auditReq(r, "enrollment.delete", "enrollment", id, "")
	return nil, nil
}

// ---- services ------------------------------------------------------------------------

type instanceView struct {
	ID           string            `json:"id"`
	Service      string            `json:"service"`
	ClientID     string            `json:"client_id"`
	ClientName   string            `json:"client_name"`
	Target       string            `json:"target"`
	Labels       map[string]string `json:"labels,omitempty"`
	DataMode     string            `json:"data_mode"`
	Weight       int64             `json:"weight"`
	MaxConns     int64             `json:"max_conns"`
	Healthy      bool              `json:"healthy"`
	HealthySince int64             `json:"healthy_since,omitempty"`
	LastCheck    int64             `json:"last_check,omitempty"`
	LastError    string            `json:"last_error,omitempty"`
	Draining     bool              `json:"draining"`
	Eligible     bool              `json:"eligible"`
	Active       int64             `json:"active_connections"`
	Total        int64             `json:"total_connections"`
	Failures     int64             `json:"failures"`
	BytesIn      int64             `json:"bytes_in"`
	BytesOut     int64             `json:"bytes_out"`
}

func (s *Server) viewInstance(in *instance) *instanceView {
	in.hmu.Lock()
	v := &instanceView{ID: in.id, Service: in.svc.def.Load().Name, ClientID: in.sess.clientID,
		ClientName: in.sess.clientName, Target: in.target, Labels: in.labels, DataMode: in.mode, Weight: in.weight.Load(),
		MaxConns: in.maxConn.Load(), Healthy: in.healthy, LastError: in.lastErr,
		Draining: in.drain.Load() || in.sess.draining.Load(), Active: in.active.Load(), Total: in.total.Load(),
		Failures: in.failures.Load(), BytesIn: in.bytesIn.Load(), BytesOut: in.bytesOut.Load()}
	if !in.healthySince.IsZero() && in.healthy {
		v.HealthySince = in.healthySince.Unix()
	}
	if !in.lastCheck.IsZero() {
		v.LastCheck = in.lastCheck.Unix()
	}
	in.hmu.Unlock()
	for _, e := range s.eligible(in.svc, nil) {
		if e == in {
			v.Eligible = true
		}
	}
	return v
}

type serviceView struct {
	*store.Service
	Instances []*instanceView `json:"instances"`
	Healthy   int             `json:"healthy_instances"`
	Active    int64           `json:"active_connections"`
	Total     int64           `json:"total_connections"`
	Failures  int64           `json:"failures"`
	NoBackend int64           `json:"no_backend"`
	Routes    []*store.Route  `json:"routes,omitempty"`
}

func (s *Server) viewService(def *store.Service) *serviceView {
	v := &serviceView{Service: def, Instances: []*instanceView{}}
	if sv := s.reg.service(def.ID); sv != nil {
		for _, in := range sv.list() {
			iv := s.viewInstance(in)
			if iv.Healthy {
				v.Healthy++
			}
			v.Instances = append(v.Instances, iv)
		}
		v.Active, v.Total, v.Failures, v.NoBackend = sv.active.Load(), sv.total.Load(), sv.failures.Load(), sv.noBackend.Load()
	}
	return v
}

func (s *Server) apiListServices(w http.ResponseWriter, r *http.Request) (any, error) {
	defs, err := s.st.ListServices()
	if err != nil {
		return nil, err
	}
	routes, _ := s.st.ListRoutes()
	out := make([]*serviceView, 0, len(defs))
	for _, d := range defs {
		v := s.viewService(d)
		for _, rt := range routes {
			if rt.ServiceID == d.ID {
				v.Routes = append(v.Routes, rt)
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// servicePatch carries optional service fields for create and update.
type servicePatch struct {
	Name             *string `json:"name"`
	Protocol         *string `json:"protocol"`
	Enabled          *bool   `json:"enabled"`
	Algorithm        *string `json:"algorithm"`
	HashKey          *string `json:"hash_key"`
	RetryBudget      *int    `json:"retry_budget"`
	SlowStartS       *int    `json:"slow_start_s"`
	MaxConns         *int    `json:"max_conns"`
	IdleTimeoutS     *int    `json:"idle_timeout_s"`
	HealthType       *string `json:"health_type"`
	HealthPath       *string `json:"health_path"`
	HealthExpect     *string `json:"health_expect"`
	HealthIntervalMS *int    `json:"health_interval_ms"`
	HealthTimeoutMS  *int    `json:"health_timeout_ms"`
	HealthRise       *int    `json:"health_rise"`
	HealthFall       *int    `json:"health_fall"`
}

func (p *servicePatch) apply(v *store.Service) error {
	set := func(dst *string, src *string) {
		if src != nil {
			*dst = *src
		}
	}
	seti := func(dst *int, src *int) {
		if src != nil {
			*dst = *src
		}
	}
	set(&v.Name, p.Name)
	set(&v.Protocol, p.Protocol)
	if p.Enabled != nil {
		v.Enabled = *p.Enabled
	}
	set(&v.Algorithm, p.Algorithm)
	set(&v.HashKey, p.HashKey)
	seti(&v.RetryBudget, p.RetryBudget)
	seti(&v.SlowStartS, p.SlowStartS)
	seti(&v.MaxConns, p.MaxConns)
	seti(&v.IdleTimeoutS, p.IdleTimeoutS)
	set(&v.HealthType, p.HealthType)
	set(&v.HealthPath, p.HealthPath)
	set(&v.HealthExpect, p.HealthExpect)
	seti(&v.HealthIntervalMS, p.HealthIntervalMS)
	seti(&v.HealthTimeoutMS, p.HealthTimeoutMS)
	seti(&v.HealthRise, p.HealthRise)
	seti(&v.HealthFall, p.HealthFall)

	if !nameRe.MatchString(v.Name) {
		return badRequest("name must match %s", nameRe)
	}
	if v.Protocol != "tcp" && v.Protocol != "http" {
		return badRequest("protocol must be tcp or http")
	}
	if !lb.Valid(v.Algorithm) {
		return badRequest("algorithm must be one of %s", strings.Join(lb.Algorithms, ", "))
	}
	if v.HashKey != "source-ip" && !strings.HasPrefix(v.HashKey, "header:") && !strings.HasPrefix(v.HashKey, "cookie:") {
		return badRequest("hash_key must be source-ip, header:<name> or cookie:<name>")
	}
	switch v.HealthType {
	case "tcp", "http", "agent", "none":
	default:
		return badRequest("health_type must be tcp, http, agent or none")
	}
	if v.RetryBudget < 0 || v.RetryBudget > 10 {
		return badRequest("retry_budget must be 0..10")
	}
	if v.HealthIntervalMS < 500 || v.HealthTimeoutMS < 100 || v.HealthTimeoutMS > v.HealthIntervalMS*4 {
		return badRequest("health_interval_ms >= 500, health_timeout_ms >= 100")
	}
	if v.HealthRise < 1 || v.HealthFall < 1 {
		return badRequest("health_rise and health_fall must be >= 1")
	}
	if !strings.HasPrefix(v.HealthPath, "/") || strings.ContainsAny(v.HealthPath, " \r\n") {
		return badRequest("health_path must start with / and contain no spaces")
	}
	return nil
}

func (s *Server) apiCreateService(w http.ResponseWriter, r *http.Request) (any, error) {
	var p servicePatch
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	if p.Name == nil {
		return nil, badRequest("name is required")
	}
	v := s.newService(*p.Name)
	if p.Protocol != nil && *p.Protocol == "http" && p.HealthType == nil {
		v.HealthType = "http"
	}
	if err := p.apply(v); err != nil {
		return nil, err
	}
	if err := s.st.CreateService(v); err != nil {
		return nil, err
	}
	s.auditReq(r, "service.create", "service", v.ID, v.Name)
	return s.viewService(v), s.Reload()
}

func (s *Server) apiGetService(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetService(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("service")
	}
	sv := s.viewService(v)
	routes, _ := s.st.ListRoutes()
	for _, rt := range routes {
		if rt.ServiceID == v.ID {
			sv.Routes = append(sv.Routes, rt)
		}
	}
	grants, _ := s.st.ListGrants(v.ID, "")
	user, hash, _ := s.st.ServiceSSH(v.ID)
	return map[string]any{"service": sv, "grants": grants,
		"ssh": map[string]any{"user": user, "password_set": hash != "", "host_key": s.gw.ssh.Fingerprint()}}, nil
}

func (s *Server) apiPatchService(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetService(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("service")
	}
	var p servicePatch
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	if err := p.apply(v); err != nil {
		return nil, err
	}
	if err := s.st.UpdateService(v); err != nil {
		return nil, err
	}
	s.auditReq(r, "service.update", "service", v.ID, v.Name)
	return s.viewService(v), s.Reload()
}

func (s *Server) apiDeleteService(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetService(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("service")
	}
	if err := s.st.DeleteService(v.ID); err != nil {
		return nil, err
	}
	s.gw.proxies.Delete(v.Name)
	s.auditReq(r, "service.delete", "service", v.ID, v.Name)
	return nil, s.Reload()
}

func (s *Server) apiListGrants(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetService(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("service")
	}
	return s.st.ListGrants(v.ID, "")
}

func (s *Server) apiPutGrant(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetService(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("service")
	}
	c, err := s.st.GetClient(r.PathValue("client"))
	if err != nil {
		return nil, notFoundErr("client")
	}
	g := &store.Grant{ServiceID: v.ID, ClientID: c.ID, Weight: 0, Enabled: true}
	isNew := true
	if old, err := s.st.GetGrant(v.ID, c.ID); err == nil {
		g, isNew = old, false
	}
	var p struct {
		Weight   *int  `json:"weight"`
		MaxConns *int  `json:"max_conns"`
		Enabled  *bool `json:"enabled"`
		Draining *bool `json:"draining"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &p); err != nil {
			return nil, err
		}
	}
	if p.Weight != nil {
		if *p.Weight < 0 || *p.Weight > 1000 {
			return nil, badRequest("weight must be 0 (use the agent's weight) or 1..1000")
		}
		g.Weight = *p.Weight
	}
	if p.MaxConns != nil {
		g.MaxConns = *p.MaxConns
	}
	if p.Enabled != nil {
		g.Enabled = *p.Enabled
	}
	if p.Draining != nil {
		g.Draining = *p.Draining
	}
	if err := s.st.PutGrant(g); err != nil {
		return nil, err
	}
	s.auditReq(r, "grant.put", "service", v.ID, fmt.Sprintf("client=%s weight=%d max_conns=%d enabled=%v draining=%v",
		c.Name, g.Weight, g.MaxConns, g.Enabled, g.Draining))
	out := grantResult{Grant: g}
	if isNew {
		// A new grant comes with its service token, shown this once.
		key, _ := s.st.GrantKey(v.ID, c.ID)
		out.ServiceToken = proto.FormatServiceToken(v.Name, key)
		if ng, err := s.st.GetGrant(v.ID, c.ID); err == nil {
			out.Grant = ng
		}
	}
	return out, s.Reload()
}

// grantResult carries a service token when one was just created.
type grantResult struct {
	*store.Grant
	ServiceToken string `json:"service_token,omitempty"`
}

// apiGetToken returns a grant's current service token (to copy it again);
// every read is audited.
func (s *Server) apiGetToken(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetService(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("service")
	}
	c, err := s.st.GetClient(r.PathValue("client"))
	if err != nil {
		return nil, notFoundErr("client")
	}
	key, err := s.st.GrantKey(v.ID, c.ID)
	if err != nil || key == "" {
		return nil, notFoundErr("service token")
	}
	s.auditReq(r, "grant.token_read", "service", v.ID, "service token copied for client="+c.Name)
	return map[string]string{"service_token": proto.FormatServiceToken(v.Name, key)}, nil
}

// apiRotateToken creates a new service token for a grant; the old one stops
// working at once (the agent's service goes back to "token required").
func (s *Server) apiRotateToken(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetService(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("service")
	}
	c, err := s.st.GetClient(r.PathValue("client"))
	if err != nil {
		return nil, notFoundErr("client")
	}
	key, err := s.st.RotateGrantKey(v.ID, c.ID)
	if err != nil {
		return nil, notFoundErr("grant")
	}
	s.auditReq(r, "grant.token", "service", v.ID, "new service token for client="+c.Name)
	g, _ := s.st.GetGrant(v.ID, c.ID)
	return grantResult{Grant: g, ServiceToken: proto.FormatServiceToken(v.Name, key)}, s.Reload()
}

func (s *Server) apiDeleteGrant(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetService(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("service")
	}
	c, err := s.st.GetClient(r.PathValue("client"))
	if err != nil {
		return nil, notFoundErr("client")
	}
	if err := s.st.DeleteGrant(v.ID, c.ID); err != nil {
		return nil, notFoundErr("grant")
	}
	s.auditReq(r, "grant.delete", "service", v.ID, "client="+c.Name)
	return nil, s.Reload()
}

func (s *Server) apiGrantDrain(drain bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) (any, error) {
		v, err := s.st.GetService(r.PathValue("id"))
		if err != nil {
			return nil, notFoundErr("service")
		}
		c, err := s.st.GetClient(r.PathValue("client"))
		if err != nil {
			return nil, notFoundErr("client")
		}
		g, err := s.st.GetGrant(v.ID, c.ID)
		if err != nil {
			return nil, notFoundErr("grant")
		}
		g.Draining = drain
		if err := s.st.PutGrant(g); err != nil {
			return nil, err
		}
		s.auditReq(r, map[bool]string{true: "instance.drain", false: "instance.undrain"}[drain], "service", v.ID, "client="+c.Name)
		return g, s.Reload()
	}
}

func (s *Server) apiInstances(w http.ResponseWriter, r *http.Request) (any, error) {
	out := []*instanceView{}
	for _, sv := range s.reg.serviceList() {
		for _, in := range sv.list() {
			out = append(out, s.viewInstance(in))
		}
	}
	return out, nil
}

func (s *Server) apiTunnels(w http.ResponseWriter, r *http.Request) (any, error) {
	out := []*tunnelView{}
	for _, se := range s.reg.sessionList() {
		out = append(out, viewSession(se))
	}
	return out, nil
}

// ---- endpoints (stored as routes): one public port per protocol ----------------------

type routePatch struct {
	Service     *string `json:"service"`
	Protocol    *string `json:"protocol"`
	Port        *int    `json:"port"`
	TLSCertFile *string `json:"tls_cert_file"`
	TLSKeyFile  *string `json:"tls_key_file"`
	Enabled     *bool   `json:"enabled"`
	// Listener is accepted for old clients: http | https | tcp | ssh.
	Listener *string `json:"listener"`
}

func portOf(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return -1
	}
	n, _ := strconv.Atoi(p)
	return n
}

func (s *Server) applyRoute(p *routePatch, v *store.Route) error {
	if p.Service != nil {
		svc, err := s.st.GetService(*p.Service)
		if err != nil {
			return badRequest("unknown service %q", *p.Service)
		}
		v.ServiceID = svc.ID
	}
	if p.Protocol != nil {
		v.Protocol = *p.Protocol
	} else if p.Listener != nil && v.Protocol == "" {
		v.Protocol = *p.Listener
	}
	if p.Port != nil {
		v.Port = *p.Port
	}
	if p.TLSCertFile != nil {
		v.TLSCertFile = *p.TLSCertFile
	}
	if p.TLSKeyFile != nil {
		v.TLSKeyFile = *p.TLSKeyFile
	}
	if p.Enabled != nil {
		v.Enabled = *p.Enabled
	}
	if v.ServiceID == "" {
		return badRequest("service is required")
	}
	kind, err := endpointKind(v.Protocol)
	if err != nil {
		return badRequest("%v", err)
	}
	v.Listener = kind
	v.Hostname, v.PathPrefix, v.StripPrefix, v.ACME, v.RedirectHTTPS = "", "", false, false, false
	v.TLSMode = ""
	if kind == "https" {
		v.TLSMode = "terminate"
		if (v.TLSCertFile == "") != (v.TLSKeyFile == "") {
			return badRequest("tls_cert_file and tls_key_file go together")
		}
	} else {
		v.TLSCertFile, v.TLSKeyFile = "", ""
	}
	if err := s.checkEndpointPorts(v.ServiceID, []proto.Endpoint{{Protocol: v.Protocol, Port: v.Port}}); err != nil {
		return err
	}
	all, err := s.st.ListRoutes()
	if err != nil {
		return err
	}
	for _, o := range all {
		if o.ID != v.ID && o.Port == v.Port {
			return conflict("port %d is already a public port of this service", v.Port)
		}
	}
	return nil
}

type routeView struct {
	*store.Route
	Service string     `json:"service"`
	Status  PortStatus `json:"status"`
}

func (s *Server) apiListRoutes(w http.ResponseWriter, r *http.Request) (any, error) {
	routes, err := s.st.ListRoutes()
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	if svcs, err := s.st.ListServices(); err == nil {
		for _, v := range svcs {
			names[v.ID] = v.Name
		}
	}
	st := s.gw.portStatus()
	out := make([]routeView, 0, len(routes))
	for _, rt := range routes {
		ps, ok := st[rt.Port]
		if !ok || ps.Service != names[rt.ServiceID] {
			ps = PortStatus{Port: rt.Port, Kind: rt.Listener, Service: names[rt.ServiceID], State: "off"}
		}
		out = append(out, routeView{Route: rt, Service: names[rt.ServiceID], Status: ps})
	}
	return out, nil
}

func (s *Server) apiCreateRoute(w http.ResponseWriter, r *http.Request) (any, error) {
	var p routePatch
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	v := &store.Route{Enabled: true}
	if err := s.applyRoute(&p, v); err != nil {
		return nil, err
	}
	if err := s.st.CreateRoute(v); err != nil {
		return nil, err
	}
	s.auditReq(r, "route.create", "route", v.ID, describeRoute(v))
	return v, s.Reload()
}

func (s *Server) apiGetRoute(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetRoute(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("route")
	}
	return v, nil
}

func (s *Server) apiPatchRoute(w http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.st.GetRoute(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("route")
	}
	var p routePatch
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	if err := s.applyRoute(&p, v); err != nil {
		return nil, err
	}
	if err := s.st.UpdateRoute(v); err != nil {
		return nil, err
	}
	s.auditReq(r, "route.update", "route", v.ID, describeRoute(v))
	return v, s.Reload()
}

func (s *Server) apiDeleteRoute(w http.ResponseWriter, r *http.Request) (any, error) {
	id := r.PathValue("id")
	if err := s.st.DeleteRoute(id); err != nil {
		return nil, notFoundErr("route")
	}
	s.auditReq(r, "route.delete", "route", id, "")
	return nil, s.Reload()
}

func describeRoute(v *store.Route) string {
	return fmt.Sprintf("%s :%d -> %s", v.Protocol, v.Port, v.ServiceID)
}

// ---- users ----------------------------------------------------------------------------

func (s *Server) apiListUsers(w http.ResponseWriter, r *http.Request) (any, error) {
	return s.st.ListUsers()
}

func (s *Server) apiCreateUser(w http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if !nameRe.MatchString(req.Username) {
		return nil, badRequest("invalid username")
	}
	if !ValidRole(req.Role) {
		return nil, badRequest("role must be admin, operator or viewer")
	}
	h, err := HashPassword(req.Password)
	if err != nil {
		return nil, err
	}
	u := &store.User{Username: req.Username, PwHash: h, Role: req.Role, MustChange: true}
	if err := s.st.CreateUser(u); err != nil {
		return nil, err
	}
	s.auditReq(r, "user.create", "user", u.ID, u.Username+" role="+u.Role)
	return u, nil
}

func (s *Server) apiPatchUser(w http.ResponseWriter, r *http.Request) (any, error) {
	u, err := s.st.GetUser(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("user")
	}
	var p struct {
		Password *string `json:"password"`
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	if p.Password != nil {
		if u.PwHash, err = HashPassword(*p.Password); err != nil {
			return nil, err
		}
		// A password set by an administrator must be changed by its owner.
		u.MustChange = u.ID != userOf(r).ID
	}
	if p.Role != nil {
		if !ValidRole(*p.Role) {
			return nil, badRequest("invalid role")
		}
		u.Role = *p.Role
	}
	if p.Disabled != nil {
		if *p.Disabled && u.ID == userOf(r).ID {
			return nil, conflict("you cannot disable yourself")
		}
		u.Disabled = *p.Disabled
	}
	if err := s.st.UpdateUser(u); err != nil {
		return nil, err
	}
	s.auditReq(r, "user.update", "user", u.ID, u.Username)
	return u, nil
}

func (s *Server) apiDeleteUser(w http.ResponseWriter, r *http.Request) (any, error) {
	u, err := s.st.GetUser(r.PathValue("id"))
	if err != nil {
		return nil, notFoundErr("user")
	}
	if u.ID == userOf(r).ID {
		return nil, conflict("you cannot delete yourself")
	}
	if err := s.st.DeleteUser(u.ID); err != nil {
		return nil, err
	}
	s.auditReq(r, "user.delete", "user", u.ID, u.Username)
	return nil, nil
}

// ---- IP rules ---------------------------------------------------------------------------

func (s *Server) apiListIPRules(w http.ResponseWriter, r *http.Request) (any, error) {
	return s.st.ListIPRules()
}

func (s *Server) apiCreateIPRule(w http.ResponseWriter, r *http.Request) (any, error) {
	var x store.IPRule
	var req struct {
		CIDR   string `json:"cidr"`
		Action string `json:"action"`
		Scope  string `json:"scope"`
		Note   string `json:"note"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Action != "allow" && req.Action != "deny" {
		return nil, badRequest("action must be allow or deny")
	}
	if req.Scope != "public" && req.Scope != "tunnel" && req.Scope != "api" {
		return nil, badRequest("scope must be public, tunnel or api")
	}
	if _, _, err := net.ParseCIDR(req.CIDR); err != nil && net.ParseIP(req.CIDR) == nil {
		return nil, badRequest("cidr must be an IP or CIDR")
	}
	if req.Scope == "api" && req.Action == "allow" && !s.apiAllowsSelf(req.CIDR, clientIP(r)) {
		return nil, conflict("this allow rule would lock out your own address %s; add it first", clientIP(r))
	}
	x = store.IPRule{CIDR: req.CIDR, Action: req.Action, Scope: req.Scope, Note: req.Note}
	if err := s.st.CreateIPRule(&x); err != nil {
		return nil, err
	}
	s.auditReq(r, "iprule.create", "ip_rule", x.ID, x.Action+" "+x.CIDR+" on "+x.Scope)
	return x, s.Reload()
}

func (s *Server) apiAllowsSelf(cidr, ip string) bool {
	rules, _ := s.st.ListIPRules()
	for _, x := range append(rules, &store.IPRule{CIDR: cidr, Action: "allow", Scope: "api"}) {
		if x.Scope != "api" || x.Action != "allow" {
			continue
		}
		if _, n, err := net.ParseCIDR(x.CIDR); err == nil && n.Contains(net.ParseIP(ip)) {
			return true
		}
		if x.CIDR == ip {
			return true
		}
	}
	return false
}

func (s *Server) apiDeleteIPRule(w http.ResponseWriter, r *http.Request) (any, error) {
	id := r.PathValue("id")
	if err := s.st.DeleteIPRule(id); err != nil {
		return nil, notFoundErr("ip rule")
	}
	s.auditReq(r, "iprule.delete", "ip_rule", id, "")
	return nil, s.Reload()
}

// publicHost is the name users reach this server by: gateway.public_host,
// else the first public name.
func (s *Server) publicHost() string {
	if h := s.cfg.Gateway.PublicHost; h != "" {
		return h
	}
	if len(s.cfg.PublicNames) > 0 {
		return s.cfg.PublicNames[0]
	}
	return ""
}
