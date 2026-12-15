// Organization: Data in Peta
// Author: Arpana Shrivastva

package server_test

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	server "github.com/Data-in-Peta/tunnel-load-balancer/server/api"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// A GUI (cookie) session ends after 60 minutes without requests; a bearer
// token of the same age still works (CLI/API keep their own lifetime).
func TestGUIIdleTimeout(t *testing.T) {
	e := startServer(t)
	h, _ := server.HashPassword("Idle-password-1")
	e.st.CreateUser(&store.User{Username: "idle", PwHash: h, Role: "admin"})
	pool := x509.NewCertPool()
	pool.AddCert(e.srv.CA().Cert)
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	base := "https://" + e.cfg.API.Listen
	do := func(method, path, body, bearer string) (int, string) {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := do("POST", "/tlb_api/v1/auth/login", `{"username":"idle","password":"Idle-password-1","cookie":true}`, ""); code != 200 {
		t.Fatalf("login: %d %s", code, body)
	}
	if code, _ := do("GET", "/tlb_api/v1/auth/me", "", ""); code != 200 {
		t.Fatalf("fresh session: %d", code)
	}
	u, _ := e.st.GetUser("idle")
	_, bearer, _ := e.st.CreateToken(u.ID, "cli", 24*time.Hour)
	db, err := sql.Open("sqlite", e.cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := time.Now().Add(-2 * time.Hour).Unix()
	if _, err := db.Exec(`UPDATE api_tokens SET last_used=?, created_at=?`, old, old); err != nil {
		t.Fatal(err)
	}
	if code, body := do("GET", "/tlb_api/v1/auth/me", "", ""); code != 401 || !strings.Contains(body, "without activity") {
		t.Fatalf("idle GUI session: %d %s", code, body)
	}
	jar2, _ := cookiejar.New(nil)
	hc.Jar = jar2
	if code, body := do("GET", "/tlb_api/v1/auth/me", "", bearer); code != 200 {
		t.Fatalf("bearer token after 2 h idle: %d %s", code, body)
	}
}
