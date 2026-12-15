// Organization: Data in Peta
// Author: Arpana Shrivastva

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSingleServerConfigBecomesDefault(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.yaml")
	os.WriteFile(p, []byte("server: tunnel.example.com:7443\nstate_dir: "+dir+"\nservices:\n  - name: web\n    target: 127.0.0.1:8080\n"), 0o600)
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "" || len(c.Servers) != 1 || c.Servers[0].Name != DefaultServer || c.Servers[0].Address != "tunnel.example.com:7443" {
		t.Fatalf("servers: %+v (server %q)", c.Servers, c.Server)
	}
	if c.ServerDir(DefaultServer) != dir || c.ServerDir("dr") != filepath.Join(dir, "servers", "dr") {
		t.Fatal("identity directories moved")
	}
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "\nserver:") || !strings.Contains(string(b), "servers:") {
		t.Fatalf("saved form:\n%s", b)
	}
}

func TestServiceServersMustExist(t *testing.T) {
	c := &Config{Servers: []ServerConfig{{Name: "primary", Address: "a:7443"}, {Name: "dr", Address: "b:7443"}},
		Services: []ServiceConfig{{Name: "web", Target: "127.0.0.1:80", Servers: []string{"dr", "mumbai"}}}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "mumbai") {
		t.Fatalf("unknown server accepted: %v", err)
	}
	c.Services[0].Servers = []string{"dr"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Services[0].OnServer("primary") || !c.Services[0].OnServer("dr") {
		t.Fatal("OnServer")
	}
	c.Servers = append(c.Servers, ServerConfig{Name: "Bad Name", Address: "c:7443"})
	if err := c.Validate(); err == nil {
		t.Fatal("bad server name accepted")
	}
	c.Servers[2] = ServerConfig{Name: "dup", Address: "A:7443"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("duplicate address accepted: %v", err)
	}
}

func TestAgentName(t *testing.T) {
	c := &Config{}
	if h, _ := os.Hostname(); c.AgentName() != h {
		t.Fatal("empty name should be the host name")
	}
	c.Name = "Mumbai branch"
	if c.Validate() != nil || c.AgentName() != "Mumbai branch" {
		t.Fatal("name")
	}
	c.Name = "two\nlines"
	if c.Validate() == nil {
		t.Fatal("multi-line name accepted")
	}
}
