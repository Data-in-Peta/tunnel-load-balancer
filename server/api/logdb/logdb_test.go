// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"
)

type chServer struct {
	t   *testing.T
	bin string
	dir string
	cmd *exec.Cmd
	URL string
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func newCH(t *testing.T) *chServer {
	bin, err := exec.LookPath("clickhouse")
	if err != nil {
		t.Skip("clickhouse not installed")
	}
	dir := t.TempDir()
	hp, tp := freePort(t), freePort(t)
	cfg := fmt.Sprintf(`<clickhouse><logger><level>error</level><console>1</console></logger>
<http_port>%d</http_port><tcp_port>%d</tcp_port><listen_host>127.0.0.1</listen_host>
<path>%s/data/</path><tmp_path>%s/tmp/</tmp_path><user_files_path>%s/uf/</user_files_path>
<mark_cache_size>134217728</mark_cache_size>
<users><default><password></password><networks><ip>127.0.0.1</ip></networks><profile>default</profile><quota>default</quota></default></users>
<profiles><default/></profiles><quotas><default/></quotas></clickhouse>`, hp, tp, dir, dir, dir)
	os.WriteFile(dir+"/config.xml", []byte(cfg), 0o600)
	c := &chServer{t: t, bin: bin, dir: dir, URL: fmt.Sprintf("http://127.0.0.1:%d", hp)}
	c.start()
	t.Cleanup(c.stop)
	return c
}

func (c *chServer) start() {
	c.cmd = exec.Command(c.bin, "server", "--config-file="+c.dir+"/config.xml")
	c.cmd.Dir = c.dir
	if err := c.cmd.Start(); err != nil {
		c.t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		if r, err := http.Get(c.URL + "/ping"); err == nil {
			r.Body.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	c.t.Fatal("clickhouse did not start")
}

func (c *chServer) stop() {
	if c.cmd != nil && c.cmd.Process != nil {
		c.cmd.Process.Kill()
		c.cmd.Wait()
		c.cmd = nil
	}
}

func count(t *testing.T, d *ClickHouse) int {
	type row struct {
		N int `json:"n"`
	}
	r, err := Query[row](context.Background(), d, "SELECT toInt64(count()) AS n FROM "+d.Database()+"."+TAudit, nil)
	if err != nil || len(r) == 0 {
		return -1
	}
	return r[0].N
}

// Records written while ClickHouse is down are queued and delivered later.
func TestOutageQueuesAndRecovers(t *testing.T) {
	ch := newCH(t)
	d, err := OpenClickHouse(context.Background(), Config{URL: ch.URL, User: "default", PasswordFile: "/nonexistent", Database: "tlb_outage"}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for i := 0; i < 10; i++ {
		d.Insert(TAudit, AuditRow{TS: TS(time.Now()), Actor: "t", Action: "before", Result: "ok"})
	}
	waitN(t, d, 10)

	ch.stop()
	for i := 0; i < 50; i++ {
		d.Insert(TAudit, AuditRow{TS: TS(time.Now()), Actor: "t", Action: "during", Result: "ok"})
	}
	time.Sleep(2500 * time.Millisecond)
	if st := d.Status(); st.Healthy || st.Queued != 50 {
		t.Fatalf("during outage: %+v", st)
	}
	ch.start()
	waitN(t, d, 60)
	if st := d.Status(); !st.Healthy || st.Queued != 0 || st.Dropped != 0 {
		t.Fatalf("after recovery: %+v", st)
	}
}

// Overflow beyond the queue bound is counted, never blocking the caller.
func TestOverflowCounts(t *testing.T) {
	ch := newCH(t)
	d, err := OpenClickHouse(context.Background(), Config{URL: ch.URL, User: "default", Database: "tlb_overflow", MaxQueue: 5}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ch.stop()
	for i := 0; i < 8; i++ {
		d.Insert(TAudit, AuditRow{TS: TS(time.Now()), Action: "x"})
	}
	if st := d.Status(); st.Dropped < 3 {
		t.Fatalf("dropped = %d, want >= 3", st.Dropped)
	}
}

func waitN(t *testing.T, d *ClickHouse, n int) {
	t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		if count(t, d) == n {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("count = %d, want %d", count(t, d), n)
}
