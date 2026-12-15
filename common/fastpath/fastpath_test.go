// Organization: Data in Peta
// Author: Arpana Shrivastva

package fastpath

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	nics := []NIC{
		{PCI: "0000:00:1f.6", Name: "eno1", KernelDriver: "e1000e", DPDK: true, RxQueues: 1},
		{PCI: "0000:02:00.0", Name: "eno2", KernelDriver: "tg3", DPDKNote: "DPDK has no driver for tg3 NICs"},
		{PCI: "0000:03:00.0", Name: "eno3", KernelDriver: "ixgbe", DPDK: true, RxQueues: 8, IOMMUShared: true},
	}
	ok := Settings{Enabled: true, PCI: "0000:00:1f.6", Address: "203.0.113.38/29", Gateway: "203.0.113.33", RxQueues: 1}
	cases := []struct {
		name string
		mod  func(*Settings)
		bad  bool
	}{
		{"valid", func(*Settings) {}, false},
		{"no gateway", func(s *Settings) { s.Gateway = "" }, false},
		{"off without port", func(s *Settings) { *s = Settings{} }, false},
		{"unknown port", func(s *Settings) { s.PCI = "0000:09:00.0" }, true},
		{"no dpdk driver", func(s *Settings) { s.PCI = "0000:02:00.0" }, true},
		{"iommu shared", func(s *Settings) { s.PCI = "0000:03:00.0" }, true},
		{"gateway outside", func(s *Settings) { s.Gateway = "203.0.113.41" }, true},
		{"gateway is self", func(s *Settings) { s.Gateway = "203.0.113.38" }, true},
		{"network address", func(s *Settings) { s.Address = "203.0.113.32/29" }, true},
		{"broadcast", func(s *Settings) { s.Address = "203.0.113.39/29" }, true},
		{"no prefix", func(s *Settings) { s.Address = "203.0.113.38" }, true},
		{"ipv6", func(s *Settings) { s.Address = "2001:db8::1/64" }, true},
		{"too many queues", func(s *Settings) { s.RxQueues = 2 }, true},
		{"too many workers", func(s *Settings) { s.Workers = 7 }, true},
		{"workers ok", func(s *Settings) { s.Workers = 6 }, false},
	}
	for _, c := range cases {
		s := ok
		c.mod(&s)
		err := s.Validate(nics, 8)
		if (err != nil) != c.bad {
			t.Errorf("%s: err=%v, want error=%v", c.name, err, c.bad)
		}
	}
}

func TestSaveLoadPending(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fastpath")
	nics := []NIC{{PCI: "0000:00:1f.6", Name: "eno1", KernelDriver: "e1000e", DPDK: true, RxQueues: 1}}
	s, err := Save(dir, Settings{Enabled: true, PCI: "0000:00:1f.6", Address: "10.0.0.2/24", Gateway: "10.0.0.1"}, nics, "server:admin")
	if err != nil {
		t.Fatal(err)
	}
	if s.RequestID == "" || s.Interface != "eno1" || s.RxQueues != 1 {
		t.Fatalf("saved %+v", s)
	}
	got, ok, err := Load(dir)
	if err != nil || !ok || got.RequestID != s.RequestID {
		t.Fatalf("load %+v %v %v", got, ok, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, FileName)); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestDefaultRoutes(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc/net"), 0o755)
	os.WriteFile(filepath.Join(root, "proc/net/route"), []byte(
		"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
			"eno1\t00000000\t217100CB\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"+
			"eno2\t00000000\t0204010A\t0003\t0\t0\t101\t00000000\t0\t0\t0\n"+
			"eno2\t0004010A\t00000000\t0001\t0\t0\t101\t00FFFFFF\t0\t0\t0\n"), 0o644)
	old := sysRoot
	sysRoot = root
	defer func() { sysRoot = old }()
	r := defaultRoutes()
	if r["eno1"] != "203.0.113.33" || r["eno2"] != "10.1.4.2" || len(r) != 2 {
		t.Fatalf("routes %v", r)
	}
}

func TestApplyDPDKCaps(t *testing.T) {
	old := sysRoot
	sysRoot = t.TempDir()
	defer func() { sysRoot = old }()
	dir := filepath.Join(sysRoot, StateDir, "caps")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(pci, body string) {
		if err := os.WriteFile(filepath.Join(dir, pci), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("0000:00:1f.6", "max_rx_queues=2\nrss=none\n")
	write("0000:03:00.0", "max_rx_queues=8\nrss=ipv4-tcp ipv4-udp ipv6-tcp\n")
	for _, c := range []struct {
		n       NIC
		want    int
		src     string
		hasNote bool
	}{
		{NIC{PCI: "0000:00:1f.6", KernelDriver: "e1000e", RxQueues: 1, RxQueuesSource: "table"}, 1, "dpdk", true},
		{NIC{PCI: "0000:03:00.0", KernelDriver: "ixgbe", RxQueues: 4, RxQueuesSource: "kernel"}, 8, "dpdk", false},
		{NIC{PCI: "0000:04:00.0", KernelDriver: "e1000e", RxQueues: 2, RxQueuesSource: "kernel"}, 1, "kernel", true},
		{NIC{PCI: "0000:05:00.0", KernelDriver: "igb", RxQueues: 4, RxQueuesSource: "kernel"}, 4, "kernel", false},
	} {
		n := c.n
		applyDPDKCaps(&n)
		if n.RxQueues != c.want || n.RxQueuesSource != c.src || (n.RxQueuesNote != "") != c.hasNote {
			t.Errorf("%s: got %d %q note=%q, want %d %q note=%v", n.PCI, n.RxQueues, n.RxQueuesSource, n.RxQueuesNote, c.want, c.src, c.hasNote)
		}
	}
}

// The public port must not be one that carries another address (management).
func TestValidateRefusesManagementPort(t *testing.T) {
	nics := []NIC{{PCI: "0000:00:1f.6", Name: "eno1", KernelDriver: "e1000e", DPDK: true, RxQueues: 1, Addresses: []string{"10.1.4.97/24"}}}
	s := Settings{Enabled: true, PCI: "0000:00:1f.6", Address: "203.0.113.38/29", Gateway: "203.0.113.33", RxQueues: 1}
	if err := s.Validate(nics, 8); err == nil || !strings.Contains(err.Error(), "management") {
		t.Fatalf("management port accepted: %v", err)
	}
	nics[0].Addresses = []string{"203.0.113.38/29"}
	if err := s.Validate(nics, 8); err != nil {
		t.Fatalf("port with the public address refused: %v", err)
	}
}

func TestValidateCryptoOffload(t *testing.T) {
	old := hasDPDKAccelerator
	defer func() { hasDPDKAccelerator = old }()
	for _, c := range []struct {
		mode, want string
		hw, err    bool
	}{
		{"", "auto", false, false},
		{"cpu", "cpu", false, false},
		{"software", "software", false, false},
		{"qat", "", false, true}, // no accelerator on this host
		{"qat", "qat", true, false},
		{"bogus", "", false, true},
	} {
		hasDPDKAccelerator = func() bool { return c.hw }
		s := Settings{CryptoOffload: c.mode}
		err := s.Validate(nil, 4)
		if (err != nil) != c.err || (!c.err && s.CryptoOffload != c.want) {
			t.Fatalf("mode %q hw=%v: got %q err=%v", c.mode, c.hw, s.CryptoOffload, err)
		}
	}
}
