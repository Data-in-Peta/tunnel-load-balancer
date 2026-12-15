// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package fastpath is the GUI side of the TunnelLB fast path (DPDK + VPP),
// shared by the server and the agent.
//
// The server and the agent run unprivileged, so they never touch NICs
// themselves. They list the host's NICs (sysfs, read-only), validate the
// administrator's choice and save it as <data dir>/fastpath/settings.json.
// A root helper (tunnellb-fastpath, started by a systemd path unit when that
// file changes) applies it: writes /etc/tunnellb/dataplane.conf, binds the
// NIC to DPDK and (re)starts tunnellb-dataplane.service, or stops it and
// gives the NIC back to the kernel. It reports in StatusFile.
package fastpath

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/cryptoinfo"
)

// Host paths of the fast-path package (tlb-fastpath bundle).
const (
	StateDir   = "/var/lib/tunnellb-dataplane"
	StatusFile = StateDir + "/status.json"
	VPPBinary  = "/usr/local/lib/dip/tunnellb/vpp/bin/vpp"
	Helper     = "/usr/local/bin/dip/tunnellb/tunnellb-fastpath"
	// FileName is the request file inside <data dir>/fastpath/.
	FileName = "settings.json"
)

// sysRoot lets tests point at a fake sysfs/procfs.
var sysRoot = "/"

// Settings is what the administrator chooses.
type Settings struct {
	Enabled   bool   `json:"enabled"`
	PCI       string `json:"pci"`       // public port, e.g. 0000:00:1f.6
	Interface string `json:"interface"` // its kernel name when it was chosen
	Address   string `json:"address"`   // IPv4 CIDR of the port (moves to the tap twin)
	Gateway   string `json:"gateway"`   // default gateway on that port, may be empty
	Workers   int    `json:"workers"`   // VPP worker (RX) threads; 0 = main thread only
	RxQueues  int    `json:"rx_queues"` // RX queues on the port
	// CPUMode: "balanced" (default) lets RX threads rest when there is no
	// traffic; "performance" keeps them polling (one core at 100% each).
	CPUMode string `json:"cpu_mode"`
	// CryptoOffload: which crypto engine VPP's IPsec/ESP uses. "auto"
	// (default): a QAT or supported AMD CCP through DPDK cryptodev (async)
	// when the host has one, else the CPU engine; "qat": the accelerator
	// (falls back to the CPU and says so when it does not come up); "cpu":
	// VPP's native engine on AES-NI / VAES; "software": OpenSSL.
	CryptoOffload string `json:"crypto_offload"`
	RequestID     string `json:"request_id"` // set on save; the helper echoes it in Status
	SavedAt       int64  `json:"saved_at"`
	SavedBy       string `json:"saved_by"` // "server:<user>" or "agent:<user>"
}

// Status is written by the root helper.
type Status struct {
	State     string    `json:"state"` // applying | running | stopped | failed
	Message   string    `json:"message"`
	RequestID string    `json:"request_id"`
	Time      int64     `json:"time"`
	Source    string    `json:"source"` // file that was applied
	Applied   *Settings `json:"applied,omitempty"`
}

// NIC is one PCI network port of this host.
type NIC struct {
	PCI          string   `json:"pci"`
	Name         string   `json:"name"`          // kernel interface ("" when DPDK owns it)
	Driver       string   `json:"driver"`        // driver bound now
	KernelDriver string   `json:"kernel_driver"` // kernel driver (also while DPDK owns it)
	Model        string   `json:"model"`
	MAC          string   `json:"mac"`
	Link         string   `json:"link"` // up | down | unknown
	SpeedMbps    int      `json:"speed_mbps"`
	Addresses    []string `json:"addresses"` // IPv4 CIDRs
	Gateway      string   `json:"gateway"`   // default gateway via this port
	DefaultRoute bool     `json:"default_route"`
	RxQueues     int      `json:"rx_queues"` // RX queues the port can use
	// Where RxQueues comes from: "dpdk" (rte_eth_dev_info_get, recorded the
	// last time the port ran under DPDK), "kernel" (its queues now) or "table"
	// (by driver); the last two are estimates.
	RxQueuesSource string `json:"rx_queues_source,omitempty"`
	RxQueuesNote   string `json:"rx_queues_note,omitempty"`
	// RxInterrupts: the port can wake an RX thread per queue (MSI-X), so
	// balanced mode uses VPP's adaptive RX; "no" = balanced mode polls on
	// VPP's main thread with a short sleep; "" = not known yet.
	RxInterrupts string `json:"rx_interrupts,omitempty"`
	// Siblings: the other ports of the same NIC (PCI functions of one slot);
	// the fast path binds them to the userspace driver together with this
	// one (vfio-pci takes a card as a whole), except ports with an address.
	Siblings    []string `json:"siblings,omitempty"`
	InFastPath  bool     `json:"in_fast_path"`
	TapTwin     string   `json:"tap_twin,omitempty"`
	DPDK        bool     `json:"dpdk"`                   // a DPDK driver exists for it
	DPDKNote    string   `json:"dpdk_note,omitempty"`    // why not / caveats
	IOMMUShared bool     `json:"iommu_shared,omitempty"` // shares its IOMMU group (vfio-pci cannot take it alone)
}

// View is what the GUI shows.
type View struct {
	Installed  bool     `json:"installed"` // fast-path package present on this host
	Settings   Settings `json:"settings"`
	Saved      bool     `json:"saved"`   // settings were saved from a GUI before
	Pending    bool     `json:"pending"` // saved but not yet applied by the helper
	Status     *Status  `json:"status,omitempty"`
	NICs       []NIC    `json:"nics"`
	CPUs       int      `json:"cpus"`
	MaxWorkers int      `json:"max_workers"`
	// Crypto: CPU crypto instructions and accelerators of this host, and
	// which offload each tunnel type picks up (proxy: QUIC/TLS; fast path:
	// IPsec/ESP).
	Crypto cryptoinfo.Info `json:"crypto"`
}

// Kernel drivers of NICs that DPDK (the shared DiP build) drives.
var dpdkDrivers = map[string]string{
	"e1000e": "", "e1000": "", "igb": "", "igc": "", "ixgbe": "", "ixgbevf": "",
	"i40e": "", "iavf": "", "ice": "", "bnxt_en": "", "virtio-pci": "", "virtio_net": "",
	"vmxnet3": "", "ena": "", "gve": "", "qede": "", "enic": "", "atlantic": "",
	"mlx5_core": "mlx5 needs a DPDK built with rdma-core (bifurcated driver)",
}

// Kernel drivers by PCI ID, for ports that are already bound to vfio-pci (by
// another tool or an earlier run) and so show no kernel driver.
var pciDrivers = map[string]string{}

func init() {
	add := func(drv, ven string, devs ...string) {
		for _, d := range devs {
			pciDrivers[ven+":"+d] = drv
		}
	}
	add("ice", "8086", "1591", "1592", "1593", "1599", "159a", "159b", "188a", "188b", "188c", "188d", "188e", "579c", "579d", "579e", "579f")
	add("iavf", "8086", "1889", "154c", "37cd", "1571", "1580")
	add("i40e", "8086", "1572", "1574", "1581", "1583", "1584", "1585", "1586", "1587", "1588", "1589", "158a", "158b", "37d0", "37d1", "37d2", "37d3", "0dd2")
	add("ixgbe", "8086", "10fb", "10fc", "10f8", "1528", "1560", "154d", "1557", "1563", "15ab", "15ad", "15ae", "15c8", "15e4", "15e5")
	add("ixgbevf", "8086", "10ed", "1515", "1565", "15a8")
	add("igb", "8086", "1521", "1522", "1523", "1524", "1533", "1536", "1537", "1538", "1539", "157b", "157c", "10c9", "10e6", "10e7", "10e8")
	add("igc", "8086", "15f2", "15f3", "125b", "125c", "125d")
	add("e1000e", "8086", "15b7", "15b8", "15b9", "15bb", "15bc", "15bd", "15be", "156f", "1570", "15d7", "15d8", "15e3", "15d6", "0d4c", "0d4d", "0d4e", "0d4f", "15fb", "15fc", "1a1c", "1a1d", "1a1e", "1a1f")
	add("bnxt_en", "14e4", "16d7", "16d8", "16d6", "16c8", "16c9", "16ca", "16cc", "16ce", "16cf", "16d0", "16d1", "16d2", "16d3", "16d4", "16d5", "16d9", "16df", "16e2", "16e3", "1750", "1751", "1752", "1760", "1800", "1801", "1802", "1803", "1804", "1805")
	add("virtio-pci", "1af4", "1000", "1041")
	add("vmxnet3", "15ad", "07b0")
	add("ena", "1d0f", "0ec2", "1ec2", "ec20", "ec21")
	add("gve", "1ae0", "0042")
}

const tapPrefix = "tlb-"

// DataDir is the folder of the request file for a product data directory.
func DataDir(productDir string) string { return filepath.Join(productDir, "fastpath") }

// MaxWorkers is the worker limit: core 0 stays with the OS, core 1 is VPP's
// main thread, workers take the cores after it.
func MaxWorkers(cpus int) int {
	if cpus <= 2 {
		return 0
	}
	return cpus - 2
}

// Load reads the saved settings of a product (ok=false when none).
func Load(dir string) (Settings, bool, error) {
	var s Settings
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if errors.Is(err, os.ErrNotExist) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, false, fmt.Errorf("%s: %w", FileName, err)
	}
	return s, true, nil
}

// ReadStatus reads the helper's status (nil when there is none).
func ReadStatus() *Status {
	b, err := os.ReadFile(filepath.Join(sysRoot, StatusFile))
	if err != nil {
		return nil
	}
	var st Status
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	return &st
}

// hasDPDKAccelerator: a crypto device DPDK can drive (QAT, CCP v5).
var hasDPDKAccelerator = func() bool {
	for _, a := range cryptoinfo.Detect().Accelerators {
		if a.DPDK {
			return true
		}
	}
	return false
}

// Installed reports whether the fast-path package is on this host.
func Installed() bool {
	_, e1 := os.Stat(filepath.Join(sysRoot, VPPBinary))
	_, e2 := os.Stat(filepath.Join(sysRoot, Helper))
	return e1 == nil && e2 == nil
}

// Validate checks s against this host. Disabled settings only need sane
// numbers, so a choice can be saved before it is switched on.
func (s *Settings) Validate(nics []NIC, cpus int) error {
	s.PCI = strings.TrimSpace(s.PCI)
	s.Address = strings.TrimSpace(s.Address)
	s.Gateway = strings.TrimSpace(s.Gateway)
	if s.Workers < 0 || s.Workers > MaxWorkers(cpus) {
		return fmt.Errorf("worker threads must be 0..%d on this host (%d CPUs: core 0 for the OS, core 1 for VPP's main thread)", MaxWorkers(cpus), cpus)
	}
	if s.RxQueues == 0 {
		s.RxQueues = 1
	}
	if s.RxQueues < 1 || s.RxQueues > 64 {
		return fmt.Errorf("RX queues must be 1..64")
	}
	switch s.CPUMode {
	case "":
		s.CPUMode = "balanced"
	case "balanced", "performance":
	default:
		return fmt.Errorf("CPU use must be balanced or performance")
	}
	switch s.CryptoOffload {
	case "":
		s.CryptoOffload = "auto"
	case "auto", "cpu", "software":
	case "qat":
		if !hasDPDKAccelerator() {
			return fmt.Errorf("crypto offload: this host has no Intel QAT (or AMD CCP that DPDK supports); choose auto or cpu")
		}
	default:
		return fmt.Errorf("crypto offload must be auto, qat, cpu or software")
	}
	if !s.Enabled && s.PCI == "" {
		return nil
	}
	var nic *NIC
	for i := range nics {
		if nics[i].PCI == s.PCI {
			nic = &nics[i]
		}
	}
	if nic == nil {
		return fmt.Errorf("choose a network port of this host")
	}
	if s.Interface == "" {
		s.Interface = nic.Name
	}
	if !nic.DPDK {
		return fmt.Errorf("%s (%s) cannot be used: %s", nic.displayName(), nic.KernelDriver, nic.DPDKNote)
	}
	if nic.IOMMUShared {
		return fmt.Errorf("%s shares its IOMMU group with other devices; vfio-pci cannot take it alone", nic.displayName())
	}
	if nic.RxQueues > 0 && s.RxQueues > nic.RxQueues {
		return fmt.Errorf("%s supports at most %d RX queue(s)", nic.displayName(), nic.RxQueues)
	}
	p, err := netip.ParsePrefix(s.Address)
	if err != nil || !p.Addr().Is4() || p.Bits() < 1 || p.Bits() > 32 {
		return fmt.Errorf("IP address must be IPv4 with prefix length, e.g. 203.0.113.10/29")
	}
	if s.Enabled && !nic.InFastPath && len(nic.Addresses) > 0 {
		has := false
		for _, a := range nic.Addresses {
			if ap, err := netip.ParsePrefix(a); err == nil && ap.Addr() == p.Addr() {
				has = true
			}
		}
		if !has {
			return fmt.Errorf("%s carries %s, not %s: it looks like another port (management?); choose the port that has %s",
				nic.displayName(), strings.Join(nic.Addresses, ", "), p.Addr(), p.Addr())
		}
	}
	if p.Bits() <= 30 && (p.Addr() == p.Masked().Addr() || p.Addr() == lastAddr(p)) {
		return fmt.Errorf("%s is the network or broadcast address of %s", p.Addr(), p.Masked())
	}
	if s.Gateway != "" {
		g, err := netip.ParseAddr(s.Gateway)
		if err != nil || !g.Is4() {
			return fmt.Errorf("gateway must be an IPv4 address")
		}
		if !p.Contains(g) {
			return fmt.Errorf("gateway %s is not inside %s", g, p.Masked())
		}
		if g == p.Addr() {
			return fmt.Errorf("gateway cannot be the port's own address")
		}
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	n := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	n |= (1 << (32 - p.Bits())) - 1
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// Save validates and writes the request; the root helper picks it up.
func Save(dir string, s Settings, nics []NIC, by string) (Settings, error) {
	if err := s.Validate(nics, runtime.NumCPU()); err != nil {
		return s, err
	}
	var id [8]byte
	rand.Read(id[:])
	s.RequestID = hex.EncodeToString(id[:])
	s.SavedAt = time.Now().Unix()
	s.SavedBy = by
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return s, err
	}
	os.Chmod(dir, 0o755) // the root helper reads it; nothing secret in it
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := filepath.Join(dir, "."+FileName+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return s, err
	}
	return s, os.Rename(tmp, filepath.Join(dir, FileName))
}

// GetView builds the GUI view for a product's request folder.
func GetView(dir string) View {
	v := View{Installed: Installed(), CPUs: runtime.NumCPU(), Crypto: cryptoinfo.Detect()}
	v.MaxWorkers = MaxWorkers(v.CPUs)
	v.Status = ReadStatus()
	v.NICs = Inventory(v.Status)
	s, ok, _ := Load(dir)
	v.Saved = ok
	if !ok {
		s = defaults(v.Status, v.NICs)
	}
	v.Settings = s
	v.Pending = ok && s.RequestID != "" && (v.Status == nil || v.Status.RequestID != s.RequestID)
	return v
}

// defaults: what is applied now (maybe from the other product's GUI), else
// the port with the default route, prefilled with its address and gateway.
func defaults(st *Status, nics []NIC) Settings {
	if st != nil && st.Applied != nil {
		a := *st.Applied
		a.RequestID, a.SavedAt, a.SavedBy = "", 0, ""
		if a.CPUMode == "" {
			a.CPUMode = "performance" // applied before the setting existed: it polled
		}
		return a
	}
	s := Settings{RxQueues: 1, CPUMode: "balanced"}
	for _, n := range nics {
		if n.DefaultRoute && n.DPDK && len(n.Addresses) > 0 {
			s.PCI, s.Interface, s.Address, s.Gateway = n.PCI, n.Name, n.Addresses[0], n.Gateway
			break
		}
	}
	return s
}

func (n NIC) displayName() string {
	if n.Name != "" {
		return n.Name
	}
	return n.PCI
}

// ---- inventory (sysfs/procfs, read-only) ---------------------------------------------

func rd(p string) string {
	b, err := os.ReadFile(filepath.Join(sysRoot, p))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func link(p string) string {
	t, err := os.Readlink(filepath.Join(sysRoot, p))
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// Inventory lists the PCI network ports (class 0x02xxxx), including the ones
// DPDK owns (their kernel name, driver and address come from the helper's
// state and the tap twin).
func Inventory(st *Status) []NIC {
	devs, _ := os.ReadDir(filepath.Join(sysRoot, "sys/bus/pci/devices"))
	routes := defaultRoutes()
	savedPCI, savedDrv, savedIf := rd(StateDir+"/pub.pci"), rd(StateDir+"/pub.driver"), rd(StateDir+"/pub.ifname")
	var out []NIC
	for _, d := range devs {
		pci := d.Name()
		base := "sys/bus/pci/devices/" + pci
		if !strings.HasPrefix(rd(base+"/class"), "0x02") {
			continue
		}
		n := NIC{PCI: pci, Driver: link(base + "/driver"), Link: "unknown", Addresses: []string{}}
		n.KernelDriver = n.Driver
		ven, dev := strings.TrimPrefix(rd(base+"/vendor"), "0x"), strings.TrimPrefix(rd(base+"/device"), "0x")
		n.Model = pciName(ven, dev)
		if ents, _ := os.ReadDir(filepath.Join(sysRoot, base, "net")); len(ents) > 0 {
			n.Name = ents[0].Name()
		}
		if g, _ := os.ReadDir(filepath.Join(sysRoot, base, "iommu_group/devices")); len(g) > 1 {
			// bridges in the group are fine for vfio; other endpoints are not
			// Bridges are fine for vfio, and so are the other ports of the
			// same NIC (the fast path binds them together); anything else
			// in the group is not.
			slot := pci[:strings.LastIndex(pci, ".")+1]
			for _, e := range g {
				if e.Name() != pci && !strings.HasPrefix(e.Name(), slot) && !strings.HasPrefix(rd("sys/bus/pci/devices/"+e.Name()+"/class"), "0x0604") {
					n.IOMMUShared = true
				}
			}
		}
		owned := n.Driver == "vfio-pci" || n.Driver == "uio_pci_generic" || n.Driver == "igb_uio"
		if owned {
			n.InFastPath = true
			if st != nil && st.Applied != nil && st.Applied.PCI == pci {
				n.Name = st.Applied.Interface
				n.TapTwin = tapPrefix + "pub"
				if savedDrv != "" && (savedPCI == "" || savedPCI == pci) {
					n.KernelDriver = savedDrv
				} else if d := pciDrivers[ven+":"+dev]; d != "" {
					n.KernelDriver = d
				}
				if n.Name == "" && (savedPCI == "" || savedPCI == pci) {
					n.Name = savedIf
				}
			} else if drv := siblingDriver(pci); drv != "" {
				// another port of the public NIC, bound together with it
				n.KernelDriver = drv
				n.InFastPath = false
				n.Link = "unknown"
				pub := ""
				if st != nil && st.Applied != nil {
					pub = st.Applied.Interface
				}
				if pub == "" {
					pub = savedPCI
				}
				n.DPDKNote = "bound with " + pub + " (same NIC)"
			} else {
				// bound to vfio-pci by something else: known by its PCI ID;
				// the root helper refuses it if a DPDK program has it open
				n.KernelDriver = pciDrivers[ven+":"+dev]
				n.InFastPath = false
				n.Link = "unknown"
				if n.KernelDriver != "" {
					n.DPDKNote = "on " + n.Driver + " (not from TunnelLB); usable if no other DPDK program has it open"
				}
			}
		}
		netName := n.Name
		if n.TapTwin != "" {
			netName = n.TapTwin // the address lives on the tap twin now
		}
		if netName != "" && (!owned || n.TapTwin != "") {
			nb := "sys/class/net/" + netName
			n.MAC = rd(nb + "/address")
			switch rd(nb + "/carrier") {
			case "1":
				n.Link = "up"
			case "0":
				n.Link = "down"
			}
			if sp, err := strconv.Atoi(rd(nb + "/speed")); err == nil && sp > 0 {
				n.SpeedMbps = sp
			}
			if !owned {
				if q, _ := filepath.Glob(filepath.Join(sysRoot, nb, "queues/rx-*")); len(q) > 0 {
					n.RxQueues, n.RxQueuesSource = len(q), "kernel"
				}
			}
			if a := ipv4Addrs(netName); a != nil {
				n.Addresses = a
			}
			if r, ok := routes[netName]; ok {
				n.Gateway, n.DefaultRoute = r, true
			}
		}
		if owned && n.RxQueues == 0 && st != nil && st.Applied != nil && st.Applied.PCI == pci {
			n.RxQueues, n.RxQueuesSource = max(st.Applied.RxQueues, 1), "table"
		}
		note := n.DPDKNote
		n.DPDK, n.DPDKNote = dpdkSupport(n.KernelDriver)
		if n.DPDK && note != "" {
			n.DPDKNote = note
		}
		if n.RxQueues == 0 && n.DPDK {
			n.RxQueues, n.RxQueuesSource = defaultRxQueues(n.KernelDriver), "table"
		}
		applyDPDKCaps(&n)
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PCI < out[j].PCI })
	for i := range out {
		slot := out[i].PCI[:strings.LastIndex(out[i].PCI, ".")+1]
		for _, o := range out {
			if o.PCI != out[i].PCI && strings.HasPrefix(o.PCI, slot) {
				out[i].Siblings = append(out[i].Siblings, o.PCI)
			}
		}
	}
	return out
}

// siblingDriver: the kernel driver of a port the fast path bound together
// with the public port (StateDir/pub.siblings: "<pci> <driver>" lines).
func siblingDriver(pci string) string {
	for _, l := range strings.Split(rd(StateDir+"/pub.siblings"), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == pci {
			return f[1]
		}
	}
	return ""
}

// DPDK drivers that accept more than one RX queue but never program RSS, so
// every packet still lands on queue 0 (DPDK em: "No MRQ or RSS support").
var noRSSDrivers = map[string]bool{"e1000e": true, "e1000": true}

// applyDPDKCaps sets the RX-queue limit from what DPDK reported for the port
// (StateDir/caps/<pci>, written by tunnellb-dataplane); without RSS only one
// queue receives traffic.
func applyDPDKCaps(n *NIC) {
	maxQ, rss := 0, ""
	// Kernel-driven port: MSI-X shows as more than one MSI vector.
	if irqs, err := os.ReadDir(filepath.Join(sysRoot, "sys/bus/pci/devices", n.PCI, "msi_irqs")); err == nil && len(irqs) > 0 {
		n.RxInterrupts = map[bool]string{true: "yes", false: "no"}[len(irqs) > 1]
	}
	for _, l := range strings.Split(rd(StateDir+"/caps/"+n.PCI), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "rx_interrupts":
			if v == "yes" || v == "no" {
				n.RxInterrupts = v
			}
		case "max_rx_queues":
			maxQ, _ = strconv.Atoi(v)
		case "rss":
			rss = strings.TrimSpace(v)
		}
	}
	switch {
	case maxQ > 0 && (rss == "" || rss == "none") && maxQ > 1:
		n.RxQueues, n.RxQueuesSource = 1, "dpdk"
		n.RxQueuesNote = fmt.Sprintf("DPDK reports up to %d RX queues but no RSS on this port, so only 1 receives traffic", maxQ)
	case maxQ > 0:
		n.RxQueues, n.RxQueuesSource = maxQ, "dpdk"
	case n.RxQueues > 1 && noRSSDrivers[n.KernelDriver]:
		n.RxQueuesNote = fmt.Sprintf("the kernel uses %d queues, but DPDK's %s driver has no RSS, so only 1 receives traffic", n.RxQueues, n.KernelDriver)
		n.RxQueues = 1
	}
}

// defaultRxQueues: RX queue limit of a port the kernel does not drive now.
func defaultRxQueues(kdrv string) int {
	switch kdrv {
	case "ice", "i40e", "bnxt_en":
		return 64
	case "ixgbe", "igb", "igc":
		return 8
	case "ixgbevf", "iavf", "virtio-pci", "vmxnet3", "ena", "gve":
		return 4
	}
	return 1
}

func dpdkSupport(kdrv string) (bool, string) {
	if kdrv == "" {
		return false, "no kernel driver is bound; its NIC type is unknown"
	}
	note, ok := dpdkDrivers[kdrv]
	if !ok {
		return false, "DPDK has no driver for " + kdrv + " NICs"
	}
	if kdrv == "mlx5_core" {
		return false, note
	}
	return true, note
}

func ipv4Addrs(ifname string) []string {
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil
	}
	addrs, _ := ifc.Addrs()
	var out []string
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
			out = append(out, ipn.String())
		}
	}
	return out
}

// defaultRoutes maps interface -> gateway of its lowest-metric default route.
func defaultRoutes() map[string]string {
	out := map[string]string{}
	metric := map[string]int{}
	f, err := os.Open(filepath.Join(sysRoot, "proc/net/route"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 8 || fl[1] != "00000000" || fl[7] != "00000000" {
			continue
		}
		g, err := strconv.ParseUint(fl[2], 16, 32)
		if err != nil {
			continue
		}
		m, _ := strconv.Atoi(fl[6])
		if old, ok := metric[fl[0]]; ok && old <= m {
			continue
		}
		metric[fl[0]] = m
		out[fl[0]] = netip.AddrFrom4([4]byte{byte(g), byte(g >> 8), byte(g >> 16), byte(g >> 24)}).String()
	}
	return out
}

// ---- PCI names (pci.ids, when the host has it) -----------------------------------------

var (
	pciOnce  sync.Once
	pciNames map[string]string // "vvvv" and "vvvv:dddd"
)

func pciName(ven, dev string) string {
	pciOnce.Do(loadPCIIDs)
	v, d := pciNames[ven], pciNames[ven+":"+dev]
	switch {
	case v != "" && d != "":
		return v + " " + d
	case v != "":
		return v + " device " + dev
	}
	return ven + ":" + dev
}

func loadPCIIDs() {
	pciNames = map[string]string{}
	for _, p := range []string{"usr/share/misc/pci.ids", "usr/share/hwdata/pci.ids"} {
		f, err := os.Open(filepath.Join(sysRoot, p))
		if err != nil {
			continue
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		var ven string
		for sc.Scan() {
			l := sc.Text()
			if l == "" || l[0] == '#' {
				continue
			}
			if strings.HasPrefix(l, "C ") {
				break // device classes follow; not needed
			}
			switch {
			case l[0] != '\t' && len(l) > 6:
				ven = l[:4]
				pciNames[ven] = shortVendor(strings.TrimSpace(l[4:]))
			case strings.HasPrefix(l, "\t") && !strings.HasPrefix(l, "\t\t") && len(l) > 7:
				pciNames[ven+":"+l[1:5]] = strings.TrimSpace(l[5:])
			}
		}
		return
	}
}

func shortVendor(v string) string {
	for _, cut := range []string{" Corporation", " Inc.", " Technologies", " Co., Ltd."} {
		if i := strings.Index(v, cut); i > 0 {
			v = v[:i]
		}
	}
	return v
}
