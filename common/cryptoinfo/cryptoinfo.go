// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package cryptoinfo reports what this host offers to speed up encryption:
// CPU crypto instructions (used by the proxy engine through Go's crypto
// assembly) and crypto accelerators such as Intel QAT or the AMD CCP (usable
// by the fast path through DPDK crypto drivers). Server and agent show it in
// their GUIs, next to the cipher each tunnel negotiated.
package cryptoinfo

import (
	"bufio"
	"crypto/tls"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/cpu"
)

// Accelerator is one crypto device on the PCI bus.
type Accelerator struct {
	Kind     string `json:"kind"`             // "Intel QAT", "AMD CCP", "crypto accelerator"
	Model    string `json:"model"`            // e.g. "4xxx (Sapphire Rapids)"
	PCI      string `json:"pci"`              // 0000:6b:00.0
	ID       string `json:"id"`               // vendor:device
	Function string `json:"function"`         // "physical" or "virtual"
	Driver   string `json:"driver,omitempty"` // kernel driver bound now (qat_4xxx, vfio-pci, ccp, ...)
	VFs      int    `json:"vfs,omitempty"`    // virtual functions enabled on a physical function
	DPDK     bool   `json:"dpdk"`             // a DPDK crypto driver supports this device
	Note     string `json:"note,omitempty"`
}

// Info is the whole report.
type Info struct {
	Arch           string        `json:"arch"`
	CPUModel       string        `json:"cpu_model,omitempty"`
	CPUFeatures    []string      `json:"cpu_features"` // crypto-related instructions present
	AESHardware    bool          `json:"aes_hardware"` // AES-GCM runs on CPU instructions
	Accelerators   []Accelerator `json:"accelerators"`
	KernelDrivers  []string      `json:"kernel_drivers,omitempty"` // kernel crypto drivers of accelerators (/proc/crypto)
	ProxyCipher    string        `json:"proxy_cipher"`             // what the proxy engine prefers on this host
	ProxyOffload   string        `json:"proxy_offload"`            // how the proxy engine's encryption is accelerated
	FastPathEngine string        `json:"fast_path_engine"`         // what the fast path's crypto would use
}

var (
	once sync.Once
	info Info
)

// Detect returns the report (computed once; hardware does not change at run time).
func Detect() Info {
	once.Do(func() { info = detect() })
	return info
}

func detect() Info {
	in := Info{Arch: runtime.GOARCH, CPUFeatures: []string{}, Accelerators: []Accelerator{}}
	flags := cpuinfoFlags()
	add := func(ok bool, name string) {
		if ok {
			in.CPUFeatures = append(in.CPUFeatures, name)
		}
	}
	switch runtime.GOARCH {
	case "amd64", "386":
		add(cpu.X86.HasAES, "AES-NI")
		add(cpu.X86.HasPCLMULQDQ, "PCLMULQDQ")
		add(cpu.X86.HasAVX512VAES || flags["vaes"], "VAES")
		add(cpu.X86.HasAVX512VPCLMULQDQ || flags["vpclmulqdq"], "VPCLMULQDQ")
		add(flags["sha_ni"], "SHA-NI")
		add(cpu.X86.HasAVX2, "AVX2")
		add(cpu.X86.HasAVX512F, "AVX-512")
		in.AESHardware = cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
	case "arm64":
		add(cpu.ARM64.HasAES, "AES")
		add(cpu.ARM64.HasPMULL, "PMULL")
		add(cpu.ARM64.HasSHA2, "SHA2")
		add(cpu.ARM64.HasSHA512, "SHA512")
		in.AESHardware = cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	}
	in.CPUModel = cpuModel()
	if runtime.GOOS == "linux" {
		in.Accelerators = pciAccelerators("/sys/bus/pci/devices")
		in.KernelDrivers = kernelDrivers("/proc/crypto")
	}
	if in.AESHardware {
		in.ProxyCipher = "AES-GCM"
		in.ProxyOffload = "CPU AES instructions (" + strings.Join(in.CPUFeatures, ", ") + ")"
	} else {
		in.ProxyCipher = "ChaCha20-Poly1305"
		in.ProxyOffload = "none: this CPU (or its hypervisor) exposes no AES instructions, so encryption runs in software; ChaCha20-Poly1305 is preferred"
	}
	in.FastPathEngine = fastPathEngine(in)
	return in
}

// fastPathEngine names what VPP's crypto would use on this host: a DPDK
// crypto device (QAT, CCP) first, then VPP's native engine on the CPU's
// AES instructions, then OpenSSL.
func fastPathEngine(in Info) string {
	for _, a := range in.Accelerators {
		if a.DPDK {
			return a.Kind + " " + a.PCI + " (DPDK cryptodev, async)"
		}
	}
	switch {
	case in.AESHardware && contains(in.CPUFeatures, "VAES"):
		return "CPU: VPP native engine (VAES, AES-NI)"
	case in.AESHardware:
		return "CPU: VPP native engine (AES-NI)"
	default:
		return "software: OpenSSL (no AES instructions)"
	}
}

// TLSCipher names the cipher of a TLS connection ("" when not TLS).
func TLSCipher(cs tls.ConnectionState) string {
	if !cs.HandshakeComplete {
		return ""
	}
	return strings.TrimPrefix(tls.CipherSuiteName(cs.CipherSuite), "TLS_")
}

// ---- accelerators -------------------------------------------------------------------------

type devID struct {
	kind, model, function string
	dpdk                  bool
}

// Intel QAT physical/virtual functions (DPDK crypto_qat supports all of
// them) and the AMD CCP generations DPDK's crypto_ccp supports.
var known = map[string]devID{
	"8086:0435": {"Intel QAT", "DH895xCC", "physical", true},
	"8086:0443": {"Intel QAT", "DH895xCC", "virtual", true},
	"8086:37c8": {"Intel QAT", "C62x", "physical", true},
	"8086:37c9": {"Intel QAT", "C62x", "virtual", true},
	"8086:19e2": {"Intel QAT", "C3xxx", "physical", true},
	"8086:19e3": {"Intel QAT", "C3xxx", "virtual", true},
	"8086:18ee": {"Intel QAT", "200xx", "physical", true},
	"8086:18ef": {"Intel QAT", "200xx", "virtual", true},
	"8086:18a0": {"Intel QAT", "C4xxx", "physical", true},
	"8086:18a1": {"Intel QAT", "C4xxx", "virtual", true},
	"8086:4940": {"Intel QAT", "4xxx (Sapphire / Emerald Rapids)", "physical", true},
	"8086:4941": {"Intel QAT", "4xxx (Sapphire / Emerald Rapids)", "virtual", true},
	"8086:4942": {"Intel QAT", "401xx", "physical", true},
	"8086:4943": {"Intel QAT", "401xx", "virtual", true},
	"8086:4944": {"Intel QAT", "402xx", "physical", true},
	"8086:4945": {"Intel QAT", "402xx", "virtual", true},
	"8086:4946": {"Intel QAT", "420xx (Granite Rapids)", "physical", true},
	"8086:4947": {"Intel QAT", "420xx (Granite Rapids)", "virtual", true},
	"1022:1456": {"AMD CCP", "Zen (CCP v5a)", "physical", true},
	"1022:1468": {"AMD CCP", "Zen (CCP v5b)", "physical", true},
}

func pciAccelerators(root string) []Accelerator {
	out := []Accelerator{}
	ents, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	for _, e := range ents {
		d := filepath.Join(root, e.Name())
		vendor, device, class := readHex(d, "vendor"), readHex(d, "device"), readHex(d, "class")
		id := vendor + ":" + device
		k, isKnown := known[id]
		// PCI class 0x10: encryption controllers (AMD PSP/CCP, others)
		if !isKnown && !strings.HasPrefix(class, "10") {
			continue
		}
		a := Accelerator{PCI: e.Name(), ID: id, Driver: driverOf(d)}
		if isKnown {
			a.Kind, a.Model, a.Function, a.DPDK = k.kind, k.model, k.function, k.dpdk
		} else if vendor == "1022" {
			a.Kind, a.Model, a.Function = "AMD CCP", "PSP / crypto coprocessor", "physical"
			a.Note = "this generation is not supported by DPDK's crypto_ccp driver; the kernel uses it for platform security"
		} else {
			a.Kind, a.Model, a.Function = "crypto accelerator", "class "+class, "physical"
		}
		if n, err := strconv.Atoi(readStr(d, "sriov_numvfs")); err == nil {
			a.VFs = n
		}
		if a.Kind == "Intel QAT" && a.Function == "physical" && a.VFs == 0 {
			a.Note = "enable virtual functions (sriov_numvfs) and bind them to vfio-pci for DPDK"
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PCI < out[j].PCI })
	return out
}

func kernelDrivers(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(k) != "driver" {
			continue
		}
		v = strings.TrimSpace(v)
		if l := strings.ToLower(v); strings.Contains(l, "qat") || strings.Contains(l, "ccp") || strings.Contains(l, "caam") || strings.Contains(l, "nitrox") {
			seen[v] = true
		}
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// ---- small helpers ---------------------------------------------------------------------

func readStr(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readHex(dir, name string) string { return strings.TrimPrefix(readStr(dir, name), "0x") }

func driverOf(dir string) string {
	p, err := os.Readlink(filepath.Join(dir, "driver"))
	if err != nil {
		return ""
	}
	return filepath.Base(p)
}

func cpuinfoFlags() map[string]bool {
	m := map[string]bool{}
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok && (strings.TrimSpace(k) == "flags" || strings.TrimSpace(k) == "Features") {
			for _, w := range strings.Fields(v) {
				m[w] = true
			}
			break
		}
	}
	return m
}

func cpuModel() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok && strings.TrimSpace(k) == "model name" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// TunnelOffload says how this host accelerates the encryption of a QUIC /
// TLS tunnel that negotiated cipher (the proxy engine; Go's crypto uses
// CPU instructions only, never a QAT).
func TunnelOffload(cipher string) string {
	in := Detect()
	switch {
	case cipher == "":
		return ""
	case strings.Contains(cipher, "AES") && in.AESHardware:
		return "CPU AES instructions"
	case strings.Contains(cipher, "AES"):
		return "software (no AES instructions on this host)"
	case strings.Contains(cipher, "CHACHA"):
		return "software (ChaCha20-Poly1305)"
	default:
		return "software"
	}
}

// ---- tunnel security profiles --------------------------------------------------------------

// Security profiles an agent chooses per server when it registers. The bulk
// cipher of QUIC / TLS tunnels is picked by Go's TLS 1.3 from the hardware of
// both ends (AES-128-GCM with AES instructions on both, else
// ChaCha20-Poly1305): TLS 1.3 cipher suites are not configurable in Go, so
// AES-256-GCM needs the IPsec/ESP tunnel type (fast path).
const (
	ProfileNone         = "none"          // default for new agents: tunnel only, service data not encrypted (lowest CPU)
	ProfileFast         = "fast"          // encrypted, fastest: X25519+ML-KEM-768 hybrid, hardware-chosen cipher
	ProfilePQ1024       = "pq1024"        // ML-KEM-1024 key exchange (hybrid with P-384, or pure)
	ProfilePQ1024AES256 = "pq1024-aes256" // ML-KEM-1024 + AES-256-GCM: IPsec/ESP tunnels only
)

// Profile describes one choice for the GUIs and the CLI.
type Profile struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	KeyExch   string `json:"key_exchange"`
	Cipher    string `json:"cipher"`
	Available bool   `json:"available"`
	Note      string `json:"note,omitempty"`
}

// Profiles lists the choices, the default (no encryption, lowest CPU) first.
func Profiles() []Profile {
	return []Profile{
		{ProfileNone, "No encryption (tunnel only)", "X25519 + ML-KEM-768 hybrid (control channel)", "none for service data", true,
			"lowest CPU on both ends; the control channel stays mutual-TLS, service data crosses the network unencrypted"},
		{ProfileFast, "Encrypted, fastest", "X25519 + ML-KEM-768 hybrid", "AES-128-GCM on AES hardware, else ChaCha20-Poly1305", true,
			"post-quantum key exchange; the cipher both CPUs run fastest"},
		{ProfilePQ1024, "Post-quantum ML-KEM-1024", "P-384 + ML-KEM-1024 hybrid (or ML-KEM-1024)", "AES-128-GCM on AES hardware, else ChaCha20-Poly1305", true,
			"stronger key exchange; costs only at connect / reconnect"},
		{ProfilePQ1024AES256, "ML-KEM-1024 + AES-256-GCM", "ML-KEM-1024", "AES-256-GCM", false,
			"needs the IPsec/ESP tunnel type (fast path); QUIC and TLS tunnels cannot force AES-256 in TLS 1.3"},
	}
}

// NormProfile checks a profile name; "" (unset: the agent's default data
// mode decides) is kept.
func NormProfile(p string) (string, error) {
	switch p {
	case "", ProfileNone, ProfileFast, ProfilePQ1024:
		return p, nil
	case ProfilePQ1024AES256:
		return "", errProfile("ML-KEM-1024 + AES-256-GCM needs the IPsec/ESP tunnel type (fast path), which is not available yet; QUIC and TLS tunnels use " + ProfilePQ1024)
	}
	return "", errProfile("security must be " + ProfileNone + ", " + ProfileFast + " or " + ProfilePQ1024)
}

type errProfile string

func (e errProfile) Error() string { return string(e) }

// PQGroups are the only key exchanges server and agent accept for their
// own connections (tunnel, enrollment, join): post-quantum ML-KEM, hybrid
// with a classical curve first. A peer that offers only classical groups
// (X25519, P-256, ...) is refused, so recorded traffic stays safe from a
// future quantum computer. (Certificates still sign with ECDSA: Go's TLS
// has no post-quantum signatures yet; signatures only matter at connect.)
var PQGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

// CurvesFor gives the TLS key-exchange groups of a profile: post-quantum
// only, ML-KEM-1024 for pq1024.
func CurvesFor(p string) []tls.CurveID {
	if p == ProfilePQ1024 {
		return []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}
	}
	return PQGroups
}

// KeyExchange names the group a TLS connection used ("" when not TLS).
func KeyExchange(cs tls.ConnectionState) string {
	if !cs.HandshakeComplete || cs.CurveID == 0 {
		return ""
	}
	return cs.CurveID.String()
}
