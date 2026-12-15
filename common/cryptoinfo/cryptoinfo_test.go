// Organization: Data in Peta
// Author: Arpana Shrivastva

package cryptoinfo

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
)

func fakeDev(t *testing.T, root, pci, vendor, device, class, driver, vfs string) {
	t.Helper()
	d := filepath.Join(root, pci)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"vendor": vendor, "device": device, "class": class, "sriov_numvfs": vfs} {
		if v != "" {
			os.WriteFile(filepath.Join(d, k), []byte(v+"\n"), 0o644)
		}
	}
	if driver != "" {
		os.MkdirAll(filepath.Join(root, "drivers", driver), 0o755)
		os.Symlink(filepath.Join(root, "drivers", driver), filepath.Join(d, "driver"))
	}
}

func TestPCIAccelerators(t *testing.T) {
	root := t.TempDir()
	fakeDev(t, root, "0000:6b:00.0", "0x8086", "0x4940", "0x0b4000", "qat_4xxx", "0")
	fakeDev(t, root, "0000:6b:00.1", "0x8086", "0x4941", "0x0b4000", "vfio-pci", "")
	fakeDev(t, root, "0000:01:00.5", "0x1022", "0x14ca", "0x108000", "ccp", "")
	fakeDev(t, root, "0000:02:00.0", "0x8086", "0x1521", "0x020000", "igb", "") // a NIC: ignored
	got := pciAccelerators(root)
	if len(got) != 3 {
		t.Fatalf("got %d devices: %+v", len(got), got)
	}
	byPCI := map[string]Accelerator{}
	for _, a := range got {
		byPCI[a.PCI] = a
	}
	pf, vf, ccp := byPCI["0000:6b:00.0"], byPCI["0000:6b:00.1"], byPCI["0000:01:00.5"]
	if pf.Kind != "Intel QAT" || pf.Function != "physical" || !pf.DPDK || pf.Driver != "qat_4xxx" || pf.Note == "" {
		t.Fatalf("QAT PF: %+v", pf)
	}
	if vf.Function != "virtual" || vf.Driver != "vfio-pci" || !vf.DPDK {
		t.Fatalf("QAT VF: %+v", vf)
	}
	if ccp.Kind != "AMD CCP" || ccp.DPDK {
		t.Fatalf("AMD PSP/CCP (Zen 4) must be listed but not DPDK-usable: %+v", ccp)
	}
	if e := fastPathEngine(Info{Accelerators: got, AESHardware: true}); e != "Intel QAT 0000:6b:00.0 (DPDK cryptodev, async)" {
		t.Fatalf("engine: %s", e)
	}
	if e := fastPathEngine(Info{AESHardware: true, CPUFeatures: []string{"AES-NI", "VAES"}}); e != "CPU: VPP native engine (VAES, AES-NI)" {
		t.Fatalf("engine: %s", e)
	}
}

func TestDetectAndCipherName(t *testing.T) {
	in := Detect()
	if in.ProxyCipher == "" || in.ProxyOffload == "" || in.FastPathEngine == "" {
		t.Fatalf("incomplete: %+v", in)
	}
	cs := tls.ConnectionState{HandshakeComplete: true, CipherSuite: tls.TLS_AES_128_GCM_SHA256}
	if n := TLSCipher(cs); n != "AES_128_GCM_SHA256" {
		t.Fatalf("cipher name %q", n)
	}
	if TLSCipher(tls.ConnectionState{}) != "" {
		t.Fatal("no handshake must give an empty name")
	}
}
