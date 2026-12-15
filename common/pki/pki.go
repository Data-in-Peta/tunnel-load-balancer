// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package pki is TunnelLB's small certificate authority.
//
// The server owns a private ECDSA P-256 CA. It issues the server's own
// certificate for the tunnel and management ports, and signs client
// certificates from CSRs: an agent generates its key on its own host and the
// key never leaves it. Agents trust only this CA, which they pin by the
// SHA-256 of its SubjectPublicKeyInfo during enrollment.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// CA holds the signing certificate and key.
type CA struct {
	Cert    *x509.Certificate
	Key     crypto.Signer
	CertPEM []byte
	dir     string

	mu        sync.Mutex
	hostCerts map[string]*tls.Certificate
}

// LoadOrCreateCA loads dir/ca.crt + dir/ca.key, creating them if absent.
func LoadOrCreateCA(dir, org string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	crtPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if _, err := os.Stat(crtPath); errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		tmpl := &x509.Certificate{
			SerialNumber:          randSerial(),
			Subject:               pkix.Name{CommonName: org + " TunnelLB CA", Organization: []string{org}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLenZero:        true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		if err := writeKey(keyPath, key); err != nil {
			return nil, err
		}
		if err := os.WriteFile(crtPath, pemCert(der), 0o644); err != nil {
			return nil, err
		}
	}
	certPEM, err := os.ReadFile(crtPath)
	if err != nil {
		return nil, err
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := ReadKey(keyPath)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key, CertPEM: certPEM, dir: dir, hostCerts: map[string]*tls.Certificate{}}, nil
}

// Pin returns the hex SHA-256 of the CA's SubjectPublicKeyInfo.
func (ca *CA) Pin() string { return SPKIPin(ca.Cert) }

// SPKIPin returns the hex SHA-256 of a certificate's SubjectPublicKeyInfo.
func SPKIPin(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}

// Pool returns a cert pool holding only this CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// ServerCert returns (and caches on disk) the server certificate for the
// given names. It is reissued when the names change or it nears expiry.
func (ca *CA) ServerCert(names []string) (tls.Certificate, error) {
	names = normNames(append([]string{"localhost", "127.0.0.1", "::1"}, names...))
	crtPath, keyPath := filepath.Join(ca.dir, "server.crt"), filepath.Join(ca.dir, "server.key")
	if c, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		if leaf != nil && time.Until(leaf.NotAfter) > 30*24*time.Hour && sameNames(leaf, names) &&
			leaf.CheckSignatureFrom(ca.Cert) == nil {
			c.Certificate = append(c.Certificate, ca.Cert.Raw)
			return c, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: "tunnellb-server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	addNames(tmpl, names)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writeKey(keyPath, key); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(crtPath, pemCert(der), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: key}, nil
}

// HostCert returns an in-memory certificate for a public hostname signed by
// this CA. It is the fallback for HTTPS routes without a configured or ACME
// certificate (browsers will not trust it).
func (ca *CA) HostCert(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.hostCerts[host]; ok && time.Until(c.Leaf.NotAfter) > 24*time.Hour {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 3, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	addNames(tmpl, []string{host})
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	c := &tls.Certificate{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: key, Leaf: leaf}
	ca.hostCerts[host] = c
	return c, nil
}

// SignClientCSR verifies a CSR and issues a client certificate whose
// CommonName is the client ID.
func (ca *CA) SignClientCSR(csrPEM []byte, clientID string, lifetime time.Duration) (*x509.Certificate, []byte, error) {
	blk, _ := pem.Decode(csrPEM)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return nil, nil, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("CSR signature: %w", err)
	}
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return nil, nil, errors.New("ECDSA key too small")
		}
	default:
		return nil, nil, errors.New("only ECDSA P-256/P-384 client keys are accepted")
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: clientID, Organization: []string{"tunnellb-client"}},
		NotBefore:    time.Now().Add(-10 * time.Minute),
		NotAfter:     time.Now().Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, pemCert(der), nil
}

// SerialHex formats a serial number for storage.
func SerialHex(c *x509.Certificate) string { return hex.EncodeToString(c.SerialNumber.Bytes()) }

// ---- agent-side helpers -----------------------------------------------------

// NewKeyAndCSR creates a P-256 key and a CSR for it.
func NewKeyAndCSR(commonName string) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := CSRForKey(key, commonName)
	return key, csr, err
}

// CSRForKey creates a CSR for an existing key.
func CSRForKey(key crypto.Signer, commonName string) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// VerifyPinnedChain checks that the presented chain is valid for serverName
// and anchored at a CA whose SPKI hash equals pin. Used before the agent has
// the CA certificate (enrollment).
func VerifyPinnedChain(rawCerts [][]byte, pin, serverName string) (*x509.Certificate, error) {
	if len(rawCerts) < 2 {
		return nil, errors.New("server sent no CA certificate")
	}
	certs := make([]*x509.Certificate, len(rawCerts))
	for i, r := range rawCerts {
		c, err := x509.ParseCertificate(r)
		if err != nil {
			return nil, err
		}
		certs[i] = c
	}
	var ca *x509.Certificate
	for _, c := range certs[1:] {
		if c.IsCA && strings.EqualFold(SPKIPin(c), pin) {
			ca = c
		}
	}
	if ca == nil {
		return nil, errors.New("server CA does not match the pinned fingerprint in the enrollment token")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	opts := x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if serverName != "" {
		opts.DNSName = serverName
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return nil, err
	}
	return ca, nil
}

// ---- PEM helpers ------------------------------------------------------------

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// PEMCert encodes a DER certificate.
func PEMCert(der []byte) []byte { return pemCert(der) }

// ParseCertPEM parses the first certificate in a PEM blob.
func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate PEM")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// WriteKey stores an EC private key with mode 0600.
func WriteKey(path string, key *ecdsa.PrivateKey) error { return writeKey(path, key) }

func writeKey(path string, key *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadKey loads a PEM EC or PKCS#8 private key.
func ReadKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no key PEM in " + path)
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("unsupported key type")
	}
	return s, nil
}

func randSerial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n.Add(n, big.NewInt(1))
}

func addNames(t *x509.Certificate, names []string) {
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else if n != "" {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
}

func normNames(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range in {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func sameNames(c *x509.Certificate, names []string) bool {
	var have []string
	have = append(have, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		have = append(have, ip.String())
	}
	have = normNames(have)
	if len(have) != len(names) {
		return false
	}
	for i := range have {
		if have[i] != names[i] {
			return false
		}
	}
	return true
}

// PairCode is the short code an agent and a server both show for a join
// request: it covers the server CA the agent saw and the agent's key, so a
// machine in the middle (another CA or another key) shows a different code.
func PairCode(caPin, keyPin string) string {
	h := sha256.Sum256([]byte("tunnellb-pair/1\x00" + strings.ToLower(caPin) + "\x00" + strings.ToLower(keyPin)))
	const alpha = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" // no 0/O, 1/I
	var b strings.Builder
	for i := 0; i < 8; i++ {
		if i == 4 {
			b.WriteByte('-')
		}
		b.WriteByte(alpha[h[i]&31])
	}
	return b.String()
}

// CSRKeyPin parses a PEM CSR, checks its signature and returns its key's pin.
func CSRKeyPin(csrPEM []byte) (string, error) {
	blk, _ := pem.Decode(csrPEM)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return "", errors.New("not a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return "", err
	}
	return PublicKeyPin(csr.PublicKey)
}

// PublicKeyPin is the SPKI pin of a public key (same form as SPKIPin).
func PublicKeyPin(pub any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}
