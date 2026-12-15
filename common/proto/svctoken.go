// Organization: Data in Peta
// Author: Arpana Shrivastva

package proto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// Service tokens (pre-shared keys). The server creates one secret per
// client and service when it grants the service, and shows it once as
//
//	tlbs1.<service>.<64 hex digits>
//
// The operator enters it at the agent. The token itself never crosses the
// tunnel: on each registration the agent proves it knows the key with an
// HMAC bound to the tunnel session, and the server answers with its own
// HMAC, so each side checks the other before the service carries traffic.

// ServiceTokenPrefix starts every service token.
const ServiceTokenPrefix = "tlbs1."

var svcTokenRe = regexp.MustCompile(`^tlbs1\.([a-zA-Z0-9][a-zA-Z0-9._-]{0,62})\.([0-9a-f]{64})$`)

// FormatServiceToken builds the token text from a service name and key (hex).
func FormatServiceToken(service, keyHex string) string {
	return ServiceTokenPrefix + service + "." + keyHex
}

// ParseServiceToken splits a token into its service name and key (hex).
func ParseServiceToken(tok string) (service, keyHex string, err error) {
	m := svcTokenRe.FindStringSubmatch(strings.TrimSpace(tok))
	if m == nil {
		return "", "", errors.New("not a service token (tlbs1.<service>.<64 hex digits>)")
	}
	return m[1], m[2], nil
}

// ServiceProof is HMAC-SHA256(key, role|session|client|service) in hex.
// role is "agent" for the agent's proof and "server" for the server's.
func ServiceProof(keyHex, role, sessionID, clientID, service string) string {
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("tunnellb-service-proof\x00" + role + "\x00" + sessionID + "\x00" + clientID + "\x00" + service))
	return hex.EncodeToString(m.Sum(nil))
}

// ProofEqual compares two proofs in constant time.
func ProofEqual(a, b string) bool {
	return a != "" && hmac.Equal([]byte(a), []byte(b))
}
