// Organization: Data in Peta
// Author: Arpana Shrivastva

package agent

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
)

func pemKey(k crypto.Signer) []byte {
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil
	}
	der, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}
