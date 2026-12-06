//go:build go1.27

package examples_test

import (
	"crypto"
	"crypto/mldsa"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
)

// opaqueMLDSASigner exposes only crypto.Signer, as a remote signer might.
type opaqueMLDSASigner struct{ crypto.Signer }

func Example_mldsa_crypto_signer() {
	// The signer must expose an ML-DSA-65 public key, matching the JWS
	// algorithm. A remote implementation can keep its private key elsewhere.
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		fmt.Printf("failed to generate key: %s\n", err)
		return
	}
	signer := opaqueMLDSASigner{Signer: key}

	// jws passes the unhashed JWS signing input to crypto.Signer.Sign.
	signed, err := jws.Sign([]byte("Hello from ML-DSA signer!"), jws.WithKey(jwa.MLDSA65(), signer))
	if err != nil {
		fmt.Printf("failed to sign: %s\n", err)
		return
	}

	// Verification can use the same opaque signer; jws extracts its public key.
	verified, err := jws.Verify(signed, jws.WithKey(jwa.MLDSA65(), signer))
	if err != nil {
		fmt.Printf("failed to verify: %s\n", err)
		return
	}
	fmt.Printf("%s\n", verified)
	// OUTPUT:
	// Hello from ML-DSA signer!
}
