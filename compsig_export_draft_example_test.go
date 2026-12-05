package examples_test

import (
	"fmt"

	"github.com/jwx-go/compsig/v4"
)

func Example_compsig_export_draft() {
	// draft-07 adds ML-DSA-65-ES384 and uses DER for its ECDSA private key.
	alg := compsig.MLDSA65ES384()
	key, err := compsig.GenerateKey(alg)
	if err != nil {
		fmt.Printf("failed to generate key: %s\n", err)
		return
	}
	// MarshalBinary keeps the older raw scalar encoding. MarshalDraftBinary
	// returns the draft encoding also used in the private JWK's priv field.
	draft, err := key.MarshalDraftBinary()
	if err != nil {
		fmt.Printf("failed to encode key: %s\n", err)
		return
	}
	// NewPrivateKey accepts both encodings for migration of stored keys.
	restored, err := compsig.NewPrivateKey(alg, draft)
	if err != nil {
		fmt.Printf("failed to restore key: %s\n", err)
		return
	}
	fmt.Printf("same key: %t\n", key.Equal(restored))
	// OUTPUT:
	// same key: true
}
