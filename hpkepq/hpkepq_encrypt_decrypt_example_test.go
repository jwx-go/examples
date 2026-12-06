package examples_test

import (
	"fmt"

	"github.com/jwx-go/hpkepq/v4"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

func Example_hpkepq_encrypt_decrypt() {
	// HPKE-9-KE combines ML-KEM-768 and X25519. The draft is experimental,
	// so its algorithm names, key formats, and messages can change.
	key, err := hpkepq.GenerateKey(hpkepq.HPKE9KE())
	if err != nil {
		fmt.Printf("failed to generate key: %s\n", err)
		return
	}

	// Publish the public JWK to the sender; its alg identifies this suite.
	public, err := jwk.Import[jwk.Key](key.PublicKey())
	if err != nil {
		fmt.Printf("failed to import public key: %s\n", err)
		return
	}

	encrypted, err := jwe.Encrypt([]byte("Hello, post-quantum HPKE!"), jwe.WithKey(hpkepq.HPKE9KE(), public))
	if err != nil {
		fmt.Printf("failed to encrypt: %s\n", err)
		return
	}

	// The recipient keeps the private key and uses it to decrypt the JWE.
	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(hpkepq.HPKE9KE(), key))
	if err != nil {
		fmt.Printf("failed to decrypt: %s\n", err)
		return
	}
	fmt.Printf("%s\n", decrypted)
	// OUTPUT:
	// Hello, post-quantum HPKE!
}
