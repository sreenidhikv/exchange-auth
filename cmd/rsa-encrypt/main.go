// Command rsa-encrypt prints kid.<base64> ciphertext for a plaintext field (RSA-OAEP-SHA256).
//
//	go run ./cmd/rsa-encrypt -public keys/rsa-2024-a.pub.pem -kid 2024-a -text 'ok@coindcx.com'
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
)

func main() {
	publicKeyPath := flag.String("public", "keys/rsa-2024-a.pub.pem", "RSA public PEM path")
	kid := flag.String("kid", "2024-a", "encryption kid prefix")
	text := flag.String("text", "", "plaintext to encrypt")
	flag.Parse()
	if *text == "" {
		fmt.Fprintln(os.Stderr, "missing -text")
		os.Exit(1)
	}

	pemBytes, err := os.ReadFile(*publicKeyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		fmt.Fprintln(os.Stderr, "no PEM block")
		os.Exit(1)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	publicKey, ok := parsed.(*rsa.PublicKey)
	if !ok {
		fmt.Fprintln(os.Stderr, "not RSA public key")
		os.Exit(1)
	}

	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, publicKey, []byte(*text), nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%s.%s\n", *kid, base64.StdEncoding.EncodeToString(ciphertext))
}
