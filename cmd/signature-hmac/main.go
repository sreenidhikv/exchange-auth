// Command signature-hmac prints X-Signature for a JSON body.
//
//	go run ./cmd/signature-hmac -kid sig-2024-a -secret '...' -body '{"user":{...}}'
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/coindcx/dcx-auth-go/internal/platform/signature"
)

func main() {
	secret := flag.String("secret", "signature_hmac_secret_dev_only_change_me", "HMAC secret for this kid")
	kid := flag.String("kid", "sig-2024-a", "signature kid (for client header X-Signature-Kid)")
	body := flag.String("body", "", "raw JSON body")
	flag.Parse()
	if *body == "" {
		fmt.Fprintln(os.Stderr, "missing -body")
		os.Exit(1)
	}
	digest, err := signature.ComputeBodyHMAC([]byte(*body), *secret)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%s\n", digest)
	fmt.Fprintf(os.Stderr, "kid=%s (send as X-Signature-Kid)\n", *kid)
}
