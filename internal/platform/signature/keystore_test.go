package signature

import (
	"testing"

	"github.com/coindcx/dcx-auth-go/internal/config"
)

func TestSignatureKeyStoreRotation(t *testing.T) {
	keyStore, err := LoadKeyStore([]config.SignatureSecretConfig{
		{Kid: "sig-a", Secret: "secret-a"},
		{Kid: "sig-b", Secret: "secret-b"},
	}, "sig-a")
	if err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"user":{"email":"a@b.com"}}`)

	digestA, _, err := keyStore.SignBodyHMAC(body, "sig-a")
	if err != nil {
		t.Fatal(err)
	}
	digestB, _, err := keyStore.SignBodyHMAC(body, "sig-b")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := keyStore.VerifyBodyHMAC(body, digestA, ""); err != nil {
		t.Fatalf("active secret should verify: %v", err)
	}
	if matchedKid, err := keyStore.VerifyBodyHMAC(body, digestB, "sig-b"); err != nil || matchedKid != "sig-b" {
		t.Fatalf("previous secret should verify during rotation, kid=%s err=%v", matchedKid, err)
	}
	if _, err := keyStore.VerifyBodyHMAC(body, "deadbeef", ""); err == nil {
		t.Fatal("expected mismatch")
	}
}
