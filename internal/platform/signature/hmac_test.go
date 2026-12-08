package signature

import "testing"

func TestComputeBodyHMACStable(t *testing.T) {
	secret := "test-secret"
	bodyA := []byte(`{"user":{"email":"a@b.com","purpose":"email_verification"}}`)
	bodyB := []byte(`{"user":{"purpose":"email_verification","email":"a@b.com"}}`)

	hashA, err := ComputeBodyHMAC(bodyA, secret)
	if err != nil {
		t.Fatal(err)
	}
	hashB, err := ComputeBodyHMAC(bodyB, secret)
	if err != nil {
		t.Fatal(err)
	}
	if hashA != hashB {
		t.Fatalf("expected stable hmac, got %s vs %s", hashA, hashB)
	}
}
