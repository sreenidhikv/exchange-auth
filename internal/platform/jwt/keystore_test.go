package jwt

import (
	"testing"

	"github.com/coindcx/dcx-auth-go/internal/config"
	jwtlib "github.com/golang-jwt/jwt/v5"
)

func TestMintSessionTokenHasKidAndClaims(t *testing.T) {
	keyStore, err := LoadKeyStore(
		[]config.SignatureSecretConfig{{Kid: "jwt-a", Secret: "test-secret"}},
		"jwt-a",
		"36h",
		"10d",
	)
	if err != nil {
		t.Fatal(err)
	}

	tokenString, sessionID, expiresAt, err := keyStore.MintSessionToken(
		"user-1", "web", "UA", "127.0.0.1", "IN", true,
	)
	if err != nil {
		t.Fatal(err)
	}
	if sessionID == "" {
		t.Fatal("expected session id")
	}
	if expiresAt.IsZero() {
		t.Fatal("expected expires at")
	}

	parsed, err := jwtlib.ParseWithClaims(tokenString, &SessionClaims{}, func(token *jwtlib.Token) (any, error) {
		return []byte("test-secret"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := parsed.Claims.(*SessionClaims)
	if !ok || !parsed.Valid {
		t.Fatal("invalid claims")
	}
	if claims.UserID != "user-1" || claims.SessionID != sessionID {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if parsed.Header["kid"] != "jwt-a" {
		t.Fatalf("kid=%v", parsed.Header["kid"])
	}
	if parsed.Method.Alg() != "HS256" {
		t.Fatalf("alg=%s", parsed.Method.Alg())
	}
}
