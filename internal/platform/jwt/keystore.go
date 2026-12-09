package jwt

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/config"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// SessionClaims is the Auth session access token (HS256 + kid).
type SessionClaims struct {
	CoinDCXID       string  `json:"coindcx_id"`
	UserID          string  `json:"user_id"`
	SessionID       string  `json:"sessionId"`
	Source          string  `json:"s"`
	UserAgent       string  `json:"userAgent,omitempty"`
	SourceIP        string  `json:"sip,omitempty"`
	SourceCountry   string  `json:"scountry,omitempty"`
	PortfolioFactor float64 `json:"portfolioFactor"`
	jwt.RegisteredClaims
}

type secretMaterial struct {
	Kid    string
	Secret string
}

// KeyStore mints/verifies session JWTs with rotatable HMAC kids.
type KeyStore struct {
	mu           sync.RWMutex
	secretsByKid map[string]secretMaterial
	activeKid    string
	expiryWeb    time.Duration
	expiryApp    time.Duration
}

func LoadKeyStore(
	secrets []config.SignatureSecretConfig,
	activeKid, expiryWeb, expiryApp string,
) (*KeyStore, error) {
	if len(secrets) == 0 {
		return nil, fmt.Errorf("jwt: at least one jwt_secrets entry required")
	}

	keyStore := &KeyStore{
		secretsByKid: make(map[string]secretMaterial, len(secrets)),
		activeKid:    activeKid,
	}

	for _, secretConfig := range secrets {
		if strings.TrimSpace(secretConfig.Kid) == "" {
			return nil, fmt.Errorf("jwt: kid required")
		}
		if secretConfig.Secret == "" {
			return nil, fmt.Errorf("jwt: secret required for kid %s", secretConfig.Kid)
		}
		keyStore.secretsByKid[secretConfig.Kid] = secretMaterial{
			Kid:    secretConfig.Kid,
			Secret: secretConfig.Secret,
		}
	}

	if keyStore.activeKid == "" {
		keyStore.activeKid = secrets[0].Kid
	}
	if _, ok := keyStore.secretsByKid[keyStore.activeKid]; !ok {
		return nil, fmt.Errorf("jwt: active_jwt_kid %q not in jwt_secrets", keyStore.activeKid)
	}

	var err error
	keyStore.expiryWeb, err = parseExpiry(expiryWeb)
	if err != nil {
		return nil, fmt.Errorf("jwt: jwt_expiry_web: %w", err)
	}
	keyStore.expiryApp, err = parseExpiry(expiryApp)
	if err != nil {
		return nil, fmt.Errorf("jwt: jwt_expiry_app: %w", err)
	}
	return keyStore, nil
}

// parseExpiry accepts Go durations plus day suffix (e.g. 10d → 240h).
func parseExpiry(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if strings.HasSuffix(value, "d") {
		days := strings.TrimSuffix(value, "d")
		parsed, err := time.ParseDuration(days + "h")
		if err != nil {
			return 0, err
		}
		return parsed * 24, nil
	}
	return time.ParseDuration(value)
}

func (keyStore *KeyStore) ActiveKid() string {
	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()
	return keyStore.activeKid
}

// MintSessionToken builds an HS256 access JWT for a newly authenticated user.
// expiresAt is also returned so the devices row can store session_expire_at.
func (keyStore *KeyStore) MintSessionToken(
	userID, source, userAgent, sourceIP, sourceCountry string,
	isWeb bool,
) (tokenString string, sessionID string, expiresAt time.Time, err error) {
	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()

	material, ok := keyStore.secretsByKid[keyStore.activeKid]
	if !ok {
		return "", "", time.Time{}, fmt.Errorf("jwt: active kid missing")
	}

	expiry := keyStore.expiryApp
	if isWeb {
		expiry = keyStore.expiryWeb
	}
	now := time.Now().UTC()
	expiresAt = now.Add(expiry)
	sessionID = uuid.NewString()

	claims := SessionClaims{
		CoinDCXID:       userID,
		UserID:          userID,
		SessionID:       sessionID,
		Source:          source,
		UserAgent:       userAgent,
		SourceIP:        sourceIP,
		SourceCountry:   sourceCountry,
		PortfolioFactor: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        sessionID,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["kid"] = material.Kid

	signed, err := token.SignedString([]byte(material.Secret))
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("jwt: sign: %w", err)
	}
	return signed, sessionID, expiresAt, nil
}
