package signature

import (
	"fmt"
	"strings"
	"sync"

	"github.com/coindcx/dcx-auth-go/internal/config"
)

// SecretMaterial is one versioned HMAC signing secret.
type SecretMaterial struct {
	Kid    string
	Secret string
}

// KeyStore holds current + previous HMAC secrets for zero-downtime rotation.
type KeyStore struct {
	mu                 sync.RWMutex
	secretsByKid       map[string]SecretMaterial
	activeSignatureKid string
}

func LoadKeyStore(secrets []config.SignatureSecretConfig, activeSignatureKid string) (*KeyStore, error) {
	if len(secrets) == 0 {
		return nil, fmt.Errorf("signature: at least one signature_secrets entry required")
	}

	keyStore := &KeyStore{
		secretsByKid:       make(map[string]SecretMaterial, len(secrets)),
		activeSignatureKid: activeSignatureKid,
	}

	for _, secretConfig := range secrets {
		if strings.TrimSpace(secretConfig.Kid) == "" {
			return nil, fmt.Errorf("signature: kid required")
		}
		if secretConfig.Secret == "" {
			return nil, fmt.Errorf("signature: secret required for kid %s", secretConfig.Kid)
		}
		keyStore.secretsByKid[secretConfig.Kid] = SecretMaterial{
			Kid:    secretConfig.Kid,
			Secret: secretConfig.Secret,
		}
	}

	if activeSignatureKid == "" {
		keyStore.activeSignatureKid = secrets[0].Kid
	}
	if _, ok := keyStore.secretsByKid[keyStore.activeSignatureKid]; !ok {
		return nil, fmt.Errorf("signature: active_signature_kid %q not in signature_secrets", keyStore.activeSignatureKid)
	}
	return keyStore, nil
}

func (keyStore *KeyStore) ActiveSignatureKid() string {
	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()
	return keyStore.activeSignatureKid
}

// VerifyBodyHMAC accepts signatures made with any loaded kid (rotation window).
// Optional kid hint (header) is tried first.
func (keyStore *KeyStore) VerifyBodyHMAC(rawBody []byte, providedSignature, kidHint string) (matchedKid string, err error) {
	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()

	tryOrder := make([]SecretMaterial, 0, len(keyStore.secretsByKid))
	if kidHint != "" {
		if material, ok := keyStore.secretsByKid[kidHint]; ok {
			tryOrder = append(tryOrder, material)
		}
	} else if material, ok := keyStore.secretsByKid[keyStore.activeSignatureKid]; ok {
		tryOrder = append(tryOrder, material)
	}
	for kid, material := range keyStore.secretsByKid {
		if kidHint != "" && kid == kidHint {
			continue
		}
		if kidHint == "" && kid == keyStore.activeSignatureKid {
			continue
		}
		tryOrder = append(tryOrder, material)
	}

	for _, material := range tryOrder {
		expected, computeErr := ComputeBodyHMAC(rawBody, material.Secret)
		if computeErr != nil {
			return "", computeErr
		}
		if hmacEqual(providedSignature, expected) {
			return material.Kid, nil
		}
	}
	return "", fmt.Errorf("signature mismatch")
}

// SignBodyHMAC signs with active kid (or explicit kid) — clients / helpers.
func (keyStore *KeyStore) SignBodyHMAC(rawBody []byte, kid string) (digest string, usedKid string, err error) {
	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()
	if kid == "" {
		kid = keyStore.activeSignatureKid
	}
	material, ok := keyStore.secretsByKid[kid]
	if !ok {
		return "", "", fmt.Errorf("unknown signature kid %s", kid)
	}
	digest, err = ComputeBodyHMAC(rawBody, material.Secret)
	if err != nil {
		return "", "", err
	}
	return digest, kid, nil
}

// PublicMeta exposes kids only (never secrets) for client coordination.
func (keyStore *KeyStore) PublicMeta() map[string]any {
	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()
	kids := make([]string, 0, len(keyStore.secretsByKid))
	for kid := range keyStore.secretsByKid {
		kids = append(kids, kid)
	}
	return map[string]any{
		"active_signature_kid": keyStore.activeSignatureKid,
		"signature_kids":       kids,
	}
}

func hmacEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	var diff byte
	for index := 0; index < len(left); index++ {
		diff |= left[index] ^ right[index]
	}
	return diff == 0
}
