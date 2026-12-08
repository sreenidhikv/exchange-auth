package rsa

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"

	"github.com/coindcx/dcx-auth-go/internal/config"
)

// KeyMaterial is one rotatable RSA key identified by kid.
type KeyMaterial struct {
	Kid        string
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
}

// KeyStore holds active + previous RSA keys for encrypt (JWKS) and decrypt.
type KeyStore struct {
	mu               sync.RWMutex
	keysByKid        map[string]*KeyMaterial
	activeEncryptKid string
}

// LoadKeyStore loads PEM keypairs. activeEncryptKid is advertised for new ciphertext.
func LoadKeyStore(keys []config.RSAKeyConfig, activeEncryptKid string) (*KeyStore, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("rsa: at least one key required")
	}

	keyStore := &KeyStore{
		keysByKid:        make(map[string]*KeyMaterial, len(keys)),
		activeEncryptKid: activeEncryptKid,
	}

	for _, keyConfig := range keys {
		if keyConfig.Kid == "" {
			return nil, fmt.Errorf("rsa: kid required")
		}
		privateKey, err := loadPrivateKeyPEM(keyConfig.PrivateKeyPath)
		if err != nil {
			return nil, fmt.Errorf("rsa kid=%s private: %w", keyConfig.Kid, err)
		}
		publicKey := privateKey.Public().(*rsa.PublicKey)
		if keyConfig.PublicKeyPath != "" {
			loadedPublic, err := loadPublicKeyPEM(keyConfig.PublicKeyPath)
			if err != nil {
				return nil, fmt.Errorf("rsa kid=%s public: %w", keyConfig.Kid, err)
			}
			publicKey = loadedPublic
		}
		keyStore.keysByKid[keyConfig.Kid] = &KeyMaterial{
			Kid:        keyConfig.Kid,
			PrivateKey: privateKey,
			PublicKey:  publicKey,
		}
	}

	if activeEncryptKid == "" {
		activeEncryptKid = keys[0].Kid
		keyStore.activeEncryptKid = activeEncryptKid
	}
	if _, ok := keyStore.keysByKid[activeEncryptKid]; !ok {
		return nil, fmt.Errorf("rsa: active_encrypt_kid %q not in key list", activeEncryptKid)
	}
	return keyStore, nil
}

func (keyStore *KeyStore) ActiveEncryptKid() string {
	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()
	return keyStore.activeEncryptKid
}

// DecryptCiphertext decrypts OAEP-SHA256 payload. kid optional — tries active then all keys.
func (keyStore *KeyStore) DecryptCiphertext(kid, ciphertextBase64 string) (string, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextBase64)
	if err != nil {
		return "", fmt.Errorf("rsa ciphertext base64: %w", err)
	}

	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()

	tryOrder := make([]*KeyMaterial, 0, len(keyStore.keysByKid))
	if kid != "" {
		if material, ok := keyStore.keysByKid[kid]; ok {
			tryOrder = append(tryOrder, material)
		}
	} else if material, ok := keyStore.keysByKid[keyStore.activeEncryptKid]; ok {
		tryOrder = append(tryOrder, material)
	}
	for candidateKid, material := range keyStore.keysByKid {
		if kid != "" && candidateKid == kid {
			continue
		}
		if kid == "" && candidateKid == keyStore.activeEncryptKid {
			continue
		}
		tryOrder = append(tryOrder, material)
	}

	var lastErr error
	for _, material := range tryOrder {
		plain, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, material.PrivateKey, ciphertext, nil)
		if err == nil {
			return string(plain), nil
		}
		lastErr = err
	}
	if lastErr == nil {
		return "", fmt.Errorf("rsa: no private keys available")
	}
	return "", fmt.Errorf("rsa decrypt failed: %w", lastErr)
}

// EncryptForTests encrypts with active (or given) kid — used by tests/scripts.
func (keyStore *KeyStore) EncryptForTests(plainText, kid string) (string, string, error) {
	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()
	if kid == "" {
		kid = keyStore.activeEncryptKid
	}
	material, ok := keyStore.keysByKid[kid]
	if !ok {
		return "", "", fmt.Errorf("unknown kid %s", kid)
	}
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, material.PublicKey, []byte(plainText), nil)
	if err != nil {
		return "", "", err
	}
	return kid, base64.StdEncoding.EncodeToString(ciphertext), nil
}

// JWKS returns public keys for clients (RFC 7517 subset).
func (keyStore *KeyStore) JWKS() map[string]any {
	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()

	keys := make([]map[string]any, 0, len(keyStore.keysByKid))
	for _, material := range keyStore.keysByKid {
		keys = append(keys, map[string]any{
			"kty": "RSA",
			"kid": material.Kid,
			"use": "enc",
			"alg": "RSA-OAEP-256",
			"n":   base64.RawURLEncoding.EncodeToString(material.PublicKey.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(material.PublicKey.E)).Bytes()),
		})
	}
	return map[string]any{
		"keys":               keys,
		"active_encrypt_kid": keyStore.activeEncryptKid,
	}
}

func (keyStore *KeyStore) JWKSJSON() ([]byte, error) {
	return json.Marshal(keyStore.JWKS())
}

func loadPrivateKeyPEM(path string) (*rsa.PrivateKey, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	privateKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("not RSA private key in %s", path)
	}
	return privateKey, nil
}

func loadPublicKeyPEM(path string) (*rsa.PublicKey, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	publicKey, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not RSA public key in %s", path)
	}
	return publicKey, nil
}

// ParseEncryptedField supports "kid.<base64>" or bare base64 (kid from header/active).
func ParseEncryptedField(value, headerKid string) (kid, ciphertext string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return headerKid, ""
	}
	if parts := strings.SplitN(value, ".", 2); len(parts) == 2 {
		if len(parts[0]) > 0 && len(parts[0]) < 128 && !strings.Contains(parts[0], "/") {
			return parts[0], parts[1]
		}
	}
	return headerKid, value
}
