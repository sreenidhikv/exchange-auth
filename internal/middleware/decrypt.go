package middleware

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	rsaplatform "github.com/coindcx/dcx-auth-go/internal/platform/rsa"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

// DecryptEncryptedParams always RSA-OAEP-SHA256 decrypts signup PII + password.
func DecryptEncryptedParams(keyStore *rsaplatform.KeyStore, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, httpRequest *http.Request) {
			requestID := chimiddleware.GetReqID(httpRequest.Context())
			path := httpRequest.URL.Path

			if httpRequest.Body == nil {
				steplog.Warn(logger, "rsa_decrypt", "empty body",
					"request_id", requestID, "path", path)
				next.ServeHTTP(responseWriter, httpRequest)
				return
			}

			var payload map[string]any
			if err := json.NewDecoder(httpRequest.Body).Decode(&payload); err != nil {
				steplog.Warn(logger, "rsa_decrypt", "json decode failed",
					"request_id", requestID, "path", path, "err", err)
				writeBadRequest(responseWriter)
				return
			}

			headerKid := strings.TrimSpace(httpRequest.Header.Get("X-Encryption-Kid"))
			target := payload
			if userObject, ok := payload["user"].(map[string]any); ok {
				target = userObject
			}

			steplog.Info(logger, "rsa_decrypt", "decrypting required fields",
				"request_id", requestID,
				"path", path,
				"header_kid", headerKid,
				"fields", []string{"email", "first_name", "last_name", "password"},
			)

			decryptedMeta, err := decryptRequiredFields(keyStore, target, headerKid)
			if err != nil {
				steplog.Warn(logger, "rsa_decrypt", "decrypt failed",
					"request_id", requestID, "path", path, "err", err)
				writeBadRequest(responseWriter)
				return
			}

			delete(target, "pe")
			delete(target, "piie")

			updatedBody, err := json.Marshal(payload)
			if err != nil {
				steplog.Error(logger, "rsa_decrypt", "re-marshal failed",
					"request_id", requestID, "err", err)
				writeBadRequest(responseWriter)
				return
			}
			replaceRequestBody(httpRequest, updatedBody)

			steplog.Info(logger, "rsa_decrypt", "fields decrypted; plaintext ready for handler",
				"request_id", requestID,
				"path", path,
				"decrypted", decryptedMeta,
				"email", stringFromMap(target, "email"),
				"first_name", stringFromMap(target, "first_name"),
				"last_name", stringFromMap(target, "last_name"),
				"password", steplog.RedactSecret(stringFromMap(target, "password")),
				"purpose", stringFromMap(target, "purpose"),
				"country_short_name", stringFromMap(target, "country_short_name"),
			)
			next.ServeHTTP(responseWriter, httpRequest)
		})
	}
}

func stringFromMap(target map[string]any, key string) string {
	raw, ok := target[key]
	if !ok || raw == nil {
		return ""
	}
	text, _ := raw.(string)
	return text
}

type decryptFieldMeta struct {
	Field string `json:"field"`
	Kid   string `json:"kid"`
	Len   int    `json:"cipher_len"`
}

func decryptRequiredFields(
	keyStore *rsaplatform.KeyStore,
	target map[string]any,
	headerKid string,
) ([]decryptFieldMeta, error) {
	meta := make([]decryptFieldMeta, 0, 5)
	for _, fieldName := range []string{"email", "first_name", "last_name", "password"} {
		fieldMeta, err := decryptRequiredField(keyStore, target, fieldName, headerKid)
		if err != nil {
			return nil, err
		}
		meta = append(meta, fieldMeta)
	}
	if raw, ok := target["phone_number"]; ok && raw != nil {
		if text, ok := raw.(string); ok && strings.TrimSpace(text) != "" {
			fieldMeta, err := decryptRequiredField(keyStore, target, "phone_number", headerKid)
			if err != nil {
				return nil, err
			}
			meta = append(meta, fieldMeta)
		}
	}
	return meta, nil
}

func decryptRequiredField(
	keyStore *rsaplatform.KeyStore,
	target map[string]any,
	fieldName, headerKid string,
) (decryptFieldMeta, error) {
	rawValue, ok := target[fieldName]
	if !ok || rawValue == nil {
		return decryptFieldMeta{}, fmt.Errorf("rsa: missing encrypted field %s", fieldName)
	}
	cipherText, ok := rawValue.(string)
	if !ok || strings.TrimSpace(cipherText) == "" {
		return decryptFieldMeta{}, fmt.Errorf("rsa: empty encrypted field %s", fieldName)
	}
	kid, ciphertext := rsaplatform.ParseEncryptedField(cipherText, headerKid)
	if ciphertext == "" {
		return decryptFieldMeta{}, fmt.Errorf("rsa: empty ciphertext for %s", fieldName)
	}
	plainText, err := keyStore.DecryptCiphertext(kid, ciphertext)
	if err != nil {
		return decryptFieldMeta{}, fmt.Errorf("rsa: decrypt %s: %w", fieldName, err)
	}
	target[fieldName] = plainText
	return decryptFieldMeta{
		Field: fieldName,
		Kid:   kid,
		Len:   len(ciphertext),
	}, nil
}
