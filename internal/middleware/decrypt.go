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

// SignupPIIFields are RSA-required on email-verification (API-1).
var SignupPIIFields = []string{"email", "first_name", "last_name", "password"}

// DecryptEncryptedParams RSA-OAEP-SHA256 decrypts the listed user fields.
// Pass no fields (or nil) when the route body is plaintext (e.g. OTP verify).
func DecryptEncryptedParams(
	keyStore *rsaplatform.KeyStore,
	logger *slog.Logger,
	requiredFields ...string,
) func(http.Handler) http.Handler {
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
				"fields", requiredFields,
			)

			decryptedMeta, err := decryptRequiredFields(keyStore, target, headerKid, requiredFields)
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
				"purpose", stringFromMap(target, "purpose"),
				"token", steplog.Preview(stringFromMap(target, "token"), 12),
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
	requiredFields []string,
) ([]decryptFieldMeta, error) {
	if len(requiredFields) == 0 {
		return nil, nil
	}
	meta := make([]decryptFieldMeta, 0, len(requiredFields))
	for _, fieldName := range requiredFields {
		fieldMeta, err := decryptRequiredField(keyStore, target, fieldName, headerKid)
		if err != nil {
			return nil, err
		}
		meta = append(meta, fieldMeta)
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
