package middleware

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/platform/signature"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

// RequireSignature always requires a matching X-Signature HMAC (no soft bypass).
func RequireSignature(keyStore *signature.KeyStore, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, httpRequest *http.Request) {
			requestID := chimiddleware.GetReqID(httpRequest.Context())
			path := httpRequest.URL.Path

			rawBody, ok := domain.RawBodyFromContext(httpRequest.Context())
			if !ok {
				steplog.Error(logger, "signature", "missing raw body in context",
					"request_id", requestID, "path", path)
				writeBadRequest(responseWriter)
				return
			}

			providedSignature := strings.TrimSpace(httpRequest.Header.Get("X-Signature"))
			if providedSignature == "" {
				steplog.Warn(logger, "signature", "X-Signature header missing",
					"request_id", requestID, "path", path)
				writeBadRequest(responseWriter)
				return
			}

			kidHint := strings.TrimSpace(httpRequest.Header.Get("X-Signature-Kid"))
			steplog.Info(logger, "signature", "verifying HMAC over encrypted body",
				"request_id", requestID,
				"path", path,
				"kid_hint", kidHint,
				"body_bytes", len(rawBody),
				"sig_preview", steplog.Preview(providedSignature, 16),
			)

			matchedKid, err := keyStore.VerifyBodyHMAC(rawBody, providedSignature, kidHint)
			if err != nil {
				steplog.Warn(logger, "signature", "HMAC verification failed",
					"request_id", requestID,
					"path", path,
					"kid_hint", kidHint,
					"err", err,
				)
				writeBadRequest(responseWriter)
				return
			}

			steplog.Info(logger, "signature", "HMAC verified",
				"request_id", requestID,
				"path", path,
				"matched_kid", matchedKid,
			)
			next.ServeHTTP(responseWriter, httpRequest)
		})
	}
}

func writeBadRequest(responseWriter http.ResponseWriter) {
	responseWriter.Header().Set("Content-Type", "application/json")
	responseWriter.WriteHeader(http.StatusBadRequest)
	_, _ = responseWriter.Write([]byte(`{"code":400,"status":"error","message":"Bad Request"}`))
}
