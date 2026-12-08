package middleware

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

const maxRequestBodyBytes = 1 << 20 // 1 MiB

// CaptureRawBody buffers the HTTP body so signature / decrypt can re-read it.
func CaptureRawBody(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, httpRequest *http.Request) {
			requestID := chimiddleware.GetReqID(httpRequest.Context())
			if httpRequest.Body == nil {
				steplog.Warn(logger, "capture_body", "request body missing",
					"request_id", requestID,
					"path", httpRequest.URL.Path,
				)
				next.ServeHTTP(responseWriter, httpRequest)
				return
			}

			limitedReader := io.LimitReader(httpRequest.Body, maxRequestBodyBytes+1)
			rawBody, err := io.ReadAll(limitedReader)
			_ = httpRequest.Body.Close()
			if err != nil || len(rawBody) > maxRequestBodyBytes {
				steplog.Warn(logger, "capture_body", "body read failed or too large",
					"request_id", requestID,
					"path", httpRequest.URL.Path,
					"bytes", len(rawBody),
					"err", err,
				)
				responseWriter.Header().Set("Content-Type", "application/json")
				responseWriter.WriteHeader(http.StatusBadRequest)
				_, _ = responseWriter.Write([]byte(`{"code":400,"status":"error","message":"Bad Request"}`))
				return
			}

			steplog.Info(logger, "capture_body", "raw body captured for signature",
				"request_id", requestID,
				"path", httpRequest.URL.Path,
				"bytes", len(rawBody),
				"preview", steplog.Preview(string(rawBody), 80),
			)

			httpRequest.Body = io.NopCloser(bytes.NewReader(rawBody))
			ctx := domain.WithRawBody(httpRequest.Context(), rawBody)
			next.ServeHTTP(responseWriter, httpRequest.WithContext(ctx))
		})
	}
}

func replaceRequestBody(httpRequest *http.Request, rawBody []byte) {
	httpRequest.Body = io.NopCloser(bytes.NewReader(rawBody))
	*httpRequest = *httpRequest.WithContext(domain.WithRawBody(httpRequest.Context(), rawBody))
}
