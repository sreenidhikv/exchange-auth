package middleware

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

func RequestLogger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, httpRequest *http.Request) {
			startedAt := time.Now()
			wrappedWriter := chimiddleware.NewWrapResponseWriter(responseWriter, httpRequest.ProtoMajor)
			requestID := chimiddleware.GetReqID(httpRequest.Context())

			steplog.Info(logger, "http", "request start",
				"request_id", requestID,
				"method", httpRequest.Method,
				"path", httpRequest.URL.Path,
				"remote", httpRequest.RemoteAddr,
			)

			next.ServeHTTP(wrappedWriter, httpRequest)

			steplog.Info(logger, "http", "request end",
				"request_id", requestID,
				"method", httpRequest.Method,
				"path", httpRequest.URL.Path,
				"status", wrappedWriter.Status(),
				"bytes", wrappedWriter.BytesWritten(),
				"duration_ms", time.Since(startedAt).Milliseconds(),
				"remote", httpRequest.RemoteAddr,
			)
		})
	}
}
