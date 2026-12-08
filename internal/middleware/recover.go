package middleware

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"runtime/debug"
)

func Recover(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, httpRequest *http.Request) {
			defer func() {
				if recovered := recover(); recovered != nil {
					logger.Error("panic recovered",
						"panic", recovered,
						"stack", string(debug.Stack()),
						"path", httpRequest.URL.Path,
					)
					responseWriter.Header().Set("Content-Type", "application/json")
					responseWriter.WriteHeader(http.StatusInternalServerError)
					_ = json.NewEncoder(responseWriter).Encode(map[string]any{
						"code":    500,
						"status":  "error",
						"message": "Internal Server Error",
					})
				}
			}()
			next.ServeHTTP(responseWriter, httpRequest)
		})
	}
}
