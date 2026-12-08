package steplog

import (
	"fmt"
	"log/slog"
	"strings"
)

// Preview truncates long values for logs (ciphertexts, tokens).
func Preview(value string, maxLen int) string {
	value = strings.TrimSpace(value)
	if maxLen <= 0 {
		maxLen = 48
	}
	if len(value) <= maxLen {
		return value
	}
	return value[:maxLen] + fmt.Sprintf("…(%d)", len(value))
}

// RedactSecret never logs raw secret material.
func RedactSecret(value string) string {
	if value == "" {
		return ""
	}
	return fmt.Sprintf("[redacted len=%d]", len(value))
}

func Info(logger *slog.Logger, step, message string, attrs ...any) {
	args := append([]any{"step", step}, attrs...)
	logger.Info(message, args...)
}

func Warn(logger *slog.Logger, step, message string, attrs ...any) {
	args := append([]any{"step", step}, attrs...)
	logger.Warn(message, args...)
}

func Error(logger *slog.Logger, step, message string, attrs ...any) {
	args := append([]any{"step", step}, attrs...)
	logger.Error(message, args...)
}
