package middleware

import (
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/platform/geoip"
	"github.com/coindcx/dcx-auth-go/internal/platform/steplog"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

// SetDevice parses client IP / UA / source / country into context.
func SetDevice(logger *slog.Logger, geoResolver *geoip.Resolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, httpRequest *http.Request) {
			requestID := chimiddleware.GetReqID(httpRequest.Context())

			userAgent := strings.TrimSpace(httpRequest.Header.Get("User-Agent"))
			if userAgent == "" {
				steplog.Warn(logger, "set_device", "User-Agent missing",
					"request_id", requestID)
				writeBadRequest(responseWriter)
				return
			}

			ipAddress := parseClientIP(httpRequest)
			if ipAddress == "" {
				steplog.Warn(logger, "set_device", "client IP missing",
					"request_id", requestID)
				writeBadRequest(responseWriter)
				return
			}

			source := strings.TrimSpace(httpRequest.Header.Get("X-Source"))
			if source == "" {
				source = "web"
			}

			countryCode := ""
			if geoResolver != nil {
				countryCode = geoResolver.ResolveCountry(httpRequest, ipAddress)
			}

			deviceDetails := domain.DeviceDetails{
				IPAddress:   ipAddress,
				Device:      buildDeviceLabel(userAgent, source),
				DeviceToken: strings.TrimSpace(httpRequest.Header.Get("X-Device-Token")),
				DeviceType:  "browser",
				Source:      source,
				UserAgent:   userAgent,
				AppVersion:  strings.TrimSpace(httpRequest.Header.Get("X-App-Version")),
				CountryCode: countryCode,
			}

			ctx := domain.WithDeviceDetails(httpRequest.Context(), deviceDetails)
			steplog.Info(logger, "set_device", "device context ready",
				"request_id", requestID,
				"ip", deviceDetails.IPAddress,
				"source", deviceDetails.Source,
				"country", deviceDetails.CountryCode,
				"cf_ip_country", httpRequest.Header.Get("CF-IPCountry"),
				"user_agent", steplog.Preview(userAgent, 60),
			)
			next.ServeHTTP(responseWriter, httpRequest.WithContext(ctx))
		})
	}
}

func parseClientIP(httpRequest *http.Request) string {
	if trueClientIP := strings.TrimSpace(httpRequest.Header.Get("True-Client-Ip")); trueClientIP != "" {
		return stripPort(trueClientIP)
	}

	forwardedFor := strings.TrimSpace(httpRequest.Header.Get("X-Forwarded-For"))
	if forwardedFor != "" {
		parts := strings.Split(forwardedFor, ",")
		for index := range parts {
			parts[index] = strings.TrimSpace(parts[index])
		}
		if len(parts) > 2 {
			return stripPort(parts[len(parts)-2])
		}
		if len(parts) > 0 && parts[0] != "" {
			return stripPort(parts[0])
		}
	}

	if realIP := strings.TrimSpace(httpRequest.Header.Get("X-Real-Ip")); realIP != "" {
		return stripPort(realIP)
	}

	host, _, err := net.SplitHostPort(httpRequest.RemoteAddr)
	if err != nil {
		return stripPort(httpRequest.RemoteAddr)
	}
	return host
}

func stripPort(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return strings.TrimSpace(address)
}

func buildDeviceLabel(userAgent, source string) string {
	return source + "::" + truncate(userAgent, 80)
}

func truncate(value string, maxLen int) string {
	if len(value) <= maxLen {
		return value
	}
	return value[:maxLen]
}
