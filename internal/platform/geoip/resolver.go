package geoip

import (
	"net"
	"net/http"
	"strings"
)

// Resolver resolves ISO-3166-1 alpha-2 country from request/IP using Auth-local sources.
// Order: CDN headers → optional override map → optional callback (mmdb later).
type Resolver struct {
	preferCFIPCountry bool
	ipCountryOverrides map[string]string // exact IP → country for tests/local
	lookupIP           func(ip string) (string, error)
}

func NewResolver(preferCFIPCountry bool, ipCountryOverrides map[string]string) *Resolver {
	if ipCountryOverrides == nil {
		ipCountryOverrides = map[string]string{}
	}
	return &Resolver{
		preferCFIPCountry:  preferCFIPCountry,
		ipCountryOverrides: ipCountryOverrides,
	}
}

// SetIPLookup wires an optional MaxMind/etc lookup (nil = disabled).
func (resolver *Resolver) SetIPLookup(lookup func(ip string) (string, error)) {
	resolver.lookupIP = lookup
}

func (resolver *Resolver) ResolveCountry(httpRequest *http.Request, ipAddress string) string {
	if resolver.preferCFIPCountry {
		for _, headerName := range []string{"CF-IPCountry", "CloudFront-Viewer-Country", "X-Country-Code", "X-App-Country"} {
			if country := normalizeCountryCode(httpRequest.Header.Get(headerName)); country != "" && country != "XX" {
				return country
			}
		}
	}

	if ipAddress != "" {
		if country, ok := resolver.ipCountryOverrides[ipAddress]; ok {
			return normalizeCountryCode(country)
		}
		if resolver.lookupIP != nil {
			if country, err := resolver.lookupIP(ipAddress); err == nil {
				return normalizeCountryCode(country)
			}
		}
	}
	return ""
}

func normalizeCountryCode(value string) string {
	return strings.ToUpper(strings.TrimSpace(value))
}

// IsPublicIP is a small helper for tests/logging.
func IsPublicIP(ipAddress string) bool {
	parsed := net.ParseIP(ipAddress)
	if parsed == nil {
		return false
	}
	return parsed.IsGlobalUnicast() && !parsed.IsPrivate() && !parsed.IsLoopback()
}
