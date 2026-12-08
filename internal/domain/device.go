package domain

// DeviceDetails is request-scoped client context (set by setDevice middleware).
type DeviceDetails struct {
	IPAddress    string
	Device       string
	DeviceToken  string
	DeviceType   string
	Source       string
	UserAgent    string
	AppVersion   string
	LocationHint string
	// CountryCode is ISO-3166-1 alpha-2 from CDN header / geoip override (Auth-local).
	CountryCode string
}
