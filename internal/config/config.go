package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Postgres PostgresConfig `yaml:"postgres"`
	Redis    RedisConfig    `yaml:"redis"`
	Signup   SignupConfig   `yaml:"signup"`
	Security SecurityConfig `yaml:"security"`
	Logging  LoggingConfig  `yaml:"logging"`
}

type ServerConfig struct {
	Host            string `yaml:"host"`
	Port            int    `yaml:"port"`
	ReadTimeoutSec  int    `yaml:"read_timeout_sec"`
	WriteTimeoutSec int    `yaml:"write_timeout_sec"`
}

type PostgresConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	User     string `yaml:"user"`
	Password string `yaml:"password"`
	Database string `yaml:"database"`
	SSLMode  string `yaml:"ssl_mode"`
	MaxConns int32  `yaml:"max_conns"`
}

func (p PostgresConfig) DSN() string {
	return fmt.Sprintf(
		"postgres://%s:%s@%s:%d/%s?sslmode=%s",
		p.User, p.Password, p.Host, p.Port, p.Database, p.SSLMode,
	)
}

type RedisConfig struct {
	Host      string `yaml:"host"`
	Port      int    `yaml:"port"`
	Password  string `yaml:"password"`
	DB        int    `yaml:"db"`
	KeyPrefix string `yaml:"key_prefix"`
}

func (r RedisConfig) Addr() string {
	return fmt.Sprintf("%s:%d", r.Host, r.Port)
}

type SignupConfig struct {
	EmailOTPMaxAttempts       int      `yaml:"email_otp_max_attempts"`
	EmailOTPWindowSec         int      `yaml:"email_otp_window_sec"`
	RouteRateLimitMaxAttempts int      `yaml:"route_rate_limit_max_attempts"`
	RouteRateLimitWindowSec   int      `yaml:"route_rate_limit_window_sec"`
	OTPTTLSec                 int      `yaml:"otp_ttl_sec"`
	RequestTTLSec             int      `yaml:"request_ttl_sec"`
	OTPLength                 int      `yaml:"otp_length"`
	DisposableDomainsFile     string   `yaml:"disposable_domains_file"`
	ExtraDisposableDomains    []string `yaml:"extra_disposable_domains"`
	// Auth-local country config (replaces Core COUNTRY_CODES_MAP / RESTRICTED / BLOCK_SIGNUP AppConfig).
	CountryCodes            map[string]string `yaml:"country_codes"`
	RestrictedCountryCodes  []string          `yaml:"restricted_country_codes"`
	BlockSignupCountryCodes []string          `yaml:"block_signup_country_codes"`
	GeoIP                   GeoIPConfig       `yaml:"geoip"`
	// Suspicious signup alert cooldown (Node LockRedisUtil.rateLimitKey ttl default 300s).
	SuspiciousAlertCooldownSec int `yaml:"suspicious_alert_cooldown_sec"`
}

type GeoIPConfig struct {
	PreferCFIPCountry  bool              `yaml:"prefer_cf_ip_country"`
	IPCountryOverrides map[string]string `yaml:"ip_country_overrides"`
}

type RSAKeyConfig struct {
	Kid            string `yaml:"kid"`
	PrivateKeyPath string `yaml:"private_key_path"`
	PublicKeyPath  string `yaml:"public_key_path"`
}

type SignatureSecretConfig struct {
	Kid    string `yaml:"kid"`
	Secret string `yaml:"secret"`
}

type SecurityConfig struct {
	// Versioned HMAC secrets — keep previous kid during rotation for zero downtime.
	ActiveSignatureKid string                  `yaml:"active_signature_kid"`
	SignatureSecrets   []SignatureSecretConfig `yaml:"signature_secrets"`
	ActiveEncryptKid   string                  `yaml:"active_encrypt_kid"`
	RSAKeys            []RSAKeyConfig          `yaml:"rsa_keys"`
	// Session JWT (HS256 + kid) — separate from request-body signature secrets.
	ActiveJWTKid string                  `yaml:"active_jwt_kid"`
	JWTSecrets   []SignatureSecretConfig `yaml:"jwt_secrets"`
	JWTExpiryWeb string                  `yaml:"jwt_expiry_web"`
	JWTExpiryApp string                  `yaml:"jwt_expiry_app"`
	// DevPrepareEnabled exposes local-only helper to RSA-encrypt + HMAC for Postman.
	// NEVER enable in production.
	DevPrepareEnabled bool `yaml:"dev_prepare_enabled"`
}

type LoggingConfig struct {
	Level string `yaml:"level"`
}

func Load(path string) (*Config, error) {
	if path == "" {
		path = os.Getenv("CONFIG_PATH")
	}
	if path == "" {
		path = "configs/config.yaml"
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	if c.Server.Port == 0 {
		return fmt.Errorf("server.port required")
	}
	if c.Signup.EmailOTPMaxAttempts <= 0 {
		return fmt.Errorf("signup.email_otp_max_attempts must be > 0")
	}
	if c.Signup.EmailOTPWindowSec <= 0 {
		return fmt.Errorf("signup.email_otp_window_sec must be > 0")
	}
	if c.Signup.RouteRateLimitMaxAttempts <= 0 {
		return fmt.Errorf("signup.route_rate_limit_max_attempts must be > 0")
	}
	if c.Signup.RouteRateLimitWindowSec <= 0 {
		return fmt.Errorf("signup.route_rate_limit_window_sec must be > 0")
	}
	if c.Signup.OTPTTLSec <= 0 {
		return fmt.Errorf("signup.otp_ttl_sec must be > 0")
	}
	if c.Signup.OTPLength < 4 || c.Signup.OTPLength > 8 {
		return fmt.Errorf("signup.otp_length must be 4..8")
	}
	if len(c.Security.SignatureSecrets) == 0 {
		return fmt.Errorf("security.signature_secrets required (versioned HMAC)")
	}
	if len(c.Security.RSAKeys) == 0 {
		return fmt.Errorf("security.rsa_keys required")
	}
	if len(c.Security.JWTSecrets) == 0 {
		return fmt.Errorf("security.jwt_secrets required (session JWT HS256)")
	}
	if c.Security.JWTExpiryWeb == "" {
		c.Security.JWTExpiryWeb = "36h"
	}
	if c.Security.JWTExpiryApp == "" {
		c.Security.JWTExpiryApp = "10d"
	}
	return nil
}

func (c *Config) Addr() string {
	return fmt.Sprintf("%s:%d", c.Server.Host, c.Server.Port)
}
