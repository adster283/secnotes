package config

import (
	"net/url"
	"os"
	"strings"
)

// Config holds runtime configuration loaded from environment variables.
// All threat-intel API keys are optional and fail-safe.
type Config struct {
	Host                   string
	Port                   string
	DataDir                string
	AllowedOrigins         map[string]struct{}
	TrustProxy             bool
	DisableBackgroundFetch bool
	DevLog                 bool

	OTXAPIKey          string
	AbuseCHAuthKey     string
	VirusTotalAPIKey   string
	AbuseIPDBAPIKey    string
	IPInfoToken        string
	MetaDefenderAPIKey string
}

// Load reads Config from process environment variables with safe defaults.
func Load() Config {
	return Config{
		Host:                   envDefault("HOST", "0.0.0.0"),
		Port:                   envDefault("PORT", "8080"),
		DataDir:                envDefault("DATA_DIR", "/data"),
		AllowedOrigins:         ParseAllowedOrigins(os.Getenv("ALLOWED_ORIGINS")),
		TrustProxy:             envBool("TRUST_PROXY"),
		DisableBackgroundFetch: envBool("DISABLE_BACKGROUND_FETCH"),
		DevLog:                 envBool("SECNOTES_DEV_LOG"),

		OTXAPIKey:          strings.TrimSpace(os.Getenv("OTX_API_KEY")),
		AbuseCHAuthKey:     strings.TrimSpace(os.Getenv("ABUSECH_AUTH_KEY")),
		VirusTotalAPIKey:   strings.TrimSpace(os.Getenv("VIRUSTOTAL_API_KEY")),
		AbuseIPDBAPIKey:    strings.TrimSpace(os.Getenv("ABUSEIPDB_API_KEY")),
		IPInfoToken:        strings.TrimSpace(os.Getenv("IPINFO_TOKEN")),
		MetaDefenderAPIKey: strings.TrimSpace(os.Getenv("METADEFENDER_API_KEY")),
	}
}

// ParseAllowedOrigins parses a comma-separated list of http/https origin URLs.
func ParseAllowedOrigins(raw string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimRight(strings.TrimSpace(part), "/")
		if trimmed == "" {
			continue
		}
		u, err := url.Parse(trimmed)
		if err != nil {
			continue
		}
		if (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			set[u.Scheme+"://"+u.Host] = struct{}{}
		}
	}
	return set
}

func envDefault(key, def string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	return v
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
