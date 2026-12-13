// Package config reads settings from environment variables.
package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the full runtime configuration.
type Config struct {
	Port              string
	ClickHouseURL     string
	ClickHouseDB      string
	NATSURL           string
	OpenAIKey         string
	OpenAIBaseURL     string
	OpenAIModel       string
	CorrelationWindow int64
	SpoolPath         string
	OTLPEndpoint      string
	CORSOrigin        string
	DemoEnabled       bool
	APIKey            string
	RequestTimeout    time.Duration
}

// Load reads the environment and applies safe defaults.
func Load() Config {
	return Config{
		Port:              env("ALERTMIND_PORT", "8080"),
		ClickHouseURL:     env("CLICKHOUSE_URL", ""),
		ClickHouseDB:      env("CLICKHOUSE_DB", "alertmind"),
		NATSURL:           env("NATS_URL", ""),
		OpenAIKey:         env("OPENAI_API_KEY", ""),
		OpenAIBaseURL:     strings.TrimRight(env("OPENAI_BASE_URL", "https://api.openai.com/v1"), "/"),
		OpenAIModel:       env("OPENAI_MODEL", "gpt-4o-mini"),
		CorrelationWindow: envInt("CORRELATION_WINDOW_SECONDS", 300),
		SpoolPath:         env("SPOOL_PATH", "data/spool.jsonl"),
		OTLPEndpoint:      env("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		CORSOrigin:        env("CORS_ORIGIN", "*"),
		DemoEnabled:       envBool("DEMO_ENABLED", true),
		APIKey:            env("ALERTMIND_API_KEY", ""),
		RequestTimeout:    time.Duration(envInt("REQUEST_TIMEOUT_SECONDS", 20)) * time.Second,
	}
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int64) int64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}
