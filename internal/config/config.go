package config

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

type Config struct {
	Mode                 string
	HTTPAddr             string
	DatabaseURL          string
	RedisURL             string
	JWTSecret            string
	JWTIssuer            string
	AgentTicketSecret    string
	RelayPacketKeySecret string
	AdminEmail           string
	AdminPassword        string
	AllowRegistration    bool
	AllowedOrigins       []string
}

func Load() (Config, error) {
	if err := LoadDotEnv(".env"); err != nil {
		return Config{}, err
	}
	c := Config{
		Mode: env("LANMESH_MODE", "development"), HTTPAddr: env("HTTP_ADDR", ":8080"),
		DatabaseURL: os.Getenv("DATABASE_URL"), RedisURL: os.Getenv("REDIS_URL"),
		JWTSecret: os.Getenv("JWT_SECRET"), JWTIssuer: env("JWT_ISSUER", "lanmesh"),
		AdminEmail: env("ADMIN_EMAIL", "admin@lanmesh.local"), AdminPassword: os.Getenv("ADMIN_PASSWORD"),
		AllowRegistration: env("ALLOW_REGISTRATION", "true") == "true",
		AllowedOrigins:    split(env("ALLOWED_ORIGINS", "http://localhost:5173")),
	}
	if c.Mode != "development" && c.Mode != "production" && c.Mode != "test" {
		return c, errors.New("LANMESH_MODE must be development, test or production")
	}
	if c.JWTSecret == "" {
		if c.Mode == "production" {
			return c, errors.New("JWT_SECRET must be set in production")
		}
		c.JWTSecret = "local-development-secret-change-before-deploy-please"
	}
	c.AgentTicketSecret = os.Getenv("AGENT_TICKET_SECRET")
	if c.AgentTicketSecret == "" {
		if c.Mode == "production" {
			return c, errors.New("AGENT_TICKET_SECRET must be set in production")
		}
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return c, fmt.Errorf("generate development agent ticket secret: %w", err)
		}
		c.AgentTicketSecret = hex.EncodeToString(secret[:])
	}
	if len([]byte(c.AgentTicketSecret)) < 32 {
		return c, errors.New("AGENT_TICKET_SECRET must contain at least 32 bytes")
	}
	if c.AgentTicketSecret == c.JWTSecret {
		return c, errors.New("AGENT_TICKET_SECRET must be distinct from JWT_SECRET")
	}
	c.RelayPacketKeySecret = os.Getenv("RELAY_PACKET_KEY_SECRET")
	if c.RelayPacketKeySecret == "" {
		if c.Mode != "test" {
			return c, errors.New("RELAY_PACKET_KEY_SECRET must be set outside test mode")
		}
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return c, fmt.Errorf("generate test relay packet key secret: %w", err)
		}
		c.RelayPacketKeySecret = hex.EncodeToString(secret[:])
	}
	if len([]byte(c.RelayPacketKeySecret)) < 32 {
		return c, errors.New("RELAY_PACKET_KEY_SECRET must contain at least 32 bytes")
	}
	if c.RelayPacketKeySecret == c.JWTSecret || c.RelayPacketKeySecret == c.AgentTicketSecret {
		return c, errors.New("RELAY_PACKET_KEY_SECRET must be distinct from other signing secrets")
	}
	if c.Mode == "production" && c.AdminPassword == "" {
		return c, errors.New("ADMIN_PASSWORD must be set in production")
	}
	if c.AdminPassword == "" {
		c.AdminPassword = "change-this-admin-password"
	}
	if c.Mode != "development" && c.DatabaseURL == "" {
		return c, errors.New("DATABASE_URL is required outside development mode")
	}
	return c, nil
}

// LoadDotEnv imports KEY=VALUE entries and never overwrites variables supplied by the process.
func LoadDotEnv(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for lineNo := 1; s.Scan(); lineNo++ {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("%s:%d: expected KEY=VALUE", path, lineNo)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if key == "" {
			return fmt.Errorf("%s:%d: empty key", path, lineNo)
		}
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		if _, exists := os.LookupEnv(key); !exists {
			if err := os.Setenv(key, value); err != nil {
				return err
			}
		}
	}
	return s.Err()
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
func split(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
