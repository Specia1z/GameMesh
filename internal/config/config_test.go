package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDotEnvDoesNotOverrideProcessEnvironment(t *testing.T) {
	t.Setenv("LANMESH_TEST_KEEP", "process")
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("# local\nLANMESH_TEST_KEEP=file\nLANMESH_TEST_NEW=\"quoted value\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := LoadDotEnv(path); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("LANMESH_TEST_KEEP"); got != "process" {
		t.Fatalf("process env should win; got %q", got)
	}
	if got := os.Getenv("LANMESH_TEST_NEW"); got != "quoted value" {
		t.Fatalf("dotenv value not loaded: %q", got)
	}
}

func TestLoadDotEnvRejectsMalformedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("BROKEN_LINE\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := LoadDotEnv(path); err == nil {
		t.Fatal("expected malformed dotenv line to fail")
	}
}

func TestLoadRejectsProductionAgentTicketSecretReuseOrWeakValue(t *testing.T) {
	for _, tc := range []struct{ name, ticketSecret string }{
		{name: "missing"},
		{name: "too short", ticketSecret: "short"},
		{name: "reused login secret", ticketSecret: "{{SECRET_login_secret_for_tests_0001}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LANMESH_MODE", "production")
			t.Setenv("DATABASE_URL", "postgres://example.invalid/db")
			t.Setenv("JWT_SECRET", "{{SECRET_login_secret_for_tests_0001}}")
			t.Setenv("AGENT_TICKET_SECRET", tc.ticketSecret)
			t.Setenv("RELAY_PACKET_KEY_SECRET", "{{SECRET_relay_packet_secret_for_tests_0001}}")
			t.Setenv("ADMIN_PASSWORD", "{{SECRET_admin_password_for_tests}}")
			if _, err := Load(); err == nil {
				t.Fatal("expected invalid production ticket key configuration to fail")
			}
		})
	}
}

func TestLoadRequiresDistinctPersistentRelayPacketKeyInProduction(t *testing.T) {
	for _, tc := range []struct{ name, relaySecret string }{
		{name: "missing"},
		{name: "weak", relaySecret: "short"},
		{name: "same as login", relaySecret: "{{SECRET_login_secret_for_tests_0001}}"},
		{name: "same as ticket", relaySecret: "{{SECRET_agent_ticket_for_tests_0001}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LANMESH_MODE", "production")
			t.Setenv("DATABASE_URL", "postgres://example.invalid/db")
			t.Setenv("JWT_SECRET", "{{SECRET_login_secret_for_tests_0001}}")
			t.Setenv("AGENT_TICKET_SECRET", "{{SECRET_agent_ticket_for_tests_0001}}")
			t.Setenv("RELAY_PACKET_KEY_SECRET", tc.relaySecret)
			t.Setenv("ADMIN_PASSWORD", "{{SECRET_admin_password_for_tests}}")
			if _, err := Load(); err == nil {
				t.Fatal("expected invalid relay packet key config to fail")
			}
		})
	}
}

func TestLoadCreatesDistinctDevelopmentAgentTicketSecret(t *testing.T) {
	t.Setenv("LANMESH_MODE", "test")
	t.Setenv("DATABASE_URL", "postgres://test.invalid/db")
	t.Setenv("JWT_SECRET", "{{SECRET_login_secret_for_tests_0001}}")
	t.Setenv("AGENT_TICKET_SECRET", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AgentTicketSecret) < 32 || cfg.AgentTicketSecret == cfg.JWTSecret {
		t.Fatalf("invalid development ticket secret configuration")
	}
}
