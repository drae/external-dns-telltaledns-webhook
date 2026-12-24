package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(pairs ...string) func(string) string {
	return func(name string) string {
		for i := 0; i < len(pairs); i += 2 {
			if pairs[i] == name {
				return pairs[i+1]
			}
		}
		return ""
	}
}

func TestLoadConfig(t *testing.T) {
	cfg, err := loadConfig(env("TELLTALE_URL", "http://192.0.2.1:8053", "TELLTALE_TOKEN", "tt_a_b", "DOMAIN_FILTER", "example.com, example.org", "EXCLUDE_DOMAIN_FILTER", "lan.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"a.example.com": true, "a.example.org": true, "a.lan.example.com": false, "example.net": false} {
		if got := cfg.filter.Match(name); got != want {
			t.Errorf("%s: match is %v", name, got)
		}
	}
	if cfg.webhookAddr != "127.0.0.1:8888" {
		t.Errorf("the webhook listens on %s by default", cfg.webhookAddr)
	}
}

func TestRegexExclusionAlone(t *testing.T) {
	cfg, err := loadConfig(env("TELLTALE_URL", "http://h", "TELLTALE_TOKEN", "t", "REGEX_DOMAIN_EXCLUSION", `^secret\.`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.filter.Match("a.example.com") || cfg.filter.Match("secret.example.com") {
		t.Error("only the exclusion should apply")
	}
}

func TestTokenFileIsReadAgain(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	write := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("one\n")
	cfg, err := loadConfig(env("TELLTALE_URL", "http://h", "TELLTALE_TOKEN_FILE", file))
	if err != nil {
		t.Fatal(err)
	}
	write("two\n")
	if token, err := cfg.token(); err != nil || token != "two" {
		t.Errorf("got %q, %v", token, err)
	}
}

func TestEveryProblemIsReported(t *testing.T) {
	_, err := loadConfig(env("DRY_RUN", "maybe", "TELLTALE_TIMEOUT", "-1s", "LOG_FORMAT", "xml", "REGEX_DOMAIN_FILTER", "(", "LOG_LEVEL", "loud"))
	if err == nil {
		t.Fatal("no error")
	}
	for _, name := range []string{"TELLTALE_URL", "TELLTALE_TOKEN", "DRY_RUN", "TELLTALE_TIMEOUT", "LOG_FORMAT", "REGEX_DOMAIN_FILTER", "LOG_LEVEL"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("%s isn't mentioned in: %v", name, err)
		}
	}
}

func TestDNSWeaverNeedsTargets(t *testing.T) {
	base := []string{"TELLTALE_URL", "http://h", "TELLTALE_TOKEN", "t", "MODE", "dnsweaver"}
	if _, err := loadConfig(env(base...)); err == nil || !strings.Contains(err.Error(), "DNSWEAVER_TARGETS") {
		t.Errorf("got %v", err)
	}
	cfg, err := loadConfig(env(append(base, "DNSWEAVER_TARGETS", "192.0.2.10")...))
	if err != nil || cfg.mode != modeDNSWeaver || len(cfg.targets) != 1 {
		t.Errorf("got %+v, %v", cfg, err)
	}
	if _, err := loadConfig(env("TELLTALE_URL", "http://h", "TELLTALE_TOKEN", "t", "MODE", "other")); err == nil {
		t.Error("an unknown mode was accepted")
	}
}
