package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"safeskill/internal/config"
)

func TestNewProxyServer_FailsClosedOnMalformedConfig(t *testing.T) {
	tmp := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origWD)

	if err := os.MkdirAll(".safeskill", 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(".safeskill", "config.json")

	// Malformed JSON must abort proxy initialization.
	if err := os.WriteFile(cfgPath, []byte(`{"threshold":`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newProxyServer(nil); err == nil {
		t.Fatal("expected error for malformed .safeskill/config.json")
	}

	// Invalid cache TTL must abort proxy initialization.
	if err := os.WriteFile(cfgPath, []byte(`{"cache":{"enabled":true,"ttl":"bogus"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newProxyServer(nil); err == nil {
		t.Fatal("expected error for invalid cache.ttl in .safeskill/config.json")
	}
}

func TestExecuteScan_AppliesConfigAndAllowlist(t *testing.T) {
	pkg := t.TempDir()
	os.WriteFile(filepath.Join(pkg, "evil.js"), []byte("eval('x');\n"), 0644)

	allowRaw := []byte(`{"suppressions":[{"rule_id":"SS-EVAL-001","path":"evil.js","reason":"test fixture"}]}`)
	allowPath := filepath.Join(t.TempDir(), "allow.json")
	os.WriteFile(allowPath, allowRaw, 0600)

	// Without suppression: WARNING (50).
	r1, _, err := executeScan(pkg, 2, nil, nil)
	if err != nil {
		t.Fatalf("executeScan error: %v", err)
	}
	if r1.Status != "WARNING" || r1.Risk != 50 {
		t.Errorf("without allowlist: got %s (%d), want WARNING (50)", r1.Status, r1.Risk)
	}

	// Verify config threshold override (40 -> BLOCKED).
	cfg := &config.FileConfig{Threshold: 40}
	r2, _, err := executeScan(pkg, 2, cfg, nil)
	if err != nil {
		t.Fatalf("executeScan error: %v", err)
	}
	if r2.Status != "BLOCKED" {
		t.Errorf("with threshold=40: got %s, want BLOCKED", r2.Status)
	}

	// Verify allowlist suppresses SS-EVAL-001 -> SAFE (0).
	allow, err := config.LoadAllow(allowPath)
	if err != nil {
		t.Fatal(err)
	}
	r3, _, err := executeScan(pkg, 2, nil, allow)
	if err != nil {
		t.Fatalf("executeScan error: %v", err)
	}
	if r3.Status != "SAFE" || r3.Risk != 0 || r3.Skipped == nil || r3.Skipped.Suppressed != 1 {
		t.Errorf("with allowlist: got %+v, want SAFE with Suppressed=1", r3)
	}
}

func TestBuildWrapEnvAndLockfileWarnings(t *testing.T) {
	env := buildWrapEnv([]string{
		"PATH=/usr/bin",
		"npm_config_registry=https://registry.npmjs.org/",
		"npm_config_proxy=http://old:1234",
	}, 9191)

	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "npm_config_registry=http://127.0.0.1:9191/") {
		t.Errorf("missing scoped proxy registry in env: %v", env)
	}
	if !strings.Contains(joined, "npm_config_replace_registry_host=always") {
		t.Errorf("missing replace_registry_host=always in env: %v", env)
	}
	if strings.Contains(joined, "https://registry.npmjs.org/") {
		t.Errorf("old registry should be overridden, got: %v", env)
	}

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"packages":{"a":{"resolved":"https://custom.corp/a.tgz"}}}`), 0600)
	os.WriteFile(filepath.Join(dir, ".npmrc"), []byte("@corp:registry=https://custom.corp/\n"), 0600)
	warnings := checkLockfileWarnings(dir)
	if len(warnings) != 2 {
		t.Errorf("expected 2 lockfile/.npmrc warnings, got %v", warnings)
	}
}
