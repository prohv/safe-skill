package cache

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"safeskill/internal/report"
)

func TestStoreAndCheck_IntegrityAndTTL(t *testing.T) {
	dir := t.TempDir()
	c := New(dir, Config{TTL: time.Hour})

	body := []byte("tarball-bytes")
	h := Hash(body)
	if h != Hash(body) || len(h) != 64 {
		t.Fatalf("unexpected hash %q", h)
	}

	rpt := report.New(nil, 0, "SAFE")
	if err := c.Store(h, rpt); err != nil {
		t.Fatalf("Store() error: %v", err)
	}

	got, ok := c.Check(h)
	if !ok || got == nil || got.ID != rpt.ID {
		t.Fatalf("Check() = (%v, %v), want hit for %s", got, ok, rpt.ID)
	}

	// Tamper with cached report payload on disk without updating MAC.
	entryPath := filepath.Join(dir, h+".json")
	raw, err := os.ReadFile(entryPath)
	if err != nil {
		t.Fatal(err)
	}
	var e entry
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	e.Report.Status = "SAFE"
	e.Report.Risk = 999
	tampered, _ := json.Marshal(e)
	if err := os.WriteFile(entryPath, tampered, 0600); err != nil {
		t.Fatal(err)
	}

	if _, ok := c.Check(h); ok {
		t.Fatal("expected Check() to reject tampered cache entry")
	}
	if _, err := os.Stat(entryPath); !os.IsNotExist(err) {
		t.Errorf("expected tampered cache file to be removed, err=%v", err)
	}
}

func TestCheck_ExpiredAndPrune(t *testing.T) {
	dir := t.TempDir()
	c := New(dir, Config{TTL: time.Second})
	h := Hash([]byte("expired"))
	rpt := report.New(nil, 0, "SAFE")
	if err := c.Store(h, rpt); err != nil {
		t.Fatal(err)
	}

	// Re-sign with an expired timestamp to verify TTL enforcement & Prune keep .hmac.key.
	entryPath := filepath.Join(dir, h+".json")
	oldTS := time.Now().Unix() - 120
	mac, err := c.computeMAC(h, oldTS, rpt)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(entry{Hash: h, Report: rpt, Timestamp: oldTS, MAC: mac})
	if err := os.WriteFile(entryPath, b, 0600); err != nil {
		t.Fatal(err)
	}

	c.Prune()
	if _, err := os.Stat(entryPath); !os.IsNotExist(err) {
		t.Errorf("expected Prune() to delete expired entry")
	}
	if _, err := os.Stat(filepath.Join(dir, ".hmac.key")); err != nil {
		t.Errorf("expected Prune() to preserve .hmac.key: %v", err)
	}
}
