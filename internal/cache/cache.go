package cache

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"safeskill/internal/report"
)

type Config struct {
	TTL time.Duration
}

type Cache struct {
	dir     string
	ttl     time.Duration
	hmacKey []byte
}

type entry struct {
	Hash      string         `json:"hash"`
	Report    *report.Report `json:"report"`
	Timestamp int64          `json:"timestamp"`
	MAC       string         `json:"mac"`
}

func New(dir string, cfg Config) *Cache {
	c := &Cache{dir: dir, ttl: cfg.TTL}
	os.MkdirAll(dir, 0700)
	c.hmacKey = loadOrCreateKey(filepath.Join(dir, ".hmac.key"))
	c.Prune()
	return c
}

func loadOrCreateKey(path string) []byte {
	if key, err := os.ReadFile(path); err == nil && len(key) == 32 {
		return key
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil
	}
	_ = os.WriteFile(path, key, 0600)
	return key
}

func (c *Cache) computeMAC(hash string, ts int64, r *report.Report) (string, error) {
	if len(c.hmacKey) == 0 {
		return "", fmt.Errorf("cache hmac key unavailable")
	}
	rb, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, c.hmacKey)
	fmt.Fprintf(mac, "%s|%d|", hash, ts)
	mac.Write(rb)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func (c *Cache) Check(hash string) (*report.Report, bool) {
	if c.ttl <= 0 {
		return nil, false
	}
	target := filepath.Join(c.dir, hash+".json")
	data, err := os.ReadFile(target)
	if err != nil {
		return nil, false
	}
	var e entry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, false
	}
	if e.Hash != hash || e.Report == nil || e.MAC == "" {
		os.Remove(target)
		return nil, false
	}
	expected, err := c.computeMAC(e.Hash, e.Timestamp, e.Report)
	if err != nil {
		return nil, false
	}
	gotMAC, err1 := hex.DecodeString(e.MAC)
	expMAC, err2 := hex.DecodeString(expected)
	if err1 != nil || err2 != nil || !hmac.Equal(gotMAC, expMAC) {
		os.Remove(target)
		return nil, false
	}
	if time.Now().Unix()-e.Timestamp > int64(c.ttl.Seconds()) {
		os.Remove(target)
		return nil, false
	}
	return e.Report, true
}

func (c *Cache) Store(hash string, r *report.Report) error {
	if c.ttl <= 0 {
		return nil
	}
	if err := os.MkdirAll(c.dir, 0700); err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	if len(c.hmacKey) == 0 {
		c.hmacKey = loadOrCreateKey(filepath.Join(c.dir, ".hmac.key"))
	}
	ts := time.Now().Unix()
	mac, err := c.computeMAC(hash, ts, r)
	if err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	e := entry{Hash: hash, Report: r, Timestamp: ts, MAC: mac}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	return os.WriteFile(filepath.Join(c.dir, hash+".json"), data, 0600)
}

func (c *Cache) Prune() {
	if c.ttl <= 0 {
		return
	}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(c.dir, e.Name()))
		if err != nil {
			continue
		}
		var entry entry
		if json.Unmarshal(data, &entry) != nil {
			continue
		}
		if time.Now().Unix()-entry.Timestamp > int64(c.ttl.Seconds()) {
			os.Remove(filepath.Join(c.dir, e.Name()))
		}
	}
}

func Hash(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
