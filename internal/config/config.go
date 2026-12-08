package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"
)

// DefaultWorkers returns min(runtime.NumCPU(), 16) with a floor of 4.
func DefaultWorkers() int {
	n := runtime.NumCPU()
	if n < 4 {
		return 4
	}
	if n > 16 {
		return 16
	}
	return n
}

// LoadOptional loads a JSON config file, returning (nil, nil) if it does not exist.
func LoadOptional(path string) (*FileConfig, error) {
	cfg, err := Load(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return cfg, nil
}

type FileConfig struct {
	Threshold int            `json:"threshold"`
	Workers   int            `json:"workers"`
	Rules     map[string]int `json:"rules"`
	Proxy     struct {
		Port     int    `json:"port"`
		Upstream string `json:"upstream"`
	} `json:"proxy"`
	Cache struct {
		Enabled bool   `json:"enabled"`
		TTL     string `json:"ttl"`
	} `json:"cache"`
}

func Load(path string) (*FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg FileConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *FileConfig) CacheTTL() (time.Duration, error) {
	if !c.Cache.Enabled || c.Cache.TTL == "" || c.Cache.TTL == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(c.Cache.TTL)
	if err != nil {
		return 0, fmt.Errorf("invalid cache.ttl %q: %w", c.Cache.TTL, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("invalid cache.ttl %q: must be non-negative", c.Cache.TTL)
	}
	return d, nil
}
