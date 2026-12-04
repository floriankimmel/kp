package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Config lives at ~/.config/kp/config.toml (override: KP_CONFIG).
//
//	default = "Password"
//	session_ttl = "10m"
//	[databases]
//	Password = "~/Library/CloudStorage/Dropbox/03 Resources/Password.kdbx"
type Config struct {
	Default    string            `toml:"default"`
	SessionTTL string            `toml:"session_ttl"`
	Databases  map[string]string `toml:"databases"`
}

func configPath() string {
	if p := os.Getenv("KP_CONFIG"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "kp", "config.toml")
}

func loadConfig() (*Config, error) {
	var c Config
	p := configPath()
	if _, err := toml.DecodeFile(p, &c); err != nil {
		return nil, fmt.Errorf("read config %s: %w", p, err)
	}
	if len(c.Databases) == 0 {
		return nil, fmt.Errorf("config %s: no [databases] entries", p)
	}
	return &c, nil
}

func (c *Config) ttl() time.Duration {
	if c.SessionTTL == "" {
		return 10 * time.Minute
	}
	d, err := time.ParseDuration(c.SessionTTL)
	if err != nil || d < 0 {
		return 10 * time.Minute
	}
	return d
}

// dbName resolves a database name case-insensitively; empty → default.
func (c *Config) dbName(name string) (string, error) {
	if name == "" {
		name = c.Default
	}
	if name == "" {
		if len(c.Databases) == 1 {
			for k := range c.Databases {
				return k, nil
			}
		}
		return "", fmt.Errorf("no database given and no default set in config")
	}
	for k := range c.Databases {
		if strings.EqualFold(k, name) {
			return k, nil
		}
	}
	return "", fmt.Errorf("unknown database %q (known: %s)", name, strings.Join(c.names(), ", "))
}

func (c *Config) path(name string) string {
	p := c.Databases[name]
	if strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		p = filepath.Join(home, p[2:])
	}
	return p
}

func (c *Config) names() []string {
	n := make([]string, 0, len(c.Databases))
	for k := range c.Databases {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}
