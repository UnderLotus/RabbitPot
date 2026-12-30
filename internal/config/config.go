package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

const CurrentVersion = 1

type Config struct {
	Version int         `yaml:"version"`
	Seed    int64       `yaml:"seed"`
	Network Network     `yaml:"network"`
	Decoys  []Decoy     `yaml:"decoys"`
	Alert   AlertConfig `yaml:"alert"`
}

type Network struct {
	Subnet  string   `yaml:"subnet"`
	Gateway string   `yaml:"gateway,omitempty"`
	Parent  string   `yaml:"parent"`
	Pool    string   `yaml:"pool,omitempty"`
	Exclude []string `yaml:"exclude,omitempty"`
}

type Decoy struct {
	ID           string    `yaml:"id"`
	Archetype    string    `yaml:"archetype"`
	Hostname     string    `yaml:"hostname"`
	IP           string    `yaml:"ip"`
	MAC          string    `yaml:"mac"`
	SSHVersion   string    `yaml:"ssh_version,omitempty"`
	Firmware     string    `yaml:"firmware,omitempty"`
	Location     string    `yaml:"location,omitempty"`
	HTTPTitle    string    `yaml:"http_title,omitempty"`
	ServerHeader string    `yaml:"server_header,omitempty"`
	Services     []Service `yaml:"services"`
}

type Service struct {
	Name  string `yaml:"name"`
	Port  int    `yaml:"port"`
	Label string `yaml:"label,omitempty"`
}

type AlertConfig struct {
	WindowSeconds int         `yaml:"window_seconds"`
	Allowlist     []AllowRule `yaml:"allowlist,omitempty"`
}

type AllowRule struct {
	SrcIP    string   `yaml:"src_ip"`
	Services []string `yaml:"services,omitempty"`
	Note     string   `yaml:"note,omitempty"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Alert.WindowSeconds <= 0 {
		cfg.Alert.WindowSeconds = 60
	}
	return &cfg, nil
}

func Save(path string, cfg *Config) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write config %s: %w", path, err)
	}
	return nil
}

func (c *Config) FindDecoy(id string) (*Decoy, bool) {
	for i := range c.Decoys {
		if c.Decoys[i].ID == id {
			return &c.Decoys[i], true
		}
	}
	return nil, false
}
