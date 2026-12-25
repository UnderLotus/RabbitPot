package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	DefaultCacheFile = ".rabbitpot-scan-cache.json"
	DefaultCacheTTL  = 30 * time.Minute
)

type cachePayload struct {
	Subnet       string    `json:"subnet"`
	Pool         string    `json:"pool"`
	ScannedAt    time.Time `json:"scanned_at"`
	OccupiedIPs  []string  `json:"occupied_ips"`
	OccupiedMACs []string  `json:"occupied_macs"`
	Hints        Hints     `json:"hints"`
}

func LoadCache(path, subnet, pool string, now time.Time, ttl time.Duration) (*Result, time.Time, bool) {
	if strings.TrimSpace(path) == "" || ttl <= 0 {
		return nil, time.Time{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}, false
	}
	var p cachePayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, time.Time{}, false
	}
	if strings.TrimSpace(p.Subnet) != strings.TrimSpace(subnet) ||
		strings.TrimSpace(p.Pool) != strings.TrimSpace(pool) {
		return nil, time.Time{}, false
	}
	if p.ScannedAt.IsZero() || now.Before(p.ScannedAt) || now.Sub(p.ScannedAt) >= ttl {
		return nil, time.Time{}, false
	}

	res := &Result{
		OccupiedIPs:  make(map[string]struct{}, len(p.OccupiedIPs)),
		OccupiedMACs: make(map[string]struct{}, len(p.OccupiedMACs)),
		Hints:        p.Hints,
	}
	for _, ip := range p.OccupiedIPs {
		if ip != "" {
			res.OccupiedIPs[ip] = struct{}{}
		}
	}
	for _, mac := range p.OccupiedMACs {
		if mac != "" {
			res.OccupiedMACs[mac] = struct{}{}
		}
	}
	return res, p.ScannedAt, true
}

func SaveCache(path, subnet, pool string, res *Result, now time.Time) error {
	if strings.TrimSpace(path) == "" || res == nil {
		return nil
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create scan cache dir: %w", err)
		}
	}

	ips := make([]string, 0, len(res.OccupiedIPs))
	for ip := range res.OccupiedIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	macs := make([]string, 0, len(res.OccupiedMACs))
	for mac := range res.OccupiedMACs {
		macs = append(macs, mac)
	}
	sort.Strings(macs)

	data, err := json.MarshalIndent(cachePayload{
		Subnet:       strings.TrimSpace(subnet),
		Pool:         strings.TrimSpace(pool),
		ScannedAt:    now.UTC(),
		OccupiedIPs:  ips,
		OccupiedMACs: macs,
		Hints:        res.Hints,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal scan cache: %w", err)
	}
	data = append(data, '\n')

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write scan cache temp file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit scan cache: %w", err)
	}
	return nil
}
