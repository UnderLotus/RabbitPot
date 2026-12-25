package scan

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScanCacheRoundTripAndTTL(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultCacheFile)
	now := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)

	in := &Result{
		OccupiedIPs: map[string]struct{}{
			"192.168.1.10": {},
			"192.168.1.20": {},
		},
		OccupiedMACs: map[string]struct{}{
			"00:11:32:aa:bb:cc": {},
		},
		Hints: Hints{HasSynology: true},
	}
	if err := SaveCache(path, "192.168.1.0/24", "192.168.1.100-192.168.1.200", in, now); err != nil {
		t.Fatalf("SaveCache failed: %v", err)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat cache: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("cache permissions = %o, want 600", perm)
	}

	// Hit within 30m TTL.
	got, ts, ok := LoadCache(path, "192.168.1.0/24", "192.168.1.100-192.168.1.200", now.Add(25*time.Minute), DefaultCacheTTL)
	if !ok {
		t.Fatalf("expected cache hit within 30m")
	}
	if !ts.Equal(now) || !got.Hints.HasSynology || len(got.OccupiedIPs) != 2 || len(got.OccupiedMACs) != 1 {
		t.Fatalf("unexpected cached result: ts=%v res=%+v", ts, got)
	}

	// Expired at 30m.
	if _, _, ok := LoadCache(path, "192.168.1.0/24", "192.168.1.100-192.168.1.200", now.Add(30*time.Minute), DefaultCacheTTL); ok {
		t.Fatalf("expected cache miss at 30m expiry")
	}

	// Scope mismatch (different pool) misses.
	if _, _, ok := LoadCache(path, "192.168.1.0/24", "192.168.1.120-192.168.1.240", now.Add(5*time.Minute), DefaultCacheTTL); ok {
		t.Fatalf("expected cache miss for different pool")
	}
}
