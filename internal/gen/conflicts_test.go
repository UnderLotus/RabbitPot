package gen

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/underlotus/rabbitpot/internal/archetype"
	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/scan"
)

func TestDetectAndResolveConflicts(t *testing.T) {
	cfg := &config.Config{
		Version: config.CurrentVersion,
		Network: config.Network{
			Subnet:  "192.168.1.0/24",
			Pool:    "192.168.1.120-192.168.1.125",
			Gateway: "192.168.1.1",
			Parent:  "ovs_eth0",
		},
		Decoys: []config.Decoy{
			{ID: "nas-1", Archetype: archetype.IDQNAPNAS, IP: "192.168.1.120", MAC: "e8:43:b6:01:02:03"},
			{ID: "win-1", Archetype: archetype.IDWindowsPC, IP: "192.168.1.121", MAC: "d8:9e:f3:11:22:33"},
			{ID: "pi-1", Archetype: archetype.IDRaspberryPi, IP: "192.168.1.122", MAC: "e4:5f:01:aa:bb:cc"},
		},
	}

	// No conflicts when scan is clean.
	if c := DetectConflicts(cfg, &scan.Result{}); len(c) != 0 {
		t.Fatalf("expected 0 conflicts, got %+v", c)
	}

	// nas-1 IP occupied, pi-1 MAC occupied, win-1 untouched.
	res := &scan.Result{
		OccupiedIPs:  map[string]struct{}{"192.168.1.120": {}},
		OccupiedMACs: map[string]struct{}{"E4:5F:01:AA:BB:CC": {}},
	}
	rng := rand.New(rand.NewSource(42))
	changes, err := ResolveConflicts(cfg, res, rng)
	if err != nil {
		t.Fatalf("ResolveConflicts failed: %v", err)
	}
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes, got %+v", changes)
	}

	// nas-1 got a new IP, kept MAC.
	if cfg.Decoys[0].IP == "192.168.1.120" || cfg.Decoys[0].MAC != "e8:43:b6:01:02:03" {
		t.Fatalf("unexpected nas-1 update: %+v", cfg.Decoys[0])
	}
	// win-1 untouched.
	if cfg.Decoys[1].IP != "192.168.1.121" || cfg.Decoys[1].MAC != "d8:9e:f3:11:22:33" {
		t.Fatalf("expected win-1 untouched, got %+v", cfg.Decoys[1])
	}
	// pi-1 kept IP, got a new valid Raspberry Pi MAC.
	if cfg.Decoys[2].IP != "192.168.1.122" || cfg.Decoys[2].MAC == "e4:5f:01:aa:bb:cc" {
		t.Fatalf("unexpected pi-1 update: %+v", cfg.Decoys[2])
	}
	if archetype.MatchVendorOUI(cfg.Decoys[2].MAC) != archetype.IDRaspberryPi {
		t.Fatalf("replacement MAC %s does not match raspberry-pi OUI", cfg.Decoys[2].MAC)
	}

	// After resolution, re-running detection reports zero conflicts.
	if c := DetectConflicts(cfg, res); len(c) != 0 {
		t.Fatalf("expected 0 conflicts after resolution, got %+v", c)
	}
}

func TestResolveConflictsExhaustedPool(t *testing.T) {
	cfg := &config.Config{
		Version: config.CurrentVersion,
		Network: config.Network{
			Subnet: "192.168.1.0/24",
			Pool:   "192.168.1.120-192.168.1.120",
		},
		Decoys: []config.Decoy{
			{ID: "nas-1", Archetype: archetype.IDQNAPNAS, IP: "192.168.1.120", MAC: "e8:43:b6:01:02:03"},
		},
	}
	res := &scan.Result{OccupiedIPs: map[string]struct{}{"192.168.1.120": {}}}
	_, err := ResolveConflicts(cfg, res, rand.New(rand.NewSource(1)))
	if err == nil || !strings.Contains(err.Error(), "no free IP") {
		t.Fatalf("expected exhausted pool error, got %v", err)
	}
}

func TestResolveConflictsFirstUsesOffsetWithMin3(t *testing.T) {
	cfg := &config.Config{
		Version: config.CurrentVersion,
		Network: config.Network{
			Subnet:  "192.168.1.0/24",
			Pool:    "192.168.1.10-192.168.1.30",
			Gateway: "192.168.1.1",
		},
		Decoys: []config.Decoy{
			{ID: "d1", Archetype: archetype.IDQNAPNAS, IP: "192.168.1.15", MAC: "e8:43:b6:01:02:03"},
			{ID: "d2", Archetype: archetype.IDWindowsPC, IP: "192.168.1.20", MAC: "d8:9e:f3:11:22:33"},
			{ID: "d3", Archetype: archetype.IDRaspberryPi, IP: "192.168.1.25", MAC: "e4:5f:01:aa:bb:cc"},
		},
	}
	res := &scan.Result{
		OccupiedIPs: map[string]struct{}{
			"192.168.1.10": {}, // lowest free is .11; default offset +8 -> .19
			"192.168.1.15": {},
			"192.168.1.20": {},
		},
	}
	changes, err := ResolveConflicts(cfg, res, rand.New(rand.NewSource(7)))
	if err != nil {
		t.Fatalf("ResolveConflicts failed: %v", err)
	}
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes, got %d", len(changes))
	}
	if cfg.Decoys[0].IP != "192.168.1.19" {
		t.Fatalf("expected first conflict d1 to receive lowestFree+8 (192.168.1.19), got %s", cfg.Decoys[0].IP)
	}
	if cfg.Decoys[1].IP == "192.168.1.19" || cfg.Decoys[1].IP == "192.168.1.20" || cfg.Decoys[1].IP == "192.168.1.25" {
		t.Fatalf("unexpected second conflict d2 IP %s", cfg.Decoys[1].IP)
	}

	// Passing offset < 3 clamps to MinConflictOffset (3): lowestFree .11 + 3 -> .14.
	cfg2 := &config.Config{
		Version: config.CurrentVersion,
		Network: config.Network{
			Subnet: "192.168.1.0/24",
			Pool:   "192.168.1.10-192.168.1.20",
		},
		Decoys: []config.Decoy{
			{ID: "d1", Archetype: archetype.IDQNAPNAS, IP: "192.168.1.15", MAC: "e8:43:b6:01:02:03"},
		},
	}
	if _, err := ResolveConflictsWithOffset(cfg2, &scan.Result{
		OccupiedIPs: map[string]struct{}{"192.168.1.10": {}, "192.168.1.15": {}},
	}, rand.New(rand.NewSource(1)), 1); err != nil {
		t.Fatalf("ResolveConflictsWithOffset failed: %v", err)
	}
	if cfg2.Decoys[0].IP != "192.168.1.14" {
		t.Fatalf("expected offset clamped to 3 (192.168.1.14), got %s", cfg2.Decoys[0].IP)
	}
}

func TestExcludePersistedAndRespectedInCheckFix(t *testing.T) {
	out, err := Generate(Options{
		Subnet:  "192.168.1.0/24",
		Pool:    "192.168.1.120-192.168.1.126",
		Exclude: []string{"192.168.1.121, 192.168.1.123-192.168.1.124"},
		Count:   2,
		Seed:    9,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if len(out.Config.Network.Exclude) != 2 ||
		out.Config.Network.Exclude[0] != "192.168.1.121" ||
		out.Config.Network.Exclude[1] != "192.168.1.123-192.168.1.124" {
		t.Fatalf("expected normalized excludes persisted in config, got %+v", out.Config.Network.Exclude)
	}

	// Simulate an excluded IP colliding with a decoy and confirm check --fix avoids all excluded IPs.
	out.Config.Decoys[0].IP = "192.168.1.121"
	out.Config.Decoys[1].IP = "192.168.1.120"
	conflicts := DetectConflicts(out.Config, &scan.Result{})
	if len(conflicts) != 1 || conflicts[0].Reasons[0] != "ip_excluded" {
		t.Fatalf("expected 1 ip_excluded conflict, got %+v", conflicts)
	}

	changes, err := ResolveConflictsWithOffset(out.Config, &scan.Result{}, rand.New(rand.NewSource(3)), 3)
	if err != nil {
		t.Fatalf("ResolveConflictsWithOffset failed: %v", err)
	}
	if len(changes) != 1 {
		t.Fatalf("expected 1 change, got %+v", changes)
	}
	gotIP := out.Config.Decoys[0].IP
	for _, forbidden := range []string{"192.168.1.120", "192.168.1.121", "192.168.1.123", "192.168.1.124"} {
		if gotIP == forbidden {
			t.Fatalf("replacement IP %s landed on excluded/occupied address", gotIP)
		}
	}
}
