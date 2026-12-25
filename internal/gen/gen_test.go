package gen

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/underlotus/rabbitpot/internal/archetype"
	"github.com/underlotus/rabbitpot/internal/scan"
)

func TestGenerateDeterminismAndConsistency(t *testing.T) {
	opts := Options{
		Subnet:  "192.168.1.0/24",
		Pool:    "192.168.1.120-192.168.1.240",
		Gateway: "192.168.1.1",
		Count:   8,
		Preset:  "home",
		NASMode: "auto",
		Parent:  "ovs_eth0",
		Seed:    123456,
	}

	out1, err := Generate(opts)
	if err != nil {
		t.Fatalf("Generate 1 failed: %v", err)
	}
	out2, err := Generate(opts)
	if err != nil {
		t.Fatalf("Generate 2 failed: %v", err)
	}
	if !reflect.DeepEqual(out1.Config, out2.Config) {
		t.Fatalf("same seed produced non-deterministic config")
	}

	seenID := map[string]bool{}
	seenIP := map[string]bool{}
	seenMAC := map[string]bool{}
	for _, d := range out1.Config.Decoys {
		if seenID[d.ID] {
			t.Fatalf("duplicate ID %q", d.ID)
		}
		seenID[d.ID] = true
		if seenIP[d.IP] {
			t.Fatalf("duplicate IP %q", d.IP)
		}
		seenIP[d.IP] = true
		if seenMAC[d.MAC] {
			t.Fatalf("duplicate MAC %q", d.MAC)
		}
		seenMAC[d.MAC] = true

		spec, ok := archetype.Get(d.Archetype)
		if !ok {
			t.Fatalf("unknown archetype %q", d.Archetype)
		}
		matchedOUI := false
		for _, oui := range spec.OUIs {
			if strings.HasPrefix(strings.ToUpper(d.MAC), strings.ToUpper(oui)+":") {
				matchedOUI = true
				break
			}
		}
		if !matchedOUI {
			t.Fatalf("decoy %q (%s) MAC %q does not match archetype OUIs %v", d.ID, d.Archetype, d.MAC, spec.OUIs)
		}
	}
}

func TestGenerateIPSpreading(t *testing.T) {
	out, err := Generate(Options{
		Subnet: "192.168.1.0/24",
		Pool:   "192.168.1.100-192.168.1.220",
		Count:  6,
		Seed:   99,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	// Verify IPs span a wide range rather than forming a contiguous cluster.
	first := ipv4ToUint32(netip.MustParseAddr(out.Config.Decoys[0].IP))
	last := ipv4ToUint32(netip.MustParseAddr(out.Config.Decoys[len(out.Config.Decoys)-1].IP))
	if last-first < 60 {
		t.Fatalf("expected spread IPs across pool, got span=%d (%s..%s)",
			last-first, out.Config.Decoys[0].IP, out.Config.Decoys[len(out.Config.Decoys)-1].IP)
	}
}

func TestGenerateHalfInLowHalf(t *testing.T) {
	out, err := Generate(Options{
		Subnet:  "192.168.1.0/24",
		Gateway: "192.168.1.1",
		Count:   8,
		Seed:    42,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	lowCount := 0
	for _, d := range out.Config.Decoys {
		oct := netip.MustParseAddr(d.IP).As4()[3]
		if oct <= 128 {
			lowCount++
		}
	}
	if lowCount != 4 {
		t.Fatalf("expected 4 of 8 decoys in low half of subnet, got %d (%+v)", lowCount, out.Config.Decoys)
	}
}

func TestWindowsPCExcludedFromDefaultRolls(t *testing.T) {
	for _, mode := range []string{"auto", "bait"} {
		for seed := int64(1); seed <= 20; seed++ {
			out, err := Generate(Options{
				Subnet:  "192.168.1.0/24",
				Count:   8,
				NASMode: mode,
				Seed:    seed,
			})
			if err != nil {
				t.Fatalf("mode=%s seed=%d failed: %v", mode, seed, err)
			}
			for _, d := range out.Config.Decoys {
				if d.Archetype == archetype.IDWindowsPC {
					t.Fatalf("mode=%s seed=%d unexpectedly rolled windows-pc by default", mode, seed)
				}
			}
		}
	}
	if _, ok := archetype.Get(archetype.IDWindowsPC); !ok {
		t.Fatalf("windows-pc must remain available in archetype catalog for manual selection")
	}
}

func TestGenerateCollisionAvoidance(t *testing.T) {
	occupied := map[string]struct{}{
		"192.168.1.200": {},
		"192.168.1.201": {},
		"192.168.1.202": {},
	}
	out, err := Generate(Options{
		Subnet:  "192.168.1.0/24",
		Pool:    "192.168.1.200-192.168.1.210",
		Exclude: []string{"192.168.1.203,192.168.1.204"},
		Count:   6,
		Seed:    7,
		ScanResult: &scan.Result{
			OccupiedIPs:  occupied,
			OccupiedMACs: map[string]struct{}{},
		},
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if out.ExcludedCount != 5 {
		t.Fatalf("ExcludedCount = %d, want 5", out.ExcludedCount)
	}
	for _, d := range out.Config.Decoys {
		if _, bad := occupied[d.IP]; bad {
			t.Fatalf("allocated occupied IP %s", d.IP)
		}
		if d.IP == "192.168.1.203" || d.IP == "192.168.1.204" {
			t.Fatalf("allocated excluded IP %s", d.IP)
		}
	}
}

func TestNASAlignmentModes(t *testing.T) {
	hasArchetype := func(out *Output, id string) bool {
		for _, d := range out.Config.Decoys {
			if d.Archetype == id {
				return true
			}
		}
		return false
	}

	// auto + Synology detected -> synology-nas
	outSyn, err := Generate(Options{
		Subnet: "192.168.1.0/24", Count: 6, NASMode: "auto", Seed: 1,
		ScanResult: &scan.Result{Hints: scan.Hints{HasSynology: true}},
	})
	if err != nil || !hasArchetype(outSyn, archetype.IDSynologyNAS) {
		t.Fatalf("expected synology-nas when Synology detected (err=%v)", err)
	}

	// auto + QNAP detected -> qnap-nas
	outQNAP, err := Generate(Options{
		Subnet: "192.168.1.0/24", Count: 6, NASMode: "auto", Seed: 1,
		ScanResult: &scan.Result{Hints: scan.Hints{HasQNAP: true}},
	})
	if err != nil || !hasArchetype(outQNAP, archetype.IDQNAPNAS) {
		t.Fatalf("expected qnap-nas when QNAP detected (err=%v)", err)
	}

	// auto + no scan -> defaults to qnap-nas
	outNoScan, err := Generate(Options{
		Subnet: "192.168.1.0/24", Count: 6, NASMode: "auto", Seed: 1,
	})
	if err != nil || !hasArchetype(outNoScan, archetype.IDQNAPNAS) {
		t.Fatalf("expected qnap-nas default when no scan (err=%v)", err)
	}

	// explicit synology
	outExp, err := Generate(Options{
		Subnet: "192.168.1.0/24", Count: 6, NASMode: "synology", Seed: 1,
	})
	if err != nil || !hasArchetype(outExp, archetype.IDSynologyNAS) {
		t.Fatalf("expected synology-nas for --nas synology (err=%v)", err)
	}

	// bait mode prefers qnap-nas even if Synology detected
	outBait, err := Generate(Options{
		Subnet: "192.168.1.0/24", Count: 6, NASMode: "bait", Seed: 1,
		ScanResult: &scan.Result{Hints: scan.Hints{HasSynology: true}},
	})
	if err != nil || !hasArchetype(outBait, archetype.IDQNAPNAS) {
		t.Fatalf("expected qnap-nas for --nas bait (err=%v)", err)
	}
}

func TestRenderComposeHardening(t *testing.T) {
	out, err := Generate(Options{
		Subnet:  "192.168.1.0/24",
		Gateway: "192.168.1.1",
		Count:   3,
		Parent:  "ovs_eth0",
		Seed:    55,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	yml := RenderCompose(out.Config, "")
	for _, must := range []string{
		"user: \"",
		"read_only: true",
		"- ALL",
		"net.ipv4.ip_unprivileged_port_start=0",
		"no-new-privileges:true",
		"driver: macvlan",
		"internal: true",
		"parent: ovs_eth0",
		"./logs:/var/log/rabbitpot:ro",
		"./state:/var/lib/rabbitpot:rw",
		"/etc/localtime:/etc/localtime:ro",
		"container_name: rabbitpot-arpwatch",
		"- NET_RAW",
		"./logs/arpwatch:/var/log/rabbitpot:rw",
	} {
		if !strings.Contains(yml, must) {
			t.Fatalf("compose missing %q", must)
		}
	}
	if strings.Contains(yml, "docker.sock") {
		t.Fatalf("compose must never mount docker.sock")
	}
	for _, d := range out.Config.Decoys {
		wantMount := "./logs/" + d.ID + ":/var/log/rabbitpot:rw"
		if !strings.Contains(yml, wantMount) {
			t.Fatalf("compose missing per-decoy log mount %q", wantMount)
		}
	}
}

func TestOSProfileAndLocationConsistency(t *testing.T) {
	for seed := int64(1); seed <= 25; seed++ {
		out, err := Generate(Options{
			Subnet: "192.168.1.0/24",
			Count:  8,
			Seed:   seed,
		})
		if err != nil {
			t.Fatalf("seed %d failed: %v", seed, err)
		}
		for _, d := range out.Config.Decoys {
			spec, _ := archetype.Get(d.Archetype)
			if len(spec.OSProfiles) > 0 {
				matched := false
				for _, p := range spec.OSProfiles {
					if d.Firmware == p.Firmware && d.SSHVersion == p.SSHBanner && d.ServerHeader == p.ServerHeader {
						matched = true
						break
					}
				}
				if !matched {
					t.Fatalf("seed %d decoy %s (%s) mismatched OS tuple: fw=%q ssh=%q server=%q",
						seed, d.ID, d.Archetype, d.Firmware, d.SSHVersion, d.ServerHeader)
				}
			}
			if wantLoc := inferLocationFromHostname(d.Hostname); wantLoc != "" && d.Location != wantLoc {
				t.Fatalf("seed %d decoy %s location %q mismatches hostname (want %q)",
					seed, d.Hostname, d.Location, wantLoc)
			}
		}
	}
}
