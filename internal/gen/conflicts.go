package gen

import (
	"fmt"
	"math/rand"
	"net/netip"
	"strings"

	"github.com/underlotus/rabbitpot/internal/archetype"
	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/scan"
)

type Conflict struct {
	DecoyID string
	IP      string
	MAC     string
	Reasons []string
}

type ConflictChange struct {
	DecoyID string
	OldIP   string
	NewIP   string
	OldMAC  string
	NewMAC  string
	Reasons []string
}

func DetectConflicts(cfg *config.Config, scanRes *scan.Result) []Conflict {
	occupiedIPs := make(map[string]struct{})
	occupiedMACs := make(map[string]struct{})
	if scanRes != nil {
		for ip := range scanRes.OccupiedIPs {
			occupiedIPs[strings.TrimSpace(ip)] = struct{}{}
		}
		for mac := range scanRes.OccupiedMACs {
			occupiedMACs[archetype.NormalizeMAC(mac)] = struct{}{}
		}
	}
	if gw := strings.TrimSpace(cfg.Network.Gateway); gw != "" {
		occupiedIPs[gw] = struct{}{}
	}
	excludedIPs := make(map[string]struct{})
	for _, ex := range cfg.Network.Exclude {
		for _, item := range strings.Split(ex, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			_ = addExclusion(excludedIPs, item)
		}
	}

	seenIP := make(map[string]struct{}, len(cfg.Decoys))
	seenMAC := make(map[string]struct{}, len(cfg.Decoys))
	var out []Conflict
	for _, d := range cfg.Decoys {
		ip := strings.TrimSpace(d.IP)
		mac := archetype.NormalizeMAC(d.MAC)
		var reasons []string

		if _, hit := occupiedIPs[ip]; hit {
			reasons = append(reasons, "ip_occupied")
		} else if _, hit := excludedIPs[ip]; hit {
			reasons = append(reasons, "ip_excluded")
		} else if _, dup := seenIP[ip]; dup {
			reasons = append(reasons, "ip_duplicate")
		}
		if _, hit := occupiedMACs[mac]; hit {
			reasons = append(reasons, "mac_occupied")
		} else if _, dup := seenMAC[mac]; dup {
			reasons = append(reasons, "mac_duplicate")
		}

		seenIP[ip] = struct{}{}
		seenMAC[mac] = struct{}{}
		if len(reasons) > 0 {
			out = append(out, Conflict{
				DecoyID: d.ID,
				IP:      ip,
				MAC:     mac,
				Reasons: reasons,
			})
		}
	}
	return out
}

const (
	// DefaultConflictOffset skips past small contiguous DHCP leases when picking the first replacement IP.
	DefaultConflictOffset = 8
	// MinConflictOffset enforces a minimum offset of 3 above the lowest free IP.
	MinConflictOffset = 3
)

func ResolveConflicts(cfg *config.Config, scanRes *scan.Result, rng *rand.Rand) ([]ConflictChange, error) {
	return ResolveConflictsWithOffset(cfg, scanRes, rng, DefaultConflictOffset)
}

func ResolveConflictsWithOffset(cfg *config.Config, scanRes *scan.Result, rng *rand.Rand, offset int) ([]ConflictChange, error) {
	if offset < MinConflictOffset {
		offset = MinConflictOffset
	}
	conflicts := DetectConflicts(cfg, scanRes)
	if len(conflicts) == 0 {
		return nil, nil
	}

	candidates, err := CandidatePoolIPs(cfg.Network.Subnet, cfg.Network.Pool)
	if err != nil {
		return nil, err
	}

	blockedIPs := make(map[string]struct{})
	blockedMACs := make(map[string]struct{})
	if scanRes != nil {
		for ip := range scanRes.OccupiedIPs {
			blockedIPs[strings.TrimSpace(ip)] = struct{}{}
		}
		for mac := range scanRes.OccupiedMACs {
			blockedMACs[archetype.NormalizeMAC(mac)] = struct{}{}
		}
	}
	if gw := strings.TrimSpace(cfg.Network.Gateway); gw != "" {
		blockedIPs[gw] = struct{}{}
	}
	for _, ex := range cfg.Network.Exclude {
		for _, item := range strings.Split(ex, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if err := addExclusion(blockedIPs, item); err != nil {
				return nil, err
			}
		}
	}

	// Reserve all non-conflicting decoy addresses first.
	conflictMap := make(map[string]Conflict, len(conflicts))
	for _, c := range conflicts {
		conflictMap[c.DecoyID] = c
	}
	for _, d := range cfg.Decoys {
		c, bad := conflictMap[d.ID]
		if !bad || !hasReasonPrefix(c.Reasons, "ip_") {
			blockedIPs[strings.TrimSpace(d.IP)] = struct{}{}
		}
		if !bad || !hasReasonPrefix(c.Reasons, "mac_") {
			blockedMACs[archetype.NormalizeMAC(d.MAC)] = struct{}{}
		}
	}

	// Keep track of first occurrence for internal duplicates so the first keeps its value.
	keptIP := make(map[string]struct{}, len(cfg.Decoys))
	keptMAC := make(map[string]struct{}, len(cfg.Decoys))
	for i := range cfg.Decoys {
		d := &cfg.Decoys[i]
		ip := strings.TrimSpace(d.IP)
		mac := archetype.NormalizeMAC(d.MAC)
		if c, bad := conflictMap[d.ID]; !bad {
			keptIP[ip] = struct{}{}
			keptMAC[mac] = struct{}{}
			continue
		} else {
			if !hasReasonPrefix(c.Reasons, "ip_") {
				keptIP[ip] = struct{}{}
			}
			if !hasReasonPrefix(c.Reasons, "mac_") {
				keptMAC[mac] = struct{}{}
			}
		}
	}

	assignedLowestIP := false
	var changes []ConflictChange
	for i := range cfg.Decoys {
		d := &cfg.Decoys[i]
		c, bad := conflictMap[d.ID]
		if !bad {
			continue
		}

		change := ConflictChange{
			DecoyID: d.ID,
			OldIP:   d.IP,
			NewIP:   d.IP,
			OldMAC:  d.MAC,
			NewMAC:  d.MAC,
			Reasons: c.Reasons,
		}

		if hasReasonPrefix(c.Reasons, "ip_") {
			free := make([]string, 0, len(candidates))
			for _, cand := range candidates {
				if _, busy := blockedIPs[cand]; busy {
					continue
				}
				if _, used := keptIP[cand]; used {
					continue
				}
				free = append(free, cand)
			}
			if len(free) == 0 {
				return nil, fmt.Errorf("no free IP left in pool %q to resolve conflict for %s", cfg.Network.Pool, d.ID)
			}
			// First IP conflict picks >= lowestFree + offset (min 3); falls back to +3, then lowestFree.
			// Remaining IP conflicts pick randomly.
			var newIP string
			if !assignedLowestIP {
				newIP = pickOffsetIP(free, offset)
				assignedLowestIP = true
			} else {
				newIP = free[rng.Intn(len(free))]
			}
			if _, err := netip.ParseAddr(newIP); err != nil {
				return nil, err
			}
			d.IP = newIP
			change.NewIP = newIP
			blockedIPs[newIP] = struct{}{}
			keptIP[newIP] = struct{}{}
		}

		if hasReasonPrefix(c.Reasons, "mac_") {
			spec, ok := archetype.Get(d.Archetype)
			if !ok || len(spec.OUIs) == 0 {
				return nil, fmt.Errorf("unknown archetype %q for decoy %s", d.Archetype, d.ID)
			}
			var newMAC string
			for attempt := 0; attempt < 64; attempt++ {
				oui := spec.OUIs[rng.Intn(len(spec.OUIs))]
				cand, err := archetype.GenerateMAC(rng, oui)
				if err != nil {
					return nil, err
				}
				if _, busy := blockedMACs[cand]; busy {
					continue
				}
				if _, used := keptMAC[cand]; used {
					continue
				}
				newMAC = cand
				break
			}
			if newMAC == "" {
				return nil, fmt.Errorf("failed to allocate replacement MAC for %s", d.ID)
			}
			d.MAC = newMAC
			change.NewMAC = newMAC
			blockedMACs[newMAC] = struct{}{}
			keptMAC[newMAC] = struct{}{}
		}

		changes = append(changes, change)
	}

	return changes, nil
}

func pickOffsetIP(free []string, offset int) string {
	base := ipv4ToUint32(netip.MustParseAddr(free[0]))
	for _, want := range []int{offset, MinConflictOffset} {
		target := base + uint32(want)
		for _, ip := range free {
			if ipv4ToUint32(netip.MustParseAddr(ip)) >= target {
				return ip
			}
		}
	}
	return free[0]
}

func hasReasonPrefix(reasons []string, prefix string) bool {
	for _, r := range reasons {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	return false
}
