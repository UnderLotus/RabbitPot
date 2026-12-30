package gen

import (
	"fmt"
	"math/rand"
	"net/netip"
	"sort"
	"strings"

	"github.com/underlotus/rabbitpot/internal/archetype"
	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/scan"
)

type Options struct {
	Subnet     string
	Pool       string
	Exclude    []string
	Count      int
	Preset     string
	NASMode    string
	Parent     string
	Gateway    string
	Seed       int64
	ScanResult *scan.Result
}

type Output struct {
	Config        *config.Config
	ExcludedCount int
}

func CandidatePoolIPs(subnetStr, poolStr string) ([]string, error) {
	prefix, err := netip.ParsePrefix(subnetStr)
	if err != nil || !prefix.Addr().Is4() {
		return nil, fmt.Errorf("invalid IPv4 subnet %q", subnetStr)
	}
	prefix = prefix.Masked()
	netAddr := ipv4ToUint32(prefix.Addr())
	bits := prefix.Bits()
	if bits >= 31 {
		return nil, fmt.Errorf("subnet %q too small", subnetStr)
	}
	hostCount := uint32(1) << (32 - bits)
	firstUsable := netAddr + 1
	lastUsable := netAddr + hostCount - 2

	start, end := firstUsable, lastUsable
	if strings.TrimSpace(poolStr) != "" {
		s, e, err := parsePoolRange(poolStr)
		if err != nil {
			return nil, err
		}
		if s < firstUsable || e > lastUsable || s > e {
			return nil, fmt.Errorf("pool %q outside usable subnet %s", poolStr, prefix)
		}
		start, end = s, e
	} else {
		// Default to the full usable subnet so decoys mix into both low and high IP ranges.
		start, end = firstUsable, lastUsable
	}

	out := make([]string, 0, end-start+1)
	for cur := start; cur <= end; cur++ {
		out = append(out, uint32ToIPv4(cur).String())
	}
	return out, nil
}

func Generate(opts Options) (*Output, error) {
	if opts.Count < 1 || opts.Count > 50 {
		return nil, fmt.Errorf("count must be between 1 and 50 (got %d)", opts.Count)
	}
	preset := strings.ToLower(strings.TrimSpace(opts.Preset))
	if preset == "" {
		preset = "home"
	}
	if preset != "home" {
		return nil, fmt.Errorf("unsupported preset %q (supported: home)", opts.Preset)
	}
	nasMode := strings.ToLower(strings.TrimSpace(opts.NASMode))
	if nasMode == "" {
		nasMode = "auto"
	}
	switch nasMode {
	case "auto", "bait", "synology", "qnap":
	default:
		return nil, fmt.Errorf("invalid --nas mode %q (expected auto|bait|synology|qnap)", opts.NASMode)
	}

	candidates, err := CandidatePoolIPs(opts.Subnet, opts.Pool)
	if err != nil {
		return nil, err
	}

	excluded := make(map[string]struct{})
	if opts.Gateway != "" {
		if gw, err := netip.ParseAddr(strings.TrimSpace(opts.Gateway)); err == nil && gw.Is4() {
			excluded[gw.String()] = struct{}{}
		}
	}
	var normalizedExcludes []string
	seenExclude := make(map[string]struct{})
	for _, ex := range opts.Exclude {
		for _, item := range strings.Split(ex, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if err := addExclusion(excluded, item); err != nil {
				return nil, err
			}
			if _, dup := seenExclude[item]; !dup {
				seenExclude[item] = struct{}{}
				normalizedExcludes = append(normalizedExcludes, item)
			}
		}
	}
	occupiedMACs := make(map[string]struct{})
	if opts.ScanResult != nil {
		for ip := range opts.ScanResult.OccupiedIPs {
			excluded[ip] = struct{}{}
		}
		for mac := range opts.ScanResult.OccupiedMACs {
			occupiedMACs[archetype.NormalizeMAC(mac)] = struct{}{}
		}
	}

	available := make([]string, 0, len(candidates))
	excludedInPool := 0
	for _, ip := range candidates {
		if _, skip := excluded[ip]; skip {
			excludedInPool++
			continue
		}
		available = append(available, ip)
	}
	if len(available) < opts.Count {
		return nil, fmt.Errorf("not enough available IPs in pool: need %d, have %d (%d excluded)", opts.Count, len(available), excludedInPool)
	}

	rng := rand.New(rand.NewSource(opts.Seed))
	selectedIPs := pickSpreadIPs(rng, available, opts.Count)
	archetypeIDs := selectArchetypes(rng, opts.Count, nasMode, opts.ScanResult)

	usedIDs := make(map[string]struct{}, opts.Count)
	usedMACs := make(map[string]struct{}, len(occupiedMACs)+opts.Count)
	for m := range occupiedMACs {
		usedMACs[m] = struct{}{}
	}

	decoys := make([]config.Decoy, 0, opts.Count)
	for i := 0; i < opts.Count; i++ {
		spec, ok := archetype.Get(archetypeIDs[i])
		if !ok {
			return nil, fmt.Errorf("unknown archetype %q", archetypeIDs[i])
		}
		d, err := buildDecoy(rng, spec, selectedIPs[i], usedIDs, usedMACs)
		if err != nil {
			return nil, err
		}
		decoys = append(decoys, d)
	}

	parent := strings.TrimSpace(opts.Parent)
	if parent == "" {
		parent = "eth0"
	}

	cfg := &config.Config{
		Version: config.CurrentVersion,
		Seed:    opts.Seed,
		Network: config.Network{
			Subnet:  opts.Subnet,
			Gateway: opts.Gateway,
			Parent:  parent,
			Pool:    opts.Pool,
			Exclude: normalizedExcludes,
		},
		Decoys: decoys,
		Alert: config.AlertConfig{
			WindowSeconds: 60,
		},
	}

	return &Output{
		Config:        cfg,
		ExcludedCount: excludedInPool,
	}, nil
}

func selectArchetypes(rng *rand.Rand, count int, nasMode string, scanRes *scan.Result) []string {
	primaryNAS := resolveNASArchetype(nasMode, scanRes)
	out := make([]string, 0, count)

	// Always include the aligned or chosen NAS first.
	out = append(out, primaryNAS)
	if count == 1 {
		return out
	}

	if nasMode == "bait" {
		baitPool := []string{
			archetype.IDIPCamera,
			archetype.IDLinuxServer,
			archetype.IDSynologyNAS,
			archetype.IDQNAPNAS,
			archetype.IDHomeRouter,
			archetype.IDRaspberryPi,
			archetype.IDAndroidTV,
		}
		weights := []int{28, 22, 14, 14, 10, 7, 5}
		for len(out) < count {
			out = append(out, weightedPick(rng, baitPool, weights))
		}
		return out
	}

	// Home preset: balanced groups (windows-pc excluded from default random rolls; still selectable manually).
	remaining := count - 1
	serverExtra := 0
	if count >= 5 && rng.Intn(100) < 75 {
		serverExtra = 1
	} else if count >= 8 {
		serverExtra = 1
	}
	if serverExtra > remaining {
		serverExtra = remaining
	}
	for i := 0; i < serverExtra; i++ {
		out = append(out, archetype.IDLinuxServer)
	}
	remaining -= serverExtra

	midGroup := []string{archetype.IDIPCamera, archetype.IDRaspberryPi}
	edgeGroup := []string{archetype.IDAndroidTV, archetype.IDHomeRouter}

	edgeCount := remaining / 3
	if remaining >= 2 && edgeCount == 0 {
		edgeCount = 1
	}
	if edgeCount > 3 && count <= 10 {
		edgeCount = 3
	}
	midCount := remaining - edgeCount

	// Pick without immediate repeats within each group before allowing duplicates.
	out = append(out, pickFromPool(rng, midGroup, midCount)...)
	out = append(out, pickFromPool(rng, edgeGroup, edgeCount)...)

	// Shuffle all entries after index 0 so IP ordering doesn't correlate with device category.
	if len(out) > 1 {
		rng.Shuffle(len(out), func(i, j int) {
			out[i], out[j] = out[j], out[i]
		})
	}
	return out
}

func resolveNASArchetype(nasMode string, scanRes *scan.Result) string {
	switch nasMode {
	case "synology":
		return archetype.IDSynologyNAS
	case "qnap", "bait":
		return archetype.IDQNAPNAS
	default: // auto
		if scanRes != nil {
			if scanRes.Hints.HasSynology && !scanRes.Hints.HasQNAP {
				return archetype.IDSynologyNAS
			}
			if scanRes.Hints.HasQNAP && !scanRes.Hints.HasSynology {
				return archetype.IDQNAPNAS
			}
			if scanRes.Hints.HasSynology {
				return archetype.IDSynologyNAS
			}
		}
		return archetype.IDQNAPNAS
	}
}

func pickFromPool(rng *rand.Rand, pool []string, n int) []string {
	out := make([]string, 0, n)
	perm := append([]string(nil), pool...)
	for len(out) < n {
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		for _, item := range perm {
			if len(out) >= n {
				break
			}
			out = append(out, item)
		}
	}
	return out
}

func weightedPick(rng *rand.Rand, items []string, weights []int) string {
	total := 0
	for _, w := range weights {
		total += w
	}
	r := rng.Intn(total)
	acc := 0
	for i, w := range weights {
		acc += w
		if r < acc {
			return items[i]
		}
	}
	return items[len(items)-1]
}

// pickSpreadIPs places on average half of the decoys in the lower half of available IPs
// and the rest in the upper half, stratified within each half to avoid contiguous clusters.
func pickSpreadIPs(rng *rand.Rand, available []string, count int) []string {
	n := len(available)
	if count >= n {
		cp := append([]string(nil), available[:count]...)
		return cp
	}
	if count == 1 {
		return []string{available[rng.Intn(n)]}
	}

	lowCount := count / 2
	if count%2 == 1 && rng.Intn(2) == 1 {
		lowCount++
	}
	highCount := count - lowCount

	mid := n / 2
	if lowCount > mid {
		lowCount = mid
		highCount = count - lowCount
	}
	if highCount > n-mid {
		highCount = n - mid
		lowCount = count - highCount
	}

	out := make([]string, 0, count)
	out = append(out, pickStratified(rng, available[:mid], lowCount)...)
	out = append(out, pickStratified(rng, available[mid:], highCount)...)
	return out
}

func pickStratified(rng *rand.Rand, slice []string, count int) []string {
	n := len(slice)
	if count <= 0 || n == 0 {
		return nil
	}
	if count >= n {
		return append([]string(nil), slice[:count]...)
	}
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		lo := (i * n) / count
		hi := ((i + 1) * n) / count
		if hi <= lo {
			hi = lo + 1
		}
		out = append(out, slice[lo+rng.Intn(hi-lo)])
	}
	return out
}

func buildDecoy(rng *rand.Rand, spec archetype.Spec, ip string, usedIDs, usedMACs map[string]struct{}) (config.Decoy, error) {
	hostname := pickUniqueHostname(rng, spec.Hostnames, usedIDs)
	usedIDs[hostname] = struct{}{}

	var mac string
	for attempt := 0; attempt < 64; attempt++ {
		oui := spec.OUIs[rng.Intn(len(spec.OUIs))]
		candidate, err := archetype.GenerateMAC(rng, oui)
		if err != nil {
			return config.Decoy{}, err
		}
		if _, exists := usedMACs[candidate]; !exists {
			mac = candidate
			usedMACs[candidate] = struct{}{}
			break
		}
	}
	if mac == "" {
		return config.Decoy{}, fmt.Errorf("failed to allocate unique MAC for %s", spec.ID)
	}

	services := make([]config.Service, len(spec.BaseServices))
	copy(services, spec.BaseServices)
	if spec.AltHTTPPort > 0 && rng.Intn(2) == 1 {
		for i := range services {
			if services[i].Name == "http" {
				services[i].Port = spec.AltHTTPPort
				break
			}
		}
	}
	if spec.OptionalCanary != nil && rng.Intn(2) == 1 {
		services = append(services, *spec.OptionalCanary)
	}

	d := config.Decoy{
		ID:        hostname,
		Archetype: spec.ID,
		Hostname:  hostname,
		IP:        ip,
		MAC:       mac,
		Services:  services,
	}
	if len(spec.OSProfiles) > 0 {
		p := spec.OSProfiles[rng.Intn(len(spec.OSProfiles))]
		d.Firmware = p.Firmware
		d.SSHVersion = p.SSHBanner
		d.ServerHeader = p.ServerHeader
	} else {
		if len(spec.SSHBanners) > 0 {
			d.SSHVersion = spec.SSHBanners[rng.Intn(len(spec.SSHBanners))]
		}
		if len(spec.Firmwares) > 0 {
			d.Firmware = spec.Firmwares[rng.Intn(len(spec.Firmwares))]
		}
		if len(spec.ServerHeaders) > 0 {
			d.ServerHeader = spec.ServerHeaders[rng.Intn(len(spec.ServerHeaders))]
		}
	}
	if loc := inferLocationFromHostname(hostname); loc != "" {
		d.Location = loc
	} else if len(spec.Locations) > 0 {
		d.Location = spec.Locations[rng.Intn(len(spec.Locations))]
	}
	if len(spec.HTTPTitles) > 0 {
		d.HTTPTitle = fmt.Sprintf(spec.HTTPTitles[rng.Intn(len(spec.HTTPTitles))], hostname)
	}
	return d, nil
}

var hostnameLocationMap = []struct {
	token    string
	location string
}{
	{"livingroom", "Living Room"},
	{"bedroom", "Bedroom"},
	{"driveway", "Driveway"},
	{"upstairs", "Upstairs"},
	{"hallway", "Hallway"},
	{"garage", "Garage"},
	{"office", "Office"},
	{"porch", "Porch"},
	{"patio", "Patio"},
	{"entry", "Entryway"},
	{"study", "Study"},
}

func inferLocationFromHostname(hostname string) string {
	lower := strings.ToLower(hostname)
	for _, entry := range hostnameLocationMap {
		if strings.Contains(lower, entry.token) {
			return entry.location
		}
	}
	return ""
}

func pickUniqueHostname(rng *rand.Rand, candidates []string, used map[string]struct{}) string {
	perm := append([]string(nil), candidates...)
	rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
	for _, h := range perm {
		if _, exists := used[h]; !exists {
			return h
		}
	}
	base := candidates[rng.Intn(len(candidates))]
	for suffix := 2; ; suffix++ {
		name := fmt.Sprintf("%s-%02d", base, suffix)
		if _, exists := used[name]; !exists {
			return name
		}
	}
}

func parsePoolRange(s string) (uint32, uint32, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return 0, 0, fmt.Errorf("invalid pool CIDR %q", s)
		}
		p = p.Masked()
		start := ipv4ToUint32(p.Addr())
		end := start + (uint32(1) << (32 - p.Bits())) - 1
		return start, end, nil
	}
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid pool range %q (expected start-end or CIDR)", s)
	}
	a, err := netip.ParseAddr(strings.TrimSpace(parts[0]))
	if err != nil || !a.Is4() {
		return 0, 0, fmt.Errorf("invalid pool start IP %q", parts[0])
	}
	b, err := netip.ParseAddr(strings.TrimSpace(parts[1]))
	if err != nil || !b.Is4() {
		return 0, 0, fmt.Errorf("invalid pool end IP %q", parts[1])
	}
	return ipv4ToUint32(a), ipv4ToUint32(b), nil
}

func addExclusion(dst map[string]struct{}, item string) error {
	if strings.Contains(item, "/") || strings.Contains(item, "-") {
		start, end, err := parsePoolRange(item)
		if err != nil {
			return fmt.Errorf("invalid exclude %q: %w", item, err)
		}
		if end-start > 65536 {
			return fmt.Errorf("exclude range %q too large", item)
		}
		for cur := start; cur <= end; cur++ {
			dst[uint32ToIPv4(cur).String()] = struct{}{}
		}
		return nil
	}
	addr, err := netip.ParseAddr(item)
	if err != nil || !addr.Is4() {
		return fmt.Errorf("invalid exclude IP %q", item)
	}
	dst[addr.String()] = struct{}{}
	return nil
}

func ipv4ToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func uint32ToIPv4(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func FormatSummary(cfg *config.Config, excludedCount int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "RabbitPot Plan (seed=%d, subnet=%s, parent=%s, excluded=%d)\n\n",
		cfg.Seed, cfg.Network.Subnet, cfg.Network.Parent, excludedCount)
	fmt.Fprintf(&b, "%-16s %-14s %-15s %-17s %-24s %s\n", "ID", "ARCHETYPE", "IP", "MAC", "OS/FW", "PORTS")
	fmt.Fprintf(&b, "%s\n", strings.Repeat("-", 108))
	for _, d := range cfg.Decoys {
		ports := make([]string, 0, len(d.Services))
		for _, s := range d.Services {
			label := s.Label
			if label == "" {
				label = s.Name
			}
			ports = append(ports, fmt.Sprintf("%d/%s", s.Port, label))
		}
		sort.Strings(ports)
		fw := d.Firmware
		if len(fw) > 23 {
			fw = fw[:23]
		}
		fmt.Fprintf(&b, "%-16s %-14s %-15s %-17s %-24s %s\n",
			d.ID, d.Archetype, d.IP, d.MAC, fw, strings.Join(ports, ","))
	}
	return b.String()
}
