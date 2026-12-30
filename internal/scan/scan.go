package scan

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/underlotus/rabbitpot/internal/archetype"
)

type Neighbor struct {
	IP  string
	MAC string
}

type Hints struct {
	HasSynology bool
	HasQNAP     bool
	HasWindows  bool
	HasLinux    bool
}

type Result struct {
	OccupiedIPs  map[string]struct{}
	OccupiedMACs map[string]struct{}
	Hints        Hints
	Incomplete   bool
}

type Options struct {
	CandidateIPs   []string
	ProbeTimeout   time.Duration
	MaxConcurrency int
	MaxTargets     int
}

func Scan(ctx context.Context, opts Options) (*Result, error) {
	res := &Result{
		OccupiedIPs:  make(map[string]struct{}),
		OccupiedMACs: make(map[string]struct{}),
	}

	neighbors, _ := ReadARPCache(ctx)
	targetSet := make(map[string]struct{})
	for _, n := range neighbors {
		if n.IP != "" {
			res.OccupiedIPs[n.IP] = struct{}{}
			targetSet[n.IP] = struct{}{}
		}
		if n.MAC != "" {
			norm := archetype.NormalizeMAC(n.MAC)
			res.OccupiedMACs[norm] = struct{}{}
			applyOUIHint(&res.Hints, norm)
		}
	}

	timeout := opts.ProbeTimeout
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
	}
	maxConc := opts.MaxConcurrency
	if maxConc <= 0 {
		maxConc = 16
	}
	maxTargets := opts.MaxTargets
	if maxTargets <= 0 {
		maxTargets = 256
	}

	var targets []string
	for ip := range targetSet {
		targets = append(targets, ip)
	}
	for _, ip := range opts.CandidateIPs {
		if len(targets) >= maxTargets {
			break
		}
		if _, seen := targetSet[ip]; !seen {
			targetSet[ip] = struct{}{}
			targets = append(targets, ip)
		}
	}

	hintPorts := []int{5000, 8080, 3389, 22, 445}
	sem := make(chan struct{}, maxConc)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, ip := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()

			for _, port := range hintPorts {
				if ctx.Err() != nil {
					return
				}
				if !probeTCP(ctx, host, port, timeout) {
					continue
				}
				mu.Lock()
				res.OccupiedIPs[host] = struct{}{}
				switch port {
				case 5000:
					res.Hints.HasSynology = true
				case 3389:
					res.Hints.HasWindows = true
				case 22:
					res.Hints.HasLinux = true
				}
				mu.Unlock()
				if port == 8080 && probeQNAPBanner(ctx, host, timeout) {
					mu.Lock()
					res.Hints.HasQNAP = true
					mu.Unlock()
				}
			}
		}(ip)
	}
	wg.Wait()
	if ctx.Err() != nil {
		res.Incomplete = true
	}

	// Re-read ARP cache once after bounded probes to pick up any newly resolved MACs.
	arpCtx, arpCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer arpCancel()
	if after, err := ReadARPCache(arpCtx); err == nil {
		for _, n := range after {
			if n.IP != "" {
				res.OccupiedIPs[n.IP] = struct{}{}
			}
			if n.MAC != "" {
				norm := archetype.NormalizeMAC(n.MAC)
				res.OccupiedMACs[norm] = struct{}{}
				applyOUIHint(&res.Hints, norm)
			}
		}
	}

	return res, nil
}

func applyOUIHint(h *Hints, mac string) {
	switch archetype.MatchVendorOUI(mac) {
	case archetype.IDSynologyNAS:
		h.HasSynology = true
	case archetype.IDQNAPNAS:
		h.HasQNAP = true
	}
}

func probeTCP(ctx context.Context, ip string, port int, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(ip, itoa(port))
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func probeQNAPBanner(ctx context.Context, ip string, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "8080"))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n"))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	resp := strings.ToLower(string(buf[:n]))
	return strings.Contains(resp, "qnap") || strings.Contains(resp, "qts") || strings.Contains(resp, "http server 1.0")
}

func ReadARPCache(ctx context.Context) ([]Neighbor, error) {
	if runtime.GOOS == "linux" {
		f, err := os.Open("/proc/net/arp")
		if err == nil {
			defer f.Close()
			return ParseProcNetARP(f), nil
		}
	}
	cmd := exec.CommandContext(ctx, "arp", "-an")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return ParseDarwinARP(bytes.NewReader(out)), nil
}

func ParseProcNetARP(r io.Reader) []Neighbor {
	var out []Neighbor
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil || !ip.Is4() {
			continue
		}
		mac := archetype.NormalizeMAC(fields[3])
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		out = append(out, Neighbor{IP: ip.String(), MAC: mac})
	}
	return out
}

var darwinARPRe = regexp.MustCompile(`\(([0-9.]+)\)\s+at\s+([0-9a-fA-F:]+)`)

func ParseDarwinARP(r io.Reader) []Neighbor {
	var out []Neighbor
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		m := darwinARPRe.FindStringSubmatch(sc.Text())
		if len(m) != 3 {
			continue
		}
		ip, err := netip.ParseAddr(m[1])
		if err != nil || !ip.Is4() {
			continue
		}
		mac := archetype.NormalizeMAC(m[2])
		if mac == "" || mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" {
			continue
		}
		out = append(out, Neighbor{IP: ip.String(), MAC: mac})
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
