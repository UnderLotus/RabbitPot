package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/gen"
	"github.com/underlotus/rabbitpot/internal/scan"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	var (
		subnet      string
		pool        string
		excludes    stringList
		count       int
		preset      string
		nasMode     string
		parent      string
		gateway     string
		seed        int64
		scanFlag    bool
		scanCache   string
		scanRefresh bool
		dryRun      bool
		outDir      string
		image       string
	)

	fs.StringVar(&subnet, "subnet", "", "LAN IPv4 subnet in CIDR notation (e.g. 192.168.1.0/24)")
	fs.StringVar(&pool, "pool", "", "Candidate IP range (start-end or CIDR, e.g. 192.168.1.120-192.168.1.240)")
	fs.Var(&excludes, "exclude", "IP, range, or CIDR to exclude (repeatable or comma-separated)")
	fs.IntVar(&count, "count", 6, "Number of decoys to generate (typical: 5-10)")
	fs.StringVar(&preset, "preset", "home", "Decoy mix preset (home)")
	fs.StringVar(&nasMode, "nas", "auto", "NAS alignment mode: auto|bait|synology|qnap")
	fs.StringVar(&parent, "parent", "eth0", "Host NIC for Docker macvlan (e.g. ovs_eth0 or eth0)")
	fs.StringVar(&gateway, "gateway", "", "LAN gateway IP to exclude from decoy pool")
	fs.Int64Var(&seed, "seed", 0, "Deterministic RNG seed (0 = current Unix time)")
	fs.BoolVar(&scanFlag, "scan", false, "Run opt-in read-only local discovery (cached 30m)")
	fs.StringVar(&scanCache, "scan-cache", "", "Path to scan cache JSON (default: <out>/.rabbitpot-scan-cache.json)")
	fs.BoolVar(&scanRefresh, "scan-refresh", false, "Ignore cached scan result and re-scan")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview rolled decoys without writing any files")
	fs.StringVar(&outDir, "out", ".", "Output directory")
	fs.StringVar(&image, "image", gen.DefaultImage, "Docker image name for docker-compose.yml")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(subnet) == "" {
		return fmt.Errorf("--subnet is required (e.g. --subnet 192.168.1.0/24)")
	}
	if seed == 0 {
		seed = time.Now().UTC().UnixNano()
	}

	scanExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "scan" {
			scanExplicit = true
		}
	})

	doScan := scanFlag
	if !scanExplicit && isTTY(os.Stdin) {
		fmt.Print("Run a one-time read-only local scan (ARP cache + bounded TCP hints) to avoid IP collisions and align NAS? [y/N]: ")
		reader := bufio.NewReader(os.Stdin)
		ans, _ := reader.ReadString('\n')
		ans = strings.ToLower(strings.TrimSpace(ans))
		doScan = ans == "y" || ans == "yes"
	}

	var scanRes *scan.Result
	if doScan {
		cachePath := scanCache
		if cachePath == "" {
			cachePath = filepath.Join(outDir, scan.DefaultCacheFile)
		}
		now := time.Now().UTC()
		if !scanRefresh {
			if cached, scannedAt, ok := scan.LoadCache(cachePath, subnet, pool, now, scan.DefaultCacheTTL); ok {
				scanRes = cached
				rem := scan.DefaultCacheTTL - now.Sub(scannedAt)
				fmt.Printf("Using cached scan from %s (%d occupied IP(s), expires in %s): %s\n\n",
					scannedAt.Format(time.RFC3339), len(cached.OccupiedIPs), rem.Round(time.Minute), cachePath)
			}
		}
		if scanRes == nil {
			candidates, err := gen.CandidatePoolIPs(subnet, pool)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			res, err := scan.Scan(ctx, scan.Options{
				CandidateIPs:   candidates,
				ProbeTimeout:   250 * time.Millisecond,
				MaxConcurrency: 16,
				MaxTargets:     256,
			})
			if err != nil {
				return fmt.Errorf("local scan failed: %w", err)
			}
			scanRes = res
			if res.Incomplete {
				fmt.Fprintf(os.Stderr, "warning: local scan timed out before probing all targets; skipping 30m scan cache\n")
				fmt.Printf("Local scan partial (%d occupied IP(s) detected; Synology=%v, QNAP=%v, Windows=%v, Linux=%v)\n\n",
					len(res.OccupiedIPs), res.Hints.HasSynology, res.Hints.HasQNAP, res.Hints.HasWindows, res.Hints.HasLinux)
			} else {
				if err := scan.SaveCache(cachePath, subnet, pool, res, now); err != nil {
					fmt.Fprintf(os.Stderr, "warning: could not save scan cache: %v\n", err)
				}
				fmt.Printf("Local scan completed (cached 30m at %s): %d occupied IP(s) detected (Synology=%v, QNAP=%v, Windows=%v, Linux=%v)\n\n",
					cachePath, len(res.OccupiedIPs), res.Hints.HasSynology, res.Hints.HasQNAP, res.Hints.HasWindows, res.Hints.HasLinux)
			}
		}
	}

	out, err := gen.Generate(gen.Options{
		Subnet:     subnet,
		Pool:       pool,
		Exclude:    excludes,
		Count:      count,
		Preset:     preset,
		NASMode:    nasMode,
		Parent:     parent,
		Gateway:    gateway,
		Seed:       seed,
		ScanResult: scanRes,
	})
	if err != nil {
		return err
	}

	if dryRun {
		fmt.Print(gen.FormatSummary(out.Config, out.ExcludedCount))
		fmt.Printf("\n(dry-run: no config/compose files written; re-run with --seed %d without --dry-run to lock this plan)\n", seed)
		return nil
	}

	if err := writeBundle(outDir, out.Config, image); err != nil {
		return err
	}

	fmt.Print(gen.FormatSummary(out.Config, out.ExcludedCount))
	fmt.Printf("\nWrote %s, %s, and %s\n",
		filepath.Join(outDir, "decoys.yaml"),
		filepath.Join(outDir, "docker-compose.yml"),
		filepath.Join(outDir, ".env.example"))
	fmt.Println("Next: copy .env.example to .env, configure Discord/Telegram, then run `docker compose up -d`.")
	return nil
}

func writeBundle(outDir string, cfg *config.Config, image string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	for _, d := range cfg.Decoys {
		if err := os.MkdirAll(filepath.Join(outDir, "logs", d.ID), 0o755); err != nil {
			return fmt.Errorf("create log dir for %s: %w", d.ID, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(outDir, "state"), 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	arpDir := filepath.Join(outDir, "logs", "arpwatch")
	if err := os.MkdirAll(arpDir, 0o775); err != nil {
		return fmt.Errorf("create arpwatch log dir: %w", err)
	}
	_ = os.Chmod(arpDir, 0o775)

	decoysPath := filepath.Join(outDir, "decoys.yaml")
	if err := config.Save(decoysPath, cfg); err != nil {
		return err
	}
	return writeComposeAndEnv(outDir, cfg, image)
}

func writeComposeAndEnv(outDir string, cfg *config.Config, image string) error {
	for _, d := range cfg.Decoys {
		if err := os.MkdirAll(filepath.Join(outDir, "logs", d.ID), 0o755); err != nil {
			return fmt.Errorf("create log dir for %s: %w", d.ID, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(outDir, "state"), 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	arpDir := filepath.Join(outDir, "logs", "arpwatch")
	if err := os.MkdirAll(arpDir, 0o775); err != nil {
		return fmt.Errorf("create arpwatch log dir: %w", err)
	}
	_ = os.Chmod(arpDir, 0o775)

	composePath := filepath.Join(outDir, "docker-compose.yml")
	if err := os.WriteFile(composePath, []byte(gen.RenderCompose(cfg, image)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", composePath, err)
	}

	envPath := filepath.Join(outDir, ".env.example")
	if _, err := os.Stat(envPath); os.IsNotExist(err) {
		if err := os.WriteFile(envPath, []byte(gen.RenderEnvExample()), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", envPath, err)
		}
	}
	return nil
}

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
