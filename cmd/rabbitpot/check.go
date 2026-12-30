package main

import (
	"context"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/gen"
	"github.com/underlotus/rabbitpot/internal/scan"
)

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	var (
		configPath string
		outDir     string
		fix        bool
		scanCache  string
		image      string
		offset     int
	)
	fs.StringVar(&configPath, "config", "decoys.yaml", "Path to existing decoys.yaml")
	fs.StringVar(&outDir, "out", ".", "Output directory for regenerated docker-compose.yml")
	fs.BoolVar(&fix, "fix", false, "Re-roll only conflicting IP/MAC values and update decoys.yaml + docker-compose.yml")
	fs.IntVar(&offset, "offset", gen.DefaultConflictOffset, "Minimum offset above lowest free IP for the first IP conflict (clamped >= 3)")
	fs.StringVar(&scanCache, "scan-cache", "", "Path to scan cache JSON to refresh (default: <out>/.rabbitpot-scan-cache.json)")
	fs.StringVar(&image, "image", gen.DefaultImage, "Docker image name for docker-compose.yml")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	candidates, err := gen.CandidatePoolIPs(cfg.Network.Subnet, cfg.Network.Pool)
	if err != nil {
		return err
	}
	targetSet := make(map[string]struct{}, len(candidates)+len(cfg.Decoys))
	targets := make([]string, 0, len(candidates)+len(cfg.Decoys))
	for _, d := range cfg.Decoys {
		if _, ok := targetSet[d.IP]; !ok && d.IP != "" {
			targetSet[d.IP] = struct{}{}
			targets = append(targets, d.IP)
		}
	}
	for _, ip := range candidates {
		if _, ok := targetSet[ip]; !ok {
			targetSet[ip] = struct{}{}
			targets = append(targets, ip)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	scanRes, err := scan.Scan(ctx, scan.Options{
		CandidateIPs:   targets,
		ProbeTimeout:   250 * time.Millisecond,
		MaxConcurrency: 16,
		MaxTargets:     256,
	})
	if err != nil {
		return fmt.Errorf("live conflict scan failed: %w", err)
	}

	cachePath := scanCache
	if cachePath == "" {
		cachePath = filepath.Join(outDir, scan.DefaultCacheFile)
	}
	if scanRes.Incomplete {
		fmt.Fprintf(os.Stderr, "warning: live conflict scan timed out before probing all targets; skipping scan cache update\n")
	} else if err := scan.SaveCache(cachePath, cfg.Network.Subnet, cfg.Network.Pool, scanRes, time.Now().UTC()); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not update scan cache: %v\n", err)
	}

	conflicts := gen.DetectConflicts(cfg, scanRes)
	if len(conflicts) == 0 {
		fmt.Printf("No conflicts found (%d decoy(s) checked against %d occupied IP(s)).\n",
			len(cfg.Decoys), len(scanRes.OccupiedIPs))
		return nil
	}

	if !fix {
		fmt.Fprintf(os.Stderr, "Found %d conflicting decoy(s):\n", len(conflicts))
		for _, c := range conflicts {
			fmt.Fprintf(os.Stderr, "  - %s (ip=%s mac=%s): %s\n", c.DecoyID, c.IP, c.MAC, strings.Join(c.Reasons, ", "))
		}
		return fmt.Errorf("conflicts detected; re-run with --fix to re-roll conflicting IP/MAC values")
	}

	rng := rand.New(rand.NewSource(time.Now().UTC().UnixNano()))
	changes, err := gen.ResolveConflictsWithOffset(cfg, scanRes, rng, offset)
	if err != nil {
		return err
	}

	if err := config.Save(configPath, cfg); err != nil {
		return err
	}
	if err := writeComposeAndEnv(outDir, cfg, image); err != nil {
		return err
	}

	fmt.Printf("Resolved %d conflicting decoy(s) and updated %s + docker-compose.yml:\n", len(changes), configPath)
	for _, ch := range changes {
		fmt.Printf("  - %s (%s): ip %s -> %s, mac %s -> %s\n",
			ch.DecoyID, strings.Join(ch.Reasons, ", "), ch.OldIP, ch.NewIP, ch.OldMAC, ch.NewMAC)
	}
	return nil
}
