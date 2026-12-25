package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/underlotus/rabbitpot/internal/arpwatch"
	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
)

func runARPWatch(args []string) error {
	fs := flag.NewFlagSet("arpwatch", flag.ContinueOnError)
	var (
		configPath string
		iface      string
		logDir     string
		logPath    string
		cooldown   time.Duration
		maxBytes   int64
		maxBackups int
	)

	fs.StringVar(&configPath, "config", "/etc/rabbitpot/decoys.yaml", "Path to decoys.yaml")
	fs.StringVar(&iface, "iface", "", "Host network interface to passively monitor (default: network.parent)")
	fs.StringVar(&logDir, "log-dir", "/var/log/rabbitpot", "Directory for arpwatch JSONL log")
	fs.StringVar(&logPath, "log", "", "Explicit JSONL log file path (overrides --log-dir)")
	fs.DurationVar(&cooldown, "cooldown", 10*time.Minute, "Per-(IP,MAC) conflict alert cooldown")
	fs.Int64Var(&maxBytes, "log-max-bytes", event.DefaultMaxBytes, "Max bytes per log file before rotation")
	fs.IntVar(&maxBackups, "log-max-backups", event.DefaultMaxBackups, "Max rotated log backups to retain")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if iface == "" {
		iface = cfg.Network.Parent
	}
	if iface == "" {
		return fmt.Errorf("--iface is required (or set network.parent in %s)", configPath)
	}
	if logPath == "" {
		logPath = filepath.Join(logDir, "arpwatch.jsonl")
	}

	writer, err := event.NewWriter(logPath, maxBytes, maxBackups)
	if err != nil {
		return err
	}
	defer writer.Close()

	det := arpwatch.NewDetector(cfg.Decoys, cooldown)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("starting arpwatch iface=%s decoys=%d cooldown=%s log=%s",
		iface, len(cfg.Decoys), cooldown, logPath)

	if err := arpwatch.Listen(ctx, iface, det, writer); err != nil {
		return err
	}
	log.Println("arpwatch stopped cleanly")
	return nil
}
