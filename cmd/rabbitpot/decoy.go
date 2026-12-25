package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
	"github.com/underlotus/rabbitpot/internal/proto"
)

func runDecoy(args []string) error {
	fs := flag.NewFlagSet("decoy", flag.ContinueOnError)
	var (
		configPath string
		decoyID    string
		logDir     string
		logPath    string
		listenHost string
		maxBytes   int64
		maxBackups int
	)

	fs.StringVar(&configPath, "config", "/etc/rabbitpot/decoys.yaml", "Path to decoys.yaml")
	fs.StringVar(&decoyID, "id", "", "Decoy ID to run")
	fs.StringVar(&logDir, "log-dir", "/var/log/rabbitpot", "Directory for per-decoy JSONL log")
	fs.StringVar(&logPath, "log", "", "Explicit JSONL log file path (overrides --log-dir)")
	fs.StringVar(&listenHost, "listen", "0.0.0.0", "Bind IP inside container/host")
	fs.Int64Var(&maxBytes, "log-max-bytes", event.DefaultMaxBytes, "Max bytes per log file before rotation")
	fs.IntVar(&maxBackups, "log-max-backups", event.DefaultMaxBackups, "Max rotated log backups to retain")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if decoyID == "" {
		return fmt.Errorf("--id is required")
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	decoy, ok := cfg.FindDecoy(decoyID)
	if !ok {
		return fmt.Errorf("decoy %q not found in %s", decoyID, configPath)
	}

	if logPath == "" {
		logPath = filepath.Join(logDir, decoy.ID+".jsonl")
	}
	writer, err := event.NewWriter(logPath, maxBytes, maxBackups)
	if err != nil {
		return err
	}
	defer writer.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("starting decoy id=%s archetype=%s ip=%s services=%d log=%s",
		decoy.ID, decoy.Archetype, decoy.IP, len(decoy.Services), logPath)

	if err := proto.StartDecoy(ctx, *decoy, listenHost, writer); err != nil {
		return err
	}
	log.Printf("decoy %s stopped cleanly", decoy.ID)
	return nil
}
