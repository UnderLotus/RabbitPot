package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/underlotus/rabbitpot/internal/alert"
	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/notify"
)

func runAlert(args []string) error {
	fs := flag.NewFlagSet("alert", flag.ContinueOnError)
	var (
		configPath   string
		logDir       string
		statePath    string
		windowSec    int
		pollInterval time.Duration
	)

	fs.StringVar(&configPath, "config", "/etc/rabbitpot/decoys.yaml", "Path to decoys.yaml")
	fs.StringVar(&logDir, "log-dir", "/var/log/rabbitpot", "Directory containing decoy *.jsonl logs")
	fs.StringVar(&statePath, "state", "/var/lib/rabbitpot/state.json", "Path to tailer cursor state file")
	fs.IntVar(&windowSec, "window", 0, "Aggregation window in seconds (0 = use config value or 60)")
	fs.DurationVar(&pollInterval, "poll", time.Second, "Log poll interval")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var allowlist []config.AllowRule
	cfgWindow := 60
	if configPath != "" {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		allowlist = cfg.Alert.Allowlist
		if cfg.Alert.WindowSeconds > 0 {
			cfgWindow = cfg.Alert.WindowSeconds
		}
	}
	if windowSec <= 0 {
		windowSec = cfgWindow
	}

	var targets []notify.Notifier
	if url := os.Getenv("DISCORD_WEBHOOK_URL"); url != "" {
		dc := notify.NewDiscord(url, nil)
		dc.SetMentions(
			notify.ParseIDList(os.Getenv("DISCORD_MENTION_USER_IDS")),
			notify.ParseIDList(os.Getenv("DISCORD_MENTION_MEDIUM_USER_IDS")),
			notify.ParseIDList(os.Getenv("DISCORD_MENTION_HIGH_USER_IDS")),
		)
		targets = append(targets, dc)
	}
	if token, chatID := os.Getenv("TELEGRAM_BOT_TOKEN"), os.Getenv("TELEGRAM_CHAT_ID"); token != "" && chatID != "" {
		targets = append(targets, notify.NewTelegram(token, chatID, nil))
	}

	var notifier notify.Notifier
	if len(targets) > 0 {
		notifier = notify.NewMulti(targets...)
	} else {
		log.Println("warning: no notification channel configured (set DISCORD_WEBHOOK_URL or TELEGRAM_BOT_TOKEN+TELEGRAM_CHAT_ID); logging alerts to stdout only")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("starting alert engine log-dir=%s state=%s window=%ds channels=%d",
		logDir, statePath, windowSec, len(targets))

	return alert.Run(ctx, alert.RunOptions{
		LogDir:       logDir,
		StatePath:    statePath,
		PollInterval: pollInterval,
		Window:       time.Duration(windowSec) * time.Second,
		Allowlist:    allowlist,
		Notifier:     notifier,
		Logger:       log.Default(),
	})
}
