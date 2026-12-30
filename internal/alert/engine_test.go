package alert

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
	"github.com/underlotus/rabbitpot/internal/notify"
)

func TestEngineConnectLogOnlyUnlessMultiDecoy(t *testing.T) {
	eng := NewEngine(60*time.Second, nil)
	t0 := time.Date(2026, 12, 24, 0, 35, 0, 0, time.UTC)

	// Single decoy connect stays silent (log-only).
	msgs := eng.Ingest(event.Event{
		TS: t0, DecoyID: "tv-1", SrcIP: "192.168.1.50", Service: "adb", EventType: event.TypeConnect,
	}, t0)
	if len(msgs) != 0 {
		t.Fatalf("single connect must not trigger alert, got %+v", msgs)
	}

	// Same decoy second connect still stays silent.
	msgs = eng.Ingest(event.Event{
		TS: t0.Add(5 * time.Second), DecoyID: "tv-1", SrcIP: "192.168.1.50", Service: "adb", EventType: event.TypeConnect,
	}, t0.Add(5*time.Second))
	if len(msgs) != 0 {
		t.Fatalf("repeat connect on same decoy must not trigger alert, got %+v", msgs)
	}

	// Touching a second decoy within 60s escalates immediately.
	msgs = eng.Ingest(event.Event{
		TS: t0.Add(10 * time.Second), DecoyID: "nas-1", SrcIP: "192.168.1.50", Service: "smb", EventType: event.TypeConnect,
	}, t0.Add(10*time.Second))
	if len(msgs) != 1 {
		t.Fatalf("expected immediate escalation on >=2 decoys, got %d", len(msgs))
	}
	if msgs[0].Severity != "high" || len(msgs[0].Decoys) != 2 {
		t.Fatalf("unexpected escalated alert: %+v", msgs[0])
	}
}

func TestEngineImmediateEscalationAnd60sAggregation(t *testing.T) {
	eng := NewEngine(60*time.Second, nil)
	t0 := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)

	// First auth_attempt fires immediately.
	msgs := eng.Ingest(event.Event{
		TS: t0, DecoyID: "ds-backup", SrcIP: "192.168.1.24", Service: "ssh",
		EventType: event.TypeAuthAttempt, Meta: map[string]string{"user": "admin"},
	}, t0)
	if len(msgs) != 1 {
		t.Fatalf("expected immediate alert on auth_attempt, got %d", len(msgs))
	}

	// Burst of subsequent events within 60s is aggregated, not spammed.
	for i := 1; i <= 5; i++ {
		ts := t0.Add(time.Duration(i) * time.Second)
		if m := eng.Ingest(event.Event{
			TS: ts, DecoyID: "ds-backup", SrcIP: "192.168.1.24", Service: "ssh",
			EventType: event.TypeAuthAttempt, Meta: map[string]string{"user": "root"},
		}, ts); len(m) != 0 {
			t.Fatalf("expected burst event %d to be aggregated, got alert", i)
		}
	}

	// Flushing before 60s emits nothing.
	if m := eng.Flush(t0.Add(30 * time.Second)); len(m) != 0 {
		t.Fatalf("unexpected early flush: %+v", m)
	}

	// Flushing at 60s emits one consolidated summary with all 6 events.
	summary := eng.Flush(t0.Add(61 * time.Second))
	if len(summary) != 1 {
		t.Fatalf("expected 1 consolidated 60s summary, got %d", len(summary))
	}
	if summary[0].EventCount != 6 || !strings.Contains(summary[0].Body, "admin") || !strings.Contains(summary[0].Body, "root") {
		t.Fatalf("unexpected summary content: %+v", summary[0])
	}
}

func TestEngineAllowlist(t *testing.T) {
	eng := NewEngine(60*time.Second, []config.AllowRule{
		{SrcIP: "192.168.1.1", Note: "router"},
		{SrcIP: "192.168.1.10/32", Services: []string{"http"}, Note: "uptime-kuma"},
	})
	t0 := time.Now().UTC()

	// Router allowlisted for all services.
	if m := eng.Ingest(event.Event{
		TS: t0, DecoyID: "ds-backup", SrcIP: "192.168.1.1", Service: "ssh", EventType: event.TypeAuthAttempt,
	}, t0); len(m) != 0 {
		t.Fatalf("expected router IP to be allowlisted")
	}

	// Monitoring host allowlisted for http only.
	if m := eng.Ingest(event.Event{
		TS: t0, DecoyID: "ds-backup", SrcIP: "192.168.1.10", Service: "http", EventType: event.TypeHTTPRequest,
	}, t0); len(m) != 0 {
		t.Fatalf("expected uptime-kuma http to be allowlisted")
	}

	// Same monitoring host hitting ssh MUST still alert.
	if m := eng.Ingest(event.Event{
		TS: t0, DecoyID: "ds-backup", SrcIP: "192.168.1.10", Service: "ssh", EventType: event.TypeAuthAttempt,
	}, t0); len(m) != 1 {
		t.Fatalf("expected non-allowlisted service ssh to trigger alert")
	}
}

func TestEngineMediumToHighEscalationWithinWindow(t *testing.T) {
	eng := NewEngine(60*time.Second, nil)
	t0 := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)

	// Initial medium alert on single-decoy RDP probe.
	msgs := eng.Ingest(event.Event{
		TS: t0, DecoyID: "desktop-win11", SrcIP: "192.168.1.44", Service: "rdp", EventType: event.TypeProbe,
	}, t0)
	if len(msgs) != 1 || msgs[0].Severity != "medium" {
		t.Fatalf("expected initial medium alert, got %+v", msgs)
	}

	// Second decoy + auth_attempt jumps severity to high -> emit one immediate escalation.
	msgs = eng.Ingest(event.Event{
		TS: t0.Add(2 * time.Second), DecoyID: "ts-storage", SrcIP: "192.168.1.44", Service: "http",
		EventType: event.TypeAuthAttempt, Meta: map[string]string{"user": "admin"},
	}, t0.Add(2*time.Second))
	if len(msgs) != 1 || msgs[0].Severity != "high" || !strings.Contains(msgs[0].Title, "Escalated") {
		t.Fatalf("expected immediate high escalation alert, got %+v", msgs)
	}
	if strings.Contains(strings.ToLower(msgs[0].Title), "rabbitpot") || strings.Contains(msgs[0].Title, "兔罐") {
		t.Fatalf("alert must not include project name: %+v", msgs[0])
	}

	// Further high events in the same window are aggregated (no repeat escalation spam).
	if m := eng.Ingest(event.Event{
		TS: t0.Add(4 * time.Second), DecoyID: "ts-storage", SrcIP: "192.168.1.44", Service: "ssh",
		EventType: event.TypeAuthAttempt, Meta: map[string]string{"user": "root"},
	}, t0.Add(4*time.Second)); len(m) != 0 {
		t.Fatalf("expected subsequent high event to be aggregated, got %+v", m)
	}

	summary := eng.Flush(t0.Add(61 * time.Second))
	if len(summary) != 1 || summary[0].EventCount != 3 {
		t.Fatalf("expected 60s summary with 3 total events, got %+v", summary)
	}
	if !strings.Contains(summary[0].Body, "• ts-storage — HTTP login attempt ×1, SSH login attempt ×1") {
		t.Fatalf("unexpected formatted summary body:\n%s", summary[0].Body)
	}
}

func TestFormatTimeWithOffset(t *testing.T) {
	tpe := time.FixedZone("CST", 8*3600)
	got := formatTimeWithOffset(time.Date(2026, 12, 25, 0, 47, 18, 0, time.UTC).In(tpe))
	if got != "2026-12-25 08:47:18 (UTC+8)" {
		t.Fatalf("got %q, want %q", got, "2026-12-25 08:47:18 (UTC+8)")
	}
	gotUTC := formatTimeWithOffset(time.Date(2026, 12, 25, 0, 47, 18, 0, time.UTC))
	if gotUTC != "2026-12-25 00:47:18 (UTC+0)" {
		t.Fatalf("got %q, want %q", gotUTC, "2026-12-25 00:47:18 (UTC+0)")
	}
}

func TestCustomWindowSummaryLabel(t *testing.T) {
	eng := NewEngine(2*time.Minute, nil)
	t0 := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)

	_ = eng.Ingest(event.Event{
		TS: t0, DecoyID: "ds-backup", SrcIP: "192.168.1.9", Service: "ssh", EventType: event.TypeAuthAttempt,
	}, t0)
	_ = eng.Ingest(event.Event{
		TS: t0.Add(10 * time.Second), DecoyID: "ds-backup", SrcIP: "192.168.1.9", Service: "http", EventType: event.TypeHTTPRequest,
	}, t0.Add(10*time.Second))

	summary := eng.Flush(t0.Add(121 * time.Second))
	if len(summary) != 1 || !strings.Contains(summary[0].Title, "2m Summary") {
		t.Fatalf("expected 2m Summary title, got %+v", summary)
	}
}

type flakyNotifier struct {
	mu       sync.Mutex
	name     string
	failNext int
	sent     []notify.Message
}

func (f *flakyNotifier) Name() string {
	if f.name != "" {
		return f.name
	}
	return "flaky"
}

func (f *flakyNotifier) Send(_ context.Context, msg notify.Message) error {
	time.Sleep(15 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext > 0 {
		f.failNext--
		return errors.New("temporary outage")
	}
	f.sent = append(f.sent, msg)
	return nil
}

func (f *flakyNotifier) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func TestRunConcurrencyRetryAndBackfillTimestamps(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	statePath := filepath.Join(dir, "state", "state.json")
	if err := os.MkdirAll(filepath.Join(logDir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(logDir, "b"), 0o755); err != nil {
		t.Fatal(err)
	}

	wA, err := event.NewWriter(filepath.Join(logDir, "a", "a.jsonl"), 1024*1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer wA.Close()
	wB, err := event.NewWriter(filepath.Join(logDir, "b", "b.jsonl"), 1024*1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer wB.Close()

	// Backfill events 5 hours apart must NOT merge into a single 2-decoy high alert.
	base := time.Now().UTC().Add(-10 * time.Hour)
	_ = wA.Emit(event.Event{TS: base, DecoyID: "a", SrcIP: "192.168.1.99", Service: "http", EventType: event.TypeHTTPRequest})
	_ = wB.Emit(event.Event{TS: base.Add(5 * time.Hour), DecoyID: "b", SrcIP: "192.168.1.99", Service: "http", EventType: event.TypeHTTPRequest})

	fn := &flakyNotifier{failNext: 1}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, RunOptions{
			LogDir:       logDir,
			StatePath:    statePath,
			PollInterval: 20 * time.Millisecond,
			Window:       60 * time.Second,
			Notifier:     fn,
		})
	}()

	// Write concurrent events while notifier runs to stress Tailer ownership under -race.
	for i := 0; i < 6; i++ {
		_ = wA.Emit(event.Event{
			TS: time.Now().UTC(), DecoyID: "a", SrcIP: "192.168.1.77", Service: "http", EventType: event.TypeHTTPRequest,
		})
		time.Sleep(10 * time.Millisecond)
	}

	// state.json must still persist despite initial transient send failure.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(statePath); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(statePath); err != nil {
		cancel()
		<-done
		t.Fatalf("expected state.json to persist even after transient failure: %v", err)
	}

	// Pending file must exist holding the failed alert.
	if _, err := os.Stat(pendingFilePath(statePath)); err != nil {
		cancel()
		<-done
		t.Fatalf("expected pending retry file while retry backoff active: %v", err)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned unexpected error: %v", err)
	}

	// Verify backfill produced two separate 1-decoy medium alerts after restart.
	pendingItems := loadPending(pendingFilePath(statePath))
	if len(pendingItems) == 0 {
		t.Fatalf("expected failed items preserved across restart")
	}
	if len(pendingItems[0].Msg.Decoys) != 1 || pendingItems[0].Msg.Severity != "medium" {
		t.Fatalf("expected 5h-apart backfill events to stay separate (medium, 1 decoy), got %+v", pendingItems[0].Msg)
	}

	// Restart with healthy notifier: pending item recovers and drains cleanly.
	fn2 := &flakyNotifier{}
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() {
		done2 <- Run(ctx2, RunOptions{
			LogDir:       logDir,
			StatePath:    statePath,
			PollInterval: 20 * time.Millisecond,
			Window:       60 * time.Second,
			Notifier:     fn2,
		})
	}()
	// Wait slightly past next retry or check pending state after clearing backoff for immediate delivery test.
	cancel2()
	<-done2
	// Reset backoff timestamps to simulate backoff elapsed and confirm drain.
	for i := range pendingItems {
		pendingItems[i].NextAttempt = time.Time{}
	}
	_ = savePending(pendingFilePath(statePath), pendingItems)

	ctx3, cancel3 := context.WithCancel(context.Background())
	done3 := make(chan error, 1)
	go func() {
		done3 <- Run(ctx3, RunOptions{
			LogDir:       logDir,
			StatePath:    statePath,
			PollInterval: 20 * time.Millisecond,
			Window:       60 * time.Second,
			Notifier:     fn2,
		})
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && fn2.count() < len(pendingItems) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel3()
	<-done3
	if fn2.count() != len(pendingItems) {
		t.Fatalf("expected all %d pending alerts drained after recovery, got %d", len(pendingItems), fn2.count())
	}
	if _, err := os.Stat(pendingFilePath(statePath)); !os.IsNotExist(err) {
		t.Fatalf("expected pending file removed after drain, stat err=%v", err)
	}
}

func TestEngineIPConflictAlert(t *testing.T) {
	eng := NewEngine(60*time.Second, []config.AllowRule{{SrcIP: "192.168.1.233"}})
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	msgs := eng.Ingest(event.Event{
		TS:        t0,
		DecoyID:   "ds-backup",
		Archetype: "synology-nas",
		SrcIP:     "192.168.1.233",
		DstIP:     "192.168.1.233",
		Service:   "arp",
		EventType: event.TypeIPConflict,
		Meta: map[string]string{
			"expected_mac": "00:11:32:1f:96:81",
			"conflict_mac": "aa:bb:cc:dd:ee:ff",
			"reason":       "arp_reply",
		},
	}, t0)
	if len(msgs) != 1 || msgs[0].Severity != "high" || !strings.Contains(msgs[0].Title, "Conflict") {
		t.Fatalf("expected high conflict alert bypassing allowlist, got %+v", msgs)
	}
	if !strings.Contains(msgs[0].Body, "aa:bb:cc:dd:ee:ff") {
		t.Fatalf("expected conflict MAC in body, got:\n%s", msgs[0].Body)
	}

	probeMsgs := eng.Ingest(event.Event{
		TS:        t0,
		DecoyID:   "ds-backup",
		Archetype: "synology-nas",
		SrcIP:     "0.0.0.0",
		DstIP:     "192.168.1.233",
		Service:   "arp",
		EventType: event.TypeIPConflict,
		Meta: map[string]string{
			"expected_mac": "00:11:32:1f:96:81",
			"conflict_mac": "12:34:56:78:9a:bc",
			"reason":       "rfc5227_probe",
		},
	}, t0)
	if len(probeMsgs) != 1 || probeMsgs[0].Severity != "medium" || !strings.Contains(probeMsgs[0].Title, "🟨") {
		t.Fatalf("expected medium probe alert, got %+v", probeMsgs)
	}
}

func TestRunMultiTargetIsolationAndExpiry(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	statePath := filepath.Join(dir, "state", "state.json")
	if err := os.MkdirAll(filepath.Join(logDir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Pre-seed an expired telegram item (>24h old) to verify bounded retry lifetime.
	expired := []pendingItem{{
		ID:        1,
		Target:    "telegram",
		Msg:       notify.Message{Title: "old", Body: "expired", Severity: "medium"},
		CreatedAt: time.Now().UTC().Add(-25 * time.Hour),
		Attempts:  1,
	}}
	if err := savePending(pendingFilePath(statePath), expired); err != nil {
		t.Fatal(err)
	}

	wA, err := event.NewWriter(filepath.Join(logDir, "a", "a.jsonl"), 1024*1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer wA.Close()

	now := time.Now().UTC()
	_ = wA.Emit(event.Event{TS: now, DecoyID: "a", SrcIP: "192.168.1.50", Service: "http", EventType: event.TypeHTTPRequest})
	_ = wA.Emit(event.Event{TS: now.Add(time.Millisecond), DecoyID: "a", SrcIP: "192.168.1.51", Service: "http", EventType: event.TypeHTTPRequest})

	discord := &flakyNotifier{name: "discord"}
	telegram := &flakyNotifier{name: "telegram", failNext: 100}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, RunOptions{
			LogDir:       logDir,
			StatePath:    statePath,
			PollInterval: 20 * time.Millisecond,
			Window:       60 * time.Second,
			Notifier:     notify.NewMulti(discord, telegram),
		})
	}()

	// Healthy discord receives both alerts promptly without being blocked by failing telegram.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if discord.count() >= 2 {
			// Wait a short beat to confirm discord receives no duplicate retries and expired item drops.
			time.Sleep(150 * time.Millisecond)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run error: %v", err)
	}

	if got := discord.count(); got != 2 {
		t.Fatalf("discord received %d alerts, want exactly 2 (no block, no duplicates)", got)
	}
	if got := telegram.count(); got != 0 {
		t.Fatalf("broken telegram unexpectedly delivered %d alerts", got)
	}

	rem := loadPending(pendingFilePath(statePath))
	if len(rem) != 2 {
		t.Fatalf("expected exactly 2 pending telegram items (expired item dropped), got %d: %+v", len(rem), rem)
	}
	for _, it := range rem {
		if it.Target != "telegram" {
			t.Fatalf("expected only telegram items remaining, got target=%q", it.Target)
		}
		if it.Msg.Title == "old" {
			t.Fatalf("expired pending item must have been dropped")
		}
	}
}
