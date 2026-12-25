package alert

import (
	"strings"
	"testing"
	"time"

	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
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
