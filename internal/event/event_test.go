package event

import (
	"bytes"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSanitizeMetaDropsSecrets(t *testing.T) {
	in := map[string]string{
		"user":          "admin",
		"password":      "SuperSecret123!",
		"passwd":        "also-secret",
		"Authorization": "Basic YWRtaW46c2VjcmV0",
		"cookie":        "sid=abc",
		"client":        "OpenSSH_9.6\r\n",
	}
	out := SanitizeMeta(in)
	if out["user"] != "admin" {
		t.Fatalf("expected user=admin, got %q", out["user"])
	}
	if out["client"] != "OpenSSH_9.6" {
		t.Fatalf("expected sanitized client, got %q", out["client"])
	}
	for _, k := range []string{"password", "passwd", "Authorization", "cookie"} {
		if _, exists := out[k]; exists {
			t.Fatalf("sensitive key %q must be stripped", k)
		}
	}
}

func TestWriterAndTailerRotationSafe(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ds-backup", "ds-backup.jsonl")
	statePath := filepath.Join(dir, "state.json")

	// Allow 2 events (~220B each) in initial file before rotating on subsequent writes.
	w, err := NewWriter(logPath, 500, 3)
	if err != nil {
		t.Fatalf("NewWriter failed: %v", err)
	}
	defer w.Close()

	tailer, err := NewTailer(dir, statePath)
	if err != nil {
		t.Fatalf("NewTailer failed: %v", err)
	}

	emitN := func(start, count int) {
		for i := start; i < start+count; i++ {
			err := w.Emit(Event{
				TS:        time.Now().UTC(),
				DecoyID:   "ds-backup",
				Archetype: "synology-nas",
				SrcIP:     "192.168.1.24",
				DstIP:     "192.168.1.137",
				DstPort:   22,
				Service:   "ssh",
				EventType: TypeAuthAttempt,
				Meta:      map[string]string{"user": "admin", "seq": string(rune('a' + i))},
			})
			if err != nil {
				t.Fatalf("Emit failed: %v", err)
			}
		}
	}

	emitN(0, 2)
	evs1, err := tailer.Poll()
	if err != nil {
		t.Fatalf("Poll 1 failed: %v", err)
	}
	if len(evs1) != 2 {
		t.Fatalf("Poll 1 got %d events, want 2", len(evs1))
	}

	// Emit 2 more events: one appends to old inode, next rotates to new inode.
	emitN(2, 2)
	tailer2, err := NewTailer(dir, statePath)
	if err != nil {
		t.Fatalf("NewTailer reload failed: %v", err)
	}
	evs2, err := tailer2.Poll()
	if err != nil {
		t.Fatalf("Poll 2 failed: %v", err)
	}
	if len(evs2) != 2 {
		t.Fatalf("Poll 2 after rotation got %d events, want 2", len(evs2))
	}

	// Subsequent poll with no new writes must return 0 events (no duplicates).
	evs3, err := tailer2.Poll()
	if err != nil {
		t.Fatalf("Poll 3 failed: %v", err)
	}
	if len(evs3) != 0 {
		t.Fatalf("Poll 3 got %d duplicate events, want 0", len(evs3))
	}
}

func TestWriterRateLimitsEmitErrors(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "d.jsonl")
	w, err := NewWriter(logPath, 1024*1024, 1)
	if err != nil {
		t.Fatalf("NewWriter failed: %v", err)
	}
	var buf bytes.Buffer
	w.SetErrorLogger(log.New(&buf, "", 0), 50*time.Millisecond)

	// Force write failure by closing the underlying file descriptor while keeping w.file non-nil.
	_ = w.file.Close()

	for i := 0; i < 5; i++ {
		if err := w.Emit(Event{DecoyID: "d", EventType: TypeConnect}); err == nil {
			t.Fatalf("expected write error on closed fd")
		}
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 rate-limited error line, got %d:\n%s", len(lines), buf.String())
	}

	time.Sleep(60 * time.Millisecond)
	_ = w.Emit(Event{DecoyID: "d", EventType: TypeConnect})
	lines = strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "4 suppressed") {
		t.Fatalf("expected 2nd line reporting 4 suppressed errors, got:\n%s", buf.String())
	}
}
