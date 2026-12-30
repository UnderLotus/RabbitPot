package scan

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestParseProcNetARP(t *testing.T) {
	sample := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         04:92:26:aa:bb:cc     *        eth0
192.168.1.20     0x1         0x2         00:11:32:12:34:56     *        eth0
192.168.1.21     0x1         0x0         00:00:00:00:00:00     *        eth0
`
	got := ParseProcNetARP(strings.NewReader(sample))
	if len(got) != 2 {
		t.Fatalf("expected 2 valid entries, got %d: %+v", len(got), got)
	}
	if got[1].IP != "192.168.1.20" || got[1].MAC != "00:11:32:12:34:56" {
		t.Fatalf("unexpected entry: %+v", got[1])
	}
}

func TestParseDarwinARP(t *testing.T) {
	sample := `? (192.168.1.1) at 4:92:26:a:b:c on en0 ifscope [ethernet]
? (192.168.1.50) at 24:5e:be:01:02:03 on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]
`
	got := ParseDarwinARP(strings.NewReader(sample))
	if len(got) != 2 {
		t.Fatalf("expected 2 valid entries, got %d: %+v", len(got), got)
	}
	if got[0].MAC != "04:92:26:0a:0b:0c" {
		t.Fatalf("expected zero-padded MAC, got %q", got[0].MAC)
	}
	if got[1].IP != "192.168.1.50" || got[1].MAC != "24:5e:be:01:02:03" {
		t.Fatalf("unexpected entry: %+v", got[1])
	}
}

func TestScanMarksIncompleteOnTimeout(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	res, err := Scan(ctx, Options{
		CandidateIPs: []string{"192.0.2.1", "192.0.2.2"},
		ProbeTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Scan returned unexpected error: %v", err)
	}
	if !res.Incomplete {
		t.Fatalf("expected Incomplete=true when context deadline already expired")
	}
}
