package arpwatch

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
)

func buildARPFrame(vlan bool, op uint16, smac [6]byte, sip string, tmac [6]byte, tip string) []byte {
	hdrLen := 14
	if vlan {
		hdrLen = 18
	}
	f := make([]byte, hdrLen+28)
	if vlan {
		binary.BigEndian.PutUint16(f[12:14], etherTypeVLAN)
		binary.BigEndian.PutUint16(f[14:16], 10)
		binary.BigEndian.PutUint16(f[16:18], etherTypeARP)
	} else {
		binary.BigEndian.PutUint16(f[12:14], etherTypeARP)
	}
	p := f[hdrLen:]
	binary.BigEndian.PutUint16(p[0:2], arpHWTypeEth)
	binary.BigEndian.PutUint16(p[2:4], arpProtoIPv4)
	p[4] = 6
	p[5] = 4
	binary.BigEndian.PutUint16(p[6:8], op)
	copy(p[8:14], smac[:])
	sa := netip.MustParseAddr(sip).As4()
	copy(p[14:18], sa[:])
	copy(p[18:24], tmac[:])
	ta := netip.MustParseAddr(tip).As4()
	copy(p[24:28], ta[:])
	return f
}

func TestParseARPAndDetector(t *testing.T) {
	decoyMAC := [6]byte{0x00, 0x11, 0x32, 0x1f, 0x96, 0x81}
	otherMAC := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	zeroMAC := [6]byte{0, 0, 0, 0, 0, 0}

	det := NewDetector([]config.Decoy{
		{ID: "ds-backup", Archetype: "synology-nas", IP: "192.168.1.233", MAC: "00:11:32:1f:96:81"},
	}, 10*time.Minute)
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	// Decoy answering for its own IP -> ignored.
	selfFrame := buildARPFrame(false, arpOpReply, decoyMAC, "192.168.1.233", otherMAC, "192.168.1.1")
	msg, ok := ParseARPFrame(selfFrame)
	if !ok {
		t.Fatalf("failed to parse self ARP frame")
	}
	if _, hit := det.Check(msg, t0); hit {
		t.Fatalf("self ARP reply must not trigger conflict")
	}

	// Normal request from another host asking who has decoy IP -> ignored.
	normalReq := buildARPFrame(false, arpOpRequest, otherMAC, "192.168.1.50", zeroMAC, "192.168.1.233")
	msg, _ = ParseARPFrame(normalReq)
	if _, hit := det.Check(msg, t0); hit {
		t.Fatalf("normal ARP request must not trigger conflict")
	}

	// Another MAC claiming decoy IP (VLAN-tagged too!) -> conflict.
	conflictFrame := buildARPFrame(true, arpOpReply, otherMAC, "192.168.1.233", zeroMAC, "192.168.1.1")
	msg, ok = ParseARPFrame(conflictFrame)
	if !ok {
		t.Fatalf("failed to parse VLAN-tagged ARP frame")
	}
	ev, hit := det.Check(msg, t0)
	if !hit || ev.EventType != event.TypeIPConflict || ev.Meta["conflict_mac"] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected ip_conflict event, got hit=%v ev=%+v", hit, ev)
	}

	// Within cooldown -> suppressed.
	if _, hit := det.Check(msg, t0.Add(2*time.Minute)); hit {
		t.Fatalf("expected duplicate conflict suppressed during cooldown")
	}

	// After cooldown -> fires again.
	if _, hit := det.Check(msg, t0.Add(11*time.Minute)); !hit {
		t.Fatalf("expected conflict after cooldown expiry")
	}

	// RFC 5227 probe (sender IP 0.0.0.0 targeting decoy IP) from a new MAC -> conflict.
	probeMAC := [6]byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc}
	probeFrame := buildARPFrame(false, arpOpRequest, probeMAC, "0.0.0.0", zeroMAC, "192.168.1.233")
	msg, ok = ParseARPFrame(probeFrame)
	if !ok {
		t.Fatalf("failed to parse RFC 5227 probe frame")
	}
	ev, hit = det.Check(msg, t0)
	if !hit || ev.Meta["reason"] != "rfc5227_probe" {
		t.Fatalf("expected rfc5227_probe conflict, got hit=%v ev=%+v", hit, ev)
	}

	// Repeated RFC 5227 probe within cooldown is suppressed.
	if _, hit := det.Check(msg, t0.Add(1*time.Minute)); hit {
		t.Fatalf("expected repeat probe suppressed within cooldown")
	}

	// Actual claim from the same MAC within probe cooldown MUST upgrade and emit.
	claimAfterProbe := buildARPFrame(false, arpOpReply, probeMAC, "192.168.1.233", zeroMAC, "192.168.1.1")
	msgClaim, _ := ParseARPFrame(claimAfterProbe)
	ev, hit = det.Check(msgClaim, t0.Add(2*time.Minute))
	if !hit || ev.Meta["reason"] != "arp_reply" {
		t.Fatalf("expected claim to upgrade past probe cooldown, got hit=%v ev=%+v", hit, ev)
	}

	// Repeated claim within cooldown is suppressed.
	if _, hit := det.Check(msgClaim, t0.Add(3*time.Minute)); hit {
		t.Fatalf("expected duplicate claim suppressed within cooldown")
	}

	// Expired entries are pruned on subsequent checks.
	if _, hit := det.Check(msgClaim, t0.Add(25*time.Minute)); !hit {
		t.Fatalf("expected claim after cooldown expiry")
	}
	if len(det.lastSeen) != 1 {
		t.Fatalf("expected expired lastSeen entries pruned to 1, got %d", len(det.lastSeen))
	}
}
