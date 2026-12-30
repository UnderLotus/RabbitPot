package arpwatch

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/underlotus/rabbitpot/internal/archetype"
	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
)

const (
	etherTypeARP  = 0x0806
	etherTypeVLAN = 0x8100
	arpHWTypeEth  = 1
	arpProtoIPv4  = 0x0800
	arpOpRequest  = 1
	arpOpReply    = 2
)

type Message struct {
	Opcode    uint16
	SenderMAC string
	SenderIP  string
	TargetIP  string
}

func ParseARPFrame(frame []byte) (Message, bool) {
	if len(frame) < 14 {
		return Message{}, false
	}
	ethType := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	if ethType == etherTypeVLAN {
		if len(frame) < 18 {
			return Message{}, false
		}
		ethType = binary.BigEndian.Uint16(frame[16:18])
		off = 18
	}
	if ethType != etherTypeARP || len(frame) < off+28 {
		return Message{}, false
	}

	p := frame[off : off+28]
	hwType := binary.BigEndian.Uint16(p[0:2])
	protoType := binary.BigEndian.Uint16(p[2:4])
	hwLen := p[4]
	protoLen := p[5]
	op := binary.BigEndian.Uint16(p[6:8])
	if hwType != arpHWTypeEth || protoType != arpProtoIPv4 || hwLen != 6 || protoLen != 4 {
		return Message{}, false
	}
	if op != arpOpRequest && op != arpOpReply {
		return Message{}, false
	}

	senderMAC := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", p[8], p[9], p[10], p[11], p[12], p[13])
	senderIP := netip.AddrFrom4([4]byte{p[14], p[15], p[16], p[17]}).String()
	targetIP := netip.AddrFrom4([4]byte{p[24], p[25], p[26], p[27]}).String()
	return Message{
		Opcode:    op,
		SenderMAC: senderMAC,
		SenderIP:  senderIP,
		TargetIP:  targetIP,
	}, true
}

type watchedDecoy struct {
	id        string
	archetype string
	ip        string
	mac       string
}

type cooldownEntry struct {
	at      time.Time
	claimed bool
}

type Detector struct {
	byIP     map[string]watchedDecoy
	cooldown time.Duration
	lastSeen map[string]cooldownEntry
}

func NewDetector(decoys []config.Decoy, cooldown time.Duration) *Detector {
	if cooldown <= 0 {
		cooldown = 10 * time.Minute
	}
	byIP := make(map[string]watchedDecoy, len(decoys))
	for _, d := range decoys {
		if d.IP == "" || d.MAC == "" {
			continue
		}
		byIP[d.IP] = watchedDecoy{
			id:        d.ID,
			archetype: d.Archetype,
			ip:        d.IP,
			mac:       archetype.NormalizeMAC(d.MAC),
		}
	}
	return &Detector{
		byIP:     byIP,
		cooldown: cooldown,
		lastSeen: make(map[string]cooldownEntry),
	}
}

func (d *Detector) Check(msg Message, now time.Time) (event.Event, bool) {
	senderMAC := archetype.NormalizeMAC(msg.SenderMAC)
	var (
		wd     watchedDecoy
		reason string
		ok     bool
	)

	// 1. Another MAC claims a decoy IP as its sender IP (reply, gratuitous ARP, or request).
	if w, exists := d.byIP[msg.SenderIP]; exists && senderMAC != w.mac {
		wd = w
		if msg.Opcode == arpOpReply {
			reason = "arp_reply"
		} else {
			reason = "arp_claim"
		}
		ok = true
	} else if msg.SenderIP == "0.0.0.0" && msg.Opcode == arpOpRequest {
		// 2. RFC 5227 IPv4 Address Conflict Detection probe for a decoy IP.
		if w, exists := d.byIP[msg.TargetIP]; exists && senderMAC != w.mac {
			wd = w
			reason = "rfc5227_probe"
			ok = true
		}
	}

	if !ok {
		return event.Event{}, false
	}

	d.pruneExpired(now)

	isClaim := reason != "rfc5227_probe"
	key := wd.ip + "|" + senderMAC
	if prev, seen := d.lastSeen[key]; seen && now.Sub(prev.at) < d.cooldown {
		if !isClaim || prev.claimed {
			return event.Event{}, false
		}
	}
	d.lastSeen[key] = cooldownEntry{at: now, claimed: isClaim}

	return event.Event{
		TS:        now.UTC(),
		DecoyID:   wd.id,
		Archetype: wd.archetype,
		SrcIP:     msg.SenderIP,
		DstIP:     wd.ip,
		Service:   "arp",
		EventType: event.TypeIPConflict,
		Meta: map[string]string{
			"expected_mac": wd.mac,
			"conflict_mac": senderMAC,
			"reason":       reason,
		},
	}, true
}

func (d *Detector) pruneExpired(now time.Time) {
	for k, e := range d.lastSeen {
		if now.Sub(e.at) >= d.cooldown {
			delete(d.lastSeen, k)
		}
	}
}
