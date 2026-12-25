package event

import (
	"strings"
	"time"
)

type Type string

const (
	TypeConnect     Type = "connect"
	TypeProbe       Type = "probe"
	TypeHTTPRequest Type = "http_request"
	TypeAuthAttempt Type = "auth_attempt"
	TypeIPConflict  Type = "ip_conflict"
)

type Event struct {
	TS        time.Time         `json:"ts"`
	DecoyID   string            `json:"decoy_id"`
	Archetype string            `json:"archetype"`
	SrcIP     string            `json:"src_ip"`
	DstIP     string            `json:"dst_ip"`
	DstPort   int               `json:"dst_port"`
	Service   string            `json:"service"`
	EventType Type              `json:"event_type"`
	Meta      map[string]string `json:"meta,omitempty"`
}

type Emitter interface {
	Emit(Event) error
}

var blockedMetaKeys = []string{
	"password", "passwd", "pass", "pwd",
	"secret", "token", "authorization", "auth_header",
	"cookie", "credential", "private_key",
}

func SanitizeMeta(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || isBlockedKey(lk) {
			continue
		}
		clean := sanitizeValue(v, 160)
		if clean != "" {
			out[k] = clean
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isBlockedKey(lk string) bool {
	for _, bad := range blockedMetaKeys {
		if lk == bad || strings.Contains(lk, bad) {
			return true
		}
	}
	return false
}

func sanitizeValue(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		if b.Len() >= maxLen {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func SanitizeString(s string, maxLen int) string {
	return sanitizeValue(s, maxLen)
}
