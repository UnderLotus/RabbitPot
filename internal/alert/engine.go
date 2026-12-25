package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
	"github.com/underlotus/rabbitpot/internal/notify"
)

type allowMatcher struct {
	prefix   netip.Prefix
	services map[string]struct{}
}

type targetAction struct {
	decoy   string
	service string
	evType  event.Type
}

type bucket struct {
	srcIP              string
	windowStart        time.Time
	firstEventTS       time.Time
	lastEventTS        time.Time
	decoys             map[string]struct{}
	actionCounts       map[targetAction]int
	typeCounts         map[event.Type]int
	users              map[string]struct{}
	totalEvents        int
	escalated          bool
	notified           bool
	notifiedSeverity   string
	pendingAfterNotify int
}

type Engine struct {
	window    time.Duration
	allowlist []allowMatcher
	buckets   map[string]*bucket
}

func NewEngine(window time.Duration, rules []config.AllowRule) *Engine {
	if window <= 0 {
		window = 60 * time.Second
	}
	matchers := make([]allowMatcher, 0, len(rules))
	for _, r := range rules {
		src := strings.TrimSpace(r.SrcIP)
		if src == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(src, "/") {
			p, err := netip.ParsePrefix(src)
			if err != nil {
				continue
			}
			prefix = p.Masked()
		} else {
			addr, err := netip.ParseAddr(src)
			if err != nil {
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		var svcs map[string]struct{}
		if len(r.Services) > 0 {
			svcs = make(map[string]struct{}, len(r.Services))
			for _, s := range r.Services {
				svcs[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
			}
		}
		matchers = append(matchers, allowMatcher{prefix: prefix, services: svcs})
	}
	return &Engine{
		window:    window,
		allowlist: matchers,
		buckets:   make(map[string]*bucket),
	}
}

func (e *Engine) IsAllowlisted(srcIP, service string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(srcIP))
	if err != nil {
		return false
	}
	svc := strings.ToLower(strings.TrimSpace(service))
	for _, m := range e.allowlist {
		if !m.prefix.Contains(addr) {
			continue
		}
		if len(m.services) == 0 {
			return true
		}
		if _, ok := m.services[svc]; ok {
			return true
		}
	}
	return false
}

func (e *Engine) Ingest(ev event.Event, now time.Time) []notify.Message {
	if ev.EventType == event.TypeIPConflict {
		evTS := ev.TS
		if evTS.IsZero() {
			evTS = now
		}
		expected := ev.Meta["expected_mac"]
		seen := ev.Meta["conflict_mac"]
		reason := ev.Meta["reason"]
		body := fmt.Sprintf("Time: %s\n• %s (%s) — expected %s, seen %s",
			formatTimeWithOffset(evTS.In(time.Local)), ev.DecoyID, ev.DstIP, expected, seen)
		if reason != "" {
			body += fmt.Sprintf(" (%s)", reason)
		}
		return []notify.Message{{
			Title:      "🟥 Conflict | Decoy IP claimed by another MAC",
			Body:       body,
			Severity:   "high",
			SrcIP:      ev.SrcIP,
			Decoys:     []string{ev.DecoyID},
			EventCount: 1,
			Timestamp:  evTS,
		}}
	}

	if ev.SrcIP == "" {
		return nil
	}
	if e.IsAllowlisted(ev.SrcIP, ev.Service) {
		return nil
	}

	var out []notify.Message
	b, exists := e.buckets[ev.SrcIP]
	if exists && now.Sub(b.windowStart) >= e.window {
		if b.escalated && b.pendingAfterNotify > 0 {
			out = append(out, formatBucketMessage(b, "summary", e.window))
		}
		delete(e.buckets, ev.SrcIP)
		exists = false
	}

	if !exists {
		ts := ev.TS
		if ts.IsZero() {
			ts = now
		}
		b = &bucket{
			srcIP:        ev.SrcIP,
			windowStart:  now,
			firstEventTS: ts,
			lastEventTS:  ts,
			decoys:       make(map[string]struct{}),
			actionCounts: make(map[targetAction]int),
			typeCounts:   make(map[event.Type]int),
			users:        make(map[string]struct{}),
		}
		e.buckets[ev.SrcIP] = b
	}

	evTS := ev.TS
	if evTS.IsZero() {
		evTS = now
	}
	if evTS.Before(b.firstEventTS) {
		b.firstEventTS = evTS
	}
	if evTS.After(b.lastEventTS) {
		b.lastEventTS = evTS
	}

	b.totalEvents++
	if ev.DecoyID != "" {
		b.decoys[ev.DecoyID] = struct{}{}
	}
	b.actionCounts[targetAction{
		decoy:   ev.DecoyID,
		service: ev.Service,
		evType:  ev.EventType,
	}]++
	b.typeCounts[ev.EventType]++
	if u := ev.Meta["user"]; u != "" {
		b.users[u] = struct{}{}
	}

	if isImmediateEvent(ev.EventType) || len(b.decoys) >= 2 {
		b.escalated = true
	}

	if b.escalated {
		sev := computeSeverity(b)
		if !b.notified {
			b.notified = true
			b.notifiedSeverity = sev
			b.pendingAfterNotify = 0
			out = append(out, formatBucketMessage(b, "alert", e.window))
		} else if b.notifiedSeverity != "high" && sev == "high" {
			b.notifiedSeverity = "high"
			b.pendingAfterNotify = 0
			out = append(out, formatBucketMessage(b, "escalated", e.window))
		} else {
			b.pendingAfterNotify++
		}
	}

	return out
}

func (e *Engine) Flush(now time.Time) []notify.Message {
	var out []notify.Message
	for ip, b := range e.buckets {
		if now.Sub(b.windowStart) < e.window {
			continue
		}
		if b.escalated && b.pendingAfterNotify > 0 {
			out = append(out, formatBucketMessage(b, "summary", e.window))
		}
		delete(e.buckets, ip)
	}
	return out
}

func computeSeverity(b *bucket) string {
	if b.typeCounts[event.TypeAuthAttempt] > 0 || len(b.decoys) >= 2 {
		return "high"
	}
	return "medium"
}

func isImmediateEvent(t event.Type) bool {
	switch t {
	case event.TypeHTTPRequest, event.TypeProbe, event.TypeAuthAttempt:
		return true
	default:
		return false
	}
}

func formatBucketMessage(b *bucket, kind string, window time.Duration) notify.Message {
	decoys := make([]string, 0, len(b.decoys))
	for d := range b.decoys {
		decoys = append(decoys, d)
	}
	sort.Strings(decoys)

	severity := computeSeverity(b)

	var title string
	switch kind {
	case "escalated":
		if len(decoys) >= 2 {
			title = fmt.Sprintf("🟥 Escalated | Same source touched %d decoys", len(decoys))
		} else {
			title = "🟥 Escalated | Same source attempted login"
		}
	case "summary":
		title = fmt.Sprintf("📋 %s Summary | %d decoy(s), %d event(s)", formatWindowLabel(window), len(decoys), b.totalEvents)
	default:
		if severity == "high" {
			if len(decoys) >= 2 {
				title = fmt.Sprintf("🟥 Alert | Same source touched %d decoys", len(decoys))
			} else {
				title = "🟥 Alert | Login attempt on decoy"
			}
		} else {
			title = "🟨 Alert | Decoy touched"
		}
	}

	// Group readable actions under each decoy.
	perDecoy := make(map[string][]string, len(decoys))
	keys := make([]targetAction, 0, len(b.actionCounts))
	for k := range b.actionCounts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].decoy != keys[j].decoy {
			return keys[i].decoy < keys[j].decoy
		}
		if keys[i].service != keys[j].service {
			return keys[i].service < keys[j].service
		}
		return keys[i].evType < keys[j].evType
	})
	for _, k := range keys {
		count := b.actionCounts[k]
		label := fmt.Sprintf("%s %s ×%d", formatServiceLabel(k.service), formatEventLabel(k.evType), count)
		perDecoy[k.decoy] = append(perDecoy[k.decoy], label)
	}

	var body strings.Builder
	fmt.Fprintf(&body, "Source: %s\n", b.srcIP)
	fmt.Fprintf(&body, "Time: %s", formatTimeWithOffset(b.lastEventTS.In(time.Local)))
	for _, d := range decoys {
		fmt.Fprintf(&body, "\n• %s — %s", d, strings.Join(perDecoy[d], ", "))
	}
	if len(b.users) > 0 {
		users := make([]string, 0, len(b.users))
		for u := range b.users {
			users = append(users, u)
		}
		sort.Strings(users)
		fmt.Fprintf(&body, "\nUsers: %s", strings.Join(users, ", "))
	}

	return notify.Message{
		Title:      title,
		Body:       body.String(),
		Severity:   severity,
		SrcIP:      b.srcIP,
		Decoys:     decoys,
		EventCount: b.totalEvents,
		Timestamp:  b.lastEventTS,
	}
}

func formatWindowLabel(d time.Duration) string {
	sec := int(d.Round(time.Second).Seconds())
	if sec <= 0 {
		sec = 60
	}
	if sec >= 120 && sec%60 == 0 {
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}

func formatTimeWithOffset(t time.Time) string {
	_, offsetSec := t.Zone()
	sign := "+"
	if offsetSec < 0 {
		sign = "-"
		offsetSec = -offsetSec
	}
	h := offsetSec / 3600
	m := (offsetSec % 3600) / 60
	var offsetLabel string
	if m == 0 {
		offsetLabel = fmt.Sprintf("UTC%s%d", sign, h)
	} else {
		offsetLabel = fmt.Sprintf("UTC%s%d:%02d", sign, h, m)
	}
	return fmt.Sprintf("%s (%s)", t.Format("2006-01-02 15:04:05"), offsetLabel)
}

func formatServiceLabel(svc string) string {
	switch strings.ToLower(strings.TrimSpace(svc)) {
	case "http":
		return "HTTP"
	case "https":
		return "HTTPS"
	case "ssh":
		return "SSH"
	case "rdp":
		return "RDP"
	case "rtsp":
		return "RTSP"
	case "adb":
		return "ADB"
	case "smb":
		return "SMB"
	case "telnet":
		return "Telnet"
	default:
		if svc == "" {
			return "TCP"
		}
		return strings.ToUpper(svc)
	}
}

func formatEventLabel(t event.Type) string {
	switch t {
	case event.TypeConnect:
		return "connect"
	case event.TypeProbe:
		return "probe"
	case event.TypeHTTPRequest:
		return "request"
	case event.TypeAuthAttempt:
		return "login attempt"
	default:
		return string(t)
	}
}

type RunOptions struct {
	LogDir       string
	StatePath    string
	PollInterval time.Duration
	Window       time.Duration
	Allowlist    []config.AllowRule
	Notifier     notify.Notifier
	Logger       *log.Logger
}

type pendingItem struct {
	ID          uint64         `json:"id"`
	Msg         notify.Message `json:"msg"`
	Attempts    int            `json:"attempts"`
	NextAttempt time.Time      `json:"next_attempt"`
}

func retryBackoff(attempts int) time.Duration {
	switch {
	case attempts <= 1:
		return 5 * time.Second
	case attempts == 2:
		return 15 * time.Second
	case attempts == 3:
		return 60 * time.Second
	default:
		return 5 * time.Minute
	}
}

func pendingFilePath(statePath string) string {
	if statePath == "" {
		return ""
	}
	return statePath + ".pending.json"
}

func loadPending(path string) []pendingItem {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var items []pendingItem
	if err := json.Unmarshal(data, &items); err != nil {
		return nil
	}
	return items
}

func savePending(path string, items []pendingItem) error {
	if path == "" {
		return nil
	}
	if len(items) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func Run(ctx context.Context, opts RunOptions) error {
	if opts.PollInterval <= 0 {
		opts.PollInterval = time.Second
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}

	tailer, err := event.NewTailer(opts.LogDir, opts.StatePath)
	if err != nil {
		return err
	}
	engine := NewEngine(opts.Window, opts.Allowlist)

	// The main loop exclusively owns tailer, engine, and pending.
	// The sender goroutine only receives one message at a time and reports its outcome.
	const maxPending = 64
	pendingPath := pendingFilePath(opts.StatePath)
	pending := loadPending(pendingPath)
	var nextID uint64 = 1
	for i := range pending {
		if pending[i].ID >= nextID {
			nextID = pending[i].ID + 1
		}
	}

	type sendJob struct {
		id  uint64
		msg notify.Message
	}
	type sendResult struct {
		id uint64
		ok bool
	}
	jobCh := make(chan sendJob, 1)
	resCh := make(chan sendResult, 1)
	workerDone := make(chan struct{})

	go func() {
		defer close(workerDone)
		for job := range jobCh {
			ok := true
			if opts.Notifier != nil {
				sendCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				err := opts.Notifier.Send(sendCtx, job.msg)
				cancel()
				if err != nil {
					ok = false
					logger.Printf("notify error: %v", err)
				}
			} else {
				logger.Printf("%s | %s", job.msg.Title, strings.ReplaceAll(job.msg.Body, "\n", " | "))
			}
			resCh <- sendResult{id: job.id, ok: ok}
		}
	}()

	inFlight := false
	pendingDirty := false

	enqueue := func(msg notify.Message) {
		if len(pending) >= maxPending {
			pending = pending[1:]
			logger.Printf("pending queue full (cap=%d); dropped oldest unsent alert", maxPending)
		}
		pending = append(pending, pendingItem{
			ID:  nextID,
			Msg: msg,
		})
		nextID++
		pendingDirty = true
	}

	dispatchNext := func(now time.Time) {
		if inFlight || len(pending) == 0 {
			return
		}
		head := pending[0]
		if !head.NextAttempt.IsZero() && now.Before(head.NextAttempt) {
			return
		}
		jobCh <- sendJob{id: head.ID, msg: head.Msg}
		inFlight = true
	}

	handleResult := func(res sendResult) {
		inFlight = false
		if len(pending) > 0 && pending[0].ID == res.id {
			if res.ok {
				pending = pending[1:]
			} else {
				pending[0].Attempts++
				wait := retryBackoff(pending[0].Attempts)
				pending[0].NextAttempt = time.Now().UTC().Add(wait)
				logger.Printf("alert queued for retry (attempt=%d next_in=%s pending=%d)",
					pending[0].Attempts, wait, len(pending))
			}
			pendingDirty = true
		}
		if pendingDirty {
			if err := savePending(pendingPath, pending); err != nil {
				logger.Printf("pending save error: %v", err)
			} else {
				pendingDirty = false
			}
		}
	}

	processOnce := func() {
		now := time.Now().UTC()
		evs, changed, err := tailer.PollNoSave()
		if err != nil {
			logger.Printf("tail error: %v", err)
		}
		if len(evs) > 1 {
			sort.SliceStable(evs, func(i, j int) bool {
				return evs[i].TS.Before(evs[j].TS)
			})
		}
		var msgs []notify.Message
		for _, ev := range evs {
			evTime := ev.TS
			if evTime.IsZero() || evTime.After(now.Add(5*time.Minute)) {
				evTime = now
			}
			msgs = append(msgs, engine.Ingest(ev, evTime)...)
		}
		msgs = append(msgs, engine.Flush(now)...)
		for _, msg := range msgs {
			enqueue(msg)
		}
		if pendingDirty {
			if err := savePending(pendingPath, pending); err != nil {
				logger.Printf("pending save error: %v", err)
			} else {
				pendingDirty = false
			}
		}
		if changed {
			if err := tailer.SaveState(); err != nil {
				logger.Printf("state save error: %v", err)
			}
		}
		dispatchNext(now)
	}

	processOnce()
	ticker := time.NewTicker(opts.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case res := <-resCh:
			handleResult(res)
			dispatchNext(time.Now().UTC())
		case <-ticker.C:
			processOnce()
		case <-ctx.Done():
			close(jobCh)
			if inFlight {
				handleResult(<-resCh)
			}
			<-workerDone
			if pendingDirty {
				_ = savePending(pendingPath, pending)
			}
			_ = tailer.SaveState()
			return nil
		}
	}
}
