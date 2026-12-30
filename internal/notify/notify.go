package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DiscordMaxRunes  = 2000
	TelegramMaxRunes = 4096
	defaultTimeout   = 10 * time.Second
	defaultRetries   = 3
)

type Message struct {
	Title      string
	Body       string
	Severity   string
	SrcIP      string
	Decoys     []string
	EventCount int
	Timestamp  time.Time
}

func (m Message) RenderText(maxRunes int) string {
	var b strings.Builder
	if m.Title != "" {
		b.WriteString(m.Title)
		if m.Body != "" {
			b.WriteByte('\n')
		}
	}
	b.WriteString(m.Body)
	return TruncateRunes(b.String(), maxRunes)
}

func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	const suffix = "\n...(truncated)"
	suffixRunes := utf8.RuneCountInString(suffix)
	if maxRunes <= suffixRunes {
		return string([]rune(s)[:maxRunes])
	}
	r := []rune(s)
	return string(r[:maxRunes-suffixRunes]) + suffix
}

type Notifier interface {
	Name() string
	Send(ctx context.Context, msg Message) error
}

type Discord struct {
	webhookURL     string
	client         *http.Client
	maxRetries     int
	baseDelay      time.Duration
	mentionDefault []string
	mentionMedium  []string
	mentionHigh    []string
}

func NewDiscord(webhookURL string, client *http.Client) *Discord {
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	return &Discord{
		webhookURL: strings.TrimSpace(webhookURL),
		client:     client,
		maxRetries: defaultRetries,
		baseDelay:  500 * time.Millisecond,
	}
}

func (d *Discord) SetMentions(defaultIDs, mediumIDs, highIDs []string) {
	d.mentionDefault = sanitizeUserIDs(defaultIDs)
	d.mentionMedium = sanitizeUserIDs(mediumIDs)
	d.mentionHigh = sanitizeUserIDs(highIDs)
}

func ParseIDList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	return sanitizeUserIDs(parts)
}

func sanitizeUserIDs(in []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		valid := true
		for _, r := range s {
			if r < '0' || r > '9' {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func (d *Discord) mentionsFor(severity string) []string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "high":
		if len(d.mentionHigh) > 0 {
			return d.mentionHigh
		}
	case "medium":
		if len(d.mentionMedium) > 0 {
			return d.mentionMedium
		}
	}
	return d.mentionDefault
}

func (d *Discord) Name() string { return "discord" }

func (d *Discord) Send(ctx context.Context, msg Message) error {
	if d.webhookURL == "" {
		return nil
	}
	ids := d.mentionsFor(msg.Severity)
	prefix := ""
	allowed := map[string]any{
		"parse": []string{},
	}
	if len(ids) > 0 {
		tags := make([]string, len(ids))
		for i, id := range ids {
			tags[i] = "<@" + id + ">"
		}
		prefix = strings.Join(tags, " ") + "\n"
		allowed["users"] = ids
	}

	budget := DiscordMaxRunes - utf8.RuneCountInString(prefix)
	if budget < 0 {
		budget = 0
	}
	content := prefix + msg.RenderText(budget)

	payload, err := json.Marshal(map[string]any{
		"content":          content,
		"allowed_mentions": allowed,
	})
	if err != nil {
		return err
	}
	err = postWithRetry(ctx, d.client, d.webhookURL, payload, d.maxRetries, d.baseDelay)
	return SanitizeError(err, d.webhookURL)
}

type Telegram struct {
	botToken   string
	chatID     string
	apiBase    string
	client     *http.Client
	maxRetries int
	baseDelay  time.Duration
}

func NewTelegram(botToken, chatID string, client *http.Client) *Telegram {
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	return &Telegram{
		botToken:   strings.TrimSpace(botToken),
		chatID:     strings.TrimSpace(chatID),
		apiBase:    "https://api.telegram.org",
		client:     client,
		maxRetries: defaultRetries,
		baseDelay:  500 * time.Millisecond,
	}
}

func (t *Telegram) SetAPIBase(base string) {
	t.apiBase = strings.TrimRight(base, "/")
}

func (t *Telegram) Name() string { return "telegram" }

func (t *Telegram) Send(ctx context.Context, msg Message) error {
	if t.botToken == "" || t.chatID == "" {
		return nil
	}
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", t.apiBase, t.botToken)
	payload, err := json.Marshal(map[string]any{
		"chat_id":                  t.chatID,
		"text":                     msg.RenderText(TelegramMaxRunes),
		"disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	err = postWithRetry(ctx, t.client, endpoint, payload, t.maxRetries, t.baseDelay)
	return SanitizeError(err, t.botToken, endpoint)
}

type Multi struct {
	targets []Notifier
}

func NewMulti(targets ...Notifier) *Multi {
	var valid []Notifier
	for _, t := range targets {
		if t != nil {
			valid = append(valid, t)
		}
	}
	return &Multi{targets: valid}
}

func (m *Multi) Name() string { return "multi" }

func (m *Multi) Len() int { return len(m.targets) }

func (m *Multi) Targets() []Notifier {
	out := make([]Notifier, len(m.targets))
	copy(out, m.targets)
	return out
}

func (m *Multi) Send(ctx context.Context, msg Message) error {
	var errs []error
	for _, t := range m.targets {
		if err := t.Send(ctx, msg); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func postWithRetry(ctx context.Context, client *http.Client, endpoint string, body []byte, maxRetries int, baseDelay time.Duration) error {
	if maxRetries < 1 {
		maxRetries = 1
	}
	var lastErr error
	for attempt := 0; attempt < maxRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
			if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return lastErr
			}
			if resp.StatusCode == http.StatusTooManyRequests {
				if wait := parseRetryAfter(resp.Header.Get("Retry-After")); wait > 0 {
					if err := sleepCtx(ctx, wait); err != nil {
						return err
					}
					continue
				}
			}
		}

		if attempt+1 < maxRetries {
			delay := baseDelay * time.Duration(1<<attempt)
			if delay > 5*time.Second {
				delay = 5 * time.Second
			}
			if err := sleepCtx(ctx, delay); err != nil {
				return err
			}
		}
	}
	return lastErr
}

func parseRetryAfter(h string) time.Duration {
	if h == "" {
		return 0
	}
	sec, err := strconv.ParseFloat(strings.TrimSpace(h), 64)
	if err != nil || sec <= 0 {
		return 0
	}
	d := time.Duration(sec * float64(time.Second))
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

var (
	discordWebhookRe = regexp.MustCompile(`https?://[^\s"']*discord(?:app)?\.com/api/webhooks/[^\s"']+`)
	telegramBotRe    = regexp.MustCompile(`bot[0-9]+:[A-Za-z0-9_-]+`)
)

func SanitizeError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	msg = discordWebhookRe.ReplaceAllString(msg, "https://discord.com/api/webhooks/[REDACTED]")
	msg = telegramBotRe.ReplaceAllString(msg, "bot[REDACTED]")
	return errors.New(msg)
}
