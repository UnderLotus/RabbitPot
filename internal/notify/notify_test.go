package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTruncationLimits(t *testing.T) {
	long := strings.Repeat("A", 5000)
	dc := TruncateRunes(long, DiscordMaxRunes)
	if utf8.RuneCountInString(dc) > DiscordMaxRunes {
		t.Fatalf("discord truncation exceeded limit: %d", utf8.RuneCountInString(dc))
	}
	if !strings.HasSuffix(dc, "...(truncated)") {
		t.Fatalf("missing truncation suffix")
	}

	tg := TruncateRunes(long, TelegramMaxRunes)
	if utf8.RuneCountInString(tg) > TelegramMaxRunes {
		t.Fatalf("telegram truncation exceeded limit: %d", utf8.RuneCountInString(tg))
	}
}

func TestErrorSanitizationNeverLeaksSecrets(t *testing.T) {
	webhook := "https://discord.com/api/webhooks/123456789/super-secret-webhook-token"
	botToken := "123456789:AAH_super_secret_telegram_token"

	err := SanitizeError(
		errors.New(`Post "`+webhook+`": dial tcp: i/o timeout`),
		webhook,
	)
	if strings.Contains(err.Error(), "super-secret-webhook-token") {
		t.Fatalf("webhook token leaked in error: %v", err)
	}

	tgErr := SanitizeError(
		errors.New(`Post "https://api.telegram.org/bot`+botToken+`/sendMessage": EOF`),
		botToken,
	)
	if strings.Contains(tgErr.Error(), "AAH_super_secret_telegram_token") {
		t.Fatalf("telegram bot token leaked in error: %v", tgErr)
	}
}

func TestDiscordAndTelegramRetryAndPayload(t *testing.T) {
	var dcAttempts atomic.Int32
	var dcContent string
	var dcAllowedMentions map[string][]string
	dcClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := dcAttempts.Add(1)
			var body struct {
				Content         string              `json:"content"`
				AllowedMentions map[string][]string `json:"allowed_mentions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			dcContent = body.Content
			dcAllowedMentions = body.AllowedMentions
			status := http.StatusNoContent
			if n == 1 {
				status = http.StatusInternalServerError
			}
			return &http.Response{
				StatusCode: status,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
	}

	dc := NewDiscord("https://discord.com/api/webhooks/999/secret-token", dcClient)
	dc.baseDelay = 5 * time.Millisecond
	if err := dc.Send(context.Background(), Message{Title: "Alert", Body: "SSH probe from 192.168.1.24 @everyone"}); err != nil {
		t.Fatalf("Discord Send failed after retry: %v", err)
	}
	if dcAttempts.Load() != 2 || !strings.Contains(dcContent, "192.168.1.24") {
		t.Fatalf("unexpected discord attempts=%d content=%q", dcAttempts.Load(), dcContent)
	}
	parseList, ok := dcAllowedMentions["parse"]
	if !ok || len(parseList) != 0 {
		t.Fatalf("expected allowed_mentions.parse=[] to block @everyone, got %+v", dcAllowedMentions)
	}

	var tgChat, tgText string
	tgClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			tgChat, _ = body["chat_id"].(string)
			tgText, _ = body["text"].(string)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}),
	}

	tg := NewTelegram("111111:SECRET_TOKEN", "-10012345", tgClient)
	tg.baseDelay = 5 * time.Millisecond
	if err := tg.Send(context.Background(), Message{Title: "Alert", Body: "HTTP hit"}); err != nil {
		t.Fatalf("Telegram Send failed: %v", err)
	}
	if tgChat != "-10012345" || !strings.Contains(tgText, "HTTP hit") {
		t.Fatalf("unexpected telegram payload chat=%q text=%q", tgChat, tgText)
	}

	// Verify failed delivery sanitizes token in returned url.Error.
	failClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: errors.New("connection refused")}
		}),
	}
	tgFail := NewTelegram("111111:SECRET_TOKEN_LEAK_CHECK", "-10012345", failClient)
	tgFail.maxRetries = 1
	err := tgFail.Send(context.Background(), Message{Title: "Fail", Body: "test"})
	if err == nil {
		t.Fatalf("expected error on unreachable endpoint")
	}
	if strings.Contains(err.Error(), "SECRET_TOKEN_LEAK_CHECK") {
		t.Fatalf("telegram token leaked in Send error: %v", err)
	}
}

func TestDiscordMentionRoutingAndAllowlist(t *testing.T) {
	type captured struct {
		Content         string `json:"content"`
		AllowedMentions struct {
			Parse []string `json:"parse"`
			Users []string `json:"users"`
		} `json:"allowed_mentions"`
	}
	var got []captured
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var c captured
			_ = json.NewDecoder(r.Body).Decode(&c)
			got = append(got, c)
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
	}

	// Default-only: both medium and high mention the default IDs.
	dcDefault := NewDiscord("https://discord.com/api/webhooks/1/tok", client)
	dcDefault.SetMentions(ParseIDList("111, bad-id, 111"), nil, nil)
	_ = dcDefault.Send(context.Background(), Message{Severity: "medium", Title: "Med", Body: "@everyone"})
	_ = dcDefault.Send(context.Background(), Message{Severity: "high", Title: "High", Body: "@here"})

	// Per-severity overrides: medium mentions 222, high mentions 333,444.
	dcSplit := NewDiscord("https://discord.com/api/webhooks/1/tok", client)
	dcSplit.SetMentions(ParseIDList("111"), ParseIDList("222"), ParseIDList("333, 444"))
	_ = dcSplit.Send(context.Background(), Message{Severity: "medium", Title: "Med", Body: "probe"})
	_ = dcSplit.Send(context.Background(), Message{Severity: "high", Title: "High", Body: "auth"})

	if len(got) != 4 {
		t.Fatalf("expected 4 captured payloads, got %d", len(got))
	}
	for i, c := range got {
		if len(c.AllowedMentions.Parse) != 0 {
			t.Fatalf("msg %d: parse must stay empty, got %+v", i, c.AllowedMentions.Parse)
		}
	}
	if !strings.HasPrefix(got[0].Content, "<@111>\n") || len(got[0].AllowedMentions.Users) != 1 || got[0].AllowedMentions.Users[0] != "111" {
		t.Fatalf("default medium mismatch: %+v", got[0])
	}
	if !strings.HasPrefix(got[1].Content, "<@111>\n") || len(got[1].AllowedMentions.Users) != 1 || got[1].AllowedMentions.Users[0] != "111" {
		t.Fatalf("default high mismatch: %+v", got[1])
	}
	if !strings.HasPrefix(got[2].Content, "<@222>\n") || len(got[2].AllowedMentions.Users) != 1 || got[2].AllowedMentions.Users[0] != "222" {
		t.Fatalf("override medium mismatch: %+v", got[2])
	}
	if !strings.HasPrefix(got[3].Content, "<@333> <@444>\n") || len(got[3].AllowedMentions.Users) != 2 {
		t.Fatalf("override high mismatch: %+v", got[3])
	}
}
