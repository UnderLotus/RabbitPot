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
	dcClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := dcAttempts.Add(1)
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			dcContent = body["content"]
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
	if err := dc.Send(context.Background(), Message{Title: "Alert", Body: "SSH probe from 192.168.1.24"}); err != nil {
		t.Fatalf("Discord Send failed after retry: %v", err)
	}
	if dcAttempts.Load() != 2 || !strings.Contains(dcContent, "192.168.1.24") {
		t.Fatalf("unexpected discord attempts=%d content=%q", dcAttempts.Load(), dcContent)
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
