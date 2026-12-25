package proto

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/underlotus/rabbitpot/assets"
	"github.com/underlotus/rabbitpot/internal/archetype"
	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
)

type ServerConfig struct {
	Decoy   config.Decoy
	Service config.Service
	Emitter event.Emitter
}

func ServeHTTP(ctx context.Context, ln net.Listener, cfg ServerConfig, useTLS bool) error {
	ln = newLimitListener(ln, 64)
	if useTLS {
		tlsCfg, err := generateSelfSignedTLS(cfg.Decoy.Hostname, cfg.Decoy.IP)
		if err != nil {
			return err
		}
		ln = tls.NewListener(ln, tlsCfg)
	}

	spec, _ := archetype.Get(cfg.Decoy.Archetype)
	tmplName := spec.Template
	if tmplName == "" {
		tmplName = "linux.html"
	}
	action := spec.LoginAction
	if action == "" {
		action = "/login"
	}
	title := cfg.Decoy.HTTPTitle
	if title == "" {
		title = cfg.Decoy.Hostname
	}
	serverHeader := cfg.Decoy.ServerHeader
	if serverHeader == "" {
		serverHeader = "nginx"
	}
	serviceLabel := cfg.Service.Label
	if serviceLabel == "" {
		if useTLS {
			serviceLabel = "https"
		} else {
			serviceLabel = "http"
		}
	}
	startedAt := time.Now()
	baseUptime := float64(3600 + randInt(172800))

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", serverHeader)
		if cfg.Decoy.Archetype == archetype.IDSynologyNAS {
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-XSS-Protection", "1; mode=block")
		}

		srcIP := remoteIP(r.RemoteAddr)
		// Record only path without query string to avoid capturing secrets in URL parameters.
		cleanPath := event.SanitizeString(r.URL.Path, 128)
		if cleanPath == "" {
			cleanPath = "/"
		}
		lowerPath := strings.ToLower(cleanPath)
		ua := event.SanitizeString(r.UserAgent(), 120)

		meta := map[string]string{
			"method": r.Method,
			"path":   cleanPath,
		}
		if ua != "" {
			meta["user_agent"] = ua
		}

		evType := event.TypeHTTPRequest
		pageErr := ""
		isKnownPath := isKnownDecoyPath(cfg.Decoy.Archetype, action, r.URL.Path)

		// Basic Auth: extract username only, discard password immediately.
		if user, _, ok := r.BasicAuth(); ok {
			evType = event.TypeAuthAttempt
			meta["auth_kind"] = "basic"
			if u := event.SanitizeString(user, 64); u != "" {
				meta["user"] = u
			}
		} else if r.Method == http.MethodPost && isKnownPath {
			evType = event.TypeAuthAttempt
			meta["auth_kind"] = "form"
			if u := extractUsernameOnly(r); u != "" {
				meta["user"] = u
			}
			pageErr = "Invalid username or password."
		}

		_ = emitEvent(cfg, serviceLabel, srcIP, evType, meta)

		if cfg.Decoy.Archetype == archetype.IDAndroidTV && lowerPath == "/setup/eureka_info" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			uptime := baseUptime + time.Since(startedAt).Seconds()
			payload, _ := json.Marshal(map[string]any{
				"build_version":       "372822",
				"cast_build_revision": "1.62.372822",
				"connected":           true,
				"name":                cfg.Decoy.Hostname,
				"release_track":       "stable-channel",
				"uptime":              float64(int(uptime*10)) / 10,
				"version":             12,
			})
			_, _ = w.Write(payload)
			return
		}

		if cfg.Decoy.Archetype == archetype.IDIPCamera && lowerPath == "/isapi/security/usercheck" {
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.Header().Set("WWW-Authenticate", `Basic realm="IPCamera"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
				`<userCheck version="2.0"><statusValue>401</statusValue><statusString>Unauthorized</statusString><subStatusCode>invalidUserNameOrPassword</subStatusCode></userCheck>` + "\n"))
			return
		}

		if evType == event.TypeAuthAttempt && meta["auth_kind"] == "basic" {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("WWW-Authenticate", `Basic realm="`+cfg.Decoy.Hostname+`"`)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write(renderErrorPage(serverHeader, "401 Unauthorized"))
			return
		}

		if !isKnownPath {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write(renderErrorPage(serverHeader, "404 Not Found"))
			return
		}

		w.Header().Set("Cache-Control", "no-store")
		if cookieName, cookieBytes := sessionCookieSpec(cfg.Decoy.Archetype); cookieName != "" {
			if tok := randomHex(cookieBytes); tok != "" {
				http.SetCookie(w, &http.Cookie{
					Name:     cookieName,
					Value:    tok,
					Path:     "/",
					HttpOnly: true,
				})
			}
		}

		var buf bytes.Buffer
		_ = assets.Render(&buf, tmplName, assets.PageData{
			Title:    title,
			Hostname: cfg.Decoy.Hostname,
			Firmware: cfg.Decoy.Firmware,
			Location: cfg.Decoy.Location,
			Action:   action,
			Error:    pageErr,
		})

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if evType == event.TypeAuthAttempt {
			w.WriteHeader(http.StatusUnauthorized)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		_, _ = w.Write(buf.Bytes())
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}

	errCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

// extractUsernameOnly reads a bounded request body to extract only a username field.
// All password fields and raw body bytes are discarded immediately and never returned.
func extractUsernameOnly(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil || len(body) == 0 {
		return ""
	}
	defer func() {
		for i := range body {
			body[i] = 0
		}
	}()

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	userKeys := []string{"username", "user", "account", "login", "uname", "id", "email"}

	if strings.Contains(ct, "application/json") {
		var m map[string]any
		if json.Unmarshal(body, &m) == nil {
			for _, k := range userKeys {
				for mk, mv := range m {
					if strings.EqualFold(mk, k) {
						if s, ok := mv.(string); ok {
							return event.SanitizeString(s, 64)
						}
					}
				}
			}
		}
		return ""
	}

	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return ""
	}
	for _, k := range userKeys {
		if v := vals.Get(k); v != "" {
			return event.SanitizeString(v, 64)
		}
	}
	return ""
}

func generateSelfSignedTLS(hostname, ipStr string) (*tls.Config, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if hostname == "" {
		hostname = "nas.local"
	}
	// Backdate cert creation by 180-900 days and use a 5-10 year validity window
	// so it resembles long-lived self-signed appliance certificates.
	daysBack := 180 + randInt(721)
	validYears := 5 + randInt(6)
	notBefore := time.Now().UTC().Add(-time.Duration(daysBack) * 24 * time.Hour).Truncate(time.Hour)
	notAfter := notBefore.Add(time.Duration(validYears*365) * 24 * time.Hour)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   hostname,
			Organization: []string{hostname},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{hostname},
	}
	if ip := net.ParseIP(ipStr); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

func randInt(max int) int {
	if max <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

func isKnownDecoyPath(archID, action, rawPath string) bool {
	p := strings.ToLower(strings.TrimSpace(rawPath))
	if p == "" || p == "/" || p == "/index.html" || p == "/index.htm" || p == "/login" {
		return true
	}
	if action != "" && p == strings.ToLower(strings.TrimSpace(action)) {
		return true
	}
	switch archID {
	case archetype.IDSynologyNAS:
		return p == "/webman/index.cgi" || p == "/webman/login.cgi"
	case archetype.IDQNAPNAS:
		return p == "/cgi-bin/" || p == "/cgi-bin/index.cgi" || p == "/cgi-bin/authlogin.cgi"
	case archetype.IDIPCamera:
		return p == "/doc/page/login.asp" || p == "/isapi/security/usercheck"
	case archetype.IDHomeRouter:
		return p == "/login.cgi" || p == "/main_login.asp"
	case archetype.IDAndroidTV:
		return p == "/status" || p == "/setup/eureka_info"
	case archetype.IDRaspberryPi:
		return p == "/admin" || p == "/admin/login"
	}
	return false
}

func sessionCookieSpec(archID string) (string, int) {
	switch archID {
	case archetype.IDSynologyNAS:
		return "id", 16
	case archetype.IDQNAPNAS:
		return "NAS_SID", 8
	case archetype.IDHomeRouter:
		return "SESSIONID", 16
	case archetype.IDIPCamera:
		return "session", 10
	case archetype.IDLinuxServer, archetype.IDRaspberryPi:
		return "sid", 12
	default:
		return "", 0
	}
}

func randomHex(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}

func renderErrorPage(serverHeader, heading string) []byte {
	escHeading := html.EscapeString(heading)
	escServer := html.EscapeString(serverHeader)
	low := strings.ToLower(serverHeader)
	switch {
	case strings.Contains(low, "nginx"):
		return []byte("<html>\r\n<head><title>" + escHeading + "</title></head>\r\n<body>\r\n<center><h1>" +
			escHeading + "</h1></center>\r\n<hr><center>" + escServer + "</center>\r\n</body>\r\n</html>\r\n")
	case strings.Contains(low, "httpd"):
		return []byte("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>" +
			escHeading + "</title></head><body><h1>" + escHeading + "</h1><p>The requested URL was not found on this server.</p></body></html>\n")
	case strings.Contains(low, "webs"):
		return []byte("<html><head><title>Document Error: " + escHeading + "</title></head><body><h2>Access Error: " + escHeading + "</h2></body></html>\n")
	default:
		return []byte("<html><head><title>" + escHeading + "</title></head><body><h1>" + escHeading + "</h1></body></html>\n")
	}
}

func remoteIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

type limitListener struct {
	net.Listener
	sem chan struct{}
}

func newLimitListener(ln net.Listener, max int) net.Listener {
	if max <= 0 {
		return ln
	}
	return &limitListener{Listener: ln, sem: make(chan struct{}, max)}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitListenerConn{Conn: c, release: func() { <-l.sem }}, nil
		default:
			_ = c.Close()
		}
	}
}

type limitListenerConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitListenerConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func emitEvent(cfg ServerConfig, service, srcIP string, evType event.Type, meta map[string]string) error {
	if cfg.Emitter == nil {
		return nil
	}
	return cfg.Emitter.Emit(event.Event{
		TS:        time.Now().UTC(),
		DecoyID:   cfg.Decoy.ID,
		Archetype: cfg.Decoy.Archetype,
		SrcIP:     srcIP,
		DstIP:     cfg.Decoy.IP,
		DstPort:   cfg.Service.Port,
		Service:   service,
		EventType: evType,
		Meta:      meta,
	})
}
