package proto

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/underlotus/rabbitpot/assets"
	"github.com/underlotus/rabbitpot/internal/archetype"
	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
)

type memEmitter struct {
	mu     sync.Mutex
	events []event.Event
}

func (m *memEmitter) Emit(ev event.Event) error {
	ev.Meta = event.SanitizeMeta(ev.Meta)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
	return nil
}

func (m *memEmitter) list() []event.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]event.Event, len(m.events))
	copy(out, m.events)
	return out
}

// memConn is an in-memory buffered net.Conn (like TCP socket buffers, avoiding
// net.Pipe's synchronous write deadlock during bidirectional SSH handshakes).
type memPipe struct {
	mu           sync.Mutex
	cond         *sync.Cond
	buf          []byte
	closed       bool
	readDeadline time.Time
}

func newMemPipe() *memPipe {
	p := &memPipe{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *memPipe) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	p.buf = append(p.buf, b...)
	p.cond.Broadcast()
	return len(b), nil
}

func (p *memPipe) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 && !p.closed {
		if !p.readDeadline.IsZero() {
			rem := time.Until(p.readDeadline)
			if rem <= 0 {
				return 0, osTimeoutErr{}
			}
			timer := time.AfterFunc(rem, func() {
				p.mu.Lock()
				p.cond.Broadcast()
				p.mu.Unlock()
			})
			p.cond.Wait()
			timer.Stop()
			continue
		}
		p.cond.Wait()
	}
	if len(p.buf) == 0 && p.closed {
		return 0, io.EOF
	}
	n := copy(b, p.buf)
	p.buf = p.buf[n:]
	return n, nil
}

func (p *memPipe) Close() {
	p.mu.Lock()
	p.closed = true
	p.cond.Broadcast()
	p.mu.Unlock()
}

func (p *memPipe) SetReadDeadline(t time.Time) {
	p.mu.Lock()
	p.readDeadline = t
	p.cond.Broadcast()
	p.mu.Unlock()
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

type memConn struct {
	r      *memPipe
	w      *memPipe
	local  net.Addr
	remote net.Addr
}

func newMemConnPair(clientAddr, serverAddr net.Addr) (net.Conn, net.Conn) {
	c2s := newMemPipe()
	s2c := newMemPipe()
	client := &memConn{r: s2c, w: c2s, local: clientAddr, remote: serverAddr}
	server := &memConn{r: c2s, w: s2c, local: serverAddr, remote: clientAddr}
	return client, server
}

func (c *memConn) Read(b []byte) (int, error)         { return c.r.Read(b) }
func (c *memConn) Write(b []byte) (int, error)        { return c.w.Write(b) }
func (c *memConn) Close() error                       { c.r.Close(); c.w.Close(); return nil }
func (c *memConn) LocalAddr() net.Addr                { return c.local }
func (c *memConn) RemoteAddr() net.Addr               { return c.remote }
func (c *memConn) SetDeadline(t time.Time) error      { c.r.SetReadDeadline(t); return nil }
func (c *memConn) SetReadDeadline(t time.Time) error  { c.r.SetReadDeadline(t); return nil }
func (c *memConn) SetWriteDeadline(t time.Time) error { return nil }

// pipeListener is an in-memory net.Listener, proving protocol handlers are
// decoupled from OS sockets and keeping tests hermetic.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (p *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}

func (p *pipeListener) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func (p *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 168, 1, 137), Port: 5001}
}

func (p *pipeListener) Dial() (net.Conn, error) {
	client, server := newMemConnPair(
		&net.TCPAddr{IP: net.IPv4(192, 168, 1, 24), Port: 54321},
		p.Addr(),
	)
	select {
	case p.conns <- server:
		return client, nil
	case <-p.closed:
		client.Close()
		server.Close()
		return nil, net.ErrClosed
	}
}

func assertNoSecretLeak(t *testing.T, evs []event.Event, secret string) {
	t.Helper()
	raw, _ := json.Marshal(evs)
	if strings.Contains(string(raw), secret) {
		t.Fatalf("secret %q leaked into emitted events: %s", secret, string(raw))
	}
}

func TestHTTPPasswordOmissionAndTLS(t *testing.T) {
	const secret = "MyRealHomePass!9876"

	ln := newPipeListener()
	em := &memEmitter{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = ServeHTTP(ctx, ln, ServerConfig{
			Decoy: config.Decoy{
				ID:           "ds-backup",
				Archetype:    archetype.IDSynologyNAS,
				Hostname:     "ds-backup",
				IP:           "192.168.1.137",
				Firmware:     "DSM 7.2.1",
				HTTPTitle:    "ds-backup - Synology DiskStation",
				ServerHeader: "nginx",
			},
			Service: config.Service{Name: "https", Port: 5001, Label: "https"},
			Emitter: em,
		}, true)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return ln.Dial()
			},
		},
		Timeout: 3 * time.Second,
	}
	baseURL := "https://ds-backup.local:5001"

	// 1. GET with secret in query string -> http_request, query string omitted, fake session cookie set.
	resp, err := client.Get(baseURL + "/webman/index.cgi?passwd=" + secret)
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "ds-backup") {
		t.Fatalf("unexpected GET response: %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Frame-Options") != "SAMEORIGIN" ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		resp.Header.Get("X-XSS-Protection") != "1; mode=block" {
		t.Fatalf("missing synology security headers: %+v", resp.Header)
	}
	if len(resp.Cookies()) == 0 || resp.Cookies()[0].Name != "id" {
		t.Fatalf("expected synology fake session cookie 'id', got %+v", resp.Cookies())
	}

	// 2. POST login form -> auth_attempt, username captured, password dropped.
	form := url.Values{"username": {"alice"}, "passwd": {secret}}
	resp, err = client.PostForm(baseURL+"/webman/login.cgi", form)
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on POST login, got %d", resp.StatusCode)
	}

	// 3. Basic Auth -> auth_attempt, username captured, password dropped.
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/admin", nil)
	req.SetBasicAuth("bob", secret)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("BasicAuth GET failed: %v", err)
	}
	resp.Body.Close()

	// 4. Unknown path -> realistic 404 Not Found, still logged as http_request.
	resp, err = client.Get(baseURL + "/does-not-exist-xyz")
	if err != nil {
		t.Fatalf("404 GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown path, got %d", resp.StatusCode)
	}

	cancel()
	evs := em.list()
	if len(evs) != 4 {
		t.Fatalf("expected 4 events, got %d: %+v", len(evs), evs)
	}
	if evs[0].EventType != event.TypeHTTPRequest || evs[0].Meta["path"] != "/webman/index.cgi" {
		t.Fatalf("unexpected GET event: %+v", evs[0])
	}
	if evs[1].EventType != event.TypeAuthAttempt || evs[1].Meta["user"] != "alice" {
		t.Fatalf("unexpected POST event: %+v", evs[1])
	}
	if evs[2].EventType != event.TypeAuthAttempt || evs[2].Meta["user"] != "bob" {
		t.Fatalf("unexpected BasicAuth event: %+v", evs[2])
	}
	if evs[3].EventType != event.TypeHTTPRequest || evs[3].Meta["path"] != "/does-not-exist-xyz" {
		t.Fatalf("unexpected 404 event: %+v", evs[3])
	}
	assertNoSecretLeak(t, evs, secret)
}

func TestLoginTemplatesOmitPasswordName(t *testing.T) {
	inputRe := regexp.MustCompile(`(?i)<input\b[^>]*>`)
	nameRe := regexp.MustCompile(`(?i)\bname\s*=`)
	typePwdRe := regexp.MustCompile(`(?i)\btype\s*=\s*["']?password["']?`)

	templates := []string{"synology.html", "qnap.html", "camera.html", "linux.html", "router.html", "rpi.html", "androidtv.html"}
	checked := 0
	for _, tmpl := range templates {
		var buf bytes.Buffer
		if err := assets.Render(&buf, tmpl, assets.PageData{Title: "t", Hostname: "h", Action: "/login"}); err != nil {
			t.Fatalf("render %s: %v", tmpl, err)
		}
		for _, tag := range inputRe.FindAllString(buf.String(), -1) {
			if typePwdRe.MatchString(tag) {
				checked++
				if nameRe.MatchString(tag) {
					t.Fatalf("template %s password input must omit name attribute: %s", tmpl, tag)
				}
			}
		}
	}
	if checked != 6 {
		t.Fatalf("expected 6 password inputs checked across templates, got %d", checked)
	}
}

func TestTLSCertIsBackdatedRSA2048(t *testing.T) {
	cfg, err := generateSelfSignedTLS("ts-storage", "192.168.1.120")
	if err != nil {
		t.Fatalf("generateSelfSignedTLS: %v", err)
	}
	cert, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	rsaPub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || rsaPub.N.BitLen() != 2048 {
		t.Fatalf("expected RSA 2048 public key, got %T", cert.PublicKey)
	}
	age := time.Since(cert.NotBefore)
	if age < 179*24*time.Hour {
		t.Fatalf("expected backdated NotBefore (>=180d ago), got %s (age=%v)", cert.NotBefore, age)
	}
	if cert.NotAfter.Sub(cert.NotBefore) < 5*365*24*time.Hour {
		t.Fatalf("expected >=5y validity window, got %v", cert.NotAfter.Sub(cert.NotBefore))
	}
}

func TestAndroidTVEurekaAndCameraISAPI(t *testing.T) {
	// Android TV /setup/eureka_info returns JSON.
	{
		ln := newPipeListener()
		em := &memEmitter{}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			_ = ServeHTTP(ctx, ln, ServerConfig{
				Decoy:   config.Decoy{ID: "tv-stick", Archetype: archetype.IDAndroidTV, Hostname: "tv-stick", IP: "192.168.1.188", ServerHeader: "Cast/1.62"},
				Service: config.Service{Name: "http", Port: 8008, Label: "http"},
				Emitter: em,
			}, false)
		}()
		client := &http.Client{
			Transport: &http.Transport{DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return ln.Dial() }},
			Timeout:   3 * time.Second,
		}
		resp, err := client.Get("http://tv-stick.local:8008/setup/eureka_info")
		if err != nil {
			t.Fatalf("GET eureka_info failed: %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var p1 map[string]any
		_ = json.Unmarshal(raw, &p1)
		time.Sleep(120 * time.Millisecond)
		resp2, err := client.Get("http://tv-stick.local:8008/setup/eureka_info")
		if err != nil {
			t.Fatalf("second GET eureka_info failed: %v", err)
		}
		raw2, _ := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		var p2 map[string]any
		_ = json.Unmarshal(raw2, &p2)
		cancel()
		if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("unexpected eureka_info response: status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if !strings.Contains(string(raw), `"cast_build_revision"`) {
			t.Fatalf("unexpected eureka_info body: %s", string(raw))
		}
		u1, _ := p1["uptime"].(float64)
		u2, _ := p2["uptime"].(float64)
		if u2 <= u1 {
			t.Fatalf("expected eureka_info uptime to advance: first=%v second=%v", u1, u2)
		}
	}

	// IP camera GET /ISAPI/Security/userCheck returns XML 401.
	{
		ln := newPipeListener()
		em := &memEmitter{}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			_ = ServeHTTP(ctx, ln, ServerConfig{
				Decoy:   config.Decoy{ID: "nvr-01", Archetype: archetype.IDIPCamera, Hostname: "nvr-01", IP: "192.168.1.129", ServerHeader: "App-webs/"},
				Service: config.Service{Name: "http", Port: 80, Label: "http"},
				Emitter: em,
			}, false)
		}()
		client := &http.Client{
			Transport: &http.Transport{DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return ln.Dial() }},
			Timeout:   3 * time.Second,
		}
		resp, err := client.Get("http://nvr-01.local/ISAPI/Security/userCheck")
		if err != nil {
			t.Fatalf("GET ISAPI failed: %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("Content-Type"), "application/xml") {
			t.Fatalf("unexpected ISAPI response: status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if resp.Header.Get("WWW-Authenticate") != `Basic realm="IPCamera"` {
			t.Fatalf("expected consistent Basic realm=IPCamera, got %q", resp.Header.Get("WWW-Authenticate"))
		}
		if !strings.Contains(string(raw), "<statusValue>401</statusValue>") {
			t.Fatalf("unexpected ISAPI body: %s", string(raw))
		}
	}
}

func TestSSHBannerAndPasswordOmission(t *testing.T) {
	const secret = "SSHSecretPass#4321"

	ln := newPipeListener()
	em := &memEmitter{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = ServeSSH(ctx, ln, ServerConfig{
			Decoy: config.Decoy{
				ID:         "ds-backup",
				Archetype:  archetype.IDSynologyNAS,
				Hostname:   "ds-backup",
				IP:         "192.168.1.137",
				SSHVersion: "SSH-2.0-OpenSSH_8.4p1",
			},
			Service: config.Service{Name: "ssh", Port: 22, Label: "ssh"},
			Emitter: em,
		})
	}()

	// Verify pure TCP connect with zero bytes sent logs TypeConnect (not TypeProbe).
	emptyConn, err := ln.Dial()
	if err != nil {
		t.Fatalf("empty dial SSH: %v", err)
	}
	_ = emptyConn.Close()
	waitEmpty := time.Now().Add(time.Second)
	for time.Now().Before(waitEmpty) && len(em.list()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := em.list(); len(got) == 0 || got[0].EventType != event.TypeConnect {
		t.Fatalf("expected pure TCP connect on SSH to emit connect, got %+v", got)
	}

	// Verify exact OpenSSH version banner on raw handshake.
	rawConn, err := ln.Dial()
	if err != nil {
		t.Fatalf("raw dial SSH: %v", err)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	bannerBuf := make([]byte, 128)
	n, err := rawConn.Read(bannerBuf)
	rawConn.Close()
	if err != nil || !strings.HasPrefix(string(bannerBuf[:n]), "SSH-2.0-OpenSSH_8.4p1") {
		t.Fatalf("unexpected SSH banner %q (err=%v)", string(bannerBuf[:n]), err)
	}

	c, err := ln.Dial()
	if err != nil {
		t.Fatalf("dial SSH: %v", err)
	}
	_, _, _, err = ssh.NewClientConn(c, "192.168.1.137:22", &ssh.ClientConfig{
		User:          "root",
		ClientVersion: "SSH-2.0-TestClient_1.0",
		Auth:          []ssh.AuthMethod{ssh.Password(secret)},
		HostKeyCallback: func(_ string, _ net.Addr, _ ssh.PublicKey) error {
			return nil
		},
		Timeout: 3 * time.Second,
	})
	_ = c.Close()
	if err == nil {
		t.Fatalf("expected SSH auth to be rejected")
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		found := false
		for _, ev := range em.list() {
			if ev.EventType == event.TypeAuthAttempt {
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	evs := em.list()
	var authEv *event.Event
	for i := range evs {
		if evs[i].EventType == event.TypeAuthAttempt {
			authEv = &evs[i]
			break
		}
	}
	if authEv == nil {
		t.Fatalf("expected SSH auth_attempt event, got %+v", evs)
	}
	if authEv.Meta["user"] != "root" {
		t.Fatalf("expected user=root, got %q", authEv.Meta["user"])
	}
	if !strings.Contains(authEv.Meta["client"], "TestClient_1.0") {
		t.Fatalf("expected client version captured, got %q", authEv.Meta["client"])
	}
	assertNoSecretLeak(t, evs, secret)
}

func TestRDPX224Handshake(t *testing.T) {
	ln := newPipeListener()
	em := &memEmitter{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = ServeRDP(ctx, ln, ServerConfig{
			Decoy: config.Decoy{
				ID:        "office-pc",
				Archetype: archetype.IDWindowsPC,
				IP:        "192.168.1.150",
			},
			Service: config.Service{Name: "rdp", Port: 3389, Label: "rdp"},
			Emitter: em,
		})
	}()

	// Build a valid TPKT + X.224 Connection Request with cookie + RDP_NEG_REQ.
	cookie := []byte("Cookie: mstshash=jdoe\r\n")
	negReq := []byte{0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	li := byte(6 + len(cookie) + len(negReq))
	total := 4 + 1 + int(li)
	pkt := make([]byte, total)
	pkt[0] = 0x03
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[4] = li
	pkt[5] = 0xE0 // X.224 CR
	binary.BigEndian.PutUint16(pkt[8:10], 0x0042)
	copy(pkt[11:], cookie)
	copy(pkt[11+len(cookie):], negReq)

	conn, err := ln.Dial()
	if err != nil {
		t.Fatalf("dial RDP: %v", err)
	}
	_, _ = conn.Write(pkt)
	resp := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(resp)
	conn.Close()
	if err != nil {
		t.Fatalf("read X.224 CC: %v", err)
	}
	if n < 19 || resp[0] != 0x03 || resp[5] != 0xD0 {
		t.Fatalf("invalid X.224 Connection Confirm response: %x", resp[:n])
	}
	// Request had NLA|SSL (0x03), so response must select NLA/Hybrid (0x02).
	if gotProto := binary.LittleEndian.Uint32(resp[15:19]); gotProto != 0x02 {
		t.Fatalf("expected selectedProtocol=0x02 (NLA/Hybrid), got 0x%x", gotProto)
	}

	wait1 := time.Now().Add(time.Second)
	for time.Now().Before(wait1) && len(em.list()) < 1 {
		time.Sleep(5 * time.Millisecond)
	}

	// Second connection with non-RDP garbage -> connect event.
	conn2, err := ln.Dial()
	if err != nil {
		t.Fatalf("dial RDP 2: %v", err)
	}
	_, _ = conn2.Write([]byte("HELLO"))
	conn2.Close()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && len(em.list()) < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	evs := em.list()
	if len(evs) != 2 {
		t.Fatalf("expected 2 RDP events, got %d", len(evs))
	}
	if evs[0].EventType != event.TypeProbe || evs[0].Meta["user"] != "jdoe" {
		t.Fatalf("expected probe with user=jdoe, got %+v", evs[0])
	}
	if evs[1].EventType != event.TypeConnect {
		t.Fatalf("expected connect on non-X.224 traffic, got %+v", evs[1])
	}
}

func TestTCPCanaryConnectOnly(t *testing.T) {
	ln := newPipeListener()
	em := &memEmitter{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = ServeTCPCanary(ctx, ln, ServerConfig{
			Decoy: config.Decoy{
				ID:        "livingroom-tv",
				Archetype: archetype.IDAndroidTV,
				IP:        "192.168.1.180",
			},
			Service: config.Service{Name: "tcp-canary", Port: 5555, Label: "adb"},
			Emitter: em,
		})
	}()

	conn, err := ln.Dial()
	if err != nil {
		t.Fatalf("dial canary: %v", err)
	}
	_, _ = conn.Write([]byte("secret-payload-should-not-log"))
	conn.Close()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && len(em.list()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	evs := em.list()
	if len(evs) != 1 || evs[0].EventType != event.TypeConnect {
		t.Fatalf("expected 1 connect event, got %+v", evs)
	}
	assertNoSecretLeak(t, evs, "secret-payload")
}

func TestTelnetRTSPAndADBCanaryResponses(t *testing.T) {
	// Telnet
	{
		ln := newPipeListener()
		em := &memEmitter{}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			_ = ServeTCPCanary(ctx, ln, ServerConfig{
				Decoy:   config.Decoy{ID: "ap-1", Hostname: "ap-bedroom", Archetype: archetype.IDHomeRouter, IP: "192.168.1.50"},
				Service: config.Service{Name: "tcp-canary", Port: 23, Label: "telnet"},
				Emitter: em,
			})
		}()
		c, _ := ln.Dial()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 128)
		n, _ := c.Read(buf)
		if !strings.Contains(string(buf[:n]), "login:") {
			t.Fatalf("expected telnet login prompt, got %q", string(buf[:n]))
		}
		_, _ = c.Write([]byte("admin\r\n"))
		time.Sleep(50 * time.Millisecond)
		c.Close()
		cancel()
		evs := em.list()
		if len(evs) != 1 || evs[0].EventType != event.TypeProbe {
			t.Fatalf("expected telnet probe event, got %+v", evs)
		}
		assertNoSecretLeak(t, evs, "admin")
	}

	// RTSP
	{
		ln := newPipeListener()
		em := &memEmitter{}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			_ = ServeTCPCanary(ctx, ln, ServerConfig{
				Decoy:   config.Decoy{ID: "cam-1", Hostname: "cam-porch", Archetype: archetype.IDIPCamera, IP: "192.168.1.51"},
				Service: config.Service{Name: "tcp-canary", Port: 554, Label: "rtsp"},
				Emitter: em,
			})
		}()
		c, _ := ln.Dial()
		_, _ = c.Write([]byte("OPTIONS rtsp://192.168.1.51/stream1 RTSP/1.0\r\nCSeq: 7\r\n\r\n"))
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		c.Close()
		resp := string(buf[:n])
		if !strings.Contains(resp, "RTSP/1.0 401 Unauthorized") || !strings.Contains(resp, "CSeq: 7") || !strings.Contains(resp, `Basic realm="IPCamera"`) {
			t.Fatalf("unexpected RTSP response: %q", resp)
		}
		time.Sleep(30 * time.Millisecond)
		cancel()
		evs := em.list()
		if len(evs) != 1 || evs[0].EventType != event.TypeProbe {
			t.Fatalf("expected rtsp probe event, got %+v", evs)
		}
	}

	// ADB CNXN -> AUTH
	{
		ln := newPipeListener()
		em := &memEmitter{}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			_ = ServeTCPCanary(ctx, ln, ServerConfig{
				Decoy:   config.Decoy{ID: "tv-1", Hostname: "livingroom-tv", Archetype: archetype.IDAndroidTV, IP: "192.168.1.52"},
				Service: config.Service{Name: "tcp-canary", Port: 5555, Label: "adb"},
				Emitter: em,
			})
		}()
		cnxn := make([]byte, 24)
		copy(cnxn[0:4], "CNXN")
		c, _ := ln.Dial()
		_, _ = c.Write(cnxn)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		c.Close()
		if n != 44 || string(buf[0:4]) != "AUTH" {
			t.Fatalf("expected 44-byte ADB AUTH packet, got len=%d magic=%q", n, string(buf[0:min(n, 4)]))
		}
		time.Sleep(30 * time.Millisecond)
		cancel()
		evs := em.list()
		if len(evs) != 1 || evs[0].EventType != event.TypeProbe {
			t.Fatalf("expected adb probe event, got %+v", evs)
		}
	}
}
