package proto

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/underlotus/rabbitpot/internal/event"
)

func ServeSSH(ctx context.Context, ln net.Listener, cfg ServerConfig) error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return err
	}

	banner := cfg.Decoy.SSHVersion
	if banner == "" {
		banner = "SSH-2.0-OpenSSH_8.9p1"
	}
	serviceLabel := cfg.Service.Label
	if serviceLabel == "" {
		serviceLabel = "ssh"
	}

	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.Close()

			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			srcIP := remoteIP(c.RemoteAddr().String())
			var authSeen atomic.Bool
			tc := &trackingConn{Conn: c}

			sshCfg := &ssh.ServerConfig{
				ServerVersion: banner,
				MaxAuthTries:  6,
				// Password bytes are deliberately ignored and never stored or emitted.
				PasswordCallback: func(meta ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
					authSeen.Store(true)
					_ = emitEvent(cfg, serviceLabel, srcIP, event.TypeAuthAttempt, map[string]string{
						"auth_kind": "password",
						"user":      event.SanitizeString(meta.User(), 64),
						"client":    event.SanitizeString(string(meta.ClientVersion()), 80),
					})
					return nil, errors.New("permission denied")
				},
				PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					authSeen.Store(true)
					m := map[string]string{
						"auth_kind": "publickey",
						"user":      event.SanitizeString(meta.User(), 64),
						"client":    event.SanitizeString(string(meta.ClientVersion()), 80),
					}
					if key != nil {
						m["key_type"] = event.SanitizeString(key.Type(), 40)
					}
					_ = emitEvent(cfg, serviceLabel, srcIP, event.TypeAuthAttempt, m)
					return nil, errors.New("permission denied")
				},
				KeyboardInteractiveCallback: func(meta ssh.ConnMetadata, _ ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
					authSeen.Store(true)
					_ = emitEvent(cfg, serviceLabel, srcIP, event.TypeAuthAttempt, map[string]string{
						"auth_kind": "keyboard-interactive",
						"user":      event.SanitizeString(meta.User(), 64),
						"client":    event.SanitizeString(string(meta.ClientVersion()), 80),
					})
					return nil, errors.New("permission denied")
				},
			}
			sshCfg.AddHostKey(signer)

			sconn, chans, reqs, err := ssh.NewServerConn(tc, sshCfg)
			if err != nil {
				if !authSeen.Load() {
					evType := event.TypeConnect
					if tc.received.Load() {
						evType = event.TypeProbe
					}
					_ = emitEvent(cfg, serviceLabel, srcIP, evType, map[string]string{
						"protocol": "ssh",
					})
				}
				return
			}
			defer sconn.Close()
			go ssh.DiscardRequests(reqs)
			for ch := range chans {
				_ = ch.Reject(ssh.Prohibited, "disabled")
			}
		}(conn)
	}
}

type trackingConn struct {
	net.Conn
	received atomic.Bool
}

func (t *trackingConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.received.Store(true)
	}
	return n, err
}
