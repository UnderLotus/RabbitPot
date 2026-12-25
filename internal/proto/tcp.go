package proto

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/underlotus/rabbitpot/internal/event"
)

func ServeTCPCanary(ctx context.Context, ln net.Listener, cfg ServerConfig) error {
	serviceLabel := cfg.Service.Label
	if serviceLabel == "" {
		serviceLabel = "tcp-canary"
	}

	sem := make(chan struct{}, 128)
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

			srcIP := remoteIP(c.RemoteAddr().String())
			evType, meta := handleCanaryProtocol(c, cfg, serviceLabel)
			_ = emitEvent(cfg, serviceLabel, srcIP, evType, meta)
		}(conn)
	}
}

func handleCanaryProtocol(c net.Conn, cfg ServerConfig, serviceLabel string) (event.Type, map[string]string) {
	label := strings.ToLower(serviceLabel)
	port := cfg.Service.Port

	switch {
	case label == "telnet" || port == 23:
		return handleTelnetCanary(c, cfg.Decoy.Hostname, serviceLabel)
	case label == "rtsp" || port == 554:
		return handleRTSPCanary(c, serviceLabel)
	case label == "adb" || port == 5555:
		return handleADBCanary(c, serviceLabel)
	default:
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var buf [128]byte
		n, _ := c.Read(buf[:])
		meta := map[string]string{"canary": serviceLabel}
		if n > 0 {
			meta["bytes_peeked"] = strconv.Itoa(n)
		}
		return event.TypeConnect, meta
	}
}

func handleTelnetCanary(c net.Conn, hostname, serviceLabel string) (event.Type, map[string]string) {
	// IAC WILL ECHO, IAC WILL SUPPRESS-GO-AHEAD, IAC DO TERMINAL-TYPE
	negotiation := []byte{0xff, 0xfb, 0x01, 0xff, 0xfb, 0x03, 0xff, 0xfd, 0x18}
	_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = c.Write(negotiation)
	if hostname == "" {
		hostname = "router"
	}
	_, _ = c.Write([]byte("\r\n" + hostname + " login: "))

	_ = c.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
	var buf [128]byte
	n, _ := c.Read(buf[:])
	meta := map[string]string{"canary": serviceLabel}
	if n > 0 {
		meta["bytes_peeked"] = strconv.Itoa(n)
		// Only escalate to probe if client sent non-IAC data bytes.
		for _, b := range buf[:n] {
			if b != 0xff && b != 0xfb && b != 0xfc && b != 0xfd && b != 0xfe && b != 0x18 && b != 0x01 && b != 0x03 {
				meta["protocol"] = "telnet"
				return event.TypeProbe, meta
			}
		}
	}
	return event.TypeConnect, meta
}

func handleRTSPCanary(c net.Conn, serviceLabel string) (event.Type, map[string]string) {
	_ = c.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	var buf [256]byte
	n, _ := c.Read(buf[:])
	meta := map[string]string{"canary": serviceLabel}
	if n > 0 {
		meta["bytes_peeked"] = strconv.Itoa(n)
		req := string(buf[:n])
		if strings.Contains(req, "RTSP/") {
			cseq := extractRTSPCSeq(req)
			resp := "RTSP/1.0 401 Unauthorized\r\nCSeq: " + cseq + "\r\nWWW-Authenticate: Basic realm=\"IPCamera\"\r\nServer: App-webs\r\n\r\n"
			_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = c.Write([]byte(resp))
			meta["protocol"] = "rtsp"
			return event.TypeProbe, meta
		}
	}
	return event.TypeConnect, meta
}

func extractRTSPCSeq(req string) string {
	for _, line := range strings.Split(req, "\n") {
		line = strings.TrimSpace(line)
		if len(line) > 5 && strings.EqualFold(line[:5], "cseq:") {
			val := strings.TrimSpace(line[5:])
			var digits strings.Builder
			for _, r := range val {
				if r >= '0' && r <= '9' {
					digits.WriteRune(r)
				} else {
					break
				}
			}
			if digits.Len() > 0 {
				return digits.String()
			}
		}
	}
	return "1"
}

func handleADBCanary(c net.Conn, serviceLabel string) (event.Type, map[string]string) {
	_ = c.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	var buf [64]byte
	n, _ := c.Read(buf[:])
	meta := map[string]string{"canary": serviceLabel}
	if n > 0 {
		meta["bytes_peeked"] = strconv.Itoa(n)
		if n >= 24 && string(buf[:4]) == "CNXN" {
			pkt := buildADBAuthPacket()
			_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = c.Write(pkt)
			meta["protocol"] = "adb"
			return event.TypeProbe, meta
		}
	}
	return event.TypeConnect, meta
}

func buildADBAuthPacket() []byte {
	const cmdAUTH = 0x48545541 // "AUTH" little-endian
	const authToken = 1
	token := make([]byte, 20)
	_, _ = rand.Read(token)

	var sum uint32
	for _, b := range token {
		sum += uint32(b)
	}

	pkt := make([]byte, 24+len(token))
	binary.LittleEndian.PutUint32(pkt[0:4], cmdAUTH)
	binary.LittleEndian.PutUint32(pkt[4:8], authToken)
	binary.LittleEndian.PutUint32(pkt[8:12], 0)
	binary.LittleEndian.PutUint32(pkt[12:16], uint32(len(token)))
	binary.LittleEndian.PutUint32(pkt[16:20], sum)
	binary.LittleEndian.PutUint32(pkt[20:24], cmdAUTH^0xffffffff)
	copy(pkt[24:], token)
	return pkt
}
