package proto

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/underlotus/rabbitpot/internal/event"
)

const (
	tpktVersion    = 0x03
	x224CodeCR     = 0xE0
	x224CodeCC     = 0xD0
	rdpNegReqType  = 0x01
	rdpNegRespType = 0x02
)

type X224Request struct {
	Valid      bool
	SrcRef     uint16
	CookieUser string
	HasNegReq  bool
	NegProto   uint32
}

func ParseX224ConnectionRequest(pkt []byte) X224Request {
	// Minimum TPKT (4) + X.224 CR fixed header (7) = 11 bytes.
	if len(pkt) < 11 {
		return X224Request{}
	}
	if pkt[0] != tpktVersion || pkt[1] != 0x00 {
		return X224Request{}
	}
	tpktLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if tpktLen < 11 || tpktLen > len(pkt) {
		return X224Request{}
	}
	li := int(pkt[4])
	if li < 6 || 5+li > tpktLen {
		return X224Request{}
	}
	if pkt[5]&0xF0 != x224CodeCR {
		return X224Request{}
	}

	req := X224Request{
		Valid:  true,
		SrcRef: binary.BigEndian.Uint16(pkt[8:10]),
	}

	varData := pkt[11:tpktLen]
	// Extract optional "Cookie: mstshash=<user>\r\n".
	if idx := bytes.Index(varData, []byte("mstshash=")); idx >= 0 {
		rest := varData[idx+len("mstshash="):]
		if end := bytes.Index(rest, []byte("\r\n")); end > 0 {
			req.CookieUser = event.SanitizeString(strings.TrimSpace(string(rest[:end])), 64)
		}
	}
	// Look for trailing 8-byte RDP_NEG_REQ structure: type=0x01, flags, length=0x0008, requestedProtocols.
	if len(varData) >= 8 {
		tail := varData[len(varData)-8:]
		if tail[0] == rdpNegReqType && binary.LittleEndian.Uint16(tail[2:4]) == 8 {
			req.HasNegReq = true
			req.NegProto = binary.LittleEndian.Uint32(tail[4:8])
		}
	}
	return req
}

func BuildX224ConnectionConfirm(req X224Request) []byte {
	var payload []byte
	if req.HasNegReq {
		payload = make([]byte, 8)
		payload[0] = rdpNegRespType
		payload[1] = 0x00
		binary.LittleEndian.PutUint16(payload[2:4], 8)
		// Match modern Windows negotiation: prefer NLA/Hybrid (0x02), then SSL (0x01), else Standard RDP (0x00).
		var selected uint32
		switch {
		case req.NegProto&0x02 != 0:
			selected = 0x02
		case req.NegProto&0x01 != 0:
			selected = 0x01
		}
		binary.LittleEndian.PutUint32(payload[4:8], selected)
	}

	li := byte(6 + len(payload))
	totalLen := 4 + 1 + int(li)
	resp := make([]byte, totalLen)
	resp[0] = tpktVersion
	resp[1] = 0x00
	binary.BigEndian.PutUint16(resp[2:4], uint16(totalLen))
	resp[4] = li
	resp[5] = x224CodeCC
	binary.BigEndian.PutUint16(resp[6:8], req.SrcRef)
	binary.BigEndian.PutUint16(resp[8:10], 0x1234)
	resp[10] = 0x00
	copy(resp[11:], payload)
	return resp
}

func ServeRDP(ctx context.Context, ln net.Listener, cfg ServerConfig) error {
	serviceLabel := cfg.Service.Label
	if serviceLabel == "" {
		serviceLabel = "rdp"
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

			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			srcIP := remoteIP(c.RemoteAddr().String())
			buf := make([]byte, 1024)
			n, _ := c.Read(buf)

			req := ParseX224ConnectionRequest(buf[:n])
			if req.Valid {
				_, _ = c.Write(BuildX224ConnectionConfirm(req))
				meta := map[string]string{
					"protocol": "rdp-x224",
				}
				if req.CookieUser != "" {
					meta["user"] = req.CookieUser
				}
				_ = emitEvent(cfg, serviceLabel, srcIP, event.TypeProbe, meta)
				return
			}
			_ = emitEvent(cfg, serviceLabel, srcIP, event.TypeConnect, map[string]string{
				"protocol": "rdp",
			})
		}(conn)
	}
}
