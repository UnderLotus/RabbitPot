//go:build linux

package arpwatch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/underlotus/rabbitpot/internal/event"
)

func Listen(ctx context.Context, ifaceName string, det *Detector, emitter event.Emitter) error {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("lookup interface %q: %w", ifaceName, err)
	}

	// ETH_P_ARP = 0x0806 in network byte order (big endian).
	const proto = 0x0608
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, proto)
	if err != nil {
		return fmt.Errorf("open AF_PACKET socket (requires CAP_NET_RAW): %w", err)
	}
	defer syscall.Close(fd)

	sa := &syscall.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  iface.Index,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		return fmt.Errorf("bind AF_PACKET to %q: %w", ifaceName, err)
	}

	tv := syscall.Timeval{Sec: 1, Usec: 0}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	buf := make([]byte, 2048)
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("recv ARP frame: %w", err)
		}
		msg, ok := ParseARPFrame(buf[:n])
		if !ok {
			continue
		}
		if ev, hit := det.Check(msg, time.Now().UTC()); hit && emitter != nil {
			_ = emitter.Emit(ev)
		}
	}
}
