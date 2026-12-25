package proto

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/event"
)

func StartDecoy(ctx context.Context, d config.Decoy, listenHost string, emitter event.Emitter) error {
	if len(d.Services) == 0 {
		return fmt.Errorf("decoy %q has no configured services", d.ID)
	}
	if listenHost == "" {
		listenHost = "0.0.0.0"
	}

	type boundSvc struct {
		svc config.Service
		ln  net.Listener
	}
	bound := make([]boundSvc, 0, len(d.Services))
	for _, svc := range d.Services {
		addr := net.JoinHostPort(listenHost, strconv.Itoa(svc.Port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, b := range bound {
				_ = b.ln.Close()
			}
			return fmt.Errorf("listen %s (%s): %w", addr, svc.Name, err)
		}
		bound = append(bound, boundSvc{svc: svc, ln: ln})
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, len(bound))

	for _, b := range bound {
		wg.Add(1)
		go func(svc config.Service, ln net.Listener) {
			defer wg.Done()
			scfg := ServerConfig{
				Decoy:   d,
				Service: svc,
				Emitter: emitter,
			}
			var err error
			switch svc.Name {
			case "http":
				err = ServeHTTP(runCtx, ln, scfg, false)
			case "https":
				err = ServeHTTP(runCtx, ln, scfg, true)
			case "ssh":
				err = ServeSSH(runCtx, ln, scfg)
			case "rdp":
				err = ServeRDP(runCtx, ln, scfg)
			case "tcp-canary":
				err = ServeTCPCanary(runCtx, ln, scfg)
			default:
				_ = ln.Close()
				err = fmt.Errorf("unsupported service type %q", svc.Name)
			}
			if err != nil {
				errCh <- err
				cancel()
			}
		}(b.svc, b.ln)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}
