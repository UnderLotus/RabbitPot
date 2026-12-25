//go:build !linux

package arpwatch

import (
	"context"
	"fmt"

	"github.com/underlotus/rabbitpot/internal/event"
)

func Listen(_ context.Context, _ string, _ *Detector, _ event.Emitter) error {
	return fmt.Errorf("arpwatch requires Linux (AF_PACKET)")
}
