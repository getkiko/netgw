package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
)

// No handover on Windows (handover.go): the sockets do not pass.

func (s *Server) handOver(c net.Conn, _ *bufio.Reader, _ string) {
	fmt.Fprintln(c, "no a handover takes macOS")
}

// Takeover is the endpoints a new gateway took over (none on Windows).
type Takeover struct {
	Endpoints
	FromPID     int
	FromVersion string
}

func (t *Takeover) Serving() error { return nil }

func (t *Takeover) Abandon() {}

func (t *Takeover) OldRuns() bool { return false }

// TakeOver: none on Windows.
func (g *Gateway) TakeOver(context.Context, func() error) (*Takeover, error) {
	return nil, errors.New("a handover takes macOS")
}
