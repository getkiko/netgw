//go:build !darwin && !windows

package gateway

import (
	"errors"
	"net"
)

// samePeerUser: the handover is macOS's only (LOCAL_PEERCRED).
func samePeerUser(*net.UnixConn) error {
	return errors.New("a handover takes macOS")
}
