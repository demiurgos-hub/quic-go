package quic

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func configureServerSockets(lc *net.ListenConfig, n int) int {
	lc.Control = func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}); err != nil {
			return err
		}
		return sockErr
	}
	return n
}
