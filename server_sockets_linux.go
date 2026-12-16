//go:build linux && !android

package quic

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func newSharedServerTransport(addr string, count int) (*Transport, error) {
	return bindServerSockets(addr, count, listenSharedUDP)
}

func listenSharedUDP(index int, addr string) (net.PacketConn, error) {
	if index > 0 {
		lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
			return enableReusePort(raw)
		}}
		return lc.ListenPacket(context.Background(), "udp", addr)
	}

	// A reusable first bind could silently join an unrelated transport, even
	// for port zero. Keep the exclusive bind open while enabling the group.
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	raw, err := pc.(*net.UDPConn).SyscallConn()
	if err == nil {
		err = enableReusePort(raw)
	}
	if err != nil {
		pc.Close()
		return nil, err
	}
	return pc, nil
}

func enableReusePort(raw syscall.RawConn) error {
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	}); err != nil {
		return err
	}
	return sockErr
}
