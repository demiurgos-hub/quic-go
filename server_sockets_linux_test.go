//go:build linux && !android

package quic

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/demiurgos-hub/quic-go/testutils/rebind"
	"github.com/stretchr/testify/require"
)

func requirePortInUse(t *testing.T, addr string, count int) {
	t.Helper()
	other, err := NewServerTransport(addr, count)
	if other != nil {
		other.Close()
	}
	require.ErrorIs(t, err, syscall.EADDRINUSE)
	require.Nil(t, other)
}

func TestServerSocketsExclusivePort(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "", "::1"} {
		t.Run(net.JoinHostPort(host, "0"), func(t *testing.T) {
			owner, err := NewServerTransport(net.JoinHostPort(host, "0"), 2)
			if host == "::1" && (errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)) {
				t.Skipf("IPv6 loopback unavailable: %v", err)
			}
			require.NoError(t, err)
			defer owner.Close()
			addr := owner.Conn.LocalAddr().String()
			for _, count := range []int{1, 2, 4} {
				requirePortInUse(t, addr, count)
			}
			require.NoError(t, owner.Close())
			next, err := NewServerTransport(addr, 2)
			require.NoError(t, err)
			require.NoError(t, next.Close())
		})
	}
}

func TestServerSocketsRollback(t *testing.T) {
	failure := errors.New("third bind")
	var addr string
	tr, err := bindServerSockets("127.0.0.1:0", 4, func(i int, a string) (net.PacketConn, error) {
		if i == 2 {
			addr = a
			return nil, failure
		}
		return listenSharedUDP(i, a)
	})
	require.Nil(t, tr)
	require.ErrorIs(t, err, failure)
	pc, err := net.ListenPacket("udp", addr)
	require.NoError(t, err)
	pc.Close()
}

func TestServerSocketsLinuxRebind(t *testing.T) {
	tr, err := NewServerTransport("127.0.0.1:0", 2)
	require.NoError(t, err)
	defer tr.Close()
	serverTLS, clientTLS := socketTLS()
	ln, err := tr.Listen(serverTLS, nil)
	require.NoError(t, err)
	defer ln.Close()
	relay := rebind.New(t, ln.Addr(), func() [2]uint64 {
		stats := tr.ServerSocketStats()
		return [2]uint64{stats[0].ReceivedPackets, stats[1].ReceivedPackets}
	})
	start := tr.ServerSocketStats()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, err := DialAddr(ctx, relay.Addr().String(), clientTLS, nil)
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")
	s, err := client.OpenStreamSync(ctx)
	require.NoError(t, err)
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	_, err = s.Write([]byte("a"))
	require.NoError(t, err)
	peer, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	peer.SetDeadline(deadline)
	buf := make([]byte, 1)
	_, err = io.ReadFull(peer, buf)
	require.NoError(t, err)
	require.Equal(t, []byte("a"), buf)
	before := tr.ServerSocketStats()
	require.Greater(t, before[0].ReceivedPackets, start[0].ReceivedPackets)
	require.Equal(t, start[1].ReceivedPackets, before[1].ReceivedPackets)
	requirePortInUse(t, ln.Addr().String(), 2)
	newAddr := relay.Switch()
	for range 5 {
		_, err = s.Write([]byte("b"))
		require.NoError(t, err)
		_, err = io.ReadFull(peer, buf)
		require.NoError(t, err)
		time.Sleep(10 * time.Millisecond)
	}
	require.Equal(t, newAddr.String(), server.RemoteAddr().String())
	require.NoError(t, ln.Close())
	_, err = peer.Write([]byte("c"))
	require.NoError(t, err)
	_, err = io.ReadFull(s, buf)
	require.NoError(t, err)
	require.Equal(t, []byte("c"), buf)
	after := tr.ServerSocketStats()
	require.Greater(t, after[1].ReceivedPackets, before[1].ReceivedPackets)
	require.Greater(t, after[0].SentPackets, before[0].SentPackets)
	require.Zero(t, after[1].SentPackets)
	require.EqualValues(t, 1, after[0].AssignedConnections)
	require.Zero(t, after[1].AssignedConnections)
}

func TestServerSocketsRoundRobin(t *testing.T) {
	tr, err := NewServerTransport("127.0.0.1:0", 2)
	require.NoError(t, err)
	defer tr.Close()
	serverTLS, clientTLS := socketTLS()
	ln, err := tr.Listen(serverTLS, nil)
	require.NoError(t, err)
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for i := range 4 {
		c, err := DialAddr(ctx, ln.Addr().String(), clientTLS, nil)
		require.NoError(t, err)
		defer c.CloseWithError(0, "")
		peer, err := ln.Accept(ctx)
		require.NoError(t, err)
		defer peer.CloseWithError(0, "")
		require.Same(t, tr.sockets.all[i%2], peer.conn.(*sconn).Conn)
	}
	for _, stats := range tr.ServerSocketStats() {
		require.EqualValues(t, 2, stats.AssignedConnections)
		require.Positive(t, stats.SentBytes)
	}
}
