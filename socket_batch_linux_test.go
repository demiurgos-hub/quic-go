//go:build linux && !android

package quic

import (
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/demiurgos-hub/quic-go/internal/protocol"
	"github.com/demiurgos-hub/quic-go/internal/udp"
	"github.com/demiurgos-hub/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/net/ipv4"
)

func batchReceiver(t *testing.T, network, addr string) udp.Conn {
	t.Helper()
	pc, err := net.ListenPacket(network, addr)
	require.NoError(t, err)
	t.Cleanup(func() { pc.Close() })
	c, err := udp.Wrap(pc)
	require.NoError(t, err)
	require.NoError(t, c.SetReadDeadline(time.Now().Add(3*time.Second)))
	return c
}

func TestSocketBatchDualStack(t *testing.T) {
	tr, err := NewServerTransport(":0", 1)
	require.NoError(t, err)
	defer tr.Close()
	socket := tr.sockets.all[0]
	w := socket.writer
	require.NotNil(t, w.writeBatch)
	v4 := batchReceiver(t, "udp4", "127.0.0.1:0")
	v6 := batchReceiver(t, "udp6", "[::1]:0")
	source4 := netip.MustParseAddr("127.0.0.2")
	source6 := netip.IPv6Loopback()
	peer4 := newSendConn(socket, v4.LocalAddr(), udp.PacketInfo{Addr: source4}, utils.DefaultLogger)
	peer6 := newSendConn(socket, v6.LocalAddr(), udp.PacketInfo{Addr: source6}, utils.DefaultLogger)
	fail := func(err error) { t.Error(err) }
	a, b := w.newQueue(peer4, fail), w.newQueue(peer6, fail)
	e4, e6 := protocol.ECNUnsupported, protocol.ECNUnsupported
	if socket.Capabilities().ECN {
		e4, e6 = protocol.ECT1, protocol.ECT0
	}
	var gso uint16
	if socket.Capabilities().GSO {
		gso = 3
	}
	a.Send(getPacketWithContents([]byte("abcd")), gso, e4)
	b.Send(getPacketWithContents([]byte("six")), 0, e6)
	a.Send(getPacketWithContents([]byte("four")), 0, e6)
	b.Send(getPacketWithContents([]byte("ipv6")), gso, e4)
	go w.run()
	defer w.stop()
	a.Close()
	b.Close()
	check := func(c udp.Conn, source netip.Addr, data string, ecn protocol.ECN) {
		t.Helper()
		p, err := c.ReadPacket()
		require.NoError(t, err)
		defer p.Buffer.Release()
		require.Equal(t, source, p.RemoteAddr.(*net.UDPAddr).AddrPort().Addr().Unmap())
		require.Equal(t, data, string(p.Data))
		if ecn != protocol.ECNUnsupported {
			require.Equal(t, ecn, p.ECN)
		}
	}
	split := func(c udp.Conn, source netip.Addr, data string) {
		if gso == 0 {
			check(c, source, data, e4)
			return
		}
		check(c, source, data[:3], e4)
		check(c, source, data[3:], e4)
	}
	split(v4, source4, "abcd")
	check(v4, source4, "four", e6)
	check(v6, source6, "six", e6)
	split(v6, source6, "ipv6")
	stats := tr.ServerSocketStats()[0]
	require.Equal(t, uint64(2), stats.BatchWrites[2])
	require.Zero(t, stats.SingleWrites)
	require.Zero(t, stats.WriteErrors)
	require.Equal(t, uint64(15), stats.SentBytes)
	require.Equal(t, 2+2*segmentCount(4, gso), stats.SentPackets)
	require.True(t, peer4.wroteFirstPacket && peer6.wroteFirstPacket)
}

func TestSocketBatchPartialReal(t *testing.T) {
	tr, err := NewServerTransport("127.0.0.1:0", 1)
	require.NoError(t, err)
	defer tr.Close()
	s := tr.sockets.all[0]
	w := s.writer
	dst := batchReceiver(t, "udp4", "127.0.0.1:0")
	var failures []error
	queue := func(addr net.Addr) *socketQueue {
		return w.newQueue(newSendConn(s, addr, udp.PacketInfo{}, utils.DefaultLogger), func(err error) { failures = append(failures, err) })
	}
	// A port-zero destination stops Linux at the second message.
	a, b, c := queue(dst.LocalAddr()), queue(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}), queue(dst.LocalAddr())
	for _, q := range []*socketQueue{a, b, c} {
		q.Send(getPacketWithContents([]byte("ok")), 0, protocol.ECNUnsupported)
	}
	b.Send(getPacketWithContents([]byte("discard")), 0, protocol.ECNUnsupported)
	c.Send(getPacketWithContents([]byte("end")), 0, protocol.ECNUnsupported)
	go w.run()
	defer w.stop()
	a.Close()
	b.Close()
	c.Close()
	require.Len(t, failures, 1)
	require.ErrorIs(t, failures[0], syscall.EINVAL)
	for _, expected := range []string{"ok", "ok", "end"} {
		p, err := dst.ReadPacket()
		require.NoError(t, err)
		require.Equal(t, expected, string(p.Data))
		p.Buffer.Release()
	}
	stats := tr.ServerSocketStats()[0]
	require.Equal(t, uint64(1), stats.PartialBatches)
	require.Equal(t, uint64(1), stats.BatchWrites[1])
	require.Equal(t, uint64(3), stats.SentPackets)
	require.Equal(t, uint64(1), stats.WriteErrors)
}

func TestSocketBatchFallback(t *testing.T) {
	for _, failure := range []syscall.Errno{syscall.EINTR, syscall.EAGAIN, syscall.ENOSYS, syscall.EOPNOTSUPP, syscall.EPERM, syscall.EIO} {
		t.Run(failure.Error(), func(t *testing.T) {
			raw := NewMockRawConn(gomock.NewController(t))
			raw.EXPECT().LocalAddr().AnyTimes()
			raw.EXPECT().Capabilities().Return(udp.Capabilities{GSO: true, ECN: true}).AnyTimes()
			w := newSocketWriter()
			s := &serverSocket{Conn: raw, writer: w}
			var qs []*socketQueue
			var peers []*sconn
			for i := range 3 {
				p := newSendConn(s, testPeer(8000+i), udp.PacketInfo{}, utils.DefaultLogger)
				peers = append(peers, p)
				q := w.newQueue(p, func(err error) { t.Error(err) })
				qs = append(qs, q)
				size := uint16(0)
				if i == 0 {
					size = 2
				}
				q.Send(getPacketWithContents([]byte{byte(i), 1, 2}), size, protocol.ECT1)
			}
			calls := 0
			b := newSocketBatch(s, func(ms []ipv4.Message, flags int) (int, error) {
				calls++
				if flags != syscall.MSG_DONTWAIT {
					t.Error("batch should not block")
				}
				if calls == 1 {
					peers[0].ChangeRemoteAddr(testPeer(8888), udp.PacketInfo{})
					return -1, os.NewSyscallError("sendmmsg", failure)
				}
				if len(ms) != 2 || ms[0].Buffers[0][0] != 1 || ms[1].Buffers[0][0] != 2 {
					t.Error("wrong suffix")
				}
				return 2, nil
			})
			w.writeBatch = b.write
			first := []byte{0, 1, 2}
			gomock.InOrder(
				raw.EXPECT().WritePacket(first, testPeer(8000), gomock.Any(), uint16(2), protocol.ECT1).Return(0, errNotPermitted),
				raw.EXPECT().WritePacket(first, testPeer(8000), gomock.Any(), uint16(2), protocol.ECT1).Return(0, errGSO),
				raw.EXPECT().WritePacket(first[:2], testPeer(8000), gomock.Any(), uint16(0), protocol.ECT1).Return(2, nil),
				raw.EXPECT().WritePacket(first[2:], testPeer(8000), gomock.Any(), uint16(0), protocol.ECT1).Return(1, nil),
			)
			disabled := failure == syscall.ENOSYS || failure == syscall.EOPNOTSUPP || failure == syscall.EPERM
			if disabled {
				for i := 1; i < 3; i++ {
					raw.EXPECT().WritePacket([]byte{byte(i), 1, 2}, testPeer(8000+i), gomock.Any(), uint16(0), protocol.ECT1).Return(3, nil)
				}
			}
			go w.run()
			defer w.stop()
			for _, q := range qs {
				q.Close()
			}
			require.False(t, peers[0].capabilities().GSO)
			require.True(t, peers[1].capabilities().GSO)
			require.Equal(t, disabled, w.writeBatch == nil)
			require.Equal(t, uint64(4), s.txPackets.Load())
			require.Equal(t, uint64(9), s.txBytes.Load())
			require.Equal(t, uint64(1), s.batches[0].Load())
			for i := range 3 {
				require.Nil(t, b.msgs[i].Buffers[0])
				require.Nil(t, b.msgs[i].Addr)
			}
		})
	}
}

func TestSocketBatchStallAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newSocketWriter()
		expired := make(chan struct{})
		reset := false
		w.setWriteDeadline = func(d time.Time) error {
			if d.IsZero() {
				reset = true
			} else {
				close(expired)
			}
			return nil
		}
		var batches [][]byte
		w.writeBatch = func(entries []socketWrite) int {
			var batch []byte
			for _, e := range entries {
				batch = append(batch, e.buf.Data[0])
			}
			batches = append(batches, batch)
			if len(batches) == 1 {
				<-expired
				return 0
			}
			return len(entries)
		}
		var singles []byte
		makeQueue := func() *socketQueue {
			return w.newQueue(socketTestConn{write: func(b []byte, _ uint16, _ protocol.ECN) error {
				if !reset {
					t.Error("deadline still set on retry")
				}
				singles = append(singles, b[0])
				return nil
			}}, func(err error) { t.Error(err) })
		}
		a, b, c := makeQueue(), makeQueue(), makeQueue()
		send := func(q *socketQueue, v byte) { q.Send(getPacketWithContents([]byte{v}), 0, protocol.ECNNon) }
		send(a, 0)
		send(b, 1)
		go w.run()
		defer w.stop()
		synctest.Wait()
		send(c, 2)
		for i := range sendQueueCapacity {
			send(b, byte(i+3))
		}
		require.True(t, b.WouldBlock())
		go b.Close()
		synctest.Wait()
		select {
		case <-b.done:
			t.Fatal("closed while in flight")
		default:
		}
		<-b.Available()
		b.Close()
		a.Close()
		c.Close()
		require.Equal(t, [][]byte{{0, 1}, {2, 3}}, batches)
		require.Equal(t, []byte{0, 1, 4, 5, 6, 7, 8, 9, 10}, singles)
	})
}

func TestSocketBatchErrorIsolation(t *testing.T) {
	w := newSocketWriter()
	bufs := make([]*udp.PacketBuffer, 9)
	for i := range bufs {
		bufs[i] = getPacketWithContents([]byte{byte(i)})
	}
	var sent []byte
	var failures []error
	w.writeBatch = func(es []socketWrite) int {
		if len(sent) != 0 {
			return 0
		}
		if len(es) != 4 {
			t.Errorf("wrong batch length %d", len(es))
		}
		sent = append(sent, es[0].buf.Data[0])
		return 1
	}
	var qs []*socketQueue
	for i := range 4 {
		q := w.newQueue(socketTestConn{write: func(b []byte, _ uint16, _ protocol.ECN) error {
			switch b[0] {
			case 1:
				return syscall.EINVAL
			case 2:
				return syscall.EMSGSIZE
			}
			sent = append(sent, b[0])
			return nil
		}}, func(err error) { failures = append(failures, err) })
		qs = append(qs, q)
		q.Send(bufs[i], 0, protocol.ECNNon)
		q.Send(bufs[i+4], 0, protocol.ECNNon)
	}
	go w.run()
	defer w.stop()
	for _, q := range qs {
		q.Close()
	}
	qs[1].Send(bufs[8], 0, protocol.ECNNon)
	require.Equal(t, []error{syscall.EINVAL}, failures)
	require.Equal(t, []byte{0, 3, 4, 6, 7}, sent)
	for _, b := range bufs {
		require.PanicsWithValue(t, "negative packetBuffer refCount", b.Decrement)
	}
}

func TestSocketBatchRotation(t *testing.T) {
	w := newSocketWriter()
	const peers = maxSocketBatch + 3
	var order []int
	w.writeBatch = func(es []socketWrite) int {
		seen := make(map[*socketQueue]bool)
		for _, e := range es {
			if seen[e.q] {
				t.Error("duplicate peer in batch")
			}
			seen[e.q] = true
			order = append(order, int(e.buf.Data[0]))
		}
		return len(es)
	}
	var qs []*socketQueue
	for i := range peers {
		q := w.newQueue(socketTestConn{write: func(b []byte, _ uint16, _ protocol.ECN) error {
			order = append(order, int(b[0]))
			return nil
		}}, func(err error) { t.Error(err) })
		for j := range 3 {
			q.Send(getPacketWithContents([]byte{byte(i + j*peers)}), 0, protocol.ECNNon)
		}
		qs = append(qs, q)
	}
	go w.run()
	defer w.stop()
	for _, q := range qs {
		q.Close()
	}
	require.Len(t, order, peers*3)
	for i, n := range order {
		require.Equal(t, i, n)
	}
}
