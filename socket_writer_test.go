package quic

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/demiurgos-hub/quic-go/internal/protocol"
	"github.com/demiurgos-hub/quic-go/internal/udp"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type socketTestConn struct {
	sendConn
	write func([]byte, uint16, protocol.ECN) error
}

func (c socketTestConn) Write(b []byte, size uint16, ecn protocol.ECN) error {
	return c.write(b, size, ecn)
}

func TestSocketWriterSelection(t *testing.T) {
	w := newSocketWriter()
	socket := &serverSocket{writer: w}
	c := &Conn{perspective: protocol.PerspectiveServer, conn: &sconn{Conn: socket}}
	q := c.newSender()
	require.Same(t, w, q.(*socketQueue).writer)
	require.NotImplements(t, (*sender)(nil), q)
	q.Close()
	c.perspective = protocol.PerspectiveClient
	require.IsType(t, (*sendQueue)(nil), c.newSender())
	c.perspective = protocol.PerspectiveServer
	c.conn = &sconn{Conn: NewMockRawConn(gomock.NewController(t))}
	require.IsType(t, (*sendQueue)(nil), c.newSender())
}

func TestSocketWriterFairness(t *testing.T) {
	w := newSocketWriter()
	var order []byte
	makeQueue := func() *socketQueue {
		return w.newQueue(socketTestConn{write: func(b []byte, size uint16, ecn protocol.ECN) error {
			if size != uint16(b[0]) || ecn != protocol.ECT1 {
				t.Error("wrong GSO size or ECN")
			}
			order = append(order, b[0])
			return nil
		}}, func(err error) { t.Error(err) })
	}
	a, b := makeQueue(), makeQueue()
	for i := byte(1); i <= 4; i++ {
		a.Send(getPacketWithContents([]byte{i}), uint16(i), protocol.ECT1)
	}
	for i := byte(5); i <= 6; i++ {
		b.Send(getPacketWithContents([]byte{i}), uint16(i), protocol.ECT1)
	}
	go w.run()
	defer w.stop()
	a.Close()
	b.Close()
	require.Equal(t, []byte{1, 5, 2, 6, 3, 4}, order)
}

func TestSocketWriterBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, other := newSocketWriter(), newSocketWriter()
		go w.run()
		go other.run()
		defer w.stop()
		defer other.stop()
		block := make(chan struct{})
		var order []byte
		fail := func(err error) { t.Error(err) }
		slow := w.newQueue(socketTestConn{write: func(b []byte, _ uint16, _ protocol.ECN) error {
			<-block
			order = append(order, b[0])
			return nil
		}}, fail)
		fast := socketTestConn{write: func(b []byte, _ uint16, _ protocol.ECN) error { return nil }}
		peer := w.newQueue(fast, fail)
		independent := other.newQueue(fast, fail)
		send := func(q *socketQueue, n int) {
			require.False(t, q.WouldBlock())
			q.Send(getPacketWithContents([]byte{byte(n)}), 0, protocol.ECNNon)
		}
		send(slow, 0)
		synctest.Wait()
		for i := range sendQueueCapacity {
			send(slow, i+1)
		}
		require.True(t, slow.WouldBlock())
		require.Empty(t, slow.Available())
		extra := udp.GetPacketBuffer()
		require.Panics(t, func() { slow.Send(extra, 0, protocol.ECNNon) })
		extra.Release()
		send(peer, 1)
		send(independent, 2)
		independent.Close()
		block <- struct{}{}
		<-slow.Available()
		peer.Close()
		send(slow, sendQueueCapacity+1)
		require.True(t, slow.WouldBlock())
		require.Empty(t, slow.Available())
		block <- struct{}{}
		synctest.Wait()
		// Refill before consuming the old notification.
		send(slow, sendQueueCapacity+2)
		require.Empty(t, slow.Available())
		go slow.Close()
		synctest.Wait()
		select {
		case <-slow.done:
			t.Fatal("closed with a write in flight")
		default:
		}
		close(block)
		slow.Close()
		require.Len(t, order, sendQueueCapacity+3)
		for i, v := range order {
			require.Equal(t, byte(i), v)
		}
	})
}

func TestSocketWriterErrorAndProbe(t *testing.T) {
	w := newSocketWriter()
	ctrl := gomock.NewController(t)
	failed := NewMockSendConn(ctrl)
	good := NewMockSendConn(ctrl)
	failure := errors.New("write failed")
	failed.EXPECT().Write([]byte("bad"), uint16(0), protocol.ECNNon).Return(failure)
	good.EXPECT().Write([]byte("good"), uint16(0), protocol.ECNNon)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	info := udp.PacketInfo{Addr: netip.IPv6Loopback()}
	good.EXPECT().WriteTo([]byte("probe"), addr, info)
	var got []error
	a := w.newQueue(failed, func(err error) { got = append(got, err) })
	b := w.newQueue(good, func(err error) { t.Error(err) })
	var buffers []*udp.PacketBuffer
	for _, s := range []string{"bad", "discard", "good", "probe", "late", "closed"} {
		buffers = append(buffers, getPacketWithContents([]byte(s)))
	}
	a.Send(buffers[0], 0, protocol.ECNNon)
	a.Send(buffers[1], 0, protocol.ECNNon)
	b.Send(buffers[2], 0, protocol.ECNNon)
	b.SendProbe(buffers[3], addr, info)
	go w.run()
	defer w.stop()
	a.Close()
	a.Send(buffers[4], 0, protocol.ECNNon)
	b.Close()
	b.Send(buffers[5], 0, protocol.ECNNon)
	require.Equal(t, []error{failure}, got)
	// All buffers were acquired before the first release. No pool reuse.
	for _, buf := range buffers {
		require.PanicsWithValue(t, "negative packetBuffer refCount", buf.Decrement)
	}
}

func TestSocketWriterConcurrent(t *testing.T) {
	t.Run("single", func(t *testing.T) { testSocketWriterConcurrent(t, false) })
	t.Run("batch", func(t *testing.T) { testSocketWriterConcurrent(t, true) })
}

func testSocketWriterConcurrent(t *testing.T, batch bool) {
	w := newSocketWriter()
	if batch {
		w.writeBatch = func(entries []socketWrite) int {
			for i := range entries {
				if err := entries[i].write(); err != nil {
					t.Error(err)
				}
			}
			return len(entries)
		}
	}
	go w.run()
	defer w.stop()
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for range 32 {
		wg.Go(func() {
			var next uint32
			q := w.newQueue(socketTestConn{write: func(b []byte, _ uint16, _ protocol.ECN) error {
				if binary.BigEndian.Uint32(b) != next {
					t.Errorf("out of order at %d", next)
				}
				next++
				return nil
			}}, func(err error) { t.Error(err) })
			for i := range 1024 {
				if q.WouldBlock() {
					select {
					case <-q.Available():
					case <-ctx.Done():
						t.Error("lost wakeup")
						return
					}
				}
				buf := udp.GetPacketBuffer()
				buf.Data = binary.BigEndian.AppendUint32(buf.Data, uint32(i))
				q.Send(buf, 0, protocol.ECNNon)
			}
			q.Close()
			if next != 1024 {
				t.Errorf("got %d packets", next)
			}
		})
	}
	wg.Wait()
}

func TestSocketWriterStalledWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newSocketWriter()
		expired := make(chan struct{})
		var deadlines []time.Time
		w.setWriteDeadline = func(d time.Time) error {
			deadlines = append(deadlines, d)
			if !d.IsZero() {
				close(expired)
			}
			return nil
		}
		var cause error
		stalled := w.newQueue(socketTestConn{write: func([]byte, uint16, protocol.ECN) error {
			<-expired
			return os.ErrDeadlineExceeded
		}}, func(err error) { cause = err })
		var sent bool
		peer := w.newQueue(socketTestConn{write: func([]byte, uint16, protocol.ECN) error {
			sent = len(deadlines) == 2 && deadlines[1].IsZero()
			return nil
		}}, func(err error) { t.Error(err) })
		go w.run()
		defer w.stop()
		stalled.Send(udp.GetPacketBuffer(), 0, protocol.ECNNon)
		synctest.Wait()
		peer.Send(udp.GetPacketBuffer(), 0, protocol.ECNNon)
		peer.Close()
		stalled.Close()
		require.ErrorIs(t, cause, os.ErrDeadlineExceeded)
		require.True(t, sent)
	})
}

func TestSocketWriterMTU(t *testing.T) {
	if !udp.IsSendMsgSizeErr(syscall.EMSGSIZE) {
		t.Skip("platform has a different send size error")
	}
	w := newSocketWriter()
	c := NewMockSendConn(gomock.NewController(t))
	gomock.InOrder(
		c.EXPECT().Write([]byte("large"), uint16(0), protocol.ECT0).Return(syscall.EMSGSIZE),
		c.EXPECT().Write([]byte("ok"), uint16(0), protocol.ECT0),
	)
	q := w.newQueue(c, func(err error) { t.Error(err) })
	q.Send(getPacketWithContents([]byte("large")), 0, protocol.ECT0)
	q.Send(getPacketWithContents([]byte("ok")), 0, protocol.ECT0)
	go w.run()
	defer w.stop()
	q.Close()
}

func TestSocketWriterNonSegmentedGSOError(t *testing.T) {
	if !platformSupportsGSO {
		t.Skip("requires Linux GSO errors")
	}
	raw := NewMockRawConn(gomock.NewController(t))
	raw.EXPECT().LocalAddr()
	raw.EXPECT().WritePacket([]byte("pkt"), gomock.Any(), gomock.Any(), uint16(0), protocol.ECNNon).Return(0, errGSO)
	c := newSendConn(raw, testPeer(9000), udp.PacketInfo{}, nil)
	require.ErrorIs(t, c.Write([]byte("pkt"), 0, protocol.ECNNon), errGSO)
}
