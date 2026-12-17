package quic

import (
	"bytes"
	"testing"
	"time"

	"github.com/demiurgos-hub/quic-go/internal/ackhandler"
	"github.com/demiurgos-hub/quic-go/internal/monotime"
	"github.com/demiurgos-hub/quic-go/internal/protocol"
	"github.com/demiurgos-hub/quic-go/internal/udp"
	"github.com/demiurgos-hub/quic-go/internal/utils"
	"github.com/demiurgos-hub/quic-go/internal/wire"
	"github.com/demiurgos-hub/quic-go/qlog"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Wrap the handler installed by the packer. Check the last point at which the
// frame is still ours, then let the real recycler return it to the pool.
type observedDatagram struct {
	t           *testing.T
	handler     ackhandler.FrameHandler
	frame       *wire.DatagramFrame
	want        []byte
	disposition string
}

func (d *observedDatagram) retire(f wire.Frame, disposition string) {
	d.t.Helper()
	require.Empty(d.t, d.disposition, "duplicate disposition: %s", disposition)
	require.Same(d.t, d.frame, f)
	require.Equal(d.t, d.want, d.frame.Data, "payload changed before %s", disposition)
	d.disposition = disposition
}

func (d *observedDatagram) OnAcked(f wire.Frame) {
	d.retire(f, "acked")
	d.handler.OnAcked(f)
}
func (d *observedDatagram) OnLost(f wire.Frame) {
	d.retire(f, "lost")
	d.handler.OnLost(f)
}

func TestPooledDatagramsThroughPacketHistory(t *testing.T) {
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
	sender := ackhandler.NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	tp.packer.pnManager = sender
	tp.packer.SetMaxDatagramFrameSize(64)
	tp.framer.EXPECT().HasData().Return(false).AnyTimes()
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).AnyTimes()
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(ctrl), nil).AnyTimes()

	var packets [7]protocol.PacketNumber
	var observers [7][2]*observedDatagram
	start := monotime.Now()
	for i := range packets {
		now := start.Add(time.Duration(i) * time.Millisecond)
		for j := range observers[i] {
			data := []byte{byte(i), byte(j), 42}
			f := copySendDatagram(data)
			observers[i][j] = &observedDatagram{t: t, frame: f, want: bytes.Clone(data)}
			require.NoError(t, tp.datagramQueue.Add(f))
			clear(data)
			if i == 0 && j == 0 {
				// Drop an oversized frame between the two accepted datagrams.
				require.NoError(t, tp.datagramQueue.Add(copySendDatagram(make([]byte, 80))))
			}
		}
		buf := udp.GetPacketBuffer()
		p, err := tp.packer.AppendPacket(buf, 1200, now, protocol.Version1)
		require.NoError(t, err)
		require.Nil(t, tp.datagramQueue.Peek())
		require.Len(t, p.Frames, 2)
		for j, d := range observers[i] {
			frame := &p.Frames[j]
			require.Same(t, d.frame, frame.Frame)
			require.IsType(t, datagramRecycler{}, frame.Handler)
			require.Contains(t, string(buf.Data), string(d.want))
			d.handler = frame.Handler
			frame.Handler = d
		}
		packets[i] = p.PacketNumber
		sender.SentPacket(now, p.PacketNumber, protocol.InvalidPacketNumber, p.StreamFrames, p.Frames, protocol.Encryption1RTT, protocol.ECNNon, p.Length, false, false)
		buf.Release()
	}
	require.Len(t, tp.Recorder.Events(qlog.DatagramDropped{}), 1)
	for _, pair := range observers {
		for _, d := range pair {
			require.Empty(t, d.disposition)
			require.Equal(t, d.want, d.frame.Data)
		}
	}

	// Packet threshold loss retires 1..3. Packets 4 and 5 stay outstanding.
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{
		{Smallest: packets[6], Largest: packets[6]},
		{Smallest: packets[0], Largest: packets[0]},
	}}
	_, err := sender.ReceivedAck(ack, protocol.Encryption1RTT, start.Add(time.Second))
	require.NoError(t, err)
	for i, want := range []string{"acked", "lost", "lost", "lost", "", "", "acked"} {
		for _, d := range observers[i] {
			require.Equal(t, want, d.disposition)
		}
	}
	// Keep fresh leases alive over the late ACK. No assumption that sync.Pool
	// actually returns any particular frame, especially under -race.
	var fresh []*wire.DatagramFrame
	for i := range 10 {
		f := copySendDatagram([]byte{0xff, byte(i)})
		fresh = append(fresh, f)
		for _, pair := range observers[4:6] {
			for _, d := range pair {
				require.NotSame(t, d.frame, f)
			}
		}
	}
	// The production packet number generator can deliberately skip numbers.
	// Only acknowledge packets actually emitted by the packer.
	ack = &wire.AckFrame{}
	for i := len(packets) - 1; i >= 0; i-- {
		pn := packets[i]
		if n := len(ack.AckRanges); n > 0 && ack.AckRanges[n-1].Smallest == pn+1 {
			ack.AckRanges[n-1].Smallest = pn
		} else {
			ack.AckRanges = append(ack.AckRanges, wire.AckRange{Smallest: pn, Largest: pn})
		}
	}
	for i := range 2 {
		_, err := sender.ReceivedAck(ack, protocol.Encryption1RTT, start.Add(time.Second+time.Duration(i+1)*time.Millisecond))
		require.NoError(t, err)
	}
	for i, want := range []string{"acked", "lost", "lost", "lost", "acked", "acked", "acked"} {
		for _, d := range observers[i] {
			require.Equal(t, want, d.disposition)
		}
	}
	for i, f := range fresh {
		require.Equal(t, []byte{0xff, byte(i)}, f.Data)
		releaseSendDatagram(f)
	}
}
