//go:build linux && !android

package quic

import (
	"errors"
	"net"
	"syscall"

	"github.com/demiurgos-hub/quic-go/internal/udp"

	"golang.org/x/net/ipv4"
)

// x/net uses sendmmsg on Linux. Its Message and address marshaller
// support both IP families, including IPv4 peers on dual-stack sockets.
type socketBatch struct {
	socket   *serverSocket
	send     func([]ipv4.Message, int) (int, error)
	msgs     [maxSocketBatch]ipv4.Message
	buffers  [maxSocketBatch][1][]byte
	controls [maxSocketBatch][128]byte
}

func (s *serverSocket) enableBatch(conn *net.UDPConn) {
	s.writer.writeBatch = newSocketBatch(s, ipv4.NewPacketConn(conn).WriteBatch).write
}

func newSocketBatch(s *serverSocket, send func([]ipv4.Message, int) (int, error)) *socketBatch {
	b := &socketBatch{socket: s, send: send}
	for i := range b.msgs {
		b.msgs[i].Buffers = b.buffers[i][:]
	}
	return b
}

// write returns only the accepted prefix. Unsent paths stay pinned until
// completion, even if a new path is validated while sendmmsg is running.
func (b *socketBatch) write(entries []socketWrite) int {
	s := b.socket
	caps := s.Capabilities()
	msgs := b.msgs[:0]
	for i := range entries {
		e := &entries[i]
		sc, ok := e.q.conn.(*sconn)
		if !ok || sc.Conn != s || len(e.buf.Data) == 0 {
			break
		}
		if e.path == nil {
			e.path = sc.remoteAddrInfo.Load()
		}
		remote, ok := e.path.addr.(*net.UDPAddr)
		// x/net silently truncates invalid ports. Leave validation to net.
		if !ok || remote == nil || uint(remote.Port) > 65535 || (len(remote.IP) != net.IPv4len && len(remote.IP) != net.IPv6len) {
			break
		}
		m := &b.msgs[i]
		m.Addr = remote
		m.Buffers[0] = e.buf.Data
		oob := append(b.controls[i][:0], e.path.oob...)
		m.OOB = udp.AppendPacketControl(oob, remote, e.gsoSize, e.ecn, caps)
		msgs = b.msgs[:i+1]
	}
	var n int
	if len(msgs) > 1 {
		// On EAGAIN the isolated sendmsg retry uses the normal Go poller
		// and write deadline. Never spin in the shared writer.
		var err error
		n, err = b.send(msgs, syscall.MSG_DONTWAIT)
		// x/net can return the raw -1 on syscall failure.
		n = max(n, 0)
		s.batches[n].Add(1)
		if err != nil {
			s.writeErrors.Add(1)
			if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EPERM) {
				s.writer.writeBatch = nil
			}
		}
		if n > 0 && n < len(msgs) {
			s.partial.Add(1)
		}
	}
	var packets, bytes uint64
	for i := range msgs {
		if i < n {
			e := &entries[i]
			e.q.conn.(*sconn).wroteFirstPacket = true
			packets += segmentCount(len(e.buf.Data), e.gsoSize)
			bytes += uint64(len(e.buf.Data))
		}
		msgs[i].Addr = nil
		msgs[i].Buffers[0] = nil
	}
	if n > 0 {
		s.txPackets.Add(packets)
		s.txBytes.Add(bytes)
	}
	return n
}
