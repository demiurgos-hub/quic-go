package quic

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/demiurgos-hub/quic-go/internal/protocol"
	"github.com/demiurgos-hub/quic-go/internal/udp"
)

// NewServerTransport binds socketCount UDP sockets to addr and returns one transport.
// On Linux the first socket claims the port before enabling SO_REUSEPORT for
// the remaining sockets. A second NewServerTransport cannot join a live group.
// Other programs running as the same user can still explicitly join the group
// by enabling SO_REUSEPORT before binding.
// Other systems warn and use one socket when asked for more than one.
// Port zero selects a single ephemeral port for the whole group. If setup fails,
// all sockets are released. Do not replace Conn or close individual sockets.
// Accepted connections share one queued packet writer per assigned socket.
// On Linux it sends packets from multiple ready connections in one syscall
// when possible. A lone packet is sent immediately.
// Call Transport.Close even if Listen or ListenEarly fails.
func NewServerTransport(addr string, socketCount int) (*Transport, error) {
	if socketCount < 1 {
		return nil, errors.New("quic: socket count must be positive")
	}
	if socketCount > 1 {
		return newSharedServerTransport(addr, socketCount)
	}
	return newSingleSocketTransport(addr)
}

func newSingleSocketTransport(addr string) (*Transport, error) {
	return bindServerSockets(addr, 1, func(_ int, addr string) (net.PacketConn, error) {
		return net.ListenPacket("udp", addr)
	})
}

func bindServerSockets(addr string, count int, bind func(int, string) (net.PacketConn, error)) (*Transport, error) {
	g := &serverSockets{}
	t := &Transport{sockets: g}
	for i := range count {
		pc, err := bind(i, addr)
		if err != nil {
			g.stop(err)
			return nil, fmt.Errorf("quic: bind socket %d of %d: %w", i+1, count, err)
		}
		c, err := udp.Wrap(pc)
		if err != nil {
			pc.Close()
			g.stop(err)
			return nil, fmt.Errorf("quic: configure socket %d of %d: %w", i+1, count, err)
		}
		w := newSocketWriter()
		socket := &serverSocket{Conn: c, writer: w}
		if native, ok := pc.(*net.UDPConn); ok {
			w.setWriteDeadline = native.SetWriteDeadline
			socket.enableBatch(native)
		}
		g.all = append(g.all, socket)
		if i == 0 {
			t.Conn = pc
			addr = pc.LocalAddr().String()
		} else if pc.LocalAddr().String() != addr {
			err := fmt.Errorf("quic: socket %d bound to %s, expected %s", i+1, pc.LocalAddr(), addr)
			g.stop(err)
			return nil, err
		}
	}
	g.writers = g.all
	return t, nil
}

type serverSockets struct {
	all, writers    []*serverSocket
	next            int
	once            sync.Once
	cause, closeErr error
}

// Only the server admission loop assigns writers. The connection keeps its
// writer when a validated path changes the peer address.
func (g *serverSockets) assign() udp.Conn {
	c := g.writers[g.next]
	g.next = (g.next + 1) % len(g.writers)
	c.assigned.Add(1)
	return c
}

func (g *serverSockets) stop(cause error) {
	g.once.Do(func() {
		g.cause = cause
		for _, c := range g.all {
			if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				g.closeErr = errors.Join(g.closeErr, err)
			}
		}
	})
}

func (t *Transport) serveSockets() {
	var readers, writers sync.WaitGroup
	for _, c := range t.sockets.writers {
		writers.Go(c.writer.run)
	}
	for _, c := range t.sockets.all {
		readers.Go(func() { t.listen(c) })
	}
	// A fatal read closes every descriptor. Join the other readers before
	// destroying the shared connection table and closing its tracer.
	readers.Wait()
	t.close(t.sockets.cause)
	// Socket close unblocks writes. Keep serving the queues until the
	// connections have drained them, including on a fatal read.
	for _, c := range t.sockets.writers {
		c.writer.stop()
	}
	writers.Wait()
}

// ServerSocketStats holds cumulative per-socket UDP payload and assignment counts.
// SentPackets counts segments of a successful segmented write individually.
type ServerSocketStats struct {
	AssignedConnections            uint64
	ReceivedPackets, ReceivedBytes uint64
	SentPackets, SentBytes         uint64

	// SingleWrites includes direct writes, probes and individual retries.
	SingleWrites uint64
	// WriteErrors includes recoverable errors from both write paths.
	WriteErrors uint64
	// PartialBatches counts calls accepting a nonempty prefix only.
	PartialBatches uint64
	// BatchWrites counts sendmmsg attempts indexed by number of accepted
	// messages (zero on failure). A GSO message occupies one entry.
	BatchWrites [maxSocketBatch + 1]uint64
}

// ServerSocketStats returns one snapshot per socket in bind order for a
// NewServerTransport. For a caller-provided connection it returns nil.
func (t *Transport) ServerSocketStats() []ServerSocketStats {
	if t.sockets == nil {
		return nil
	}
	stats := make([]ServerSocketStats, len(t.sockets.all))
	for i, c := range t.sockets.all {
		stats[i] = ServerSocketStats{
			AssignedConnections: c.assigned.Load(),
			ReceivedPackets:     c.rxPackets.Load(),
			ReceivedBytes:       c.rxBytes.Load(),
			SentPackets:         c.txPackets.Load(),
			SentBytes:           c.txBytes.Load(),
			SingleWrites:        c.singles.Load(),
			WriteErrors:         c.writeErrors.Load(),
			PartialBatches:      c.partial.Load(),
		}
		for n := range c.batches {
			stats[i].BatchWrites[n] = c.batches[n].Load()
		}
	}
	return stats
}

type serverSocket struct {
	udp.Conn
	writer                                           *socketWriter
	assigned, rxPackets, rxBytes, txPackets, txBytes atomic.Uint64
	singles, writeErrors, partial                    atomic.Uint64
	batches                                          [maxSocketBatch + 1]atomic.Uint64
}

func (s *serverSocket) ReadPacket() (udp.Packet, error) {
	p, err := s.Conn.ReadPacket()
	if err == nil {
		s.rxPackets.Add(1)
		s.rxBytes.Add(uint64(len(p.Data)))
	}
	return p, err
}

func (s *serverSocket) WritePacket(b []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	n, err := s.Conn.WritePacket(b, addr, oob, gsoSize, ecn)
	s.singles.Add(1)
	if err == nil {
		s.txPackets.Add(segmentCount(n, gsoSize))
		s.txBytes.Add(uint64(n))
	} else {
		s.writeErrors.Add(1)
	}
	return n, err
}

func segmentCount(n int, size uint16) uint64 {
	if size == 0 {
		return 1
	}
	return uint64((n + int(size) - 1) / int(size))
}
