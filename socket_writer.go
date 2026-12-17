package quic

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/demiurgos-hub/quic-go/internal/protocol"
	"github.com/demiurgos-hub/quic-go/internal/udp"
)

// One consumer per server socket. mu covers the ready list and all its
// connections' rings, but is never held while writing a packet.
type socketWriter struct {
	writeBatch func([]socketWrite) int // nil for single writes only
	mu         sync.Mutex
	ready      *sync.Cond
	head, tail *socketQueue
	stopped    bool

	// Only native, transport-owned sockets have a deadline hook.
	setWriteDeadline  func(time.Time) error
	timer             *time.Timer
	writing, armed    bool
	sequence, checked uint64
	interrupted       chan struct{}
}

type socketQueue struct {
	writer    *socketWriter
	conn      sendConn
	onError   func(error)
	available chan struct{}
	done      chan struct{}

	// scheduled means either on the ready list or in Write, never both.
	next               *socketQueue
	scheduled, closing bool
	ring               [sendQueueCapacity]queueEntry
	head, count        int
	full               atomic.Bool // WouldBlock is polled on the connection hot path.
}

func newSocketWriter() *socketWriter {
	w := &socketWriter{}
	w.ready = sync.NewCond(&w.mu)
	return w
}

func (w *socketWriter) newQueue(conn sendConn, onError func(error)) *socketQueue {
	return &socketQueue{writer: w, conn: conn, onError: onError, available: make(chan struct{}, 1), done: make(chan struct{})}
}

func (w *socketWriter) push(q *socketQueue) {
	if w.tail == nil {
		w.head = q
	} else {
		w.tail.next = q
	}
	w.tail = q
}

func (q *socketQueue) WouldBlock() bool           { return q.full.Load() }
func (q *socketQueue) Available() <-chan struct{} { return q.available }

func (q *socketQueue) Send(p *udp.PacketBuffer, gsoSize uint16, ecn protocol.ECN) {
	w := q.writer
	w.mu.Lock()
	if q.closing || w.stopped {
		w.mu.Unlock()
		p.Release()
		return
	}
	if q.count == len(q.ring) {
		w.mu.Unlock()
		panic("sendQueue.Send would have blocked")
	}
	q.ring[(q.head+q.count)%len(q.ring)] = queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn}
	q.count++
	if q.count == len(q.ring) {
		select {
		case <-q.available:
		default:
		}
		q.full.Store(true)
	}
	if !q.scheduled {
		q.scheduled = true
		w.push(q)
		if w.head == q {
			w.ready.Signal()
		}
	}
	w.mu.Unlock()
}

// Probes use their own address and packet info, independently of the active path.
func (q *socketQueue) SendProbe(p *udp.PacketBuffer, addr net.Addr, info udp.PacketInfo) {
	q.conn.WriteTo(p.Data, addr, info)
	p.Release()
}

func (q *socketQueue) Close() {
	w := q.writer
	w.mu.Lock()
	if !q.closing {
		q.closing = true
		if !q.scheduled {
			close(q.done)
		}
	}
	w.mu.Unlock()
	<-q.done
}

func (q *socketQueue) pop() queueEntry {
	e := q.ring[q.head]
	q.ring[q.head] = queueEntry{}
	q.head = (q.head + 1) % len(q.ring)
	if q.count == len(q.ring) {
		q.full.Store(false)
		q.available <- struct{}{}
	}
	q.count--
	return e
}

// A blocked UDP descriptor serializes all its writers, even with separate
// goroutines. Interrupt a stuck write without resetting a timer per packet
// or imposing a permanent deadline on probes and other socket users.
const socketStallInterval = 100 * time.Millisecond

func (w *socketWriter) checkWrite() {
	w.mu.Lock()
	if !w.writing || w.stopped {
		w.armed = false
		w.mu.Unlock()
		return
	}
	if w.checked != w.sequence {
		w.checked = w.sequence
		w.timer.Reset(socketStallInterval)
		w.mu.Unlock()
		return
	}
	done := make(chan struct{})
	w.interrupted = done
	w.armed = false
	w.mu.Unlock()
	w.setWriteDeadline(time.Now())
	close(done)
}

const maxSocketBatch = 16

type socketWrite struct {
	q *socketQueue
	queueEntry
	path *remoteAddrInfo // fixed when preparing a native batch, including retries
}

func (e *socketWrite) write() error {
	if e.path != nil {
		return e.q.conn.(*sconn).write(e.buf.Data, e.path, e.gsoSize, e.ecn)
	}
	return e.q.conn.Write(e.buf.Data, e.gsoSize, e.ecn)
}

func (w *socketWriter) take() socketWrite {
	q := w.head
	w.head = q.next
	if w.head == nil {
		w.tail = nil
	}
	q.next = nil
	return socketWrite{q: q, queueEntry: q.pop()}
}

func (w *socketWriter) run() {
	var batch [maxSocketBatch]socketWrite
	var pending []socketWrite
	var retry bool
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		for len(pending) == 0 && w.head == nil {
			if w.stopped {
				return
			}
			w.ready.Wait()
		}
		if len(pending) == 0 {
			batch[0] = w.take()
			pending = batch[:1]
			// Only drain peers already ready. No waiting to fill a batch.
			if w.writeBatch != nil {
				for w.head != nil && len(pending) < len(batch) {
					pending = append(pending, w.take())
				}
			}
		}
		w.writing = true
		w.sequence++
		if !w.armed && w.setWriteDeadline != nil {
			w.armed = true
			w.checked = w.sequence
			if w.timer == nil {
				w.timer = time.AfterFunc(socketStallInterval, w.checkWrite)
			} else {
				w.timer.Reset(socketStallInterval)
			}
		}
		w.mu.Unlock()

		n := 1
		var err error
		if !retry && len(pending) > 1 && w.writeBatch != nil {
			n = w.writeBatch(pending)
			// Linux can hide the error after a successful prefix. Isolate
			// the next entry with sendmsg, after clearing any stall deadline.
			retry = n < len(pending)
		} else {
			retry = false
			err = pending[0].write()
		}
		for i := range n {
			pending[i].buf.Release()
		}
		// Only a single write can fail a connection. PMTU probes may
		// legitimately exceed the path limit.
		failed := err != nil && !udp.IsSendMsgSizeErr(err)
		if failed {
			pending[0].q.onError(err)
		}

		w.mu.Lock()
		w.writing = false
		if done := w.interrupted; done != nil {
			w.interrupted = nil
			w.mu.Unlock()
			<-done
			w.setWriteDeadline(time.Time{})
			w.mu.Lock()
		}
		for i := range n {
			pending[i].q.finish(failed)
			pending[i] = socketWrite{}
		}
		pending = pending[n:]
	}
}

// Rotate under the same lock as Send. A peer stays scheduled while its
// entry is in an unsent suffix, so it cannot be selected a second time.
func (q *socketQueue) finish(failed bool) {
	if failed {
		q.closing = true
		for q.count > 0 {
			q.pop().buf.Release()
		}
	}
	if q.count > 0 {
		q.writer.push(q)
	} else {
		q.scheduled = false
		if q.closing {
			close(q.done)
		}
	}
}

func (w *socketWriter) stop() {
	w.mu.Lock()
	w.stopped = true
	if w.timer != nil {
		w.timer.Stop()
	}
	w.ready.Signal()
	w.mu.Unlock()
}
