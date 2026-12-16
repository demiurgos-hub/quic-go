// Package rebind provides a single-client loopback relay for UDP migration tests.
package rebind

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Relay switches the external port of a single loopback client.
type Relay struct {
	front  *net.UDPConn
	back   [2]*net.UDPConn
	active atomic.Uint32
	client atomic.Pointer[net.UDPAddr]
	wg     sync.WaitGroup
}

// New probes an idle, two-socket IPv4 server and retains a source port for
// each reader. counts returns its cumulative per-socket receive counts.
func New(t *testing.T, server net.Addr, counts func() [2]uint64) *Relay {
	t.Helper()
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	front, err := net.ListenUDP("udp4", local)
	if err != nil {
		t.Fatal(err)
	}
	r := &Relay{front: front}
	t.Cleanup(func() {
		front.Close()
		for _, c := range r.back {
			if c != nil {
				c.Close()
			}
		}
		r.wg.Wait()
	})
	for range 64 {
		c, err := net.DialUDP("udp4", local, server.(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		before := counts()
		if _, err = c.Write([]byte{0}); err != nil {
			c.Close()
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for counts() == before && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		after := counts()
		if after == before {
			c.Close()
			t.Fatal("probe timed out")
		}
		i := 0
		if after[1] > before[1] {
			i = 1
		}
		if r.back[i] != nil {
			c.Close()
			continue
		}
		r.back[i] = c
		if r.back[0] != nil && r.back[1] != nil {
			break
		}
	}
	if r.back[0] == nil || r.back[1] == nil {
		t.Fatal("could not reach both UDP readers")
	}
	r.wg.Go(func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := r.front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.client.Store(from)
			if _, err = r.back[r.active.Load()].Write(buf[:n]); err != nil {
				return
			}
		}
	})
	for i, c := range r.back {
		r.wg.Go(func() {
			buf := make([]byte, 65536)
			for {
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				if client := r.client.Load(); client != nil && int(r.active.Load()) == i {
					if _, err = r.front.WriteToUDP(buf[:n], client); err != nil {
						return
					}
				}
			}
		})
	}
	return r
}

// Addr returns the stable address for the client to dial.
func (r *Relay) Addr() net.Addr { return r.front.LocalAddr() }

// Switch changes the external port and drops all replies on the old port.
func (r *Relay) Switch() net.Addr {
	r.active.Store(1)
	return r.back[1].LocalAddr()
}
