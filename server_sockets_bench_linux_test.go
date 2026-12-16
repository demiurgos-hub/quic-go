//go:build linux && !android

package quic

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Run with QUIC_GO_SOCKET_BENCH=1000,2000,3000 go test -run '^TestServerSocketLoad$' -v -timeout 30m .
// Increase the file descriptor limit above the largest connection count.
// One process and clock cover both peers. CPU and allocations include the clients.
func TestServerSocketLoad(t *testing.T) {
	loads := os.Getenv("QUIC_GO_SOCKET_BENCH")
	if loads == "" {
		t.Skip("opt-in Linux socket load benchmark")
	}
	for _, value := range strings.Split(loads, ",") {
		n, err := strconv.Atoi(value)
		require.NoError(t, err)
		require.Positive(t, n)
		for _, sockets := range []int{1, 2, 4, 8} {
			for _, writers := range []int{1, sockets} {
				name := fmt.Sprintf("clients=%d/rx=%d/tx=%d", n, sockets, writers)
				if !t.Run(name, func(t *testing.T) { measureSocketLoad(t, n, sockets, writers) }) {
					return
				}
				if sockets == 1 {
					break
				}
			}
		}
	}
}

func socketCPU() float64 {
	var r syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err != nil {
		panic(err)
	}
	return float64(r.Utime.Nano()+r.Stime.Nano()) / 1e9
}

func measureSocketLoad(t *testing.T, n, sockets, writers int) {
	const (
		hz    = 60
		warm  = hz
		ticks = 3 * hz
		size  = 256
	)
	tr, err := NewServerTransport("127.0.0.1:0", sockets)
	require.NoError(t, err)
	tr.sockets.writers = tr.sockets.all[:writers]
	serverTLS, clientTLS := socketTLS()
	ln, err := tr.Listen(serverTLS, nil)
	require.NoError(t, err)
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	clients := make([]*Conn, 0, n)
	queues := make([]chan int, 0, n)
	var stopping atomic.Bool
	stop := sync.OnceFunc(func() {
		stopping.Store(true)
		for _, q := range queues {
			close(q)
		}
		for _, c := range clients {
			c.CloseWithError(0, "")
		}
		tr.Close()
		wg.Wait()
	})
	defer stop()
	var start time.Time
	ready := make(chan struct{})
	var received, skipped, failures atomic.Int64
	// Each record has exactly one reader, and this slice is inspected after they exit.
	latencies := make([]int64, n*ticks)
	for index := range n {
		c, err := DialAddr(ctx, ln.Addr().String(), clientTLS, nil)
		require.NoError(t, err)
		clients = append(clients, c)
		server, err := ln.Accept(ctx)
		require.NoError(t, err)
		stream, err := server.OpenUniStreamSync(ctx)
		require.NoError(t, err)
		queue := make(chan int, 8)
		queues = append(queues, queue)
		wg.Go(func() {
			var buf [size]byte
			for tick := range queue {
				binary.BigEndian.PutUint64(buf[:], uint64(tick))
				if _, err := stream.Write(buf[:]); err != nil {
					if !stopping.Load() {
						failures.Add(1)
					}
					return
				}
			}
		})
		wg.Go(func() {
			r, err := c.AcceptUniStream(ctx)
			if err != nil {
				if !stopping.Load() {
					failures.Add(1)
				}
				return
			}
			<-ready
			var buf [size]byte
			for {
				if _, err := io.ReadFull(r, buf[:]); err != nil {
					if !stopping.Load() {
						failures.Add(1)
					}
					return
				}
				tick := int(binary.BigEndian.Uint64(buf[:]))
				if tick < warm {
					continue
				}
				elapsed := time.Since(start)
				if elapsed < time.Duration(warm+ticks)*time.Second/hz {
					latencies[index*ticks+tick-warm] = int64(elapsed - time.Duration(tick)*time.Second/hz)
					received.Add(1)
				}
			}
		})
	}
	var m0, m1 runtime.MemStats
	var cpu float64
	var base []ServerSocketStats
	var maxLate time.Duration
	// Publish the start time before any reader uses it, including under -race.
	start = time.Now().Add(50 * time.Millisecond)
	close(ready)
	for tick := range warm + ticks {
		due := start.Add(time.Duration(tick) * time.Second / hz)
		time.Sleep(time.Until(due))
		if tick == warm {
			skipped.Store(0)
			base = tr.ServerSocketStats()
			runtime.ReadMemStats(&m0)
			cpu = socketCPU()
		}
		for _, q := range queues {
			select {
			case q <- tick:
			default:
				skipped.Add(1)
			}
		}
		if tick >= warm {
			maxLate = max(maxLate, time.Since(due))
		}
	}
	time.Sleep(time.Until(start.Add(time.Duration(warm+ticks) * time.Second / hz)))
	cpu = socketCPU() - cpu
	runtime.ReadMemStats(&m1)
	end := tr.ServerSocketStats()
	stop()
	delivered := received.Load()
	require.Zero(t, failures.Load())
	require.Positive(t, delivered)
	slices.Sort(latencies)
	var tx, rx, bytes, assign []uint64
	for i, s := range end {
		tx = append(tx, s.SentPackets-base[i].SentPackets)
		bytes = append(bytes, s.SentBytes-base[i].SentBytes)
		rx = append(rx, s.ReceivedPackets-base[i].ReceivedPackets)
		assign = append(assign, s.AssignedConnections)
		if i >= writers {
			require.Zero(t, s.AssignedConnections)
		} else {
			require.Positive(t, s.AssignedConnections)
		}
	}
	const seconds = float64(ticks) / hz
	t.Logf("clients=%d rx=%d tx=%d offered=%d delivered=%d payload_Bps=%.0f lag=%d skipped=%d p99_ms=%.3f max_dispatch_ms=%.3f cores=%.2f allocs_per_record=%.3f assignments=%v rx_packets=%v tx_packets=%v tx_bytes=%v",
		n, sockets, writers, n*hz, delivered*hz/ticks, float64(delivered*size)/seconds, int64(n*ticks)-delivered, skipped.Load(), float64(latencies[len(latencies)-1-int(delivered/100)])/1e6, float64(maxLate)/1e6, cpu/seconds, float64(m1.Mallocs-m0.Mallocs)/float64(delivered), assign, rx, tx, bytes)
}
