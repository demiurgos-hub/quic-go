package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/demiurgos-hub/quic-go/internal/testdata"
	"github.com/demiurgos-hub/quic-go/qlog"
	"github.com/demiurgos-hub/quic-go/qlogwriter"
	"github.com/demiurgos-hub/quic-go/testutils/events"
	"github.com/demiurgos-hub/quic-go/testutils/simnet"
	"github.com/stretchr/testify/require"
)

func socketTLS() (*tls.Config, *tls.Config) {
	server := testdata.GetTLSConfig()
	server.NextProtos = []string{"socket-test"}
	now := time.Now()
	return server, &tls.Config{ServerName: "localhost", RootCAs: testdata.GetRootCA(), NextProtos: server.NextProtos, Time: func() time.Time { return now }}
}

func TestServerSocketsFallback(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux supports multiple UDP sockets")
	}
	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	for _, count := range []int{1, 4} {
		tr, err := NewServerTransport("127.0.0.1:0", count)
		require.NoError(t, err)
		require.Len(t, tr.ServerSocketStats(), 1)
		require.NoError(t, tr.Close())
		if count == 1 {
			require.NotContains(t, logs.String(), "multi-socket")
		} else {
			require.Contains(t, logs.String(), "requested 4 UDP sockets, multi-socket servers require Linux, using 1 socket")
		}
	}
}

func TestServerSocketsLifecycle(t *testing.T) {
	for _, n := range []int{-1, 0} {
		tr, err := NewServerTransport("127.0.0.1:0", n)
		require.Error(t, err)
		require.Nil(t, tr)
	}
	for _, mode := range []string{"unused", "listen-failure", "relisten", "fatal-read"} {
		t.Run(mode, func(t *testing.T) {
			tr, err := NewServerTransport("127.0.0.1:0", 4)
			require.NoError(t, err)
			defer tr.Close()
			count := 4
			if runtime.GOOS != "linux" {
				count = 1
			}
			require.Len(t, tr.ServerSocketStats(), count)
			addr := tr.Conn.LocalAddr().String()
			switch mode {
			case "listen-failure":
				_, err = tr.Listen(nil, nil)
				require.Error(t, err)
			case "relisten":
				ln, err := tr.ListenEarly(&tls.Config{}, nil)
				require.NoError(t, err)
				require.NoError(t, ln.Close())
				ln2, err := tr.Listen(&tls.Config{}, nil)
				require.NoError(t, err)
				require.Equal(t, addr, ln2.Addr().String())
				require.NoError(t, ln2.Close())
			case "fatal-read":
				ln, err := tr.Listen(&tls.Config{}, nil)
				require.NoError(t, err)
				require.NoError(t, tr.sockets.all[count-1].Close())
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				_, err = ln.Accept(ctx)
				require.ErrorIs(t, err, ErrTransportClosed)
			}
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					if err := tr.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			pc, err := net.ListenPacket("udp", addr)
			require.NoError(t, err)
			pc.Close()
		})
	}
}

// The router steers one live connection between independent readers.
// NAT rewrites the first client port, active migration opens a new client socket.
type socketRouter struct {
	server       *net.UDPAddr
	clients      simnet.PerfectRouter
	readers      []simnet.PacketReceiver
	rebound      atomic.Bool
	duplicate    atomic.Bool
	lastOriginal atomic.Pointer[simnet.Packet]
}

func (r *socketRouter) AddNode(addr net.Addr, p simnet.PacketReceiver) {
	if addr.String() == r.server.String() {
		r.readers = append(r.readers, p)
		return
	}
	r.clients.AddNode(addr, p)
}

func testPeer(port int) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: port} }

func (r *socketRouter) SendPacket(p simnet.Packet) error {
	rebound := r.rebound.Load()
	if p.To.String() == r.server.String() {
		i := 0
		if rebound {
			p.From = testPeer(9002)
		}
		if p.From.(*net.UDPAddr).Port == 9002 {
			i = 1
		} else {
			r.lastOriginal.Store(&p)
		}
		r.readers[i].RecvPacket(p)
		if r.duplicate.CompareAndSwap(false, true) {
			r.readers[1-i].RecvPacket(p)
		}
		return nil
	}
	if rebound {
		if p.To.(*net.UDPAddr).Port != 9002 {
			return nil
		}
		p.To = testPeer(9001)
	}
	return r.clients.SendPacket(p)
}

func TestServerSocketsMigration(t *testing.T) {
	for _, mode := range []string{"rebind", "active"} {
		t.Run(mode, func(t *testing.T) {
			serverTLS, clientTLS := socketTLS()
			synctest.Test(t, func(t *testing.T) {
				addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 443}
				router := &socketRouter{server: addr}
				tr, err := bindServerSockets(addr.String(), 2, func(int, string) (net.PacketConn, error) { return simnet.NewSimConn(addr, router), nil })
				require.NoError(t, err)
				defer tr.Close()
				var rec events.Recorder
				ln, err := tr.Listen(serverTLS, &Config{Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace { return &events.Trace{Recorder: &rec} }})
				require.NoError(t, err)
				defer ln.Close()
				ct := &Transport{Conn: simnet.NewSimConn(testPeer(9001), router)}
				defer ct.Close()
				ct2 := &Transport{Conn: simnet.NewSimConn(testPeer(9002), router)}
				defer ct2.Close()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				client, err := ct.Dial(ctx, addr, clientTLS, nil)
				require.NoError(t, err)
				defer client.CloseWithError(0, "")
				server, err := ln.Accept(ctx)
				require.NoError(t, err)
				defer server.CloseWithError(0, "")
				stream, err := client.OpenStreamSync(ctx)
				require.NoError(t, err)
				_, err = stream.Write([]byte("a"))
				require.NoError(t, err)
				peer, err := server.AcceptStream(ctx)
				require.NoError(t, err)
				buf := make([]byte, 1)
				_, err = io.ReadFull(peer, buf)
				require.NoError(t, err)
				require.Equal(t, []byte("a"), buf)
				synctest.Wait()
				delayed := router.lastOriginal.Load()
				require.NotNil(t, delayed)
				before := tr.ServerSocketStats()
				require.Positive(t, before[0].ReceivedPackets)
				require.Equal(t, testPeer(9001).String(), server.RemoteAddr().String())
				if mode == "rebind" {
					router.rebound.Store(true)
				} else {
					path, err := client.AddPath(ct2)
					require.NoError(t, err)
					require.ErrorIs(t, path.Switch(), ErrPathNotValidated)
					require.NoError(t, path.Probe(ctx))
					require.NoError(t, path.Switch())
				}
				for i := range 5 {
					_, err = stream.Write([]byte{byte(i)})
					require.NoError(t, err)
					_, err = io.ReadFull(peer, buf)
					require.NoError(t, err)
					require.Equal(t, byte(i), buf[0])
					time.Sleep(10 * time.Millisecond)
				}
				require.Equal(t, testPeer(9002).String(), server.RemoteAddr().String())
				// A delayed duplicate on the previous reader must not roll the path back.
				router.readers[0].RecvPacket(*delayed)
				synctest.Wait()
				require.Equal(t, testPeer(9002).String(), server.RemoteAddr().String())
				_, err = peer.Write([]byte("b"))
				require.NoError(t, err)
				_, err = io.ReadFull(stream, buf)
				require.NoError(t, err)
				require.Equal(t, []byte("b"), buf)
				after := tr.ServerSocketStats()
				require.Greater(t, after[1].ReceivedPackets, before[1].ReceivedPackets)
				require.Greater(t, after[0].SentPackets, before[0].SentPackets)
				require.Zero(t, after[1].SentPackets)
				require.EqualValues(t, 1, after[0].AssignedConnections+after[1].AssignedConnections)
				challenges := map[[8]byte]bool{}
				matched := false
				for _, ev := range rec.Events() {
					switch e := ev.(type) {
					case qlog.PacketSent:
						for _, f := range e.Frames {
							if c, ok := f.Frame.(*qlog.PathChallengeFrame); ok {
								challenges[c.Data] = true
							}
						}
					case qlog.PacketReceived:
						for _, f := range e.Frames {
							if r, ok := f.Frame.(*qlog.PathResponseFrame); ok && challenges[r.Data] {
								matched = true
							}
						}
					}
				}
				require.True(t, matched)
				require.Empty(t, ln.baseServer.connQueue)
			})
		})
	}
}
