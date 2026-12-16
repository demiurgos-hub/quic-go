//go:build !linux || android

package quic

import "log"

func newSharedServerTransport(addr string, n int) (*Transport, error) {
	log.Printf("quic: requested %d UDP sockets, multi-socket servers require Linux, using 1 socket", n)
	return newSingleSocketTransport(addr)
}
