//go:build !linux

package quic

import (
	"log"
	"net"
)

func configureServerSockets(_ *net.ListenConfig, n int) int {
	log.Printf("quic: requested %d UDP sockets, multi-socket servers require Linux, using 1 socket", n)
	return 1
}
