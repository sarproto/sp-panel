package main

import (
	"io"
	"net"
	"time"
)

const blockOutboundID = "builtin-block"

func (p *panel) blockAddress() (string, error) {
	if p.block != nil {
		return p.block.Addr().String(), nil
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	p.block = listener
	go rejectSOCKS(listener)
	return listener.Addr().String(), nil
}

func rejectSOCKS(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
		var greeting [2]byte
		if _, err = io.ReadFull(conn, greeting[:]); err == nil && greeting[0] == 5 {
			var methods [255]byte
			if _, err = io.ReadFull(conn, methods[:greeting[1]]); err == nil {
				// RFC 1928: no acceptable authentication methods; no destination is opened.
				_, _ = conn.Write([]byte{5, 0xff})
			}
		}
		_ = conn.Close()
	}
}
