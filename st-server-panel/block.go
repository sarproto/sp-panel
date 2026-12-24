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
	sem := make(chan struct{}, 64)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() {
					<-sem
					_ = c.Close()
				}()
				_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
				var greeting [2]byte
				if _, err := io.ReadFull(c, greeting[:]); err == nil && greeting[0] == 5 {
					var methods [255]byte
					if _, err := io.ReadFull(c, methods[:greeting[1]]); err == nil {
						// RFC 1928: no acceptable authentication methods; no destination is opened.
						_, _ = c.Write([]byte{5, 0xff})
					}
				}
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}
