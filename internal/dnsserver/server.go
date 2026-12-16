// SPDX-License-Identifier: Apache-2.0

// Package dnsserver serves the isolated .test zone on IPv4 loopback.
package dnsserver

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/dnswire"
)

type Server struct {
	zone  Zone
	udp   *net.UDPConn
	tcp   net.Listener
	mu    sync.Mutex
	start time.Time
	count int
}

func Listen(port int, zone Zone) (*Server, error) {
	if _, err := zone.load(); err != nil {
		return nil, err
	}
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tcp.Addr().(*net.TCPAddr).Port})
	if err != nil {
		tcp.Close()
		return nil, err
	}
	return &Server{zone: zone, udp: udp, tcp: tcp}, nil
}

func (s *Server) Addr() string { return s.tcp.Addr().String() }

func (s *Server) answer(data []byte, tcp bool) []byte {
	// The only client network is loopback. Bound total responses and disk reads.
	s.mu.Lock()
	if time.Since(s.start) >= time.Second {
		s.start = time.Now()
		s.count = 0
	}
	s.count++
	allowed := s.count <= 256
	s.mu.Unlock()
	if !allowed {
		return nil
	}
	values, err := s.zone.values()
	return dnswire.Answer(data, tcp, s.zone.Profile, values, err == nil)
}

func (s *Server) serveUDP() error {
	var buf [4097]byte
	for {
		n, addr, err := s.udp.ReadFromUDP(buf[:])
		if err != nil {
			return err
		}
		if reply := s.answer(buf[:n], false); reply != nil {
			s.udp.WriteToUDP(reply, addr)
		}
	}
}

func (s *Server) serveTCP() error {
	slots := make(chan struct{}, 16)
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { conn.Close(); <-slots }()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				var length [2]byte
				if _, err := io.ReadFull(conn, length[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint16(length[:])
				if n > 4096 || n < 17 {
					return
				}
				msg := make([]byte, n)
				if _, err := io.ReadFull(conn, msg); err != nil {
					return
				}
				reply := s.answer(msg, true)
				if reply != nil {
					binary.BigEndian.PutUint16(length[:], uint16(len(reply)))
					conn.Write(append(length[:], reply...))
				}
			}()
		default:
			conn.Close()
		}
	}
}

func (s *Server) Serve(ctx context.Context) error {
	defer s.udp.Close()
	defer s.tcp.Close()
	result := make(chan error, 2)
	go func() { result <- s.serveUDP() }()
	go func() { result <- s.serveTCP() }()
	select {
	case <-ctx.Done():
		return nil
	case err := <-result:
		return err
	}
}
