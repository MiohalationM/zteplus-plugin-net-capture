//go:build linux

package applet

import (
	"context"
	"encoding/binary"
	"math/bits"
	"net"
	"syscall"
	"time"
)

type socket struct {
	fd    int
	buf   [65549]byte
	names map[int]string
}

func openSource(c Config) (PacketSource, error) {
	idx := 0
	if c.Iface != "any" {
		i, e := net.InterfaceByName(c.Iface)
		if e != nil {
			return nil, e
		}
		idx = i.Index
	}
	fd, e := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	var code []syscall.SockFilter
	for _, i := range compile(c) {
		code = append(code, syscall.SockFilter{Code: i.Code, Jt: i.True, Jf: i.False, K: i.K})
	}
	if e = syscall.AttachLsf(fd, code); e == nil {
		e = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 150000})
	}
	if e == nil {
		e = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 256<<10)
	}
	if e == nil {
		e = syscall.Bind(fd, &syscall.SockaddrLinklayer{Ifindex: idx, Protocol: bits.ReverseBytes16(syscall.ETH_P_ALL)})
	}
	if e != nil {
		syscall.Close(fd)
		return nil, e
	}
	names := map[int]string{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		names[i.Index] = i.Name
	}
	return &socket{fd: fd, names: names}, nil
}
func (s *socket) Close() error { return syscall.Close(s.fd) }
func (s *socket) Next(ctx context.Context) (Frame, error) {
	for ctx.Err() == nil {
		n, sa, e := syscall.Recvfrom(s.fd, s.buf[14:], syscall.MSG_TRUNC)
		if e == syscall.EINTR || e == syscall.EAGAIN {
			continue
		}
		if e != nil {
			return Frame{}, e
		}
		ll, ok := sa.(*syscall.SockaddrLinklayer)
		if !ok || n == 0 || ll.Hatype == 772 {
			continue
		}
		data := s.buf[14 : 14+min(n, 65535)]
		if ll.Hatype != 1 {
			// Normalize raw PPP/IP links to Ethernet for mixed-interface PCAP.
			start := 14
			if len(data) >= 2 && data[0] == 255 && data[1] == 3 {
				data = data[2:]
				start += 2
			}
			if len(data) > 0 && data[0] == 0 {
				start++
				data = data[1:]
			}
			if len(data) > 0 && (data[0] == 33 || data[0] == 87) {
				start++
				data = data[1:]
			}
			if len(data) == 0 {
				continue
			}
			typ := uint16(0x800)
			if data[0]>>4 == 6 {
				typ = 0x86dd
			} else if data[0]>>4 != 4 {
				continue
			}
			n += 28 - start
			data = s.buf[start-14 : 14+min(n+start-28, 65535)]
			clear(data[:12])
			binary.BigEndian.PutUint16(data[12:], typ)
		}
		dir := "in"
		if ll.Pkttype == 4 {
			dir = "out"
		}
		return Frame{time.Now(), s.names[ll.Ifindex], dir, data[:min(len(data), 65535)], n}, nil
	}
	return Frame{}, ctx.Err()
}
