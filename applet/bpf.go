package applet

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// Classic socket filter. All jumps are forward. Ambiguous encapsulation
// passes to the full decoder so the prefilter never needs deep parsing.
type ins struct {
	Code        uint16
	True, False uint8
	K           uint32
}
type program []ins

func (p *program) emit(code uint16, k int) { *p = append(*p, ins{Code: code, K: uint32(k)}) }
func (p *program) eq(k uint32, t, f int)   { *p = append(*p, ins{0x15, uint8(t), uint8(f), k}) }
func (p *program) addresses(a []byte, src, dst int) {
	var side program
	for i := 0; i < len(a); {
		n, code, k := 4, uint16(0x20), uint32(0)
		if len(a)-i == 2 {
			n, code, k = 2, 0x28, uint32(binary.BigEndian.Uint16(a[i:]))
		} else {
			k = binary.BigEndian.Uint32(a[i:])
		}
		side.emit(code, src+i)
		side.eq(k, 0, 0)
		i += n
	}
	for j := 1; j < len(side); j += 2 {
		side[j].False = uint8(len(side) - j)
	}
	*p = append(*p, side...)
	p.emit(5, len(side)+1)
	// Destination comparisons fall through to reject. A full match skips it.
	side[len(side)-1].True = 1
	for j := 0; j < len(side); j += 2 {
		side[j].K += uint32(dst - src)
		side[j+1].False--
	}
	*p = append(*p, side...)
	p.emit(6, 0)
}
func ipFilter(c Config, v6 bool, off int) program {
	var p program
	proto, s, d, icmp := 9, 12, 16, 1
	if v6 {
		proto, s, d, icmp = 6, 8, 24, 58
	}
	if a, e := netip.ParseAddr(c.Client); e == nil {
		if a.Is6() != v6 {
			return program{{Code: 6}}
		}
		p.addresses(a.AsSlice(), off+s, off+d)
	}
	port := c.Port
	if c.Protocol == "DNS" {
		port = 53
	}
	if c.Protocol != "" || port != 0 {
		p.emit(0x30, off+proto)
		if v6 {
			for _, x := range []uint32{0, 43, 44, 51, 60} {
				p.eq(x, 0, 1)
				p.emit(6, 65535)
			}
		}
		switch c.Protocol {
		case "TCP":
			p.eq(6, 1, 0)
		case "UDP":
			p.eq(17, 1, 0)
		case "ICMP":
			p.eq(uint32(icmp), 1, 0)
		default:
			p.eq(6, 2, 0)
			p.eq(17, 1, 0)
		}
		p.emit(6, 0)
		if port != 0 {
			if v6 {
				p.emit(1, 40)
			} else {
				p.emit(0xb1, off)
			}
			p.emit(0x48, off)
			p.eq(uint32(port), 3, 0)
			p.emit(0x48, off+2)
			p.eq(uint32(port), 1, 0)
			p.emit(6, 0)
		}
	}
	p.emit(6, 65535)
	return p
}
func compile(c Config) program {
	var p program
	// SKF_AD_HATYPE: defer non-Ethernet (PPP and tunnels) to userspace.
	p.emit(0x20, -4096+28)
	p.eq(1, 1, 0)
	p.emit(6, 65535)
	if a, e := net.ParseMAC(c.Client); e == nil && len(a) == 6 {
		p.addresses(a, 6, 0)
	}
	p.emit(0x28, 12)
	for _, x := range []uint32{0x8100, 0x88a8} {
		p.eq(x, 0, 1)
		p.emit(6, 65535)
	}
	for _, x := range []uint32{0x800, 0x86dd} {
		block := ipFilter(c, x == 0x86dd, 14)
		p.eq(x, 0, len(block))
		p = append(p, block...)
	}
	if c.Protocol == "" && c.Port == 0 {
		p.eq(0x806, 0, 1)
		p.emit(6, 65535)
	}
	p.emit(6, 0)
	return p
}
