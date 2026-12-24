package applet

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

var be = binary.BigEndian

func u(b []byte) int        { return int(be.Uint16(b)) }
func ip(b []byte) string    { return net.IP(b).String() }
func mac(b []byte) string   { return net.HardwareAddr(b).String() }
func short(b []byte) string { return strings.ToValidUTF8(string(b[:min(len(b), 253)]), "?") }

type Frame struct {
	At         time.Time
	Iface, Dir string
	Data       []byte
	Wire       int
}
type Packet struct {
	ID                                                                                int
	At                                                                                time.Time
	Iface, Dir, SM, DM, Src, Dst, Device, Transport, Proto, Domain, Info, Issue, Host string
	Wire, SP, DP, VLAN, Version                                                       int
	Seq, Ack                                                                          uint32
	Window                                                                            int
	Flags                                                                             string
	RTT                                                                               string
	raw                                                                               []byte
	flags                                                                             byte
	size, dnsID                                                                       int
	response                                                                          bool
}

func (p Packet) port(n int) bool { return p.SP == n || p.DP == n }
func decode(f Frame) (p Packet, ok bool) {
	b := f.Data
	if len(b) < 14 {
		return
	}
	p = Packet{At: f.At, Iface: f.Iface, Dir: f.Dir, SM: mac(b[6:12]), DM: mac(b[:6]), Wire: max(f.Wire, len(b)), raw: b, VLAN: -1}
	typ := u(b[12:])
	b = b[14:]
	for typ == 0x8100 || typ == 0x88a8 {
		if len(b) < 4 {
			return
		}
		p.VLAN = u(b) & 4095
		typ = u(b[2:])
		b = b[4:]
	}
	var next byte
	switch typ {
	case 0x806:
		if len(b) < 28 || u(b) != 1 || u(b[2:]) != 2048 || u(b[4:]) != 0x604 {
			return
		}
		p.Proto = "ARP"
		p.Src = ip(b[14:18])
		p.Dst = ip(b[24:28])
		p.Info = map[int]string{1: "Request", 2: "Reply"}[u(b[6:])]
		return p, true
	case 2048:
		if len(b) < 20 || b[0]>>4 != 4 || u(b[6:])&8191 != 0 {
			return
		}
		h := int(b[0]&15) * 4
		end := min(len(b), u(b[2:]))
		if h < 20 || end < h {
			return
		}
		p.Version = 4
		p.Src = ip(b[12:16])
		p.Dst = ip(b[16:20])
		next = b[9]
		b = b[h:end]
	case 0x86dd:
		if len(b) < 40 || b[0]>>4 != 6 {
			return
		}
		p.Version = 6
		p.Src = ip(b[8:24])
		p.Dst = ip(b[24:40])
		next = b[6]
		b = b[40:min(len(b), 40+u(b[4:]))]
		for i := 0; i < 10 && (next == 0 || next == 43 || next == 44 || next == 60 || next == 51); i++ {
			if len(b) < 8 {
				return
			}
			n := (int(b[1]) + 1) * 8
			if next == 44 {
				if u(b[2:])&0xfff8 != 0 {
					return
				}
				n = 8
			}
			if next == 51 {
				n = (int(b[1]) + 2) * 4
			}
			if len(b) < n {
				return
			}
			next = b[0]
			b = b[n:]
		}
	default:
		return
	}
	if len(b) < 8 {
		return
	}
	switch next {
	case 1, 58:
		p.Proto = "ICMP"
		what := map[byte]string{0: "回显响应", 3: "不可达", 5: "重定向", 8: "回显请求", 11: "超时", 12: "参数错误"}[b[0]]
		if next == 58 {
			p.Proto = "ICMPv6"
			what = map[byte]string{1: "不可达", 2: "包过大", 3: "超时", 4: "参数错误", 128: "回显请求", 129: "回显响应", 135: "邻居请求", 136: "邻居通告"}[b[0]]
		}
		if next == 58 && b[0] < 128 || next == 1 && (b[0] == 3 || b[0] == 11 || b[0] == 12) {
			p.Issue = what
			if what == "" {
				p.Issue = "ICMP 错误"
			}
		}
		p.Transport = "ICMP"
		p.Info = fmt.Sprintf("%s Type %d Code %d", what, b[0], b[1])
		return p, true
	case 6, 17:
		p.SP = u(b)
		p.DP = u(b[2:])
	default:
		p.Proto = fmt.Sprintf("IP/%d", next)
		return p, true
	}
	if next == 6 {
		if len(b) < 20 {
			return
		}
		h := int(b[12]>>4) * 4
		if h < 20 || h > len(b) {
			return
		}
		p.Transport = "TCP"
		p.Proto = "TCP"
		p.flags = b[13]
		p.Seq = be.Uint32(b[4:])
		p.Ack = be.Uint32(b[8:])
		p.Window = u(b[14:])
		for i, v := range []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"} {
			if p.flags&(1<<i) != 0 {
				p.Flags += v + " "
			}
		}
		if p.flags&4 != 0 {
			p.Issue = "RST"
		}
		b = b[h:]
		p.size = len(b)
		switch {
		case p.port(53) && len(b) >= 2 && u(b) <= len(b)-2:
			p.dns(b[2 : 2+u(b)])
		case len(b) >= 5 && b[0] == 22 && b[1] == 3:
			p.hello(b[5:min(len(b), 5+u(b[3:]))], "TLS")
		default:
			p.http(b)
		}
	} else {
		p.Proto = "UDP"
		p.Transport = "UDP"
		if u(b[4:]) < 8 {
			return
		}
		b = b[8:min(len(b), u(b[4:]))]
		switch {
		case p.port(53) || p.port(5353):
			p.dns(b)
		case p.port(67) || p.port(68):
			p.dhcp(b)
		case p.port(1900):
			p.Proto = "SSDP"
			line, _, _ := bytes.Cut(b, []byte("\r\n"))
			p.Info = short(line)
		case len(b) > 30 && b[0]&0xf0 == 0xc0:
			p.hello(initial(b), "QUIC")
		}
	}
	return p, true
}
func (p *Packet) http(b []byte) {
	if len(b) < 10 || b[0] < 'A' || b[0] > 'Z' {
		return
	}
	line, rest, ok := bytes.Cut(b[:min(len(b), 8192)], []byte("\r\n"))
	if !ok {
		return
	}
	a := strings.SplitN(string(line), " ", 3)
	if len(a) != 3 {
		return
	}
	if strings.HasPrefix(a[0], "HTTP/1.") {
		p.Info = "Status " + short([]byte(a[1]))
	} else if strings.HasPrefix(a[2], "HTTP/1.") {
		p.Info = short(line)
		for len(rest) > 0 {
			v, r, _ := bytes.Cut(rest, []byte("\r\n"))
			if len(v) == 0 {
				break
			}
			rest = r
			if len(v) > 5 && bytes.EqualFold(v[:5], []byte("host:")) {
				p.Domain = strings.ToLower(strings.TrimSpace(short(v[5:])))
				break
			}
		}
	} else {
		return
	}
	p.Proto = "HTTP"
}
func (p *Packet) dhcp(b []byte) {
	if len(b) < 240 || be.Uint32(b[236:]) != 0x63825363 {
		return
	}
	p.Proto = "DHCP"
	b = b[240:]
	for len(b) > 0 {
		k := b[0]
		b = b[1:]
		if k == 255 {
			return
		}
		if k == 0 {
			continue
		}
		if len(b) == 0 || int(b[0]) >= len(b) {
			return
		}
		v := b[1 : 1+int(b[0])]
		b = b[1+len(v):]
		if k == 12 {
			p.Host = short(v)
		} else if k == 53 && len(v) == 1 {
			p.Info = map[byte]string{1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}[v[0]]
		}
	}
}
func name(b []byte, i int) (string, int) {
	var a strings.Builder
	end := 0
	for steps := 0; steps < 128 && i < len(b); steps++ {
		n := int(b[i])
		i++
		if n == 0 {
			if end == 0 {
				end = i
			}
			return strings.ToLower(a.String()), end
		}
		if n >= 192 && i < len(b) {
			if end == 0 {
				end = i + 1
			}
			i = (n&63)*256 + int(b[i])
			continue
		}
		if n > 63 || i+n > len(b) || a.Len()+n > 253 {
			break
		}
		if a.Len() > 0 {
			a.WriteByte('.')
		}
		a.Write(b[i : i+n])
		i += n
	}
	return "", 0
}
func (p *Packet) dns(b []byte) {
	if len(b) < 12 {
		return
	}
	q, n := u(b[4:]), u(b[6:])
	if q > 16 || q+n == 0 {
		return
	}
	pos := 12
	var domain, kind string
	for i := 0; i < q+min(n, 16); i++ {
		s, j := name(b, pos)
		if j == 0 || j+4 > len(b) {
			return
		}
		k := u(b[j:])
		if i == 0 {
			domain = s
			kind = map[int]string{1: "A", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}[k]
			if kind == "" {
				kind = strconv.Itoa(k)
			}
		}
		pos = j + 4
		if i < q {
			continue
		}
		if j+10 > len(b) {
			return
		}
		pos = j + 10 + u(b[j+8:])
		if pos > len(b) {
			return
		}
		v := b[j+10 : pos]
		if k == 1 && len(v) == 4 || k == 28 && len(v) == 16 {
			kind += " " + ip(v)
			if p.port(5353) && strings.HasSuffix(s, ".local") && ip(v) == p.Src {
				p.Host = strings.TrimSuffix(s, ".local")
			}
		}
	}
	p.Proto = "DNS"
	if p.port(5353) {
		p.Proto = "mDNS"
	}
	p.dnsID = u(b)
	p.Domain = domain
	p.response = b[2]&128 != 0
	p.Info = kind + " 查询"
	if p.response {
		r := int(b[3] & 15)
		code := []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}
		v := "RCODE " + strconv.Itoa(r)
		if r < len(code) {
			v = code[r]
		}
		p.Info = kind + " " + v
		if r != 0 {
			p.Issue = v
		}
	}
}
