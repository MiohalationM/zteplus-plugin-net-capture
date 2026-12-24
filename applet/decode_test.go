package applet

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"
)

func packet(v6 bool, proto byte, port int, payload []byte) Frame {
	h := 20
	if v6 {
		h = 40
	}
	l := 8
	if proto == 6 {
		l = 20
	}
	b := make([]byte, 14+h+l)
	copy(b, []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2})
	a := b[14:]
	if v6 {
		be.PutUint16(b[12:], 0x86dd)
		a[0] = 96
		a[6] = proto
		be.PutUint16(a[4:], uint16(l+len(payload)))
		copy(a[8:], net.ParseIP("2001:db8::1"))
		copy(a[24:], net.ParseIP("2001:db8::2"))
	} else {
		b[12] = 8
		a[0] = 69
		a[9] = proto
		be.PutUint16(a[2:], uint16(h+l+len(payload)))
		copy(a[12:], []byte{192, 0, 2, 1, 198, 51, 100, 2})
	}
	x := a[h:]
	be.PutUint16(x, 4567)
	be.PutUint16(x[2:], uint16(port))
	if proto == 6 {
		x[12] = 80
		x[13] = 2
		x[15] = 11
	} else {
		be.PutUint16(x[4:], uint16(8+len(payload)))
	}
	return Frame{At: time.Unix(123, 456000), Iface: "br0", Dir: "in", Data: append(b, payload...)}
}
func unhex(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}
func must(t *testing.T, f Frame, proto, info string) Packet {
	t.Helper()
	p, ok := decode(f)
	if !ok || p.Proto != proto || !strings.Contains(p.Info, info) {
		t.Fatalf("decode %s: %+v", proto, p)
	}
	for i := range f.Data {
		g := f
		g.Data = g.Data[:i]
		decode(g)
	}
	return p
}
func TestLayers(t *testing.T) {
	f := packet(false, 6, 80, []byte("GET /foo HTTP/1.1\r\nHost: Test.invalid\r\n\r\n"))
	f.Data = append(append([]byte{}, f.Data[:12]...), append([]byte{129, 0, 0, 7}, f.Data[12:]...)...)
	p := must(t, f, "HTTP", "GET /foo")
	if p.Domain != "test.invalid" || p.Window != 11 || p.VLAN != 7 || p.Flags != "SYN " {
		t.Fatal(p)
	}
	must(t, packet(false, 6, 80, []byte("HTTP/1.1 204 OK\r\n")), "HTTP", "204")
	f = packet(true, 0, 0, make([]byte, 8))
	f.Data[54] = 58
	f.Data[55] = 0
	f.Data[62] = 1
	if must(t, f, "ICMPv6", "不可达").Issue == "" {
		t.Fatal()
	}
	f = packet(false, 1, 0, nil)
	f.Data[34] = 3
	must(t, f, "ICMP", "Type 3")
	f = packet(false, 17, 0, nil)
	copy(f.Data[12:], unhex("08060001080006040001"))
	must(t, f, "ARP", "Request")
	f.Data[21] = 2
	must(t, f, "ARP", "Reply")
	v := append(make([]byte, 236), unhex("638253633501010c036c6162ff")...)
	if must(t, packet(false, 17, 67, v), "DHCP", "Discover").Host != "lab" {
		t.Fatal()
	}
	must(t, packet(false, 17, 1900, []byte("M-SEARCH * HTTP/1.1\r\n")), "SSDP", "M-SEARCH")
}
func TestDNS(t *testing.T) {
	q := unhex("123401000001000000000000036c6162056c6f63616c0000010001")
	a := must(t, packet(false, 17, 53, q), "DNS", "A 查询")
	if a.Domain != "lab.local" {
		t.Fatal(a)
	}
	q[2] = 129
	q[7] = 1
	q = append(q, unhex("c00c00010001000000010004c0000201")...)
	b := must(t, packet(false, 17, 53, q), "DNS", "192.0.2.1")
	if must(t, packet(false, 17, 5353, q), "mDNS", "NOERROR").Host != "lab" {
		t.Fatal()
	}
	tr := tracker{}
	tr.observe(&a)
	b.Src, b.Dst = b.Dst, b.Src
	b.SP, b.DP = b.DP, b.SP
	b.At = b.At.Add(time.Millisecond)
	tr.observe(&b)
	if b.RTT != "1ms" {
		t.Fatal(b)
	}
	for n, s := range map[byte]string{2: "SERVFAIL", 3: "NXDOMAIN"} {
		q[3] = n
		must(t, packet(false, 6, 53, append([]byte{0, byte(len(q))}, q...)), "DNS", s)
	}
	if _, j := name([]byte{192, 0}, 0); j != 0 {
		t.Fatal()
	}
}
func TestTracker(t *testing.T) {
	tr := tracker{}
	p := must(t, packet(false, 6, 443, nil), "TCP", "")
	tr.observe(&p)
	r := p
	r.Src, r.Dst = r.Dst, r.Src
	r.SP, r.DP = r.DP, r.SP
	r.flags = 18
	r.Ack = 1
	r.At = r.At.Add(time.Millisecond)
	tr.observe(&r)
	if r.RTT != "1ms" {
		t.Fatal()
	}
	p.flags = 16
	p.size = 5
	tr.observe(&p)
	tr.observe(&p)
	if p.Issue != "疑似重传" {
		t.Fatal()
	}
}
func TestHello(t *testing.T) {
	ext := unhex("0000000800060000036c6162001000050003026833002b0003020304000a00040002001d000b00020100")
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 4, 10, 10, 19, 1, 1, 0, 0, byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, 0, 0, byte(len(body))}, body...)
	p := must(t, packet(false, 6, 443, append([]byte{22, 3, 1, 0, byte(len(hs))}, hs...)), "TLS", "TLS 1.3 · ALPN h3 · JA3")
	if p.Domain != "lab" {
		t.Fatal(p)
	}
	// RFC 9001 A.1 test DCID and known client secret, synthetic CRYPTO frame.
	id := unhex("8394c8f03e515708")
	salt := unhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
	root, _ := hkdf.Extract(sha256.New, id, salt)
	secret := expand(root, "client in", 32)
	if !bytes.Equal(expand(secret, "quic key", 16), unhex("1f369613dd76d5467730efcbe3b1a22d")) {
		t.Fatal()
	}
	plain := append([]byte{0, 1, 6, 0, 64, byte(len(hs))}, hs...)
	header := append(unhex("c00000000108"), id...)
	header = append(header, 0, 0, 64, byte(len(plain)+17), 0)
	k, _ := aes.NewCipher(expand(secret, "quic key", 16))
	g, _ := cipher.NewGCM(k)
	ct := g.Seal(nil, expand(secret, "quic iv", 12), plain, header)
	h, _ := aes.NewCipher(expand(secret, "quic hp", 16))
	var mask [16]byte
	h.Encrypt(mask[:], ct[3:19])
	header[0] ^= mask[0] & 15
	header[len(header)-1] ^= mask[1]
	data := append(header, ct...)
	if must(t, packet(true, 17, 443, data), "QUIC", "h3").Domain != "lab" {
		t.Fatal()
	}
	data[len(data)-1] ^= 1
	if initial(data) != nil {
		t.Fatal()
	}
}
func FuzzDecode(f *testing.F) {
	f.Add(packet(false, 17, 53, nil).Data)
	f.Fuzz(func(t *testing.T, b []byte) {
		p, _ := decode(Frame{Data: b})
		p.dns(b)
		p.hello(b, "TLS")
		initial(b)
		p.dhcp(b)
	})
}
