package applet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
)

type cursor []byte

func (c *cursor) take(n int) []byte {
	if n < 0 || len(*c) < n {
		*c = nil
		return nil
	}
	v := (*c)[:n]
	*c = (*c)[n:]
	return v
}
func (c *cursor) num(n int) int {
	v := c.take(n)
	if v == nil {
		return -1
	}
	x := 0
	for _, b := range v {
		x = x*256 + int(b)
	}
	return x
}
func (c *cursor) vector(n int) cursor { return c.take(c.num(n)) }
func grease(x int) bool               { return x&255 == x>>8 && x&15 == 10 }
func list(c cursor, n int) string {
	var s []string
	for len(c) >= n {
		x := c.num(n)
		if n == 1 || !grease(x) {
			s = append(s, strconv.Itoa(x))
		}
	}
	return strings.Join(s, "-")
}
func (p *Packet) hello(c cursor, proto string) {
	if c.num(1) != 1 {
		return
	}
	b := c.vector(3)
	if len(b) < 38 {
		return
	}
	legacy := b.num(2)
	version := legacy
	b.take(32)
	b.vector(1)
	suites := list(b.vector(2), 2)
	b.vector(1)
	e := b.vector(2)
	if suites == "" || e == nil {
		return
	}
	var extensions, alpn []string
	var groups, formats, sni string
	for len(e) > 0 {
		k := e.num(2)
		v := e.vector(2)
		if v == nil {
			return
		}
		if grease(k) {
			continue
		}
		extensions = append(extensions, strconv.Itoa(k))
		switch k {
		case 0:
			n := v.vector(2)
			if n.num(1) == 0 {
				sni = strings.ToLower(short(n.vector(2)))
			}
		case 10:
			groups = list(v.vector(2), 2)
		case 11:
			formats = list(v.vector(1), 1)
		case 16:
			a := v.vector(2)
			for len(a) > 0 && len(alpn) < 8 {
				alpn = append(alpn, short(a.vector(1)))
			}
		case 43:
			a := v.vector(1)
			for len(a) >= 2 {
				x := a.num(2)
				if x > version && x <= 772 {
					version = x
				}
			}
		}
	}
	// MD5 is the JA3 display format only.
	ja := fmt.Sprintf("%d,%s,%s,%s,%s", legacy, suites, strings.Join(extensions, "-"), groups, formats)
	p.Domain = sni
	p.Proto = proto
	p.Info = fmt.Sprintf("ClientHello TLS 1.%d · ALPN %s · JA3 %x", version-769, strings.Join(alpn, ", "), md5.Sum([]byte(ja)))
}

// RFC 9001 client Initial only. These public transport parameters do
// not give access to Handshake or 1-RTT application traffic.
func (c *cursor) variable() int {
	if len(*c) == 0 {
		return -1
	}
	n := 1 << ((*c)[0] >> 6)
	if n > len(*c) {
		*c = nil
		return -1
	}
	v := c.take(n)
	x := int(v[0] & 63)
	for _, b := range v[1:] {
		x = x*256 + int(b)
	}
	return x
}
func expand(secret []byte, label string, n int) []byte {
	info := append([]byte{0, byte(n), byte(len(label) + 6)}, "tls13 "+label...)
	v, _ := hkdf.Expand(sha256.New, secret, string(append(info, 0)), n)
	return v
}
func initial(data []byte) []byte {
	b := cursor(data)
	if b.num(1)&240 != 192 || b.num(4) != 1 {
		return nil
	}
	id := b.vector(1)
	if len(id) == 0 || len(id) > 20 {
		return nil
	}
	b.vector(1)
	b.take(b.variable())
	n := b.variable()
	if n < 20 || n > len(b) {
		return nil
	}
	pos := len(data) - len(b)
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	root, _ := hkdf.Extract(sha256.New, []byte(id), salt)
	secret := expand(root, "client in", 32)
	hp, _ := aes.NewCipher(expand(secret, "quic hp", 16))
	var mask [16]byte
	hp.Encrypt(mask[:], b[4:20])
	header := append([]byte(nil), data[:pos+4]...)
	header[0] ^= mask[0] & 15
	size := int(header[0]&3) + 1
	iv := expand(secret, "quic iv", 12)
	for i := 0; i < size; i++ {
		header[pos+i] ^= mask[i+1]
		iv[12-size+i] ^= header[pos+i]
	}
	key, _ := aes.NewCipher(expand(secret, "quic key", 16))
	g, _ := cipher.NewGCM(key)
	plain, err := g.Open(nil, iv, b[size:n], header[:pos+size])
	if err != nil {
		return nil
	}
	return cryptoFrame(plain)
}
func cryptoFrame(c cursor) []byte {
	for len(c) > 0 {
		switch c.variable() {
		case 0, 1:
			continue
		case 6:
			if c.variable() != 0 {
				return nil
			}
			return c.take(c.variable())
		default:
			return nil
		}
	}
	return nil
}
