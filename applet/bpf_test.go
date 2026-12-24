package applet

import "testing"

// Evaluate only the instruction subset emitted by compile.
func run(p program, b []byte) bool {
	var a, x uint32
	for i := 0; i < len(p); i++ {
		v := p[i]
		k := v.K
		switch v.Code {
		case 0x20:
			if k == 0xfffff01c {
				a = 1
			} else {
				a = be.Uint32(b[k:])
			}
		case 0x28:
			a = uint32(u(b[k:]))
		case 0x30:
			a = uint32(b[k])
		case 0x48:
			a = uint32(u(b[k+x:]))
		case 1:
			x = k
		case 0xb1:
			x = 4 * uint32(b[k]&15)
		case 0x15:
			if a == k {
				i += int(v.True)
			} else {
				i += int(v.False)
			}
		case 5:
			i += int(k)
		case 6:
			return k != 0
		default:
			panic("unknown opcode")
		}
	}
	panic("jump past program")
}
func TestBPF(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		a, b, c := "192.0.2.1", "198.51.100.2", "192.0.2.3"
		if v6 {
			a, b, c = "2001:db8::1", "2001:db8::2", "2001:db8::3"
		}
		data := packet(v6, 17, 53, nil).Data
		for client, want := range map[string]bool{a: true, b: true, c: false, "02:00:00:00:00:02": true, "02:00:00:00:00:01": true, "02:00:00:00:00:03": false} {
			if run(compile(Config{Client: client, Protocol: "DNS"}), data) != want {
				t.Fatal(client)
			}
		}
		for _, conf := range []Config{{Protocol: "TCP"}, {Port: 80}, {Protocol: "ICMP"}} {
			if run(compile(conf), data) {
				t.Fatal(conf)
			}
		}
		if !run(compile(Config{Protocol: "TCP", Port: 443}), packet(v6, 6, 443, nil).Data) {
			t.Fatal()
		}
	}
}
