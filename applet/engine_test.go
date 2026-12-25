package applet

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type source struct {
	ch     chan Frame
	closed bool
}

func (s *source) Next(ctx context.Context) (Frame, error) {
	select {
	case f, ok := <-s.ch:
		if !ok {
			return Frame{}, io.EOF
		}
		return f, nil
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}
func (s *source) Close() error { s.closed = true; return nil }
func fake() (*engine, *source) {
	s := &source{ch: make(chan Frame, 20)}
	return &engine{dir: directory{}, open: func(Config) (PacketSource, error) { return s, nil }, alert: notify}, s
}
func TestLimits(t *testing.T) {
	c := Config{}
	if c.check() != nil || c.Iface != "br0" || c.MiB != 4 || c.Seconds != 60 || c.Limit != 4000 {
		t.Fatal(c)
	}
	t.Setenv("RPKG_LAN_BRIDGE", "br-lan")
	cBridge := Config{}
	if cBridge.check() != nil || cBridge.Iface != "br-lan" {
		t.Fatal(cBridge)
	}
	t.Setenv("RPKG_LAN_BRIDGE", "")
	for _, x := range []Config{{Limit: 8001}, {MiB: 9}, {Seconds: 301}, {Client: "bogus"}, {Protocol: "bad"}, {Dir: "?"}, {Port: 65536}} {
		if x.check() == nil {
			t.Fatal(x)
		}
	}
	r := ring{rows: make([]Packet, 2), maxBytes: 5}
	for i, n := range []int{2, 2, 3, 4} {
		r.add(Packet{ID: i, raw: make([]byte, n)})
	}
	if r.count != 1 || r.used != 4 || r.at(0).ID != 3 {
		t.Fatal(r)
	}
	e, s := fake()
	if e.start(c) != nil || e.start(c) == nil || e.reset() {
		t.Fatal()
	}
	e.halt()
	if !s.closed || e.Running || !e.reset() {
		t.Fatal()
	}
	e, s = fake()
	if e.start(Config{Seconds: 1}) != nil {
		t.Fatal()
	}
	select {
	case <-e.done:
		if !s.closed || e.Reason != "达到时长上限" {
			t.Fatal()
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
	}
}
func TestDirectory(t *testing.T) {
	d := directory{}
	d.read(strings.NewReader("192.0.2.1 0x1 0x2 02:00:00:00:00:02 * br0\n198.51.100.2 0x1 0x2 02:00:00:00:00:03 * wan"), true)
	if len(d) != 1 {
		t.Fatal(d)
	}
	d.read(strings.NewReader("0 02:00:00:00:00:02 192.0.2.1 phone *"), false)
	p := Packet{Src: "192.0.2.1", Dst: "198.51.100.2", Dir: "in", Issue: "RST", Domain: "test.invalid"}
	d.label(&p, "")
	c := Config{Client: p.Src, Dir: "in", Errors: true, Keyword: "test"}
	if !strings.Contains(p.Device, "phone") || !c.matches(p) {
		t.Fatal(p)
	}
	p.Issue = ""
	if c.matches(p) {
		t.Fatal()
	}
}
func TestAPI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RPKG_DATA_DIR", dir)
	addr := adminAddr()
	e, s := fake()
	h := e.handler(addr)
	call := func(path, body string, code int) []byte {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req := httptest.NewRequest(method, "http://"+addr+"/api/"+path, strings.NewReader(body))
		req.Header.Set("X-Capture", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	call("start", "", 405)
	call("start", "{", 400)
	call("start", "{\"Limit\":1}", 200)
	call("start", "{}", 409)
	f := packet(false, 6, 443, nil)
	s.ch <- f
	<-e.done
	if e.Running || !s.closed || e.Count != 1 || e.Reason != "达到容量上限" {
		t.Fatal(e.Status)
	}
	for _, path := range []string{"status", "packets", "detail?id=1&session=1"} {
		if !json.Valid(call(path, "", 200)) {
			t.Fatal(path)
		}
	}
	call("detail?id=1&session=2", "", 404)
	out := call("export.pcap", "", 200)
	for i, v := range []uint32{0xa1b2c3d4, 0x40002, 0, 0, 65535, 1, 123, 456, 54, 54} {
		if binary.LittleEndian.Uint32(out[i*4:]) != v {
			t.Fatal(i)
		}
	}
	if !bytes.Equal(out[40:], f.Data) {
		t.Fatal()
	}
	call("stop", "{}", 200)
	call("clear", "{}", 200)
	if len(call("export.pcap", "", 200)) != 24 {
		t.Fatal()
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) > 0 {
		t.Fatal(files, err)
	}
}
func TestNoFlashAndCSP(t *testing.T) {
	html, _ := assets.ReadFile("web/index.html")
	if !bytes.Contains(html, []byte("/api/v1/rpkg-sdk/bridge.js")) || !bytes.Contains(html, []byte("/api/v1/rpkg-sdk/theme.css")) || regexp.MustCompile(`(?i)<script\s*>|\son\w+\s*=|https?://|javascript:`).Match(html) {
		t.Fatal("CSP")
	}
	for _, file := range []string{"main.go", "engine.go", "capture_linux.go", "summary.go", "../bin/run.sh", "../scripts/status.sh"} {
		b, err := os.ReadFile(file)
		if err != nil || regexp.MustCompile(`RPKG_DATA_DIR|os\.(Create|WriteFile|OpenFile)|/Plugin/|ip_forward`).Match(b) {
			t.Fatal(file, err)
		}
	}
}
func TestAlert(t *testing.T) {
	var n atomic.Int32
	ready := make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test" || r.Method != "POST" {
			t.Error("bridge")
		}
		n.Add(1)
		ready <- struct{}{}
	}))
	defer srv.Close()
	t.Setenv("RPKG_NOTIFY_URL", srv.URL)
	t.Setenv("RPKG_NOTIFY_TOKEN", "")
	notify()
	t.Setenv("RPKG_NOTIFY_TOKEN", "test")
	e, s := fake()
	f := packet(false, 6, 80, nil)
	f.Data[47] = 4
	var calls atomic.Int32
	e.alert = func() { calls.Add(1); e.Lock(); e.Unlock(); notify() }
	for i := 0; i < 10; i++ {
		s.ch <- f
	}
	close(s.ch)
	if e.start(Config{Notify: true}) != nil {
		t.Fatal()
	}
	<-e.done
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("missing alert")
	}
	if n.Load() != 1 || calls.Load() != 1 || e.Issues != 10 {
		t.Fatal()
	}
}

func TestDefaultBridge(t *testing.T) {
	t.Setenv("RPKG_LAN_BRIDGE", "")
	if got := lanBridge(); got != "br0" {
		t.Fatal(got)
	}
	t.Setenv("RPKG_LAN_BRIDGE", "br-lan")
	var c Config
	if err := c.check(); err != nil || c.Iface != "br-lan" {
		t.Fatal(err, c.Iface)
	}
	for _, bad := range []string{"lo", "any", "-eth0", ".br0", "br0;id", "0123456789abcdef"} {
		t.Setenv("RPKG_LAN_BRIDGE", bad)
		if got := lanBridge(); got != "br0" {
			t.Fatal(bad, got)
		}
	}
}
