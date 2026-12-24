package applet

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Iface, Client, Protocol, Keyword, Dir string
	Port, Seconds, MiB, Limit             int
	Errors, Notify                        bool
}

func (c *Config) check() error {
	if c.Iface == "" {
		c.Iface = lanBridge()
	}
	if c.Seconds == 0 {
		c.Seconds = 60
	}
	if c.MiB == 0 {
		c.MiB = 4
	}
	if c.Limit == 0 {
		c.Limit = 4000
	}
	c.Keyword = strings.ToLower(strings.TrimSpace(c.Keyword))
	if c.Seconds < 1 || c.Seconds > 300 || c.MiB < 1 || c.MiB > 8 || c.Limit < 1 || c.Limit > 8000 || c.Port < 0 || c.Port > 65535 || len(c.Keyword) > 253 || len(c.Iface) > 15 {
		return errors.New("参数超出范围")
	}
	switch c.Protocol {
	case "", "TCP", "UDP", "ICMP", "DNS":
	default:
		return errors.New("不支持的协议")
	}
	switch c.Dir {
	case "", "in", "out":
	default:
		return errors.New("方向无效")
	}
	if c.Client != "" {
		if a, e := netip.ParseAddr(c.Client); e == nil && a.Zone() == "" {
			c.Client = a.Unmap().String()
		} else if m, e := net.ParseMAC(c.Client); e == nil && len(m) == 6 {
			c.Client = m.String()
		} else {
			return errors.New("请填写 IPv4、IPv6 或 MAC")
		}
	}
	return nil
}
func (c Config) matches(p Packet) bool {
	return (c.Client == "" || c.Client == p.Src || c.Client == p.Dst || c.Client == p.SM || c.Client == p.DM) && (c.Protocol == "" || c.Protocol == p.Transport || c.Protocol == p.Proto) && (c.Port == 0 || p.port(c.Port)) && (c.Dir == "" || p.Dir == c.Dir) && strings.Contains(p.Domain, c.Keyword) && (!c.Errors || p.Issue != "")
}

type PacketSource interface {
	Next(context.Context) (Frame, error)
	Close() error
}
type ring struct {
	rows                        []Packet
	head, count, used, maxBytes int
}

func (r *ring) at(i int) Packet { return r.rows[(r.head+i)%len(r.rows)] }
func (r *ring) add(p Packet) bool {
	if len(p.raw) > r.maxBytes {
		return true
	}
	full := r.used+len(p.raw) >= r.maxBytes || r.count+1 >= len(r.rows)
	for r.count == len(r.rows) || r.used+len(p.raw) > r.maxBytes {
		r.used -= len(r.rows[r.head].raw)
		r.rows[r.head] = Packet{}
		r.head = (r.head + 1) % len(r.rows)
		r.count--
	}
	p.raw = append([]byte(nil), p.raw...)
	r.rows[(r.head+r.count)%len(r.rows)] = p
	r.count++
	r.used += len(p.raw)
	return full
}

type tracker map[string]time.Time

func (t tracker) observe(p *Packet) {
	if len(t) > 4096 {
		clear(t)
	}
	if p.Transport != "TCP" && p.Proto != "DNS" {
		return
	}
	a, b := fmt.Sprintf("%s/%d", p.Src, p.SP), fmt.Sprintf("%s/%d", p.Dst, p.DP)
	reply := p.response
	id := uint32(p.dnsID)
	tag := p.Proto
	if tag != "DNS" {
		if p.flags&2 == 0 {
			if p.size > 0 {
				k := fmt.Sprintf("data %s %s %d %d", a, b, p.Seq, p.size)
				if _, seen := t[k]; seen && p.Issue == "" {
					p.Issue = "疑似重传"
				}
				t[k] = p.At
			}
			return
		}
		reply = p.flags&16 != 0
		id = p.Seq
		if reply {
			id = p.Ack - 1
		}
		tag = "SYN"
	}
	if reply {
		a, b = b, a
	}
	k := fmt.Sprintf("%s %s %s %d", tag, a, b, id)
	if ts, ok := t[k]; ok {
		if reply {
			p.RTT = p.At.Sub(ts).Round(time.Microsecond).String()
			delete(t, k)
			return
		}
		if tag == "SYN" {
			p.Issue = "疑似重传"
		}
	}
	if !reply {
		t[k] = p.At
	}
}

type Device struct{ IP, MAC, Name string }
type directory map[string]Device

func (d directory) read(r io.Reader, arp bool) {
	sc := bufio.NewScanner(io.LimitReader(r, 128<<10))
	for sc.Scan() && len(d) < 512 {
		v := strings.Fields(sc.Text())
		if len(v) < 4 {
			continue
		}
		a, m, h := v[2], v[1], v[3]
		if arp {
			if len(v) < 6 || !isLANBridge(v[5]) || v[2] == "0x0" {
				continue
			}
			a, m, h = v[0], v[3], ""
		}
		mac, e := net.ParseMAC(m)
		if e != nil || len(mac) != 6 || net.ParseIP(a) == nil {
			continue
		}
		if h == "*" {
			h = ""
		}
		d[a] = Device{a, mac.String(), short([]byte(h))}
	}
}
func devices() directory {
	d := directory{}
	for i, path := range []string{"/proc/net/arp", "/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases", "/var/run/dnsmasq.leases"} {
		if f, e := os.Open(path); e == nil {
			d.read(f, i == 0)
			f.Close()
		}
	}
	return d
}
func (d directory) label(p *Packet, client string) {
	a, m := p.Src, p.SM
	_, src := d[a]
	_, dst := d[p.Dst]
	if client != "" && (client == p.Dst || client == p.DM) || client == "" && !src && (dst || net.ParseIP(p.Dst).IsPrivate() && !net.ParseIP(a).IsPrivate() || isLANBridge(p.Iface) && p.Dir == "out" && !net.ParseIP(p.Dst).IsMulticast()) {
		a, m = p.Dst, p.DM
	}
	if a == "0.0.0.0" {
		a = m
	}
	v := d[a]
	if v.IP == "" {
		v = Device{a, m, d[m].Name}
	}
	if p.Host != "" && m == p.SM {
		v.Name = p.Host
	}
	if (len(d) < 512 || d[a].IP != "") && (net.ParseIP(a).IsPrivate() || p.Host != "" || isLANBridge(p.Iface)) {
		d[a] = v
	}
	p.Device = a
	if v.Name != "" {
		p.Device = v.Name + " · " + a
	}
}

type Status struct {
	Running                      bool
	Count, Bytes, Issues, Total  int
	Reason, TopDevice, TopDomain string
	Session                      int
	Config                       Config
}
type engine struct {
	sync.Mutex
	Status
	ring
	stop    context.CancelFunc
	done    chan struct{}
	open    func(Config) (PacketSource, error)
	dir     directory
	alert   func()
	summary *summaryReporter
}

func (e *engine) buildSummary() summaryPayload {
	e.Lock()
	s := e.Status
	maxBytes := e.ring.maxBytes
	e.Unlock()
	state := "idle"
	label := "空闲"
	if s.Running {
		state = "running"
		label = "抓包中"
	}
	iface := s.Config.Iface
	if iface == "" {
		iface = lanBridge()
	}
	pct := 0
	if maxBytes > 0 && s.Bytes > 0 {
		pct = min(100, s.Bytes*100/maxBytes)
	}
	return summaryPayload{
		Text: fmt.Sprintf("%s（%s）· %d 包 · 异常 %d · 环 %d%%", label, iface, s.Total, s.Issues, pct),
		Metrics: map[string]string{
			"state":      state,
			"iface":      iface,
			"packets":    strconv.Itoa(s.Total),
			"ring_pct":   fmt.Sprintf("%d%%", pct),
			"ring_bytes": strconv.Itoa(s.Bytes),
			"issues":     strconv.Itoa(s.Issues),
		},
	}
}

func (e *engine) start(c Config) error {
	if err := c.check(); err != nil {
		return err
	}
	e.Lock()
	if e.Running {
		e.Unlock()
		return errors.New("已有抓包任务")
	}
	s, err := e.open(c)
	if err != nil {
		e.Unlock()
		return err
	}
	if e.dir == nil {
		e.dir = directory{}
	}
	e.Status = Status{Running: true, Config: c, Session: e.Session + 1}
	e.ring = ring{rows: make([]Packet, c.Limit), maxBytes: c.MiB << 20}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(c.Seconds)*time.Second)
	e.stop = cancel
	e.done = make(chan struct{})
	sum := e.summary
	e.Unlock()
	go e.run(ctx, s, c)
	sum.trigger()
	return nil
}
func (e *engine) halt() {
	e.Lock()
	done := e.done
	if e.Running {
		e.stop()
	}
	e.Unlock()
	if done != nil {
		<-done
	}
}
func (e *engine) reset() bool {
	e.Lock()
	if e.Running {
		e.Unlock()
		return false
	}
	e.ring = ring{}
	e.Status = Status{Session: e.Session + 1}
	e.dir = directory{}
	sum := e.summary
	e.Unlock()
	sum.trigger()
	return true
}
func (e *engine) run(ctx context.Context, s PacketSource, c Config) {
	reason := "已停止"
	defer func() {
		s.Close()
		e.Lock()
		e.stop()
		e.Running = false
		e.Reason = reason
		close(e.done)
		sum := e.summary
		e.Unlock()
		sum.trigger()
	}()
	t := tracker{}
	dev, domains := map[string]int{}, map[string]int{}
	var burst []time.Time
	sent := false
	for {
		f, err := s.Next(ctx)
		if ctx.Err() != nil {
			if ctx.Err() == context.DeadlineExceeded {
				reason = "达到时长上限"
			}
			return
		}
		if err != nil {
			if err != io.EOF {
				reason = err.Error()
			}
			return
		}
		p, ok := decode(f)
		if !ok {
			continue
		}
		t.observe(&p)
		if !c.matches(p) {
			continue
		}
		e.Lock()
		e.dir.label(&p, c.Client)
		e.Total++
		p.ID = e.Total
		full := e.add(p)
		e.Count = e.count
		e.Bytes = e.used
		if p.Issue != "" {
			e.Issues++
		}
		dev[p.Device]++
		if dev[p.Device] > dev[e.TopDevice] {
			e.TopDevice = p.Device
		}
		if p.Domain != "" {
			domains[p.Domain]++
			if domains[p.Domain] > domains[e.TopDomain] {
				e.TopDomain = p.Domain
			}
		}
		sum := e.summary
		e.Unlock()
		sum.trigger()
		if c.Notify && !sent && (p.Issue == "RST" || p.Proto == "DNS" && p.response && p.Issue != "") {
			for len(burst) > 0 && p.At.Sub(burst[0]) > 10*time.Second {
				burst = burst[1:]
			}
			burst = append(burst, p.At)
			if len(burst) >= 5 {
				sent = true
				go e.alert()
			}
		}
		if full {
			reason = "达到容量上限"
			return
		}
	}
}
