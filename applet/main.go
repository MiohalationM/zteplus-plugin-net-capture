package applet

import (
	"context"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed web/*
var assets embed.FS

func envPort(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	p, err := strconv.Atoi(v)
	if err != nil || p < 1 || p > 65535 {
		return fallback
	}
	return strconv.Itoa(p)
}

func adminAddr() string {
	return net.JoinHostPort("127.0.0.1", envPort("RPKG_ADMIN_PORT", "9122"))
}

func lanBridge() string {
	s := strings.TrimSpace(os.Getenv("RPKG_LAN_BRIDGE"))
	if s == "" || len(s) > 15 || s == "lo" || s == "any" || s[0] == '-' || s[0] == '.' {
		return "br0"
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-' || b == '.') {
			return "br0"
		}
	}
	return s
}

func isLANBridge(name string) bool {
	if name == "" {
		return false
	}
	return name == lanBridge() || strings.HasPrefix(name, "br")
}

var local = &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func notify() {
	token := os.Getenv("RPKG_NOTIFY_TOKEN")
	target, err := url.Parse(os.Getenv("RPKG_NOTIFY_URL"))
	if token == "" || err != nil || target.Scheme != "http" || !net.ParseIP(target.Hostname()).IsLoopback() || target.User != nil {
		return
	}
	req, err := http.NewRequest("POST", target.String(), strings.NewReader(`{"title":"抓包异常","message":"10 秒内出现至少 5 次 TCP RST 或 DNS 失败，请查看抓包分析。","level":"warn","key":"capture-burst"}`))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if res, err := local.Do(req); err == nil {
		res.Body.Close()
	}
}
func status(addr string) {
	res, err := local.Get("http://" + addr + "/api/status")
	if err != nil {
		fmt.Println("服务未运行")
		return
	}
	defer res.Body.Close()
	var s Status
	if json.NewDecoder(res.Body).Decode(&s) != nil {
		fmt.Println("状态不可用")
		return
	}
	state := "空闲"
	if s.Running {
		state = "抓包中"
	} else if s.Reason != "" {
		state = s.Reason
	}
	fmt.Printf("%s · 已抓 %d 包 · 异常 %d · Top 设备 %q · Top 域名 %q\n", state, s.Total, s.Issues, s.TopDevice, s.TopDomain)
}

func pcap(w io.Writer, rows []Packet) error {
	le := binary.LittleEndian
	if err := binary.Write(w, le, [6]uint32{0xa1b2c3d4, 0x00040002, 0, 0, 65535, 1}); err != nil {
		return err
	}
	for _, p := range rows {
		if err := binary.Write(w, le, [4]uint32{uint32(p.At.Unix()), uint32(p.At.Nanosecond() / 1000), uint32(len(p.raw)), uint32(p.Wire)}); err != nil {
			return err
		}
		if _, err := w.Write(p.raw); err != nil {
			return err
		}
	}
	return nil
}
func (e *engine) handler(addr string) http.Handler {
	sub, _ := fs.Sub(assets, "web")
	static := http.FileServer(http.FS(sub))
	busy := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Host != addr {
			http.Error(w, "仅允许宿主访问", 403)
			return
		}
		path := r.URL.Path
		if !strings.HasPrefix(path, "/api/") {
			static.ServeHTTP(w, r)
			return
		}
		write := path == "/api/start" || path == "/api/stop" || path == "/api/clear"
		if write && (r.Method != "POST" || r.Header.Get("X-Capture") != "1") || !write && r.Method != "GET" {
			http.Error(w, "请求方法无效", 405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		out := json.NewEncoder(w)
		switch path {
		case "/api/start":
			var c Config
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
			dec.DisallowUnknownFields()
			if dec.Decode(&c) != nil {
				http.Error(w, "参数错误", 400)
				return
			}
			if err := e.start(c); err != nil {
				http.Error(w, err.Error(), 409)
				return
			}
		case "/api/stop":
			e.halt()
		case "/api/clear":
			if !e.reset() {
				http.Error(w, "请先停止", 409)
				return
			}
		case "/api/options":
			bridge := lanBridge()
			var others []string
			hasBridge := false
			ifs, _ := net.Interfaces()
			for _, i := range ifs {
				if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
					if i.Name == bridge {
						hasBridge = true
					} else {
						others = append(others, i.Name)
					}
				}
			}
			sort.Strings(others)
			list := make([]string, 0, len(others)+2)
			if hasBridge {
				list = append(list, bridge)
			}
			list = append(list, "any")
			list = append(list, others...)
			d := devices()
			e.Lock()
			for a, v := range d {
				if e.dir[a].Name == "" && (len(e.dir) < 512 || e.dir[a].IP != "") {
					e.dir[a] = v
				}
			}
			d = directory{}
			for a, v := range e.dir {
				d[a] = v
			}
			e.Unlock()
			out.Encode(struct {
				Ifaces  []string
				Devices directory
			}{list, d})
			return
		case "/api/packets":
			after, _ := strconv.Atoi(r.URL.Query().Get("after"))
			session, _ := strconv.Atoi(r.URL.Query().Get("session"))
			e.Lock()
			s := e.Status
			if session != s.Session {
				after = 0
			}
			rows := make([]Packet, 0, 250)
			for i := 0; i < e.count && len(rows) < 250; i++ {
				if p := e.at(i); p.ID > after {
					rows = append(rows, p)
				}
			}
			first := 0
			if e.count > 0 {
				first = e.at(0).ID
			}
			e.Unlock()
			out.Encode(struct {
				Status
				First int
				Rows  []Packet
			}{s, first, rows})
			return
		case "/api/detail":
			id, _ := strconv.Atoi(r.URL.Query().Get("id"))
			session, _ := strconv.Atoi(r.URL.Query().Get("session"))
			e.Lock()
			var p Packet
			if session == e.Session && id > e.Total-e.count && id <= e.Total {
				p = e.at(id - 1 - (e.Total - e.count))
			}
			e.Unlock()
			if p.ID == 0 {
				http.NotFound(w, r)
				return
			}
			out.Encode(struct {
				Packet
				Hex string
			}{p, hex.Dump(p.raw)})
			return
		case "/api/export.pcap":
			select {
			case busy <- struct{}{}:
				defer func() { <-busy }()
			default:
				http.Error(w, "正在导出", 429)
				return
			}
			e.Lock()
			rows := make([]Packet, e.count)
			for i := range rows {
				rows[i] = e.at(i)
			}
			e.Unlock()
			w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
			w.Header().Set("Content-Disposition", "attachment; filename=capture.pcap")
			pcap(w, rows)
			return
		case "/api/status":
		default:
			http.NotFound(w, r)
			return
		}
		e.Lock()
		s := e.Status
		e.Unlock()
		out.Encode(s)
	})
}
func Main() {
	fsFlags := flag.NewFlagSet("net-capture", flag.ContinueOnError)
	listen := fsFlags.String("listen", adminAddr(), "HTTP listen address")
	statusOnly := fsFlags.Bool("status", false, "print running capture status and exit")
	if err := fsFlags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}
	if *statusOnly {
		status(*listen)
		return
	}
	e := &engine{open: openSource, dir: devices(), alert: notify}
	e.summary = newSummaryReporterFromEnv(e.buildSummary)
	srv := http.Server{Addr: *listen, Handler: e.handler(*listen), ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16384}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	e.summary.start(ctx)
	go func() { <-ctx.Done(); srv.Close() }()
	err := srv.ListenAndServe()
	e.halt()
	e.summary.stop()
	if err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
