// Package engine 执行探针巡检、判定、调度与告警通知。
package engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/steven754/InkProbe/internal/store"
)

type Engine struct {
	Store *store.Store
	mu    sync.Mutex
	state map[string]bool // probeID -> last OK (known)
	known map[string]bool
	due   map[string]time.Time
	busy  map[string]bool
}

func New(st *store.Store) *Engine {
	return &Engine{Store: st, state: map[string]bool{}, known: map[string]bool{}, due: map[string]time.Time{}, busy: map[string]bool{}}
}

func (e *Engine) Start() {
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for range t.C {
			now := time.Now()
			for _, p := range e.Store.Probes() {
				if !p.Enabled {
					continue
				}
				e.mu.Lock()
				d, ok := e.due[p.ID]
				busy := e.busy[p.ID]
				if !ok {
					// 首次：错峰 2 秒内开始
					e.due[p.ID] = now.Add(time.Duration(len(p.ID)%5) * time.Second)
					e.mu.Unlock()
					continue
				}
				if now.Before(d) || busy {
					e.mu.Unlock()
					continue
				}
				e.busy[p.ID] = true
				interval := p.IntervalSec
				if interval < 30 {
					interval = 30
				}
				e.due[p.ID] = now.Add(time.Duration(interval) * time.Second)
				e.mu.Unlock()
				go func(p store.Probe) {
					defer func() { e.mu.Lock(); delete(e.busy, p.ID); e.mu.Unlock() }()
					e.Run(p)
				}(p)
			}
		}
	}()
}

// Run 执行一次巡检（含重试），落记录，状态变化时告警。
func (e *Engine) Run(p store.Probe) store.Record {
	attempts := p.Retries + 1
	if attempts < 1 {
		attempts = 1
	}
	if attempts > 6 {
		attempts = 6
	}
	var rec store.Record
	for i := 1; i <= attempts; i++ {
		rec = e.checkOnce(p)
		rec.Attempts = i
		if rec.OK {
			break
		}
		if i < attempts {
			time.Sleep(2 * time.Second)
		}
	}
	rec.At = time.Now()
	_ = e.Store.AddRecord(rec)

	e.mu.Lock()
	prev, known := e.state[p.ID], e.known[p.ID]
	e.state[p.ID] = rec.OK
	e.known[p.ID] = true
	e.mu.Unlock()
	if p.Notify && (!known && !rec.OK || known && prev != rec.OK) {
		kind := "down"
		if rec.OK {
			kind = "recover"
		}
		e.notify(p, kind, rec)
	}
	return rec
}

func (e *Engine) checkOnce(p store.Probe) store.Record {
	start := time.Now()
	rec := store.Record{ProbeID: p.ID, ProbeName: p.Name, Type: p.Type}
	timeout := time.Duration(p.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	var err error
	switch p.Type {
	case "tcp":
		err = checkTCP(p, timeout, &rec)
	case "cert":
		err = checkCert(p, timeout, &rec)
	default: // page / api
		err = checkHTTP(p, timeout, &rec)
	}
	rec.Ms = time.Since(start).Milliseconds()
	if err != nil {
		rec.OK = false
		if rec.Message == "" {
			rec.Message = err.Error()
		}
		return rec
	}
	if p.MaxMs > 0 && rec.Ms > int64(p.MaxMs) {
		rec.OK = false
		rec.Message = fmt.Sprintf("响应 %d ms 超过阈值 %d ms", rec.Ms, p.MaxMs)
		return rec
	}
	rec.OK = true
	if rec.Message == "" {
		rec.Message = "正常"
	}
	return rec
}

func checkTCP(p store.Probe, timeout time.Duration, rec *store.Record) error {
	addr := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			rec.Message = "连接超时 " + addr
		} else if strings.Contains(err.Error(), "refused") {
			rec.Message = "连接被拒绝 " + addr
		} else {
			rec.Message = "连接失败：" + err.Error()
		}
		return err
	}
	_ = conn.Close()
	rec.Message = "端口连通 " + addr
	return nil
}

func hostPortOf(p store.Probe) (string, string, error) {
	if p.Host != "" {
		port := p.Port
		if port == 0 {
			port = 443
		}
		return p.Host, strconv.Itoa(port), nil
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Hostname() == "" {
		return "", "", fmt.Errorf("证书探针需要填写域名或 https 地址")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return u.Hostname(), port, nil
}

func checkCert(p store.Probe, timeout time.Duration, rec *store.Record) error {
	host, port, err := hostPortOf(p)
	if err != nil {
		return err
	}
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, port), &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		rec.Message = "证书校验/连接失败：" + err.Error()
		return err
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return fmt.Errorf("未取得证书")
	}
	days := int(time.Until(certs[0].NotAfter).Hours() / 24)
	warn := p.CertWarnDays
	if warn <= 0 {
		warn = 14
	}
	rec.Message = fmt.Sprintf("证书剩余 %d 天（到期 %s）", days, certs[0].NotAfter.Format("2006-01-02"))
	if days < warn {
		return fmt.Errorf("%s，低于提醒阈值 %d 天", rec.Message, warn)
	}
	return nil
}

func parseExpect(s string) (lo, hi int, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 200, 399, true
	}
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		lo, e1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		hi, e2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		return lo, hi, e1 == nil && e2 == nil
	}
	v, err := strconv.Atoi(s)
	return v, v, err == nil
}

func checkHTTP(p store.Probe, timeout time.Duration, rec *store.Record) error {
	method := strings.ToUpper(strings.TrimSpace(p.Method))
	if p.Type == "page" || method == "" {
		method = "GET"
	}
	var body io.Reader
	if p.Body != "" && method != "GET" {
		body = strings.NewReader(p.Body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, p.URL, body)
	if err != nil {
		return fmt.Errorf("地址无效：%v", err)
	}
	req.Header.Set("User-Agent", "InkProbe/0.1.1")
	for _, line := range strings.Split(p.Headers, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		rec.Message = "请求失败：" + err.Error()
		return err
	}
	defer resp.Body.Close()
	rec.StatusCode = resp.StatusCode
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	text := string(b)
	lo, hi, ok := parseExpect(p.ExpectStatus)
	if !ok {
		return fmt.Errorf("期望状态码格式不对（应如 200 或 200-299）")
	}
	if resp.StatusCode < lo || resp.StatusCode > hi {
		rec.Message = fmt.Sprintf("状态码 %d，不在期望 %s 内", resp.StatusCode, p.ExpectStatus)
		return fmt.Errorf("%s", rec.Message)
	}
	if p.Contains != "" && !strings.Contains(text, p.Contains) {
		rec.Message = "内容未包含「" + p.Contains + "」"
		return fmt.Errorf("%s", rec.Message)
	}
	if p.NotContains != "" && strings.Contains(text, p.NotContains) {
		rec.Message = "内容不应包含「" + p.NotContains + "」"
		return fmt.Errorf("%s", rec.Message)
	}
	if p.Regex != "" {
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return fmt.Errorf("正则无效：%v", err)
		}
		if !re.MatchString(text) {
			rec.Message = "内容未匹配正则 " + p.Regex
			return fmt.Errorf("%s", rec.Message)
		}
	}
	if p.JSONPath != "" {
		val, found := JSONPath(text, p.JSONPath)
		if !found {
			rec.Message = "JSONPath " + p.JSONPath + " 未找到"
			return fmt.Errorf("%s", rec.Message)
		}
		if p.JSONExpect != "" && fmt.Sprintf("%v", val) != p.JSONExpect {
			rec.Message = fmt.Sprintf("JSONPath %s = %v，期望 %s", p.JSONPath, val, p.JSONExpect)
			return fmt.Errorf("%s", rec.Message)
		}
		rec.Message = fmt.Sprintf("状态码 %d，%s=%v", resp.StatusCode, p.JSONPath, val)
		return nil
	}
	rec.Message = fmt.Sprintf("状态码 %d 正常", resp.StatusCode)
	return nil
}

// JSONPath 支持 $.a.b[0].c 简单路径。
func JSONPath(text, path string) (any, bool) {
	var root any
	if err := json.Unmarshal([]byte(text), &root); err != nil {
		return nil, false
	}
	path = strings.TrimSpace(path)
	path = strings.TrimPrefix(path, "$")
	cur := root
	for len(path) > 0 {
		if path[0] == '.' {
			path = path[1:]
			end := strings.IndexAny(path, ".[")
			var key string
			if end < 0 {
				key, path = path, ""
			} else {
				key, path = path[:end], path[end:]
			}
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			cur, ok = m[key]
			if !ok {
				return nil, false
			}
		} else if path[0] == '[' {
			end := strings.Index(path, "]")
			if end < 0 {
				return nil, false
			}
			idx, err := strconv.Atoi(path[1:end])
			if err != nil {
				return nil, false
			}
			arr, ok := cur.([]any)
			if !ok || idx < 0 || idx >= len(arr) {
				return nil, false
			}
			cur = arr[idx]
			path = path[end+1:]
		} else {
			return nil, false
		}
	}
	// 数字整数化显示
	if f, ok := cur.(float64); ok && f == float64(int64(f)) {
		return int64(f), true
	}
	return cur, true
}

func SendEmail(st store.Settings, subject, text string) error {
	port := st.SMTPPort
	if port == 0 {
		port = 465
	}
	from := st.SMTPFrom
	if from == "" {
		from = st.SMTPUser
	}
	addr := net.JoinHostPort(st.SMTPHost, strconv.Itoa(port))
	msg := []byte("From: " + from + "\r\nTo: " + st.SMTPTo + "\r\nSubject: " + subject + "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + text + "\r\n")
	var auth smtp.Auth
	if st.SMTPUser != "" {
		auth = smtp.PlainAuth("", st.SMTPUser, st.SMTPPass, st.SMTPHost)
	}
	to := []string{}
	for _, x := range strings.Split(st.SMTPTo, ",") {
		if x = strings.TrimSpace(x); x != "" {
			to = append(to, x)
		}
	}
	if st.SMTPTLS == "tls" {
		conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: st.SMTPHost, MinVersion: tls.VersionTLS12})
		if err != nil {
			return err
		}
		c, err := smtp.NewClient(conn, st.SMTPHost)
		if err != nil {
			return err
		}
		defer c.Close()
		if auth != nil {
			if err := c.Auth(auth); err != nil {
				return err
			}
		}
		if err := c.Mail(from); err != nil {
			return err
		}
		for _, rcpt := range to {
			if err := c.Rcpt(rcpt); err != nil {
				return err
			}
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write(msg); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		return c.Quit()
	}
	if st.SMTPTLS == "starttls" {
		c, err := smtp.Dial(addr)
		if err != nil {
			return err
		}
		defer c.Close()
		if err := c.StartTLS(&tls.Config{ServerName: st.SMTPHost, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
		if auth != nil {
			if err := c.Auth(auth); err != nil {
				return err
			}
		}
		if err := c.Mail(from); err != nil {
			return err
		}
		for _, rcpt := range to {
			if err := c.Rcpt(rcpt); err != nil {
				return err
			}
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write(msg); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		return c.Quit()
	}
	return smtp.SendMail(addr, auth, from, to, msg)
}
