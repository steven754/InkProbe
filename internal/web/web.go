// Package web 提供墨探的网关 Web 界面与 API。仅飞牛管理员，无应用密码。
package web

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/steven754/InkProbe/internal/engine"
	"github.com/steven754/InkProbe/internal/store"
)

//go:embed index.html
var indexHTML []byte

//go:embed icon.png
var iconPNG []byte

type Handler struct {
	Store      *store.Store
	Engine     *engine.Engine
	Version    string
	DataDir    string
	DirectPort int
	IPv6       bool
	sessionsMu sync.Mutex
	sessions   map[string]time.Time
}

func New(st *store.Store, eng *engine.Engine, version string) *Handler {
	return &Handler{Store: st, Engine: eng, Version: version, sessions: map[string]time.Time{}}
}

type gatewayKey struct{}
type directKey struct{}

func RecoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("警告：请求 %s %s panic 已恢复：%v", r.Method, r.URL.Path, rec)
				http.Error(w, "墨探内部错误（已记录日志），请刷新重试", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func GatewayMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), gatewayKey{}, true)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// DirectMiddleware 标记请求来自独立端口入口，该入口不信任网关身份头，必须密码登录。
func DirectMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), directKey{}, true)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *Handler) sessionOK(r *http.Request) bool {
	c, err := r.Cookie("inkprobe_session")
	if err != nil || c.Value == "" {
		return false
	}
	h.sessionsMu.Lock()
	defer h.sessionsMu.Unlock()
	exp, ok := h.sessions[c.Value]
	if !ok || time.Now().After(exp) {
		delete(h.sessions, c.Value)
		return false
	}
	return true
}

func (h *Handler) auth(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(gatewayKey{}) == true {
			isAdmin := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Trim-Isadmin")))
			if isAdmin != "true" && isAdmin != "1" {
				http.Error(w, "墨探仅飞牛管理员可用。", http.StatusForbidden)
				return
			}
			fn(w, r)
			return
		}
		if r.Context().Value(directKey{}) == true {
			if h.sessionOK(r) {
				fn(w, r)
				return
			}
			if strings.Contains(r.URL.Path, "/api/") {
				writeErr(w, http.StatusUnauthorized, "请先登录")
				return
			}
			fn(w, r) // 页面本身由前端显示登录框
			return
		}
		http.Error(w, "墨探请从飞牛桌面打开，或经独立端口登录。", http.StatusForbidden)
	}
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	if r.Context().Value(directKey{}) != true {
		writeErr(w, 400, "网关入口无需登录")
		return
	}
	var b struct {
		Password string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&b)
	if !hasPassword(h.DataDir) {
		writeErr(w, 400, "尚未设置独立端口密码，请先从飞牛桌面打开墨探，在设置里设置密码")
		return
	}
	if !verifyPassword(h.DataDir, b.Password) {
		writeErr(w, http.StatusUnauthorized, "密码不正确")
		return
	}
	token := newToken()
	h.sessionsMu.Lock()
	h.sessions[token] = time.Now().Add(7 * 24 * time.Hour)
	h.sessionsMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "inkprobe_session", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 7 * 24 * 3600})
	writeJSON(w, map[string]bool{"ok": true})
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("inkprobe_session"); err == nil {
		h.sessionsMu.Lock()
		delete(h.sessions, c.Value)
		h.sessionsMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "inkprobe_session", Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
	writeJSON(w, map[string]bool{"ok": true})
}

func (h *Handler) changePassword(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	_ = json.NewDecoder(r.Body).Decode(&b)
	if len(b.New) < 6 {
		writeErr(w, 400, "新密码至少 6 位")
		return
	}
	// 直连入口改密需验当前密码；网关管理员可直接重置
	if r.Context().Value(gatewayKey{}) != true && hasPassword(h.DataDir) && !verifyPassword(h.DataDir, b.Current) {
		writeErr(w, http.StatusUnauthorized, "当前密码不正确")
		return
	}
	if err := SetPasswordFile(h.DataDir, b.New); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}
func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (h *Handler) Register(mux *http.ServeMux, prefix string) {
	p := strings.TrimSuffix(prefix, "/")
	mux.HandleFunc(p+"/", h.auth(h.index))
	mux.HandleFunc(p+"/api/state", h.auth(h.state))
	mux.HandleFunc(p+"/api/login", h.login)
	mux.HandleFunc(p+"/api/logout", h.auth(h.logout))
	mux.HandleFunc(p+"/api/change-password", h.auth(h.changePassword))
	mux.HandleFunc(p+"/api/probes", h.auth(h.saveProbe))
	mux.HandleFunc(p+"/api/probes/delete", h.auth(h.deleteProbe))
	mux.HandleFunc(p+"/api/probes/toggle", h.auth(h.toggleProbe))
	mux.HandleFunc(p+"/api/probes/copy", h.auth(h.copyProbe))
	mux.HandleFunc(p+"/api/probes/check", h.auth(h.checkProbe))
	mux.HandleFunc(p+"/api/records", h.auth(h.records))
	mux.HandleFunc(p+"/api/alerts", h.auth(h.alerts))
	mux.HandleFunc(p+"/api/settings", h.auth(h.settings))
	mux.HandleFunc(p+"/api/settings/test-webhook", h.auth(h.testWebhook))
	mux.HandleFunc(p+"/api/settings/test-email", h.auth(h.testEmail))
	mux.HandleFunc(p+"/api/settings/test-notify", h.auth(h.testNotify))
	mux.HandleFunc(p+"/api/export", h.auth(h.export))
	mux.HandleFunc(p+"/api/import", h.auth(h.importProbes))
	mux.HandleFunc(p+"/icon.png", h.auth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(iconPNG)
	}))
}

func (h *Handler) index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

type probeView struct {
	store.Probe
	Last     *store.Record `json:"last,omitempty"`
	Avail24  float64       `json:"avail24"`
	HasAvail bool          `json:"hasAvail"`
	Spark    []int64       `json:"spark,omitempty"`
}

func (h *Handler) state(w http.ResponseWriter, r *http.Request) {
	probes := h.Store.Probes()
	now := time.Now()
	recs24 := h.Store.AllRecordsSince(now.Add(-24 * time.Hour))
	recs7 := h.Store.AllRecordsSince(now.Add(-7 * 24 * time.Hour))
	avail := func(recs []store.Record, id string) (float64, bool) {
		ok, n := 0, 0
		for _, x := range recs {
			if id == "" || x.ProbeID == id {
				n++
				if x.OK {
					ok++
				}
			}
		}
		if n == 0 {
			return 0, false
		}
		return float64(ok) * 100 / float64(n), true
	}
	views := []probeView{}
	okCount, downCount, unknown := 0, 0, 0
	var msSum int64
	msN := 0
	for _, p := range probes {
		v := probeView{Probe: p}
		if last, ok := h.Store.LastRecord(p.ID); ok {
			l := last
			v.Last = &l
			if last.OK {
				okCount++
			} else {
				downCount++
			}
			msSum += last.Ms
			msN++
		} else {
			unknown++
		}
		v.Avail24, v.HasAvail = avail(recs24, p.ID)
		// spark: 最近 24 条耗时（旧->新）
		recent := h.Store.Records(p.ID, 24)
		for i := len(recent) - 1; i >= 0; i-- {
			v.Spark = append(v.Spark, recent[i].Ms)
		}
		views = append(views, v)
	}
	// 趋势：24 小时每小时平均耗时 + 可用率
	type bucket struct {
		Hour  string  `json:"hour"`
		AvgMs float64 `json:"avgMs"`
		Avail float64 `json:"avail"`
		N     int     `json:"n"`
	}
	trend := []bucket{}
	for i := 23; i >= 0; i-- {
		start := now.Add(-time.Duration(i+1) * time.Hour)
		end := now.Add(-time.Duration(i) * time.Hour)
		var sum int64
		ok, n := 0, 0
		for _, x := range recs24 {
			if !x.At.Before(start) && x.At.Before(end) {
				sum += x.Ms
				n++
				if x.OK {
					ok++
				}
			}
		}
		b := bucket{Hour: end.Format("15:04"), N: n}
		if n > 0 {
			b.AvgMs = float64(sum) / float64(n)
			b.Avail = float64(ok) * 100 / float64(n)
		}
		trend = append(trend, b)
	}
	avgMs := int64(0)
	if msN > 0 {
		avgMs = msSum / int64(msN)
	}
	a24, has24 := avail(recs24, "")
	a7, has7 := avail(recs7, "")
	st := h.Store.Settings()
	for _, f := range st.SecretFields() {
		if *f != "" {
			*f = "********"
		}
	}
	groups := []string{}
	seen := map[string]bool{}
	for _, p := range probes {
		if p.Group != "" && !seen[p.Group] {
			seen[p.Group] = true
			groups = append(groups, p.Group)
		}
	}
	writeJSON(w, map[string]any{
		"version": h.Version, "probes": views, "groups": groups,
		"stats": map[string]any{"total": len(probes), "ok": okCount, "down": downCount, "unknown": unknown, "avgMs": avgMs, "avail24": a24, "has24": has24, "avail7": a7, "has7": has7},
		"trend": trend, "alerts": h.Store.Alerts(20), "settings": st,
		"records": h.Store.Records("", 50), "directPort": h.DirectPort, "ipv6": h.IPv6, "hasPassword": hasPassword(h.DataDir),
	})
}

func validate(p *store.Probe) string {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return "探针名称不能为空"
	}
	switch p.Type {
	case "page", "api":
		if !strings.HasPrefix(p.URL, "http://") && !strings.HasPrefix(p.URL, "https://") {
			return "页面/接口探针需要 http:// 或 https:// 地址"
		}
	case "tcp":
		if strings.TrimSpace(p.Host) == "" || p.Port < 1 || p.Port > 65535 {
			return "TCP 探针需要主机和 1-65535 端口"
		}
	case "cert":
		if strings.TrimSpace(p.Host) == "" && strings.TrimSpace(p.URL) == "" {
			return "证书探针需要域名或 https 地址"
		}
	default:
		return "探针类型不对"
	}
	if p.IntervalSec < 30 {
		p.IntervalSec = 30
	}
	if p.IntervalSec > 86400 {
		p.IntervalSec = 86400
	}
	if p.TimeoutSec < 1 {
		p.TimeoutSec = 10
	}
	if p.TimeoutSec > 60 {
		p.TimeoutSec = 60
	}
	if p.Retries < 0 {
		p.Retries = 0
	}
	if p.Retries > 5 {
		p.Retries = 5
	}
	return ""
}

func (h *Handler) saveProbe(w http.ResponseWriter, r *http.Request) {
	var p store.Probe
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, 400, "请求格式不对")
		return
	}
	if msg := validate(&p); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	saved, err := h.Store.UpsertProbe(p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if saved.Enabled {
		go h.Engine.Run(saved)
	}
	writeJSON(w, saved)
}

func idBody(r *http.Request) string {
	var b struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&b)
	return b.ID
}

func (h *Handler) deleteProbe(w http.ResponseWriter, r *http.Request) {
	if err := h.Store.DeleteProbe(idBody(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
func (h *Handler) toggleProbe(w http.ResponseWriter, r *http.Request) {
	p, ok := h.Store.Probe(idBody(r))
	if !ok {
		writeErr(w, 404, "探针不存在")
		return
	}
	p.Enabled = !p.Enabled
	saved, _ := h.Store.UpsertProbe(p)
	if saved.Enabled {
		go h.Engine.Run(saved)
	}
	writeJSON(w, saved)
}
func (h *Handler) copyProbe(w http.ResponseWriter, r *http.Request) {
	p, ok := h.Store.Probe(idBody(r))
	if !ok {
		writeErr(w, 404, "探针不存在")
		return
	}
	p.ID = ""
	p.Name += " 副本"
	p.CreatedAt = time.Time{}
	saved, _ := h.Store.UpsertProbe(p)
	writeJSON(w, saved)
}
func (h *Handler) checkProbe(w http.ResponseWriter, r *http.Request) {
	p, ok := h.Store.Probe(idBody(r))
	if !ok {
		writeErr(w, 404, "探针不存在")
		return
	}
	rec := h.Engine.Run(p)
	writeJSON(w, rec)
}
func (h *Handler) records(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	writeJSON(w, h.Store.Records(r.URL.Query().Get("probe"), limit))
}
func (h *Handler) alerts(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, h.Store.Alerts(100))
}
func (h *Handler) settings(w http.ResponseWriter, r *http.Request) {
	var st store.Settings
	if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
		writeErr(w, 400, "请求格式不对")
		return
	}
	if err := h.Store.SaveSettings(st); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// restoreSecrets 测试发送时把掩码/留空的密钥还原为已保存值。
func (h *Handler) restoreSecrets(st *store.Settings) {
	savedSt := h.Store.Settings()
	saved := savedSt.SecretFields()
	for i, f := range st.SecretFields() {
		if *f == "********" || *f == "" {
			*f = *saved[i]
		}
	}
}

func (h *Handler) testChannel(w http.ResponseWriter, st store.Settings, key string) {
	c, ok := engine.ChannelByKey(key)
	if !ok {
		writeErr(w, 400, "通知渠道不对")
		return
	}
	h.restoreSecrets(&st)
	if !c.Configured(st) {
		writeErr(w, 400, "先填全"+c.Name+"的配置再发送测试")
		return
	}
	if err := c.Send(st, "墨探测试通知", "墨探 "+c.Name+" 测试：配置可用。异常与恢复都会这样提醒。"); err != nil {
		writeErr(w, 400, "发送失败："+err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (h *Handler) testWebhook(w http.ResponseWriter, r *http.Request) {
	var st store.Settings
	_ = json.NewDecoder(r.Body).Decode(&st)
	if st.WebhookURL == "" {
		st = h.Store.Settings()
	}
	h.testChannel(w, st, "webhook")
}
func (h *Handler) testEmail(w http.ResponseWriter, r *http.Request) {
	var st store.Settings
	_ = json.NewDecoder(r.Body).Decode(&st)
	h.testChannel(w, st, "email")
}
func (h *Handler) testNotify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		store.Settings
		Channel string `json:"channel"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	h.testChannel(w, body.Settings, body.Channel)
}
func (h *Handler) export(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Disposition", "attachment; filename=inkprobe-probes.json")
	writeJSON(w, map[string]any{"app": "InkProbe", "version": h.Version, "probes": h.Store.Probes()})
}
func (h *Handler) importProbes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Probes []store.Probe `json:"probes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "导入文件格式不对")
		return
	}
	n := 0
	for _, p := range body.Probes {
		p.ID = ""
		p.CreatedAt = time.Time{}
		if validate(&p) != "" {
			continue
		}
		if _, err := h.Store.UpsertProbe(p); err == nil {
			n++
		}
	}
	writeJSON(w, map[string]any{"ok": true, "imported": n, "message": fmt.Sprintf("导入 %d 个探针", n)})
}
