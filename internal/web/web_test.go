package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/steven754/InkProbe/internal/engine"
	"github.com/steven754/InkProbe/internal/store"
)

func req(h http.Handler, method, path, body string, gateway bool, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	if gateway {
		GatewayMiddleware(h).ServeHTTP(rec, r)
	} else {
		h.ServeHTTP(rec, r)
	}
	return rec
}

func TestAdminOnlyAndCRUD(t *testing.T) {
	st := store.New(t.TempDir())
	h := New(st, engine.New(st), "0.1.1")
	mux := http.NewServeMux()
	h.Register(mux, "")
	admin := map[string]string{"X-Trim-Isadmin": "true", "X-Trim-Username": "steven"}
	if rec := req(mux, "GET", "/api/state", "", false, admin); rec.Code != 403 {
		t.Fatalf("non-gateway should 403, got %d", rec.Code)
	}
	if rec := req(mux, "GET", "/api/state", "", true, map[string]string{"X-Trim-Isadmin": "false"}); rec.Code != 403 {
		t.Fatalf("non-admin should 403, got %d", rec.Code)
	}
	// 目标服务
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("healthy"))
	}))
	defer target.Close()
	body, _ := json.Marshal(map[string]any{"name": "测试页", "type": "page", "url": target.URL, "expectStatus": "200", "contains": "healthy", "intervalSec": 60, "timeoutSec": 5, "enabled": false, "notify": true})
	rec := req(mux, "POST", "/api/probes", string(body), true, admin)
	if rec.Code != 200 {
		t.Fatalf("create probe %d %s", rec.Code, rec.Body.String())
	}
	var p store.Probe
	_ = json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&p)
	// 立即巡检
	rec = req(mux, "POST", "/api/probes/check", `{"id":"`+p.ID+`"}`, true, admin)
	var record store.Record
	_ = json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&record)
	if !record.OK {
		t.Fatalf("check should ok %+v", record)
	}
	// 复制/停用切换/删除
	if rec := req(mux, "POST", "/api/probes/copy", `{"id":"`+p.ID+`"}`, true, admin); rec.Code != 200 {
		t.Fatalf("copy %d", rec.Code)
	}
	if len(st.Probes()) != 2 {
		t.Fatalf("expected 2 probes")
	}
	// 导出导入
	rec = req(mux, "GET", "/api/export", "", true, admin)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "测试页") {
		t.Fatalf("export bad")
	}
	// 设置密码掩码
	_ = st.SaveSettings(store.Settings{SMTPHost: "smtp.example.com", SMTPPass: "secret", DefaultSec: 300, RetentionDays: 30,
		TelegramBotToken: "tg-secret", BarkKey: "bark-secret", ServerChanSendKey: "sc-secret",
		PushPlusToken: "pp-secret", NtfyToken: "ntfy-secret",
		AliyunSMSAccessKeySecret: "ali-secret", TencentSMSSecretKey: "tx-secret"})
	rec = req(mux, "GET", "/api/state", "", true, admin)
	for _, leak := range []string{"secret"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("secret leaked in state: %s", leak)
		}
	}
	// 掩码保存不清空已存密钥
	rec = req(mux, "POST", "/api/settings", `{"telegramBotToken":"********","barkKey":"********","defaultSec":300,"retentionDays":30}`, true, admin)
	if rec.Code != 200 || st.Settings().TelegramBotToken != "tg-secret" || st.Settings().BarkKey != "bark-secret" {
		t.Fatalf("masked save cleared secrets: %d %+v", rec.Code, st.Settings())
	}
	// 未填全的渠道测试应报错而非发送
	rec = req(mux, "POST", "/api/settings/test-notify", `{"channel":"telegram"}`, true, admin)
	if rec.Code != 400 {
		t.Fatalf("test-notify unconfigured should 400 got %d", rec.Code)
	}
}

func TestDirectPortPasswordAuth(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir)
	h := New(st, engine.New(st), "0.1.1")
	h.DataDir = dir
	mux := http.NewServeMux()
	h.Register(mux, "")
	// 未设密码：直连 API 401，伪造网关头无效
	if rec := req(mux, "GET", "/api/state", "", false, map[string]string{"X-Trim-Isadmin": "true"}); rec.Code != 403 {
		t.Fatalf("no marker should 403 got %d", rec.Code)
	}
	direct := func(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		DirectMiddleware(mux).ServeHTTP(rec, r)
		return rec
	}
	if rec := direct("GET", "/api/state", "", map[string]string{"X-Trim-Isadmin": "true"}); rec.Code != 401 {
		t.Fatalf("direct forged header should 401 got %d", rec.Code)
	}
	if err := SetPasswordFile(dir, "secret123"); err != nil {
		t.Fatal(err)
	}
	if rec := direct("POST", "/api/login", `{"password":"wrong"}`, nil); rec.Code != 401 {
		t.Fatalf("wrong pw 401 got %d", rec.Code)
	}
	rec := direct("POST", "/api/login", `{"password":"secret123"}`, nil)
	if rec.Code != 200 {
		t.Fatalf("login %d", rec.Code)
	}
	cookie := rec.Header().Get("Set-Cookie")
	if !strings.Contains(cookie, "inkprobe_session=") {
		t.Fatalf("no session cookie")
	}
	token := strings.Split(strings.Split(cookie, "inkprobe_session=")[1], ";")[0]
	if rec := direct("GET", "/api/state", "", map[string]string{"Cookie": "inkprobe_session=" + token}); rec.Code != 200 {
		t.Fatalf("session state %d", rec.Code)
	}
}
