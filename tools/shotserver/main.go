// shotserver 仅供本地截图/调试：演示数据挂到 127.0.0.1 并注入管理员头。不进 FPK。
package main

import (
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"os"
	"time"

	"github.com/steven754/InkProbe/internal/engine"
	"github.com/steven754/InkProbe/internal/store"
	"github.com/steven754/InkProbe/internal/web"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18101", "listen address")
	flag.Parse()
	dir, err := os.MkdirTemp("", "inkprobe-shot")
	if err != nil {
		log.Fatal(err)
	}
	st := store.New(dir)
	now := time.Now()
	type seed struct {
		p      store.Probe
		ok     bool
		code   int
		ms     int64
		msg    string
		agoSec int
	}
	seeds := []seed{
		{store.Probe{Name: "飞牛桌面", Type: "page", Group: "家庭服务", URL: "https://nas.example.com/", ExpectStatus: "200", IntervalSec: 60, TimeoutSec: 10, Enabled: true, Notify: true}, true, 200, 142, "状态码 200 正常", 12},
		{store.Probe{Name: "墨舱接口", Type: "api", Group: "家庭服务", URL: "https://nas.example.com/api/containers/health", Method: "GET", ExpectStatus: "200", JSONPath: "$.status", JSONExpect: "ok", IntervalSec: 30, TimeoutSec: 10, Enabled: true, Notify: true}, true, 200, 38, "状态码 200，$.status=ok", 12},
		{store.Probe{Name: "穿透隧道", Type: "api", URL: "https://tunnel.example.com/ping", Method: "GET", ExpectStatus: "200", IntervalSec: 60, TimeoutSec: 10, Enabled: true, Notify: true}, true, 200, 96, "状态码 200 正常", 31},
		{store.Probe{Name: "RustDesk 中继端口", Type: "tcp", Host: "relay.example.com", Port: 21117, IntervalSec: 60, TimeoutSec: 5, Enabled: true, Notify: true}, true, 0, 18, "端口连通 relay.example.com:21117", 20},
		{store.Probe{Name: "DNS 解析服务", Type: "api", URL: "https://nas.example.com/api/records?domain=example.com", Method: "GET", ExpectStatus: "200", IntervalSec: 300, TimeoutSec: 10, Enabled: true, Notify: true}, true, 200, 211, "状态码 200 正常", 44},
		{store.Probe{Name: "远程桌面中继", Type: "page", URL: "https://relay.example.com/", ExpectStatus: "200", IntervalSec: 60, TimeoutSec: 10, Retries: 2, Enabled: true, Notify: true}, false, 503, 10000, "状态码 503，不在期望 200 内", 60},
		{store.Probe{Name: "博客首页", Type: "page", URL: "https://blog.example.com/", ExpectStatus: "200", MaxMs: 300, IntervalSec: 300, TimeoutSec: 10, Enabled: true, Notify: true}, true, 200, 318, "状态码 200 正常", 120},
		{store.Probe{Name: "数据库端口", Type: "tcp", Host: "192.168.1.10", Port: 5432, IntervalSec: 300, TimeoutSec: 5, Enabled: true, Notify: true}, false, 0, 3, "连接被拒绝 192.168.1.10:5432", 60},
		{store.Probe{Name: "域名证书", Type: "cert", Host: "example.com", Port: 443, CertWarnDays: 14, IntervalSec: 21600, TimeoutSec: 10, Enabled: true, Notify: true}, true, 0, 86, "证书剩余 46 天（到期 2027-02-11）", 3600},
	}
	rnd := rand.New(rand.NewSource(7))
	for _, sd := range seeds {
		p, _ := st.UpsertProbe(sd.p)
		recs := []store.Record{}
		for i := 24; i >= 1; i-- {
			at := now.Add(-time.Duration(i) * time.Hour).Add(time.Duration(rnd.Intn(600)) * time.Second)
			ok := !(sd.ok == false && i <= 1) && rnd.Intn(40) != 0
			ms := sd.ms/2 + int64(rnd.Intn(160))
			if ms < 8 {
				ms = 8
			}
			code := sd.code
			msg := "状态码 200 正常"
			if !ok {
				code = 503
				msg = "状态码 503，不在期望 200 内"
			}
			if p.Type == "tcp" {
				code = 0
				msg = sd.msg
			}
			recs = append(recs, store.Record{ProbeID: p.ID, ProbeName: p.Name, Type: p.Type, OK: ok, StatusCode: code, Ms: ms, Message: msg, Attempts: 1, At: at})
		}
		recs = append(recs, store.Record{ProbeID: p.ID, ProbeName: p.Name, Type: p.Type, OK: sd.ok, StatusCode: sd.code, Ms: sd.ms, Message: sd.msg, Attempts: 1, At: now.Add(-time.Duration(sd.agoSec) * time.Second)})
		st.Seed(store.Probe{}, recs, nil)
		// Seed 会追加一个空探针，清理：直接用新 store 文件不可行，改在下方过滤无效——见 web 层忽略空名探针不成立，
		// 因此这里改为逐条 AddRecord 语义已由 Seed 完成，空探针在截图前由 load 过滤名称为空。
		_ = p
	}
	// 删除 Seed 注入的空探针
	probes := st.Probes()
	for _, p := range probes {
		if p.Name == "" {
			_ = st.DeleteProbe(p.ID)
		}
	}
	_ = st.AddAlert(store.Alert{ProbeName: "远程桌面中继", Kind: "down", Message: "状态码 503，不在期望 200 内", Channels: "告警中心、Webhook", At: now.Add(-time.Minute)})
	_ = st.AddAlert(store.Alert{ProbeName: "数据库端口", Kind: "down", Message: "连接被拒绝 192.168.1.10:5432", Channels: "告警中心、Webhook", At: now.Add(-time.Minute)})
	_ = st.AddAlert(store.Alert{ProbeName: "穿透隧道", Kind: "recover", Message: "状态码 200 正常", Channels: "告警中心、Webhook", At: now.Add(-38 * time.Minute)})
	_ = st.SaveSettings(store.Settings{
		WebhookType: "wecom", WebhookURL: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=demo",
		DefaultSec: 300, RetentionDays: 30, SMTPPort: 465, SMTPTLS: "tls",
		SMTPHost: "smtp.example.com", SMTPUser: "probe@example.com", SMTPPass: "demo-pass", SMTPTo: "me@example.com",
		TelegramBotToken: "123456:demo-token", TelegramChatID: "123456789",
		BarkKey: "demo-bark-key", BarkGroup: "墨探",
		ServerChanSendKey: "SCTdemo", PushPlusToken: "demo-pushplus-token", PushPlusChannel: "wechat",
		NtfyTopic:            "inkprobe-demo-xxxxxx",
		AliyunSMSAccessKeyID: "LTAIdemo", AliyunSMSAccessKeySecret: "demo-secret", AliyunSMSSignName: "墨探提醒",
		AliyunSMSTemplateCode: "SMS_123456789", AliyunSMSPhoneNumbers: "13800000000", AliyunSMSTemplateParam: `{"content":"{title}"}`,
		TencentSMSSecretID: "AKIDdemo", TencentSMSSecretKey: "demo-secret", TencentSMSSdkAppID: "1400000000",
		TencentSMSSignName: "墨探提醒", TencentSMSTemplateID: "1234567", TencentSMSPhoneNumbers: "13800000000",
		TencentSMSTemplateParams: "{title}",
	})
	h := web.New(st, engine.New(st), "0.1.1")
	mux := http.NewServeMux()
	h.Register(mux, "")
	inject := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Trim-Isadmin", "true")
		r.Header.Set("X-Trim-Username", "steven")
		mux.ServeHTTP(w, r)
	})
	fmt.Printf("shotserver on http://%s data=%s\n", *addr, dir)
	log.Fatal(http.ListenAndServe(*addr, web.RecoverMiddleware(web.GatewayMiddleware(inject))))
}
