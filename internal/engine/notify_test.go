package engine

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/steven754/InkProbe/internal/store"
)

func jsonServer(t *testing.T, check func(r *http.Request, body []byte), resp string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if check != nil {
			check(r, b)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, resp)
	}))
}

func TestTelegramBarkServerChanPushPlusNtfy(t *testing.T) {
	// Telegram
	srv := jsonServer(t, func(r *http.Request, b []byte) {
		if r.URL.Path != "/botTOKEN123/sendMessage" {
			t.Errorf("telegram path %s", r.URL.Path)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["chat_id"] != "42" || !strings.Contains(m["text"].(string), "异常") {
			t.Errorf("telegram body %s", b)
		}
	}, `{"ok":true}`)
	defer srv.Close()
	if err := SendTelegram(store.Settings{TelegramBotToken: "TOKEN123", TelegramChatID: "42", TelegramAPIURL: srv.URL}, "标题", "探针异常"); err != nil {
		t.Fatal("telegram", err)
	}
	// Telegram 失败不回显 token
	srvBad := jsonServer(t, nil, `{"ok":false,"description":"chat not found"}`)
	defer srvBad.Close()
	err := SendTelegram(store.Settings{TelegramBotToken: "SECRETTOKEN", TelegramChatID: "42", TelegramAPIURL: srvBad.URL}, "t", "x")
	if err == nil || strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Fatalf("telegram err leak/nil: %v", err)
	}

	// Bark
	srv = jsonServer(t, func(r *http.Request, b []byte) {
		if r.URL.Path != "/push" {
			t.Errorf("bark path %s", r.URL.Path)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["device_key"] != "KEY1" || m["title"] != "标题" || m["group"] != "墨探" {
			t.Errorf("bark body %s", b)
		}
	}, `{"code":200,"message":"success"}`)
	defer srv.Close()
	if err := SendBark(store.Settings{BarkServer: srv.URL, BarkKey: "KEY1", BarkGroup: "墨探"}, "标题", "正文"); err != nil {
		t.Fatal("bark", err)
	}

	// Server酱
	srv = jsonServer(t, func(r *http.Request, b []byte) {
		if r.URL.Path != "/SCT123.send" {
			t.Errorf("serverchan path %s", r.URL.Path)
		}
		form, _ := url.ParseQuery(string(b))
		if form.Get("title") != "标题" || form.Get("desp") != "正文" {
			t.Errorf("serverchan form %s", b)
		}
	}, `{"code":0,"message":""}`)
	defer srv.Close()
	if err := SendServerChan(store.Settings{ServerChanSendKey: "SCT123", ServerChanAPIURL: srv.URL}, "标题", "正文"); err != nil {
		t.Fatal("serverchan", err)
	}

	// PushPlus
	srv = jsonServer(t, func(r *http.Request, b []byte) {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["token"] != "PP1" || m["channel"] != "wechat" || m["template"] != "txt" {
			t.Errorf("pushplus body %s", b)
		}
	}, `{"code":200,"msg":"ok"}`)
	defer srv.Close()
	if err := SendPushPlus(store.Settings{PushPlusToken: "PP1", PushPlusAPIURL: srv.URL}, "标题", "正文"); err != nil {
		t.Fatal("pushplus", err)
	}

	// ntfy
	srv = jsonServer(t, func(r *http.Request, b []byte) {
		if r.Header.Get("Authorization") != "Bearer tk_1" {
			t.Errorf("ntfy auth %s", r.Header.Get("Authorization"))
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["topic"] != "inkprobe-x" || m["title"] != "标题" {
			t.Errorf("ntfy body %s", b)
		}
	}, `{"id":"1","topic":"inkprobe-x"}`)
	defer srv.Close()
	if err := SendNtfy(store.Settings{NtfyServer: srv.URL, NtfyTopic: "inkprobe-x", NtfyToken: "tk_1"}, "标题", "正文"); err != nil {
		t.Fatal("ntfy", err)
	}
}

func TestAliyunSMS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("Action") != "SendSms" || q.Get("SignName") != "墨探" || q.Get("TemplateCode") != "SMS_1" ||
			q.Get("PhoneNumbers") != "13800000000,13900000000" {
			t.Errorf("aliyun params %v", q)
		}
		if q.Get("TemplateParam") != `{"content":"墨探告警：x 异常"}` {
			t.Errorf("aliyun template param %s", q.Get("TemplateParam"))
		}
		// 独立复算签名
		params := map[string]string{}
		for k := range q {
			if k != "Signature" {
				params[k] = q.Get(k)
			}
		}
		keys := make([]string, 0, len(params))
		for k := range params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := []string{}
		for _, k := range keys {
			parts = append(parts, aliyunPercentEncode(k)+"="+aliyunPercentEncode(params[k]))
		}
		sts := "GET&%2F&" + aliyunPercentEncode(strings.Join(parts, "&"))
		mac := hmac.New(sha1.New, []byte("SECRET&"))
		mac.Write([]byte(sts))
		want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		if q.Get("Signature") != want {
			t.Errorf("aliyun signature mismatch")
		}
		fmt.Fprint(w, `{"Code":"OK","Message":"OK"}`)
	}))
	defer srv.Close()
	st := store.Settings{
		AliyunSMSAccessKeyID: "AKID", AliyunSMSAccessKeySecret: "SECRET", AliyunSMSSignName: "墨探",
		AliyunSMSTemplateCode: "SMS_1", AliyunSMSPhoneNumbers: "13800000000，13900000000",
		AliyunSMSTemplateParam: `{"content":"{title}"}`, AliyunSMSEndpoint: srv.URL,
	}
	if err := SendAliyunSMS(st, "墨探告警：x 异常", "全文"); err != nil {
		t.Fatal("aliyun sms", err)
	}
}

func TestTencentSMS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-TC-Action") != "SendSms" || r.Header.Get("X-TC-Version") != "2021-01-11" ||
			r.Header.Get("X-TC-Region") != "ap-guangzhou" {
			t.Errorf("tencent headers %v", r.Header)
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "TC3-HMAC-SHA256 Credential=AKID/") || !strings.Contains(auth, "SignedHeaders=content-type;host;x-tc-action") {
			t.Errorf("tencent auth %s", auth)
		}
		b, _ := io.ReadAll(r.Body)
		var m struct {
			PhoneNumberSet   []string `json:"PhoneNumberSet"`
			SmsSdkAppId      string   `json:"SmsSdkAppId"`
			SignName         string   `json:"SignName"`
			TemplateId       string   `json:"TemplateId"`
			TemplateParamSet []string `json:"TemplateParamSet"`
		}
		_ = json.Unmarshal(b, &m)
		if len(m.PhoneNumberSet) != 2 || m.PhoneNumberSet[0] != "+8613800000000" || m.PhoneNumberSet[1] != "+8613900000000" {
			t.Errorf("tencent phones %v", m.PhoneNumberSet)
		}
		if m.SmsSdkAppId != "1400000000" || m.TemplateId != "123456" || len(m.TemplateParamSet) != 1 ||
			m.TemplateParamSet[0] != "墨探告警：x 异常" {
			t.Errorf("tencent body %s", b)
		}
		fmt.Fprint(w, `{"Response":{"SendStatusSet":[{"Code":"Ok","Message":"send success"}]}}`)
	}))
	defer srv.Close()
	st := store.Settings{
		TencentSMSSecretID: "AKID", TencentSMSSecretKey: "SECRET", TencentSMSSdkAppID: "1400000000",
		TencentSMSSignName: "墨探", TencentSMSTemplateID: "123456",
		TencentSMSPhoneNumbers: "13800000000,+8613900000000", TencentSMSEndpoint: srv.URL,
	}
	if err := SendTencentSMS(st, "墨探告警：x 异常", "全文"); err != nil {
		t.Fatal("tencent sms", err)
	}
}

func TestChannelsConfigured(t *testing.T) {
	st := store.Settings{TelegramBotToken: "t", TelegramChatID: "1", BarkKey: "k", NtfyTopic: "x"}
	names := []string{}
	for _, c := range Channels() {
		if c.Configured(st) {
			names = append(names, c.Key)
		}
	}
	if strings.Join(names, ",") != "telegram,bark,ntfy" {
		t.Fatalf("configured %v", names)
	}
	if len(Channels()) != 9 {
		t.Fatalf("expected 9 channels got %d", len(Channels()))
	}
}
