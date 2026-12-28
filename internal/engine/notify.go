package engine

// 通知渠道：Webhook（企业微信/钉钉/飞书/通用）、邮件、Telegram、Bark、
// Server酱、PushPlus、ntfy、阿里云短信、腾讯云短信。
// 所有渠道的密钥只保存在 NAS 本地设置里；错误信息不回显带密钥的 URL。

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/steven754/InkProbe/internal/store"
)

// Channel 描述一个通知渠道：是否已配置、发送函数。
type Channel struct {
	Key        string
	Name       string
	Configured func(store.Settings) bool
	Send       func(store.Settings, string, string) error
}

// Channels 全部通知渠道（告警中心之外的外部渠道）。
func Channels() []Channel {
	return []Channel{
		{"webhook", "Webhook", func(st store.Settings) bool { return st.WebhookURL != "" }, SendWebhook},
		{"email", "邮件", func(st store.Settings) bool { return st.SMTPHost != "" && st.SMTPTo != "" }, SendEmail},
		{"telegram", "Telegram", func(st store.Settings) bool { return st.TelegramBotToken != "" && st.TelegramChatID != "" }, SendTelegram},
		{"bark", "Bark", func(st store.Settings) bool { return st.BarkKey != "" }, SendBark},
		{"serverchan", "Server酱", func(st store.Settings) bool { return st.ServerChanSendKey != "" }, SendServerChan},
		{"pushplus", "PushPlus", func(st store.Settings) bool { return st.PushPlusToken != "" }, SendPushPlus},
		{"ntfy", "ntfy", func(st store.Settings) bool { return st.NtfyTopic != "" }, SendNtfy},
		{"aliyun-sms", "阿里云短信", func(st store.Settings) bool {
			return st.AliyunSMSAccessKeyID != "" && st.AliyunSMSAccessKeySecret != "" && st.AliyunSMSSignName != "" &&
				st.AliyunSMSTemplateCode != "" && st.AliyunSMSPhoneNumbers != ""
		}, SendAliyunSMS},
		{"tencent-sms", "腾讯云短信", func(st store.Settings) bool {
			return st.TencentSMSSecretID != "" && st.TencentSMSSecretKey != "" && st.TencentSMSSdkAppID != "" &&
				st.TencentSMSSignName != "" && st.TencentSMSTemplateID != "" && st.TencentSMSPhoneNumbers != ""
		}, SendTencentSMS},
	}
}

// ChannelByKey 按 key 找渠道。
func ChannelByKey(key string) (Channel, bool) {
	for _, c := range Channels() {
		if c.Key == key {
			return c, true
		}
	}
	return Channel{}, false
}

func (e *Engine) notify(p store.Probe, kind string, rec store.Record) {
	title := "墨探告警：" + p.Name + " 异常"
	if kind == "recover" {
		title = "墨探恢复：" + p.Name + " 已恢复正常"
	}
	text := fmt.Sprintf("%s\n探针：%s（%s）\n结果：%s\n耗时：%d ms\n时间：%s", title, p.Name, p.Type, rec.Message, rec.Ms, rec.At.Format("2006-01-02 15:04:05"))
	channels := []string{"告警中心"}
	st := e.Store.Settings()
	for _, c := range Channels() {
		if !c.Configured(st) {
			continue
		}
		if err := c.Send(st, title, text); err != nil {
			channels = append(channels, c.Name+"失败:"+err.Error())
			log.Printf("墨探 %s 通知失败：%v", c.Name, err)
		} else {
			channels = append(channels, c.Name)
		}
	}
	_ = e.Store.AddAlert(store.Alert{ProbeID: p.ID, ProbeName: p.Name, Kind: kind, Message: rec.Message, Channels: strings.Join(channels, "、"), At: time.Now()})
}

// post 发送请求并返回状态码与响应体；网络错误脱敏（URL 里可能含密钥）。
func post(req *http.Request) (int, []byte, error) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return 0, nil, fmt.Errorf("请求超时")
		}
		return 0, nil, fmt.Errorf("网络请求失败（请检查 NAS 网络与地址）")
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, b, nil
}

func postJSON(url string, payload any, headers map[string]string) (int, []byte, error) {
	b, _ := json.Marshal(payload)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
	if err != nil {
		return 0, nil, fmt.Errorf("地址无效")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "InkProbe/0.1.1")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return post(req)
}

func trimSlash(s, def string) string {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	if s == "" {
		return def
	}
	return s
}

// ---- Webhook（企业微信/钉钉/飞书/通用）----

func SendWebhook(st store.Settings, title, text string) error {
	var payload any
	switch st.WebhookType {
	case "wecom":
		payload = map[string]any{"msgtype": "text", "text": map[string]any{"content": text}}
	case "dingtalk":
		payload = map[string]any{"msgtype": "text", "text": map[string]any{"content": text}}
	case "feishu":
		payload = map[string]any{"msg_type": "text", "content": map[string]any{"text": text}}
	default:
		payload = map[string]any{"title": title, "text": text, "source": "InkProbe", "time": time.Now().Format(time.RFC3339)}
	}
	code, _, err := postJSON(st.WebhookURL, payload, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("Webhook 返回 %d", code)
	}
	return nil
}

// ---- Telegram ----

func SendTelegram(st store.Settings, title, text string) error {
	base := trimSlash(st.TelegramAPIURL, "https://api.telegram.org")
	u := base + "/bot" + strings.TrimSpace(st.TelegramBotToken) + "/sendMessage"
	code, b, err := postJSON(u, map[string]any{"chat_id": strings.TrimSpace(st.TelegramChatID), "text": text}, nil)
	if err != nil {
		return err
	}
	var r struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.Unmarshal(b, &r)
	if code != 200 || !r.OK {
		if r.Description != "" {
			return fmt.Errorf("Telegram：%s", r.Description)
		}
		return fmt.Errorf("Telegram 返回 %d", code)
	}
	return nil
}

// ---- Bark ----

func SendBark(st store.Settings, title, text string) error {
	base := strings.TrimSuffix(trimSlash(st.BarkServer, "https://api.day.app"), "/push")
	payload := map[string]any{"device_key": strings.TrimSpace(st.BarkKey), "title": title, "body": text}
	if st.BarkGroup != "" {
		payload["group"] = st.BarkGroup
	}
	code, b, err := postJSON(base+"/push", payload, nil)
	if err != nil {
		return err
	}
	var r struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(b, &r)
	if code != 200 || (r.Code != 0 && r.Code != 200) {
		if r.Message != "" {
			return fmt.Errorf("Bark：%s", r.Message)
		}
		return fmt.Errorf("Bark 返回 %d", code)
	}
	return nil
}

// ---- Server酱 ----

func SendServerChan(st store.Settings, title, text string) error {
	base := trimSlash(st.ServerChanAPIURL, "https://sctapi.ftqq.com")
	u := base + "/" + strings.TrimSpace(st.ServerChanSendKey) + ".send"
	form := url.Values{"title": {title}, "desp": {text}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", u, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("地址无效")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "InkProbe/0.1.1")
	code, b, err := post(req)
	if err != nil {
		return err
	}
	var r struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(b, &r)
	if code != 200 || r.Code != 0 {
		if r.Message != "" {
			return fmt.Errorf("Server酱：%s", r.Message)
		}
		return fmt.Errorf("Server酱返回 %d", code)
	}
	return nil
}

// ---- PushPlus ----

func SendPushPlus(st store.Settings, title, text string) error {
	base := trimSlash(st.PushPlusAPIURL, "https://www.pushplus.plus")
	channel := strings.TrimSpace(st.PushPlusChannel)
	if channel == "" {
		channel = "wechat"
	}
	payload := map[string]any{
		"token": strings.TrimSpace(st.PushPlusToken), "title": title, "content": text,
		"template": "txt", "channel": channel,
	}
	if st.PushPlusTopic != "" {
		payload["topic"] = st.PushPlusTopic
	}
	code, b, err := postJSON(base+"/send", payload, nil)
	if err != nil {
		return err
	}
	var r struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	_ = json.Unmarshal(b, &r)
	if code != 200 || r.Code != 200 {
		if r.Msg != "" {
			return fmt.Errorf("PushPlus：%s", r.Msg)
		}
		return fmt.Errorf("PushPlus 返回 %d", code)
	}
	return nil
}

// ---- ntfy ----

func SendNtfy(st store.Settings, title, text string) error {
	base := trimSlash(st.NtfyServer, "https://ntfy.sh")
	headers := map[string]string{}
	if st.NtfyToken != "" {
		headers["Authorization"] = "Bearer " + strings.TrimSpace(st.NtfyToken)
	}
	code, b, err := postJSON(base+"/", map[string]any{
		"topic": strings.TrimSpace(st.NtfyTopic), "title": title, "message": text,
	}, headers)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		var r struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &r)
		if r.Error != "" {
			return fmt.Errorf("ntfy：%s", r.Error)
		}
		return fmt.Errorf("ntfy 返回 %d", code)
	}
	return nil
}

// ---- 短信共用 ----

// fillTemplate 把 {title}/{text} 占位替换为实际内容。
func fillTemplate(s, title, text string) string {
	s = strings.ReplaceAll(s, "{title}", title)
	s = strings.ReplaceAll(s, "{text}", text)
	return s
}

// fillTemplateJSON 同上，但替换值做 JSON 字符串转义（模板本身是 JSON 时用）。
func fillTemplateJSON(s, title, text string) string {
	esc := func(v string) string {
		b, _ := json.Marshal(v)
		return string(b[1 : len(b)-1])
	}
	s = strings.ReplaceAll(s, "{title}", esc(title))
	s = strings.ReplaceAll(s, "{text}", esc(text))
	return s
}

func splitPhones(s string) []string {
	out := []string{}
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '，' || r == ';' || r == ' ' || r == '\n' }) {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ---- 阿里云短信（dysmsapi SendSms，RPC HMAC-SHA1 签名）----

func aliyunPercentEncode(s string) string {
	// 阿里云 RPC 特殊编码：字母数字与 -_.~ 不编码，空格 %20，* %2A
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func SendAliyunSMS(st store.Settings, title, text string) error {
	region := strings.TrimSpace(st.AliyunSMSRegionID)
	if region == "" {
		region = "cn-hangzhou"
	}
	endpoint := strings.TrimSpace(st.AliyunSMSEndpoint)
	if endpoint == "" {
		endpoint = "dysmsapi.aliyuncs.com"
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	param := strings.TrimSpace(st.AliyunSMSTemplateParam)
	if param == "" {
		param = `{"content":"{title}"}`
	}
	param = fillTemplateJSON(param, title, text)
	nonce := strconv.FormatInt(time.Now().UnixNano(), 10)
	params := map[string]string{
		"Action":           "SendSms",
		"Version":          "2017-05-25",
		"RegionId":         region,
		"PhoneNumbers":     strings.Join(splitPhones(st.AliyunSMSPhoneNumbers), ","),
		"SignName":         st.AliyunSMSSignName,
		"TemplateCode":     st.AliyunSMSTemplateCode,
		"TemplateParam":    param,
		"AccessKeyId":      strings.TrimSpace(st.AliyunSMSAccessKeyID),
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"SignatureNonce":   nonce,
		"Format":           "JSON",
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, aliyunPercentEncode(k)+"="+aliyunPercentEncode(params[k]))
	}
	canonical := strings.Join(parts, "&")
	stringToSign := "GET&" + aliyunPercentEncode("/") + "&" + aliyunPercentEncode(canonical)
	mac := hmac.New(sha1.New, []byte(strings.TrimSpace(st.AliyunSMSAccessKeySecret)+"&"))
	mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	u := strings.TrimRight(endpoint, "/") + "/?" + canonical + "&Signature=" + aliyunPercentEncode(sig)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return fmt.Errorf("地址无效")
	}
	req.Header.Set("User-Agent", "InkProbe/0.1.1")
	code, b, err := post(req)
	if err != nil {
		return err
	}
	var r struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	_ = json.Unmarshal(b, &r)
	if code != 200 || r.Code != "OK" {
		if r.Message != "" {
			return fmt.Errorf("阿里云短信：%s（%s）", r.Message, r.Code)
		}
		return fmt.Errorf("阿里云短信返回 %d", code)
	}
	return nil
}

// ---- 腾讯云短信（sms SendSms，TC3-HMAC-SHA256 签名）----

func SendTencentSMS(st store.Settings, title, text string) error {
	region := strings.TrimSpace(st.TencentSMSRegion)
	if region == "" {
		region = "ap-guangzhou"
	}
	endpoint := strings.TrimSpace(st.TencentSMSEndpoint)
	if endpoint == "" {
		endpoint = "sms.tencentcloudapi.com"
	}
	host := endpoint
	scheme := "https"
	if i := strings.Index(endpoint, "://"); i >= 0 {
		scheme, host = endpoint[:i], endpoint[i+3:]
	}
	host = strings.TrimRight(host, "/")
	phones := splitPhones(st.TencentSMSPhoneNumbers)
	for i, p := range phones {
		if !strings.HasPrefix(p, "+") {
			if len(p) == 11 {
				phones[i] = "+86" + p
			} else if strings.HasPrefix(p, "86") && len(p) == 13 {
				phones[i] = "+" + p
			}
		}
	}
	params := []string{}
	for _, line := range strings.Split(st.TencentSMSTemplateParams, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			params = append(params, fillTemplate(line, title, text))
		}
	}
	if len(params) == 0 {
		params = []string{title}
	}
	payload, _ := json.Marshal(map[string]any{
		"PhoneNumberSet":   phones,
		"SmsSdkAppId":      strings.TrimSpace(st.TencentSMSSdkAppID),
		"SignName":         st.TencentSMSSignName,
		"TemplateId":       strings.TrimSpace(st.TencentSMSTemplateID),
		"TemplateParamSet": params,
	})
	now := time.Now().UTC()
	timestamp := now.Unix()
	date := now.Format("2006-01-02")
	const service, action, version = "sms", "SendSms", "2021-01-11"
	hashedPayload := sha256Hex(payload)
	canonicalHeaders := "content-type:application/json; charset=utf-8\nhost:" + host + "\nx-tc-action:" + strings.ToLower(action) + "\n"
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + hashedPayload
	credentialScope := date + "/" + service + "/tc3_request"
	stringToSign := "TC3-HMAC-SHA256\n" + strconv.FormatInt(timestamp, 10) + "\n" + credentialScope + "\n" + sha256Hex([]byte(canonicalRequest))
	secretDate := hmacSHA256([]byte("TC3"+strings.TrimSpace(st.TencentSMSSecretKey)), date)
	secretService := hmacSHA256(secretDate, service)
	secretSigning := hmacSHA256(secretService, "tc3_request")
	signature := hex.EncodeToString(hmacSHA256(secretSigning, stringToSign))
	authorization := "TC3-HMAC-SHA256 Credential=" + strings.TrimSpace(st.TencentSMSSecretID) + "/" + credentialScope +
		", SignedHeaders=" + signedHeaders + ", Signature=" + signature

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", scheme+"://"+host+"/", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("地址无效")
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Host", host)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", version)
	req.Header.Set("X-TC-Region", region)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(timestamp, 10))
	req.Header.Set("Authorization", authorization)
	req.Header.Set("User-Agent", "InkProbe/0.1.1")
	code, b, err := post(req)
	if err != nil {
		return err
	}
	var r struct {
		Response struct {
			SendStatusSet []struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"SendStatusSet"`
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}
	_ = json.Unmarshal(b, &r)
	if r.Response.Error != nil {
		return fmt.Errorf("腾讯云短信：%s（%s）", r.Response.Error.Message, r.Response.Error.Code)
	}
	if code != 200 || len(r.Response.SendStatusSet) == 0 {
		return fmt.Errorf("腾讯云短信返回 %d", code)
	}
	for _, s := range r.Response.SendStatusSet {
		if s.Code != "Ok" {
			return fmt.Errorf("腾讯云短信：%s（%s）", s.Message, s.Code)
		}
	}
	return nil
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}
