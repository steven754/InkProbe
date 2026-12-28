// Package store 保存墨探的探针配置、巡检记录、告警与通知设置（JSON 文件）。
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type Probe struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Type         string    `json:"type"` // page | api | tcp | cert
	Group        string    `json:"group,omitempty"`
	URL          string    `json:"url,omitempty"`
	Host         string    `json:"host,omitempty"`
	Port         int       `json:"port,omitempty"`
	Method       string    `json:"method,omitempty"`
	Headers      string    `json:"headers,omitempty"` // 每行 Key: Value
	Body         string    `json:"body,omitempty"`
	ExpectStatus string    `json:"expectStatus,omitempty"` // 200 或 200-299
	MaxMs        int       `json:"maxMs,omitempty"`
	Contains     string    `json:"contains,omitempty"`
	NotContains  string    `json:"notContains,omitempty"`
	Regex        string    `json:"regex,omitempty"`
	JSONPath     string    `json:"jsonPath,omitempty"`
	JSONExpect   string    `json:"jsonExpect,omitempty"`
	CertWarnDays int       `json:"certWarnDays,omitempty"`
	IntervalSec  int       `json:"intervalSec"`
	TimeoutSec   int       `json:"timeoutSec"`
	Retries      int       `json:"retries"`
	Enabled      bool      `json:"enabled"`
	Notify       bool      `json:"notify"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

type Record struct {
	ID         string    `json:"id"`
	ProbeID    string    `json:"probeId"`
	ProbeName  string    `json:"probeName"`
	Type       string    `json:"type"`
	OK         bool      `json:"ok"`
	StatusCode int       `json:"statusCode,omitempty"`
	Ms         int64     `json:"ms"`
	Message    string    `json:"message"`
	Attempts   int       `json:"attempts"`
	At         time.Time `json:"at"`
}

type Alert struct {
	ID        string    `json:"id"`
	ProbeID   string    `json:"probeId"`
	ProbeName string    `json:"probeName"`
	Kind      string    `json:"kind"` // down | recover
	Message   string    `json:"message"`
	Channels  string    `json:"channels,omitempty"`
	At        time.Time `json:"at"`
}

type Settings struct {
	WebhookURL  string `json:"webhookUrl,omitempty"`
	WebhookType string `json:"webhookType,omitempty"` // generic|wecom|dingtalk|feishu
	SMTPHost    string `json:"smtpHost,omitempty"`
	SMTPPort    int    `json:"smtpPort,omitempty"`
	SMTPUser    string `json:"smtpUser,omitempty"`
	SMTPPass    string `json:"smtpPass,omitempty"`
	SMTPFrom    string `json:"smtpFrom,omitempty"`
	SMTPTo      string `json:"smtpTo,omitempty"`
	SMTPTLS     string `json:"smtpTls,omitempty"` // none|starttls|tls
	// Telegram
	TelegramBotToken string `json:"telegramBotToken,omitempty"`
	TelegramChatID   string `json:"telegramChatId,omitempty"`
	TelegramAPIURL   string `json:"telegramApiUrl,omitempty"` // 可选，默认 https://api.telegram.org（自建反代时填）
	// Bark
	BarkServer string `json:"barkServer,omitempty"` // 默认 https://api.day.app
	BarkKey    string `json:"barkKey,omitempty"`
	BarkGroup  string `json:"barkGroup,omitempty"`
	// Server酱
	ServerChanSendKey string `json:"serverChanSendKey,omitempty"`
	ServerChanAPIURL  string `json:"serverChanApiUrl,omitempty"` // 可选，默认 https://sctapi.ftqq.com
	// PushPlus
	PushPlusToken   string `json:"pushPlusToken,omitempty"`
	PushPlusChannel string `json:"pushPlusChannel,omitempty"` // wechat|webhook|cp|mail|sms，默认 wechat
	PushPlusTopic   string `json:"pushPlusTopic,omitempty"`
	PushPlusAPIURL  string `json:"pushPlusApiUrl,omitempty"` // 可选，默认 https://www.pushplus.plus
	// ntfy
	NtfyServer string `json:"ntfyServer,omitempty"` // 默认 https://ntfy.sh
	NtfyTopic  string `json:"ntfyTopic,omitempty"`
	NtfyToken  string `json:"ntfyToken,omitempty"`
	// 阿里云短信
	AliyunSMSAccessKeyID     string `json:"aliyunSmsAccessKeyId,omitempty"`
	AliyunSMSAccessKeySecret string `json:"aliyunSmsAccessKeySecret,omitempty"`
	AliyunSMSSignName        string `json:"aliyunSmsSignName,omitempty"`
	AliyunSMSTemplateCode    string `json:"aliyunSmsTemplateCode,omitempty"`
	AliyunSMSPhoneNumbers    string `json:"aliyunSmsPhoneNumbers,omitempty"`  // 逗号分隔
	AliyunSMSRegionID        string `json:"aliyunSmsRegionId,omitempty"`      // 默认 cn-hangzhou
	AliyunSMSTemplateParam   string `json:"aliyunSmsTemplateParam,omitempty"` // JSON，支持 {title}/{text} 占位
	AliyunSMSEndpoint        string `json:"aliyunSmsEndpoint,omitempty"`      // 可选，默认 dysmsapi.aliyuncs.com
	// 腾讯云短信
	TencentSMSSecretID       string `json:"tencentSmsSecretId,omitempty"`
	TencentSMSSecretKey      string `json:"tencentSmsSecretKey,omitempty"`
	TencentSMSSdkAppID       string `json:"tencentSmsSdkAppId,omitempty"`
	TencentSMSSignName       string `json:"tencentSmsSignName,omitempty"`
	TencentSMSTemplateID     string `json:"tencentSmsTemplateId,omitempty"`
	TencentSMSPhoneNumbers   string `json:"tencentSmsPhoneNumbers,omitempty"`   // 逗号分隔，可带 +86
	TencentSMSRegion         string `json:"tencentSmsRegion,omitempty"`         // 默认 ap-guangzhou
	TencentSMSTemplateParams string `json:"tencentSmsTemplateParams,omitempty"` // 每行一个模板参数，支持 {title}/{text}
	TencentSMSEndpoint       string `json:"tencentSmsEndpoint,omitempty"`       // 可选，默认 sms.tencentcloudapi.com
	DefaultSec               int    `json:"defaultSec,omitempty"`
	RetentionDays            int    `json:"retentionDays,omitempty"`
}

// SecretFields 返回需要掩码的密钥字段指针（保存/测试时掩码值还原为已存值）。
func (st *Settings) SecretFields() []*string {
	return []*string{&st.SMTPPass, &st.TelegramBotToken, &st.BarkKey, &st.ServerChanSendKey,
		&st.PushPlusToken, &st.NtfyToken, &st.AliyunSMSAccessKeySecret, &st.TencentSMSSecretKey}
}

type data struct {
	Probes   []Probe  `json:"probes"`
	Records  []Record `json:"records"`
	Alerts   []Alert  `json:"alerts"`
	Settings Settings `json:"settings"`
}

type Store struct {
	mu   sync.Mutex
	dir  string
	file string
	d    data
}

func New(dir string) *Store {
	s := &Store{dir: dir, file: filepath.Join(dir, "data.json")}
	_ = os.MkdirAll(dir, 0o700)
	if b, err := os.ReadFile(s.file); err == nil {
		_ = json.Unmarshal(b, &s.d)
	}
	if s.d.Settings.DefaultSec == 0 {
		s.d.Settings.DefaultSec = 300
	}
	if s.d.Settings.RetentionDays == 0 {
		s.d.Settings.RetentionDays = 30
	}
	if s.d.Settings.WebhookType == "" {
		s.d.Settings.WebhookType = "generic"
	}
	return s
}

func NewID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.d, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.file)
}

func (s *Store) Probes() []Probe {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]Probe(nil), s.d.Probes...)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) Probe(id string) (Probe, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.d.Probes {
		if p.ID == id {
			return p, true
		}
	}
	return Probe{}, false
}

func (s *Store) UpsertProbe(p Probe) (Probe, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if p.ID == "" {
		p.ID = NewID()
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	for i := range s.d.Probes {
		if s.d.Probes[i].ID == p.ID {
			if s.d.Probes[i].CreatedAt.IsZero() {
				// keep
			} else {
				p.CreatedAt = s.d.Probes[i].CreatedAt
			}
			s.d.Probes[i] = p
			return p, s.saveLocked()
		}
	}
	s.d.Probes = append(s.d.Probes, p)
	return p, s.saveLocked()
}

func (s *Store) DeleteProbe(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.d.Probes[:0]
	// copy to avoid aliasing issues
	kept := []Probe{}
	for _, p := range s.d.Probes {
		if p.ID != id {
			kept = append(kept, p)
		}
	}
	_ = out
	s.d.Probes = kept
	return s.saveLocked()
}

func (s *Store) AddRecord(r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.ID == "" {
		r.ID = NewID()
	}
	s.d.Records = append(s.d.Records, r)
	// 滚动保留
	days := s.d.Settings.RetentionDays
	if days <= 0 {
		days = 30
	}
	cut := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	kept := s.d.Records[:0]
	for _, x := range s.d.Records {
		if x.At.After(cut) {
			kept = append(kept, x)
		}
	}
	s.d.Records = kept
	if len(s.d.Records) > 20000 {
		s.d.Records = s.d.Records[len(s.d.Records)-20000:]
	}
	return s.saveLocked()
}

func (s *Store) Records(probeID string, limit int) []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Record{}
	for i := len(s.d.Records) - 1; i >= 0; i-- {
		if probeID == "" || s.d.Records[i].ProbeID == probeID {
			out = append(out, s.d.Records[i])
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

func (s *Store) AllRecordsSince(t time.Time) []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Record{}
	for _, r := range s.d.Records {
		if !r.At.Before(t) {
			out = append(out, r)
		}
	}
	return out
}

func (s *Store) LastRecord(probeID string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.d.Records) - 1; i >= 0; i-- {
		if s.d.Records[i].ProbeID == probeID {
			return s.d.Records[i], true
		}
	}
	return Record{}, false
}

func (s *Store) AddAlert(a Alert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.ID == "" {
		a.ID = NewID()
	}
	s.d.Alerts = append(s.d.Alerts, a)
	if len(s.d.Alerts) > 2000 {
		s.d.Alerts = s.d.Alerts[len(s.d.Alerts)-2000:]
	}
	return s.saveLocked()
}

func (s *Store) Alerts(limit int) []Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Alert{}
	for i := len(s.d.Alerts) - 1; i >= 0; i-- {
		out = append(out, s.d.Alerts[i])
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.Settings
}

func (s *Store) SaveSettings(st Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.d.Settings.SecretFields()
	for i, f := range st.SecretFields() {
		if *f == "********" {
			*f = *old[i]
		}
	}
	s.d.Settings = st
	return s.saveLocked()
}

// SeedForShot 仅供截图工具注入演示数据。
func (s *Store) Seed(p Probe, recs []Record, alerts []Alert) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.Probes = append(s.d.Probes, p)
	s.d.Records = append(s.d.Records, recs...)
	s.d.Alerts = append(s.d.Alerts, alerts...)
	_ = s.saveLocked()
}
