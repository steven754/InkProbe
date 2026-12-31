package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// TestResolveListenIPv4ByDefault 回归 0.1.1 审核驳回：
// net.Listen("tcp", "0.0.0.0:port") 中 0.0.0.0 为通配地址，Go 双栈监听 [::]；
// IPv6 关闭时必须 tcp4 + 0.0.0.0，开启时才 tcp + [::]。
func TestResolveListenIPv4ByDefault(t *testing.T) {
	cases := []struct {
		port     int
		ipv6     bool
		wantNet  string
		wantAddr string
	}{
		{38476, false, "tcp4", "0.0.0.0:38476"},
		{38476, true, "tcp", "[::]:38476"},
		{10000, false, "tcp4", "0.0.0.0:10000"},
	}
	for _, c := range cases {
		network, addr := resolveListen(c.port, c.ipv6)
		if network != c.wantNet || addr != c.wantAddr {
			t.Errorf("resolveListen(%d, %v) = %s %s, want %s %s",
				c.port, c.ipv6, network, addr, c.wantNet, c.wantAddr)
		}
	}
}

// TestListenDefaultIsIPv4Only 实际监听验证：默认状态只能经 IPv4 连通，IPv6 必须拒绝。
func TestListenDefaultIsIPv4Only(t *testing.T) {
	network, addr := resolveListen(0, false)
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.IP.To4() == nil {
		t.Fatalf("default listen addr = %v, want IPv4 wildcard", ln.Addr())
	}
	port := tcpAddr.Port
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("IPv4 dial to default listener failed: %v", err)
	}
	conn.Close()
	if conn6, err := net.DialTimeout("tcp6", fmt.Sprintf("[::1]:%d", port), 2*time.Second); err == nil {
		conn6.Close()
		t.Fatalf("IPv6 dial succeeded on default (IPv6-off) listener port %d, want refused", port)
	}
}

// TestListenIPv6WhenEnabled 开启时监听 IPv6 通配（环境不支持 IPv6 时跳过）。
func TestListenIPv6WhenEnabled(t *testing.T) {
	network, addr := resolveListen(0, true)
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("IPv6 unavailable in this environment: %v", err)
	}
	defer ln.Close()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.IP.To4() != nil {
		t.Fatalf("IPv6-enabled listen addr = %v, want IPv6 wildcard [::]", ln.Addr())
	}
}

func TestParseBool(t *testing.T) {
	for _, v := range []string{"true", "TRUE", "True", "1", "yes", "YES", "on", "ON", " true "} {
		if !parseBool(v) {
			t.Errorf("parseBool(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"", "false", "FALSE", "0", "no", "off", "garbage", " "} {
		if parseBool(v) {
			t.Errorf("parseBool(%q) = true, want false", v)
		}
	}
}

// TestPackagingIPv6DefaultOff 校验向导开关默认关闭、风险提示与回调归一化。
// switch 的 initValue 必须省略：字符串 "false" 在向导前端为真值，开关会默认显示开启；
// 省略时默认关闭，回调把缺失/空值按关闭处理。
func TestPackagingIPv6DefaultOff(t *testing.T) {
	manifest, err := os.ReadFile("../../packaging/fnos/manifest")
	if err != nil {
		t.Fatal(err)
	}
	ms := string(manifest)
	for _, want := range []string{
		"version               = 0.1.2",
		"maintainer            = steven754",
		"distributor           = steven754",
		"maintainer_url        = https://github.com/steven754/InkProbe",
		"changelog             = 0.1.2",
	} {
		if !strings.Contains(ms, want) {
			t.Errorf("manifest missing %q", want)
		}
	}
	if version != "0.1.2" {
		t.Fatalf("binary version = %s, want 0.1.2", version)
	}
	for _, f := range []string{"../../packaging/fnos/wizard/install", "../../packaging/fnos/wizard/config"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var steps []struct {
			Items []struct {
				Type      string          `json:"type"`
				Field     string          `json:"field"`
				InitValue json.RawMessage `json:"initValue"`
				HelpText  string          `json:"helpText"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &steps); err != nil {
			t.Fatalf("%s not valid JSON: %v", f, err)
		}
		found, risk := false, false
		for _, s := range steps {
			for _, it := range s.Items {
				if it.Field == "wizard_ipv6" {
					found = true
					if it.Type != "switch" {
						t.Errorf("%s wizard_ipv6 type = %q, want switch", f, it.Type)
					}
					if len(it.InitValue) != 0 && string(it.InitValue) != `""` {
						t.Errorf("%s wizard_ipv6 initValue = %s, want omitted/empty (any non-empty string renders ON)", f, it.InitValue)
					}
				}
				if strings.Contains(it.HelpText, "公网 IPv6") && strings.Contains(it.HelpText, "风险") &&
					strings.Contains(it.HelpText, "重启") && strings.Contains(it.HelpText, "默认关闭") {
					risk = true
				}
			}
		}
		if !found {
			t.Errorf("%s missing wizard_ipv6 field", f)
		}
		if !risk {
			t.Errorf("%s missing IPv6 risk/restart helpText", f)
		}
	}
	// 安装/设置回调：默认关、只认显式开启值、写显式选择标记
	for _, f := range []string{"../../packaging/fnos/cmd/install_callback", "../../packaging/fnos/cmd/config_callback"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, want := range []string{`ipv6="false"`, "true|1|yes|on", "INK_IPV6_EXPLICIT=1"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s missing %q", f, want)
			}
		}
	}
	// 升级回调：旧配置无显式标记时强制关闭，保留端口
	b, err := os.ReadFile("../../packaging/fnos/cmd/upgrade_callback")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`ipv6="false"`, "INK_IPV6_EXPLICIT", "old_port"} {
		if !strings.Contains(s, want) {
			t.Errorf("upgrade_callback missing %q", want)
		}
	}
	// cmd/main 启动前再归一化一次（防御手改/旧 config.env）
	b, err = os.ReadFile("../../packaging/fnos/cmd/main")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "true|1|yes|on") {
		t.Error("cmd/main missing IPv6 normalization")
	}
}
