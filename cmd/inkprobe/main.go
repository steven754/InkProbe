// 墨探 InkProbe：页面/接口/TCP/证书探针，定时巡检与异常提醒。
// 双入口：飞牛统一网关 Unix socket（仅管理员免密）+ 独立端口（密码登录）。
// 独立端口默认仅监听 IPv4（tcp4 / 0.0.0.0），IPv6 双栈需向导显式开启（默认关闭）。
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/steven754/InkProbe/internal/engine"
	"github.com/steven754/InkProbe/internal/store"
	"github.com/steven754/InkProbe/internal/web"
)

const version = "0.1.2"

func main() {
	log.SetFlags(log.LstdFlags)
	// 安装/设置向导回调：INK_DATA + INK_NEW_PASSWORD 写入密码哈希后退出
	if len(os.Args) > 1 && os.Args[1] == "set-password" {
		dir := envOr("INK_DATA", "./data")
		pw := os.Getenv("INK_NEW_PASSWORD")
		if len(pw) < 6 {
			fmt.Fprintln(os.Stderr, "密码至少 6 位")
			os.Exit(1)
		}
		if err := web.SetPasswordFile(dir, pw); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	dataDir := envOr("INK_DATA", "./data")
	socketPath := os.Getenv("INK_SOCKET")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Printf("警告：数据目录 %s 创建失败：%v", dataDir, err)
	}
	st := store.New(dataDir)
	eng := engine.New(st)
	eng.Start()
	h := web.New(st, eng, version)
	h.DataDir = dataDir
	port, err := strconv.Atoi(envOr("INK_PORT", "38476"))
	if err != nil || port < 1 || port > 65535 {
		log.Printf("警告：INK_PORT %q 不合法，改用默认 38476", os.Getenv("INK_PORT"))
		port = 38476
	}
	h.DirectPort = port
	h.IPv6 = parseBool(os.Getenv("INK_IPV6"))
	log.Printf("墨探 InkProbe %s 启动：uid=%d 数据目录=%s 独立端口=%d IPv6=%v", version, os.Getuid(), dataDir, port, h.IPv6)
	if socketPath != "" {
		mux := http.NewServeMux()
		h.Register(mux, "/app/inkprobe")
		go serveUnixWithRetry(socketPath, web.RecoverMiddleware(web.GatewayMiddleware(mux)))
	} else {
		log.Printf("警告：未设置 INK_SOCKET，统一网关入口未启用")
	}
	// 独立端口入口：密码鉴权，不信任网关身份头；默认仅 IPv4，IPv6 向导 opt-in。
	// 注意：net.Listen("tcp", "0.0.0.0:port") 中 0.0.0.0 是通配地址，
	// Go 会按双栈监听 [::]（0.1.1 审核驳回根因）；关闭 IPv6 必须用 tcp4。
	if port > 0 {
		mux := http.NewServeMux()
		h.Register(mux, "")
		network, addr := resolveListen(port, h.IPv6)
		go func() {
			for {
				ln, err := net.Listen(network, addr)
				if err != nil {
					log.Printf("警告：独立端口 %s %s 监听失败：%v（10 秒后重试）", network, addr, err)
					time.Sleep(10 * time.Second)
					continue
				}
				log.Printf("独立端口入口：%s %s（密码登录，IPv6=%v）", network, ln.Addr(), h.IPv6)
				if err := http.Serve(ln, web.RecoverMiddleware(web.DirectMiddleware(mux))); err != nil {
					log.Printf("警告：独立端口服务中断：%v", err)
					time.Sleep(5 * time.Second)
				}
			}
		}()
	}
	select {}
}

func serveUnixWithRetry(socketPath string, handler http.Handler) {
	for {
		_ = os.Remove(socketPath)
		ln, err := net.Listen("unix", socketPath)
		if err != nil {
			log.Printf("警告：网关 Unix Socket %s 创建失败：%v（5 秒后重试）", socketPath, err)
			time.Sleep(5 * time.Second)
			continue
		}
		_ = os.Chmod(socketPath, 0o666)
		log.Printf("飞牛统一网关入口：Unix Socket %s，前缀 /app/inkprobe", socketPath)
		if err := http.Serve(ln, handler); err != nil {
			log.Printf("警告：网关服务中断：%v（5 秒后重新监听）", err)
			time.Sleep(5 * time.Second)
		}
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// parseBool 解析开关型环境变量（向导 switch 值经脚本归一化后传入）。
// 只认显式开启值；缺失、空、"false"/"0"/"no"/"off" 及其他值一律关闭。
func parseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// resolveListen 按 IPv6 开关决定监听网络与地址。
// 默认（IPv6 关闭）：tcp4 + 0.0.0.0，仅 IPv4，不监听 [::]，避免公网 IPv6 暴露。
// 开启：tcp + [::] 双栈。
func resolveListen(port int, ipv6 bool) (network, addr string) {
	if ipv6 {
		return "tcp", fmt.Sprintf("[::]:%d", port)
	}
	return "tcp4", fmt.Sprintf("0.0.0.0:%d", port)
}
