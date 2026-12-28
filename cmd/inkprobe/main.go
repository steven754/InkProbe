// 墨探 InkProbe：页面/接口/TCP/证书探针，定时巡检与异常提醒。
// 只绑飞牛统一网关 Unix socket（管理员），不监听 TCP、无应用密码。
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/steven754/InkProbe/internal/engine"
	"github.com/steven754/InkProbe/internal/store"
	"github.com/steven754/InkProbe/internal/web"
)

const version = "0.1.1"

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
	port, _ := strconv.Atoi(envOr("INK_PORT", "38476"))
	h.DirectPort = port
	h.IPv6 = os.Getenv("INK_IPV6") == "true" || os.Getenv("INK_IPV6") == "1"
	log.Printf("墨探 InkProbe %s 启动：uid=%d 数据目录=%s", version, os.Getuid(), dataDir)
	if socketPath != "" {
		mux := http.NewServeMux()
		h.Register(mux, "/app/inkprobe")
		go serveUnixWithRetry(socketPath, web.RecoverMiddleware(web.GatewayMiddleware(mux)))
	} else {
		log.Printf("警告：未设置 INK_SOCKET，统一网关入口未启用")
	}
	// 独立端口入口：密码鉴权，不信任网关身份头；默认 IPv4，IPv6 向导 opt-in
	if port > 0 {
		mux := http.NewServeMux()
		h.Register(mux, "")
		addr := fmt.Sprintf("0.0.0.0:%d", port)
		if h.IPv6 {
			addr = fmt.Sprintf("[::]:%d", port)
		}
		go func() {
			for {
				ln, err := net.Listen("tcp", addr)
				if err != nil {
					log.Printf("警告：独立端口 %s 监听失败：%v（10 秒后重试）", addr, err)
					time.Sleep(10 * time.Second)
					continue
				}
				log.Printf("独立端口入口：%s（密码登录）", addr)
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
