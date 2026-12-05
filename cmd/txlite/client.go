package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/674542449/tunnelx-lite/internal/client"
	"github.com/674542449/tunnelx-lite/internal/routing"
	"github.com/674542449/tunnelx-lite/internal/share"
)

func runClient(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	linkFlag := fs.String("link", "", "分享链接（支持 txwarp://、txlite:// 或 vless://）")
	socksAddr := fs.String("socks", "127.0.0.1:1080", "本地 SOCKS5 代理监听地址")
	httpAddr := fs.String("http", "127.0.0.1:8088", "本地 HTTP 代理监听地址")
	mode := fs.String("mode", routing.Bypass, "分流模式：bypass_cn（绕过大陆）或 global（全局代理）")
	directFlag := fs.String("direct", "", "额外直连域名或规则（逗号分隔）")
	presetsFlag := fs.String("presets", "", "启用内置直连规则包（逗号分隔，如 netease,tencent,alibaba）")
	dnsOverride := fs.Bool("dns-override", true, "启用加密防污染分流 DNS（仅 TCP / DoH）")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}

	rawLink := strings.TrimSpace(*linkFlag)
	if rawLink == "" && fs.NArg() > 0 {
		rawLink = strings.TrimSpace(fs.Arg(0))
	}
	if rawLink == "" {
		rawLink = strings.TrimSpace(os.Getenv("TXLITE_LINK"))
	}
	if rawLink == "" {
		return errors.New("请通过 -link 参数、位置参数或环境变量 TXLITE_LINK 提供 txwarp://、txlite:// 或 vless:// 分享链接")
	}

	link, err := share.Parse(rawLink)
	if err != nil {
		return err
	}
	mMode := strings.ToLower(strings.TrimSpace(*mode))
	if mMode != routing.Bypass && mMode != routing.Global {
		return fmt.Errorf("无效的分流模式 %q，仅支持 bypass_cn 或 global", *mode)
	}

	var presetList []string
	for _, item := range strings.Split(*presetsFlag, ",") {
		if s := strings.TrimSpace(item); s != "" {
			presetList = append(presetList, s)
		}
	}
	normPresets, err := routing.NormalizeDirectPresets(presetList)
	if err != nil {
		return err
	}
	directExceptions := strings.ReplaceAll(strings.TrimSpace(*directFlag), ",", "\n")

	rules, err := routing.Builtin()
	if err != nil {
		return fmt.Errorf("加载内置分流规则失败：%w", err)
	}
	var router *routing.Router
	if mMode == routing.Global {
		router, err = routing.NewGlobal(rules, directExceptions)
	} else {
		router, err = routing.New(rules, directExceptions)
	}
	if err != nil {
		return fmt.Errorf("初始化分流路由器失败：%w", err)
	}
	presetRules, err := routing.BuildDirectPresetsRules(normPresets)
	if err != nil {
		return err
	}
	router.DirectPresets = presetRules

	resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	ip, err := client.ResolveServerHost(resolveCtx, link.Host)
	resolveCancel()
	if err != nil || ip == "" {
		return fmt.Errorf("无法解析服务器地址 %s：%v", link.Host, err)
	}

	cfg := link.Client(ip)
	cfg.SOCKSListen = strings.TrimSpace(*socksAddr)
	cfg.HTTPListen = strings.TrimSpace(*httpAddr)
	cfg.WebListen = "127.0.0.1:0"
	if !link.IsWarp() && !link.IsVLESS() {
		cfg.Transport = "tcp"
	}

	m, err := client.New(cfg)
	if err != nil {
		return fmt.Errorf("初始化客户端配置失败：%w", err)
	}
	defer m.Close()

	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 15*time.Second)
	err = verifyCLIGateway(verifyCtx, m)
	verifyCancel()
	if err != nil {
		return err
	}

	p := client.NewProxy(m)
	p.EnableDNSCache()
	p.SetDNSConfig(client.DNSConfig{Enabled: *dnsOverride})
	if *dnsOverride {
		router.Lookup = p.LookupDomesticIPs
	}
	p.SetRouter(router)
	if err := p.Start(); err != nil {
		return fmt.Errorf("启动本地代理失败（端口可能被占用）：%w", err)
	}
	defer p.Close()

	m.Prewarm()
	fmt.Printf("txlite 客户端已启动（%s）\n节点名称：%s\n传输协议：%s（纯 TCP，已禁用 UDP）\n分流模式：%s\n本地 SOCKS5：socks5://%s\n本地 HTTP：http://%s\n按 Ctrl+C 断开并退出。\n",
		m.Mode(), link.Name, m.ActiveTransport(), mMode, cfg.SOCKSListen, cfg.HTTPListen)

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()
	fmt.Println("\n正在关闭本地代理与上游连接…")
	return nil
}

func verifyCLIGateway(ctx context.Context, m *client.Mux) error {
	if m.IsWarp() {
		if err := m.EnsureWarpSession(ctx); err != nil {
			return fmt.Errorf("TXWarp 安全会话验证失败：%w", err)
		}
		return nil
	}
	if m.IsVLESS() {
		if _, err := m.ProbeVLESS(ctx); err != nil {
			return fmt.Errorf("VLESS + REALITY 安全校验失败：%w", err)
		}
		return nil
	}
	res, err := m.PublicGET(ctx)
	if res != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 8192))
		res.Body.Close()
	}
	if err != nil {
		return fmt.Errorf("安全连接校验失败：%w", err)
	}
	if res == nil || res.StatusCode != 200 || !m.LastECH.Load() {
		return errors.New("服务器未接受 ECH 加密握手，请确认分享链接与服务器配置一致")
	}
	t, err := m.OpenTCP(ctx, "127.0.0.1:9")
	if err == nil {
		_ = t.Close()
		return nil
	}
	var rejected *client.RequestError
	if errors.As(err, &rejected) {
		if rejected.Known {
			return nil
		}
		return errors.New("密钥认证失败：请从服务器管理面板复制最新分享链接")
	}
	return fmt.Errorf("安全通道验证失败：%w", err)
}
