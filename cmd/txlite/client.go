package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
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
	linkFlag := fs.String("link", "", "分享链接（支持 txwarp://、vless://、hysteria2://、tuic://、anytls://、socks5:// 或 http(s)://）")
	viaFlag := fs.String("via", "", "可选前置代理分享链接（链式代理：先经前置节点连接再转发至 -link 落地节点）")
	socksAddr := fs.String("socks", "127.0.0.1:1080", "本地 SOCKS5 代理监听地址")
	httpAddr := fs.String("http", "127.0.0.1:8088", "本地 HTTP 代理监听地址")
	mode := fs.String("mode", routing.Bypass, "分流模式：bypass_cn（绕过大陆）或 global（全局代理）")
	directFlag := fs.String("direct", "", "额外直连域名或规则（逗号分隔）")
	presetsFlag := fs.String("presets", "", "启用内置直连规则包（逗号分隔，如 netease,tencent,alibaba）")
	dnsOverride := fs.Bool("dns-override", true, "启用加密防污染分流 DNS（DoH / UDP / TCP）")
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
		return errors.New("请通过 -link 参数、位置参数或环境变量 TXLITE_LINK 提供代理或分享链接")
	}

	link, err := share.Parse(rawLink)
	if err != nil {
		return err
	}
	rawVia := strings.TrimSpace(*viaFlag)
	var viaLink share.Link
	if rawVia != "" {
		viaLink, err = share.Parse(rawVia)
		if err != nil {
			return fmt.Errorf("前置代理链接无效：%w", err)
		}
		if link.IsHy2() || link.IsTUIC() {
			return errors.New("Hysteria 2 与 TUIC v5 基于 UDP/QUIC，仅可作为 -via 前置代理，不支持作为链式落地节点")
		}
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

	var viaMux *client.Mux
	var ip string
	if rawVia != "" {
		viaCtx, viaCancel := context.WithTimeout(context.Background(), 10*time.Second)
		viaIP, verr := client.ResolveServerHost(viaCtx, viaLink.Host)
		viaCancel()
		if verr != nil || viaIP == "" {
			return fmt.Errorf("无法解析前置代理地址 %s：%v", viaLink.Host, verr)
		}
		viaCfg := viaLink.Client(viaIP)
		viaCfg.WebListen = "127.0.0.1:0"
		viaMux, err = client.New(viaCfg)
		if err != nil {
			return fmt.Errorf("初始化前置代理失败：%w", err)
		}
		defer viaMux.Close()

		verifyViaCtx, verifyViaCancel := context.WithTimeout(context.Background(), 15*time.Second)
		verr = verifyCLIGateway(verifyViaCtx, viaMux)
		verifyViaCancel()
		if verr != nil {
			return fmt.Errorf("前置代理连接校验失败：%w", verr)
		}

		if parsed := net.ParseIP(link.Host); parsed != nil {
			ip = parsed.String()
		} else {
			rctx, rcancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			if resolved, rerr := client.ResolveServerHost(rctx, link.Host); rerr == nil {
				ip = resolved
			}
			rcancel()
		}
	} else {
		resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 10*time.Second)
		ip, err = client.ResolveServerHost(resolveCtx, link.Host)
		resolveCancel()
		if err != nil || ip == "" {
			return fmt.Errorf("无法解析服务器地址 %s：%v", link.Host, err)
		}
	}

	cfg := link.Client(ip)
	cfg.Chained = rawVia != ""
	cfg.SOCKSListen = strings.TrimSpace(*socksAddr)
	cfg.HTTPListen = strings.TrimSpace(*httpAddr)
	cfg.WebListen = "127.0.0.1:0"

	m, err := client.New(cfg)
	if err != nil {
		return fmt.Errorf("初始化客户端配置失败：%w", err)
	}
	if viaMux != nil {
		m.SetUpstream(viaMux)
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
	udpCap := "纯 TCP（不支持代理 UDP）"
	if m.SupportsUDP() {
		udpCap = "支持 TCP + UDP 转发"
	}
	nodeLine := link.Name
	if rawVia != "" {
		nodeLine = viaLink.Name + " -> " + link.Name
	}
	fmt.Printf("txlite 客户端已启动（%s）\n节点名称：%s\n传输能力：%s\n分流模式：%s\n本地 SOCKS5：socks5://%s\n本地 HTTP：http://%s\n按 Ctrl+C 断开并退出。\n",
		m.Mode(), nodeLine, udpCap, mMode, p.SOCKSAddr(), p.HTTPAddr())

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()
	fmt.Println("\n正在关闭本地代理与上游连接…")
	return nil
}

func verifyCLIGateway(ctx context.Context, m *client.Mux) error {
	if _, err := m.CheckHealth(ctx); err != nil {
		return fmt.Errorf("%s 安全连接校验失败：%w", m.Mode(), err)
	}
	return nil
}
