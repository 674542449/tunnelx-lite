// txlite 是独立多协议代理服务端与运维终端工具：`txlite` 打开菜单，`txlite run` 运行服务。
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"net"

	"github.com/674542449/tunnelx-lite/internal/lite"
)

const service = "txlite"

func main() {
	dir := flag.String("dir", "/var/lib/txlite", "state directory")
	name := flag.String("name", "", "server name for share links (init)")
	port := flag.Int("port", 0, "TXWarp TCP port (init; 0 picks a free port)")
	vlessPort := flag.Int("vless-port", 0, "VLESS + REALITY TCP port (init; 0 prefers 443 or free port)")
	hy2Port := flag.Int("hy2-port", 0, "Hysteria 2 UDP port (init; 0 picks a free port)")
	tuicPort := flag.Int("tuic-port", 0, "TUIC v5 UDP port (init; 0 picks a free port)")
	anytlsPort := flag.Int("anytls-port", 0, "AnyTLS TCP port (init; 0 picks a free port)")
	panelPort := flag.Int("panel-port", 0, "panel HTTPS port (init; 0 picks a free port)")
	_ = flag.Int("pulse-port", 0, "deprecated (ignored)")
	_ = flag.String("pulse-hop", "", "deprecated (ignored)")
	inbound := flag.String("inbound", "", "init: inbound family: empty (dual stack), ipv4 or ipv6")
	outbound := flag.String("outbound", "ipv4", "init: outbound egress policy (fixed to ipv4)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法：txlite [-dir 目录] [init|run|link|info|password|connect|version]\n不带参数运行时打开管理菜单；使用 txlite connect 可在 Linux/终端运行代理客户端（支持 txwarp://、vless://、hysteria2://、tuic://、anytls://）。")
	}
	flag.Parse()
	d := lite.Dir(*dir)
	var err error
	switch flag.Arg(0) {
	case "":
		err = menu(d)
	case "init":
		err = initialize(d, *name, lite.InitPorts{
			WarpPort:   *port,
			VLESSPort:  *vlessPort,
			Hy2Port:    *hy2Port,
			TUICPort:   *tuicPort,
			AnyTLSPort: *anytlsPort,
			PanelPort:  *panelPort,
		}, *inbound, *outbound)
	case "run":
		err = run(d)
	case "link":
		err = printLinks(d)
	case "info":
		err = printInfo(d)
	case "password":
		err = resetPassword(d, true)
	case "connect", "client":
		err = runClient(flag.Args()[1:])
	case "version":
		fmt.Println(lite.Version)
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误：", err)
		os.Exit(1)
	}
}

func initialize(d lite.Dir, name string, ports lite.InitPorts, inbound, outbound string) error {
	outbound = "ipv4"
	switch inbound {
	case "", "ipv4", "ipv6":
	default:
		return errors.New("入站方式无效，仅支持空、ipv4 或 ipv6")
	}
	if name == "" {
		host, _ := os.Hostname()
		host = strings.NewReplacer("#", "", "\r", "", "\n", "").Replace(host)
		name = "txlite-" + host
		if r := []rune(name); len(r) > 48 {
			name = string(r[:48])
		}
	}
	c, password, err := lite.Init(d, name, lite.InitPorts{
		WarpPort:   ports.WarpPort,
		VLESSPort:  ports.VLESSPort,
		Hy2Port:    ports.Hy2Port,
		TUICPort:   ports.TUICPort,
		AnyTLSPort: ports.AnyTLSPort,
		PanelPort:  ports.PanelPort,
		Inbound:    inbound,
	})
	if err != nil {
		return err
	}
	if inbound != "" || outbound != "" {
		c.Inbound, c.OutboundIP = inbound, outbound
		if err = lite.Save(d, c); err != nil {
			return err
		}
	}
	fmt.Println("初始化完成（五协议独立端口服务：TXWarp / VLESS+REALITY / Hysteria 2 / TUIC v5 / AnyTLS）。")
	fmt.Printf("管理面板密码：%s\n（该密码仅显示一次；如遗忘可执行 txlite password 重置）\n", password)
	return nil
}

func run(d lite.Dir) error {
	r, err := lite.Open(d)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return r.Run(ctx)
}

func panelURLs(c lite.Config, v4, v6 string) []string {
	var out []string
	if v4 != "" && c.Inbound != "ipv6" {
		out = append(out, "https://"+net.JoinHostPort(v4, strconv.Itoa(c.PanelPort))+"/"+c.PanelPath+"/")
	}
	if v6 != "" && c.Inbound != "ipv4" {
		out = append(out, "https://"+net.JoinHostPort(v6, strconv.Itoa(c.PanelPort))+"/"+c.PanelPath+"/")
	}
	return out
}

func loadAndEnsure(d lite.Dir) (lite.Config, lite.Identity, error) {
	c, err := lite.LoadRaw(d)
	if err != nil {
		return c, lite.Identity{}, err
	}
	if _, err := lite.EnsureMultiProtocolIdentity(d, &c); err != nil {
		return c, lite.Identity{}, err
	}
	if err := c.Validate(); err != nil {
		return c, lite.Identity{}, err
	}
	id, err := lite.LoadIdentity(d)
	return c, id, err
}

func printLinksWith(c lite.Config, id lite.Identity, v4, v6 string) error {
	links := lite.Links(c, id, v4, v6)
	if len(links) == 0 {
		return errors.New("未检测到公网地址，请在管理面板设置中填写自定义分享地址")
	}
	fmt.Println("\n================ 全部协议分享链接（可直接整段一次复制） ================")
	for _, l := range links {
		fmt.Println(l.URL)
	}
	fmt.Println("\n================ Clash Verge 订阅链接（含 VLESS / Hy2 / TUIC / AnyTLS） ================")
	subs := lite.ClashSubURLs(c, v4, v6)
	if len(subs) == 0 {
		if !lite.HasClashProxies(c) {
			fmt.Println("当前未启用 VLESS / Hysteria 2 / TUIC v5 / AnyTLS，暂未生成 Clash Verge 订阅。")
		} else {
			fmt.Println("未检测到可用订阅地址（请检查管理面板端口与订阅令牌配置）。")
		}
		return nil
	}
	for _, s := range subs {
		fmt.Println(s.URL)
	}
	fmt.Println("说明：以上订阅支持 Clash Verge Rev 直接导入（无需手动放行自签名证书；如需 HTTPS 可将 http:// 改为 https://；txwarp:// 请使用官方客户端导入上方分享链接）")
	return nil
}

func printLinks(d lite.Dir) error {
	c, id, err := loadAndEnsure(d)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	v4, v6 := lite.PublicIPs(ctx)
	return printLinksWith(c, id, v4, v6)
}

func printInfo(d lite.Dir) error {
	c, id, err := loadAndEnsure(d)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	v4, v6 := lite.PublicIPs(ctx)
	fmt.Printf("节点名称：%s\n", c.Name)
	if c.IsWarpEnabled() {
		fmt.Printf("1) TXWarp：%d/TCP（自研多路条带 + 可选 REALITY 外层）\n", c.Port)
	} else {
		fmt.Println("1) TXWarp：已停用")
	}
	if c.IsVLESSEnabled() {
		fmt.Printf("2) VLESS + REALITY + Vision：%d/TCP（SNI: %s）\n", c.VLESSPort, c.RealitySNI)
	} else {
		fmt.Println("2) VLESS + REALITY + Vision：已停用")
	}
	if c.IsHy2Enabled() {
		fmt.Printf("3) Hysteria 2：%d/UDP（QUIC + 原生 UDP）\n", c.Hy2Port)
	} else {
		fmt.Println("3) Hysteria 2：已停用")
	}
	if c.IsTUICEnabled() {
		fmt.Printf("4) TUIC v5：%d/UDP（QUIC + 原生 UDP）\n", c.TUICPort)
	} else {
		fmt.Println("4) TUIC v5：已停用")
	}
	if c.IsAnyTLSEnabled() {
		fmt.Printf("5) AnyTLS：%d/TCP（自研轻量填充 TLS）\n", c.AnyTLSPort)
	} else {
		fmt.Println("5) AnyTLS：已停用")
	}
	fmt.Printf("管理面板端口：%d/TCP\n", c.PanelPort)
	for _, u := range panelURLs(c, v4, v6) {
		fmt.Println("管理面板地址：" + u)
	}
	fmt.Println("（管理面板使用自签名证书；首次通过浏览器访问提示证书不受信任时请选择继续访问，客户端通过 SHA-256 指纹自动完成校验）")
	return printLinksWith(c, id, v4, v6)
}

func resetPassword(d lite.Dir, restart bool) error {
	c, _, err := loadAndEnsure(d)
	if err != nil {
		return err
	}
	password := lite.NewToken()[:16]
	if c.PanelHash, err = lite.HashPassword(password); err != nil {
		return err
	}
	if err = lite.Save(d, c); err != nil {
		return err
	}
	fmt.Println("新的管理面板密码：" + password)
	if restart {
		return systemctl("restart")
	}
	return nil
}

func systemctl(action string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	c := exec.Command("systemctl", action, service)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

func menu(d lite.Dir) error {
	in := bufio.NewReader(os.Stdin)
	for {
		state := "未知"
		if out, err := exec.Command("systemctl", "is-active", service).Output(); err == nil || len(out) > 0 {
			raw := strings.TrimSpace(string(out))
			if mapped, ok := map[string]string{"active": "运行中", "inactive": "已停止", "failed": "启动失败", "activating": "启动中", "deactivating": "停止中"}[raw]; ok {
				state = mapped
			} else if raw != "" {
				state = raw
			}
		}
		fmt.Printf("\n==== txlite %s 管理菜单 · 服务状态：%s ====\n", lite.Version, state)
		fmt.Println("  1) 查看面板地址与分享链接")
		fmt.Println("  2) 重置面板密码")
		fmt.Println("  3) 重启服务")
		fmt.Println("  4) 停止服务")
		fmt.Println("  5) 启动服务")
		fmt.Println("  6) 查看最近日志")
		fmt.Println("  7) 更新到最新版本")
		fmt.Println("  8) 卸载")
		fmt.Println("  0) 退出")
		fmt.Print("请选择：")
		line, err := in.ReadString('\n')
		if err != nil {
			return nil
		}
		var e error
		switch strings.TrimSpace(line) {
		case "1":
			e = printInfo(d)
		case "2":
			e = resetPassword(d, true)
		case "3":
			e = systemctl("restart")
		case "4":
			e = systemctl("stop")
		case "5":
			e = systemctl("start")
		case "6":
			c := exec.Command("journalctl", "-u", service, "-n", "40", "--no-pager")
			c.Stdout, c.Stderr = os.Stdout, os.Stderr
			e = c.Run()
		case "7", "8":
			arg := map[string]string{"7": "update", "8": "uninstall"}[strings.TrimSpace(line)]
			c := exec.Command("bash", "-c", "set -o pipefail; curl -fsSL https://raw.githubusercontent.com/674542449/tunnelx-lite/main/scripts/install.sh | bash -s -- "+arg)
			c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
			e = c.Run()
			if e == nil {
				if arg == "update" {
					fmt.Println("更新已完成，请重新运行 txlite 打开新版管理菜单。")
				}
				return nil
			}
		case "0", "q":
			return nil
		default:
			fmt.Println("无效选项")
		}
		if e != nil {
			fmt.Println("操作失败：", e)
		}
	}
}
