# txlite

轻量级独立部署代理服务：服务端一次部署即并发提供 **5 种独立端口协议**（按各自最优传输方式独立监听，互不冲突），导出标准分享链接后可直接导入官方桌面端 / Android 客户端，也兼容 Shadowrocket、Clash Verge (Mihomo)、v2rayN、sing-box 等第三方客户端，无需账号体系与外部订阅中心。

## 架构与五协议栈

| 协议 | 链接前缀 | 传输层 | 核心特性与适用场景 |
| :--- | :--- | :--- | :--- |
| **TXWarp** | `txwarp://` | 独立 TCP 端口 | 自研多路条带复用协议；1-RTT 双重 X25519 前向保密、可选外层 REALITY 伪装、防动态黑洞、0-RTT 建流、单条带平滑迁流与 **UDP 数据报中继** |
| **VLESS + REALITY + Vision** | `vless://` | 独立 TCP 端口（默认优先 443） | 标准 `xtls-rprx-vision` 流控 + REALITY 目标站点伪装与无损透明回落 + Linux `splice(2)` 零拷贝转发 + **UDP / Full-Cone XUDP 转发** |
| **Hysteria 2** | `hysteria2://` / `hy2://` | 独立 UDP 端口（QUIC） | 基于 HTTP/3 + QUIC 拥塞控制，高丢包/晚高峰拥塞线路提速，支持 Salamander 混淆与**原生全锥形 UDP 中继** |
| **TUIC v5** | `tuic://` | 独立 UDP 端口（QUIC） | 基于 QUIC + TLS 1.3 Exported Keying Material 认证，支持 Native（Datagram）/ QUIC（UniStream）双模式**原生 UDP 转发** |
| **AnyTLS** | `anytls://` | 独立 TCP 端口 | 轻量 TLS 1.3 + 自适应填充混淆与连接复用，抗长度/包时序特征检测，支持 **UoT v1/v2（UDP-over-TCP）转发** |

- **服务端**：支持 Ubuntu / Debian，**入站可选双栈、仅限 IPv4 或仅限 IPv6，出站固定仅限 IPv4 且过滤私有网络**（防止 IPv6 泄露与 SSRF）；内置 HTTPS 管理面板与 `txlite` 命令行管理菜单；安装与更新时自动配置 BBR + fq 拥塞控制与大缓冲区。
- **客户端**：提供 Windows 桌面图形客户端与 Android 免 Root 客户端，支持绕过大陆、全局代理、TUN 虚拟网卡、内置服务直连规则、防污染 DNS 覆写、第三方 TUN 自动绕过及分流与出口 IP 检测；五种协议与 SOCKS5 出站均默认启用 SOCKS5 / TUN UDP 中继转发。

## 服务端部署

请使用 `root` 权限执行以下命令：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/674542449/tunnelx-lite/main/scripts/install.sh)
```

安装完成后终端将输出：

- 管理面板地址（`https://服务器IP:面板端口/随机路径/`）与初始面板密码
- 全部 5 个启用协议的 IPv4 / IPv6 分享链接（`txwarp://`、`vless://`、`hysteria2://`、`tuic://`、`anytls://`）

请在云服务器安全组中同步放行各协议对应的 **TCP / UDP 端口** 与 **管理面板端口（TCP）**。若系统已启用 `ufw` 或存在 `iptables` 拒绝/丢弃策略，安装脚本与服务启动前辅助脚本会自动放行当前启用的端口并清理旧端口规则。

默认情况下 VLESS 优先尝试 `443/TCP`，其余协议与面板自动分配不冲突空闲端口。如需手动指定端口：

```bash
PORT=10001 VLESS_PORT=443 HY2_PORT=10002 TUIC_PORT=10003 ANYTLS_PORT=10004 PANEL_PORT=8443 bash <(curl -fsSL https://raw.githubusercontent.com/674542449/tunnelx-lite/main/scripts/install.sh)
```

| 环境变量 | 可选值 | 说明 |
|---|---|---|
| `PORT` / `VLESS_PORT` / `ANYTLS_PORT` | `0`（自动）或 `1..65535` | 分别指定 TXWarp、VLESS+REALITY（`0` 优先 443）、AnyTLS 的 TCP 端口 |
| `HY2_PORT` / `TUIC_PORT` | `0`（自动）或 `1..65535` | 分别指定 Hysteria 2、TUIC v5 的 UDP 端口 |
| `PANEL_PORT` | `0`（自动）或 `1..65535` | HTTPS 管理面板 TCP 端口 |
| `INBOUND` | 留空（双栈）、`ipv4`、`ipv6` | 指定入站监听协议族 |
| `OUTBOUND` | `ipv4`（固定） | 服务端出站访问目标固定为 IPv4 |

部署完成后可执行 `txlite` 打开管理菜单：

| 命令 | 功能说明 |
|---|---|
| `txlite` | 打开交互式管理菜单 |
| `txlite info` | 查看各协议端口状态、管理面板地址与全部分享链接 |
| `txlite link` | 仅输出全部分享链接 |
| `txlite password` | 重置管理面板密码并重启服务 |
| `txlite connect -link <链接>` | 在 Linux / 终端本地启动 SOCKS5 / HTTP 代理客户端 |

### 管理面板

管理面板使用自签名 TLS 证书并绑定在随机安全路径下（其他路径返回 `404`）：

- **系统概览**：运行时间、活动连接数、累计上下行流量与实时速率、各协议启停与端口状态、拥塞控制算法
- **分享链接**：为已启用协议生成 IPv4 / IPv6 / 自定义域名链接与二维码
- **服务设置**：独立控制五协议开关与端口、REALITY SNI、自签名 TLS 伪装域名（Hy2 / TUIC / AnyTLS 共用并支持 SHA-256 指纹固定）、Hysteria 2 Salamander 混淆、入站监听方式、整机共享带宽上限与自定义分享地址
- **安全管理与日志**：修改面板密码、一键重置全部 5 协议密钥/UUID/密码、清零流量统计、在线查看日志及重启服务

## Windows 客户端

从 [Releases](https://github.com/674542449/tunnelx-lite/releases) 下载 `txlite-windows-x64.zip`，解压后运行 `txlite-client.exe`（依赖系统预装 Microsoft Edge WebView2 运行时）。

1. 复制 `txwarp://`、`vless://`、`hysteria2://`、`tuic://` 或 `anytls://` 分享链接，在客户端按 **Ctrl+V**（或点击「剪贴板导入」）。
2. 选择节点并点击「开始连接」（或双击节点行）。
3. 左侧支持独立切换路由规则（**绕过大陆** / **全局代理**，支持运行期热切换）与 **TUN 虚拟网卡**（支持 TCP 与原生 UDP，并自动绑定物理出口网卡防环路）。
4. 已导入节点凭据采用 Windows DPAPI 加密保存于 `%LOCALAPPDATA%\txlite`；在可执行文件同目录创建 `portable` 文件夹可切换便携模式。

## 分享链接格式

```
txwarp://密钥@地址:端口?pbk=服务端X25519公钥[&rpbk=REALITY公钥&sni=伪装域名&fp=chrome&sid=ShortID]#名称
vless://UUID@地址:端口?encryption=none&flow=xtls-rprx-vision&security=reality&sni=伪装域名&fp=chrome&pbk=公钥&sid=ShortID&type=tcp#名称
hysteria2://密码@地址:端口/?sni=伪装域名&pinSHA256=64位HEX指纹&insecure=1[&obfs=salamander&obfs-password=混淆密码]#名称
tuic://UUID:密码@地址:端口?congestion_control=cubic&alpn=h3&sni=伪装域名&udp_relay_mode=native&allow_insecure=1&pin=64位HEX指纹#名称
anytls://密码@地址:端口/?sni=伪装域名&insecure=1&pin=64位HEX指纹#名称
```

自有客户端在节点存在 `pinSHA256` / `pin` 参数时强制执行叶子证书 SHA-256 指纹固定与有效期校验，即使链接附带第三方兼容标识 `insecure=1` / `allow_insecure=1` 也不会跳过校验。

## 从源码构建

需要 Go 1.27 和 [Wails v2](https://wails.io)（仅桌面 GUI 客户端）。项目依赖已完整保留在 `vendor/` 与 `gui/vendor/` 中，如需直接构建二进制：

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o txlite ./cmd/txlite
```

> 若执行 `go mod vendor` 重新同步依赖，请记得同步保留 `vendor/github.com/xtls/reality/{record_detect.go,tls.go}`（及 `gui/vendor/` 下对应文件）中的自定义 REALITY 补丁。

## 第三方组件

- 协议与传输核心：[apernet/hysteria](https://github.com/apernet/hysteria)、[apernet/quic-go](https://github.com/apernet/quic-go)、[anytls/sing-anytls](https://github.com/anytls/sing-anytls)、[XTLS/REALITY](https://github.com/XTLS/REALITY)、[refraction-networking/utls](https://github.com/refraction-networking/utls)
- 客户端 TUN 模式：[tun2socks](https://github.com/xjasonlyu/tun2socks)（MIT）与 [Wintun](https://www.wintun.net/)
- 分流规则：[MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)（GPL-3.0）
