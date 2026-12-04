# txlite

轻量级独立部署代理服务：支持服务端自动部署，导出标准分享链接后即可导入 Windows 桌面端或 Android 移动端使用，无需账号体系与外部订阅中心。

- **单端口多协议复用架构（全链路纯 TCP）**：
  1. **TXWarp 传输协议（`txwarp://`）**：二进制多路复用加密 TCP 协议：
     - **首包无固定特征**：`ClientInit` 由 24B 随机盐、高位随机化 X25519 临时公钥、AEAD 认证头与 `64..511B` 随机填充组成，异常探测与明文 HTTP 请求可无损回落至主站；
     - **1-RTT 双重 X25519 前向保密双向认证**（`Static-Ephemeral` + `Ephemeral-Ephemeral` + `Token` PSK），静态公钥绑定于分享链接 `pbk` 参数，无需申请域名与证书即可提供前向保密（PFS）；
     - **动态记录长度掩码与密钥轮换**：每条记录的 4 字节头部采用独立 `AES-256-CTR` 密钥流掩码，每传输 `1 GiB` 或 `2^24` 条记录自动执行 `HKDF-SHA256` 单向密钥轮换；
     - **多条带多路流复用（Striped Multi-Carrier）**：多条并发加密 TCP 连接自动均衡承载独立逻辑流，内置 `4 MiB` 按流信用窗口与 0-RTT 建流合并机制（全链路仅使用 TCP，禁用一切 UDP 转发）。
  2. **TCP Vision（`txlite://`）**：基于 TLS 1.3 与 ECH（加密客户端问候），通过公钥 SHA-256 指纹锁定服务端证书；默认采用 **TCP 直连 + Vision 直通传输**，在内层 TLS 1.3 握手完成后剥离外层重复加密并支持 Linux `splice(2)` 零拷贝转发。
  3. **VLESS + REALITY（`vless://`，iOS 兼容）**：在同一 TCP 端口按 SNI 分流支持标准 `VLESS + REALITY + xtls-rprx-vision`，便于 iOS 客户端（如 Shadowrocket）扫码导入使用，可在管理面板中随时启用或停用。
- **服务端**：支持 Ubuntu / Debian，**入站可选双栈、仅限 IPv4 或仅限 IPv6，出站固定仅限 IPv4**；内置 HTTPS 管理面板与 `txlite` 命令行管理菜单；安装与更新时自动配置 BBR + fq 拥塞控制及网络缓冲区参数。
- **客户端**：提供 Windows 桌面图形客户端与 Android 免 Root 客户端，支持绕过大陆、全局代理、TUN 虚拟网卡、内置服务直连规则、防污染 DNS 覆写及分流与出口 IP 检测。

## 服务端部署

请使用 `root` 权限执行以下命令：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/674542449/tunnelx-lite/main/scripts/install.sh)
```

安装完成后终端将输出：

- 管理面板地址（`https://服务器IP:面板端口/随机路径/`）与初始面板密码
- IPv4 / IPv6 分享链接（自动生成复用同一 TCP 端口的 `txwarp://`、`txlite://` 与 `vless://` 链接）

请在云服务器安全组中放行**代理端口（TCP）**与**管理面板端口（TCP）**。若系统已启用 `ufw` 或存在 `iptables` 默认拒绝规则，安装脚本将自动配置放行规则。

默认情况下脚本将随机分配空闲端口。如需指定固定端口：

```bash
PORT=443 PANEL_PORT=8443 bash <(curl -fsSL https://raw.githubusercontent.com/674542449/tunnelx-lite/main/scripts/install.sh)
```

也可在安装时指定入站监听协议族（后续可在管理面板「服务设置」中修改）：

```bash
INBOUND=ipv4 bash <(curl -fsSL https://raw.githubusercontent.com/674542449/tunnelx-lite/main/scripts/install.sh)
```

| 环境变量 | 可选值 | 说明 |
|---|---|---|
| `INBOUND` | 留空（双栈监听）、`ipv4`、`ipv6` | 指定代理端口监听的客户端入站协议族，分享链接将对应生成 |
| `OUTBOUND` | `ipv4`（固定） | 服务端访问目标站点固定采用 IPv4 出站，防止 IPv6 泄露 |

部署完成后，可在服务器终端执行 `txlite` 打开管理菜单，支持查看面板地址与分享链接、重置面板密码、重启 / 停止 / 启动服务、查看运行日志、在线更新与卸载。

| 命令 | 功能说明 |
|---|---|
| `txlite` | 打开交互式管理菜单 |
| `txlite info` | 查看管理面板地址与全部分享链接 |
| `txlite link` | 仅输出分享链接 |
| `txlite password` | 重置管理面板密码并重启服务 |

### 管理面板

管理面板使用服务端生成的自签名证书，首次通过浏览器访问提示证书不受信任时选择继续访问即可。面板仅在随机安全路径下响应请求，其余路径均返回 `404`。

- 系统概览：运行时间、活动连接数、累计上下行流量与实时速率、系统负载、内存与磁盘占用、拥塞控制算法
- 分享链接：提供 IPv4、IPv6 或自定义域名分享链接，支持复制链接与展示二维码
- 服务设置：节点名称、TCP 代理端口、VLESS + REALITY 开关与目标域名、入站监听方式、带宽上限、自定义分享地址
- 安全管理：修改管理面板密码、重置协议密钥（原有分享链接立即失效）、重置累计流量统计
- 运维操作：查看运行日志、重启服务

## Windows 客户端

从 [Releases](https://github.com/674542449/tunnelx-lite/releases) 下载 `txlite-windows-x64.zip`，解压后运行 `txlite-client.exe`（依赖 Microsoft Edge WebView2 运行时，Windows 10 / 11 系统通常已预装）。

1. 在服务器管理面板复制分享链接，返回客户端按 **Ctrl+V**（或点击「剪贴板导入」）。
2. 选择目标节点，点击「开始连接」或双击节点行建立连接。
3. 左侧控制区支持独立切换路由规则（**绕过大陆** / **全局代理**，连接状态下可实时生效）与 **TUN 虚拟网卡** 开关：
   - **绕过大陆**：依次匹配本地与私有网络、自定义直连例外与内置服务直连规则、`GEOSITE,private`、`GEOSITE,cn` 与 `GEOSITE,geolocation-!cn`（最长后缀优先）以及 `GEOIP,CN` 直连，其余流量经由代理转发。
   - **全局代理**：除局域网、私有地址及已启用的直连规则外，全部流量经由代理转发。
   - 未启用 TUN 模式时，连接后自动配置 Windows 系统代理，断开连接时自动恢复原有设置；启用 TUN 模式时，通过虚拟网卡接管系统全部应用 TCP 流量并阻断非 DNS UDP 流量，同时绑定物理出口网卡防止回环。
   - **防污染 DNS 覆写**（默认启用，可在「代理设置」中自定义）：国内域名默认采用阿里云公共 DNS（`223.5.5.5` / `223.6.6.6`）与腾讯云 DNSPod（`1.12.12.12`）加密 DoH 解析；海外及未知域名通过加密代理隧道进行远端解析，并结合 GeoIP 校验防止解析污染。

- 客户端默认请求管理员权限启动，可直接启用 TUN 虚拟网卡模式，无需重新启动程序。
- 对于不遵循系统代理设置的应用程序，可将其代理手动配置为 SOCKS5 `127.0.0.1:1080` 或 HTTP `127.0.0.1:8088`。
- 节点列表支持右键菜单与快捷操作：测试连接延迟、复制分享链接、重命名节点、删除节点。
- 「代理设置」页面支持按需启用网易、腾讯、阿里巴巴内置服务直连规则、配置自定义直连例外、修改防污染 DNS、在线更新分流规则、恢复系统网络设置及导出脱敏诊断报告。
- 已导入的服务器配置（含密钥）采用 Windows DPAPI 加密存储于 `%LOCALAPPDATA%\txlite`。若在程序所在目录新建 `portable` 文件夹，客户端将自动切换为便携存储模式。

## 分享链接格式

```
txwarp://密钥@地址:端口?pbk=服务端X25519公钥#名称
txlite://密钥@地址:端口?sni=内层名称&ech=ECH配置&pin=证书指纹#名称
```

- `地址`：支持 IPv4、`[IPv6]` 或域名（域名在客户端建立连接时解析）
- `pbk`：TXWarp 服务端静态 X25519 公钥，43 字符无填充 base64url 编码（`txwarp://` 专用）
- `ech`：ECHConfigList，base64url 编码（`txlite://` 专用）
- `pin`：服务端自签名证书公钥 SHA-256 指纹，base64url 编码；客户端严格校验该指纹以防止中间人攻击（`txlite://` 专用）

分享链接内含访问密钥，请妥善保管并仅分享给受信任的使用者。若链接泄露，可在管理面板执行「重置协议密钥」使原有链接立即失效。

## 从源码构建

需要 Go 1.27 和 [Wails v2](https://wails.io)（仅客户端）。依赖已 vendor，构建前需要应用两处 HTTP/2 补丁：

```bash
go mod vendor && python scripts/patch-vendor.py
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags=http2legacy -trimpath -ldflags='-s -w' -o txlite ./cmd/txlite
```

完整发布包：`scripts/release.sh`。

## 第三方组件

客户端 TUN 模式使用 [tun2socks](https://github.com/xjasonlyu/tun2socks)（MIT）和 [Wintun](https://www.wintun.net/)，许可证与源码说明在 `gui/runtime`。分流规则使用 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)（与 Clash Verge Rev 相同的 geosite / geoip 数据，GPL-3.0），许可证在 `internal/routing/data`。
