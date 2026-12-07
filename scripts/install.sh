#!/usr/bin/env bash
# txlite one-click installer for Ubuntu / Debian.
#   bash <(curl -fsSL https://raw.githubusercontent.com/674542449/tunnelx-lite/main/scripts/install.sh)
#   ... install.sh [install|update|uninstall]
#   Optional: PORT=10001 VLESS_PORT=443 HY2_PORT=10002 TUIC_PORT=10003 ANYTLS_PORT=10004 PANEL_PORT=8443 INBOUND=ipv4|ipv6
set -Eeuo pipefail
REPO=674542449/tunnelx-lite
BIN=/usr/local/bin/txlite
FW_HELPER=/usr/local/libexec/txlite-fw
DIR=/var/lib/txlite
UNIT=/etc/systemd/system/txlite.service

red(){ printf '\033[31m%s\033[0m\n' "$*"; }
green(){ printf '\033[32m%s\033[0m\n' "$*"; }
die(){ red "错误：$*" >&2; exit 1; }

test "$(id -u)" = 0 || die "请使用 root 运行"
. /etc/os-release
case "${ID:-}" in ubuntu|debian) ;; *) die "仅支持 Ubuntu / Debian";; esac
command -v systemctl >/dev/null || die "需要 systemd"
case "$(uname -m)" in x86_64|amd64) arch=amd64;; aarch64|arm64) arch=arm64;; *) die "不支持的 CPU 架构：$(uname -m)";; esac

download(){
  local base="https://github.com/$REPO/releases/latest/download" work want
  work=$(mktemp -d); trap 'rm -rf "${work:-}"; trap - RETURN' RETURN
  echo "下载 txlite（linux-$arch）……"
  curl -fsSL --retry 3 -o "$work/txlite" "$base/txlite-linux-$arch"
  curl -fsSL --retry 3 -o "$work/SHA256SUMS" "$base/SHA256SUMS"
  want=$(tr -d '\r' < "$work/SHA256SUMS" | grep -E "[ *]txlite-linux-$arch\$" | cut -d' ' -f1 || true)
  test -n "$want" || die "SHA256SUMS 中未找到 txlite-linux-$arch 校验记录"
  test "$(sha256sum "$work/txlite" | cut -d' ' -f1)" = "$want" || die "下载文件校验失败"
  install -m 755 "$work/txlite" "$BIN.new" && mv -f "$BIN.new" "$BIN"
}

# BBR + fq is best effort: containers and old kernels keep their defaults.
# Clients keep one long-lived connection, so it must not fall back to slow
# start whenever the user pauses between pages (tcp_slow_start_after_idle).
enable_bbr(){
  local conf=/etc/sysctl.d/99-txlite-bbr.conf
  # Enlarge Linux TCP buffers (32 MB) and tune high-BDP cross-border TCP throughput.
  { printf '%s\n' \
    'net.ipv4.tcp_slow_start_after_idle = 0' \
    'net.ipv4.tcp_mtu_probing = 1' \
    'net.ipv4.tcp_window_scaling = 1' \
    'net.ipv4.tcp_sack = 1' \
    'net.ipv4.tcp_fastopen = 3' \
    'net.ipv4.tcp_tw_reuse = 1' \
    'net.core.rmem_max = 33554432' \
    'net.core.wmem_max = 33554432' \
    'net.core.rmem_default = 262144' \
    'net.core.wmem_default = 262144' \
    'net.core.netdev_max_backlog = 32768' \
    'net.core.somaxconn = 8192' \
    'net.ipv4.tcp_max_syn_backlog = 8192' \
    'net.ipv4.tcp_rmem = 4096 262144 33554432' \
    'net.ipv4.tcp_wmem = 4096 262144 33554432' \
    >/etc/sysctl.d/99-txlite-tcp.conf && chmod 644 /etc/sysctl.d/99-txlite-tcp.conf; } 2>/dev/null || true
  sysctl -p /etc/sysctl.d/99-txlite-tcp.conf >/dev/null 2>&1 || true
  modprobe tcp_bbr >/dev/null 2>&1 || true
  if ! grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    echo "提示：内核不支持 BBR，保持系统默认"; return 0
  fi
  { printf 'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' >"$conf" && chmod 644 "$conf"; } 2>/dev/null || true
  if modinfo tcp_bbr >/dev/null 2>&1 && test -d /etc/modules-load.d; then
    { echo tcp_bbr >/etc/modules-load.d/txlite-bbr.conf && chmod 644 /etc/modules-load.d/txlite-bbr.conf; } 2>/dev/null || true
  fi
  sysctl -q -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
  sysctl -q -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
  if test "$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null)" = bbr; then echo "已开启 BBR + fq"; else echo "提示：当前环境不允许修改拥塞控制（例如容器），保持默认"; fi
}

rules_py='
import json, sys
c = json.load(open(sys.argv[1]))
def is_on(k, default=True):
    v = c.get(k, default)
    return default if v is None else bool(v)
def port_of(k):
    v = c.get(k, 0)
    return int(v) if isinstance(v, (int, float)) else 0
out = []
if is_on("warp_enabled", True) and port_of("port") > 0:
    out.append(f"tcp:{port_of(\"port\")}")
if is_on("reality_enabled", True) and port_of("vless_port") > 0:
    out.append(f"tcp:{port_of(\"vless_port\")}")
if is_on("hy2_enabled", True) and port_of("hy2_port") > 0:
    out.append(f"udp:{port_of(\"hy2_port\")}")
if is_on("tuic_enabled", True) and port_of("tuic_port") > 0:
    out.append(f"udp:{port_of(\"tuic_port\")}")
if is_on("anytls_enabled", True) and port_of("anytls_port") > 0:
    out.append(f"tcp:{port_of(\"anytls_port\")}")
if port_of("panel_port") > 0:
    out.append(f"tcp:{port_of(\"panel_port\")}")
print(" ".join(out))
'

write_fw_helper(){
  install -d -m 755 /usr/local/libexec
  cat >"$FW_HELPER" <<'FWEOF'
#!/usr/bin/env bash
set -euo pipefail
CFG=/var/lib/txlite/config.json
STATE=/var/lib/txlite/.fw-rules
test -f "$CFG" || exit 0
list="$(python3 -c '
import json, sys
c = json.load(open(sys.argv[1]))
def is_on(k, default=True):
    v = c.get(k, default)
    return default if v is None else bool(v)
def port_of(k):
    v = c.get(k, 0)
    return int(v) if isinstance(v, (int, float)) else 0
out = []
if is_on("warp_enabled", True) and port_of("port") > 0:
    out.append(f"tcp:{port_of(\"port\")}")
if is_on("reality_enabled", True) and port_of("vless_port") > 0:
    out.append(f"tcp:{port_of(\"vless_port\")}")
if is_on("hy2_enabled", True) and port_of("hy2_port") > 0:
    out.append(f"udp:{port_of(\"hy2_port\")}")
if is_on("tuic_enabled", True) and port_of("tuic_port") > 0:
    out.append(f"udp:{port_of(\"tuic_port\")}")
if is_on("anytls_enabled", True) and port_of("anytls_port") > 0:
    out.append(f"tcp:{port_of(\"anytls_port\")}")
if port_of("panel_port") > 0:
    out.append(f"tcp:{port_of(\"panel_port\")}")
print(" ".join(out))
' "$CFG" 2>/dev/null || true)"
test -n "$list" || exit 0
if command -v ufw >/dev/null; then
  ufw_st="$(ufw status 2>/dev/null || true)"
  case "$ufw_st" in
    *"Status: active"*)
      if test -f "$STATE"; then
        while IFS= read -r old_r; do
          test -n "$old_r" || continue
          case " $list " in
            *" $old_r "*) ;;
            *) ufw delete allow "${old_r#*:}/${old_r%%:*}" >/dev/null 2>&1 || true ;;
          esac
        done < "$STATE"
      fi
      for r in $list; do ufw allow "${r#*:}/${r%%:*}" >/dev/null 2>&1 || true; done
      ;;
  esac
fi
printf '%s\n' $list >"$STATE" 2>/dev/null || true
changed=""
for fw in iptables ip6tables; do
  command -v "$fw" >/dev/null || continue
  # 清理已停用或更改端口的旧 txlite 规则，再按当前配置放行
  rules_dump="$("$fw" -S INPUT 2>/dev/null || true)"
  while IFS= read -r line; do
    case "$line" in
      *"--comment txlite"*"-j ACCEPT"*)
        del_args="${line#-A }"
        "$fw" -D $del_args >/dev/null 2>&1 && changed=1 || true
        ;;
    esac
  done <<< "$rules_dump"
  case "$rules_dump" in
    *"-j REJECT"*|*"-P INPUT DROP"*|*"-j DROP"*)
      for r in $list; do
        proto=${r%%:*}; p=${r#*:}
        "$fw" -C INPUT -p "$proto" --dport "$p" -m comment --comment txlite -j ACCEPT 2>/dev/null && continue
        "$fw" -I INPUT -p "$proto" --dport "$p" -m comment --comment txlite -j ACCEPT 2>/dev/null && changed=1 || true
      done
      ;;
  esac
done
if test -n "$changed" && command -v netfilter-persistent >/dev/null; then netfilter-persistent save >/dev/null 2>&1 || true; fi
FWEOF
  chmod 755 "$FW_HELPER"
}

write_unit(){
  write_fw_helper
  cat >"$UNIT" <<UNIT
[Unit]
Description=txlite proxy server and panel
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=txlite
Group=txlite
ExecStartPre=+-/usr/local/libexec/txlite-fw
ExecStart=$BIN -dir $DIR run
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DIR
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$UNIT"
}

rules(){
  python3 -c "$rules_py" "$DIR/config.json" 2>/dev/null || true
}

ufw_is_active(){
  command -v ufw >/dev/null || return 1
  local st
  st="$(ufw status 2>/dev/null || true)"
  case "$st" in
    *"Status: active"*) return 0 ;;
    *) return 1 ;;
  esac
}

# iptables_ports insert|delete: 识别尾部 REJECT、默认 DROP 与尾部 DROP，并在写入前先清理历史 txlite 规则。
iptables_ports(){
  local action=$1 fw r proto p changed="" chains line
  local all_rules
  all_rules="$(rules)"
  for fw in iptables ip6tables; do
    command -v "$fw" >/dev/null || continue
    chains="$("$fw" -S INPUT 2>/dev/null || true)"
    while IFS= read -r line; do
      case "$line" in
        *"--comment txlite"*"-j ACCEPT"*)
          "$fw" -D ${line#-A } >/dev/null 2>&1 && changed=1 || true
          ;;
      esac
    done <<< "$chains"
    if test "$action" = insert; then
      case "$chains" in
        *"-j REJECT"*|*"-P INPUT DROP"*|*"-j DROP"*) ;;
        *) continue ;;
      esac
      for r in $all_rules; do
        proto=${r%%:*}; p=${r#*:}
        "$fw" -C INPUT -p "$proto" --dport "$p" -m comment --comment txlite -j ACCEPT 2>/dev/null && continue
        "$fw" -I INPUT -p "$proto" --dport "$p" -m comment --comment txlite -j ACCEPT 2>/dev/null && { echo "$fw 已放行 $p/$proto"; changed=1; } || true
      done
    else
      for r in $all_rules; do
        proto=${r%%:*}; p=${r#*:}
        while "$fw" -D INPUT -p "$proto" --dport "$p" -m comment --comment txlite -j ACCEPT 2>/dev/null; do changed=1; done
      done
    fi
  done
  if test -n "$changed" && command -v netfilter-persistent >/dev/null; then netfilter-persistent save >/dev/null 2>&1 || true; fi
}

open_firewall(){
  local all_rules r proto p hint_list="" old_r
  all_rules="$(rules)"
  if ufw_is_active; then
    if test -f "$DIR/.fw-rules"; then
      while IFS= read -r old_r; do
        test -n "$old_r" || continue
        case " $all_rules " in
          *" $old_r "*) ;;
          *) ufw delete allow "${old_r#*:}/${old_r%%:*}" >/dev/null 2>&1 || true ;;
        esac
      done < "$DIR/.fw-rules"
    fi
    for r in $all_rules; do ufw allow "${r#*:}/${r%%:*}" >/dev/null 2>&1 && echo "ufw 已放行 ${r#*:}/${r%%:*}" || true; done
  fi
  if test -n "$all_rules"; then printf '%s\n' $all_rules >"$DIR/.fw-rules" 2>/dev/null || true; fi
  iptables_ports insert
  for r in $all_rules; do
    proto=${r%%:*}; p=${r#*:}
    hint_list="${hint_list:+$hint_list、}${p}/${proto^^}"
  done
  echo "若使用云服务器，请在安全组中放行以下端口：${hint_list:-无}。"
}

install_all(){
  export DEBIAN_FRONTEND=noninteractive
  missing=()
  for c in curl python3; do command -v "$c" >/dev/null || missing+=("$c"); done
  if test "${#missing[@]}" -gt 0; then apt-get update -qq; apt-get install -y -qq ca-certificates "${missing[@]}" >/dev/null; fi
  download
  id txlite >/dev/null 2>&1 || useradd --system --home "$DIR" --shell /usr/sbin/nologin txlite
  install -d -m 700 -o txlite -g txlite "$DIR"
  enable_bbr
  local first_log=""
  if test ! -f "$DIR/config.json"; then
    first_log="$(mktemp)"
    trap 'rm -f "${first_log:-}"' RETURN
    # 以 root 身份执行 init，确保 VLESS 默认优先绑定 443 端口不被权限拦截，随后收紧归属权
    "$BIN" -dir "$DIR" -port "${PORT:-0}" -vless-port "${VLESS_PORT:-0}" -hy2-port "${HY2_PORT:-0}" -tuic-port "${TUIC_PORT:-0}" -anytls-port "${ANYTLS_PORT:-0}" -panel-port "${PANEL_PORT:-0}" -inbound "${INBOUND:-}" -outbound "ipv4" init | tee "$first_log"
    chown -R txlite:txlite "$DIR"
    chmod 700 "$DIR"
    chmod 600 "$DIR/config.json" "$DIR/cert.pem" "$DIR/key.pem" 2>/dev/null || true
  fi
  write_unit
  systemctl daemon-reload
  systemctl enable txlite >/dev/null
  # restart (not enable --now) so a reinstall also loads the replaced binary
  systemctl restart txlite
  sleep 2
  systemctl is-active --quiet txlite || { journalctl -u txlite -n 20 --no-pager; die "服务启动失败"; }
  open_firewall
  green "安装完成。"
  "$BIN" -dir "$DIR" info || true
  if test -n "$first_log" && test -f "$first_log"; then grep "面板密码" "$first_log" || true; fi
  echo; echo "后续可执行 txlite 命令打开管理菜单。"
}

case "${1:-install}" in
  install) install_all ;;
  update)
    test -x "$BIN" || die "尚未安装"
    download; enable_bbr; write_unit
    # 重启前先通过二进制完成旧版配置的多协议迁移，确保 ExecStartPre 能一次性放行所有新增端口
    if test -f "$DIR/config.json"; then
      "$BIN" -dir "$DIR" info >/dev/null 2>&1 || true
      chown -R txlite:txlite "$DIR"
    fi
    systemctl daemon-reload; systemctl restart txlite; sleep 2
    systemctl is-active --quiet txlite || { journalctl -u txlite -n 20 --no-pager; die "服务启动失败"; }
    open_firewall; green "已更新至 $("$BIN" version)" ;;
  uninstall)
    if test -r /dev/tty; then
      read -rp "是否确认卸载 txlite？配置文件与密钥将一并删除，原有分享链接将永久失效 [y/N]: " ok </dev/tty
    else
      read -rp "是否确认卸载 txlite？配置文件与密钥将一并删除，原有分享链接将永久失效 [y/N]: " ok
    fi
    case "$ok" in y|Y) ;; *) echo "已取消操作"; exit 0;; esac
    systemctl disable --now txlite >/dev/null 2>&1 || true
    if ufw_is_active; then
      if test -f "$DIR/.fw-rules"; then
        while IFS= read -r r; do
          test -n "$r" || continue
          ufw delete allow "${r#*:}/${r%%:*}" >/dev/null 2>&1 || true
        done < "$DIR/.fw-rules"
      fi
      for r in $(rules); do ufw delete allow "${r#*:}/${r%%:*}" >/dev/null 2>&1 || true; done
    fi
    iptables_ports delete
    rm -f "$UNIT" "$BIN" "$FW_HELPER" /etc/sysctl.d/99-txlite-bbr.conf /etc/sysctl.d/99-txlite-tcp.conf /etc/modules-load.d/txlite-bbr.conf
    systemctl daemon-reload
    rm -rf "$DIR"
    userdel txlite 2>/dev/null || true
    green "卸载完成。BBR 内核参数将在系统重启后恢复默认值。" ;;
  *) die "用法：install.sh [install|update|uninstall]" ;;
esac
