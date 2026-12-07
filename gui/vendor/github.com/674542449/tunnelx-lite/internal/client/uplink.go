package client

import (
	"slices"
	"strings"
)

const (
	uplinkFamilyIPv4         uint16 = 2
	uplinkFamilyIPv6         uint16 = 23
	ifTypeSoftwareLoopback   uint32 = 24
)

// PhysicalUplink 描述本机物理出口网卡索引，以及是否检测到本程序自有 TUN（OwnTUN）或第三方代理虚拟网卡（ExternalTUN）接管系统默认/分流捕获路由。
type PhysicalUplink struct {
	IfIndexV4       uint32
	IfIndexV6       uint32
	OwnTUN          bool
	ExternalTUN     bool
	ExternalTUNName string
}

type uplinkIface struct {
	Index       uint32
	Alias       string
	Description string
	OperUp      bool
	Hardware    bool
	IfType      uint32
}

type uplinkRoute struct {
	Family       uint16
	IfIndex      uint32
	PrefixLength uint8
	Cost         uint64
}

var virtualAdapterKeywords = []string{
	"wintun",
	"wireguard",
	"sing-tun",
	"sing-box",
	"singtun",
	"singbox",
	"clash",
	"mihomo",
	"flclash",
	"v2ray",
	"nekobox",
	"tap-windows",
	"openvpn",
	"tailscale",
	"zerotier",
	"utun",
	"vpn",
	"tunnel",
	"tun2socks",
	"hiddify",
	"nekoray",
	"xray",
}

const ifTypeTunnel = 131

func isOwnTunnelAdapter(alias string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(alias)), "tunnelx-")
}

func isVirtualAdapterName(alias, desc string, hardware bool, ifType uint32) bool {
	if isOwnTunnelAdapter(alias) {
		return true
	}
	if ifType == ifTypeSoftwareLoopback || ifType == ifTypeTunnel {
		return true
	}
	text := strings.ToLower(alias + " " + desc)
	if slices.ContainsFunc(virtualAdapterKeywords, func(kw string) bool {
		return strings.Contains(text, kw)
	}) {
		return true
	}
	if hardware {
		return false
	}
	return false
}

func adapterDisplayName(iface uplinkIface) string {
	if s := strings.TrimSpace(iface.Alias); s != "" {
		return s
	}
	return strings.TrimSpace(iface.Description)
}

func selectPhysicalUplink(ifaces map[uint32]uplinkIface, routes []uplinkRoute) PhysicalUplink {
	var out PhysicalUplink
	for _, family := range []uint16{uplinkFamilyIPv4, uplinkFamilyIPv6} {
		var bestActive *uplinkRoute
		var bestActiveIface uplinkIface
		var bestActiveVirt bool

		var bestPhys *uplinkRoute
		for i := range routes {
			r := &routes[i]
			if r.Family != family || (r.PrefixLength != 0 && r.PrefixLength != 1) {
				continue
			}
			iface, ok := ifaces[r.IfIndex]
			if !ok || !iface.OperUp {
				continue
			}
			if isOwnTunnelAdapter(iface.Alias) {
				// 仅记录本程序自有 TUN 处于激活状态（用于直连 DoH 绕过），不计入第三方虚拟网卡冲突检测。
				out.OwnTUN = true
				continue
			}
			virt := isVirtualAdapterName(iface.Alias, iface.Description, iface.Hardware, iface.IfType)
			if bestActive == nil || r.PrefixLength > bestActive.PrefixLength || (r.PrefixLength == bestActive.PrefixLength && r.Cost < bestActive.Cost) {
				bestActive = r
				bestActiveIface = iface
				bestActiveVirt = virt
			}
			if !virt && r.PrefixLength == 0 {
				if bestPhys == nil || r.Cost < bestPhys.Cost {
					bestPhys = r
				}
			}
		}
		if bestPhys != nil {
			if family == uplinkFamilyIPv4 {
				out.IfIndexV4 = bestPhys.IfIndex
			} else {
				out.IfIndexV6 = bestPhys.IfIndex
			}
		}
		if bestActive != nil && bestActiveVirt {
			out.ExternalTUN = true
			if out.ExternalTUNName == "" {
				out.ExternalTUNName = adapterDisplayName(bestActiveIface)
			}
		}
	}
	return out
}
