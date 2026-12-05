//go:build windows

package tunmode

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	tunIPv4Addr      = "198.18.77.1"
	tunIPv4PrefixLen = 30
	tunIPv6Addr      = "fd01:198:18::1"
	tunIPv6PrefixLen = 126

	tunDNSv4CSV   = "1.1.1.1,8.8.8.8"
	tunDNSv6CSV   = "2606:4700:4700::1111,2001:4860:4860::8888"
	tunNRPTComment = "txlite-tun"

	tunDefaultMetric uint32 = 1
	tunDefaultMTU    uint32 = 1500
	tunExemptMetric  uint32 = 4276

	mibIfTableLevelNormal uint32 = 0
	ifOperStatusUp        uint32 = 1
	ipDadStatePreferred   uint32 = 4

	ifTypeLoopback uint32 = 24
	ifTypeTunnel   uint32 = 131

	dnsInterfaceSettingsVer1 uint32 = 1
	dnsSettingIPv6           uint64 = 0x0001
	dnsSettingNameserver     uint64 = 0x0002

	errorNotFound            syscall.Errno = 1168
	errorObjectAlreadyExists syscall.Errno = 5010

	ipSuffixOriginRandom uint32 = 5

	// 1601-01-01 (Win32 FILETIME 纪元) 到 0001-01-01 (.NET DateTime.Ticks 纪元) 相差精确 4 个 400 年周期
	dotNetFiletimeEpochOffsetTicks int64 = 504911232000000000

	nrptBasePath = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
)

var (
	tunAliasPattern = regexp.MustCompile(`^tunnelX-[a-f0-9]{12}$`)
	tunGUIDPattern  = regexp.MustCompile(`^\{[a-fA-F0-9-]{36}\}$`)
)

var (
	modIphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")
	modDnsapi   = windows.NewLazySystemDLL("dnsapi.dll")

	procInitializeIpForwardEntry        = modIphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2           = modIphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2           = modIphlpapi.NewProc("DeleteIpForwardEntry2")
	procInitializeUnicastIpAddressEntry = modIphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry     = modIphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastIpAddressEntry     = modIphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procGetIpInterfaceEntry             = modIphlpapi.NewProc("GetIpInterfaceEntry")
	procSetIpInterfaceEntry             = modIphlpapi.NewProc("SetIpInterfaceEntry")
	procSetInterfaceDnsSettings         = modIphlpapi.NewProc("SetInterfaceDnsSettings")

	procDnsFlushResolverCache = modDnsapi.NewProc("DnsFlushResolverCache")
)

var virtualAdapterKeywords = []string{
	"wintun",
	"wireguard",
	"sing-tun",
	"singtun",
	"singbox",
	"sing-box",
	"clash",
	"mihomo",
	"flclash",
	"v2ray",
	"nekobox",
	"nekoray",
	"xray",
	"tap-windows",
	"openvpn",
	"tailscale",
	"zerotier",
	"utun",
	"vpn",
	"tunnel",
	"tunnelx-",
	"loopback",
	"teredo",
	"isatap",
	"6to4",
	"txlite",
}

// dnsInterfaceSettings 对应 Windows SDK netioapi.h 中的 DNS_INTERFACE_SETTINGS (64 位下严格为 64 字节)。
type dnsInterfaceSettings struct {
	Version             uint32
	Flags               uint64
	Domain              *uint16
	NameServer          *uint16
	SearchList          *uint16
	RegistrationEnabled uint32
	RegisterAdapterName uint32
	EnableLLMNR         uint32
	QueryAdapterName    uint32
	ProfileNameServer   *uint16
}

type savedRoute struct {
	Prefix  string `json:"Prefix"`
	Index   uint32 `json:"Index"`
	NextHop string `json:"NextHop"`
	Metric  uint32 `json:"Metric"`
}

type savedState struct {
	Alias      string       `json:"Alias"`
	GUID       string       `json:"GUID"`
	Routes     []savedRoute `json:"Routes"`
	ChildPID   int          `json:"ChildPID"`
	ChildStart string       `json:"ChildStart"`
	NRPTKey    string       `json:"NRPTKey,omitempty"`
}

type uplinkRouteCandidate struct {
	IfIndex     uint32
	NextHop     netip.Addr
	TotalMetric uint32
	Alias       string
}

type uplinkSnapshot struct {
	IfIndexV4  uint32
	IfIndexV6  uint32
	NextHopV4  netip.Addr
	NextHopV6  netip.Addr
	DNSServers []string
	Signature  string
}

func isVirtualAdapterText(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	for _, kw := range virtualAdapterKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func normalizeGUIDString(g windows.GUID) string {
	return strings.ToUpper(fmt.Sprintf(
		"%08x-%04x-%04x-%04x-%012x",
		g.Data1, g.Data2, g.Data3,
		binary.BigEndian.Uint16(g.Data4[:2]),
		g.Data4[2:8],
	))
}

func trimGUIDBraces(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	return strings.ToUpper(s)
}

func newBracedGUIDString() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("{%08X-%04X-%04X-%04X-%012X}",
		binary.BigEndian.Uint32(b[0:4]),
		binary.BigEndian.Uint16(b[4:6]),
		binary.BigEndian.Uint16(b[6:8]),
		binary.BigEndian.Uint16(b[8:10]),
		b[10:16],
	), nil
}

func setSockaddrInet(sa *windows.RawSockaddrInet, addr netip.Addr) error {
	if sa == nil {
		return errors.New("空 sockaddr 指针")
	}
	*sa = windows.RawSockaddrInet{}
	addr = addr.Unmap()
	if addr.Is4() {
		sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa))
		sa4.Family = windows.AF_INET
		sa4.Addr = addr.As4()
		return nil
	}
	if addr.Is6() {
		sa6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(sa))
		sa6.Family = windows.AF_INET6
		sa6.Addr = addr.As16()
		return nil
	}
	return fmt.Errorf("不支持的 IP 地址: %v", addr)
}

func readSockaddrInet(sa *windows.RawSockaddrInet) (netip.Addr, bool) {
	if sa == nil {
		return netip.Addr{}, false
	}
	switch sa.Family {
	case windows.AF_INET:
		sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa))
		return netip.AddrFrom4(sa4.Addr), true
	case windows.AF_INET6:
		sa6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(sa))
		return netip.AddrFrom16(sa6.Addr), true
	default:
		return netip.Addr{}, false
	}
}

func formatPrefix(p windows.IpAddressPrefix) string {
	addr, ok := readSockaddrInet(&p.Prefix)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s/%d", addr.String(), p.PrefixLength)
}

func parseSocketAddr(sa *windows.SocketAddress) (netip.Addr, bool) {
	if sa == nil || sa.Sockaddr == nil || sa.SockaddrLength < 4 {
		return netip.Addr{}, false
	}
	raw := (*windows.RawSockaddrInet)(unsafe.Pointer(sa.Sockaddr))
	return readSockaddrInet(raw)
}

func checkWin32Err(callName string, r1 uintptr, err error) error {
	if r1 == 0 {
		return nil
	}
	errno := syscall.Errno(r1)
	if errno != 0 {
		return fmt.Errorf("%s 失败 (code=%d): %w", callName, r1, errno)
	}
	if err != nil && !errors.Is(err, windows.ERROR_SUCCESS) {
		return fmt.Errorf("%s 失败: %w", callName, err)
	}
	return fmt.Errorf("%s 返回状态码 %d", callName, r1)
}

func listIfRows() ([]windows.MibIfRow2, error) {
	var table *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(mibIfTableLevelNormal, &table); err != nil {
		return nil, fmt.Errorf("GetIfTable2Ex 失败: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	src := unsafe.Slice(&table.Table[0], int(table.NumEntries))
	out := make([]windows.MibIfRow2, len(src))
	copy(out, src)
	return out, nil
}

func findTUNAdapter(alias, guidStr string) (windows.MibIfRow2, bool, error) {
	rows, err := listIfRows()
	if err != nil {
		return windows.MibIfRow2{}, false, err
	}
	wantGUID := trimGUIDBraces(guidStr)
	for _, row := range rows {
		if row.InterfaceIndex == 0 {
			continue
		}
		if wantGUID != "" && normalizeGUIDString(row.InterfaceGuid) == wantGUID {
			return row, true, nil
		}
		if alias != "" && strings.EqualFold(windows.UTF16ToString(row.Alias[:]), alias) {
			return row, true, nil
		}
	}
	return windows.MibIfRow2{}, false, nil
}

func setAdapterMetricAndMTU(luid uint64, family uint16, metric, mtu uint32) error {
	var row windows.MibIpInterfaceRow
	row.Family = family
	row.InterfaceLuid = luid

	r1, _, err := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if err := checkWin32Err("GetIpInterfaceEntry", r1, err); err != nil {
		return err
	}

	row.UseAutomaticMetric = 0
	row.Metric = metric
	row.NlMtu = mtu
	row.DadTransmits = 0
	if family == windows.AF_INET {
		// Windows IP Helper API 要求 AF_INET 调用 SetIpInterfaceEntry 时 SitePrefixLength 必须为 0
		row.SitePrefixLength = 0
	}

	r1, _, err = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	return checkWin32Err("SetIpInterfaceEntry", r1, err)
}

func addUnicastIP(luid uint64, addrStr string, prefixLen uint8) error {
	addr, err := netip.ParseAddr(addrStr)
	if err != nil {
		return err
	}
	var row windows.MibUnicastIpAddressRow
	_, _, _ = procInitializeUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.OnLinkPrefixLength = prefixLen
	if err := setSockaddrInet((*windows.RawSockaddrInet)(unsafe.Pointer(&row.Address)), addr); err != nil {
		return err
	}

	r1, _, callErr := procCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	if syscall.Errno(r1) == errorObjectAlreadyExists {
		return nil
	}
	return checkWin32Err("CreateUnicastIpAddressEntry", r1, callErr)
}

func waitPreferredIP(ctx context.Context, ifIndex uint32, targetStr string, timeout time.Duration) error {
	target, err := netip.ParseAddr(targetStr)
	if err != nil {
		return err
	}
	target = target.Unmap()
	family := uint16(windows.AF_INET)
	if target.Is6() {
		family = windows.AF_INET6
	}

	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()

	for {
		var table *windows.MibUnicastIpAddressTable
		if err := windows.GetUnicastIpAddressTable(family, &table); err == nil {
			rows := unsafe.Slice(&table.Table[0], int(table.NumEntries))
			found := false
			for i := range rows {
				if rows[i].InterfaceIndex != ifIndex || rows[i].DadState != ipDadStatePreferred {
					continue
				}
				ip, ok := readSockaddrInet((*windows.RawSockaddrInet)(unsafe.Pointer(&rows[i].Address)))
				if ok && ip.Unmap() == target {
					found = true
					break
				}
			}
			windows.FreeMibTable(unsafe.Pointer(table))
			if found {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待网卡 %d 地址 %s 进入 Preferred 状态超时", ifIndex, targetStr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func addIPForwardEntry(luid uint64, ifIndex uint32, prefixStr, nextHopStr string, metric uint32) error {
	pfx, err := netip.ParsePrefix(prefixStr)
	if err != nil {
		return err
	}
	pfx = pfx.Masked()
	family := uint16(windows.AF_INET)
	if pfx.Addr().Is6() {
		family = windows.AF_INET6
	}

	var row windows.MibIpForwardRow2
	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	if luid != 0 {
		row.InterfaceLuid = luid
	}
	if ifIndex != 0 {
		row.InterfaceIndex = ifIndex
	}
	row.DestinationPrefix.PrefixLength = uint8(pfx.Bits())
	if err := setSockaddrInet(&row.DestinationPrefix.Prefix, pfx.Addr()); err != nil {
		return err
	}

	if nextHopStr != "" {
		nh, nhErr := netip.ParseAddr(nextHopStr)
		if nhErr != nil {
			return nhErr
		}
		if err := setSockaddrInet(&row.NextHop, nh); err != nil {
			return err
		}
	} else {
		// InitializeIpForwardEntry 默认将 NextHop.Family 设为 AF_UNSPEC，必须显式填充对应协议族
		row.NextHop.Family = family
	}
	row.Metric = metric

	r1, _, callErr := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if syscall.Errno(r1) == errorObjectAlreadyExists {
		return nil
	}
	return checkWin32Err("CreateIpForwardEntry2", r1, callErr)
}

func addRoute(luid uint64, prefixStr, nextHopStr string, metric uint32) error {
	return addIPForwardEntry(luid, 0, prefixStr, nextHopStr, metric)
}

func addRouteOnIfIndex(ifIndex uint32, prefixStr, nextHopStr string, metric uint32) error {
	return addIPForwardEntry(0, ifIndex, prefixStr, nextHopStr, metric)
}

func removeSavedRoutes(routes []savedRoute, tunLUID uint64, tunIndex uint32) error {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	type routeKey struct {
		prefix  string
		index   uint32
		nextHop string
	}
	targets := make(map[routeKey]struct{}, len(routes))
	for _, r := range routes {
		if r.Prefix == "" || r.Index == 0 {
			continue
		}
		targets[routeKey{
			prefix:  r.Prefix,
			index:   r.Index,
			nextHop: normalizeRouteNextHop(r.Prefix, r.NextHop),
		}] = struct{}{}
	}

	rows := unsafe.Slice(&table.Table[0], int(table.NumEntries))
	var firstErr error
	for i := range rows {
		row := &rows[i]
		match := false
		if tunLUID != 0 && row.InterfaceLuid == tunLUID {
			match = true
		} else if tunIndex != 0 && row.InterfaceIndex == tunIndex {
			match = true
		} else if len(targets) > 0 && row.Metric == tunExemptMetric {
			pfxStr := formatPrefix(row.DestinationPrefix)
			nhAddr, _ := readSockaddrInet(&row.NextHop)
			key := routeKey{
				prefix:  pfxStr,
				index:   row.InterfaceIndex,
				nextHop: normalizeRouteNextHop(pfxStr, nhAddr.String()),
			}
			if _, ok := targets[key]; ok {
				match = true
			}
		}
		if !match {
			continue
		}
		r1, _, callErr := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(row)))
		if r1 != 0 && syscall.Errno(r1) != errorNotFound {
			if firstErr == nil {
				firstErr = checkWin32Err("DeleteIpForwardEntry2", r1, callErr)
			}
		}
	}
	return firstErr
}

func normalizeRouteNextHop(prefix, nextHop string) string {
	if nextHop == "" || nextHop == "0.0.0.0" || nextHop == "::" {
		if strings.Contains(prefix, ":") {
			return "::"
		}
		return "0.0.0.0"
	}
	if addr, err := netip.ParseAddr(nextHop); err == nil {
		return addr.Unmap().String()
	}
	return nextHop
}

func setInterfaceDNS(guid windows.GUID, ipv6 bool, serversCSV string) error {
	if procSetInterfaceDnsSettings.Find() == nil {
		nsPtr, err := windows.UTF16PtrFromString(serversCSV)
		if err != nil {
			return err
		}
		settings := dnsInterfaceSettings{
			Version:    dnsInterfaceSettingsVer1,
			Flags:      dnsSettingNameserver,
			NameServer: nsPtr,
		}
		if ipv6 {
			settings.Flags |= dnsSettingIPv6
		}
		if r1, _, callErr := invokeSetInterfaceDnsSettings(&guid, &settings); r1 == 0 {
			return nil
		} else if !ipv6 {
			_ = callErr
		}
	}

	// 回退写入 Tcpip/Tcpip6 接口注册表
	service := "Tcpip"
	if ipv6 {
		service = "Tcpip6"
	}
	subPath := fmt.Sprintf(`SYSTEM\CurrentControlSet\Services\%s\Parameters\Interfaces\{%s}`, service, normalizeGUIDString(guid))
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, subPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue("NameServer", serversCSV)
}

func resetInterfaceDNS(guid windows.GUID, ipv6 bool) {
	if procSetInterfaceDnsSettings.Find() == nil {
		if emptyPtr, err := windows.UTF16PtrFromString(""); err == nil {
			settings := dnsInterfaceSettings{
				Version:    dnsInterfaceSettingsVer1,
				Flags:      dnsSettingNameserver,
				NameServer: emptyPtr,
			}
			if ipv6 {
				settings.Flags |= dnsSettingIPv6
			}
			_, _, _ = invokeSetInterfaceDnsSettings(&guid, &settings)
		}
	}
	service := "Tcpip"
	if ipv6 {
		service = "Tcpip6"
	}
	subPath := fmt.Sprintf(`SYSTEM\CurrentControlSet\Services\%s\Parameters\Interfaces\{%s}`, service, normalizeGUIDString(guid))
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, subPath, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue("NameServer")
		_ = k.Close()
	}
}

func invokeSetInterfaceDnsSettings(guid *windows.GUID, settings *dnsInterfaceSettings) (uintptr, uintptr, error) {
	switch runtime.GOARCH {
	case "amd64":
		// Windows x64 ABI 规定大于 8 字节的值类型结构体按指针传入
		return procSetInterfaceDnsSettings.Call(uintptr(unsafe.Pointer(guid)), uintptr(unsafe.Pointer(settings)))
	case "arm64":
		parts := (*[2]uint64)(unsafe.Pointer(guid))
		return procSetInterfaceDnsSettings.Call(uintptr(parts[0]), uintptr(parts[1]), uintptr(unsafe.Pointer(settings)))
	default:
		parts := (*[4]uint32)(unsafe.Pointer(guid))
		return procSetInterfaceDnsSettings.Call(
			uintptr(parts[0]), uintptr(parts[1]), uintptr(parts[2]), uintptr(parts[3]),
			uintptr(unsafe.Pointer(settings)),
		)
	}
}

func addNRPTRule(comment string, namespaces []string, servers []string) (string, error) {
	subkey, err := newBracedGUIDString()
	if err != nil {
		return "", err
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptBasePath+`\`+subkey, registry.SET_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()

	if err := k.SetStringsValue("Name", namespaces); err != nil {
		return "", err
	}
	if err := k.SetStringValue("GenericDNSServers", strings.Join(servers, ";")); err != nil {
		return "", err
	}
	if err := k.SetDWordValue("ConfigOptions", 8); err != nil {
		return "", err
	}
	if err := k.SetStringValue("DisplayName", comment); err != nil {
		return "", err
	}
	if err := k.SetStringValue("Comment", comment); err != nil {
		return "", err
	}
	// Version 放在最后写入，降低 Dnscache 在半写入状态下触发注册表监听的竞态风险
	if err := k.SetDWordValue("Version", 2); err != nil {
		return "", err
	}
	return subkey, nil
}

func removeNRPTRuleWithCount(knownKey, comment string) bool {
	removed := false
	if knownKey != "" {
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, nrptBasePath+`\`+knownKey); err == nil {
			removed = true
		}
	}
	parent, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptBasePath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return removed
	}
	names, err := parent.ReadSubKeyNames(-1)
	parent.Close()
	if err != nil {
		return removed
	}
	for _, name := range names {
		subPath := nrptBasePath + `\` + name
		k, openErr := registry.OpenKey(registry.LOCAL_MACHINE, subPath, registry.QUERY_VALUE)
		if openErr != nil {
			continue
		}
		c, _, _ := k.GetStringValue("Comment")
		d, _, _ := k.GetStringValue("DisplayName")
		k.Close()
		if comment != "" && (strings.EqualFold(c, comment) || strings.EqualFold(d, comment)) {
			if err := registry.DeleteKey(registry.LOCAL_MACHINE, subPath); err == nil {
				removed = true
			}
		}
	}
	return removed
}

func flushDNSNative() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return err
	}
	_, _, _ = procDnsFlushResolverCache.Call()
	return nil
}

func isTUNAlias(alias string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(alias)), "tunnelx-")
}

func collectNonRandomPreferredIPsByIf() map[uint32][]string {
	result := make(map[uint32][]string)
	var table *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_UNSPEC, &table); err != nil {
		return result
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	rows := unsafe.Slice(&table.Table[0], int(table.NumEntries))
	for i := range rows {
		r := &rows[i]
		// 忽略非 Preferred 状态、RFC 4941 临时随机后缀及链路本地地址，防止周期性隐私地址轮换触发误重连
		if r.DadState != ipDadStatePreferred || r.SuffixOrigin == ipSuffixOriginRandom {
			continue
		}
		ip, ok := readSockaddrInet((*windows.RawSockaddrInet)(unsafe.Pointer(&r.Address)))
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() {
			continue
		}
		result[r.InterfaceIndex] = append(result[r.InterfaceIndex], ip.String())
	}
	for idx := range result {
		sort.Strings(result[idx])
	}
	return result
}

func snapshotUplinkAndExempt(exemptTargets []string) (uplinkSnapshot, []savedRoute, bool) {
	ifRows, _ := listIfRows()
	ifAliasMap := make(map[uint32]string, len(ifRows))
	ifStatusMap := make(map[uint32]uint32, len(ifRows))
	ifMetricMap := make(map[uint64]uint32)
	virtualIdx := make(map[uint32]bool, len(ifRows))

	for i := range ifRows {
		r := &ifRows[i]
		alias := windows.UTF16ToString(r.Alias[:])
		desc := windows.UTF16ToString(r.Description[:])
		ifAliasMap[r.InterfaceIndex] = alias
		ifStatusMap[r.InterfaceIndex] = r.OperStatus
		if r.OperStatus != ifOperStatusUp ||
			r.Type == ifTypeLoopback ||
			r.Type == ifTypeTunnel ||
			isTUNAlias(alias) ||
			isVirtualAdapterText(alias) ||
			isVirtualAdapterText(desc) {
			virtualIdx[r.InterfaceIndex] = true
		}
	}

	var ipIfTable *windows.MibIpInterfaceTable
	if err := windows.GetIpInterfaceTable(windows.AF_UNSPEC, &ipIfTable); err == nil {
		rows := unsafe.Slice(&ipIfTable.Table[0], int(ipIfTable.NumEntries))
		for i := range rows {
			key := (uint64(rows[i].Family) << 32) | uint64(rows[i].InterfaceIndex)
			ifMetricMap[key] = rows[i].Metric
		}
		windows.FreeMibTable(unsafe.Pointer(ipIfTable))
	}

	preferredIPs := collectNonRandomPreferredIPsByIf()
	var bestV4, bestV6 *uplinkRouteCandidate
	var sigItems []string
	sawStaleTUNRoute := false
	existingRoutes := make(map[string]struct{})

	var fwdTable *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &fwdTable); err == nil {
		rows := unsafe.Slice(&fwdTable.Table[0], int(fwdTable.NumEntries))
		for i := range rows {
			r := &rows[i]
			if isTUNAlias(ifAliasMap[r.InterfaceIndex]) {
				sawStaleTUNRoute = true
				continue
			}
			if fullPfx := formatPrefix(r.DestinationPrefix); fullPfx != "" {
				existingRoutes[fmt.Sprintf("%s|%d", fullPfx, r.InterfaceIndex)] = struct{}{}
			}
			pfxAddr, ok := readSockaddrInet(&r.DestinationPrefix.Prefix)
			if !ok || r.DestinationPrefix.PrefixLength != 0 || !pfxAddr.IsUnspecified() {
				continue
			}
			nh, _ := readSockaddrInet(&r.NextHop)
			family := r.DestinationPrefix.Prefix.Family
			sigItems = append(sigItems, fmt.Sprintf(
				"%s|%d|%s|%d|%d|%s",
				formatPrefix(r.DestinationPrefix),
				r.InterfaceIndex,
				nh.Unmap().String(),
				r.Metric,
				ifStatusMap[r.InterfaceIndex],
				strings.Join(preferredIPs[r.InterfaceIndex], ","),
			))

			if virtualIdx[r.InterfaceIndex] || r.Loopback != 0 {
				continue
			}
			ifMetric := ifMetricMap[(uint64(family)<<32)|uint64(r.InterfaceIndex)]
			totalMetric := ifMetric + r.Metric

			cand := uplinkRouteCandidate{
				IfIndex:     r.InterfaceIndex,
				NextHop:     nh.Unmap(),
				TotalMetric: totalMetric,
				Alias:       ifAliasMap[r.InterfaceIndex],
			}
			if family == windows.AF_INET {
				if bestV4 == nil || cand.TotalMetric < bestV4.TotalMetric {
					c := cand
					bestV4 = &c
				}
			} else if family == windows.AF_INET6 {
				if bestV6 == nil || cand.TotalMetric < bestV6.TotalMetric {
					c := cand
					bestV6 = &c
				}
			}
		}
		windows.FreeMibTable(unsafe.Pointer(fwdTable))
	}

	snap := uplinkSnapshot{}
	if bestV4 != nil {
		snap.IfIndexV4 = bestV4.IfIndex
		snap.NextHopV4 = bestV4.NextHop
	}
	if bestV6 != nil {
		snap.IfIndexV6 = bestV6.IfIndex
		snap.NextHopV6 = bestV6.NextHop
	}

	snap.DNSServers = collectPhysicalDNSServers(snap.IfIndexV4, snap.IfIndexV6, virtualIdx)

	sort.Strings(sigItems)
	snap.Signature = strings.Join(sigItems, ";")

	var routes []savedRoute
	seen := make(map[string]struct{})
	for _, raw := range exemptTargets {
		prefixStr, nh, ifIdx, ok := resolveExemptRouteTarget(raw, snap)
		if !ok {
			continue
		}
		if _, exists := existingRoutes[fmt.Sprintf("%s|%d", prefixStr, ifIdx)]; exists {
			continue
		}
		key := fmt.Sprintf("%s|%d|%s", prefixStr, ifIdx, nh.String())
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		routes = append(routes, savedRoute{
			Prefix:  prefixStr,
			Index:   ifIdx,
			NextHop: nh.String(),
			Metric:  tunExemptMetric,
		})
	}
	return snap, routes, sawStaleTUNRoute
}

func currentUplinkSignature() (string, error) {
	snap, _, _ := snapshotUplinkAndExempt(nil)
	return snap.Signature, nil
}

func resolveExemptRouteTarget(raw string, snap uplinkSnapshot) (string, netip.Addr, uint32, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", netip.Addr{}, 0, false
	}
	var pfx netip.Prefix
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", netip.Addr{}, 0, false
		}
		pfx = p.Masked()
	} else {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return "", netip.Addr{}, 0, false
		}
		addr = addr.Unmap()
		if addr.Is4() {
			pfx = netip.PrefixFrom(addr, 32)
		} else {
			pfx = netip.PrefixFrom(addr, 128)
		}
	}

	addr := pfx.Addr().Unmap()
	if addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return "", netip.Addr{}, 0, false
	}
	if addr.Is4() && snap.IfIndexV4 != 0 && snap.NextHopV4.IsValid() {
		return pfx.String(), snap.NextHopV4, snap.IfIndexV4, true
	}
	if addr.Is6() && snap.IfIndexV6 != 0 && snap.NextHopV6.IsValid() {
		return pfx.String(), snap.NextHopV6, snap.IfIndexV6, true
	}
	return "", netip.Addr{}, 0, false
}

func collectPhysicalDNSServers(ifV4, ifV6 uint32, virtualIdx map[uint32]bool) []string {
	bufLen := uint32(16384)
	var buf []byte
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		buf = make([]byte, bufLen)
		lastErr = windows.GetAdaptersAddresses(
			windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])),
			&bufLen,
		)
		if lastErr == nil {
			break
		}
		if !errors.Is(lastErr, windows.ERROR_BUFFER_OVERFLOW) {
			return nil
		}
	}
	if lastErr != nil {
		return nil
	}

	var primary, fallback []string
	seen := make(map[string]struct{})
	addDNS := func(dst *[]string, raw string) {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return
		}
		// 过滤 Windows IPv6 站点本地默认占位 DNS (fec0:0:0:ffff::*)
		if addr.Is6() && strings.HasPrefix(strings.ToLower(addr.String()), "fec0:0:0:ffff:") {
			return
		}
		s := addr.String()
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		*dst = append(*dst, s)
	}

	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != ifOperStatusUp || aa.IfType == ifTypeLoopback || aa.IfType == ifTypeTunnel {
			continue
		}
		if virtualIdx[aa.IfIndex] || virtualIdx[aa.Ipv6IfIndex] {
			continue
		}
		desc := windows.UTF16PtrToString(aa.Description)
		friendly := windows.UTF16PtrToString(aa.FriendlyName)
		name := windows.BytePtrToString(aa.AdapterName)
		if isVirtualAdapterText(desc) || isVirtualAdapterText(friendly) || isVirtualAdapterText(name) {
			continue
		}
		isPrimary := (ifV4 != 0 && aa.IfIndex == ifV4) || (ifV6 != 0 && aa.Ipv6IfIndex == ifV6)
		for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			ip, ok := parseSocketAddr(&dns.Address)
			if !ok {
				continue
			}
			if isPrimary {
				addDNS(&primary, ip.String())
			} else {
				addDNS(&fallback, ip.String())
			}
		}
	}

	out := append(primary, fallback...)
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

func processStartTicks(pid int) (string, string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", "", err
	}
	defer windows.CloseHandle(h)

	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return "", "", err
	}
	ftInt := int64(created.HighDateTime)<<32 | int64(created.LowDateTime)
	ticks := strconv.FormatInt(ftInt+dotNetFiletimeEpochOffsetTicks, 10)

	var pathBuf [windows.MAX_PATH]uint16
	size := uint32(len(pathBuf))
	if err := windows.QueryFullProcessImageName(h, 0, &pathBuf[0], &size); err != nil {
		return ticks, "", nil
	}
	return ticks, windows.UTF16ToString(pathBuf[:size]), nil
}

func terminateProcessByPID(pid int) error {
	if pid <= 0 {
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := windows.TerminateProcess(h, 1); err != nil && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return err
	}
	_, _ = windows.WaitForSingleObject(h, 2000)
	return nil
}

func killStaleTun2Socks(savedPID int, savedStart string, runtimeDir string) {
	if savedPID <= 0 {
		return
	}
	ticks, imgPath, err := processStartTicks(savedPID)
	if err != nil {
		return
	}
	matchesExe := strings.EqualFold(filepath.Base(imgPath), "tun2socks.exe")
	if runtimeDir != "" && imgPath != "" {
		expectedExe := strings.ToLower(filepath.Clean(filepath.Join(runtimeDir, "tun2socks.exe")))
		matchesExe = strings.ToLower(filepath.Clean(imgPath)) == expectedExe
	}
	matchesStart := savedStart == "" || ticks == savedStart
	if matchesExe && matchesStart {
		_ = terminateProcessByPID(savedPID)
	}
}

func deleteUnicastIP(luid uint64, addrStr string, prefixLen uint8) {
	addr, err := netip.ParseAddr(addrStr)
	if err != nil {
		return
	}
	var row windows.MibUnicastIpAddressRow
	_, _, _ = procInitializeUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.OnLinkPrefixLength = prefixLen
	if err := setSockaddrInet((*windows.RawSockaddrInet)(unsafe.Pointer(&row.Address)), addr); err != nil {
		return
	}
	_, _, _ = procDeleteUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
}

func newTUNIdentity() (alias string, guid string, err error) {
	var b [6]byte
	if _, err = rand.Read(b[:]); err != nil {
		return "", "", err
	}
	alias = "tunnelX-" + hex.EncodeToString(b[:])
	guid, err = newBracedGUIDString()
	if err != nil {
		return "", "", err
	}
	return alias, guid, nil
}

func saveStateFile(path string, st savedState) error {
	data, err := json.Marshal(st)
	if err != nil || len(data) == 0 {
		return errors.New("TUN 状态序列化失败")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func validateSavedState(st *savedState) error {
	if !tunAliasPattern.MatchString(st.Alias) || !tunGUIDPattern.MatchString(st.GUID) {
		return errors.New("TUN 恢复记录无效")
	}
	for _, r := range st.Routes {
		if r.Metric != tunExemptMetric {
			return errors.New("TUN 路由恢复记录无效")
		}
		pfx, err := netip.ParsePrefix(r.Prefix)
		if err != nil || (pfx.Bits() != 32 && pfx.Bits() != 128) {
			return errors.New("TUN 路由恢复记录无效")
		}
	}
	return nil
}

func restoreStateFile(statePath, runtimeDir string) error {
	raw, err := os.ReadFile(statePath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return os.Remove(statePath)
	}
	var old savedState
	if err := json.Unmarshal(raw, &old); err != nil {
		return errors.New("TUN 恢复记录无效")
	}
	if err := validateSavedState(&old); err != nil {
		return err
	}

	// 优先清理 NRPT 与出口静态路由，确保网络即时恢复，不影响其他 VPN 策略
	removedNRPT := removeNRPTRuleWithCount(old.NRPTKey, old.Alias)
	if removeNRPTRuleWithCount("", tunNRPTComment) {
		removedNRPT = true
	}

	var tunLUID uint64
	var tunIdx uint32
	var tunGUID windows.GUID
	if row, ok, fErr := findTUNAdapter(old.Alias, old.GUID); fErr == nil && ok {
		if strings.EqualFold(windows.UTF16ToString(row.Alias[:]), old.Alias) &&
			normalizeGUIDString(row.InterfaceGuid) == trimGUIDBraces(old.GUID) {
			tunLUID = row.InterfaceLuid
			tunIdx = row.InterfaceIndex
			tunGUID = row.InterfaceGuid
		}
	}

	_ = removeSavedRoutes(old.Routes, tunLUID, tunIdx)
	if tunLUID != 0 {
		deleteUnicastIP(tunLUID, tunIPv4Addr, tunIPv4PrefixLen)
		deleteUnicastIP(tunLUID, tunIPv6Addr, tunIPv6PrefixLen)
		resetInterfaceDNS(tunGUID, false)
		resetInterfaceDNS(tunGUID, true)
	}

	if old.ChildPID > 0 {
		killStaleTun2Socks(old.ChildPID, old.ChildStart, runtimeDir)
	}
	if removedNRPT {
		_ = flushDNSNative()
	}
	if err := os.Remove(statePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
