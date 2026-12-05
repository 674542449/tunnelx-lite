//go:build windows

package client

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

type ifaceMetricKey struct {
	family  uint16
	ifIndex uint32
}

// DetectPhysicalUplink 原生调用 Windows IP Helper API 查询当前物理默认出口网卡，
// 并识别是否存在第三方虚拟网卡正在接管系统默认路由。
func DetectPhysicalUplink() PhysicalUplink {
	var ifTable *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfTableNormalWithoutStatistics, &ifTable); err != nil || ifTable == nil {
		return PhysicalUplink{}
	}
	defer windows.FreeMibTable(unsafe.Pointer(ifTable))

	ifaces := make(map[uint32]uplinkIface, ifTable.NumEntries)
	if ifTable.NumEntries > 0 {
		rows := unsafe.Slice(&ifTable.Table[0], ifTable.NumEntries)
		for i := range rows {
			row := &rows[i]
			ifaces[row.InterfaceIndex] = uplinkIface{
				Index:       row.InterfaceIndex,
				Alias:       windows.UTF16ToString(row.Alias[:]),
				Description: windows.UTF16ToString(row.Description[:]),
				OperUp:      row.OperStatus == windows.IfOperStatusUp,
				Hardware:    (row.InterfaceAndOperStatusFlags & 0x01) != 0,
				IfType:      row.Type,
			}
		}
	}

	ifaceMetrics := make(map[ifaceMetricKey]uint32)
	var ipIfTable *windows.MibIpInterfaceTable
	if err := windows.GetIpInterfaceTable(windows.AF_UNSPEC, &ipIfTable); err == nil && ipIfTable != nil {
		defer windows.FreeMibTable(unsafe.Pointer(ipIfTable))
		if ipIfTable.NumEntries > 0 {
			rows := unsafe.Slice(&ipIfTable.Table[0], ipIfTable.NumEntries)
			for i := range rows {
				row := &rows[i]
				ifaceMetrics[ifaceMetricKey{family: row.Family, ifIndex: row.InterfaceIndex}] = row.Metric
			}
		}
	}

	var fwdTable *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &fwdTable); err != nil || fwdTable == nil {
		return PhysicalUplink{}
	}
	defer windows.FreeMibTable(unsafe.Pointer(fwdTable))

	var routes []uplinkRoute
	if fwdTable.NumEntries > 0 {
		for _, row := range fwdTable.Rows() {
			fam := row.DestinationPrefix.Prefix.Family
			plen := row.DestinationPrefix.PrefixLength
			if (fam != windows.AF_INET && fam != windows.AF_INET6) || (plen != 0 && plen != 1) {
				continue
			}
			ifMetric := ifaceMetrics[ifaceMetricKey{family: fam, ifIndex: row.InterfaceIndex}]
			routes = append(routes, uplinkRoute{
				Family:       fam,
				IfIndex:      row.InterfaceIndex,
				PrefixLength: plen,
				Cost:         uint64(row.Metric) + uint64(ifMetric),
			})
		}
	}
	return selectPhysicalUplink(ifaces, routes)
}
