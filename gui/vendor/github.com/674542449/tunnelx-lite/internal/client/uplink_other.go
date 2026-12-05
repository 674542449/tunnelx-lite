//go:build !windows

package client

// DetectPhysicalUplink 在非 Windows 平台上返回零值（由各平台系统或外部 VPN 管理器处理）。
func DetectPhysicalUplink() PhysicalUplink {
	return PhysicalUplink{}
}
