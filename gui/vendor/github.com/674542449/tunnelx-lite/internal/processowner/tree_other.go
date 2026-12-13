//go:build !windows

package processowner

import (
	"net/netip"

	"github.com/674542449/tunnelx-lite/internal/diagnostics"
)

// ProcessTracker 在非 Windows 平台上的空实现。
type ProcessTracker struct{}

// NewTracker 创建进程追踪器。
func NewTracker() *ProcessTracker { return &ProcessTracker{} }

// ClearSticky 清空进程追踪缓存。
func (t *ProcessTracker) ClearSticky() {}

// MatchPID 在非 Windows 平台上始终返回未命中。
func (t *ProcessTracker) MatchPID(pid uint32, m *Matcher) (string, string, bool) {
	return "", "", false
}

// LookupTUNTCP 在非 Windows 平台上始终返回未命中。
func (t *ProcessTracker) LookupTUNTCP(target string, tunV4, tunV6 netip.Addr, m *Matcher) (string, diagnostics.Owner, bool) {
	return "", diagnostics.Owner{}, false
}

// ListRunningProcesses 在非 Windows 平台上返回空列表。
func ListRunningProcesses() []ProcessInfo { return nil }
