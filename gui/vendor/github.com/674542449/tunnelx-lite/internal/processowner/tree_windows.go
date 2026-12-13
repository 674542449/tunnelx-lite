//go:build windows

package processowner

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/674542449/tunnelx-lite/internal/diagnostics"
	"golang.org/x/sys/windows"
)

const (
	snapshotTTL      = 250 * time.Millisecond
	stickyMaxEntries = 2048
	stickyTTL        = 30 * time.Minute
	tunTupleTTL      = 2 * time.Minute

	tcpStateClosed   uint32 = 1
	tcpStateTimeWait uint32 = 11
)

type pidKey struct {
	pid     uint32
	created int64
}

type stickyEntry struct {
	matcher  *Matcher
	rule     string
	procName string
	lastSeen time.Time
}

type tunTuple struct {
	af         uint32
	localPort  uint16
	remoteIP   netip.Addr
	remotePort uint16
}

// ProcessTracker 提供高性能的 Windows 父子进程树回溯、粘性子进程缓存及 TUN TCP 源进程反查。
type ProcessTracker struct {
	mu            sync.Mutex
	snapAt        time.Time
	nodes         map[uint32]LineageNode
	sticky        map[pidKey]stickyEntry
	seenTunTuples map[tunTuple]time.Time
}

// NewTracker 创建一个新的并发安全 Windows 进程树与 TUN 元组追踪器。
func NewTracker() *ProcessTracker {
	return &ProcessTracker{
		nodes:         make(map[uint32]LineageNode),
		sticky:        make(map[pidKey]stickyEntry),
		seenTunTuples: make(map[tunTuple]time.Time),
	}
}

// ClearSticky 清空粘性进程命中缓存（规则更新时调用）。
func (t *ProcessTracker) ClearSticky() {
	if t == nil {
		return
	}
	t.mu.Lock()
	clear(t.sticky)
	clear(t.seenTunTuples)
	t.mu.Unlock()
}

func snapshotRawNodes() map[uint32]LineageNode {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}
	nodes := make(map[uint32]LineageNode, 256)
	for {
		if pe.ProcessID != 0 {
			nodes[pe.ProcessID] = LineageNode{
				PID:       pe.ProcessID,
				ParentPID: pe.ParentProcessID,
				Name:      windows.UTF16ToString(pe.ExeFile[:]),
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return nodes
}

func queryProcessDetails(pid uint32) (fullPath string, created int64) {
	if pid == 0 {
		return "", 0
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", 0
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil && size > 0 {
		fullPath = windows.UTF16ToString(buf[:size])
	}
	var cTime, eTime, kTime, uTime windows.Filetime
	if windows.GetProcessTimes(h, &cTime, &eTime, &kTime, &uTime) == nil {
		created = cTime.Nanoseconds()
	}
	return fullPath, created
}

func (t *ProcessTracker) ensureSnapshotLocked(wantPID uint32) {
	now := time.Now()
	_, exists := t.nodes[wantPID]
	if now.Sub(t.snapAt) < snapshotTTL && (wantPID == 0 || exists) {
		return
	}
	fresh := snapshotRawNodes()
	if fresh == nil {
		return
	}
	// 对仍存活且创建时间可能已查询过的节点保留已缓存的路径和启动时间
	for pid, old := range t.nodes {
		if cur, ok := fresh[pid]; ok && old.ParentPID == cur.ParentPID && strings.EqualFold(old.Name, cur.Name) {
			if cur.Path == "" {
				cur.Path = old.Path
			}
			if cur.Created == 0 {
				cur.Created = old.Created
			}
			fresh[pid] = cur
		}
	}
	t.nodes = fresh
	t.snapAt = now
}

func (t *ProcessTracker) detailNodeLocked(pid uint32) (LineageNode, bool) {
	n, ok := t.nodes[pid]
	if !ok {
		return LineageNode{}, false
	}
	if n.Path == "" && n.Created == 0 && pid > 4 {
		p, c := queryProcessDetails(pid)
		n.Path = p
		n.Created = c
		if n.Name == "" && p != "" {
			n.Name = filepath.Base(p)
		}
		t.nodes[pid] = n
	}
	return n, true
}

func (t *ProcessTracker) pruneStickyLocked(now time.Time) {
	for k, v := range t.sticky {
		if now.Sub(v.lastSeen) > stickyTTL {
			delete(t.sticky, k)
		}
	}
	for len(t.sticky) > stickyMaxEntries {
		var oldestKey pidKey
		var oldestTime time.Time
		first := true
		for k, v := range t.sticky {
			if first || v.lastSeen.Before(oldestTime) {
				first = false
				oldestKey = k
				oldestTime = v.lastSeen
			}
		}
		if first {
			break
		}
		delete(t.sticky, oldestKey)
	}
}

// MatchPID 检查指定 PID 及其祖先进程树（包含已退出的父进程留下来的粘性子进程）是否命中规则。
func (t *ProcessTracker) MatchPID(pid uint32, m *Matcher) (string, string, bool) {
	if t == nil || m.Empty() || pid == 0 {
		return "", "", false
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	t.ensureSnapshotLocked(pid)
	startNode, ok := t.detailNodeLocked(pid)
	if !ok {
		return "", "", false
	}
	now := time.Now()
	if startNode.Created > 0 {
		key := pidKey{pid: pid, created: startNode.Created}
		if cached, hit := t.sticky[key]; hit && cached.matcher == m {
			cached.lastSeen = now
			t.sticky[key] = cached
			return cached.rule, startNode.Name, true
		}
	}

	// 沿着父进程链补齐 Path 与 Created，再复用 MatchLineage 执行严格判定
	chainNodes := make(map[uint32]LineageNode, 8)
	cur := pid
	seen := make(map[uint32]struct{}, 8)
	for depth := 0; depth < 16 && cur != 0; depth++ {
		if _, loop := seen[cur]; loop {
			break
		}
		seen[cur] = struct{}{}
		node, exists := t.detailNodeLocked(cur)
		if !exists {
			break
		}
		chainNodes[cur] = node
		cur = node.ParentPID
	}

	rule, _, matched := MatchLineage(pid, chainNodes, m)
	if !matched {
		return "", startNode.Name, false
	}
	if startNode.Created > 0 {
		if len(t.sticky) >= stickyMaxEntries {
			t.pruneStickyLocked(now)
		}
		t.sticky[pidKey{pid: pid, created: startNode.Created}] = stickyEntry{
			matcher:  m,
			rule:     rule,
			procName: startNode.Name,
			lastSeen: now,
		}
	}
	return rule, startNode.Name, true
}

type tcpRowCandidate struct {
	tuple tunTuple
	pid   uint32
}

// LookupTUNTCP 通过 Windows GetExtendedTcpTable 反查经 TUN 虚拟网卡转发的 TCP 连接真实归属进程及子进程树。
func (t *ProcessTracker) LookupTUNTCP(target string, tunV4, tunV6 netip.Addr, m *Matcher) (string, diagnostics.Owner, bool) {
	if t == nil || m.Empty() {
		return "", diagnostics.Owner{}, false
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || portStr == "53" {
		return "", diagnostics.Owner{}, false
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", diagnostics.Owner{}, false
	}
	dstIP, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return "", diagnostics.Owner{}, false
	}
	dstIP = dstIP.Unmap()

	var (
		af     uint32 = 2
		stride        = 24
		tunIP         = tunV4.Unmap()
	)
	if dstIP.Is6() {
		af = 23
		stride = 56
		tunIP = tunV6.Unmap()
	}
	if !tunIP.IsValid() {
		return "", diagnostics.Owner{}, false
	}
	if getTCPTable.Find() != nil {
		return "", diagnostics.Owner{}, false
	}

	var size uint32
	_, _, _ = getTCPTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(af), 5, 0)
	var activeMatches []tcpRowCandidate
	var allTuples map[tunTuple]struct{}
	parsed := false

	for attempt := 0; attempt < 3; attempt++ {
		if size < 4 || size > 16<<20 {
			return "", diagnostics.Owner{}, false
		}
		b := make([]byte, size)
		code, _, _ := getTCPTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), 5, 0)
		runtime.KeepAlive(b)
		if code == 122 {
			continue
		}
		if code != 0 {
			return "", diagnostics.Owner{}, false
		}
		count := int(binary.LittleEndian.Uint32(b))
		if count > (len(b)-4)/stride {
			return "", diagnostics.Owner{}, false
		}
		allTuples = make(map[tunTuple]struct{}, 16)
		dstPort := uint16(portNum)
		for i := 0; i < count; i++ {
			r := b[4+i*stride : 4+(i+1)*stride]
			var localIP, remoteIP netip.Addr
			var lp, rp uint16
			var state, pid uint32
			if af == 2 {
				state = binary.LittleEndian.Uint32(r[0:4])
				localIP, _ = netip.AddrFromSlice(r[4:8])
				lp = binary.BigEndian.Uint16(r[8:10])
				remoteIP, _ = netip.AddrFromSlice(r[12:16])
				rp = binary.BigEndian.Uint16(r[16:18])
				pid = binary.LittleEndian.Uint32(r[20:24])
			} else {
				localIP, _ = netip.AddrFromSlice(r[0:16])
				lp = binary.BigEndian.Uint16(r[20:22])
				remoteIP, _ = netip.AddrFromSlice(r[24:40])
				rp = binary.BigEndian.Uint16(r[44:46])
				state = binary.LittleEndian.Uint32(r[48:52])
				pid = binary.LittleEndian.Uint32(r[52:56])
			}
			if state == tcpStateClosed || state == tcpStateTimeWait || pid == 0 {
				continue
			}
			localIP = localIP.Unmap()
			remoteIP = remoteIP.Unmap()
			if localIP == tunIP && remoteIP == dstIP && rp == dstPort {
				tup := tunTuple{af: af, localPort: lp, remoteIP: remoteIP, remotePort: rp}
				allTuples[tup] = struct{}{}
				activeMatches = append(activeMatches, tcpRowCandidate{tuple: tup, pid: pid})
			}
		}
		parsed = true
		break
	}
	if !parsed || len(activeMatches) == 0 {
		return "", diagnostics.Owner{}, false
	}

	now := time.Now()
	t.mu.Lock()
	for k, ts := range t.seenTunTuples {
		if now.Sub(ts) > tunTupleTTL {
			delete(t.seenTunTuples, k)
			continue
		}
		if k.af == af && k.remoteIP == dstIP && k.remotePort == uint16(portNum) {
			if _, stillActive := allTuples[k]; !stillActive {
				delete(t.seenTunTuples, k)
			}
		}
	}
	var fresh []tcpRowCandidate
	for _, cand := range activeMatches {
		if _, seen := t.seenTunTuples[cand.tuple]; !seen {
			fresh = append(fresh, cand)
		}
		t.seenTunTuples[cand.tuple] = now
	}
	t.mu.Unlock()

	chosen := fresh
	if len(chosen) == 0 {
		chosen = activeMatches
	}
	seenPIDs := make(map[uint32]struct{}, len(chosen))
	var distinctPIDs []uint32
	for _, c := range chosen {
		if _, dup := seenPIDs[c.pid]; !dup {
			seenPIDs[c.pid] = struct{}{}
			distinctPIDs = append(distinctPIDs, c.pid)
		}
	}
	if len(distinctPIDs) == 0 {
		return "", diagnostics.Owner{}, false
	}

	var matchedRule string
	var matchedPID uint32
	var matchedName string
	for _, pid := range distinctPIDs {
		rule, procName, ok := t.MatchPID(pid, m)
		if !ok {
			return "", diagnostics.Owner{}, false
		}
		if matchedPID == 0 {
			matchedRule = rule
			matchedPID = pid
			matchedName = procName
		}
	}
	return matchedRule, diagnostics.Owner{Matched: true, PID: matchedPID, Name: matchedName}, true
}

var systemProcessExcludes = map[string]struct{}{
	"system":                 {},
	"idle":                   {},
	"registry":               {},
	"memory compression":     {},
	"smss.exe":               {},
	"csrss.exe":              {},
	"wininit.exe":            {},
	"services.exe":           {},
	"lsass.exe":              {},
	"svchost.exe":            {},
	"fontdrvhost.exe":        {},
	"winlogon.exe":           {},
	"dwm.exe":                {},
	"conhost.exe":            {},
	"sihost.exe":             {},
	"ctfmon.exe":             {},
	"runtimebroker.exe":      {},
	"searchindexer.exe":      {},
	"spoolsv.exe":            {},
	"txlite-client.exe":      {},
	"txlite-client-release.exe": {},
	"tun2socks.exe":          {},
}

// ListRunningProcesses 枚举当前正在运行的用户进程并去重排序，供桌面设置界面的进程选择器使用。
func ListRunningProcesses() []ProcessInfo {
	raw := snapshotRawNodes()
	if len(raw) == 0 {
		return nil
	}
	selfPID := uint32(os.Getpid())
	byName := make(map[string]ProcessInfo, len(raw))
	for pid, n := range raw {
		if pid <= 4 || pid == selfPID || n.Name == "" {
			continue
		}
		lower := strings.ToLower(n.Name)
		if _, skip := systemProcessExcludes[lower]; skip {
			continue
		}
		fullPath, _ := queryProcessDetails(pid)
		item := ProcessInfo{
			PID:       pid,
			ParentPID: n.ParentPID,
			Name:      n.Name,
			Path:      fullPath,
		}
		if prev, exists := byName[lower]; exists {
			if prev.Path != "" || item.Path == "" {
				continue
			}
		}
		byName[lower] = item
	}
	out := make([]ProcessInfo, 0, len(byName))
	for _, item := range byName {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		li := strings.ToLower(out[i].Name)
		lj := strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		return out[i].PID < out[j].PID
	})
	return out
}
