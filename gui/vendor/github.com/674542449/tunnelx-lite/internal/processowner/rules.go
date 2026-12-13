package processowner

import (
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

const maxProcessRules = 200

// ProcessInfo 描述运行中的系统进程摘要，供桌面端进程选择器展示。
type ProcessInfo struct {
	PID       uint32 `json:"pid"`
	ParentPID uint32 `json:"parent_pid"`
	Name      string `json:"name"`
	Path      string `json:"path"`
}

// LineageNode 描述进程树回溯所需的单个进程节点。
type LineageNode struct {
	PID       uint32
	ParentPID uint32
	Name      string
	Path      string
	Created   int64
}

type dirRule struct {
	prefixLower string
	display     string
}

// Matcher 用于高效匹配进程名、精确可执行文件路径或目录前缀。
type Matcher struct {
	rules []string
	names map[string]string
	paths map[string]string
	dirs  []dirRule
}

// ParseRules 解析以换行、中英文逗号、顿号或分号分隔的进程直连规则文本（保留 Windows 盘符冒号）。
func ParseRules(raw string) ([]string, error) {
	items := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '，' || r == '、' || r == '；'
	})
	return NormalizeRules(items)
}

// NormalizeRules 清洗、规范化并去重进程直连规则列表。
func NormalizeRules(items []string) ([]string, error) {
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, raw := range items {
		norm, err := normalizeSingleRule(raw)
		if err != nil {
			return nil, err
		}
		if norm == "" {
			continue
		}
		key := strings.ToLower(norm)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, norm)
		if len(out) > maxProcessRules {
			return nil, errors.New("进程直连规则最多支持 200 条")
		}
	}
	return out, nil
}

func normalizeSingleRule(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" {
		return "", nil
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", errors.New("进程直连规则包含无效控制字符")
		}
	}
	if strings.ContainsAny(s, "\\/") {
		isDir := strings.HasSuffix(s, "\\") || strings.HasSuffix(s, "/")
		s = strings.ReplaceAll(s, "/", "\\")
		if isDir {
			s = strings.TrimRight(s, "\\") + "\\"
		}
		if s == "\\" || len(s) > 32768 {
			return "", errors.New("进程路径规则无效")
		}
		return s, nil
	}
	if !strings.Contains(s, ".") {
		s += ".exe"
	}
	return s, nil
}

// NewMatcher 从进程规则列表构建匹配器；空规则返回可安全调用的空匹配器。
func NewMatcher(rules []string) (*Matcher, error) {
	norm, err := NormalizeRules(rules)
	if err != nil {
		return nil, err
	}
	m := &Matcher{
		rules: norm,
		names: make(map[string]string, len(norm)),
		paths: make(map[string]string, len(norm)),
	}
	for _, r := range norm {
		lower := strings.ToLower(r)
		if strings.Contains(r, "\\") {
			if strings.HasSuffix(lower, "\\") {
				m.dirs = append(m.dirs, dirRule{prefixLower: lower, display: r})
			} else {
				m.paths[lower] = r
			}
		} else {
			m.names[lower] = r
		}
	}
	sort.Slice(m.dirs, func(i, j int) bool {
		return len(m.dirs[i].prefixLower) > len(m.dirs[j].prefixLower)
	})
	return m, nil
}

// Empty 报告匹配器是否不包含任何规则。
func (m *Matcher) Empty() bool {
	return m == nil || len(m.rules) == 0
}

// Rules 返回规范化后的规则副本。
func (m *Matcher) Rules() []string {
	if m == nil || len(m.rules) == 0 {
		return nil
	}
	return append([]string(nil), m.rules...)
}

func windowsBase(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", "\\")
	if p == "" {
		return ""
	}
	if idx := strings.LastIndexByte(p, '\\'); idx >= 0 {
		return p[idx+1:]
	}
	return filepath.Base(p)
}

// MatchProcess 检查单个进程的进程名或完整路径是否命中规则。
func (m *Matcher) MatchProcess(name, fullPath string) (string, bool) {
	if m.Empty() {
		return "", false
	}
	normPath := strings.ReplaceAll(strings.TrimSpace(fullPath), "/", "\\")
	pathLower := strings.ToLower(normPath)
	if pathLower != "" {
		if disp, ok := m.paths[pathLower]; ok {
			return disp, true
		}
		for _, d := range m.dirs {
			if strings.HasPrefix(pathLower, d.prefixLower) {
				return d.display, true
			}
		}
	}
	base := strings.TrimSpace(name)
	if base == "" {
		base = windowsBase(normPath)
	} else {
		base = windowsBase(base)
	}
	if base != "" {
		if disp, ok := m.names[strings.ToLower(base)]; ok {
			return disp, true
		}
	}
	return "", false
}

// MatchLineage 沿父进程链（startPID -> ParentPID -> ...，最多 16 层）查找是否属于直连目标或其派生子进程。
// 为防止 Windows PID 复用误判，当父进程创建时间晚于子进程时立即停止向上回溯。
func MatchLineage(startPID uint32, nodes map[uint32]LineageNode, m *Matcher) (string, LineageNode, bool) {
	if m.Empty() || startPID == 0 || len(nodes) == 0 {
		return "", LineageNode{}, false
	}
	cur := startPID
	seen := make(map[uint32]struct{}, 8)
	for depth := 0; depth < 16 && cur != 0; depth++ {
		if _, loop := seen[cur]; loop {
			break
		}
		seen[cur] = struct{}{}
		node, ok := nodes[cur]
		if !ok {
			break
		}
		if rule, matched := m.MatchProcess(node.Name, node.Path); matched {
			return rule, node, true
		}
		if node.ParentPID == 0 {
			break
		}
		parent, pok := nodes[node.ParentPID]
		if !pok {
			break
		}
		if node.Created > 0 && parent.Created > 0 && parent.Created > node.Created {
			break
		}
		cur = node.ParentPID
	}
	return "", LineageNode{}, false
}
