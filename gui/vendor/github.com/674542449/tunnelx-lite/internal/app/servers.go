package app

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/674542449/tunnelx-lite/internal/fsutil"
	"github.com/674542449/tunnelx-lite/internal/share"
)

// Server is one imported share link. Tokens stay inside the DPAPI-protected file.
type Server struct {
	ID            string     `json:"id"`
	Link          share.Link `json:"link"`
	DialerProxyID string     `json:"dialer_proxy_id,omitempty"` // 可选前置代理节点 ID（链式代理）
	AddedAt       int64      `json:"added_at"`
}

// ServerView is what the UI sees: everything except the secret token.
type ServerView struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Family          string `json:"family"`
	Protocol        string `json:"protocol"` // "txwarp"、"vless"、"hysteria2"、"tuic"、"anytls"、"socks5" 或 "http"
	DialerProxyID   string `json:"dialer_proxy_id,omitempty"`
	DialerProxyName string `json:"dialer_proxy_name,omitempty"`
}

const serversFile = "servers.dpapi"

func (e *Engine) loadServers() error {
	b, err := os.ReadFile(e.statePath(serversFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	plain, err := unprotect(b)
	if err != nil {
		return err
	}
	var loaded []Server
	if err := json.Unmarshal(plain, &loaded); err != nil {
		return err
	}
	// 自动过滤已下线的旧版 txpulse 与 txlite 节点记录，避免升级后列表残留失效节点
	kept := loaded[:0]
	for _, s := range loaded {
		p := strings.ToLower(strings.TrimSpace(s.Link.Protocol))
		if p == "" || p == "txlite" || p == "txpulse" {
			continue
		}
		kept = append(kept, s)
	}
	e.servers = kept
	return nil
}

func (e *Engine) saveServersLocked(list []Server) error {
	b, _ := json.Marshal(list)
	b, err := protect(b)
	if err != nil {
		return err
	}
	if err = fsutil.WriteFile(e.statePath(serversFile), b); err != nil {
		return err
	}
	e.servers = list
	return nil
}

func (e *Engine) findLocked(id string) *Server {
	for i := range e.servers {
		if e.servers[i].ID == id {
			return &e.servers[i]
		}
	}
	return nil
}

func view(s Server, names map[string]string) ServerView {
	family := "域名"
	if addr, err := netip.ParseAddr(s.Link.Host); err == nil {
		if addr.Unmap().Is4() {
			family = "IPv4"
		} else {
			family = "IPv6"
		}
	}
	return ServerView{
		ID:              s.ID,
		Name:            s.Link.Name,
		Host:            s.Link.Host,
		Port:            s.Link.Port,
		Family:          family,
		Protocol:        s.Link.NormalizedProtocol(),
		DialerProxyID:   s.DialerProxyID,
		DialerProxyName: names[s.DialerProxyID],
	}
}

func (e *Engine) Servers() []ServerView {
	e.mu.Lock()
	defer e.mu.Unlock()
	names := make(map[string]string, len(e.servers))
	for _, s := range e.servers {
		names[s.ID] = s.Link.Name
	}
	out := make([]ServerView, 0, len(e.servers))
	for _, s := range e.servers {
		out = append(out, view(s, names))
	}
	return out
}

// Import accepts one or more links separated by whitespace (txwarp://, vless://, hysteria2://, tuic://, anytls://, socks5://, or http(s)://).
// A link for a server already in the list updates its metadata while preserving dialer proxy chaining.
func (e *Engine) Import(text string) (added int, updated int, err error) {
	var links []share.Link
	for _, field := range strings.Fields(text) {
		if !share.HasSupportedScheme(field) {
			continue
		}
		l, perr := share.Parse(field)
		if perr != nil {
			return 0, 0, perr
		}
		links = append(links, l)
	}
	if len(links) == 0 {
		return 0, 0, errors.New("未识别到有效的 txwarp://、vless://、hysteria2://、tuic://、anytls://、socks5:// 或 http(s):// 分享链接，请核对后重试")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	list := append([]Server(nil), e.servers...)
	for _, l := range links {
		found := false
		for i := range list {
			if list[i].Link.NormalizedProtocol() == l.NormalizedProtocol() &&
				list[i].Link.Host == l.Host &&
				list[i].Link.Port == l.Port &&
				list[i].Link.UUID == l.UUID &&
				list[i].Link.Username == l.Username &&
				list[i].Link.TLS == l.TLS &&
				list[i].Link.Token == l.Token {
				list[i].Link = l
				found = true
				updated++
				break
			}
		}
		if !found {
			if len(list) >= 200 {
				return 0, 0, errors.New("最多保存 200 个服务器")
			}
			id := make([]byte, 16)
			rand.Read(id)
			list = append(list, Server{ID: hex.EncodeToString(id), Link: l, AddedAt: time.Now().Unix()})
			added++
		}
	}
	if err = e.saveServersLocked(list); err != nil {
		return 0, 0, err
	}
	if e.preferences.SelectedID == "" || e.findLocked(e.preferences.SelectedID) == nil {
		p := e.preferences
		p.SelectedID = list[len(list)-1].ID
		_ = e.savePreferencesLocked(p)
	}
	return added, updated, nil
}

func (e *Engine) Rename(id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return errors.New("名称需要 1 到 64 个字符")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	list := append([]Server(nil), e.servers...)
	for i := range list {
		if list[i].ID == id {
			list[i].Link.Name = name
			return e.saveServersLocked(list)
		}
	}
	return errors.New("服务器不存在")
}

func (e *Engine) isInActiveChainLocked(id string) bool {
	if id == "" || (e.mux == nil && !e.connecting && !e.recovering && e.stopping == 0) {
		return false
	}
	if e.nodeID == id {
		return true
	}
	for _, cid := range e.chainIDs {
		if cid == id {
			return true
		}
	}
	return false
}

// resolveChainLocked 解析节点链路并按 [入口前置, ..., 落地出口] 顺序返回节点列表。
func (e *Engine) resolveChainLocked(id string) ([]Server, error) {
	var rev []Server
	seen := map[string]bool{}
	curID := id
	for curID != "" {
		if seen[curID] {
			return nil, errors.New("链式代理存在循环引用，请重新设置前置代理")
		}
		seen[curID] = true
		if len(seen) > 4 {
			return nil, errors.New("链式代理最多支持 4 级跳转")
		}
		s := e.findLocked(curID)
		if s == nil {
			if len(rev) == 0 {
				return nil, errors.New("请先选择服务器节点")
			}
			return nil, errors.New("链式配置的前置代理节点不存在或已被删除，请重新配置")
		}
		rev = append(rev, *s)
		curID = s.DialerProxyID
	}
	chain := make([]Server, len(rev))
	for i := range rev {
		chain[i] = rev[len(rev)-1-i]
	}
	return chain, nil
}

// SetDialerProxy 为目标节点绑定或清除前置代理（实现链式代理：前置 -> 落地）。
func (e *Engine) SetDialerProxy(id, dialerID string) error {
	dialerID = strings.TrimSpace(dialerID)
	e.mu.Lock()
	defer e.mu.Unlock()
	list := append([]Server(nil), e.servers...)
	targetIdx := -1
	for i := range list {
		if list[i].ID == id {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return errors.New("服务器不存在")
	}
	if e.isInActiveChainLocked(id) || (dialerID != "" && e.isInActiveChainLocked(dialerID)) {
		return errors.New("请先断开当前连接再修改前置代理")
	}
	if dialerID == "" {
		list[targetIdx].DialerProxyID = ""
		return e.saveServersLocked(list)
	}
	if dialerID == id {
		return errors.New("不能将节点自身设为前置代理")
	}
	if list[targetIdx].Link.IsHy2() || list[targetIdx].Link.IsTUIC() {
		return errors.New("Hysteria 2 与 TUIC v5 基于 UDP/QUIC，仅可作为前置代理，不支持作为链式落地节点")
	}
	if e.findLocked(dialerID) == nil {
		return errors.New("所选前置代理节点不存在")
	}

	// 环路与深度校验
	seen := map[string]bool{id: true}
	cur := dialerID
	for cur != "" {
		if seen[cur] {
			return errors.New("前置代理设置不能形成循环链路")
		}
		seen[cur] = true
		if len(seen) > 4 {
			return errors.New("链式代理最多支持 4 级跳转")
		}
		s := e.findLocked(cur)
		if s == nil {
			return errors.New("所选前置代理链路不完整")
		}
		if s.DialerProxyID != "" && (s.Link.IsHy2() || s.Link.IsTUIC()) {
			return errors.New("UDP/QUIC 节点已绑定前置代理，链式链路无效")
		}
		cur = s.DialerProxyID
	}
	list[targetIdx].DialerProxyID = dialerID
	return e.saveServersLocked(list)
}

func (e *Engine) Remove(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.isInActiveChainLocked(id) {
		return errors.New("请先断开当前连接后再删除正在使用的节点或前置代理")
	}
	list := make([]Server, 0, len(e.servers))
	for _, s := range e.servers {
		if s.ID != id {
			if s.DialerProxyID == id {
				s.DialerProxyID = ""
			}
			list = append(list, s)
		}
	}
	if len(list) == len(e.servers) {
		return errors.New("服务器不存在")
	}
	if err := e.saveServersLocked(list); err != nil {
		return err
	}
	if e.preferences.SelectedID == id {
		p := e.preferences
		p.SelectedID = ""
		if len(list) > 0 {
			p.SelectedID = list[0].ID
		}
		_ = e.savePreferencesLocked(p)
	}
	return nil
}

// RemoveBatch 批量删除多个服务器节点；自动跳过正在连接或处于活跃链式路径中的节点。
func (e *Engine) RemoveBatch(ids []string) (removed int, skipped int, err error) {
	if len(ids) == 0 {
		return 0, 0, nil
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			want[id] = true
		}
	}
	if len(want) == 0 {
		return 0, 0, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	removedSet := make(map[string]bool, len(want))
	list := make([]Server, 0, len(e.servers))
	for _, s := range e.servers {
		if want[s.ID] {
			if e.isInActiveChainLocked(s.ID) {
				skipped++
				list = append(list, s)
				continue
			}
			removedSet[s.ID] = true
			removed++
			continue
		}
		list = append(list, s)
	}
	if removed == 0 {
		return 0, skipped, nil
	}
	for i := range list {
		if removedSet[list[i].DialerProxyID] {
			list[i].DialerProxyID = ""
		}
	}
	if err = e.saveServersLocked(list); err != nil {
		return 0, skipped, err
	}
	if removedSet[e.preferences.SelectedID] {
		p := e.preferences
		p.SelectedID = ""
		if len(list) > 0 {
			p.SelectedID = list[0].ID
		}
		_ = e.savePreferencesLocked(p)
	}
	return removed, skipped, nil
}

// ShareLink returns the original link so it can be copied to another device.
func (e *Engine) ShareLink(id string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.findLocked(id); s != nil {
		return s.Link.String(), nil
	}
	return "", errors.New("服务器不存在")
}
