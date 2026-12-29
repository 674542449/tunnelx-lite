//go:build windows

package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/674542449/tunnelx-lite/internal/app"
	"github.com/674542449/tunnelx-lite/internal/routing"
)

//go:embed build/windows/tray.ico
var trayIconICO []byte

var (
	trayShell32              = windows.NewLazySystemDLL("shell32.dll")
	pShellNotifyIconW        = trayShell32.NewProc("Shell_NotifyIconW")
	trayUser32               = windows.NewLazySystemDLL("user32.dll")
	pTrayRegisterClassExW    = trayUser32.NewProc("RegisterClassExW")
	pTrayUnregisterClassW    = trayUser32.NewProc("UnregisterClassW")
	pTrayCreateWindowExW     = trayUser32.NewProc("CreateWindowExW")
	pTrayDestroyWindow       = trayUser32.NewProc("DestroyWindow")
	pTrayDefWindowProcW      = trayUser32.NewProc("DefWindowProcW")
	pTrayGetMessageW         = trayUser32.NewProc("GetMessageW")
	pTrayTranslateMessage    = trayUser32.NewProc("TranslateMessage")
	pTrayDispatchMessageW    = trayUser32.NewProc("DispatchMessageW")
	pTrayPostMessageW        = trayUser32.NewProc("PostMessageW")
	pTrayPostQuitMessage     = trayUser32.NewProc("PostQuitMessage")
	pTrayRegisterWindowMsgW  = trayUser32.NewProc("RegisterWindowMessageW")
	pTrayGetSystemMetrics    = trayUser32.NewProc("GetSystemMetrics")
	pTrayCreateIconFromResEx = trayUser32.NewProc("CreateIconFromResourceEx")
	pTrayDestroyIcon         = trayUser32.NewProc("DestroyIcon")
	pTrayCreatePopupMenu     = trayUser32.NewProc("CreatePopupMenu")
	pTrayDestroyMenu         = trayUser32.NewProc("DestroyMenu")
	pTrayAppendMenuW         = trayUser32.NewProc("AppendMenuW")
	pTraySetMenuDefaultItem  = trayUser32.NewProc("SetMenuDefaultItem")
	pTrayGetCursorPos        = trayUser32.NewProc("GetCursorPos")
	pTraySetForegroundWindow = trayUser32.NewProc("SetForegroundWindow")
	pTrayTrackPopupMenu      = trayUser32.NewProc("TrackPopupMenu")
)

const (
	trayWMNull         = 0x0000
	trayWMClose        = 0x0010
	trayWMDestroy      = 0x0002
	trayWMLButtonUp    = 0x0202
	trayWMLButtonDbl   = 0x0203
	trayWMRButtonUp    = 0x0205
	trayWMUser         = 0x0400
	trayWMCallback     = trayWMUser + 1
	trayWMRefresh      = trayWMUser + 2
	trayNIMAdd         = 0x00000000
	trayNIMModify      = 0x00000001
	trayNIMDelete      = 0x00000002
	trayNIFMessage     = 0x00000001
	trayNIFIcon        = 0x00000002
	trayNIFTip         = 0x00000004
	traySMCXSmIcon     = 49
	trayMFString       = 0x00000000
	trayMFChecked      = 0x00000008
	trayMFGrayed       = 0x00000001
	trayMFSeparator    = 0x00000800
	trayTPMRightButton = 0x0002
	trayTPMNonotify    = 0x0080
	trayTPMReturnCmd   = 0x0100

	trayCmdShow       = 1001
	trayCmdToggle     = 1002
	trayCmdModeBypass = 1003
	trayCmdModeGlobal = 1004
	trayCmdQuit       = 1005
)

type trayNotifyIconData struct {
	Size                       uint32
	Wnd                        windows.Handle
	ID, Flags, CallbackMessage uint32
	Icon                       windows.Handle
	Tip                        [128]uint16
	State, StateMask           uint32
	Info                       [256]uint16
	Timeout, Version           uint32
	InfoTitle                  [64]uint16
	InfoFlags                  uint32
	GuidItem                   windows.GUID
	BalloonIcon                windows.Handle
}

type trayPoint struct {
	X, Y int32
}

type trayCallbacks struct {
	Snapshot    func() app.TraySnapshot
	OnShow      func()
	OnToggle    func()
	OnMode      func(mode string)
	OnQuit      func()
}

type trayHandle struct {
	mu      sync.Mutex
	hwnd    windows.Handle
	closed  atomic.Bool
	lastKey string
	cb      trayCallbacks

	iconIdle      windows.Handle
	iconConnected windows.Handle
	iconWarn      windows.Handle
	nid           trayNotifyIconData
	wmTaskbar     uint32
}

func startTray(ctx context.Context, cb trayCallbacks) *trayHandle {
	h := &trayHandle{cb: cb}
	ready := make(chan struct{})
	go h.runLoop(ctx, ready)
	<-ready
	return h
}

func (h *trayHandle) Refresh() {
	if h == nil || h.closed.Load() {
		return
	}
	h.mu.Lock()
	hwnd := h.hwnd
	h.mu.Unlock()
	if hwnd != 0 {
		pTrayPostMessageW.Call(uintptr(hwnd), trayWMRefresh, 0, 0)
	}
}

func (h *trayHandle) Close() {
	if h == nil || !h.closed.CompareAndSwap(false, true) {
		return
	}
	h.mu.Lock()
	hwnd := h.hwnd
	h.mu.Unlock()
	if hwnd != 0 {
		pTrayPostMessageW.Call(uintptr(hwnd), trayWMClose, 0, 0)
	}
}

func (h *trayHandle) runLoop(ctx context.Context, ready chan struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var instance windows.Handle
	if windows.GetModuleHandleEx(0, nil, &instance) != nil {
		close(ready)
		return
	}

	smSize, _, _ := pTrayGetSystemMetrics.Call(traySMCXSmIcon)
	iconSize := int(smSize)
	if iconSize <= 0 || iconSize > 64 {
		iconSize = 32
	}
	h.iconIdle = createTrayIcon(trayIconICO, iconSize, nil)
	h.iconConnected = createTrayIcon(trayIconICO, iconSize, &color.RGBA{R: 16, G: 185, B: 129, A: 255})
	h.iconWarn = createTrayIcon(trayIconICO, iconSize, &color.RGBA{R: 245, G: 158, B: 11, A: 255})
	defer func() {
		for _, ic := range []windows.Handle{h.iconIdle, h.iconConnected, h.iconWarn} {
			if ic != 0 {
				pTrayDestroyIcon.Call(uintptr(ic))
			}
		}
	}()

	taskbarPtr, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := pTrayRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(taskbarPtr)))
	h.wmTaskbar = uint32(tbMsg)

	className, _ := windows.UTF16PtrFromString("txlite-tray-window")
	wndProc := windows.NewCallback(h.wndProc)
	wc := wndClassEx{
		wndProc:   wndProc,
		instance:  uintptr(instance),
		className: className,
	}
	wc.size = uint32(unsafe.Sizeof(wc))
	pTrayRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	defer pTrayUnregisterClassW.Call(uintptr(unsafe.Pointer(className)), uintptr(instance))

	hwndRaw, _, _ := pTrayCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(className)),
		0, 0, 0, 0, 0, 0, 0,
		uintptr(instance),
		0,
	)
	if hwndRaw == 0 {
		close(ready)
		return
	}
	hwnd := windows.Handle(hwndRaw)
	h.mu.Lock()
	h.hwnd = hwnd
	h.mu.Unlock()

	h.nid = trayNotifyIconData{
		Size:            uint32(unsafe.Sizeof(trayNotifyIconData{})),
		Wnd:             hwnd,
		ID:              1,
		Flags:           trayNIFMessage | trayNIFIcon | trayNIFTip,
		CallbackMessage: trayWMCallback,
		Icon:            h.iconIdle,
	}
	h.applySnapshotLocked(h.cb.Snapshot(), true)
	close(ready)

	go func() {
		<-ctx.Done()
		h.Close()
	}()

	var msg [48]byte
	for {
		r, _, _ := pTrayGetMessageW.Call(uintptr(unsafe.Pointer(&msg[0])), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		pTrayTranslateMessage.Call(uintptr(unsafe.Pointer(&msg[0])))
		pTrayDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg[0])))
	}
}

func (h *trayHandle) wndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch uint32(msg) {
	case trayWMCallback:
		switch uint32(lParam) {
		case trayWMLButtonUp, trayWMLButtonDbl:
			if h.cb.OnShow != nil {
				go h.cb.OnShow()
			}
			return 0
		case trayWMRButtonUp:
			h.showContextMenu(windows.Handle(hwnd))
			return 0
		}
	case trayWMRefresh:
		h.applySnapshotLocked(h.cb.Snapshot(), false)
		return 0
	case trayWMClose:
		h.deleteIcon()
		pTrayDestroyWindow.Call(hwnd)
		return 0
	case trayWMDestroy:
		h.deleteIcon()
		h.mu.Lock()
		h.hwnd = 0
		h.mu.Unlock()
		pTrayPostQuitMessage.Call(0)
		return 0
	default:
		if h.wmTaskbar != 0 && uint32(msg) == h.wmTaskbar {
			h.applySnapshotLocked(h.cb.Snapshot(), true)
			return 0
		}
	}
	r, _, _ := pTrayDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return r
}

func (h *trayHandle) deleteIcon() {
	if h.nid.Wnd == 0 {
		return
	}
	h.nid.Size = uint32(unsafe.Sizeof(h.nid))
	pShellNotifyIconW.Call(trayNIMDelete, uintptr(unsafe.Pointer(&h.nid)))
}

func formatTrayTooltip(s app.TraySnapshot) string {
	modeLabel := "绕过大陆"
	if s.ProxyMode == routing.Global {
		modeLabel = "全局代理"
	}
	var tip string
	switch s.State {
	case "connected":
		prefix := modeLabel
		if s.TUNActive {
			prefix = "TUN · " + modeLabel
		}
		if s.NodeName != "" {
			tip = fmt.Sprintf("txlite · 已连接：%s（%s）", s.NodeName, prefix)
		} else {
			tip = fmt.Sprintf("txlite · 已连接（%s）", prefix)
		}
	case "degraded":
		if s.NodeName != "" {
			tip = fmt.Sprintf("txlite · 连接异常：%s", s.NodeName)
		} else {
			tip = "txlite · 连接异常"
		}
	case "connecting":
		if s.NodeName != "" {
			tip = fmt.Sprintf("txlite · 正在连接：%s", s.NodeName)
		} else {
			tip = "txlite · 正在连接…"
		}
	default:
		tip = "txlite · 未连接（点击打开主界面）"
	}
	return truncateUTF16(tip, 126)
}

func truncateUTF16(s string, maxUnits int) string {
	units := utf16.Encode([]rune(s))
	if len(units) <= maxUnits {
		return s
	}
	if maxUnits > 1 {
		units = append(units[:maxUnits-1], uint16('…'))
	} else {
		units = units[:maxUnits]
	}
	return string(utf16.Decode(units))
}

func (h *trayHandle) applySnapshotLocked(s app.TraySnapshot, add bool) {
	key := fmt.Sprintf("%s|%s|%s|%v", s.State, s.NodeName, s.ProxyMode, s.TUNActive)
	if !add && key == h.lastKey {
		return
	}
	h.lastKey = key

	icon := h.iconIdle
	switch s.State {
	case "connected":
		if h.iconConnected != 0 {
			icon = h.iconConnected
		}
	case "connecting", "degraded":
		if h.iconWarn != 0 {
			icon = h.iconWarn
		}
	}
	h.nid.Icon = icon
	h.nid.Flags = trayNIFMessage | trayNIFIcon | trayNIFTip
	h.nid.Size = uint32(unsafe.Sizeof(h.nid))

	for i := range h.nid.Tip {
		h.nid.Tip[i] = 0
	}
	if tipUTF16, err := windows.UTF16FromString(formatTrayTooltip(s)); err == nil {
		copy(h.nid.Tip[:len(h.nid.Tip)-1], tipUTF16)
	}
	if add {
		pShellNotifyIconW.Call(trayNIMAdd, uintptr(unsafe.Pointer(&h.nid)))
	} else {
		pShellNotifyIconW.Call(trayNIMModify, uintptr(unsafe.Pointer(&h.nid)))
	}
}

func appendMenuItem(menu windows.Handle, flags uint32, id uintptr, label string) {
	if flags&trayMFSeparator != 0 {
		pTrayAppendMenuW.Call(uintptr(menu), uintptr(trayMFSeparator), 0, 0)
		return
	}
	ptr, err := windows.UTF16PtrFromString(label)
	if err != nil {
		return
	}
	pTrayAppendMenuW.Call(uintptr(menu), uintptr(flags), id, uintptr(unsafe.Pointer(ptr)))
}

func truncateMenuLabel(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes-1]) + "…"
}

func (h *trayHandle) showContextMenu(hwnd windows.Handle) {
	s := h.cb.Snapshot()
	h.applySnapshotLocked(s, false)

	menuRaw, _, _ := pTrayCreatePopupMenu.Call()
	if menuRaw == 0 {
		return
	}
	menu := windows.Handle(menuRaw)
	defer pTrayDestroyMenu.Call(uintptr(menu))

	appendMenuItem(menu, trayMFString, trayCmdShow, "显示主界面")
	pTraySetMenuDefaultItem.Call(uintptr(menu), trayCmdShow, 0)

	switch s.State {
	case "connected", "degraded":
		lbl := "断开连接"
		if s.NodeName != "" {
			lbl = "断开：" + truncateMenuLabel(s.NodeName, 22)
		}
		appendMenuItem(menu, trayMFString, trayCmdToggle, lbl)
	case "connecting":
		appendMenuItem(menu, trayMFString, trayCmdToggle, "取消连接")
	default:
		if s.SelectedName != "" {
			appendMenuItem(menu, trayMFString, trayCmdToggle, "连接："+truncateMenuLabel(s.SelectedName, 22))
		} else {
			appendMenuItem(menu, trayMFString|trayMFGrayed, trayCmdToggle, "连接（请先导入节点）")
		}
	}

	appendMenuItem(menu, trayMFSeparator, 0, "")

	modeDisabled := uint32(0)
	if s.State == "connecting" {
		modeDisabled = trayMFGrayed
	}
	bypassFlags := uint32(trayMFString) | modeDisabled
	globalFlags := uint32(trayMFString) | modeDisabled
	if s.ProxyMode == routing.Global {
		globalFlags |= trayMFChecked
	} else {
		bypassFlags |= trayMFChecked
	}
	appendMenuItem(menu, bypassFlags, trayCmdModeBypass, "绕过大陆")
	appendMenuItem(menu, globalFlags, trayCmdModeGlobal, "全局代理")

	appendMenuItem(menu, trayMFSeparator, 0, "")
	appendMenuItem(menu, trayMFString, trayCmdQuit, "退出 txlite")

	var pt trayPoint
	pTrayGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pTraySetForegroundWindow.Call(uintptr(hwnd))
	cmd, _, _ := pTrayTrackPopupMenu.Call(
		uintptr(menu),
		trayTPMRightButton|trayTPMNonotify|trayTPMReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		uintptr(hwnd),
		0,
	)
	pTrayPostMessageW.Call(uintptr(hwnd), trayWMNull, 0, 0)

	switch uint32(cmd) {
	case trayCmdShow:
		if h.cb.OnShow != nil {
			go h.cb.OnShow()
		}
	case trayCmdToggle:
		if h.cb.OnToggle != nil {
			go h.cb.OnToggle()
		}
	case trayCmdModeBypass:
		if h.cb.OnMode != nil {
			go h.cb.OnMode(routing.Bypass)
		}
	case trayCmdModeGlobal:
		if h.cb.OnMode != nil {
			go h.cb.OnMode(routing.Global)
		}
	case trayCmdQuit:
		if h.cb.OnQuit != nil {
			go h.cb.OnQuit()
		}
	}
}

// extractBestPNGFromICO 从多分辨率 ICO 中提取最匹配目标尺寸的 PNG 帧（优先 >= targetSize 中最小的一帧）。
func extractBestPNGFromICO(ico []byte, targetSize int) []byte {
	if len(ico) < 6 {
		return nil
	}
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	if count <= 0 || len(ico) < 6+count*16 {
		return nil
	}
	var bestLarger, bestSmaller []byte
	bestLargerSize := math.MaxInt
	bestSmallerSize := 0
	for i := 0; i < count; i++ {
		off := 6 + i*16
		w := int(ico[off])
		if w == 0 {
			w = 256
		}
		sz := int(binary.LittleEndian.Uint32(ico[off+8 : off+12]))
		imgOff := int(binary.LittleEndian.Uint32(ico[off+12 : off+16]))
		if sz <= 8 || imgOff < 0 || imgOff+sz > len(ico) {
			continue
		}
		frame := ico[imgOff : imgOff+sz]
		if !bytes.HasPrefix(frame, []byte{0x89, 0x50, 0x4E, 0x47}) {
			continue
		}
		if w >= targetSize {
			if w < bestLargerSize {
				bestLargerSize = w
				bestLarger = frame
			}
		} else if w > bestSmallerSize {
			bestSmallerSize = w
			bestSmaller = frame
		}
	}
	if bestLarger != nil {
		return bestLarger
	}
	return bestSmaller
}

// overlayBadgeOnPNG 在托盘图标 PNG 右下角叠加带浅色描边的圆形状态点（用于直观区分已连接/异常状态）。
func overlayBadgeOnPNG(pngData []byte, dotColor color.RGBA) ([]byte, error) {
	src, err := png.Decode(bytes.NewReader(pngData))
	if err != nil {
		return nil, err
	}
	b := src.Bounds()
	dst := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(dst, dst.Bounds(), src, b.Min, draw.Src)

	w, h := float64(b.Dx()), float64(b.Dy())
	rInner := math.Max(2.6, w*0.21)
	rOuter := rInner + math.Max(1.1, w*0.065)
	cx := w - rOuter - 0.5
	cy := h - rOuter - 0.5
	halo := color.NRGBA{R: 255, G: 255, B: 255, A: 245}
	fill := color.NRGBA{R: dotColor.R, G: dotColor.G, B: dotColor.B, A: 255}

	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			dx := float64(x) + 0.5 - cx
			dy := float64(y) + 0.5 - cy
			dist := math.Hypot(dx, dy)
			if dist <= rInner {
				dst.SetNRGBA(x, y, fill)
			} else if dist <= rOuter {
				// 抗锯齿外环
				alpha := math.Max(0, math.Min(1, rOuter-dist+0.5))
				if dist < rInner+0.8 {
					dst.SetNRGBA(x, y, halo)
				} else {
					dst.SetNRGBA(x, y, blendNRGBA(dst.NRGBAAt(x, y), halo, alpha))
				}
			}
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, dst); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func blendNRGBA(bg, fg color.NRGBA, factor float64) color.NRGBA {
	a := (float64(fg.A) / 255.0) * factor
	inv := 1.0 - a
	bgA := float64(bg.A) / 255.0
	outA := a + bgA*inv
	if outA <= 0 {
		return color.NRGBA{}
	}
	blend := func(fc, bc uint8) uint8 {
		v := (float64(fc)*a + float64(bc)*bgA*inv) / outA
		return uint8(math.Max(0, math.Min(255, math.Round(v))))
	}
	return color.NRGBA{
		R: blend(fg.R, bg.R),
		G: blend(fg.G, bg.G),
		B: blend(fg.B, bg.B),
		A: uint8(math.Max(0, math.Min(255, math.Round(outA*255)))),
	}
}

func createTrayIcon(ico []byte, targetSize int, dot *color.RGBA) windows.Handle {
	frame := extractBestPNGFromICO(ico, max(32, targetSize))
	if len(frame) == 0 {
		return 0
	}
	if dot != nil {
		if badged, err := overlayBadgeOnPNG(frame, *dot); err == nil && len(badged) > 0 {
			frame = badged
		}
	}
	hIcon, _, _ := pTrayCreateIconFromResEx.Call(
		uintptr(unsafe.Pointer(&frame[0])),
		uintptr(len(frame)),
		1,          // fIcon = TRUE
		0x00030000, // PNG-capable icon format version
		uintptr(targetSize),
		uintptr(targetSize),
		0,
	)
	return windows.Handle(hIcon)
}
