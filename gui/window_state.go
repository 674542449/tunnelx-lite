//go:build windows || darwin

package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/674542449/tunnelx-lite/internal/fsutil"
	rt "github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	windowLayoutVersion = 2
	defaultWindowWidth  = 410
	defaultWindowHeight = 740
	minWindowWidth      = 380
	minWindowHeight     = 620
)

type windowState struct {
	Layout    int  `json:"layout"`
	Width     int  `json:"width"`
	Height    int  `json:"height"`
	Maximised bool `json:"maximised"`
}

func loadWindowState(root string) windowState {
	state := windowState{
		Layout: windowLayoutVersion,
		Width:  defaultWindowWidth,
		Height: defaultWindowHeight,
	}
	data, err := os.ReadFile(filepath.Join(root, "window.json"))
	if err != nil || len(data) > 1024 {
		return state
	}
	var saved windowState
	if json.Unmarshal(data, &saved) == nil &&
		saved.Layout == windowLayoutVersion &&
		saved.Width >= minWindowWidth && saved.Width <= 3840 &&
		saved.Height >= minWindowHeight && saved.Height <= 2160 {
		return saved
	}
	return state
}

func (a *App) rememberWindow() {
	if a.ctx == nil || rt.WindowIsMinimised(a.ctx) {
		return
	}
	state := loadWindowState(a.dataDir)
	state.Layout = windowLayoutVersion
	state.Maximised = rt.WindowIsMaximised(a.ctx)
	if !state.Maximised {
		w, h := rt.WindowGetSize(a.ctx)
		state.Width = max(minWindowWidth, min(3840, w))
		state.Height = max(minWindowHeight, min(2160, h))
	}
	if data, err := json.Marshal(state); err == nil {
		// Geometry is optional. A failed write must never prevent quitting or proxy restoration.
		_ = fsutil.WriteFile(filepath.Join(a.dataDir, "window.json"), data)
	}
}
