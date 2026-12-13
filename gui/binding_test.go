//go:build windows

package main

import (
	"slices"
	"testing"

	"github.com/674542449/tunnelx-lite/internal/app"
)

func TestAppSaveDirectProcessesBinding(t *testing.T) {
	dir := t.TempDir()
	eng, err := app.New(dir, app.Settings{
		SOCKS: "127.0.0.1:0",
		HTTP:  "127.0.0.1:0",
		Web:   "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Shutdown()

	a := &App{engine: eng, dataDir: dir}
	saved, err := a.SaveDirectProcesses("myapp，\"D:\\Tools\\worker.exe\"")
	if err != nil {
		t.Fatalf("App.SaveDirectProcesses failed: %v", err)
	}
	want := []string{"myapp.exe", `D:\Tools\worker.exe`}
	if !slices.Equal(saved, want) {
		t.Fatalf("unexpected returned rules: got=%#v want=%#v", saved, want)
	}

	gotStatus, _ := a.Status()["direct_processes"].([]string)
	if !slices.Equal(gotStatus, want) {
		t.Fatalf("expected Status direct_processes=%#v, got=%#v", want, gotStatus)
	}

	cleared, err := a.SaveDirectProcesses("")
	if err != nil {
		t.Fatalf("App.SaveDirectProcesses clear failed: %v", err)
	}
	if len(cleared) != 0 {
		t.Fatalf("expected empty slice after clear, got=%#v", cleared)
	}
}
