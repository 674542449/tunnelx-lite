package processowner

import (
	"slices"
	"testing"
)

func TestParseAndNormalizeRules(t *testing.T) {
	raw := `
		"D:\Apps\Niche Tool\tool.exe"
		nicheapp, helper.exe; 'C:/Games/My Launcher/'，foo.exe、bar；baz.exe
		nicheapp.exe
	`
	rules, err := ParseRules(raw)
	if err != nil {
		t.Fatalf("ParseRules failed: %v", err)
	}
	want := []string{
		`D:\Apps\Niche Tool\tool.exe`,
		`nicheapp.exe`,
		`helper.exe`,
		`C:\Games\My Launcher\`,
		`foo.exe`,
		`bar.exe`,
		`baz.exe`,
	}
	if !slices.Equal(rules, want) {
		t.Fatalf("unexpected rules:\ngot:  %#v\nwant: %#v", rules, want)
	}
}

func TestMatcherAndLineage(t *testing.T) {
	m, err := NewMatcher([]string{
		"launcher",
		`D:\Special\client.exe`,
		`D:\Tools\Suite\`,
	})
	if err != nil {
		t.Fatalf("NewMatcher failed: %v", err)
	}

	if r, ok := m.MatchProcess("Launcher.EXE", ""); !ok || r != "launcher.exe" {
		t.Fatalf("expected case-insensitive exe match, got rule=%q ok=%v", r, ok)
	}
	if r, ok := m.MatchProcess("client.exe", `d:\special\client.exe`); !ok || r != `D:\Special\client.exe` {
		t.Fatalf("expected exact path match, got rule=%q ok=%v", r, ok)
	}
	if r, ok := m.MatchProcess("worker.exe", `D:\Tools\Suite\bin\worker.exe`); !ok || r != `D:\Tools\Suite\` {
		t.Fatalf("expected directory prefix match, got rule=%q ok=%v", r, ok)
	}
	// 目录规则不得误匹配同前缀的兄弟目录
	if _, ok := m.MatchProcess("other.exe", `D:\Tools\Suite2\other.exe`); ok {
		t.Fatal("directory rule matched sibling directory unexpectedly")
	}

	// 三级父子进程树：10(launcher.exe) -> 20(mid.exe) -> 30(leaf.exe)
	nodes := map[uint32]LineageNode{
		10: {PID: 10, ParentPID: 1, Name: "launcher.exe", Created: 100},
		20: {PID: 20, ParentPID: 10, Name: "mid.exe", Created: 200},
		30: {PID: 30, ParentPID: 20, Name: "leaf.exe", Created: 300},
	}
	if rule, hit, ok := MatchLineage(30, nodes, m); !ok || rule != "launcher.exe" || hit.PID != 10 {
		t.Fatalf("expected grandchild PID 30 to inherit launcher.exe, got rule=%q hit=%+v ok=%v", rule, hit, ok)
	}

	// PID 复用保护：父进程创建时间晚于子进程时不得继承
	reused := map[uint32]LineageNode{
		10: {PID: 10, ParentPID: 1, Name: "launcher.exe", Created: 500},
		20: {PID: 20, ParentPID: 10, Name: "orphan.exe", Created: 300},
	}
	if _, _, ok := MatchLineage(20, reused, m); ok {
		t.Fatal("expected PID reuse timestamp guard to block stale parent match")
	}

	// 自环与互相成环保护
	cycled := map[uint32]LineageNode{
		1: {PID: 1, ParentPID: 2, Name: "a.exe", Created: 10},
		2: {PID: 2, ParentPID: 1, Name: "b.exe", Created: 10},
	}
	if _, _, ok := MatchLineage(1, cycled, m); ok {
		t.Fatal("expected cycle guard to exit cleanly without matching")
	}
}
