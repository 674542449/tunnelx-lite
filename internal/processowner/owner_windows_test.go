//go:build windows

package processowner

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestLookupMatchesCompleteLoopbackTuple(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			ln, e := net.Listen("tcp", address)
			if e != nil {
				t.Skip(e)
			}
			defer ln.Close()
			c, e := net.Dial("tcp", ln.Addr().String())
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			a, e := ln.Accept()
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			var ownerName string
			for attempt := 0; attempt < 10; attempt++ {
				owner := Lookup(a.RemoteAddr(), a.LocalAddr())
				if owner.Matched && owner.PID == uint32(os.Getpid()) && owner.Created != "" {
					ownerName = owner.Name
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if ownerName == "" {
				t.Fatal("failed to associate accepted socket with its actual client process")
			}
			wrong := *a.RemoteAddr().(*net.TCPAddr)
			wrong.Port = 0
			if Lookup(&wrong, a.LocalAddr()).Matched {
				t.Fatal("attributed an unrelated TCP tuple")
			}
		})
	}
}

func TestTrackerMatchPIDChildInheritanceAndTUNTCP(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMatcher([]string{filepath.Base(exe)})
	if err != nil {
		t.Fatal(err)
	}
	tr := NewTracker()

	// 验证当前进程自身命中
	if rule, name, ok := tr.MatchPID(uint32(os.Getpid()), m); !ok || rule == "" || name == "" {
		t.Fatalf("expected current process to match, got rule=%q name=%q ok=%v", rule, name, ok)
	}

	// 启动真实子进程 cmd.exe 并验证子进程自动继承直连命中
	cmd := exec.Command("cmd.exe", "/C", "ping -n 4 127.0.0.1 >nul")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start child cmd.exe: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	if rule, childName, ok := tr.MatchPID(uint32(cmd.Process.Pid), m); !ok || rule == "" || childName == "" {
		t.Fatalf("expected child process %d to inherit parent direct rule, got rule=%q name=%q ok=%v", cmd.Process.Pid, rule, childName, ok)
	}

	// 验证 TUN TCP 活跃表反查（以 127.0.0.1 模拟 TUN 源地址）
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	a, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	tunV4 := netip.MustParseAddr("127.0.0.1")
	var matched bool
	for attempt := 0; attempt < 10; attempt++ {
		rule, owner, ok := tr.LookupTUNTCP(ln.Addr().String(), tunV4, netip.Addr{}, m)
		if ok && owner.Matched && owner.PID == uint32(os.Getpid()) && rule != "" {
			matched = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !matched {
		t.Fatal("expected LookupTUNTCP to attribute simulated TUN connection to current process")
	}

	if procs := ListRunningProcesses(); len(procs) == 0 {
		t.Fatal("expected non-empty ListRunningProcesses on Windows")
	}
}
