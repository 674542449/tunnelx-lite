package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/674542449/tunnelx-lite/internal/lite"
)

func TestPrintLinksWithGroupsAllProtocolURLsAndClashSub(t *testing.T) {
	d := lite.Dir(t.TempDir())
	c, _, err := lite.Init(d, "CLI测试节点", lite.InitPorts{
		WarpPort:   19641,
		VLESSPort:  19642,
		Hy2Port:    19643,
		TUICPort:   19644,
		AnyTLSPort: 19645,
		PanelPort:  19646,
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := lite.LoadIdentity(d)
	if err != nil {
		t.Fatal(err)
	}

	origStdout := os.Stdout
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = wPipe
	callErr := printLinksWith(c, id, "203.0.113.8", "")
	_ = wPipe.Close()
	os.Stdout = origStdout
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, rPipe)
	_ = rPipe.Close()

	if callErr != nil {
		t.Fatal(callErr)
	}
	out := buf.String()

	const protoHeader = "================ 全部协议分享链接（可直接整段一次复制） ================"
	const clashHeader = "================ Clash Verge 订阅链接（含 VLESS / Hy2 / TUIC / AnyTLS） ================"
	idxProto := strings.Index(out, protoHeader)
	idxClash := strings.Index(out, clashHeader)
	if idxProto < 0 || idxClash <= idxProto {
		t.Fatalf("unexpected section headers in output:\n%s", out)
	}

	protoBlock := strings.TrimSpace(out[idxProto+len(protoHeader) : idxClash])
	lines := strings.Split(protoBlock, "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 contiguous protocol URLs without blank lines, got %d:\n%s", len(lines), protoBlock)
	}
	for i, scheme := range []string{"txwarp://", "vless://", "hysteria2://", "tuic://", "anytls://"} {
		if !strings.HasPrefix(lines[i], scheme) {
			t.Fatalf("line %d = %q, want prefix %s", i, lines[i], scheme)
		}
	}

	wantSub := "http://203.0.113.8:19646/sub/" + c.SubToken + "/clash.yaml"
	if !strings.Contains(out[idxClash:], wantSub) {
		t.Fatalf("missing Clash Verge subscription URL %q in:\n%s", wantSub, out[idxClash:])
	}
}
