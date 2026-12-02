"""Reapply reviewed, minimal dependency changes after go mod vendor."""
from pathlib import Path

file_patches = {
    'golang.org/x/net/http2/http2.go': [
        (
            'disableExtendedConnectProtocol = true',
            '// tunnelX only: all servers in this binary implement Extended CONNECT.\n\tdisableExtendedConnectProtocol = false',
        ),
        (
            'const bufWriterPoolBufferSize = 4 << 10',
            'const bufWriterPoolBufferSize = 64 << 10',
        ),
    ],
    'golang.org/x/net/http2/flow.go': [
        (
            'const inflowMinRefresh = 4 << 10',
            'const inflowMinRefresh = 64 << 10',
        ),
    ],
    'golang.org/x/net/http2/server.go': [
        (
            'handlerChunkWriteSize = 4 << 10',
            'handlerChunkWriteSize = 64 << 10',
        ),
    ],
    'golang.org/x/net/http2/transport.go': [
        (
            'cc.henc.WriteField(hpack.HeaderField{Name: name, Value: value})',
            'cc.henc.WriteField(hpack.HeaderField{Name: name, Value: value, Sensitive: name == "authorization" || name == "proxy-authorization"})',
        ),
        (
            'transportDefaultStreamFlow = 4 << 20',
            'transportDefaultStreamFlow = 16 << 20',
        ),
        (
            'cc.bw = bufio.NewWriter(stickyErrWriter{\n\t\tconn:    c,\n\t\ttimeout: conf.WriteByteTimeout,\n\t\terr:     &cc.werr,\n\t})\n\tcc.br = bufio.NewReader(c)',
            'cc.bw = bufio.NewWriterSize(stickyErrWriter{\n\t\tconn:    c,\n\t\ttimeout: conf.WriteByteTimeout,\n\t\terr:     &cc.werr,\n\t}, 64<<10)\n\tcc.br = bufio.NewReaderSize(c, 64<<10)',
        ),
    ],
    'github.com/xtls/reality/tls.go': [
        (
            'if peerPub2 == nil {\n\t\t\t\tbreak // reject outdated/strange Client Hello that doesn\'t have X25519MLKEM768 before optional X25519\n\t\t\t}',
            '// txlite: allow both X25519MLKEM768 (Chrome 131+) and standard X25519 (Shadowrocket iOS/Safari) REALITY clients.',
        ),
        (
            '\t\t\tfor {\n\t\t\t\tkey := config.Dest + " " + hs.clientHello.serverName',
            '\t\t\tfor waitIter := 0; ; waitIter++ {\n\t\t\t\tkey := config.Dest + " " + hs.clientHello.serverName',
        ),
        (
            '\t\t\t\ttime.Sleep(5 * time.Second)\n\t\t\t\tif maxUseless, ok := GlobalMaxCSSMsgCount.Load(key); ok {\n\t\t\t\t\ths.c.MaxUselessRecords = maxUseless.(int)\n\t\t\t\t}\n\t\t\t}',
            '\t\t\t\tif maxUseless, ok := GlobalMaxCSSMsgCount.Load(key); ok {\n\t\t\t\t\ths.c.MaxUselessRecords = maxUseless.(int)\n\t\t\t\t}\n\t\t\t\tif waitIter >= 15 || ctx.Err() != nil {\n\t\t\t\t\tbreak\n\t\t\t\t}\n\t\t\t\tselect {\n\t\t\t\tcase <-ctx.Done():\n\t\t\t\tcase <-time.After(200 * time.Millisecond):\n\t\t\t\t}\n\t\t\t}',
        ),
    ],
    'github.com/xtls/reality/record_detect.go': [
        (
            'import (\n\t"bytes"',
            'import (\n\t"bytes"\n\t"context"',
        ),
        (
            '\t\t\t\tgo func() {\n\t\t\t\t\tdefer func() {\n\t\t\t\t\t\tval, _ := GlobalPostHandshakeRecordsLens.Load(key)\n\t\t\t\t\t\tif _, ok := val.(bool); ok {\n\t\t\t\t\t\t\tGlobalPostHandshakeRecordsLens.Store(key, []int{})\n\t\t\t\t\t\t}\n\t\t\t\t\t}()\n\t\t\t\t\ttarget, err := net.Dial(config.Type, config.Dest)\n\t\t\t\t\tif err != nil {\n\t\t\t\t\t\treturn\n\t\t\t\t\t}',
            '\t\t\t\tgo func() {\n\t\t\t\t\tdialed := false\n\t\t\t\t\tdefer func() {\n\t\t\t\t\t\tval, _ := GlobalPostHandshakeRecordsLens.Load(key)\n\t\t\t\t\t\tif _, ok := val.(bool); ok {\n\t\t\t\t\t\t\tif dialed {\n\t\t\t\t\t\t\t\tGlobalPostHandshakeRecordsLens.Store(key, []int{})\n\t\t\t\t\t\t\t} else {\n\t\t\t\t\t\t\t\tGlobalPostHandshakeRecordsLens.Delete(key)\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t}\n\t\t\t\t\t}()\n\t\t\t\t\tdctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)\n\t\t\t\t\tvar target net.Conn\n\t\t\t\t\tvar err error\n\t\t\t\t\tif config.DialContext != nil {\n\t\t\t\t\t\ttarget, err = config.DialContext(dctx, config.Type, config.Dest)\n\t\t\t\t\t} else {\n\t\t\t\t\t\ttarget, err = (&net.Dialer{Timeout: 10 * time.Second}).DialContext(dctx, config.Type, config.Dest)\n\t\t\t\t\t}\n\t\t\t\t\tdcancel()\n\t\t\t\t\tif err != nil {\n\t\t\t\t\t\treturn\n\t\t\t\t\t}\n\t\t\t\t\tdialed = true',
        ),
        (
            '\t\t\t\tgo func() {\n\t\t\t\t\ttarget, err := net.Dial(config.Type, config.Dest)\n\t\t\t\t\tif err != nil {\n\t\t\t\t\t\treturn\n\t\t\t\t\t}',
            '\t\t\t\tgo func() {\n\t\t\t\t\tdctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)\n\t\t\t\t\tvar target net.Conn\n\t\t\t\t\tvar err error\n\t\t\t\t\tif config.DialContext != nil {\n\t\t\t\t\t\ttarget, err = config.DialContext(dctx, config.Type, config.Dest)\n\t\t\t\t\t} else {\n\t\t\t\t\t\ttarget, err = (&net.Dialer{Timeout: 10 * time.Second}).DialContext(dctx, config.Type, config.Dest)\n\t\t\t\t\t}\n\t\t\t\t\tdcancel()\n\t\t\t\t\tif err != nil {\n\t\t\t\t\t\treturn\n\t\t\t\t\t}',
        ),
    ],
}

for root in ('vendor', 'gui/vendor'):
    for rel, replacements in file_patches.items():
        p = Path(root) / rel
        if not p.exists():
            continue
        text = p.read_text(encoding='utf-8')
        for old, new in replacements:
            if new in text:
                continue
            if text.count(old) != 1:
                raise SystemExit(f'Unexpected dependency source: {p} ({old!r})')
            text = text.replace(old, new)
        p.write_text(text, encoding='utf-8', newline='\n')
print('Dependency patches present.')

