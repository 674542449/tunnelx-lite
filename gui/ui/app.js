'use strict';

const $ = id => document.getElementById(id);
const bridge = () => {
  const b = window.go?.main?.App;
  if (!b) throw Error('客户端正在初始化，请稍候');
  return b;
};

let status = {};
let servers = [];
let selected = '';
let probes = new Map();
let busy = false;
let probeAllBusy = false;
let refreshInFlight = 0;
let refreshSeq = 0;
let menuFor = '';
let activeView = 'home';
let logFilter = 'all';
let logEntries = [];
let lastTableSignature = '';
let lastPresetsSignature = '';
let lastChainQuickSig = '';
let lastProcessesSignature = '';
let settingsHydrated = false;
let domainsDirty = false;
let processesDirty = false;
let dnsDirty = false;
let lastSavedDomains = '';
let checkReport = null;
let customCheckItems = [];
let checkCat = 'all';
let checkBusy = false;
let sortModeIdx = 0;
let windowHidden = false;
let initialHiddenSynced = false;
let orbHovered = false;

const sortModes = [
  { key: '', dir: 1, label: '默认排序' },
  { key: 'ms', dir: 1, label: '延迟 ↑' },
  { key: 'ms', dir: -1, label: '延迟 ↓' },
  { key: 'name', dir: 1, label: '名称 ↑' },
  { key: 'protocol', dir: 1, label: '协议 ↑' },
];

const stages = {
  restoring_proxy: '恢复网络设置',
  verifying_tls: '建立安全连接',
  authenticating: '验证节点密钥',
  starting_proxy: '启动本地代理',
  checking_tun_network: '检查出站网络',
  starting_tun: '配置虚拟网卡',
  reconnecting: '网络切换重连中',
  cancelling: '正在取消连接',
};

const modeNames = { bypass_cn: '绕过大陆', global: '全局代理' };

const protoMeta = {
  txwarp: { pill: 'TXWarp', chip: 'TXWARP', desc: 'TXWarp 多路复用加密传输协议（X25519 前向保密，支持 TCP + UDP）' },
  vless: { pill: 'REALITY', chip: 'REALITY', desc: 'VLESS + REALITY + Vision（xtls-rprx-vision，支持 TCP + UDP）' },
  hysteria2: { pill: 'Hysteria 2', chip: 'HY2', desc: 'Hysteria 2（QUIC / UDP，支持原生 UDP 中继与拥塞控制）' },
  tuic: { pill: 'TUIC v5', chip: 'TUIC', desc: 'TUIC v5（QUIC / UDP，支持原生 UDP 转发与 BBR）' },
  anytls: { pill: 'AnyTLS', chip: 'ANYTLS', desc: 'AnyTLS（轻量抗特征 TLS 1.3 + 填充混淆，支持 TCP + UoT UDP）' },
  socks5: { pill: 'SOCKS5', chip: 'SOCKS5', desc: '标准 SOCKS5 代理出站（支持 TCP + UDP，可做前置或链式落地）' },
  http: { pill: 'HTTP', chip: 'HTTP', desc: '标准 HTTP / HTTPS (CONNECT) 代理出站（支持做前置或链式落地）' },
};

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function bytes(n) {
  n = Math.max(0, Number(n) || 0);
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + ' ' + u[i];
}

function errText(e) {
  const t = String(e?.message || e || '操作失败');
  return /context canceled|context deadline exceeded/i.test(t) ? '已取消' : t;
}

const connected = () => status.connected === true || ['connected', 'degraded'].includes(status.connection_state);
const connecting = () => status.connection_state === 'connecting';
const isMac = () => status.platform === 'darwin' || /Mac/i.test(navigator.platform || '');
const sysProxyLabel = () => (isMac() ? 'macOS 系统代理' : 'Windows 系统代理');

function toast(text, kind = '') {
  const host = $('toast-host');
  const t = el('div', text, 'toast' + (kind ? ' ' + kind : ''));
  host.append(t);
  setTimeout(() => t.remove(), 3200);
}

function log(text, kind = '') {
  const entry = { time: new Date().toLocaleTimeString('zh-CN', { hour12: false }), text, kind };
  logEntries.push(entry);
  if (logEntries.length > 400) logEntries.shift();
  if (kind === 'err' && activeView !== 'logs') $('nav-log-dot').hidden = false;
  if (logFilter === 'all' || logFilter === kind) appendLogLine(entry);
}

function appendLogLine(entry) {
  const row = el('div', undefined, 'log-line' + (entry.kind ? ' ' + entry.kind : ''));
  row.append(el('span', entry.time, 'log-time'), el('span', entry.text, 'log-msg'));
  const box = $('log');
  box.append(row);
  while (box.childNodes.length > 400) box.firstChild.remove();
  box.scrollTop = box.scrollHeight;
}

function renderLogs() {
  const box = $('log');
  box.replaceChildren();
  for (const e of logEntries) {
    if (logFilter === 'all' || logFilter === e.kind) appendLogLine(e);
  }
}

function switchView(view) {
  activeView = view;
  for (const btn of document.querySelectorAll('.nav-item')) {
    const on = btn.dataset.view === view;
    btn.classList.toggle('active', on);
    btn.setAttribute('aria-selected', String(on));
  }
  for (const panel of document.querySelectorAll('.view')) {
    panel.hidden = panel.id !== 'view-' + view;
  }
  if (view === 'logs') $('nav-log-dot').hidden = true;
  if (view === 'settings') hydrateSettings(true);
}

async function task(label, fn) {
  if (busy) return;
  busy = true;
  render();
  try {
    await fn();
  } catch (e) {
    const t = errText(e);
    if (t !== '已取消') {
      log(label + '失败：' + t, 'err');
      toast(label + '失败：' + t, 'err');
    }
  } finally {
    busy = false;
    await refresh(true);
  }
}

async function refresh(force = false) {
  if (!force && refreshInFlight > 0) return;
  const seq = ++refreshSeq;
  refreshInFlight++;
  try {
    const [st, sv] = await Promise.all([bridge().Status(), bridge().Servers()]);
    if (seq !== refreshSeq) return;
    status = st;
    servers = sv;
  } catch {
    return;
  } finally {
    refreshInFlight = Math.max(0, refreshInFlight - 1);
  }
  if (!servers.some(s => s.id === selected)) {
    selected = status.preferences?.selected_id || servers[0]?.id || '';
  }
  if (!initialHiddenSynced) {
    initialHiddenSynced = true;
    if (status.window_hidden === true) windowHidden = true;
  }
  render();
  if (status.close_prompt_pending) {
    openCloseConfirmDialog();
  }
}

function getSortedServers(list) {
  const sm = sortModes[sortModeIdx] || sortModes[0];
  if (!sm.key) return list;
  const copy = [...list];
  const dir = sm.dir;
  copy.sort((a, b) => {
    if (sm.key === 'ms') {
      const pa = probes.get(a.id);
      const pb = probes.get(b.id);
      const va = pa?.ms !== undefined ? pa.ms : (pa?.error ? 1e9 : 1e8);
      const vb = pb?.ms !== undefined ? pb.ms : (pb?.error ? 1e9 : 1e8);
      if (va !== vb) {
        if (va >= 1e8 && vb < 1e8) return 1;
        if (vb >= 1e8 && va < 1e8) return -1;
        if (va >= 1e8 && vb >= 1e8) return va - vb;
        return (va - vb) * dir;
      }
      return a.name.localeCompare(b.name, 'zh-CN');
    }
    if (sm.key === 'protocol') {
      const c = (a.protocol || 'txwarp').localeCompare(b.protocol || 'txwarp');
      return c !== 0 ? c * dir : a.name.localeCompare(b.name, 'zh-CN');
    }
    return a.name.localeCompare(b.name, 'zh-CN') * dir;
  });
  return copy;
}

function getFailedProbedServers() {
  return servers.filter(s => {
    const p = probes.get(s.id);
    return !!(p && p.error && !p.busy);
  });
}

function makeIconBtn(title, cls, svgPath, onClick) {
  const b = el('button', undefined, 'icon-btn' + (cls ? ' ' + cls : ''));
  b.type = 'button';
  b.title = title;
  b.setAttribute('aria-label', title);
  b.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + svgPath + '</svg>';
  b.onclick = ev => { ev.stopPropagation(); onClick(ev); };
  return b;
}

function renderNodeCards(active) {
  const filter = $('filter').value.trim().toLowerCase();
  const filtered = servers.filter(s => {
    if (!filter) return true;
    const proto = protoMeta[s.protocol]?.pill || s.protocol || 'txwarp';
    return (s.name + ' ' + s.host + ':' + s.port + ' ' + proto).toLowerCase().includes(filter);
  });
  const shown = getSortedServers(filtered);
  const sm = sortModes[sortModeIdx] || sortModes[0];
  if ($('sort-cycle-label')) $('sort-cycle-label').textContent = sm.label;
  if ($('sort-cycle-btn')) $('sort-cycle-btn').classList.toggle('active', !!sm.key);

  const sig = JSON.stringify({
    active,
    selected,
    filter,
    sortModeIdx,
    on: connected(),
    going: connecting(),
    nodeId: status.node_id || '',
    servers: shown.map(s => [s.id, s.name, s.host, s.port, s.family, s.protocol || 'txwarp', s.dialer_proxy_id || '', s.dialer_proxy_name || '']),
    probes: shown.map(s => { const p = probes.get(s.id); return p ? [p.busy, p.ms, p.error] : null; }),
  });
  if (sig === lastTableSignature) return;
  lastTableSignature = sig;

  $('empty').hidden = servers.length > 0;
  const cards = shown.map(s => {
    const card = el('div', undefined, 'node-card');
    card.dataset.id = s.id;
    card.setAttribute('role', 'option');
    const isConnectedNode = connected() && status.node_id === s.id;
    if (s.id === selected) {
      card.classList.add('sel');
      card.setAttribute('aria-selected', 'true');
    } else {
      card.setAttribute('aria-selected', 'false');
    }
    if (isConnectedNode) card.classList.add('active');

    const main = el('div', undefined, 'node-card-main');
    const top = el('div', undefined, 'node-card-top');
    top.append(el('span', undefined, 'node-status-dot'), el('span', s.name, 'node-title'));

    const sub = el('div', undefined, 'node-card-sub');
    const proto = protoMeta[s.protocol] ? s.protocol : 'txwarp';
    const meta = protoMeta[proto];
    const protoEl = el('span', meta.pill, 'proto-pill ' + proto);
    protoEl.title = meta.desc;
    const hostEl = el('span', s.host + ':' + s.port, 'host-cell mono');
    hostEl.title = s.host + ':' + s.port;
    sub.append(protoEl, hostEl);
    if (s.dialer_proxy_name) {
      const chainEl = el('button', '前置: ' + s.dialer_proxy_name + ' →', 'chain-badge');
      chainEl.type = 'button';
      chainEl.title = '点击修改链式代理：先经「' + s.dialer_proxy_name + '」转发至当前节点';
      chainEl.onclick = ev => { ev.stopPropagation(); openChainWizard(s.id); };
      sub.append(chainEl);
    }
    main.append(top, sub);

    const right = el('div', undefined, 'node-card-right');
    const p = probes.get(s.id);
    if (p?.busy) {
      right.append(el('span', '测速…', 'ms-badge ms-busy'));
    } else if (p?.error) {
      const b = el('span', p.error, 'ms-badge ms-bad');
      b.title = p.error;
      right.append(b);
    } else if (p?.ms !== undefined) {
      const cls = p.ms < 180 ? 'ms-good' : p.ms < 450 ? 'ms-warm' : 'ms-bad';
      right.append(el('span', p.ms + ' ms', 'ms-badge mono ' + cls));
    }

    const connBtn = isConnectedNode
      ? makeIconBtn('断开当前节点', 'conn-on', '<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>', () => $('connect-btn').click())
      : makeIconBtn('连接此节点', 'conn-go', '<polygon points="5 3 19 12 5 21 5 3"/>', () => command('connect', s.id));
    const moreBtn = makeIconBtn('更多操作', '', '<circle cx="12" cy="5" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="12" cy="19" r="1.6"/>', ev => {
      const rect = ev.currentTarget.getBoundingClientRect();
      openMenu(s.id, rect.right, rect.bottom + 4);
    });
    right.append(connBtn, moreBtn);

    card.append(main, right);
    return card;
  });
  $('rows').replaceChildren(...cards);
}

function render() {
  const pref = status.preferences || {};
  const active = pref.selected_id || '';
  const on = connected();
  const going = connecting();
  const tunEnabled = pref.tun_enabled === true || status.tun_enabled === true;
  const tunActive = status.tun_active === true;
  const mode = pref.proxy_mode === 'global' ? 'global' : 'bypass_cn';
  const tun = status.tun || {};

  $('brand-version').textContent = status.version || 'v0.9.7';
  $('nav-node-count').textContent = String(servers.length);
  $('nav-node-count').hidden = servers.length === 0;
  $('header-node-count').textContent = servers.length + ' 个';

  renderNodeCards(active);

  // State & Hero Card
  const state = status.connection_state || 'disconnected';
  const stateLabel = going
    ? (stages[status.connection_stage] || '正在连接…')
    : state === 'degraded' ? '连接异常'
    : on ? '已安全连接' : '未连接';

  const heroCard = $('hero-card');
  if (heroCard) heroCard.dataset.state = state;
  $('state-dot').className = 'dot ' + state;
  $('state-text').textContent = stateLabel;

  const hdrPill = $('hdr-status-pill');
  if (hdrPill) {
    hdrPill.className = 'mini-status-pill ' + state;
    $('hdr-dot').className = 'dot ' + state;
    $('hdr-state-text').textContent = on ? '已连接' : going ? '连接中' : state === 'degraded' ? '异常' : '未连接';
  }

  // Active node card on Home
  const currentNode = servers.find(s => s.id === (on || going ? status.node_id : (selected || active)));
  const activeChain = Array.isArray(status.chain_names) && status.chain_names.length > 1 ? status.chain_names : null;
  const chainLabel = (on || going) && activeChain
    ? activeChain.join(' → ')
    : currentNode
    ? (currentNode.dialer_proxy_name ? (currentNode.dialer_proxy_name + ' → ' + currentNode.name) : currentNode.name)
    : '尚未添加服务器节点';
  $('active-node-name').textContent = chainLabel;
  $('active-node-name').title = currentNode ? (chainLabel + ' (' + currentNode.host + ':' + currentNode.port + ')') : '';

  const nodeMetaEl = $('active-node-meta');
  if (nodeMetaEl) {
    if (currentNode) {
      const pMeta = protoMeta[currentNode.protocol] || protoMeta.txwarp;
      nodeMetaEl.textContent = pMeta.pill + ' · ' + currentNode.host + ':' + currentNode.port;
    } else {
      nodeMetaEl.textContent = '点击此处导入链接或切换节点';
    }
  }
  const nodeMsEl = $('active-node-ms');
  if (nodeMsEl) {
    const p = currentNode ? probes.get(currentNode.id) : null;
    if (p?.ms !== undefined) {
      nodeMsEl.hidden = false;
      nodeMsEl.textContent = p.ms + ' ms';
      nodeMsEl.className = 'ms-badge mono ' + (p.ms < 180 ? 'ms-good' : p.ms < 450 ? 'ms-warm' : 'ms-bad');
    } else if (p?.error) {
      nodeMsEl.hidden = false;
      nodeMsEl.textContent = '超时';
      nodeMsEl.className = 'ms-badge ms-bad';
    } else {
      nodeMsEl.hidden = true;
    }
  }

  const hasAnyChain = servers.some(s => !!s.dialer_proxy_id);
  const chainedFlag = (on || going) ? !!activeChain : !!currentNode?.dialer_proxy_id;
  for (const wBtn of [$('open-chain-wizard'), $('home-chain-btn')]) {
    if (wBtn) {
      wBtn.classList.toggle('chain-active', chainedFlag || hasAnyChain);
      wBtn.disabled = busy;
    }
  }

  const quickRow = $('chain-quick-row');
  if (quickRow) {
    const curId = currentNode?.id || '';
    const curDialer = currentNode?.dialer_proxy_id || '';
    const qSig = JSON.stringify([chainedFlag, curId, curDialer, servers.length, busy, going]);
    if (qSig !== lastChainQuickSig) {
      lastChainQuickSig = qSig;
      const qActions = $('chain-quick-actions');
      qActions.replaceChildren();
      if (chainedFlag) {
        quickRow.hidden = false;
        quickRow.classList.add('on');
        $('chain-quick-text').textContent = '链式代理已开启';
        const modBtn = el('button', '修改', 'chain-mini-btn');
        modBtn.type = 'button';
        modBtn.disabled = busy;
        modBtn.onclick = () => openChainWizard(curId);
        const offBtn = el('button', '关闭', 'chain-mini-btn danger');
        offBtn.type = 'button';
        offBtn.disabled = busy || going;
        const targetId = curId || status.node_id || '';
        offBtn.onclick = () => {
          if (targetId) task('关闭链式代理', () => applyChain(targetId, '', false));
        };
        qActions.append(modBtn, offBtn);
      } else {
        quickRow.hidden = true;
        quickRow.classList.remove('on');
      }
    }
  }

  // Hero Power Orb Button
  const connBtn = $('connect-btn');
  if (on) {
    $('connect-label').textContent = orbHovered ? '点击断开' : '已连接';
    connBtn.title = '点击断开连接';
  } else if (going) {
    $('connect-label').textContent = '连接中…';
    connBtn.title = '正在建立连接';
  } else if (!servers.length) {
    $('connect-label').textContent = '添加节点';
    connBtn.title = '尚未添加节点，点击导入分享链接';
  } else {
    $('connect-label').textContent = '开始连接';
    connBtn.title = '点击连接 ' + (currentNode?.name || '所选节点');
  }
  connBtn.classList.toggle('on', on);
  connBtn.classList.toggle('connecting', going);
  connBtn.disabled = busy || going;
  $('cancel-btn').hidden = !going;

  $('probe-all').disabled = busy || probeAllBusy || !servers.length;
  for (const fBtn of [$('connect-fastest'), $('home-fast-btn')]) {
    if (fBtn) fBtn.disabled = busy || probeAllBusy || going || !servers.length;
  }
  const failedNodes = getFailedProbedServers();
  const rmFailBtn = $('remove-failed');
  if (rmFailBtn) {
    rmFailBtn.hidden = failedNodes.length === 0;
    rmFailBtn.disabled = busy || probeAllBusy || going;
    if ($('remove-failed-label')) {
      $('remove-failed-label').textContent = '清理失效 (' + failedNodes.length + ')';
    }
  }

  // Transport chip
  const chip = $('transport-chip');
  const protoKey = on
    ? (protoMeta[status.transport] ? status.transport : 'txwarp')
    : (currentNode && protoMeta[currentNode.protocol] ? currentNode.protocol : 'txwarp');
  const tMeta = protoMeta[protoKey];
  chip.textContent = chainedFlag ? ('链式·' + tMeta.chip) : tMeta.chip;
  chip.className = 'transport-chip ' + protoKey;
  chip.title = (chainedFlag ? '链式路径：' + chainLabel + ' · ' : '传输协议：') + tMeta.desc;

  // Routing mode segmented control
  for (const btn of document.querySelectorAll('.seg-btn')) {
    const isSel = btn.dataset.mode === mode;
    btn.classList.toggle('active', isSel);
    btn.setAttribute('aria-checked', String(isSel));
    btn.disabled = busy || going;
  }
  $('mode-live-hint').textContent = on ? '已实时生效' : '支持实时切换';

  const mac = isMac();
  const tunRow = $('tun-row');
  if (tunRow) tunRow.hidden = mac;
  const procCard = $('card-direct-processes');
  if (procCard) procCard.hidden = mac;
  const hideBtn = $('btn-hide-tray');
  if (hideBtn) hideBtn.title = mac ? '隐藏窗口并在后台运行' : '最小化至系统托盘（保持后台运行）';
  const closeTrayBtn = $('close-tray-btn');
  if (closeTrayBtn) closeTrayBtn.textContent = mac ? '隐藏到后台' : '最小化至托盘';
  const pasteBtn = $('import-clipboard');
  if (pasteBtn) {
    const keyHint = mac ? '⌘+V' : 'Ctrl+V';
    pasteBtn.title = '从剪贴板导入分享链接 (' + keyHint + ')';
  }
  const emptyHint = $('empty-paste-hint');
  if (emptyHint) {
    const kbd = mac ? '<kbd>⌘</kbd>+<kbd>V</kbd>' : '<kbd>Ctrl</kbd>+<kbd>V</kbd>';
    emptyHint.innerHTML = '复制 <code>txwarp://</code>、<code>vless://</code>、<code>hysteria2://</code>、<code>tuic://</code>、<code>anytls://</code>、<code>socks5://</code> 或 <code>http(s)://</code> 链接，按 ' + kbd + ' 或点击下方按钮即可导入。';
  }

  // Independent TUN toggle
  const tunToggle = $('tun-toggle');
  tunToggle.checked = !mac && (tunActive || tunEnabled);
  tunToggle.disabled = mac || busy || going;
  const tunSub = $('tun-sub');
  if (tunActive) {
    const udpSuffix = status.udp_supported === true ? ' · TCP/UDP' : ' · TCP';
    tunSub.textContent = (mode === 'global' ? '已启用 · 全局代理' : '已启用 · 绕过大陆') + udpSuffix;
    tunSub.className = 'tun-sub ok';
  } else if (tunEnabled && tun.supported && !tun.elevated) {
    tunSub.textContent = '需管理员权限（点开关可一键重启）';
    tunSub.className = 'tun-sub warn';
  } else if (tunEnabled && tun.supported && !tun.assets_ready) {
    tunSub.textContent = '缺少 TUN 运行组件';
    tunSub.className = 'tun-sub warn';
  } else if (on) {
    tunSub.textContent = tun.supported && !tun.elevated
      ? '点此可一键管理员重启开启'
      : '点此无缝切换至 TUN 网卡';
    tunSub.className = 'tun-sub';
  } else {
    tunSub.textContent = tunEnabled
      ? (mode === 'global' ? '下次连接生效（全局代理）' : '下次连接生效（绕过大陆）')
      : '接管系统全部应用（TCP / 原生 UDP）';
    tunSub.className = 'tun-sub';
  }

  // Telemetry
  $('speed-up').textContent = bytes(on ? status.upload_rate : 0) + '/s';
  $('speed-down').textContent = bytes(on ? status.download_rate : 0) + '/s';
  $('metric-active').textContent = String(on ? (status.active || 0) : 0);
  $('metric-traffic').textContent = '↑ ' + bytes(on ? status.upload : 0) + ' · ↓ ' + bytes(on ? status.download : 0);
  if (status.socks && status.http) {
    $('metric-ports').textContent = 'SOCKS ' + status.socks.split(':').pop() + ' · HTTP ' + status.http.split(':').pop();
  }

  const taken = status.system_proxy_taken === true;
  const tunProxyConflict = status.tun_proxy_conflict || '';
  const proxyOn = status.system_proxy === true && !taken;
  const captureEl = $('metric-capture');
  if (taken && tunActive) {
    captureEl.textContent = 'TUN 运行中（检测到外部系统代理）';
    captureEl.className = 'hero-capture warn';
  } else if (taken) {
    captureEl.textContent = '系统代理被其他程序占用';
    captureEl.className = 'hero-capture warn';
  } else if (tunActive) {
    captureEl.textContent = 'TUN 虚拟网卡 · ' + modeNames[mode];
    captureEl.className = 'hero-capture ok';
  } else if (proxyOn) {
    captureEl.textContent = sysProxyLabel() + ' · ' + modeNames[mode];
    captureEl.className = 'hero-capture ok';
  } else if (going) {
    captureEl.textContent = '正在握手验证节点…';
    captureEl.className = 'hero-capture warn';
  } else {
    captureEl.textContent = servers.length
      ? ('待机 · ' + (tunEnabled ? 'TUN + ' : '') + modeNames[mode])
      : '请先导入服务器节点分享链接';
    captureEl.className = 'hero-capture';
  }

  // Banner
  const warningParts = [];
  if (status.startup_warning) warningParts.push(status.startup_warning);
  if (status.proxy_recovery_error) warningParts.push(status.proxy_recovery_error);
  const extTun = status.external_tun_conflict || '';
  if (extTun && tunActive) {
    warningParts.push('检测到其他虚拟网卡（' + extTun + '）运行中，可能与 txlite TUN 冲突。');
  } else if (extTun) {
    warningParts.push('检测到其他虚拟网卡（' + extTun + '），已自动绕过该网卡；建议关闭其他代理软件 TUN。');
  }
  if (taken && tunActive) {
    warningParts.push('检测到 ' + sysProxyLabel() + '被占用' + (tunProxyConflict ? '（' + tunProxyConflict + '）' : '') + '，部分应用可能绕过 TUN。');
  } else if (taken) {
    warningParts.push(sysProxyLabel() + '已被其他软件接管。');
  }
  const warning = warningParts.join(' ');
  $('banner-text').textContent = warning;
  $('banner').hidden = !warning;
  $('banner-recover').hidden = !status.proxy_recovery_error && (!taken || tunActive);

  hydrateSettings(false);
  renderCheckView();
}

const checkCatLabels = { ip: 'IP 查询', cn: '国内', global: '海外', custom: '自定义' };

function renderCheckView() {
  const btn = $('btn-check-sites');
  if (!btn) return;
  btn.disabled = checkBusy;
  $('btn-check-label').textContent = checkBusy ? '检测中…' : '开始全面检测';
  $('btn-check-custom').disabled = checkBusy;
  $('empty-check-start').disabled = checkBusy;
  $('check-progress').hidden = !checkBusy;

  const r = checkReport;
  const directEl = $('chk-direct-ip');
  const proxyEl = $('chk-proxy-ip');
  const ipv6El = $('chk-ipv6-guard');
  const sumEl = $('chk-summary');

  if (r) {
    const exit = r.exit || {};
    if (exit.direct_ip) {
      directEl.textContent = exit.direct_ip;
      directEl.className = 'metric-value mono selectable ok';
    } else {
      directEl.textContent = exit.direct_error || '获取失败';
      directEl.className = 'metric-value warn';
    }
    if (!r.connected) {
      proxyEl.textContent = '未连接节点';
      proxyEl.className = 'metric-value';
      ipv6El.textContent = '连接后检测';
      ipv6El.className = 'metric-value';
    } else {
      if (exit.proxy_ip) {
        proxyEl.textContent = exit.proxy_ip;
        proxyEl.className = 'metric-value mono selectable ok';
      } else {
        proxyEl.textContent = exit.proxy_error || '获取失败';
        proxyEl.className = 'metric-value warn';
      }
      if (exit.proxy_ipv6_blocked) {
        ipv6El.textContent = '仅 IPv4（已阻断 IPv6）';
        ipv6El.className = 'metric-value ok';
      } else {
        ipv6El.textContent = exit.proxy_ipv6 ? ('检测到 IPv6') : '未阻断 IPv6';
        ipv6El.className = 'metric-value warn';
      }
    }
  }

  const allItems = [...customCheckItems, ...(r?.items || [])];
  if (allItems.length > 0) {
    const directCnt = allItems.filter(i => i.route === 'direct').length;
    const proxyCnt = allItems.filter(i => i.route === 'proxy').length;
    const modeTxt = modeNames[(r?.proxy_mode || status.preferences?.proxy_mode) === 'global' ? 'global' : 'bypass_cn'];
    sumEl.textContent = modeTxt + ' · 直' + directCnt + '/代' + proxyCnt;
    sumEl.className = 'metric-value ok';
  }

  const shown = allItems.filter(i => checkCat === 'all' || i.category === checkCat || i.category === 'custom');
  $('check-empty').hidden = allItems.length > 0;
  const cards = shown.map(item => {
    const card = el('div', undefined, 'check-card');

    const top = el('div', undefined, 'check-card-top');
    const nameWrap = el('span', undefined, 'site-name-wrap');
    nameWrap.append(
      el('span', item.name, 'site-name-text'),
      el('span', checkCatLabels[item.category] || item.category, 'cat-tag'),
    );
    let badge;
    if (item.preview) {
      badge = el('span', '规则预览', 'ms-badge ms-busy');
    } else if (item.ok) {
      const cls = item.latency_ms < 250 ? 'ms-good' : item.latency_ms < 700 ? 'ms-warm' : 'ms-bad';
      badge = el('span', item.latency_ms + ' ms', 'ms-badge mono ' + cls);
      badge.title = 'HTTP ' + item.status + ' · ' + item.latency_ms + ' ms';
    } else {
      badge = el('span', item.error || '失败', 'ms-badge ms-bad');
      badge.title = item.error || '访问失败';
    }
    top.append(nameWrap, badge);

    const mid = el('div', undefined, 'check-card-mid');
    const rwrap = el('span', undefined, 'route-cell');
    rwrap.append(
      el('span', item.route === 'direct' ? '直连' : '代理', 'route-pill ' + (item.route === 'direct' ? 'direct' : 'proxy')),
      el('span', item.rule || '', 'route-rule'),
    );
    mid.append(el('span', item.domain, 'check-domain mono'), rwrap);
    card.append(top, mid);

    if (item.exit_ip) {
      const ipWrap = el('div', undefined, 'ip-cell');
      ipWrap.append(el('span', '出口 ' + item.exit_ip, 'mono'));
      let tagText = '';
      let tagCls = '';
      if (item.verified_ip && item.route === 'proxy' && item.exit_kind === 'direct') {
        tagText = '分流异常';
        tagCls = 'warn';
      } else if (item.exit_kind === 'proxy') {
        tagText = item.verified_ip ? '实测代理' : '代理出口';
        tagCls = 'node';
      } else if (item.exit_kind === 'direct') {
        tagText = item.verified_ip ? '实测本地' : '本地出口';
        tagCls = 'local';
      } else if (item.verified_ip) {
        tagText = '实测返回';
        tagCls = 'node';
      }
      if (tagText) ipWrap.append(el('span', tagText, 'ip-tag ' + tagCls));
      card.append(ipWrap);
    }
    return card;
  });
  $('check-rows').replaceChildren(...cards);
}

async function runSiteCheck() {
  if (checkBusy) return;
  checkBusy = true;
  renderCheckView();
  log('正在执行分流规则与出口 IP 检测…');
  try {
    checkReport = await bridge().CheckSites();
    const ex = checkReport.exit || {};
    const parts = [];
    if (ex.direct_ip) parts.push('本地直连 IPv4：' + ex.direct_ip);
    if (checkReport.connected && ex.proxy_ip) parts.push('代理出口 IPv4：' + ex.proxy_ip);
    if (checkReport.connected) parts.push(ex.proxy_ipv6_blocked ? 'IPv6 出站已阻断' : '服务端未阻断 IPv6');
    log('分流检测已完成' + (parts.length ? '（' + parts.join('，') + '）' : ''), 'ok');
    toast('分流与出口检测已完成', 'ok');
  } catch (e) {
    const t = errText(e);
    log('分流检测失败：' + t, 'err');
    toast('分流检测失败：' + t, 'err');
  } finally {
    checkBusy = false;
    renderCheckView();
  }
}

async function runCustomDomainCheck(raw) {
  const val = raw.trim();
  if (!val || checkBusy) return;
  checkBusy = true;
  renderCheckView();
  try {
    const item = await bridge().CheckDomain(val);
    customCheckItems = [item, ...customCheckItems.filter(x => x.domain !== item.domain)].slice(0, 12);
    $('check-custom-input').value = '';
    const msg = item.domain + ' → ' + (item.route === 'direct' ? '直连' : '代理') + '（' + item.rule + (item.exit_ip ? '，出口 ' + item.exit_ip : '') + '）';
    log('自定义域名检测：' + msg, 'ok');
    toast(msg, 'ok');
  } catch (e) {
    const t = errText(e);
    log('域名检测失败：' + t, 'err');
    toast(t, 'err');
  } finally {
    checkBusy = false;
    renderCheckView();
  }
}

function renderDirectPresets(disabled) {
  const host = $('direct-presets-list');
  if (!host) return;
  const available = Array.isArray(status.available_direct_presets) ? status.available_direct_presets : [];
  const enabled = new Set(Array.isArray(status.direct_presets) ? status.direct_presets : []);
  const sig = JSON.stringify({ disabled, enabled: [...enabled], ids: available.map(p => p.id) });
  if (sig === lastPresetsSignature) return;
  lastPresetsSignature = sig;

  const openIds = new Set([...host.querySelectorAll('details[open]')].map(d => d.dataset.presetId));
  const nodes = available.map(p => {
    const isOn = enabled.has(p.id);
    const box = el('div', undefined, 'preset-rule-item');
    const top = el('div', undefined, 'preset-rule-top');
    const info = el('div', undefined, 'preset-rule-info');
    const titleRow = el('div', undefined, 'preset-rule-title-row');
    titleRow.append(
      el('span', p.name, 'preset-rule-name'),
      el('span', (p.domains?.length || 0) + ' 个域名', 'preset-rule-count'),
    );
    info.append(titleRow, el('span', p.description || '', 'preset-rule-desc'));

    const sw = el('label', undefined, 'switch');
    sw.title = (isOn ? '停用' : '启用') + '「' + p.name + '」';
    const cb = el('input');
    cb.type = 'checkbox';
    cb.checked = isOn;
    cb.disabled = disabled;
    cb.setAttribute('aria-label', p.name);
    cb.onchange = () => {
      const next = new Set(Array.isArray(status.direct_presets) ? status.direct_presets : []);
      if (cb.checked) next.add(p.id);
      else next.delete(p.id);
      task((cb.checked ? '启用' : '停用') + p.name, async () => {
        await bridge().SaveDirectPresets([...next]);
        const msg = (cb.checked ? '已启用「' : '已停用「') + p.name + '」' + (connected() ? '（已即时生效）' : '');
        log(msg, 'ok');
        toast(msg, 'ok');
      });
    };
    const track = el('span', undefined, 'switch-track');
    track.append(el('span', undefined, 'switch-thumb'));
    sw.append(cb, track);
    top.append(info, sw);

    const det = el('details', undefined, 'preset-rule-details');
    det.dataset.presetId = p.id;
    if (openIds.has(p.id)) det.open = true;
    det.append(
      el('summary', '查看包含的域名规则'),
      el('div', (p.domains || []).join('  ·  '), 'preset-rule-domains selectable'),
    );
    box.append(top, det);
    return box;
  });
  host.replaceChildren(...nodes);
}

function parseProcessRulesText(text) {
  const seen = new Set();
  const out = [];
  for (const raw of String(text || '').split(/[\n\r,;，、；]+/)) {
    let s = raw.trim();
    if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) {
      s = s.slice(1, -1).trim();
    }
    if (!s) continue;
    const key = s.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(s);
  }
  return out;
}

function renderProcessChips(disabled = false) {
  const host = $('direct-process-chips');
  const ta = $('set-processes');
  if (!host || !ta) return;
  const rules = parseProcessRulesText(ta.value);
  const sig = JSON.stringify({ disabled, rules });
  if (sig === lastProcessesSignature) return;
  lastProcessesSignature = sig;
  const nodes = rules.map(rule => {
    const chip = el('span', undefined, 'proc-chip');
    chip.title = rule;
    chip.append(el('span', rule, 'proc-chip-text'));
    const x = el('button', '✕', 'proc-chip-x');
    x.type = 'button';
    x.disabled = disabled;
    x.setAttribute('aria-label', '移除直连进程 ' + rule);
    x.onclick = () => {
      const nextText = parseProcessRulesText(ta.value)
        .filter(v => v.toLowerCase() !== rule.toLowerCase())
        .join('\n');
      ta.value = nextText;
      lastProcessesSignature = '';
      renderProcessChips(disabled);
      saveDirectProcessesText(nextText, '移除进程直连规则', { allowEmpty: true });
    };
    chip.append(x);
    return chip;
  });
  host.replaceChildren(...nodes);
}

async function saveDirectProcessesText(rawText, label = '保存进程直连规则', { allowEmpty = false } = {}) {
  const textToSave = String(rawText ?? '');
  const prevList = Array.isArray(status.direct_processes)
    ? status.direct_processes
    : (status.preferences?.direct_processes || []);
  const hadRules = prevList.length > 0;
  if (!allowEmpty && textToSave.trim() === '' && !hadRules) {
    toast('请先添加或输入要直连的进程', 'warn');
    return false;
  }
  let okSaved = false;
  await task(label, async () => {
    const saved = (await bridge().SaveDirectProcesses(textToSave)) || [];
    status.direct_processes = saved;
    if (status.preferences) status.preferences.direct_processes = saved;
    if ($('set-processes')) $('set-processes').value = saved.join('\n');
    processesDirty = false;
    lastProcessesSignature = '';
    renderProcessChips(false);
    const msg = saved.length
      ? ('进程直连规则已保存（共 ' + saved.length + ' 条）' + (connected() ? '并立即生效' : ''))
      : ('已清空进程直连规则' + (connected() ? '并立即生效' : ''));
    log(msg, 'ok');
    toast(msg, 'ok');
    okSaved = true;
  });
  return okSaved;
}

async function appendProcessRule(rule) {
  const ta = $('set-processes');
  if (!ta) return false;
  const clean = parseProcessRulesText(rule)[0];
  if (!clean) return false;
  const existing = parseProcessRulesText(ta.value);
  if (existing.some(v => v.toLowerCase() === clean.toLowerCase())) {
    toast('列表中已存在「' + clean + '」');
    return false;
  }
  existing.push(clean);
  const nextText = existing.join('\n');
  ta.value = nextText;
  lastProcessesSignature = '';
  renderProcessChips(busy || connecting());
  return saveDirectProcessesText(nextText, '保存进程直连规则');
}

async function openProcessPicker() {
  let list = [];
  try {
    list = (await bridge().ListRunningProcesses()) || [];
  } catch (e) {
    toast('获取进程列表失败：' + errText(e), 'err');
    return;
  }
  const searchWrap = el('div', undefined, 'field');
  const lbl = el('label', '搜索正在运行的程序');
  lbl.htmlFor = 'proc-picker-filter';
  const input = el('input');
  input.type = 'search';
  input.id = 'proc-picker-filter';
  input.name = 'proc_filter';
  input.placeholder = '输入程序名或路径筛选…';
  searchWrap.append(lbl, input);

  const listEl = el('div', undefined, 'proc-picker-list');
  const help = el('p', '点击「添加」默认按程序名匹配并立即生效，同时放行其全部子进程。', 'note');

  let pickerSaving = false;
  const renderList = () => {
    const q = input.value.trim().toLowerCase();
    const curSet = new Set(parseProcessRulesText($('set-processes')?.value).map(v => v.toLowerCase()));
    const matched = list.filter(item => !q || (item.name + ' ' + (item.path || '')).toLowerCase().includes(q));
    if (!matched.length) {
      listEl.replaceChildren(el('div', '没有匹配到运行中的程序', 'proc-picker-empty'));
      return;
    }
    const items = matched.map(item => {
      const row = el('div', undefined, 'proc-picker-item');
      const meta = el('div', undefined, 'proc-picker-meta');
      meta.append(
        el('span', item.name, 'proc-picker-name'),
        el('span', item.path || ('PID ' + item.pid), 'proc-picker-path mono'),
      );
      meta.title = item.path || item.name;
      const targetRule = item.name || item.path;
      const added = targetRule && curSet.has(targetRule.toLowerCase());
      const addBtn = el('button', added ? '已添加' : '添加', 'btn btn-sm' + (added ? '' : ' btn-accent'));
      addBtn.type = 'button';
      addBtn.disabled = !!added || pickerSaving;
      addBtn.onclick = async () => {
        if (pickerSaving) return;
        pickerSaving = true;
        renderList();
        try {
          await appendProcessRule(targetRule);
        } finally {
          pickerSaving = false;
          renderList();
        }
      };
      row.append(meta, addBtn);
      return row;
    });
    listEl.replaceChildren(...items);
  };

  input.oninput = renderList;
  renderList();
  dialog('选择运行中的程序', [searchWrap, listEl, help], null);
}

function hydrateSettings(force) {
  const pref = status.preferences || {};
  const rules = status.routing_rules || {};
  const tun = status.tun || {};
  const on = connected();
  const going = connecting();

  const domainsStr = (pref.direct_domains || []).join('\n');
  const procsStr = (Array.isArray(status.direct_processes) ? status.direct_processes : (pref.direct_processes || [])).join('\n');

  if (!settingsHydrated || (force && !domainsDirty)) {
    $('set-domains').value = domainsStr;
    lastSavedDomains = domainsStr;
    domainsDirty = false;
  }
  if (!settingsHydrated || (force && !processesDirty)) {
    if ($('set-processes')) $('set-processes').value = procsStr;
    lastProcessesSignature = '';
    processesDirty = false;
  }
  if (!settingsHydrated || (force && !dnsDirty)) {
    $('set-dns-override').checked = status.dns_override !== false;
    $('set-domestic-dns').value = (status.domestic_dns || []).join('\n');
    $('set-remote-dns').value = (status.remote_dns || []).join('\n');
    dnsDirty = false;
  }
  settingsHydrated = true;

  renderDirectPresets(busy || going);
  renderProcessChips(busy || going);
  $('set-domains').disabled = busy || going;
  $('save-exceptions').disabled = busy || going;
  if ($('set-processes')) $('set-processes').disabled = busy || going;
  if ($('save-processes')) $('save-processes').disabled = busy || going;
  if ($('btn-pick-process')) $('btn-pick-process').disabled = busy || going;
  if ($('btn-browse-exe')) $('btn-browse-exe').disabled = busy || going;
  $('set-dns-override').disabled = busy || going;
  $('set-domestic-dns').disabled = busy || going || !$('set-dns-override').checked;
  $('set-remote-dns').disabled = busy || going;
  $('save-dns').disabled = busy || going;
  $('btn-update-rules').disabled = busy;
  $('btn-recover-proxy').disabled = busy || on || going;

  $('rule-info-text').textContent =
    Number(rules.domains || 0).toLocaleString() + ' 条域名 · ' +
    Number(rules.ip_prefixes || 0).toLocaleString() + ' 段 IP · ' +
    (rules.source === 'updated'
      ? '更新于 ' + new Date(rules.updated_at * 1000).toLocaleDateString('zh-CN')
      : '随版本内置');

  const mac = isMac();
  const autoStartRow = $('row-auto-start');
  if (autoStartRow) autoStartRow.hidden = mac || status.auto_start_supported === false;
  if ($('set-auto-start')) {
    $('set-auto-start').checked = status.auto_start === true;
    $('set-auto-start').disabled = busy || going;
  }
  if ($('set-auto-connect')) {
    $('set-auto-connect').checked = status.auto_connect === true;
    $('set-auto-connect').disabled = busy || going;
  }
  if ($('set-start-minimized')) {
    $('set-start-minimized').checked = status.start_minimized === true;
    $('set-start-minimized').disabled = busy || going;
  }

  $('info-ports').textContent = status.socks ? ('SOCKS ' + status.socks.split(':').pop() + ' / HTTP ' + status.http.split(':').pop()) : '—';
  if ($('info-tun-label')) $('info-tun-label').hidden = mac;
  if ($('info-tun-cell')) $('info-tun-cell').hidden = mac;
  if ($('btn-recover-proxy')) $('btn-recover-proxy').textContent = mac ? '恢复系统代理' : '恢复系统代理 / TUN';
  const traySettingBtn = document.querySelector('.close-action-btn[data-close-action="tray"]');
  if (traySettingBtn) traySettingBtn.textContent = mac ? '隐藏后台' : '进托盘';
  $('info-tun').textContent = !tun.supported
    ? '不支持'
    : !tun.assets_ready
    ? (tun.error || '缺少组件')
    : tun.elevated ? '已具备管理员权限' : '普通权限（开 TUN 需提权）';
  const relaunchBtn = $('btn-relaunch-admin');
  if (relaunchBtn) {
    relaunchBtn.hidden = mac || !tun.supported || !!tun.elevated;
    relaunchBtn.disabled = busy || going;
  }
  $('info-datadir').textContent = status.data_directory || '—';
  $('info-version').textContent = status.version || '—';
  updateThemeButtons();
  updateCloseActionButtons();
}

function updateCloseActionButtons() {
  const cur = status.close_action || 'ask';
  for (const btn of document.querySelectorAll('.close-action-btn')) {
    const on = btn.dataset.closeAction === cur;
    btn.classList.toggle('active', on);
    btn.setAttribute('aria-checked', String(on));
  }
}

const darkMql = window.matchMedia('(prefers-color-scheme: dark)');

function getStoredTheme() {
  try {
    const v = localStorage.getItem('txlite.theme');
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system';
  }
}

function updateThemeButtons() {
  const current = getStoredTheme();
  $('theme-system-btn').textContent = '跟随系统';
  for (const btn of document.querySelectorAll('.theme-btn')) {
    const on = btn.dataset.themeChoice === current;
    btn.classList.toggle('active', on);
    btn.setAttribute('aria-checked', String(on));
  }
}

function applyTheme(choice) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (choice === 'light' || choice === 'dark') {
    if (meta) meta.content = choice;
    try { localStorage.setItem('txlite.theme', choice); } catch {}
  } else {
    if (meta) meta.content = 'light dark';
    try { localStorage.removeItem('txlite.theme'); } catch {}
    choice = 'system';
  }
  updateThemeButtons();
  try { bridge().SetTheme(choice).catch(() => {}); } catch {}
}

darkMql.addEventListener('change', updateThemeButtons);
window.addEventListener('storage', e => {
  if (e.key === 'txlite.theme') applyTheme(getStoredTheme());
});

// Actions
async function connectTo(id) {
  if (connected() || connecting()) {
    if (connected() && status.node_id === id) return;
    await bridge().Disconnect();
  }
  await bridge().SavePreferences(id);
  const name = servers.find(s => s.id === id)?.name || '';
  const pref = status.preferences || {};
  const modeLabel = modeNames[pref.proxy_mode === 'global' ? 'global' : 'bypass_cn'];
  const tunEnabled = pref.tun_enabled === true || status.tun_enabled === true;
  log('正在连接 ' + name + ' …');
  const watch = setInterval(refresh, 350);
  try {
    await bridge().Connect(id);
    const tunHint = tunEnabled
      ? (pref.proxy_mode === 'global' ? 'TUN · 全局代理' : 'TUN · 绕过大陆')
      : (modeLabel + ' · 已启用系统代理');
    log('已连接 ' + name + '（' + tunHint + '）', 'ok');
    toast('已连接 ' + name, 'ok');
  } finally {
    clearInterval(watch);
  }
}

async function probe(id) {
  probes.set(id, { busy: true });
  render();
  try {
    const ms = await bridge().Probe(id);
    probes.set(id, { ms });
  } catch (e) {
    probes.set(id, { error: errText(e) });
  }
  render();
}

async function importText(text) {
  const r = text === undefined ? await bridge().ImportClipboard() : await bridge().Import(text);
  const msg = '导入完成：新增 ' + r.added + ' 个' + (r.updated ? '，更新 ' + r.updated + ' 个' : '');
  log(msg, 'ok');
  toast(msg, 'ok');
  await refresh(true);
  if (!selected && servers.length) selected = servers[servers.length - 1].id;
}

// Dialogs
const dlg = $('dialog');
const closeDlg = $('close-dialog');
dlg.addEventListener('close', () => { dlg.returnValue = ''; });
if (!('closedBy' in HTMLDialogElement.prototype)) {
  const outside = (e, d) => {
    const r = d.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  for (const d of document.querySelectorAll('dialog[closedby="any"]')) {
    let pressedOutside = false;
    d.addEventListener('pointerdown', e => { pressedOutside = outside(e, d); });
    d.addEventListener('pointerup', e => { if (pressedOutside && outside(e, d)) d.close(); });
  }
}

function openCloseConfirmDialog() {
  if (!closeDlg || closeDlg.open) return;
  if (dlg.open) dlg.close('cancel');
  $('close-remember').checked = false;
  closeDlg.returnValue = '';
  closeDlg.showModal();
}

closeDlg.addEventListener('close', async () => {
  const choice = closeDlg.returnValue;
  closeDlg.returnValue = '';
  if (choice !== 'tray' && choice !== 'quit') return;
  const remember = $('close-remember').checked;
  if (remember) {
    try {
      await bridge().SaveCloseAction(choice);
      status.close_action = choice;
      updateCloseActionButtons();
    } catch {}
  }
  if (choice === 'tray') {
    windowHidden = true;
    try { await bridge().Minimize(); } catch { windowHidden = false; }
  } else if (choice === 'quit') {
    try { await bridge().Quit(); } catch {}
  }
});

if (window.runtime?.EventsOn) {
  window.runtime.EventsOn('txlite:confirm-close', openCloseConfirmDialog);
  window.runtime.EventsOn('txlite:window-hidden', () => { windowHidden = true; });
  window.runtime.EventsOn('txlite:window-shown', () => {
    windowHidden = false;
    refresh(true);
  });
}

function dialog(title, nodes, onOk, okText = '确定', destructive = false, extraBtns = []) {
  $('dialog-title').textContent = title;
  $('dialog-body').replaceChildren(...nodes);
  $('dialog-error').textContent = '';
  $('dialog-ok').textContent = okText;
  $('dialog-ok').hidden = !onOk;
  $('dialog-cancel').textContent = onOk ? '取消' : '关闭';

  const leftBox = $('dialog-actions-left');
  const rightBox = $('dialog-actions-right');
  leftBox?.replaceChildren();
  for (const old of rightBox?.querySelectorAll('.dialog-extra-btn') || []) old.remove();

  const extraNodes = [];
  const setModalBusy = on => {
    $('dialog-ok').disabled = on;
    for (const b of extraNodes) b.disabled = on;
  };
  for (const cfg of extraBtns || []) {
    const btn = el('button', cfg.text, 'btn btn-sm dialog-extra-btn' + (cfg.cls ? ' ' + cfg.cls : ''));
    btn.type = 'button';
    if (cfg.id) btn.id = cfg.id;
    if (cfg.hidden) btn.hidden = true;
    btn.onclick = async () => {
      $('dialog-error').textContent = '';
      setModalBusy(true);
      try {
        await cfg.onClick();
        dlg.close('ok');
      } catch (e) {
        $('dialog-error').textContent = errText(e);
      } finally {
        setModalBusy(false);
      }
    };
    extraNodes.push(btn);
    if (cfg.side === 'left' && leftBox) leftBox.append(btn);
    else if (rightBox) rightBox.insertBefore(btn, $('dialog-ok'));
  }

  $('dialog-form').onsubmit = async ev => {
    ev.preventDefault();
    if (!onOk) { dlg.close(); return; }
    setModalBusy(true);
    try {
      await onOk();
      dlg.close('ok');
    } catch (e) {
      $('dialog-error').textContent = errText(e);
    } finally {
      setModalBusy(false);
    }
  };
  dlg.showModal();
  if (destructive) $('dialog-cancel').focus();
  else dlg.querySelector('textarea, input, select')?.focus();
}
$('dialog-cancel').onclick = () => dlg.close('cancel');
$('dialog-x').onclick = () => dlg.close('cancel');

function field(label, input) {
  const l = el('label', label);
  l.append(input);
  return l;
}

function openMenu(id, x, y) {
  menuFor = id;
  selected = id;
  render();
  const m = $('menu');
  m.hidden = false;
  const left = Math.max(8, Math.min(x - m.offsetWidth, innerWidth - m.offsetWidth - 8));
  const top = Math.max(8, Math.min(y, innerHeight - m.offsetHeight - 8));
  m.style.left = (x + m.offsetWidth + 8 <= innerWidth ? x : left) + 'px';
  m.style.top = top + 'px';
}
function closeMenu() { $('menu').hidden = true; }

// Chain Proxy Wizard
function canBeChainLanding(s) {
  return !!s && s.protocol !== 'hysteria2' && s.protocol !== 'tuic';
}
function isProxyExitProto(s) {
  return !!s && (s.protocol === 'socks5' || s.protocol === 'http');
}
function protoLabelShort(proto) {
  return protoMeta[proto]?.pill || String(proto || '').toUpperCase();
}
function wouldChainCycle(landingId, frontId) {
  if (!landingId || !frontId) return false;
  const seen = new Set([landingId]);
  let cur = frontId;
  while (cur) {
    if (seen.has(cur)) return true;
    seen.add(cur);
    if (seen.size > 4) return true;
    cur = servers.find(v => v.id === cur)?.dialer_proxy_id || '';
  }
  return false;
}
function pickBestFront(excludeId) {
  return servers.find(v => v.id !== excludeId && !isProxyExitProto(v) && probes.get(v.id)?.ms !== undefined)
    || servers.find(v => v.id !== excludeId && !isProxyExitProto(v))
    || servers.find(v => v.id !== excludeId)
    || null;
}
function pickChainDefaults(hintId) {
  const hint = hintId ? servers.find(v => v.id === hintId) : null;
  if (hint) {
    if (!canBeChainLanding(hint)) {
      const landing = servers.find(v => v.id !== hint.id && canBeChainLanding(v) && isProxyExitProto(v) && !wouldChainCycle(v.id, hint.id))
        || servers.find(v => v.id !== hint.id && canBeChainLanding(v) && !wouldChainCycle(v.id, hint.id));
      return { frontId: hint.id, landingId: landing?.id || '' };
    }
    const existingFront = hint.dialer_proxy_id && servers.some(v => v.id === hint.dialer_proxy_id) ? hint.dialer_proxy_id : '';
    return { frontId: existingFront || pickBestFront(hint.id)?.id || '', landingId: hint.id };
  }
  const active = servers.find(v => v.id === (status.node_id || selected || status.preferences?.selected_id));
  if (active && active.dialer_proxy_id && canBeChainLanding(active)) {
    return { frontId: active.dialer_proxy_id, landingId: active.id };
  }
  const chained = servers.find(v => v.dialer_proxy_id && canBeChainLanding(v));
  if (chained) return { frontId: chained.dialer_proxy_id, landingId: chained.id };
  const exitNode = servers.find(v => isProxyExitProto(v) && canBeChainLanding(v));
  if (exitNode) return { frontId: pickBestFront(exitNode.id)?.id || '', landingId: exitNode.id };
  const front = servers[0];
  const landing = servers.find(v => v.id !== front?.id && canBeChainLanding(v));
  return { frontId: front?.id || '', landingId: landing?.id || '' };
}
function activeChainIncludes(nodeId) {
  if (!nodeId || !status.node_id) return false;
  const seen = new Set();
  let cur = status.node_id;
  while (cur && !seen.has(cur)) {
    if (cur === nodeId) return true;
    seen.add(cur);
    cur = servers.find(v => v.id === cur)?.dialer_proxy_id || '';
  }
  return false;
}

async function applyChain(landingId, frontId, connectNow) {
  const wasBusy = busy;
  if (!wasBusy) { busy = true; render(); }
  try {
    if (connecting()) {
      try { await bridge().CancelConnect(); } catch {}
      for (let i = 0; i < 30; i++) {
        await new Promise(r => setTimeout(r, 50));
        try { status = await bridge().Status(); if (!connecting()) break; } catch { break; }
      }
    }
    if (connected() && (connectNow || activeChainIncludes(landingId) || (frontId && activeChainIncludes(frontId)))) {
      await bridge().Disconnect();
    }
    await bridge().SetDialerProxy(landingId, frontId);
    probes.delete(landingId);
    await refresh(true);
    const landingObj = servers.find(v => v.id === landingId);
    const frontObj = servers.find(v => v.id === frontId);
    if (!frontId) {
      const msg = '已关闭「' + (landingObj?.name || '当前节点') + '」的链式代理';
      log(msg, 'ok');
      toast(msg, 'ok');
      return;
    }
    if (connectNow) {
      selected = landingId;
      await connectTo(landingId);
      log('链式已启用并连接：' + (frontObj?.name || '前置') + ' → ' + (landingObj?.name || '落地'), 'ok');
    } else {
      const msg = '链式已保存：' + (frontObj?.name || '前置') + ' → ' + (landingObj?.name || '落地');
      log(msg, 'ok');
      toast(msg, 'ok');
    }
  } finally {
    if (!wasBusy) busy = false;
    await refresh(true);
  }
}

function openChainWizard(hintId = '') {
  const landingPool = servers.filter(canBeChainLanding);
  if (servers.length < 2 || landingPool.length === 0) {
    const desc = servers.length < 2
      ? '链式代理需要至少 2 个节点：先经「① 前置节点」中转，再由「② 落地节点」访问网站。请先添加节点。'
      : '当前列表仅有 Hysteria 2 / TUIC 节点（仅可作前置代理），请再添加 1 个 SOCKS5、HTTP、TXWarp、REALITY 或 AnyTLS 节点作为落地出口。';
    return dialog('链式代理配置', [el('p', desc, 'note')], () => {
      setTimeout(openManualImport, 0);
    }, '去添加节点');
  }

  const defaults = pickChainDefaults(hintId);
  const flowCard = el('div', undefined, 'chain-flow-card');
  const track = el('div', undefined, 'chain-flow-track');

  const localBox = el('div', undefined, 'chain-flow-node local');
  localBox.append(el('span', '起点', 'chain-flow-role'), el('span', '本机', 'chain-flow-name'));
  const frontBox = el('div', undefined, 'chain-flow-node');
  const frontName = el('span', '—', 'chain-flow-name');
  frontBox.append(el('span', '① 前置', 'chain-flow-role'), frontName);
  const landingBox = el('div', undefined, 'chain-flow-node landing');
  const landingName = el('span', '—', 'chain-flow-name');
  landingBox.append(el('span', '② 落地', 'chain-flow-role'), landingName);

  track.append(localBox, el('span', '→', 'chain-flow-arrow'), frontBox, el('span', '→', 'chain-flow-arrow'), landingBox);
  const tip = el('p', undefined, 'chain-flow-tip');
  tip.innerHTML = '网站最终看到的是 <strong>② 落地节点</strong> 的出口 IP。';
  flowCard.append(track, tip);

  const step1 = el('div', undefined, 'chain-step-card');
  const frontLbl = el('label', '① 选择前置节点（负责中转）');
  frontLbl.htmlFor = 'chain-front-select';
  const frontSel = el('select');
  frontSel.id = 'chain-front-select';
  step1.append(frontLbl, frontSel);

  const step2 = el('div', undefined, 'chain-step-card');
  const step2Head = el('div', undefined, 'chain-swap-row');
  const landingLbl = el('label', '② 选择落地节点（最终出口）');
  landingLbl.htmlFor = 'chain-landing-select';
  const swapBtn = el('button', '互换', 'chain-mini-btn');
  swapBtn.type = 'button';
  step2Head.append(landingLbl, swapBtn);
  const landingSel = el('select');
  landingSel.id = 'chain-landing-select';
  step2.append(step2Head, landingSel);

  const help = el('p', '已自动隐藏不可落地的协议与环路选项；保存时如已连接会自动平滑切换。', 'note');

  let curFront = defaults.frontId;
  let curLanding = defaults.landingId;

  const syncWizard = changed => {
    const validLandings = servers.filter(canBeChainLanding);
    if (!validLandings.some(v => v.id === curLanding)) curLanding = validLandings[0]?.id || '';
    landingSel.replaceChildren();
    for (const cand of validLandings) {
      const rec = isProxyExitProto(cand) ? ' · 推荐' : '';
      const opt = el('option', cand.name + ' (' + protoLabelShort(cand.protocol) + rec + ')');
      opt.value = cand.id;
      landingSel.append(opt);
    }
    landingSel.value = curLanding;

    const validFronts = servers.filter(v => v.id !== curLanding && !wouldChainCycle(curLanding, v.id));
    if (!validFronts.some(v => v.id === curFront)) {
      const landingObj = servers.find(v => v.id === curLanding);
      const savedFront = landingObj?.dialer_proxy_id && validFronts.some(v => v.id === landingObj.dialer_proxy_id) ? landingObj.dialer_proxy_id : '';
      curFront = savedFront || validFronts.find(v => !isProxyExitProto(v))?.id || validFronts[0]?.id || '';
    }
    frontSel.replaceChildren();
    for (const cand of validFronts) {
      const opt = el('option', cand.name + ' (' + protoLabelShort(cand.protocol) + ')');
      opt.value = cand.id;
      frontSel.append(opt);
    }
    frontSel.value = curFront;

    const fObj = servers.find(v => v.id === curFront);
    const lObj = servers.find(v => v.id === curLanding);
    frontName.textContent = fObj ? fObj.name : '未选择';
    landingName.textContent = lObj ? lObj.name : '未选择';
    swapBtn.disabled = !fObj || !lObj || !canBeChainLanding(fObj) || fObj.id === lObj.id || wouldChainCycle(fObj.id, lObj.id);

    const clearBtn = $('chain-clear-btn');
    if (clearBtn) clearBtn.hidden = !(lObj && lObj.dialer_proxy_id);
    if (changed) $('dialog-error').textContent = '';
  };

  frontSel.onchange = () => { curFront = frontSel.value; syncWizard(true); };
  landingSel.onchange = () => {
    curLanding = landingSel.value;
    const lObj = servers.find(v => v.id === curLanding);
    if (lObj?.dialer_proxy_id) curFront = lObj.dialer_proxy_id;
    syncWizard(true);
  };
  swapBtn.onclick = () => { const tmp = curFront; curFront = curLanding; curLanding = tmp; syncWizard(true); };

  const initLanding = servers.find(v => v.id === curLanding);
  const extraBtns = [
    {
      id: 'chain-clear-btn',
      text: '关闭链式',
      cls: 'btn-danger',
      side: 'left',
      hidden: !(initLanding && initLanding.dialer_proxy_id),
      onClick: () => applyChain(curLanding, '', false),
    },
    {
      text: '仅保存',
      side: 'right',
      onClick: async () => {
        if (!curFront || !curLanding) throw Error('请先选好前置节点和落地节点');
        await applyChain(curLanding, curFront, false);
      },
    },
  ];

  dialog(
    '链式代理设置',
    [flowCard, step1, step2, help],
    async () => {
      if (!curFront || !curLanding) throw Error('请先选好前置节点和落地节点');
      await applyChain(curLanding, curFront, true);
    },
    '保存并连接',
    false,
    extraBtns,
  );
  syncWizard(false);
}

async function command(cmd, id) {
  const s = servers.find(v => v.id === id);
  if (!s) return;
  if (cmd === 'connect') {
    if (connecting()) {
      if (status.node_id === id) return;
      try { await bridge().CancelConnect(); } catch {}
      for (let i = 0; i < 40 && busy; i++) await new Promise(r => setTimeout(r, 50));
    }
    selected = id;
    return task('连接', () => connectTo(id));
  }
  if (cmd === 'chain') return openChainWizard(id);
  if (cmd === 'probe') return probe(id);
  if (cmd === 'copy') {
    return task('复制分享链接', async () => {
      await bridge().CopyShareLink(id);
      log('已复制「' + s.name + '」的分享链接', 'ok');
      toast('已复制分享链接', 'ok');
    });
  }
  if (cmd === 'rename') {
    const input = el('input');
    input.type = 'text';
    input.value = s.name;
    input.maxLength = 64;
    return dialog('重命名节点', [field('节点名称', input)], async () => {
      await bridge().Rename(id, input.value);
      await refresh(true);
      toast('节点名称已更新', 'ok');
    }, '保存');
  }
  if (cmd === 'remove') {
    return dialog(
      '删除服务器',
      [el('p', '确定要删除「' + s.name + '」吗？删除后需要重新导入分享链接。', 'note')],
      async () => {
        await bridge().Remove(id);
        probes.delete(id);
        log('已删除服务器：' + s.name);
        toast('已删除 ' + s.name);
        await refresh(true);
      },
      '删除',
      true,
    );
  }
}

function openManualImport() {
  const t = el('textarea');
  t.placeholder = 'txwarp://…、vless://…、hysteria2://…、tuic://…、anytls://…\nsocks5://账号:密码@IP:端口#备注\n可一次粘贴多个链接，每行一个';
  dialog('添加分享 / 代理链接', [field('分享或代理链接', t)], () => importText(t.value), '导入');
}

function openAdminRelaunchDialog(enableTUN, autoConnect) {
  const desc = enableTUN
    ? ('开启 TUN 虚拟网卡需要 Windows 管理员权限以接管系统全部 TCP / UDP 流量。点击「以管理员身份重启」将弹出系统 UAC 授权提示，授权后自动重启并开启 TUN' + (autoConnect ? '且自动连接当前节点' : '') + '；取消授权不会影响当前连接。')
    : '点击「以管理员身份重启」将弹出 Windows UAC 授权提示，授权后客户端将以管理员权限重新启动。';
  const extraBtns = [];
  if (enableTUN && !connected() && status.preferences?.tun_enabled !== true) {
    extraBtns.push({
      text: '仅保存偏好',
      side: 'left',
      onClick: async () => {
        await bridge().SaveTUN(true);
        log('已保存 TUN 开启偏好（下次以管理员身份启动时生效）', 'ok');
        toast('已保存 TUN 偏好', 'ok');
        await refresh(true);
      },
    });
  }
  dialog(
    enableTUN ? '开启 TUN 需要管理员权限' : '以管理员身份重启',
    [el('p', desc, 'note')],
    async () => {
      log('正在请求管理员权限并重启客户端…');
      await bridge().RelaunchAsAdmin(enableTUN, autoConnect);
      toast('已发起管理员重启，正在切换…', 'ok');
    },
    '以管理员身份重启',
    false,
    extraBtns,
  );
}

// Event bindings
for (const btn of document.querySelectorAll('.nav-item')) {
  btn.onclick = () => switchView(btn.dataset.view);
}

if ($('hdr-status-pill')) {
  $('hdr-status-pill').onclick = () => switchView('home');
}
if ($('home-node-pick')) {
  $('home-node-pick').onclick = () => switchView('nodes');
}
if ($('home-chain-btn')) {
  $('home-chain-btn').onclick = () => openChainWizard(selected || status.node_id || '');
}
if ($('home-import-btn')) {
  $('home-import-btn').onclick = () => task('导入', () => importText());
}

for (const btn of document.querySelectorAll('.seg-btn')) {
  btn.onclick = () => {
    const nextMode = btn.dataset.mode;
    const curMode = status.preferences?.proxy_mode === 'global' ? 'global' : 'bypass_cn';
    if (nextMode === curMode) return;
    const domains = (status.preferences?.direct_domains || []).join('\n');
    task('切换路由', async () => {
      await bridge().SaveProxyMode(nextMode, domains);
      const msg = '路由已切换为「' + modeNames[nextMode] + '」' + (connected() ? '（已即时生效）' : '');
      log(msg, 'ok');
      toast(msg, 'ok');
    });
  };
}

$('tun-toggle').onchange = () => {
  const next = $('tun-toggle').checked;
  const tun = status.tun || {};
  const wasConnected = connected();
  if (next && tun.supported && !tun.assets_ready) {
    $('tun-toggle').checked = false;
    const msg = tun.error || '缺少 TUN 组件，请完整解压安装包';
    log(msg, 'err');
    toast(msg, 'err');
    return;
  }
  if (next && tun.supported && !tun.elevated) {
    $('tun-toggle').checked = status.preferences?.tun_enabled === true && !wasConnected;
    openAdminRelaunchDialog(true, wasConnected || !!selected);
    return;
  }
  task(next ? (wasConnected ? '切换至 TUN 并重连' : '开启 TUN') : (wasConnected ? '关闭 TUN 并切回系统代理' : '关闭 TUN'), async () => {
    if (wasConnected) log(next ? '正在断开并切换至 TUN 虚拟网卡…' : '正在关闭 TUN 并切回系统代理…');
    const watch = wasConnected ? setInterval(refresh, 350) : null;
    try {
      await bridge().SwitchTUN(next);
    } finally {
      if (watch) clearInterval(watch);
    }
    const msg = wasConnected
      ? (next ? '已切换至 TUN 虚拟网卡并重新连接' : '已关闭 TUN 并切回系统代理')
      : (next ? '已开启 TUN（下次连接生效）' : '已关闭 TUN');
    log(msg, 'ok');
    toast(msg, 'ok');
  });
};

$('connect-btn').onmouseenter = () => {
  orbHovered = true;
  if (connected() && !connecting()) $('connect-label').textContent = '点击断开';
};
$('connect-btn').onmouseleave = () => {
  orbHovered = false;
  if (connected() && !connecting()) $('connect-label').textContent = '已连接';
};
$('connect-btn').onclick = () => {
  if (!connected() && !servers.length) {
    switchView('nodes');
    openManualImport();
    return;
  }
  task(connected() ? '断开' : '连接', async () => {
    if (connected()) {
      const hadProxy = status.system_proxy === true && status.system_proxy_taken !== true;
      const hadTun = status.tun_active === true;
      await bridge().Disconnect();
      const msg = hadTun ? '已断开，TUN 与 DNS 已恢复' : hadProxy ? ('已断开，' + sysProxyLabel() + '已恢复') : '已断开连接';
      log(msg);
      toast(msg);
      return;
    }
    const targetId = selected || servers[0]?.id || '';
    if (!targetId) {
      switchView('nodes');
      return;
    }
    await connectTo(targetId);
  });
};
$('cancel-btn').onclick = () => bridge().CancelConnect().then(() => log('已取消连接', 'warn'));

$('rows').onclick = e => {
  const card = e.target.closest('.node-card');
  if (card) { selected = card.dataset.id; render(); }
};
$('rows').ondblclick = e => {
  const card = e.target.closest('.node-card');
  if (card) command('connect', card.dataset.id);
};
$('rows').oncontextmenu = e => {
  const card = e.target.closest('.node-card');
  if (!card) return;
  e.preventDefault();
  openMenu(card.dataset.id, e.clientX, e.clientY);
};
$('menu').onclick = e => {
  const b = e.target.closest('button');
  if (!b) return;
  closeMenu();
  command(b.dataset.cmd, menuFor);
};
document.addEventListener('pointerdown', e => { if (!$('menu').contains(e.target)) closeMenu(); });
document.addEventListener('contextmenu', e => {
  if (!e.target.closest('#rows, #check-table, .selectable, input, textarea, .log-stream, .kv-list')) e.preventDefault();
});

$('import-clipboard').onclick = () => task('导入', () => importText());
$('empty-paste').onclick = () => task('导入', () => importText());
$('import-manual').onclick = openManualImport;
$('empty-manual').onclick = openManualImport;
$('open-chain-wizard').onclick = () => openChainWizard('');

async function runProbeAll() {
  if (probeAllBusy || !servers.length) return false;
  probeAllBusy = true;
  for (const s of servers) probes.set(s.id, { busy: true });
  render();
  log('正在并发测试全部服务器延迟…');
  try {
    for (const r of await bridge().ProbeAll()) {
      probes.set(r.id, r.error ? { error: r.error } : { ms: r.ms });
    }
    const ok = servers.filter(s => probes.get(s.id)?.ms !== undefined).length;
    if (ok > 0 && sortModeIdx === 0) sortModeIdx = 1; // 自动按延迟升序
    const msg = '延迟测试完成：' + ok + ' / ' + servers.length + ' 个可用';
    log(msg, 'ok');
    toast(msg, 'ok');
    return true;
  } catch (e) {
    const t = errText(e);
    log('测试延迟失败：' + t, 'err');
    toast('测试延迟失败：' + t, 'err');
    return false;
  } finally {
    probeAllBusy = false;
    render();
  }
}

async function connectFastestNode() {
  if (busy || probeAllBusy || !servers.length) return;
  let candidates = servers.filter(s => probes.get(s.id)?.ms !== undefined);
  if (candidates.length === 0) {
    const ok = await runProbeAll();
    if (!ok) return;
    candidates = servers.filter(s => probes.get(s.id)?.ms !== undefined);
  }
  if (candidates.length === 0) {
    toast('未检测到可用节点，请检查网络或节点配置', 'warn');
    return;
  }
  candidates.sort((a, b) => probes.get(a.id).ms - probes.get(b.id).ms);
  const best = candidates[0];
  const bestMs = probes.get(best.id).ms;
  selected = best.id;
  sortModeIdx = 1;
  render();
  if (connected() && status.node_id === best.id) {
    toast('当前已连接最快节点「' + best.name + '」（' + bestMs + ' ms）', 'ok');
    return;
  }
  log('已自动挑选最快节点「' + best.name + '」（' + bestMs + ' ms），正在连接…');
  await task('连接最快节点', () => connectTo(best.id));
}

$('probe-all').onclick = () => runProbeAll();
if ($('connect-fastest')) $('connect-fastest').onclick = connectFastestNode;
if ($('home-fast-btn')) $('home-fast-btn').onclick = connectFastestNode;

if ($('sort-cycle-btn')) {
  $('sort-cycle-btn').onclick = () => {
    sortModeIdx = (sortModeIdx + 1) % sortModes.length;
    render();
  };
}

if ($('remove-failed')) {
  $('remove-failed').onclick = () => {
    const failed = getFailedProbedServers();
    if (!failed.length) return;
    const preview = failed.slice(0, 6).map(s => '• ' + s.name).join('\n') + (failed.length > 6 ? '\n…等共 ' + failed.length + ' 个节点' : '');
    const note = el('p', '确定删除以下 ' + failed.length + ' 个测速失败的节点吗？使用中的节点会自动跳过。', 'note');
    const pre = el('pre', preview, 'preset-rule-domains');
    dialog(
      '批量清理失效节点',
      [note, pre],
      async () => {
        const ids = failed.map(s => s.id);
        const r = await bridge().RemoveBatch(ids);
        await refresh(true);
        const alive = new Set(servers.map(s => s.id));
        for (const id of ids) {
          if (!alive.has(id)) probes.delete(id);
        }
        render();
        const msg = '已清理 ' + r.removed + ' 个失效节点' + (r.skipped ? '（跳过 ' + r.skipped + ' 个使用中节点）' : '');
        log(msg, 'ok');
        toast(msg, 'ok');
      },
      '确认清理',
      true,
    );
  };
}

$('set-domains').oninput = () => { domainsDirty = true; };
$('save-exceptions').onclick = () => {
  const mode = status.preferences?.proxy_mode === 'global' ? 'global' : 'bypass_cn';
  const val = $('set-domains').value;
  return task('保存直连例外', async () => {
    await bridge().SaveProxyMode(mode, val);
    lastSavedDomains = val;
    domainsDirty = false;
    const msg = '直连例外已保存' + (connected() ? '并立即生效' : '');
    log(msg, 'ok');
    toast(msg, 'ok');
  });
};

if ($('set-processes')) {
  $('set-processes').oninput = () => {
    processesDirty = true;
    renderProcessChips(busy || connecting());
  };
}
if ($('btn-pick-process')) $('btn-pick-process').onclick = () => openProcessPicker();
if ($('btn-browse-exe')) {
  $('btn-browse-exe').onclick = async () => {
    try {
      const p = await bridge().BrowseProcessExe();
      if (p) await appendProcessRule(p);
    } catch (e) {
      toast('选择文件失败：' + errText(e), 'err');
    }
  };
}
if ($('save-processes')) {
  $('save-processes').onclick = () => saveDirectProcessesText($('set-processes').value, '保存进程直连规则');
}

$('set-dns-override').onchange = () => {
  dnsDirty = true;
  $('set-domestic-dns').disabled = busy || connecting() || !$('set-dns-override').checked;
};
$('set-domestic-dns').oninput = () => { dnsDirty = true; };
$('set-remote-dns').oninput = () => { dnsDirty = true; };

const dnsPresets = {
  'ali-tencent': 'https://223.5.5.5/dns-query\nhttps://223.6.6.6/dns-query\nhttps://1.12.12.12/dns-query',
  ali: 'https://223.5.5.5/dns-query\nhttps://223.6.6.6/dns-query',
  tencent: 'https://1.12.12.12/dns-query\nhttps://120.53.53.53/dns-query',
};
for (const btn of document.querySelectorAll('[data-dns-preset]')) {
  btn.onclick = () => {
    dnsDirty = true;
    $('set-dns-override').checked = true;
    $('set-domestic-dns').disabled = false;
    $('set-domestic-dns').value = dnsPresets[btn.dataset.dnsPreset] || '';
  };
}

$('save-dns').onclick = () => {
  const enabled = $('set-dns-override').checked;
  const domestic = $('set-domestic-dns').value;
  const remote = $('set-remote-dns').value;
  return task('保存 DNS 覆写', async () => {
    await bridge().SaveDNS(enabled, domestic, remote);
    dnsDirty = false;
    const msg = (enabled ? '防污染 DNS 覆写已保存' : '已关闭国内 DNS 覆写') + (connected() ? '并立即生效' : '');
    log(msg, 'ok');
    toast(msg, 'ok');
  });
};

$('btn-update-rules').onclick = () => task('更新分流规则', async () => {
  log('正在下载最新 MetaCubeX 分流规则…');
  await bridge().UpdateRoutingRules();
  const msg = '分流规则已更新' + (connected() ? '并立即生效' : '');
  log(msg, 'ok');
  toast(msg, 'ok');
});

const doRecover = () => task('恢复网络', async () => {
  await bridge().RecoverProxy();
  const msg = isMac() ? '已恢复 macOS 系统代理设置' : '已恢复 Windows 系统代理与 TUN 网络状态';
  log(msg, 'ok');
  toast('网络状态已恢复', 'ok');
});
$('btn-recover-proxy').onclick = doRecover;
$('banner-recover').onclick = doRecover;

$('btn-export-diag').onclick = () => task('导出诊断报告', async () => {
  const p = await bridge().ExportDiagnostics();
  if (p) {
    log('脱敏诊断报告已保存：' + p, 'ok');
    toast('诊断报告已导出', 'ok');
  }
});

const doOpenLogs = () => bridge().OpenLogs().catch(e => {
  log(errText(e), 'err');
  toast(errText(e), 'err');
});
$('btn-open-logs').onclick = doOpenLogs;
$('logs-open-dir').onclick = doOpenLogs;

for (const btn of document.querySelectorAll('.theme-btn')) {
  btn.onclick = () => applyTheme(btn.dataset.themeChoice);
}

if ($('set-auto-start')) {
  $('set-auto-start').onchange = () => {
    const next = $('set-auto-start').checked;
    task(next ? '开启开机自启' : '关闭开机自启', async () => {
      await bridge().SaveAutoStart(next);
      const msg = next ? '已开启开机自动启动' : '已关闭开机自动启动';
      log(msg, 'ok');
      toast(msg, 'ok');
    });
  };
}
if ($('set-auto-connect')) {
  $('set-auto-connect').onchange = () => {
    const next = $('set-auto-connect').checked;
    task(next ? '开启自动连接' : '关闭自动连接', async () => {
      await bridge().SaveAutoConnect(next);
      const msg = next ? '已开启启动后自动连接上次节点' : '已关闭启动后自动连接';
      log(msg, 'ok');
      toast(msg, 'ok');
    });
  };
}
if ($('set-start-minimized')) {
  $('set-start-minimized').onchange = () => {
    const next = $('set-start-minimized').checked;
    task(next ? '开启启动静默托盘' : '关闭启动静默托盘', async () => {
      await bridge().SaveStartMinimized(next);
      const msg = next ? '已开启启动后自动最小化至托盘' : '已关闭启动后自动最小化至托盘';
      log(msg, 'ok');
      toast(msg, 'ok');
    });
  };
}
if ($('btn-relaunch-admin')) {
  $('btn-relaunch-admin').onclick = () => openAdminRelaunchDialog(false, connected());
}

for (const btn of document.querySelectorAll('.close-action-btn')) {
  btn.onclick = async () => {
    const act = btn.dataset.closeAction;
    try {
      await bridge().SaveCloseAction(act);
      status.close_action = act;
      updateCloseActionButtons();
      const labels = { ask: '每次询问', tray: isMac() ? '隐藏后台' : '进托盘', quit: '断开退出' };
      toast('关闭窗口行为已设为「' + (labels[act] || act) + '」', 'ok');
    } catch (e) {
      toast(errText(e), 'err');
    }
  };
}

$('btn-hide-tray').onclick = () => {
  windowHidden = true;
  bridge().Minimize().catch(() => { windowHidden = false; });
};
$('btn-quit-app').onclick = () => {
  log('正在断开连接并退出程序…');
  bridge().Quit().catch(e => toast(errText(e), 'err'));
};

$('btn-check-sites').onclick = runSiteCheck;
$('empty-check-start').onclick = runSiteCheck;
$('check-domain-form').onsubmit = e => {
  e.preventDefault();
  runCustomDomainCheck($('check-custom-input').value);
};
for (const chip of document.querySelectorAll('[data-check-cat]')) {
  chip.onclick = () => {
    checkCat = chip.dataset.checkCat;
    for (const c of document.querySelectorAll('[data-check-cat]')) c.classList.toggle('active', c === chip);
    renderCheckView();
  };
}

for (const chip of document.querySelectorAll('[data-log-filter]')) {
  chip.onclick = () => {
    logFilter = chip.dataset.logFilter;
    for (const c of document.querySelectorAll('[data-log-filter]')) c.classList.toggle('active', c === chip);
    renderLogs();
  };
}
$('clear-log').onclick = () => { logEntries = []; renderLogs(); };
$('filter').oninput = () => render();

document.addEventListener('keydown', e => {
  if (dlg.open || closeDlg.open || e.target.matches('input, textarea, select')) return;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'v') {
    e.preventDefault();
    $('import-clipboard').click();
    return;
  }
  if (activeView !== 'nodes' || !selected) return;
  if (e.key === 'Enter') command('connect', selected);
  else if (e.key === 'Delete') command('remove', selected);
  else if (e.key === 'F2') command('rename', selected);
  else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault();
    const cards = [...$('rows').children].map(r => r.dataset.id);
    const i = cards.indexOf(selected);
    selected = cards[Math.max(0, Math.min(cards.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))] || selected;
    render();
  }
});

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && !windowHidden) refresh(true);
});

applyTheme(getStoredTheme());
log('客户端已就绪。点击主页大按钮即可一键连接，也可按 Ctrl+V 直接从剪贴板导入分享链接。');
refresh();
setInterval(() => {
  if (!busy && !windowHidden && !document.hidden) refresh();
}, 1000);
