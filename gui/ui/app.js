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
let activeView = 'nodes';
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
  render();
  if (status.close_prompt_pending) {
    openCloseConfirmDialog();
  }
}

function makeIconBtn(title, cls, svgPath, onClick) {
  const b = el('button', undefined, 'icon-btn' + (cls ? ' ' + cls : ''));
  b.type = 'button';
  b.title = title;
  b.setAttribute('aria-label', title);
  b.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + svgPath + '</svg>';
  b.onclick = ev => { ev.stopPropagation(); onClick(); };
  return b;
}

function renderTable(active) {
  const filter = $('filter').value.trim().toLowerCase();
  const shown = servers.filter(s => !filter || (s.name + ' ' + s.host + ':' + s.port).toLowerCase().includes(filter));
  const sig = JSON.stringify({
    active,
    selected,
    filter,
    on: connected(),
    nodeId: status.node_id || '',
    servers: shown.map(s => [s.id, s.name, s.host, s.port, s.family, s.protocol || 'txwarp', s.dialer_proxy_id || '', s.dialer_proxy_name || '']),
    probes: shown.map(s => { const p = probes.get(s.id); return p ? [p.busy, p.ms, p.error] : null; }),
  });
  if (sig === lastTableSignature) return;
  lastTableSignature = sig;

  $('empty').hidden = servers.length > 0;
  const rows = shown.map(s => {
    const tr = el('tr');
    tr.dataset.id = s.id;
    const isConnectedNode = connected() && status.node_id === s.id;
    if (s.id === selected) tr.classList.add('sel');
    if (s.id === active || isConnectedNode) tr.classList.add('active');

    const statusTd = el('td', undefined, 'col-status');
    if (isConnectedNode) {
      statusTd.append(el('span', '●', 'active-dot'));
      statusTd.title = '当前已连接';
    } else if (s.id === active) {
      statusTd.append(el('span', '✓', 'active-dot'));
      statusTd.title = '当前活动节点';
    }

    const nameTd = el('td', undefined, 'col-name');
    const nameWrap = el('div', undefined, 'node-name-cell');
    nameWrap.append(el('span', s.name, 'node-title'));
    if (s.dialer_proxy_name) {
      const chainEl = el('button', '前置: ' + s.dialer_proxy_name + ' →', 'chain-badge');
      chainEl.type = 'button';
      chainEl.title = '点击修改链式代理：先经「' + s.dialer_proxy_name + '」转发至当前节点落地';
      chainEl.onclick = ev => { ev.stopPropagation(); openChainWizard(s.id); };
      nameWrap.append(chainEl);
    }
    nameTd.append(nameWrap);
    nameTd.title = s.dialer_proxy_name ? (s.name + '（前置：' + s.dialer_proxy_name + '）') : s.name;

    const hostTd = el('td', s.host + ':' + s.port, 'col-host mono host-cell');
    hostTd.title = s.host + ':' + s.port;

    const famTd = el('td', undefined, 'col-fam');
    const protoMeta = {
      txwarp: { pill: 'TXWarp', chip: 'TXWARP', desc: 'TXWarp 多路复用加密传输协议（X25519 前向保密，支持 TCP + UDP）' },
      vless: { pill: 'REALITY', chip: 'REALITY', desc: 'VLESS + REALITY + Vision（xtls-rprx-vision，支持 TCP + UDP）' },
      hysteria2: { pill: 'Hysteria 2', chip: 'HY2', desc: 'Hysteria 2（QUIC / UDP，支持原生 UDP 中继与拥塞控制）' },
      tuic: { pill: 'TUIC v5', chip: 'TUIC', desc: 'TUIC v5（QUIC / UDP，支持原生 UDP 转发与 BBR）' },
      anytls: { pill: 'AnyTLS', chip: 'ANYTLS', desc: 'AnyTLS（轻量抗特征 TLS 1.3 + 填充混淆，支持 TCP + UoT UDP）' },
      socks5: { pill: 'SOCKS5', chip: 'SOCKS5', desc: '标准 SOCKS5 代理出站（支持 TCP + UDP，可做前置或链式落地）' },
      http: { pill: 'HTTP', chip: 'HTTP', desc: '标准 HTTP / HTTPS (CONNECT) 代理出站（支持做前置或链式落地）' },
    };
    const proto = protoMeta[s.protocol] ? s.protocol : 'txwarp';
    const meta = protoMeta[proto];
    const protoEl = el('span', meta.pill, 'proto-pill ' + proto);
    protoEl.title = meta.desc;
    famTd.append(protoEl, el('span', s.family, 'fam-pill'));

    const msTd = el('td', undefined, 'col-ms');
    const p = probes.get(s.id);
    if (p?.busy) {
      msTd.append(el('span', '测试中…', 'ms-badge ms-busy'));
    } else if (p?.error) {
      const b = el('span', p.error, 'ms-badge ms-bad');
      b.title = p.error;
      msTd.append(b);
    } else if (p?.ms !== undefined) {
      const cls = p.ms < 180 ? 'ms-good' : p.ms < 450 ? 'ms-warm' : 'ms-bad';
      msTd.append(el('span', p.ms + ' ms', 'ms-badge mono ' + cls));
    } else {
      msTd.append(el('span', '—', 'host-cell'));
    }

    const opsTd = el('td', undefined, 'col-ops');
    const ops = el('div', undefined, 'row-ops');
    const isChained = !!s.dialer_proxy_id;
    const chainTip = isChained
      ? ('修改链式代理（当前前置：' + (s.dialer_proxy_name || '已设置') + '）')
      : (s.protocol === 'hysteria2' || s.protocol === 'tuic')
      ? '设为前置代理（搭配其他落地节点）'
      : (s.protocol === 'socks5' || s.protocol === 'http')
      ? '设为落地节点（搭配前置代理）'
      : '链式代理设置（前置 → 落地）';
    ops.append(
      makeIconBtn('测试延迟', '', '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>', () => probe(s.id)),
      makeIconBtn(chainTip, isChained ? 'chain-on' : '', '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>', () => command('chain', s.id)),
      makeIconBtn('复制分享链接', '', '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>', () => command('copy', s.id)),
      makeIconBtn('重命名', '', '<path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/>', () => command('rename', s.id)),
      makeIconBtn('删除', 'danger', '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/>', () => command('remove', s.id)),
    );
    opsTd.append(ops);

    tr.append(statusTd, nameTd, hostTd, famTd, msTd, opsTd);
    return tr;
  });
  $('rows').replaceChildren(...rows);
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

  $('brand-version').textContent = status.version || 'v0.9.6';
  $('nav-node-count').textContent = String(servers.length);
  $('header-node-count').textContent = servers.length + ' 个节点';

  renderTable(active);

  // Sidebar status & connect control
  const state = status.connection_state || 'disconnected';
  $('state-dot').className = 'dot ' + state;
  $('state-text').textContent = going
    ? (stages[status.connection_stage] || '正在连接')
    : state === 'degraded' ? '连接异常'
    : on ? '已连接' : '未连接';

  const currentNode = servers.find(s => s.id === (on || going ? status.node_id : (selected || active)));
  const activeChain = Array.isArray(status.chain_names) && status.chain_names.length > 1 ? status.chain_names : null;
  const chainLabel = (on || going) && activeChain
    ? activeChain.join(' → ')
    : currentNode
    ? (currentNode.dialer_proxy_name ? (currentNode.dialer_proxy_name + ' → ' + currentNode.name) : currentNode.name)
    : '未选择节点';
  $('active-node-name').textContent = chainLabel;
  $('active-node-name').title = currentNode ? (chainLabel + ' (' + currentNode.host + ':' + currentNode.port + ')') : '';

  const hasAnyChain = servers.some(s => !!s.dialer_proxy_id);
  const chainedFlag = (on || going) ? !!activeChain : !!currentNode?.dialer_proxy_id;
  const wizardBtn = $('open-chain-wizard');
  if (wizardBtn) {
    wizardBtn.classList.toggle('chain-active', chainedFlag || hasAnyChain);
    wizardBtn.disabled = busy;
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
        $('chain-quick-text').textContent = '链式已开启';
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
      } else if (servers.length >= 2 && servers.some(canBeChainLanding)) {
        quickRow.hidden = false;
        quickRow.classList.remove('on');
        $('chain-quick-text').textContent = '前置 → 落地';
        const mkBtn = el('button', '一键组合链式代理', 'chain-mini-btn');
        mkBtn.type = 'button';
        mkBtn.disabled = busy;
        mkBtn.onclick = () => openChainWizard(curId);
        qActions.append(mkBtn);
      } else {
        quickRow.hidden = true;
        quickRow.classList.remove('on');
      }
    }
  }

  $('connect-label').textContent = on ? '断开连接' : going ? '连接中…' : '开始连接';
  $('connect-btn').classList.toggle('on', on);
  $('connect-btn').disabled = busy || going || (!on && !selected);
  $('cancel-btn').hidden = !going;
  $('probe-all').disabled = busy || probeAllBusy || !servers.length;

  // Transport chip
  const chip = $('transport-chip');
  const protoChipMeta = {
    txwarp: { chip: 'TXWARP', desc: 'TXWarp 多路复用加密传输（X25519 前向保密，支持 TCP + UDP）' },
    vless: { chip: 'REALITY', desc: 'VLESS + REALITY + Vision（xtls-rprx-vision，支持 TCP + UDP）' },
    hysteria2: { chip: 'HY2', desc: 'Hysteria 2（QUIC / UDP，支持原生 UDP 中继）' },
    tuic: { chip: 'TUIC', desc: 'TUIC v5（QUIC / UDP，支持原生 UDP 转发）' },
    anytls: { chip: 'ANYTLS', desc: 'AnyTLS（轻量抗特征 TLS 1.3 + 填充混淆，支持 TCP + UoT UDP）' },
    socks5: { chip: 'SOCKS5', desc: 'SOCKS5 代理出站（支持 TCP + UDP）' },
    http: { chip: 'HTTP', desc: 'HTTP / HTTPS CONNECT 代理出站' },
  };
  if (on) {
    const actual = protoChipMeta[status.transport] ? status.transport : 'txwarp';
    const meta = protoChipMeta[actual];
    chip.textContent = chainedFlag ? ('链式·' + meta.chip) : meta.chip;
    chip.className = 'transport-chip ' + actual;
    chip.title = (chainedFlag ? '链式代理出站：' + chainLabel + ' · ' : '当前传输协议：') + meta.desc;
  } else {
    const nodeProto = (currentNode && protoChipMeta[currentNode.protocol]) ? currentNode.protocol : 'txwarp';
    const meta = protoChipMeta[nodeProto];
    chip.textContent = chainedFlag ? ('链式·' + meta.chip) : meta.chip;
    chip.className = 'transport-chip ' + nodeProto;
    chip.title = (chainedFlag ? '链式路径：' + chainLabel + ' · ' : '所选节点协议：') + meta.desc;
  }

  // Orthogonal routing mode segmented control (hot-switchable while connected!)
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
  const hideLbl = $('btn-hide-tray-label');
  if (hideLbl) hideLbl.textContent = mac ? '隐藏窗口' : '最小化至托盘';
  if (hideBtn) hideBtn.title = mac ? '隐藏主窗口并在后台保持运行（点击程序坞图标可恢复显示）' : '将主窗口最小化至系统托盘并保持后台运行';
  const closeTrayBtn = $('close-tray-btn');
  if (closeTrayBtn) closeTrayBtn.textContent = mac ? '隐藏到后台' : '最小化至托盘';
  const pasteBtn = $('import-clipboard');
  if (pasteBtn) {
    const keyHint = mac ? '⌘+V' : 'Ctrl+V';
    pasteBtn.title = '从剪贴板导入 txwarp://、vless://、hysteria2://、tuic://、anytls://、socks5:// 或 http(s):// 分享链接 (' + keyHint + ')';
  }
  const emptyHint = $('empty-paste-hint');
  if (emptyHint) {
    const kbd = mac ? '<kbd>⌘</kbd>+<kbd>V</kbd>' : '<kbd>Ctrl</kbd>+<kbd>V</kbd>';
    emptyHint.innerHTML = '请复制 <code>txwarp://</code>、<code>vless://</code>、<code>hysteria2://</code>、<code>tuic://</code>、<code>anytls://</code>、<code>socks5://</code> 或 <code>http(s)://</code> 链接，按 ' + kbd + ' 或点击下方按钮完成导入；导入 2 个以上节点后可点击上方「链式代理」一键组合。';
  }

  // Independent TUN toggle
  const tunToggle = $('tun-toggle');
  tunToggle.checked = !mac && tunEnabled;
  tunToggle.disabled = mac || busy || on || going;
  const tunSub = $('tun-sub');
  if (tunActive) {
    const udpSuffix = status.udp_supported === true ? '（TCP + UDP）' : '（TCP）';
    tunSub.textContent = (mode === 'global'
      ? '已启用 · 全局代理'
      : '已启用 · 绕过大陆') + udpSuffix;
    tunSub.className = 'tun-sub ok';
  } else if (tunEnabled && tun.supported && !tun.elevated) {
    tunSub.textContent = '需以管理员权限运行';
    tunSub.className = 'tun-sub warn';
  } else if (tunEnabled && tun.supported && !tun.assets_ready) {
    tunSub.textContent = '缺少 TUN 运行组件';
    tunSub.className = 'tun-sub warn';
  } else if (on) {
    tunSub.textContent = '断开连接后可切换';
    tunSub.className = 'tun-sub';
  } else {
    tunSub.textContent = tunEnabled
      ? (mode === 'global' ? '下次连接生效（全局代理）' : '下次连接生效（绕过大陆）')
      : '全局流量接管（支持 TCP / 原生 UDP）';
    tunSub.className = 'tun-sub';
  }

  // Telemetry
  $('speed-up').textContent = bytes(on ? status.upload_rate : 0) + '/s';
  $('speed-down').textContent = bytes(on ? status.download_rate : 0) + '/s';

  const taken = status.system_proxy_taken === true;
  const tunProxyConflict = status.tun_proxy_conflict || '';
  const proxyOn = status.system_proxy === true && !taken;
  const captureEl = $('metric-capture');
  if (taken && tunActive) {
    captureEl.textContent = 'TUN 运行中（检测到外部系统代理）';
    captureEl.className = 'metric-value warn';
  } else if (taken) {
    captureEl.textContent = '系统代理被其他程序占用';
    captureEl.className = 'metric-value warn';
  } else if (tunActive) {
    captureEl.textContent = 'TUN 虚拟网卡 · ' + modeNames[mode];
    captureEl.className = 'metric-value ok';
  } else if (proxyOn) {
    captureEl.textContent = sysProxyLabel() + ' · ' + modeNames[mode];
    captureEl.className = 'metric-value ok';
  } else {
    captureEl.textContent = '未启用（' + (tunEnabled ? 'TUN + ' : '') + modeNames[mode] + '）';
    captureEl.className = 'metric-value';
  }

  $('metric-traffic').textContent = '↑ ' + bytes(on ? status.upload : 0) + ' · ↓ ' + bytes(on ? status.download : 0);
  $('metric-active').textContent = String(on ? (status.active || 0) : 0);
  if (status.socks && status.http) {
    $('metric-ports').textContent = 'SOCKS ' + status.socks.split(':').pop() + ' · HTTP ' + status.http.split(':').pop();
  }

  // Banner
  const warningParts = [];
  if (status.startup_warning) warningParts.push(status.startup_warning);
  if (status.proxy_recovery_error) warningParts.push(status.proxy_recovery_error);
  const extTun = status.external_tun_conflict || '';
  if (extTun && tunActive) {
    warningParts.push('检测到其他代理软件的虚拟网卡（' + extTun + '）正在运行，可能与 txlite TUN 路由冲突，建议关闭其他代理软件的 TUN 模式。');
  } else if (extTun) {
    warningParts.push('检测到其他代理软件的虚拟网卡（' + extTun + '）正在接管系统默认路由，txlite 已自动绕过该虚拟网卡连接服务器；为避免本地分流冲突，建议关闭其他代理软件的 TUN 模式。');
  }
  if (taken && tunActive) {
    warningParts.push('检测到 ' + sysProxyLabel() + '被其他程序开启' + (tunProxyConflict ? '（' + tunProxyConflict + '）' : '') + '，浏览器等应用可能会绕过 TUN 虚拟网卡。');
  } else if (taken) {
    warningParts.push(sysProxyLabel() + '已被其他软件接管，部分应用可能未经过 txlite。');
  }
  const warning = warningParts.join(' ');
  $('banner-text').textContent = warning;
  $('banner').hidden = !warning;
  $('banner-recover').hidden = !status.proxy_recovery_error && (!taken || tunActive);

  hydrateSettings(false);
  renderCheckView();
}

const checkCatLabels = { ip: 'IP 查询', cn: '国内网站', global: '海外网站', custom: '自定义' };

function renderCheckView() {
  const btn = $('btn-check-sites');
  if (!btn) return;
  btn.disabled = checkBusy;
  $('btn-check-label').textContent = checkBusy ? '正在检测…' : '开始全面检测';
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
        ipv6El.textContent = '仅限 IPv4 出站（IPv6 已阻断）';
        ipv6El.className = 'metric-value ok';
      } else {
        ipv6El.textContent = exit.proxy_ipv6 ? ('检测到 IPv6：' + exit.proxy_ipv6) : '服务端未阻断 IPv6（建议更新）';
        ipv6El.className = 'metric-value warn';
      }
    }
  }

  const allItems = [...customCheckItems, ...(r?.items || [])];
  if (allItems.length > 0) {
    const directCnt = allItems.filter(i => i.route === 'direct').length;
    const proxyCnt = allItems.filter(i => i.route === 'proxy').length;
    const modeTxt = modeNames[(r?.proxy_mode || status.preferences?.proxy_mode) === 'global' ? 'global' : 'bypass_cn'];
    sumEl.textContent = modeTxt + ' · 直连 ' + directCnt + ' / 代理 ' + proxyCnt;
    sumEl.className = 'metric-value ok';
  }

  const shown = allItems.filter(i => checkCat === 'all' || i.category === checkCat || i.category === 'custom');
  $('check-empty').hidden = allItems.length > 0;
  const rows = shown.map(item => {
    const tr = el('tr');

    const siteTh = el('th');
    siteTh.scope = 'row';
    const wrap = el('span', undefined, 'site-name-wrap');
    wrap.append(
      el('span', item.name, 'site-name-text'),
      el('span', checkCatLabels[item.category] || item.category, 'cat-tag'),
    );
    siteTh.append(wrap);
    siteTh.title = item.name + ' (' + item.url + ')';

    const domTd = el('td', item.domain, 'mono host-cell');
    domTd.title = item.domain;

    const routeTd = el('td');
    const rwrap = el('span', undefined, 'route-cell');
    rwrap.append(
      el('span', item.route === 'direct' ? '直连' : '代理', 'route-pill ' + (item.route === 'direct' ? 'direct' : 'proxy')),
      el('span', item.rule || '', 'route-rule'),
    );
    routeTd.append(rwrap);
    routeTd.title = (item.route === 'direct' ? '直连' : '代理') + ' · ' + (item.rule || '');

    const ipTd = el('td');
    if (item.exit_ip) {
      const ipWrap = el('span', undefined, 'ip-cell');
      ipWrap.append(el('span', item.exit_ip, 'mono'));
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
      ipTd.append(ipWrap);
      ipTd.title = item.exit_ip + (tagText ? ' (' + tagText + ')' : '');
    } else {
      ipTd.append(el('span', item.preview ? '未连接' : '—', 'host-cell'));
    }

    const stTd = el('td', undefined, 'chk-cell-status');
    if (item.preview) {
      stTd.append(el('span', '规则预览', 'ms-badge ms-busy'));
    } else if (item.ok) {
      const cls = item.latency_ms < 250 ? 'ms-good' : item.latency_ms < 700 ? 'ms-warm' : 'ms-bad';
      const badge = el('span', item.latency_ms + ' ms', 'ms-badge mono ' + cls);
      badge.title = 'HTTP ' + item.status + ' · ' + item.latency_ms + ' ms';
      stTd.append(badge);
    } else {
      const badge = el('span', item.error || '失败', 'ms-badge ms-bad');
      badge.title = item.error || '访问失败';
      stTd.append(badge);
    }

    tr.append(siteTh, domTd, routeTd, ipTd, stTd);
    return tr;
  });
  $('check-rows').replaceChildren(...rows);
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
    if (checkReport.connected) parts.push(ex.proxy_ipv6_blocked ? 'IPv6 出站已阻断（仅限 IPv4）' : '提示：服务端未阻断 IPv6 出站');
    const summary = '分流检测已完成' + (parts.length ? '（' + parts.join('，') + '）' : '');
    log(summary, 'ok');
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

  // Preserve open <details> state across refreshes
  const openIds = new Set([...host.querySelectorAll('details[open]')].map(d => d.dataset.presetId));
  const nodes = available.map(p => {
    const isOn = enabled.has(p.id);
    const box = el('div', undefined, 'preset-rule-item');
    const top = el('div', undefined, 'preset-rule-top');
    const info = el('div', undefined, 'preset-rule-info');
    const titleRow = el('div', undefined, 'preset-rule-title-row');
    titleRow.append(
      el('span', p.name, 'preset-rule-name'),
      el('span', (p.domains?.length || 0) + ' 个主域名', 'preset-rule-count'),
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
      el('summary', '查看包含的域名规则（匹配全部子域名）'),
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
    toast('请先添加或输入要直连的进程（可点击「选择运行中的程序」或「浏览选择 .exe」）', 'warn');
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
  input.placeholder = '输入程序名或路径关键词筛选…';
  input.setAttribute('aria-describedby', 'proc-picker-help');
  searchWrap.append(lbl, input);

  const listEl = el('div', undefined, 'proc-picker-list');
  const help = el('p', '点击「添加」默认按程序名匹配并立即保存生效，可同时放行该程序启动的所有子进程。', 'note');
  help.id = 'proc-picker-help';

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
    '当前规则：' + Number(rules.domains || 0).toLocaleString() + ' 条域名 · ' +
    Number(rules.ip_prefixes || 0).toLocaleString() + ' 段 IP · ' +
    (rules.source === 'updated'
      ? '更新于 ' + new Date(rules.updated_at * 1000).toLocaleString('zh-CN')
      : '随版本内置') +
    '（MetaCubeX meta-rules-dat）';

  const mac = isMac();
  $('info-ports').textContent = status.socks ? ('SOCKS5 ' + status.socks + '  /  HTTP ' + status.http) : '—';
  if ($('info-tun-label')) $('info-tun-label').hidden = mac;
  if ($('info-tun')) $('info-tun').hidden = mac;
  if ($('btn-recover-proxy')) $('btn-recover-proxy').textContent = mac ? '恢复系统代理' : '恢复系统代理 / TUN';
  const traySettingBtn = document.querySelector('.close-action-btn[data-close-action="tray"]');
  if (traySettingBtn) traySettingBtn.textContent = mac ? '隐藏到后台' : '最小化至托盘';
  $('info-tun').textContent = !tun.supported
    ? '当前系统不支持'
    : !tun.assets_ready
    ? (tun.error || '缺少 TUN 组件')
    : tun.elevated ? '已具备管理员权限（可直接启用）' : '当前为普通权限（启用 TUN 需以管理员身份运行）';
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

// Theme management following modern-web-guidance (dark-mode & dark-mode-toggle)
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
  const sysLabel = '跟随系统（当前' + (darkMql.matches ? '深色' : '浅色') + '）';
  $('theme-system-btn').textContent = sysLabel;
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
      ? (pref.proxy_mode === 'global'
        ? 'TUN 虚拟网卡 · 全局代理'
        : 'TUN 虚拟网卡 · 绕过大陆')
      : (modeLabel + ' · 已启用系统代理');
    const msg = '已连接 ' + name + '（' + tunHint + '）';
    log(msg, 'ok');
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
  await refresh();
  if (!selected && servers.length) selected = servers[servers.length - 1].id;
}

// Native Modal Dialog + light-dismiss fallback when closedby is unsupported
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
    try { await bridge().Minimize(); } catch {}
  } else if (choice === 'quit') {
    try { await bridge().Quit(); } catch {}
  }
});

if (window.runtime?.EventsOn) {
  window.runtime.EventsOn('txlite:confirm-close', openCloseConfirmDialog);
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
    const btn = el('button', cfg.text, 'btn dialog-extra-btn' + (cfg.cls ? ' ' + cfg.cls : ''));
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
  m.style.left = Math.min(x, innerWidth - m.offsetWidth - 8) + 'px';
  m.style.top = Math.min(y, innerHeight - m.offsetHeight - 8) + 'px';
}
function closeMenu() { $('menu').hidden = true; }

function canBeChainLanding(s) {
  return !!s && s.protocol !== 'hysteria2' && s.protocol !== 'tuic';
}

function isProxyExitProto(s) {
  return !!s && (s.protocol === 'socks5' || s.protocol === 'http');
}

function protoLabelShort(proto) {
  const m = { txwarp: 'TXWarp', vless: 'REALITY', hysteria2: 'Hysteria 2', tuic: 'TUIC v5', anytls: 'AnyTLS', socks5: 'SOCKS5', http: 'HTTP' };
  return m[proto] || proto.toUpperCase();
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
    const frontId = existingFront || pickBestFront(hint.id)?.id || '';
    return { frontId, landingId: hint.id };
  }
  const active = servers.find(v => v.id === (status.node_id || selected || status.preferences?.selected_id));
  if (active && active.dialer_proxy_id && canBeChainLanding(active)) {
    return { frontId: active.dialer_proxy_id, landingId: active.id };
  }
  const chained = servers.find(v => v.dialer_proxy_id && canBeChainLanding(v));
  if (chained) {
    return { frontId: chained.dialer_proxy_id, landingId: chained.id };
  }
  const exitNode = servers.find(v => isProxyExitProto(v) && canBeChainLanding(v));
  if (exitNode) {
    return { frontId: pickBestFront(exitNode.id)?.id || '', landingId: exitNode.id };
  }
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
  if (!wasBusy) {
    busy = true;
    render();
  }
  try {
    if (connecting()) {
      try { await bridge().CancelConnect(); } catch {}
      for (let i = 0; i < 30; i++) {
        await new Promise(r => setTimeout(r, 50));
        try {
          status = await bridge().Status();
          if (!connecting()) break;
        } catch {
          break;
        }
      }
    }
    if (connected() && (connectNow || activeChainIncludes(landingId) || (frontId && activeChainIncludes(frontId)))) {
      await bridge().Disconnect();
    }
    await bridge().SetDialerProxy(landingId, frontId);
    probes.delete(landingId);
    await refresh();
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
    await refresh();
  }
}

function openChainWizard(hintId = '') {
  const landingPool = servers.filter(canBeChainLanding);
  if (servers.length < 2 || landingPool.length === 0) {
    const desc = servers.length < 2
      ? '链式代理需要至少 2 个节点：先经「① 前置节点」中转，再由「② 落地节点（如 SOCKS5 / HTTP）」访问网站。请先添加节点。'
      : '当前列表仅有 Hysteria 2 / TUIC 节点（它们仅可作为前置代理），请再添加 1 个 SOCKS5、HTTP、TXWarp、REALITY 或 AnyTLS 节点作为落地出口。';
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
  const frontRole = el('span', '① 前置（中转）', 'chain-flow-role');
  const frontName = el('span', '—', 'chain-flow-name');
  frontBox.append(frontRole, frontName);

  const landingBox = el('div', undefined, 'chain-flow-node landing');
  const landingRole = el('span', '② 落地（出口 IP）', 'chain-flow-role');
  const landingName = el('span', '—', 'chain-flow-name');
  landingBox.append(landingRole, landingName);

  track.append(localBox, el('span', '→', 'chain-flow-arrow'), frontBox, el('span', '→', 'chain-flow-arrow'), landingBox);
  const tip = el('p', undefined, 'chain-flow-tip');
  tip.innerHTML = '说明：网站最终看到的是 <strong>② 落地节点</strong> 的 IP，先选①再选②保存即可。';
  flowCard.append(track, tip);

  const step1 = el('div', undefined, 'chain-step-card');
  const frontLbl = el('label', '① 选择前置节点（负责连出去）');
  frontLbl.htmlFor = 'chain-front-select';
  const frontSel = el('select');
  frontSel.id = 'chain-front-select';
  frontSel.name = 'front_id';
  frontSel.setAttribute('aria-describedby', 'chain-wizard-help');
  step1.append(frontLbl, frontSel, el('p', '任何协议都能做前置（常用 TXWarp / REALITY / Hysteria 2 等中转）。', 'chain-step-sub'));

  const step2 = el('div', undefined, 'chain-step-card');
  const step2Head = el('div', undefined, 'chain-swap-row');
  const landingLbl = el('label', '② 选择落地节点（最终访问网站）');
  landingLbl.htmlFor = 'chain-landing-select';
  const swapBtn = el('button', '互换前置与落地', 'chain-mini-btn');
  swapBtn.type = 'button';
  swapBtn.title = '对调当前选择的前置节点与落地节点';
  step2Head.append(landingLbl, swapBtn);
  const landingSel = el('select');
  landingSel.id = 'chain-landing-select';
  landingSel.name = 'landing_id';
  landingSel.setAttribute('aria-describedby', 'chain-wizard-help');
  step2.append(step2Head, landingSel, el('p', '推荐将 SOCKS5 / HTTP 作为落地，也可选择其他 TCP 节点。', 'chain-step-sub'));

  const help = el('p', '已自动隐藏不可落地的协议（Hysteria 2 / TUIC）及会形成环路的选项；如当前正在连接，保存时会自动平滑切换。', 'note');
  help.id = 'chain-wizard-help';

  let curFront = defaults.frontId;
  let curLanding = defaults.landingId;

  const syncWizard = changed => {
    const validLandings = servers.filter(canBeChainLanding);
    if (!validLandings.some(v => v.id === curLanding)) {
      curLanding = validLandings[0]?.id || '';
    }
    landingSel.replaceChildren();
    for (const cand of validLandings) {
      const rec = isProxyExitProto(cand) ? ' · 推荐落地' : '';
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
    frontName.textContent = fObj ? (fObj.name + ' · ' + protoLabelShort(fObj.protocol)) : '未选择';
    landingName.textContent = lObj ? (lObj.name + ' · ' + protoLabelShort(lObj.protocol)) : '未选择';
    swapBtn.disabled = !fObj || !lObj || !canBeChainLanding(fObj) || fObj.id === lObj.id || wouldChainCycle(fObj.id, lObj.id);

    const clearBtn = $('chain-clear-btn');
    if (clearBtn) {
      clearBtn.hidden = !(lObj && lObj.dialer_proxy_id);
    }
    if (changed) $('dialog-error').textContent = '';
  };

  frontSel.onchange = () => {
    curFront = frontSel.value;
    syncWizard(true);
  };
  landingSel.onchange = () => {
    curLanding = landingSel.value;
    const lObj = servers.find(v => v.id === curLanding);
    if (lObj?.dialer_proxy_id) curFront = lObj.dialer_proxy_id;
    syncWizard(true);
  };
  swapBtn.onclick = () => {
    const oldFront = curFront;
    curFront = curLanding;
    curLanding = oldFront;
    syncWizard(true);
  };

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
    '链式代理设置（两步搞定）',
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
    // 若当前正在连接其他卡住的节点，允许直接双击/右键切换到新节点：先自动取消旧连接再切过去
    if (connecting()) {
      if (status.node_id === id) return;
      try { await bridge().CancelConnect(); } catch {}
      for (let i = 0; i < 40 && busy; i++) {
        await new Promise(r => setTimeout(r, 50));
      }
    }
    selected = id;
    return task('连接', () => connectTo(id));
  }
  if (cmd === 'chain') {
    return openChainWizard(id);
  }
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
      await refresh();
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
        await refresh();
      },
      '删除',
      true,
    );
  }
}

function openManualImport() {
  const t = el('textarea');
  t.placeholder = 'txwarp://…、vless://…、hysteria2://…、tuic://…、anytls://… 或：\nsocks5://账号:密码@IP:端口#我的落地\nhttp://IP:端口#HTTP代理\n可一次粘贴多个链接，每行一个';
  dialog('添加分享 / 代理链接', [field('分享或代理链接', t)], () => importText(t.value), '导入');
}

// Event bindings
for (const btn of document.querySelectorAll('.nav-item')) {
  btn.onclick = () => switchView(btn.dataset.view);
}

for (const btn of document.querySelectorAll('.seg-btn')) {
  btn.onclick = () => {
    const nextMode = btn.dataset.mode;
    const curMode = status.preferences?.proxy_mode === 'global' ? 'global' : 'bypass_cn';
    if (nextMode === curMode) return;
    const domains = (status.preferences?.direct_domains || []).join('\n');
    task('切换路由', async () => {
      await bridge().SaveProxyMode(nextMode, domains);
      const msg = '路由已切换为「' + modeNames[nextMode] + '」' + (connected() ? '（已即时生效并重置旧连接）' : '');
      log(msg, 'ok');
      toast(msg, 'ok');
    });
  };
}

$('tun-toggle').onchange = () => {
  const next = $('tun-toggle').checked;
  const tun = status.tun || {};
  task(next ? '开启 TUN' : '关闭 TUN', async () => {
    await bridge().SaveTUN(next);
    log(next ? '已启用 TUN 模式（可与绕过大陆或全局规则配合使用）' : '已关闭 TUN 模式', 'ok');
    if (next && tun.supported && !tun.elevated) {
      log('提示：TUN 模式需要管理员权限，请退出后右键「以管理员身份运行」', 'warn');
      toast('TUN 需以管理员身份运行后生效', 'warn');
    } else if (next && tun.supported && !tun.assets_ready) {
      log(tun.error || '缺少 TUN 组件，请完整解压客户端安装包', 'err');
      toast(tun.error || '缺少 TUN 组件', 'err');
    } else {
      toast(next ? '已开启 TUN（下次连接生效）' : '已关闭 TUN', 'ok');
    }
  });
};

$('connect-btn').onclick = () => task(connected() ? '断开' : '连接', async () => {
  if (connected()) {
    const hadProxy = status.system_proxy === true && status.system_proxy_taken !== true;
    const hadTun = status.tun_active === true;
    await bridge().Disconnect();
    const msg = hadTun ? '已断开，TUN 虚拟网卡与 DNS 已恢复' : hadProxy ? ('已断开，' + sysProxyLabel() + '已恢复') : '已断开连接';
    log(msg);
    toast(msg);
    return;
  }
  await connectTo(selected);
});
$('cancel-btn').onclick = () => bridge().CancelConnect().then(() => log('已取消连接', 'warn'));

$('rows').onclick = e => {
  const tr = e.target.closest('tr');
  if (tr) { selected = tr.dataset.id; render(); }
};
$('rows').ondblclick = e => {
  const tr = e.target.closest('tr');
  if (tr) command('connect', tr.dataset.id);
};
$('rows').oncontextmenu = e => {
  const tr = e.target.closest('tr');
  if (!tr) return;
  e.preventDefault();
  openMenu(tr.dataset.id, e.clientX, e.clientY);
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

$('probe-all').onclick = async () => {
  if (probeAllBusy || !servers.length) return;
  probeAllBusy = true;
  for (const s of servers) probes.set(s.id, { busy: true });
  render();
  log('正在并发测试全部服务器延迟…');
  try {
    for (const r of await bridge().ProbeAll()) {
      probes.set(r.id, r.error ? { error: r.error } : { ms: r.ms });
    }
    const ok = [...probes.values()].filter(p => p.ms !== undefined).length;
    const msg = '延迟测试完成：' + ok + ' / ' + servers.length + ' 个可用';
    log(msg, 'ok');
    toast(msg, 'ok');
  } catch (e) {
    const t = errText(e);
    log('测试延迟失败：' + t, 'err');
    toast('测试延迟失败：' + t, 'err');
  } finally {
    probeAllBusy = false;
    render();
  }
};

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
if ($('btn-pick-process')) {
  $('btn-pick-process').onclick = () => openProcessPicker();
}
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
  const msg = isMac() ? '已恢复 macOS 原有系统代理设置' : '已恢复 Windows 原有系统代理与 TUN 网络状态';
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

for (const btn of document.querySelectorAll('.close-action-btn')) {
  btn.onclick = async () => {
    const act = btn.dataset.closeAction;
    try {
      await bridge().SaveCloseAction(act);
      status.close_action = act;
      updateCloseActionButtons();
      const labels = { ask: '每次询问', tray: isMac() ? '隐藏到后台' : '最小化至托盘', quit: '断开并退出' };
      toast('关闭窗口行为已设为「' + (labels[act] || act) + '」', 'ok');
    } catch (e) {
      toast(errText(e), 'err');
    }
  };
}

$('btn-hide-tray').onclick = () => {
  bridge().Minimize().catch(() => {});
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
    const rows = [...$('rows').children].map(r => r.dataset.id);
    const i = rows.indexOf(selected);
    selected = rows[Math.max(0, Math.min(rows.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))] || selected;
    render();
  }
});

applyTheme(getStoredTheme());
log('客户端已就绪。支持导入 txwarp://、vless://、hysteria2://、tuic://、anytls://、socks5:// 及 http(s):// 链接；可右键节点配置前置链式代理。');
refresh();
setInterval(() => { if (!busy) refresh(); }, 1000);
