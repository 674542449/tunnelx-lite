'use strict';
const $ = id => document.getElementById(id);
let prev = null, polling = null, latestLinks = [];

function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function bytes(n) { n = Math.max(0, Number(n) || 0); const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + ' ' + u[i]; }
function duration(s) { const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return d ? d + ' 天 ' + h + ' 小时' : h ? h + ' 小时 ' + m + ' 分' : m + ' 分钟'; }
function notice(text, error = false) { const n = $('notice'); n.textContent = text || ''; n.hidden = !text; n.className = 'notice' + (error ? ' error' : ''); }

async function api(path, body) {
  const opts = { credentials: 'same-origin', cache: 'no-store', headers: {} };
  if (body !== undefined) { opts.method = 'POST'; opts.headers['Content-Type'] = 'application/json'; opts.headers['X-TXL'] = '1'; opts.body = JSON.stringify(body); }
  const r = await fetch('api/' + path, opts);
  if (r.status === 401 && path !== 'login') { showLogin(); throw Error('请先登录'); }
  const data = r.headers.get('Content-Type')?.includes('json') ? await r.json() : null;
  if (!r.ok) throw Error(data?.error || ('请求失败（HTTP ' + r.status + '）'));
  return data;
}

function showLogin() { clearInterval(polling); polling = null; $('app').hidden = true; $('login').hidden = false; $('password').focus(); }
async function showApp() { $('login').hidden = true; $('app').hidden = false; await Promise.all([refreshStatus(), loadLinks(), loadSubscriptions(), loadSettings(), loadLogs()]); clearInterval(polling); polling = setInterval(() => refreshStatus().catch(() => {}), 3000); }

async function refreshStatus() {
  const s = await api('status');
  $('server-name').textContent = s.name; $('version').textContent = s.version; $('state-dot').className = 'dot ' + (s.proxy_error ? 'bad' : 'ok');
  if (s.proxy_error) notice(s.proxy_error, true);
  $('uptime').textContent = duration(s.uptime); $('active').textContent = s.active;
  $('up').textContent = bytes(s.uploaded); $('down').textContent = bytes(s.downloaded);
  const now = Date.now();
  if (prev && now > prev.at) { const sec = (now - prev.at) / 1000; $('up-rate').textContent = bytes((s.uploaded - prev.up) / sec) + '/s'; $('down-rate').textContent = bytes((s.downloaded - prev.down) / sec) + '/s'; }
  prev = { at: now, up: s.uploaded, down: s.downloaded };
  const sys = s.system || {}, rows = [
    ['操作系统', sys.os || '—'], ['内核版本', sys.kernel || '—'], ['系统负载', sys.load || '—'],
    ['内存占用', sys.mem_total ? bytes(sys.mem_total - sys.mem_available) + ' / ' + bytes(sys.mem_total) : '—'],
    ['磁盘占用', sys.disk_total ? bytes(sys.disk_total - sys.disk_free) + ' / ' + bytes(sys.disk_total) : '—'],
    ['拥塞控制', (sys.congestion || '—') + (sys.qdisc ? ' + ' + sys.qdisc : '')],
    ['公网 IPv4', s.ipv4 || '未检测到'], ['公网 IPv6', s.ipv6 || '未检测到'],
    ['TXWarp', s.warp_enabled ? (s.port + ' / TCP（已启用 · TCP + UDP）') : '已停用'],
    ['VLESS + REALITY', s.vless_enabled ? (s.vless_port + ' / TCP（SNI: ' + (s.reality_sni || 'itunes.apple.com') + ' · TCP + UDP/XUDP）') : '已停用'],
    ['Hysteria 2', s.hy2_enabled ? (s.hy2_port + ' / UDP' + (s.hy2_obfs ? ' · ' + s.hy2_obfs : ' · 原生 UDP')) : '已停用'],
    ['TUIC v5', s.tuic_enabled ? (s.tuic_port + ' / UDP（原生 UDP）') : '已停用'],
    ['AnyTLS', s.anytls_enabled ? (s.anytls_port + ' / TCP（TLS SNI: ' + (s.tls_sni || 'bing.com') + ' · TCP + UoT UDP）') : '已停用'],
    ['管理面板端口', s.panel_port + ' / TCP'],
    ['入站监听方式', { '': '双栈监听（IPv4 + IPv6）', ipv4: '仅限 IPv4', ipv6: '仅限 IPv6' }[s.inbound || '']],
    ['出站连接策略', '仅限 IPv4（固定）'],
  ];
  $('system').replaceChildren(...rows.flatMap(([k, v]) => [el('dt', k), el('dd', v)]));
}

async function loadLinks() {
  const links = await api('links');
  latestLinks = links;
  $('copy-all-links').hidden = !links.length;
  if (!links.length) { $('links').replaceChildren(el('p', '未检测到公网地址，请在服务设置中填写自定义分享地址。', 'muted')); return; }
  $('links').replaceChildren(...links.map((l, i) => {
    const row = el('div', undefined, 'link'), code = el('code', l.url), buttons = el('div', undefined, 'buttons');
    code.title = l.url;
    const copy = el('button', '复制'), qr = el('button', '二维码');
    copy.type = qr.type = 'button';
    copy.onclick = async () => { try { await navigator.clipboard.writeText(l.url); notice('已复制 ' + l.label + ' 分享链接'); } catch { prompt('请复制以下分享链接：', l.url); } };
    qr.onclick = () => { const old = row.querySelector('img'); if (old) { old.remove(); return; } const img = el('img', undefined, 'qr'); img.alt = l.label + ' 二维码'; img.src = 'api/qr?i=' + i + '&t=' + Date.now(); row.append(img); };
    buttons.append(copy, qr); row.append(el('span', l.label, 'tag'), code, buttons); return row;
  }));
}

async function loadSubscriptions() {
  const subs = await api('subscriptions');
  const wrap = $('subscriptions-wrap');
  if (!subs.length) { wrap.hidden = true; $('subscriptions').replaceChildren(); return; }
  wrap.hidden = false;
  $('subscriptions').replaceChildren(...subs.map((s, i) => {
    const row = el('div', undefined, 'link'), code = el('code', s.url), buttons = el('div', undefined, 'buttons');
    code.title = s.url;
    const copy = el('button', '复制订阅'), qr = el('button', '二维码');
    copy.type = qr.type = 'button';
    copy.onclick = async () => { try { await navigator.clipboard.writeText(s.url); notice('已复制 ' + s.label); } catch { prompt('请复制以下 Clash Verge 订阅链接：', s.url); } };
    qr.onclick = () => { const old = row.querySelector('img'); if (old) { old.remove(); return; } const img = el('img', undefined, 'qr'); img.alt = s.label + ' 二维码'; img.src = 'api/qr?sub=' + i + '&t=' + Date.now(); row.append(img); };
    buttons.append(copy, qr); row.append(el('span', s.label, 'tag'), code, buttons); return row;
  }));
}

async function loadSettings() {
  const s = await api('settings'), f = $('settings');
  f.name.value = s.name;
  f.warp_enabled.value = s.warp_enabled === false ? 'false' : 'true';
  f.port.value = s.port ?? 0;
  f.reality_enabled.value = s.reality_enabled === false ? 'false' : 'true';
  f.vless_port.value = s.vless_port ?? 0;
  f.hy2_enabled.value = s.hy2_enabled === false ? 'false' : 'true';
  f.hy2_port.value = s.hy2_port ?? 0;
  f.hy2_obfs.value = s.hy2_obfs || '';
  f.tuic_enabled.value = s.tuic_enabled === false ? 'false' : 'true';
  f.tuic_port.value = s.tuic_port ?? 0;
  f.anytls_enabled.value = s.anytls_enabled === false ? 'false' : 'true';
  f.anytls_port.value = s.anytls_port ?? 0;
  f.reality_sni.value = s.reality_sni || '';
  f.tls_sni.value = s.tls_sni || 'bing.com';
  f.inbound.value = s.inbound || '';
  f.outbound_ip.value = 'ipv4';
  f.bandwidth_mbps.value = Number(s.bandwidth_mbps) > 0 ? Number(Number(s.bandwidth_mbps).toFixed(4)) : 0;
  f.hosts.value = (s.hosts || []).join('\n');
}

async function loadLogs() { const lines = await api('logs'); $('logs').textContent = lines.length ? lines.slice(-200).join('\n') : '暂无日志'; $('logs').scrollTop = $('logs').scrollHeight; }

async function afterChange(result) {
  notice(result.message || '已保存');
  if (result.restart) { $('state-dot').className = 'dot bad'; setTimeout(() => { prev = null; Promise.all([refreshStatus(), loadLinks(), loadSubscriptions(), loadSettings()]).catch(e => notice('服务重启中，请稍后刷新页面：' + e.message, true)); }, 4000); }
  else await Promise.all([loadLinks(), loadSubscriptions(), loadSettings()]);
}
async function guard(button, fn) { button.disabled = true; try { await fn(); } catch (e) { notice(e.message, true); } finally { button.disabled = false; } }

$('login-form').onsubmit = async e => { e.preventDefault(); $('login-error').textContent = ''; try { await api('login', { password: $('password').value }); $('password').value = ''; await showApp(); } catch (err) { $('login-error').textContent = err.message; } };
$('settings').onsubmit = e => {
  e.preventDefault();
  const f = e.target;
  guard(f.querySelector('button'), async () => afterChange(await api('settings', {
    name: f.name.value,
    warp_enabled: f.warp_enabled.value === 'true',
    port: Number(f.port.value),
    reality_enabled: f.reality_enabled.value === 'true',
    vless_port: Number(f.vless_port.value),
    hy2_enabled: f.hy2_enabled.value === 'true',
    hy2_port: Number(f.hy2_port.value),
    hy2_obfs: f.hy2_obfs.value,
    tuic_enabled: f.tuic_enabled.value === 'true',
    tuic_port: Number(f.tuic_port.value),
    anytls_enabled: f.anytls_enabled.value === 'true',
    anytls_port: Number(f.anytls_port.value),
    reality_sni: f.reality_sni.value.trim(),
    tls_sni: f.tls_sni.value.trim(),
    inbound: f.inbound.value,
    outbound_ip: 'ipv4',
    bandwidth_mbps: Number(f.bandwidth_mbps.value),
    hosts: f.hosts.value.split(/\s+/).filter(Boolean),
  })));
};
$('password-form').onsubmit = e => { e.preventDefault(); const f = e.target; guard(f.querySelector('button'), async () => { await api('password', { current: f.current.value, new: f.new.value }); f.reset(); notice('面板密码已修改，其他已登录会话需重新登录'); }); };
$('reset-token').onclick = e => { if (!confirm('重置全部协议密钥后，原有分享链接将立即失效，客户端需重新导入新链接。是否确认重置？')) return; guard(e.target, async () => afterChange(await api('token/reset', {}))); };
$('reset-traffic').onclick = e => { if (!confirm('是否确认清零累计流量统计数据？')) return; guard(e.target, async () => { notice((await api('traffic/reset', {})).message); prev = null; await refreshStatus(); }); };
$('restart').onclick = e => { if (!confirm('是否确认重启服务？现有连接将短暂中断。')) return; guard(e.target, async () => afterChange(await api('restart', {}))); };
$('copy-all-links').onclick = async () => {
  if (!latestLinks.length) return;
  const text = latestLinks.map(l => l.url).join('\n');
  try { await navigator.clipboard.writeText(text); notice('已一次复制全部 ' + latestLinks.length + ' 条协议分享链接'); }
  catch { prompt('请复制以下全部协议分享链接：', text); }
};
$('refresh-logs').onclick = e => guard(e.target, loadLogs);
$('logout').onclick = async () => { try { await api('logout', {}); } catch {} showLogin(); };

api('status').then(showApp).catch(() => showLogin());
