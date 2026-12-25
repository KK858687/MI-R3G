(() => {
  'use strict';

  const DEMO = new URLSearchParams(window.location.search).get('demo') === '1';
  const API = '/cgi-bin/r3g-api';
  const POLL_MS = 5000;
  const MAX_BODY = 16384;
  const MAX_LEASES = 64;
  const MAX_DHCP_SERVERS = 8;
  const MAX_ROUTES = 32;
  const MAX_DNS_RULES = 32;
  const MAX_DDNS_SERVICES = 8;
  const DDNS_PROVIDERS = [
    ['cloudflare', 'Cloudflare'], ['3322', '3322'], ['oray', '花生壳'],
    ['dnspod', 'DNSPod'], ['aliyun', '阿里云'], ['custom', '自定义']
  ];
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const CONFIG_VIEWS = ['network', 'dns', 'ddns', 'vlan', 'ipv6', 'static-routes', 'wifi', 'dhcp', 'dhcp-static', 'dhcp-blacklist', 'dhcp-clients', 'firewall', 'system'];
  const PAGES = {
    overview: ['运行概览', '设备状态与网络活动，一目了然。'],
    traffic: ['实时流量', '轻量采样，了解每一条连接的流动。'],
    network: ['网络设置', '管理 WAN、LAN 与 IPv6 连接。'],
    dns: ['DNS 加速', '先使用 dnsmasq；仅在固件契约可用时启用 SmartDNS。'],
    ddns: ['动态 DNS', '仅在设备返回明确 DDNS 契约与可用服务商时管理动态域名。'],
    vlan: ['端口VLAN', '管理 LAN 与 WAN 物理端口的二层配置。'],
    ipv6: ['IPv6设置', '分别配置 WAN 获取方式与 LAN IPv6 通告。'],
    routes: ['IPv4/IPv6路由表', '只读查看设备当前返回的 IPv4 与 IPv6 路由状态。'],
    'static-routes': ['静态路由', '管理明确配置的 IPv4 与 IPv6 静态路由。'],
    wifi: ['无线网络', '让每一台设备，连接得恰到好处。'],
    dhcp: ['DHCP服务器', '管理 DHCP 服务实例、地址池与服务状态。'],
    'dhcp-static': ['DHCP静态分配', '为常用设备保留地址，保留当前 DHCP 服务与黑名单设置。'],
    'dhcp-blacklist': ['DHCP黑名单', '按客户端 MAC 地址管理 IPv4 DHCP 与 IPv6 DHCPv6 黑名单。'],
    'dhcp-clients': ['DHCP客户端', '查看真实租约与静态分配记录，快捷操作先存入 DHCP 草稿。'],
    firewall: ['防火墙与加速', '保持安全边界，按需释放转发性能。'],
    system: ['系统设置', '设备身份、时区与管理员安全。'],
    logs: ['系统日志', '在设备的运行记录里，找到线索。'],
    reboot: ['重启设备', '计划一次维护，让设备重新开始。']
  };
  const $ = id => document.getElementById(id);
  const all = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const formId = key => (key === 'static-routes' ? 'routes' : key) + '-form';
  const configForm = key => $(formId(key));
  const str = value => value === undefined || value === null ? '' : String(value);
  const text = (id, value, fallback = '—') => { $(id).textContent = str(value) || fallback; };
  const number = value => value !== null && value !== '' && value !== undefined && Number.isFinite(Number(value)) ? Number(value) : null;
  const bytesOf = value => new TextEncoder().encode(value).length;
  const validAdminPassword = value => bytesOf(value) >= 12 && bytesOf(value) <= 128 && !/[:\u0000-\u001f\u007f-\u009f]/.test(value);
  const clone = value => JSON.parse(JSON.stringify(value));
  const validIPv4 = value => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(value) && value.split('.').every(part => Number(part) <= 255 && (part.length === 1 || part[0] !== '0'));
  const validMac = value => /^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/i.test(value) && value.toUpperCase() !== '00:00:00:00:00:00' && !(parseInt(value.slice(0, 2), 16) & 1);
  const validInterfaceName = value => /^[A-Za-z0-9_.-]{1,15}$/.test(value);
  function ipv6Words(value) {
    if (typeof value !== 'string' || !value || value.includes('%')) return null;
    let source = value;
    if (source.includes('.')) {
      const split = source.lastIndexOf(':');
      if (split < 0) return null;
      const ipv4 = source.slice(split + 1);
      if (!validIPv4(ipv4)) return null;
      const octets = ipv4.split('.').map(Number);
      source = source.slice(0, split) + ':' + ((octets[0] << 8) | octets[1]).toString(16) + ':' + ((octets[2] << 8) | octets[3]).toString(16);
    }
    const halves = source.split('::');
    if (halves.length > 2) return null;
    const parseHalf = half => {
      if (!half) return [];
      const parts = half.split(':');
      if (parts.some(part => !/^[0-9a-f]{1,4}$/i.test(part))) return null;
      return parts.map(part => parseInt(part, 16));
    };
    const left = parseHalf(halves[0]);
    if (!left) return null;
    if (halves.length === 1) return left.length === 8 ? left : null;
    const right = parseHalf(halves[1]);
    if (!right || left.length + right.length >= 8) return null;
    return [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  }
  const validIPv6 = value => Boolean(ipv6Words(value));
  const validUnicastIPv6 = value => {
    const words = ipv6Words(value);
    return Boolean(words && words.some(word => word !== 0) && words[0] !== 0xff00 && (words[0] & 0xff00) !== 0xff00);
  };
  const listAddresses = value => (Array.isArray(value) ? value : [value]).map(str).map(item => item.trim()).filter(Boolean);
  const addresses = value => listAddresses(value).join(' · ') || '未分配';
  const secureTransport = () => DEMO || window.location.protocol === 'https:';
  const online = () => DEMO || navigator.onLine !== false;
  const modeText = (device, demo) => DEMO ? demo : device;

  const state = {
    session: null, epoch: 0, view: 'overview', viewEpoch: 0, ready: new Set(), dirty: new Set(), config: {},
    authBusy: false, writing: false, macCloneBusy: false, dialogOpen: false, dialogResolve: null, rebooting: false,
    status: null, statusEpoch: 0, lastUpdated: null, statusError: '', statusPromise: null, statusController: null, statusTimer: null,
    viewController: null, viewLoading: false, logs: [], logsTimer: null, logsBusy: false,
    legacyPending: false,
    wifiRows: [], leaseRows: [], dhcpServerRows: [], dhcpInterfaces: [], blacklistRows: { ipv4: [], ipv6: [] },
    ddnsRows: [], ddnsProviders: [], ddnsDraft: [], ddnsEditor: null,
    dhcpClientDraft: null, dhcpClientRows: [], dhcpClientNames: new Map(),
    vlanRows: [], vlanTab: 'wan', dnsRows: [], routeRows: [], routeInterfaces: [], routeCounter: 0, routeTab: 'ipv4', routeEditorBody: null, dhcpBlacklistTab: 'ipv4',
    dhcpServerCounter: 0, dhcpActiveServer: null, chartNodes: [], demoSeeded: false,
    traffic: { previous: new Map(), rates: new Map(), samples: [], device: '', note: '' },
    lastInteraction: Date.now(), idleTimer: null, controllers: new Set()
  };

  class ApiError extends Error {
    constructor(code, message, status = 0) { super(message); this.name = 'ApiError'; this.code = code; this.status = status; }
  }
  class ValidationError extends Error { constructor(message) { super(message); this.name = 'ValidationError'; } }

  async function api(action, options = {}) {
    const method = options.method || 'GET';
    const headers = { Accept: 'application/json' };
    let body;
    if (method === 'POST') {
      if (!secureTransport()) throw new ApiError('HTTPS_REQUIRED', '管理写入与登录必须使用 HTTPS，请核验设备证书后重新访问。');
      if (!online()) throw new ApiError('OFFLINE', '浏览器当前离线，未发送写入请求。');
      body = JSON.stringify(options.body || {});
      if (bytesOf(body) > MAX_BODY) throw new ApiError('BODY_TOO_LARGE', '配置超过 16,384 字节，请减少静态租约或配置内容后重试。');
      headers['Content-Type'] = 'application/json';
      headers['X-R3G-Request'] = '1';
    }
    if (state.session && state.session.authenticated) headers['X-CSRF-Token'] = state.session.csrf;
    if (DEMO) return demoRequest(action, method, options.body || {});
    const controller = new AbortController();
    let timedOut = false;
    const abort = () => controller.abort();
    if (options.signal) {
      if (options.signal.aborted) controller.abort();
      else options.signal.addEventListener('abort', abort, { once: true });
    }
    if (!options.keepOnSessionReset) state.controllers.add(controller);
    const timeout = window.setTimeout(() => { timedOut = true; controller.abort(); }, options.timeout || 12000);
    try {
      const response = await fetch(API + '?action=' + encodeURIComponent(action), {
        method, credentials: 'same-origin', cache: 'no-store', redirect: 'error', headers, body, signal: controller.signal
      });
      const raw = await response.text();
      if (raw.length > 2097152) throw new ApiError('RESPONSE_TOO_LARGE', '设备响应过大，已停止处理。', response.status);
      let result;
      try { result = JSON.parse(raw); }
      catch (_) { throw new ApiError('INVALID_RESPONSE', '设备未返回有效 JSON。请检查 API 路径、HTTPS 会话与服务状态。', response.status); }
      if (!result || typeof result !== 'object' || typeof result.ok !== 'boolean') throw new ApiError('INVALID_RESPONSE', '设备响应格式不符合接口约定。', response.status);
      if (!response.ok || !result.ok) {
        const error = result.error || {};
        throw new ApiError(str(error.code) || 'HTTP_' + response.status, str(error.message).slice(0, 500) || '设备拒绝了请求。', response.status);
      }
      return result.data;
    } catch (error) {
      if (error.name === 'AbortError') throw new ApiError(timedOut ? 'TIMEOUT' : 'ABORTED', timedOut ? '设备响应超时，请检查连接后重试。' : '请求已取消。');
      if (error instanceof ApiError) {
        if (['APPLY_PENDING', 'APPLY_RECOVERING'].includes(str(error.code).toUpperCase())) {
          state.legacyPending = true;
          updateConnection();
        }
        throw error;
      }
      throw new ApiError('NETWORK_ERROR', '无法连接设备，请检查局域网、HTTPS 地址与浏览器证书状态。');
    } finally {
      window.clearTimeout(timeout);
      state.controllers.delete(controller);
      if (options.signal) options.signal.removeEventListener('abort', abort);
    }
  }

  function flash(message, kind = 'info', linkIP = '') {
    const content = $('notice-text');
    content.replaceChildren(document.createTextNode(message));
    if (validIPv4(linkIP)) {
      content.append(document.createTextNode(' '));
      content.append(managementLink(linkIP));
    }
    $('notice').className = 'notice notice-' + kind;
    $('notice').hidden = false;
    $('notice').setAttribute('role', kind === 'error' ? 'alert' : 'status');
  }

  function managementLink(ip) {
    const link = document.createElement('a');
    link.href = 'https://' + ip + '/';
    link.textContent = 'https://' + ip + '/';
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    return link;
  }

  function authMessage(message) { $('auth-message').textContent = message; $('auth-message').hidden = !message; }
  function clearSecrets(root = document) { all('[data-secret]', root).forEach(input => { input.value = ''; }); }
  function authError(error) { return error.status === 401 || ['UNAUTHORIZED', 'UNAUTHENTICATED', 'NOT_AUTHENTICATED', 'AUTH_REQUIRED', 'AUTH', 'LOGIN_REQUIRED', 'SESSION_EXPIRED', 'SESSION_INVALID', 'NO_SESSION'].includes(str(error.code).toUpperCase()); }
  function describeError(error) { return error.message + (error.code ? ' [' + error.code + ']' : ''); }
  function handleError(error, context = '') {
    if (error.code === 'ABORTED') return;
    if (authError(error) && state.session && state.session.authenticated) {
      showAuth({ authenticated: false, needs_password: false }, modeText('管理员会话已失效，请重新登录。', '本地演示会话已失效，请重新登录演示；不会操作设备。'));
      return;
    }
    flash((context ? context + '：' : '') + describeError(error), 'error');
  }

  function formatBytes(value) {
    let n = number(value);
    if (n === null || n < 0) return '—';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let unit = 0;
    while (n >= 1024 && unit < units.length - 1) { n /= 1024; unit++; }
    return (unit === 0 ? Math.round(n) : n.toFixed(n < 10 ? 2 : 1)) + ' ' + units[unit];
  }
  function formatRate(value) {
    let n = number(value);
    if (n === null || n < 0) return '—';
    const units = ['b/s', 'kb/s', 'Mb/s', 'Gb/s'];
    let unit = 0;
    while (n >= 1000 && unit < units.length - 1) { n /= 1000; unit++; }
    return (unit === 0 ? Math.round(n) : n.toFixed(n < 10 ? 2 : 1)) + ' ' + units[unit];
  }
  function formatDuration(value) {
    const n = number(value);
    if (n === null || n < 0) return '—';
    const seconds = Math.floor(n);
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor(seconds % 86400 / 3600);
    const minutes = Math.floor(seconds % 3600 / 60);
    if (days) return days + ' 天 ' + hours + ' 时 ' + minutes + ' 分';
    if (hours) return hours + ' 时 ' + minutes + ' 分';
    return minutes + ' 分 ' + seconds % 60 + ' 秒';
  }
  function expiry(value) {
    if (value === 'infinite' || value === 0 || value === '0' || value === -1) return '永久';
    let n = number(value);
    if (n === null) return str(value) || '—';
    if (n > 1000000000) n -= Date.now() / 1000;
    return n <= 0 ? '已到期' : formatDuration(n);
  }
  function timeLabel(date = new Date()) { return date.toLocaleTimeString('zh-CN', { hour12: false }); }
  function formatLocalTime(value) {
    if (number(value) === null) return str(value) || '—';
    const date = new Date(Number(value) * 1000);
    return Number.isFinite(date.getTime()) ? date.toLocaleString('zh-CN', { hour12: false }) : '—';
  }
  function cell(value, className = '') { const td = document.createElement('td'); td.textContent = str(value) || '—'; if (className) td.className = className; return td; }
  function emptyRow(body, columns, message) { const tr = document.createElement('tr'); const td = cell(message, 'table-empty'); td.colSpan = columns; tr.append(td); body.replaceChildren(tr); }
  function inputValue(id, value) { $(id).value = str(value); }
  function fail(condition, message, element, networkTab) {
    if (condition) return;
    if (networkTab) setNetworkTab(networkTab);
    const vlanRow = state.vlanRows.find(row => element && [row.enabled, row.vid, row.ipaddr, row.netmask, row.macaddr].includes(element));
    if (vlanRow) setVlanTab(vlanRow.id);
    const server = state.dhcpServerRows.find(row => all('input,select,button', row.panel).includes(element));
    if (server) setDhcpServerTab(server);
    if (element) { element.focus(); element.setAttribute('aria-invalid', 'true'); element.addEventListener('input', () => element.removeAttribute('aria-invalid'), { once: true }); }
    throw new ValidationError(message);
  }

  function stopTimers() {
    ['statusTimer', 'logsTimer', 'idleTimer'].forEach(key => { window.clearTimeout(state[key]); state[key] = null; });
  }
  function resetSessionState() {
    state.epoch++;
    state.viewEpoch++;
    stopTimers();
    state.controllers.forEach(controller => controller.abort());
    if (state.statusController) state.statusController.abort();
    if (state.viewController) state.viewController.abort();
    state.viewLoading = false;
    state.statusPromise = null;
    state.legacyPending = false;
    state.ready.clear();
    state.dirty.clear();
    state.config = {};
    state.dhcpInterfaces = [];
    state.dhcpClientDraft = null;
    state.dhcpClientRows = [];
    state.dhcpClientNames = new Map();
    state.ddnsRows = [];
    state.ddnsProviders = [];
    state.ddnsDraft = [];
    state.ddnsEditor = null;
    state.routeInterfaces = [];
    state.dnsRows = [];
    state.authBusy = false;
    $('auth-form').removeAttribute('aria-busy');
    CONFIG_VIEWS.forEach(key => {
      const submit = configForm(key).querySelector('button[type="submit"]');
      if (submit.dataset.idleText) submit.textContent = submit.dataset.idleText;
    });
    all('[data-clone-mac]').forEach(button => { button.textContent = '克隆客户端 MAC'; });
    state.writing = false;
    state.macCloneBusy = false;
    state.rebooting = false;
    state.status = null;
    state.statusError = '';
    state.lastUpdated = null;
    state.traffic.previous.clear();
    state.traffic.rates.clear();
    state.traffic.samples = [];
    state.traffic.device = '';
    state.traffic.note = '';
    state.demoSeeded = false;
    state.logs = [];
    state.logsBusy = false;
    if (state.dialogResolve) finishDialog(false);
    clearSecrets();
    $('notice').hidden = true;
    resetReadouts();
  }

  function showAuth(session, message = '') {
    resetSessionState();
    state.session = session;
    $('app-shell').hidden = true;
    $('auth-screen').hidden = false;
    $('auth-form').hidden = false;
    $('auth-retry').hidden = true;
    const setup = Boolean(session.needs_password);
    $('auth-heading').textContent = modeText(setup ? '为设备设置第一个密码' : '欢迎回来', setup ? '本地演示 · 首次设密' : '本地演示 · 登录');
    $('auth-description').textContent = modeText(setup ? '此设备尚无管理员密码。请先设置密码，再进入管理界面。' : '输入管理员密码，登录本地管理控制台。', '仅演示本页交互，不会设置或验证设备密码。请勿输入真实密码。');
    $('auth-password-label').textContent = setup ? '新管理员密码' : '管理员密码';
    $('auth-confirm-row').hidden = !setup;
    $('auth-confirm').required = setup;
    $('auth-confirm').disabled = !setup;
    $('auth-password').minLength = 1;
    $('auth-password').maxLength = 128;
    $('auth-password').autocomplete = setup ? 'new-password' : 'current-password';
    $('auth-confirm').minLength = 1;
    $('auth-confirm').maxLength = 128;
    $('auth-password-help').textContent = modeText(setup ? 'UTF-8 编码 12–128 字节，不能含冒号或控制字符。密码不会回填或写入浏览器存储。' : '闲置会话会自动退出。请确认 HTTPS 地址及设备证书。', setup ? '演示输入仍需为 UTF-8 编码 12–128 字节，不含冒号或控制字符；不会保存密码。' : '填写任意非空演示密码即可，不验证设备密码，也不保存输入。');
    $('auth-submit').textContent = modeText(setup ? '设置密码并登录' : '登录', setup ? '演示设密并登录' : '登录本地演示');
    $('auth-submit').disabled = !secureTransport();
    authMessage(message || (!secureTransport() ? '真实设备仅允许 HTTPS 登录。请使用 HTTPS 管理地址并核验浏览器证书；开发预览请显式使用 ?demo=1。' : ''));
    document.title = (setup ? '首次设密' : '管理员登录') + ' · R3G Lite';
  }

  async function bootstrap() {
    resetSessionState();
    state.session = null;
    const epoch = state.epoch;
    $('app-shell').hidden = true;
    $('auth-screen').hidden = false;
    $('auth-form').hidden = true;
    $('auth-retry').hidden = true;
    $('auth-heading').textContent = modeText('正在连接设备', '正在打开本地演示');
    $('auth-description').textContent = modeText('正在检查管理员会话，请稍候。', '正在读取本页内存中的演示会话，不会连接设备。');
    authMessage('');
    try {
      const session = await api('session');
      if (epoch !== state.epoch) return;
      if (session && session.authenticated) await authenticated(session);
      else showAuth(session || { authenticated: false, needs_password: false });
    } catch (error) {
      if (epoch !== state.epoch || error.code === 'ABORTED') return;
      $('auth-heading').textContent = '暂时无法连接设备';
      $('auth-description').textContent = '未使用任何替代或演示数据。请检查设备、局域网与 HTTPS 服务。';
      $('auth-retry').hidden = false;
      authMessage(describeError(error));
    }
  }

  async function authenticated(session) {
    if (!session.csrf || typeof session.csrf !== 'string') throw new ApiError('INVALID_SESSION', '设备未提供有效 CSRF 会话令牌，请检查后端服务。');
    resetSessionState();
    state.session = session;
    state.lastInteraction = Date.now();
    const epoch = state.epoch;
    $('auth-screen').hidden = true;
    $('app-shell').hidden = false;
    $('session-timeout').textContent = Math.round((number(session.timeout) || 900) / 60) + ' 分钟闲置退出';
    $('footer-mode').textContent = DEMO ? '演示数据（非设备） · 本页内存' : '实时设备数据 · 5 秒采样';
    text('header-hostname', '正在读取');
    text('header-model', '设备管理控制台');
    updateConnection();
    if (DEMO) seedDemoTraffic();
    await Promise.all([navigate(state.view, { initial: true }), refreshStatus()]);
    if (epoch === state.epoch) { scheduleStatus(); scheduleIdle(); }
  }

  async function login(event) {
    event.preventDefault();
    if (state.authBusy || !secureTransport()) return;
    const setup = Boolean(state.session && state.session.needs_password);
    const password = $('auth-password').value;
    const confirm = $('auth-confirm').value;
    if (setup && (!validAdminPassword(password) || password !== confirm)) { authMessage('请使用 UTF-8 编码 12–128 字节且不含冒号或控制字符的密码，两次输入须一致。'); return; }
    state.authBusy = true;
    $('auth-submit').disabled = true;
    $('auth-submit').textContent = setup ? '正在设置…' : '正在登录…';
    $('auth-form').setAttribute('aria-busy', 'true');
    authMessage('');
    const epoch = state.epoch;
    try {
      const session = await api(setup ? 'setup' : 'login', { method: 'POST', body: setup ? { password, confirm } : { password } });
      if (epoch !== state.epoch) return;
      if (!session || !session.authenticated) throw new ApiError('INVALID_SESSION', '登录响应未包含有效的管理员会话。');
      await authenticated(session);
    } catch (error) { if (epoch === state.epoch) authMessage(describeError(error)); }
    finally {
      // A cancelled login must not clear or unlock a newer login form.
      if (epoch === state.epoch) {
        clearSecrets($('auth-form'));
        state.authBusy = false;
        $('auth-submit').disabled = !secureTransport();
        $('auth-submit').textContent = modeText(setup ? '设置密码并登录' : '登录', setup ? '演示设密并登录' : '登录本地演示');
        $('auth-form').removeAttribute('aria-busy');
      }
    }
  }

  function scheduleIdle() {
    window.clearTimeout(state.idleTimer);
    if (!state.session || !state.session.authenticated) return;
    const remaining = (number(state.session.timeout) || 900) * 1000 - (Date.now() - state.lastInteraction);
    if (remaining <= 0) {
      // Best-effort invalidate the server cookie; never retry an application write.
      const logout = api('logout', { method: 'POST', body: {}, keepOnSessionReset: true }).catch(() => {});
      showAuth({ authenticated: false, needs_password: false }, modeText('闲置时间已达到会话限制，请重新登录。', '本地演示会话因闲置退出。仅清除本页会话，不会操作设备；可重新登录演示。'));
      void logout;
      return;
    }
    state.idleTimer = window.setTimeout(scheduleIdle, Math.min(remaining, 30000));
  }

  function updateConnection() {
    const offline = !online();
    const stale = Boolean(state.statusError);
    $('header-dot').className = 'small-dot ' + (offline || stale || state.rebooting ? 'is-offline' : 'is-online');
    text('header-state', offline ? '浏览器离线' : state.rebooting ? DEMO ? '模拟重启' : '设备重启中' : stale ? '读取失败' : DEMO ? '演示模式' : state.status ? '设备已连接' : '正在读取');
    const banner = $('connection-banner');
    let message = '';
    if (!secureTransport()) message = '当前并非 HTTPS 连接。真实设备的登录与所有写入均已禁用，请核验设备证书后使用 HTTPS 管理地址。';
    else if (offline) message = '浏览器已离线，数据刷新已暂停。现有数据可能过时；网络恢复后会重新读取，不会自动重发保存操作。';
    else if (stale) message = '设备状态读取失败：' + state.statusError + (state.lastUpdated ? ' 当前显示上次成功读取的数据（' + timeLabel(state.lastUpdated) + '）。' : ' 尚无有效设备数据。');
    else if (state.legacyPending) message = '检测到旧版未结束的配置事务，写入已禁用。请通过原管理界面或可信本地维护通道完成恢复后重新登录。当前页面不会自动确认或重发写入。';
    banner.textContent = message;
    banner.hidden = !message;
  }

  function canPoll() { return state.session && state.session.authenticated && online() && !document.hidden && !state.rebooting && !state.writing && !state.dialogOpen; }
  function scheduleStatus() {
    window.clearTimeout(state.statusTimer);
    state.statusTimer = null;
    if (!canPoll() || !['overview', 'traffic', 'dhcp-clients', 'dhcp-blacklist'].includes(state.view)) return;
    state.statusTimer = window.setTimeout(async () => { await refreshStatus(); scheduleStatus(); }, POLL_MS);
  }

  async function refreshStatus() {
    if (state.statusPromise) return state.statusPromise;
    if (!state.session || !state.session.authenticated || !online() || document.hidden || state.rebooting || state.writing) return;
    if (state.viewLoading && ['dhcp-clients', 'dhcp-blacklist'].includes(state.view)) return;
    const epoch = state.epoch;
    const statusEpoch = ++state.statusEpoch;
    const controller = new AbortController();
    state.statusController = controller;
    const task = (async () => {
      try {
        const data = await api('status', { signal: controller.signal });
        if (epoch !== state.epoch || statusEpoch !== state.statusEpoch) return;
        if (!data || typeof data !== 'object') throw new ApiError('INVALID_RESPONSE', '设备状态为空。');
        if (['dhcp-clients', 'dhcp-blacklist'].includes(state.view) &&
          (state.view === 'dhcp-clients' || Array.isArray(data.clients)) && !validDhcpClientsStatus(data)) {
          throw new ApiError('INVALID_RESPONSE', '设备返回的 DHCP 客户端状态含有不受支持的状态值，相关快捷操作已暂停。');
        }
        state.status = data;
        state.lastUpdated = new Date();
        state.statusError = '';
        renderStatus(data);
        updateConnection();
      } catch (error) {
        if (epoch !== state.epoch || statusEpoch !== state.statusEpoch || error.code === 'ABORTED') return;
        if (authError(error)) handleError(error);
        else {
          state.statusError = describeError(error);
          if (state.view === 'dhcp-blacklist') updateDhcpClientNameMap(null);
          state.traffic.rates.clear(); renderRates(); drawCharts(); updateConnection();
        }
      } finally {
        if (epoch === state.epoch && statusEpoch === state.statusEpoch) {
          state.statusPromise = null; state.statusController = null;
          if (state.view === 'dhcp-clients') syncWriteAccess();
        }
      }
    })();
    state.statusPromise = task;
    return task;
  }

  function renderStatus(data) {
    updateDhcpClientNameMap(data);
    const memory = data.memory || {};
    const wan = data.wan || {};
    const lan = data.lan || {};
    const conn = data.conntrack || {};
    const clients = Array.isArray(data.clients) ? data.clients : [];
    text('header-hostname', data.hostname);
    text('header-model', data.model);
    text('sidebar-firmware', data.firmware);
    ['hostname', 'model', 'board', 'firmware', 'kernel'].forEach(key => text('status-' + key, data[key]));
    text('status-localtime', formatLocalTime(data.localtime));
    $('status-localtime').title = '设备时间戳，按浏览器本地时区显示';
    text('status-load', Array.isArray(data.load) ? data.load.map(value => number(value) === null ? '—' : Number(value).toFixed(2)).join('  /  ') : '—');
    const uptime = number(data.uptime);
    text('metric-uptime', uptime !== null && uptime >= 86400 ? Math.floor(uptime / 86400) + ' 天 ' + Math.floor(uptime % 86400 / 3600) + ' 小时' : formatDuration(data.uptime));
    $('metric-uptime').title = formatDuration(data.uptime);
    const total = number(memory.total);
    const available = number(memory.available) === null ? number(memory.free) : number(memory.available);
    text('metric-memory', formatBytes(available));
    text('metric-memory-detail', total === null ? '设备未提供总量' : '共 ' + formatBytes(total) + ' · 可用含可回收缓存');
    text('status-memory', total === null || available === null ? '—' : formatBytes(total - Math.min(total, available)) + ' / ' + formatBytes(total));
    $('memory-meter').hidden = !(total > 0 && available !== null);
    if (total > 0 && available !== null) $('memory-meter').value = Math.max(0, Math.min(100, (total - available) / total * 100));
    text('metric-connections', number(conn.count) === null ? '—' : Number(conn.count).toLocaleString('zh-CN'));
    text('metric-connections-detail', number(conn.max) === null ? '设备未提供上限' : '上限 ' + Number(conn.max).toLocaleString('zh-CN') + ' 条');
    text('metric-wan', wan.up ? listAddresses(wan.ipv4)[0] || '已连接' : '未连接');
    text('metric-wan-detail', (str(wan.proto).toUpperCase() || '未知协议') + ' · ' + (wan.up ? '链路已就绪' : '请检查上联'));
    const tag = $('status-wan-state');
    tag.textContent = wan.up ? '已连接' : '未连接';
    tag.className = 'status-tag ' + (wan.up ? 'is-up' : 'is-down');
    text('status-wan-proto', [str(wan.proto).toUpperCase(), wan.device].filter(Boolean).join(' / '));
    text('status-wan-ipv4', addresses(wan.ipv4));
    text('status-wan-ipv6', addresses(wan.ipv6));
    text('status-wan-uptime', formatDuration(wan.uptime));
    text('status-lan', [addresses(lan.ipv4), lan.device].filter(Boolean).join(' / '));
    text('status-client-count', clients.length + ' 个租约（不代表全部在线）');
    text('clients-count', clients.length > 256 ? '前 256 / ' + clients.length : clients.length);
    const body = $('clients-body');
    body.replaceChildren();
    clients.slice(0, 256).forEach(client => {
      const tr = document.createElement('tr');
      tr.append(cell(client.name || '未命名设备'), cell(client.ip, 'mono'), cell(client.mac, 'mono'), cell(expiry(client.expires)));
      body.append(tr);
    });
    if (!clients.length) emptyRow(body, 4, '设备当前没有客户端租约');
    if (state.view === 'dhcp-clients' && state.ready.has('dhcp-clients')) renderDhcpClients(data);
    sampleTraffic(data);
    if (['overview', 'traffic', 'dhcp-clients'].includes(state.view)) text('last-updated', '更新于 ' + timeLabel(state.lastUpdated));
  }

  function sampleTraffic(data) {
    const interfaces = Array.isArray(data.interfaces) ? data.interfaces : [];
    const now = Date.now();
    const stamp = performance.now();
    const next = new Map();
    const rates = new Map();
    interfaces.forEach(item => {
      const name = str(item.name);
      const rx = number(item.rx_bytes);
      const tx = number(item.tx_bytes);
      const previous = state.traffic.previous.get(name);
      let rate = null;
      if (previous && rx !== null && tx !== null) {
        const seconds = (stamp - previous.stamp) / 1000;
        if (seconds >= 1 && seconds <= 15 && rx >= previous.rx && tx >= previous.tx) rate = { rx: (rx - previous.rx) * 8 / seconds, tx: (tx - previous.tx) * 8 / seconds };
      }
      if (rx !== null && tx !== null) next.set(name, { rx, tx, stamp });
      rates.set(name, rate);
    });
    state.traffic.previous = next;
    state.traffic.rates = rates;
    const device = str((data.wan || {}).device);
    if (state.traffic.device && device !== state.traffic.device) state.traffic.samples = [];
    state.traffic.device = device;
    const current = rates.get(device);
    if (current) state.traffic.samples.push({ t: now, rx: current.rx, tx: current.tx });
    state.traffic.samples = state.traffic.samples.filter(sample => sample.t >= now - 300000).slice(-80);
    state.traffic.note = !device || !interfaces.some(item => item.name === device) ? 'WAN 未提供可匹配的接口计数，无法计算速率。' : current ? '仅显示实际采样区间；空白区域没有有效数据。' : '正在等待下一次连续采样；暂停后不补造历史数据。';
    if (DEMO) state.traffic.note = '演示曲线（非设备历史） · 每 5 秒更新。';
    const body = $('interfaces-body');
    body.replaceChildren();
    interfaces.forEach(item => {
      const rate = rates.get(str(item.name));
      const tr = document.createElement('tr');
      tr.append(cell(item.name, 'mono'), cell(formatBytes(item.rx_bytes), 'mono'), cell(formatBytes(item.tx_bytes), 'mono'), cell(formatRate(rate && rate.rx), 'mono'), cell(formatRate(rate && rate.tx), 'mono'));
      body.append(tr);
    });
    if (!interfaces.length) emptyRow(body, 5, '设备未返回接口计数');
    renderRates();
    drawCharts();
  }

  function renderRates() {
    const rate = state.traffic.rates.get(state.traffic.device);
    all('[data-rate]').forEach(node => { node.textContent = formatRate(rate && rate[node.dataset.rate]); });
    all('[data-chart-note]').forEach(node => { node.textContent = state.statusError ? '读取失败，曲线停止更新；没有生成替代数据。' : state.traffic.note || '正在等待连续采样，不会填充历史数据。'; });
  }

  function svgNode(name, attributes = {}, content) {
    const node = document.createElementNS(SVG_NS, name);
    Object.keys(attributes).forEach(key => node.setAttribute(key, str(attributes[key])));
    if (content !== undefined) node.textContent = str(content);
    return node;
  }
  function createCharts() {
    all('[data-traffic-chart]').forEach((container, index) => {
      const svg = svgNode('svg', { viewBox: '0 0 900 180', role: 'img', 'aria-labelledby': 'chart-title-' + index + ' chart-description-' + index });
      svg.append(svgNode('title', { id: 'chart-title-' + index }, 'WAN 下载与上传速率'));
      const description = svgNode('desc', { id: 'chart-description-' + index }, '近五分钟实际采样速率；绿色为下载，红色为上传。');
      svg.append(description);
      const labels = [];
      for (let row = 0; row <= 4; row++) {
        const y = 15 + row * 31;
        svg.append(svgNode('line', { x1: 65, y1: y, x2: 884, y2: y, class: row === 4 ? 'chart-baseline' : 'chart-grid' }));
        const label = svgNode('text', { x: 54, y: y + 3, 'text-anchor': 'end', class: 'chart-axis-text' }, '0');
        svg.append(label); labels.push(label);
      }
      [0, 1, 2, 3, 4, 5].forEach(column => {
        const x = 65 + column * 163.8;
        svg.append(svgNode('line', { x1: x, y1: 15, x2: x, y2: 139, class: 'chart-grid' }));
        svg.append(svgNode('text', { x, y: 164, 'text-anchor': column === 0 ? 'start' : column === 5 ? 'end' : 'middle', class: 'chart-axis-text' }, column === 5 ? '现在' : '-' + (5 - column) + ' 分钟'));
      });
      const fill = svgNode('path', { class: 'chart-rx-fill' });
      const rx = svgNode('path', { class: 'chart-rx-line' });
      const tx = svgNode('path', { class: 'chart-tx-line' });
      const empty = svgNode('text', { x: 475, y: 80, 'text-anchor': 'middle', class: 'chart-empty' }, '等待设备连续采样…');
      svg.append(fill, rx, tx, empty);
      container.replaceChildren(svg);
      state.chartNodes.push({ labels, fill, rx, tx, empty, description });
    });
    drawCharts();
  }
  function drawCharts() {
    const now = Date.now();
    const samples = state.traffic.samples.filter(sample => sample.t >= now - 300000);
    let peak = Math.max(1000, ...samples.map(sample => Math.max(sample.rx, sample.tx))) * 1.15;
    const magnitude = Math.pow(10, Math.floor(Math.log10(peak)));
    peak = Math.ceil(peak / magnitude * 2) / 2 * magnitude;
    const segments = [];
    samples.forEach((sample, index) => {
      if (!index || sample.t - samples[index - 1].t > 15000) segments.push([]);
      segments[segments.length - 1].push(sample);
    });
    const x = sample => (65 + (sample.t - (now - 300000)) / 300000 * 819).toFixed(1);
    const y = value => (139 - Math.min(peak, value) / peak * 124).toFixed(1);
    const path = key => segments.map(segment => segment.map((sample, index) => (index ? 'L' : 'M') + x(sample) + ',' + y(sample[key])).join(' ')).join(' ');
    const fillPath = segments.filter(segment => segment.length > 1).map(segment => 'M' + x(segment[0]) + ',139 ' + segment.map(sample => 'L' + x(sample) + ',' + y(sample.rx)).join(' ') + ' L' + x(segment[segment.length - 1]) + ',139 Z').join(' ');
    state.chartNodes.forEach(chart => {
      chart.labels.forEach((label, index) => { label.textContent = formatRate(peak * (4 - index) / 4); });
      chart.fill.setAttribute('d', fillPath);
      chart.rx.setAttribute('d', path('rx'));
      chart.tx.setAttribute('d', path('tx'));
      chart.empty.textContent = samples.length > 1 ? '' : '等待设备连续采样…';
      chart.description.textContent = DEMO ? '演示数据（非设备）。绿色表示下载，红色表示上传。' : '近五分钟有效样本 ' + samples.length + ' 个。绿色表示下载，红色表示上传，空白区无有效采样。';
    });
  }

  // Mock data is unreachable unless the URL explicitly contains ?demo=1.
  let demoStore;
  function demoData() {
    if (demoStore) return demoStore;
    demoStore = {
      started: Date.now(), session: { authenticated: true, needs_password: false, csrf: 'demo-only-not-a-device-token', timeout: 900 },
        network: { wan: { proto: 'dhcp', username: '', password_set: false, ipaddr: '', netmask: '', gateway: '', macaddr: '02:11:22:33:44:50', dns: ['223.5.5.5', '1.1.1.1'], peerdns: true }, lan: { ipaddr: '192.168.8.1', netmask: '255.255.255.0', macaddr: '02:11:22:33:44:51' } },
       vlan: { ports: [
         { id: 'lan1', enabled: true, vid: 1, ipaddr: '192.168.8.1', netmask: '255.255.255.0', macaddr: '02:11:22:33:44:51' },
          { id: 'lan2', enabled: true, vid: 3, ipaddr: '192.168.9.1', netmask: '255.255.255.0', macaddr: '02:11:22:33:44:52' },
         { id: 'wan', enabled: true, vid: 2, ipaddr: '', netmask: '', macaddr: '02:11:22:33:44:53' }
       ] },
         ipv6: { wan: { enabled: true, interface: 'wan6', mode: 'dhcpv6', prefix: 'auto', duid: 'default', ipaddr: '', prefixlen: '', gateway: '', dns: [] }, lan: { enabled: true, mode: 'stateful', type: 'auto', interface: 'lan', prefix: 'auto', ipaddr: '', ra_bind: '', dns: [] } },
         dns: { enabled: false, primary: '223.5.5.5', secondary: '1.1.1.1', block_aaaa: false, mode: 'udp', force_proxy: false, serve_expired: false, upstream_port: 6053, cache_size: 150, rules: [] },
        routes: {
         ipv4: [{ protocol: 'static', target: '192.168.20.0', mask: '255.255.255.0', distance: '1', metric: '0', gateway: '192.168.8.2', interface: 'lan' }],
         ipv6: [],
         routes: [{ id: 'demo_route_1', family: 'ipv4', target: '192.168.20.0', mask: '255.255.255.0', gateway: '192.168.8.2', metric: 0, interface: 'lan', enabled: true }]
       },
      wifi: { radios: [
        { id: 'radio0', band: '2.4 GHz', channel: '6', htmode: 'HT20', country: 'CN', disabled: false, interfaces: [{ id: 'default_radio0', ssid: 'R3G-Home', encryption: 'psk2', key_set: true, disabled: false }] },
        { id: 'radio1', band: '5 GHz', channel: '149', htmode: 'VHT80', country: 'CN', disabled: false, interfaces: [{ id: 'default_radio1', ssid: 'R3G-Home-5G', encryption: 'sae-mixed', key_set: true, disabled: false }] }
      ] },
       dhcp: {
         start: 100, limit: 100, leasetime: '12h', disabled: false,
          leases: [{ id: 'demo_lease_1', name: 'Home-NAS', mac: '24:5E:BE:82:41:A0', ip: '192.168.8.10', disabled: false, dns: [] }],
         servers: [{ id: 'lan_server', interface: 'lan', ipaddr: '192.168.8.1', netmask: '255.255.255.0', gateway: '192.168.8.1', dns: ['192.168.8.1'], start: 100, limit: 100, leasetime: '12h', disabled: false }],
         blacklist: { ipv4: [], ipv6: [] }
       },
      firewall: { enabled: true, flow_offloading: true, flow_offloading_hw: false, wan_input: 'DROP', wan_forward: 'REJECT' },
      system: { hostname: 'R3G-Livingroom', timezone: 'CST-8', zonename: 'Asia/Shanghai', description: '客厅主路由' },
      logs: ['[演示数据，非设备日志]', 'Wed Dec 23 09:21:02 daemon.notice netifd: Interface lan is now up', 'Wed Dec 23 09:21:04 daemon.notice netifd: Interface wan is now up', 'Wed Dec 23 09:21:04 user.notice firewall: Applying default WAN policy DROP', 'Wed Dec 23 09:21:05 daemon.info dnsmasq: DHCP service started, LAN lease time 12h', 'Wed Dec 23 09:21:06 daemon.notice hostapd: radio0 AP-ENABLED', 'Wed Dec 23 09:21:06 daemon.notice hostapd: radio1 AP-ENABLED', 'Wed Dec 23 09:22:18 daemon.info dnsmasq-dhcp: DHCPACK 192.168.8.102 Studio-MacBook', 'Wed Dec 23 09:24:01 daemon.info dnsmasq-dhcp: DHCPACK 192.168.8.108 Livingroom-TV', 'Wed Dec 23 10:00:00 daemon.info sysntpd: System time synchronized']
    };
    return demoStore;
  }
  async function demoRequest(action, method, payload) {
    const store = demoData();
    if (action === 'session') return clone(store.session);
    if (action === 'login' || action === 'setup') {
      if (!payload.password) throw new ApiError('INVALID_PASSWORD', '演示登录仍需要输入一个密码。');
      store.session.authenticated = true; store.session.needs_password = false;
      return clone(store.session);
    }
    if (!store.session.authenticated) throw new ApiError('UNAUTHORIZED', '请先登录演示会话。', 401);
    if (action === 'logout') { store.session.authenticated = false; return {}; }
    if (action === 'mac.clone') throw new ApiError('DEMO_UNAVAILABLE', '演示模式没有真实管理客户端 ARP 邻居，未生成或填入 MAC 地址。');
    if (action === 'status') {
      const elapsed = (Date.now() - store.started) / 1000;
      const counter = 5261952000 + Math.floor(elapsed * 1670000 + Math.sin(elapsed / 18) * 5000000);
      const leaseStart = Math.floor(store.started / 1000);
      const clients = [
        { ip: '192.168.8.102', mac: 'A8:5E:45:3C:21:06', name: 'Studio-MacBook', expires: leaseStart + 38620, interface: 'lan' },
        { ip: '192.168.8.108', mac: '30:57:14:82:0A:C1', name: 'Livingroom-TV', expires: leaseStart + 40210, interface: 'lan' },
        { ip: '192.168.8.113', mac: 'D4:3A:2F:71:86:09', name: 'Pixel-8', expires: leaseStart + 42155, interface: 'lan' }
      ];
      store.dhcp.leases.filter(lease => !lease.disabled).forEach(lease => {
        if (!clients.some(client => client.mac.toUpperCase() === lease.mac.toUpperCase() && client.ip === lease.ip)) {
          clients.push({ ip: lease.ip, mac: lease.mac, name: lease.name, expires: null, interface: 'lan' });
        }
      });
      clients.forEach(client => { client.status = dhcpClientLease(store.dhcp, client) ? 'static' : 'dynamic'; });
      return {
        hostname: store.system.hostname, model: 'R3G / 256 MB', board: 'MediaTek MT7621AT', firmware: 'R3G Lite · 本地演示', kernel: '6.6.73',
        uptime: 3 * 86400 + 14 * 3600 + 27 * 60 + Math.floor(elapsed), load: [0.08, 0.05, 0.03], memory: { total: 268435456, free: 125829120, available: 199229440 },
          wan: { up: true, proto: store.network.wan.proto, ipv4: ['100.64.18.206'], ipv6: store.ipv6.wan.enabled ? ['2001:db8:1234:8::2'] : [], device: 'eth0.2', uptime: 311220 + Math.floor(elapsed) },
        lan: { ipv4: [store.network.lan.ipaddr], device: 'br-lan' }, conntrack: { count: 137, max: 65535 }, localtime: Math.floor(Date.now() / 1000),
        clients,
        interfaces: [{ name: 'eth0.2', rx_bytes: counter, tx_bytes: 1127132000 + Math.floor(elapsed * 225000 + Math.sin(elapsed / 16) * 500000) }, { name: 'br-lan', rx_bytes: 1237291280 + Math.floor(elapsed * 271000), tx_bytes: 5680189000 + Math.floor(elapsed * 1710000) }, { name: 'wlan0', rx_bytes: 821251000 + Math.floor(elapsed * 120000), tx_bytes: 2931592000 + Math.floor(elapsed * 840000) }, { name: 'wlan1', rx_bytes: 413621000 + Math.floor(elapsed * 152000), tx_bytes: 2518292000 + Math.floor(elapsed * 702000) }]
      };
    }
    if (method === 'GET' && ['network', 'dns', 'vlan', 'ipv6', 'routes', 'wifi', 'dhcp', 'firewall', 'system'].includes(action)) return clone(store[action]);
    if (action === 'logs') return { lines: store.logs.slice(-1000) };
    if (action === 'password') { store.session.csrf = 'demo-only-rotated-' + Date.now(); return clone(store.session); }
    if (action === 'reboot') { store.session.authenticated = false; return {}; }
    if (method === 'POST' && action === 'dns') {
      const before = clone(store.dns);
      const next = clone(payload);
      if (!next.enabled) {
        next.mode = 'udp'; next.force_proxy = false; next.serve_expired = false;
        next.primary = ''; next.secondary = '';
      }
      if (next.mode === 'udp') next.rules = clone(before.rules);
      store.dns = next;
      return { applied: true };
    }
    if (method === 'POST' && (action === 'network' || action === 'wifi')) {
      const before = clone(store[action]);
      if (action === 'network') {
        const wan = payload.wan;
        store.network = { ...before, ...clone(payload), wan: { ...wan, password_set: wan.password_clear ? false : Boolean(wan.password) || before.wan.password_set } };
        delete store.network.wan.password; delete store.network.wan.password_clear;
      } else {
        store.wifi = { radios: payload.radios.map(radio => {
          const previous = before.radios.find(item => item.id === radio.id) || {};
          return { ...radio, band: previous.band, htmode: previous.htmode, interfaces: radio.interfaces.map(iface => {
            const old = (previous.interfaces || []).find(item => item.id === iface.id) || {};
            const result = { ...iface, key_set: iface.encryption !== 'none' && (Boolean(iface.key) || old.key_set) };
            delete result.key; return result;
          }) };
        }) };
      }
      return { applied: true };
    }
    if (method === 'POST' && ['vlan', 'ipv6', 'routes', 'dhcp'].includes(action)) {
      if (action === 'routes') {
        const ipv4 = []; const ipv6 = [];
        const configured = payload.routes.map((route, index) => ({ ...route, id: route.id || 'demo_route_' + (index + 1) }));
        payload.routes.forEach(route => {
          if (!route.enabled) return;
          const item = { protocol: 'static', target: route.target, mask: route.mask, distance: '1', metric: str(route.metric), gateway: route.gateway, interface: route.interface };
          (route.family === 'ipv6' ? ipv6 : ipv4).push(item);
        });
        store.routes = { ipv4, ipv6, routes: configured };
      } else if (action === 'dhcp') {
        store.dhcp = clone(payload);
        store.dhcp.leases.forEach((lease, index) => { if (!lease.id) lease.id = 'demo_lease_' + (index + 1); });
        const lan = payload.servers.find(server => ['lan', 'br-lan'].includes(server.interface));
        if (lan && validIPv4(lan.ipaddr) && validMask(lan.netmask)) {
          store.network.lan.ipaddr = lan.ipaddr;
          store.network.lan.netmask = lan.netmask;
        }
      } else store[action] = clone(payload);
      return { applied: true };
    }
    if (method === 'POST' && ['firewall', 'system'].includes(action)) { store[action] = { ...store[action], ...clone(payload) }; return { applied: true }; }
    throw new ApiError('UNKNOWN_ACTION', '未实现的演示操作。');
  }
  function seedDemoTraffic() {
    if (!DEMO || state.demoSeeded) return;
    state.demoSeeded = true;
    const now = Date.now();
    for (let i = 0; i <= 60; i++) {
      state.traffic.samples.push({ t: now - (60 - i) * 5000, rx: 6500000 + Math.sin(i / 4) * 3100000 + Math.sin(i * 1.3) * 1000000 + (i > 33 && i < 42 ? 9000000 : 0), tx: 1000000 + Math.sin(i / 5 + 1) * 550000 + Math.sin(i * .7) * 200000 });
    }
  }

  function askConfirm({ title = '确认操作？', description = '请核对以下操作。', summary = [], warning = '', confirm = '确认', danger = false }) {
    if (state.dialogOpen) return Promise.resolve(false);
    title = modeText(title, '本地演示 · ' + title);
    text('dialog-title', title);
    text('dialog-description', description);
    $('dialog-summary').replaceChildren();
    summary.forEach(item => { const li = document.createElement('li'); li.textContent = item; $('dialog-summary').append(li); });
    $('dialog-warning').textContent = warning;
    $('dialog-warning').hidden = !warning;
    $('dialog-confirm').textContent = confirm;
    $('dialog-confirm').className = 'button ' + (danger ? 'button-danger' : 'button-primary');
    if (typeof $('action-dialog').showModal !== 'function') return Promise.resolve(window.confirm(title + '\n' + description + '\n' + summary.join('\n') + '\n' + warning));
    state.dialogOpen = true;
    syncWriteAccess();
    $('action-dialog').showModal();
    $('dialog-cancel').focus();
    return new Promise(resolve => { state.dialogResolve = resolve; });
  }
  function finishDialog(confirmed) {
    const resolve = state.dialogResolve;
    state.dialogResolve = null;
    state.dialogOpen = false;
    if ($('action-dialog').open) $('action-dialog').close();
    $('dialog-summary').replaceChildren();
    syncWriteAccess();
    scheduleStatus();
    scheduleLogs();
    if (resolve) resolve(confirmed);
  }
  async function confirmDynamicDelete({ key, view, scope, epoch, viewEpoch, current, remove }) {
    const blocked = writeBlocked();
    if (blocked) { flash(blocked, 'warning'); return false; }
    const confirmed = await askConfirm({
      title: '确认删除' + scope + '？',
      description: modeText('删除只修改当前表单输入，不会立即发送设备请求。', '删除只修改本页内存中的演示表单，不会操作设备。'),
       summary: ['项目：' + scope, modeText('点击“保存”后才会提交设备。', '点击“保存”后才会保存到本页演示内存。')],
       warning: modeText('确认后仍需手动点击“保存”才会写入。', '本地演示不会写入真实设备。'),
      confirm: '确认删除',
      danger: true
    });
    if (!confirmed || epoch !== state.epoch || viewEpoch !== state.viewEpoch || state.view !== view ||
      !state.ready.has(key) || writeBlocked() || !current()) return false;
    remove();
    markDirty(key);
    return true;
  }

  function writeBlocked() {
    if (!state.session || !state.session.authenticated) return '请先登录管理员会话。';
    if (!secureTransport()) return '请通过 HTTPS 管理地址进行写入。';
    if (!online()) return '浏览器离线，写入已暂停。';
    if (state.rebooting) return modeText('设备正在重启，请重新连接后再操作。', '本地演示已模拟重启，未操作设备；请点击“重新打开本地演示”。');
    if (state.macCloneBusy) return '正在读取管理客户端 ARP 邻居，暂不能提交配置。';
    if (state.writing || state.dialogOpen) return '已有操作正在进行，请稍候。';
    if (state.legacyPending) return '检测到旧版未结束的配置事务，请通过原管理界面或可信本地维护通道处理后重新登录。';
    return '';
  }
  function syncWriteAccess() {
    const blocked = Boolean(writeBlocked());
    CONFIG_VIEWS.forEach(key => {
      const form = configForm(key);
      const unavailable = blocked || !state.ready.has(key);
      all('input,select,button', form).forEach(control => { control.disabled = unavailable; });
      form.setAttribute('aria-busy', state.writing ? 'true' : 'false');
    });
    setVlanTab(state.vlanTab);
    all('[role="tab"]', $('dhcp-server-tabs')).forEach(tab => { tab.disabled = false; });
    setDhcpBlacklistTab(state.dhcpBlacklistTab);
    ['ipv4', 'ipv6'].forEach(family => { $('dhcp-blacklist-tab-' + family).disabled = false; });
    state.dhcpServerRows.forEach(server => {
      const unavailable = blocked || !state.ready.has('dhcp') || server !== state.dhcpActiveServer;
      all('input,select,button', server.panel).forEach(control => { control.disabled = unavailable; });
    });
    all('input,button', $('password-form')).forEach(control => { control.disabled = blocked; });
    all('input,button', $('reboot-form')).forEach(control => { control.disabled = blocked; });
    $('logout-button').disabled = state.writing || state.dialogOpen;
    $('refresh-button').disabled = state.writing || state.dialogOpen || state.viewLoading || state.rebooting;
    if (state.ready.has('network')) updateWANControls(blocked || !state.ready.has('network'));
    if (state.ready.has('wifi')) updateWifiControls(blocked || !state.ready.has('wifi'));
    if (state.ready.has('ipv6')) updateIPv6Controls(blocked || !state.ready.has('ipv6'));
    if (state.ready.has('firewall')) $('flow-hardware').disabled = blocked || !$('flow-software').checked;
    syncDhcpClientActions();
    syncDdnsControls();
    if (!state.wifiRows.length) $('wifi-save').disabled = true;
  }
  function markDirty(key) {
    if (!state.ready.has(key) || state.writing) return;
    state.dirty.add(key);
    updateDirty(key);
  }
  function updateDirty(key) {
    const bar = configForm(key).querySelector('.save-bar');
    if (!bar) return;
    const note = bar.querySelector('p');
    if (!note.dataset.defaultText) note.dataset.defaultText = note.textContent;
    bar.classList.toggle('has-changes', state.dirty.has(key));
    note.textContent = (state.dirty.has(key) ? modeText('有尚未写入设备的更改。', '有尚未保存到本页内存的演示更改。') : '') + note.dataset.defaultText;
  }

  async function navigate(view, options = {}) {
    if (!Object.hasOwn(PAGES, view) || !state.session || !state.session.authenticated) return;
    if (state.rebooting) { flash(modeText('设备正在重启。请等待启动完成，再点击“重新连接管理界面”。', '本地演示已模拟重启，未操作设备；请点击“重新打开本地演示”。'), 'warning'); return; }
    if (view === state.view && !options.initial) return;
    if (state.writing) { flash(modeText('正在写入设备，请等待结果后再切换页面。', '正在保存本页内存中的演示更改，请等待结果；不会写入设备。'), 'warning'); return; }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    const previous = state.view;
    const previousNode = $('view-' + previous);
    const hasSecret = all('[data-secret]', previousNode).some(input => input.value !== '');
    if (!options.initial && (state.dirty.has(previous) || hasSecret)) {
      state.dirty.delete(previous);
      state.ready.delete(previous);
      clearSecrets(previousNode);
      if (CONFIG_VIEWS.includes(previous)) updateDirty(previous);
    }
    if (epoch !== state.epoch || !state.session || !state.session.authenticated) return;
    state.view = view;
    state.viewEpoch++;
    if (state.viewController) state.viewController.abort();
    state.viewLoading = false;
    $('view-loading').hidden = true;
    Object.keys(PAGES).forEach(key => { $('view-' + key).hidden = key !== view; });
    if (['vlan', 'ipv6', 'routes'].includes(view)) $('view-' + view).setAttribute('aria-label', PAGES[view][0]);
    all('[data-view]').forEach(button => {
      const active = button.dataset.view === view;
      button.classList.toggle('is-active', active);
      if (active) button.setAttribute('aria-current', 'page'); else button.removeAttribute('aria-current');
    });
    text('page-title', PAGES[view][0]);
    text('breadcrumb-page', PAGES[view][0]);
    text('page-description', DEMO && view === 'reboot' ? '本地演示：仅模拟重启与退出演示会话，不会操作设备。' : PAGES[view][1]);
    text('last-updated', ['overview', 'traffic'].includes(view) ? state.lastUpdated ? '更新于 ' + timeLabel(state.lastUpdated) : '尚未读取' : view === 'reboot' ? '维护操作' : '正在读取…');
    document.title = PAGES[view][0] + ' · R3G Lite';
    $('app-shell').classList.remove('nav-open');
    $('menu-toggle').setAttribute('aria-expanded', 'false');
    if (!options.initial) { $('notice').hidden = true; $('page-title').focus({ preventScroll: true }); }
    window.clearTimeout(state.statusTimer);
    window.clearTimeout(state.logsTimer);
    if (CONFIG_VIEWS.includes(view)) await loadConfiguration(view);
    else if (view === 'routes') await loadRouteTable();
    else if (view === 'logs') await loadLogs();
    else if (view === 'overview' || view === 'traffic') { await refreshStatus(); drawCharts(); }
    scheduleStatus();
    scheduleLogs();
    syncWriteAccess();
  }

  function validConfig(key, data) {
    if (!data || typeof data !== 'object') return false;
    if (key === 'network') return data.wan && typeof data.wan === 'object' &&
      ['proto', 'username', 'ipaddr', 'netmask', 'gateway', 'macaddr'].every(field => typeof data.wan[field] === 'string') &&
      typeof data.wan.password_set === 'boolean' && typeof data.wan.peerdns === 'boolean' &&
      Array.isArray(data.wan.dns) && data.wan.dns.length <= 3 && data.wan.dns.every(item => typeof item === 'string') &&
      data.lan && typeof data.lan.ipaddr === 'string' && typeof data.lan.netmask === 'string' &&
      typeof data.lan.macaddr === 'string';
    if (key === 'dns') {
      const mode = data.mode;
      const endpoint = value => mode === 'doh' ? validDnsHttps(value) : validDnsAddress(value);
      const rule = item => item && validDnsDomain(item.domain) &&
        ['forward', 'proxy'].includes(item.mode) && validDnsGroup(item.target);
      return typeof data.enabled === 'boolean' && typeof data.primary === 'string' &&
        typeof data.secondary === 'string' && typeof data.block_aaaa === 'boolean' &&
        ['udp', 'multi', 'doh', 'proxy'].includes(mode) &&
        typeof data.force_proxy === 'boolean' && typeof data.serve_expired === 'boolean' &&
        Number.isInteger(Number(data.upstream_port)) && Number(data.upstream_port) >= 1024 &&
        Number(data.upstream_port) <= 65535 && Number.isInteger(Number(data.cache_size)) &&
        Number(data.cache_size) >= 0 && Number(data.cache_size) <= 65535 &&
        (!data.enabled || (Boolean(data.primary) && endpoint(data.primary) &&
          (!data.secondary || endpoint(data.secondary)))) &&
        (!data.primary || endpoint(data.primary)) &&
        (!data.secondary || endpoint(data.secondary)) &&
        Array.isArray(data.rules) && data.rules.length <= MAX_DNS_RULES && data.rules.every(rule);
    }
    if (key === 'ddns') {
      const providerValues = DDNS_PROVIDERS.map(item => item[0]);
      const interfaces = Array.isArray(data.interfaces) ? data.interfaces : [];
      const noSecrets = item => !['secret', 'username', 'password', 'token', 'update_url', 'account', 'url']
        .some(field => Object.hasOwn(item, field));
      const bounded = (value, max) => typeof value === 'string' && bytesOf(value) <= max && !/[\u0000-\u001f\u007f]/.test(value);
      const provider = item => item && providerValues.includes(item.id) && bounded(item.label, 64) &&
        bounded(item.service, 64) && typeof item.available === 'boolean' && typeof item.ipv6 === 'boolean' &&
        bounded(item.reason, 512) && (item.available || Boolean(item.reason)) &&
        (item.id !== 'aliyun' || !item.available) && noSecrets(item);
      const service = item => item && /^[A-Za-z0-9_]{1,128}$/.test(item.id) &&
        bounded(item.name, 64) && Boolean(item.name) && providerValues.includes(item.provider) &&
        bounded(item.domain, 253) && Boolean(ddnsDomainHost(item.domain, item.provider)) &&
        item.ip_source === 'network' && ['wan', 'wan6'].includes(item.interface) &&
        item.ip_network === item.interface && interfaces.includes(item.interface) &&
        typeof item.use_ipv6 === 'boolean' && item.interface === (item.use_ipv6 ? 'wan6' : 'wan') &&
        typeof item.enabled === 'boolean' && bounded(item.lookup_host, 253) &&
        (!item.lookup_host || validDdnsFqdn(item.lookup_host)) &&
        ['credentials_set', 'username_set', 'password_set', 'token_set', 'update_url_set'].every(field => typeof item[field] === 'boolean') &&
        noSecrets(item);
      return typeof data.available === 'boolean' && noSecrets(data) &&
        (data.reason === undefined || bounded(data.reason, 512)) &&
        (data.max_services === undefined || data.max_services === MAX_DDNS_SERVICES) &&
        Array.isArray(data.providers) && data.providers.length === providerValues.length && data.providers.every(provider) &&
        new Set(data.providers.map(item => item.id)).size === providerValues.length &&
        Array.isArray(data.interfaces) && interfaces.length <= 2 &&
        interfaces.every(iface => ['wan', 'wan6'].includes(iface)) &&
        new Set(interfaces).size === interfaces.length &&
        Array.isArray(data.services) && data.services.length <= MAX_DDNS_SERVICES && data.services.every(service) &&
        new Set(data.services.map(item => item.id)).size === data.services.length;
    }
    if (key === 'vlan') return Array.isArray(data.ports) && data.ports.length === 3 &&
      new Set(data.ports.map(port => port && port.id)).size === 3 &&
      ['lan1', 'lan2', 'wan'].every(id => data.ports.some(port => port && port.id === id && typeof port.enabled === 'boolean' &&
        (typeof port.vid === 'number' || typeof port.vid === 'string') && Number.isInteger(Number(port.vid)) &&
        typeof port.ipaddr === 'string' && typeof port.netmask === 'string' && typeof port.macaddr === 'string'));
    if (key === 'ipv6') {
      const wan = data.wan; const lan = data.lan;
      const wanShape = wan && typeof wan.enabled === 'boolean' && typeof wan.interface === 'string' &&
        typeof wan.mode === 'string' && typeof wan.prefix === 'string' && typeof wan.duid === 'string' &&
        typeof wan.ipaddr === 'string' && (typeof wan.prefixlen === 'string' || typeof wan.prefixlen === 'number') &&
        typeof wan.gateway === 'string' && Array.isArray(wan.dns) && wan.dns.length <= 3 && wan.dns.every(item => typeof item === 'string');
      const lanShape = lan && typeof lan.enabled === 'boolean' && typeof lan.mode === 'string' &&
        typeof lan.type === 'string' && typeof lan.interface === 'string' && typeof lan.prefix === 'string' &&
        (lan.ipaddr === undefined || typeof lan.ipaddr === 'string') && typeof lan.ra_bind === 'string' &&
        Array.isArray(lan.dns) && lan.dns.length <= 3 && lan.dns.every(item => typeof item === 'string');
      return Boolean(wanShape && lanShape &&
        (!wan.enabled || ['dhcpv6', 'relay', 'static'].includes(wan.mode) &&
          ['auto', '60', '62', '64'].includes(wan.prefix) && ['default', 'random'].includes(wan.duid) && wan.dns.every(validUnicastIPv6)) &&
        (!lan.enabled || ['stateful', 'stateless', 'both'].includes(lan.mode) && ['auto', 'static', 'relay'].includes(lan.type) &&
          ['auto', '60', '62', '64'].includes(lan.prefix) &&
          (lan.type === 'static' ? typeof lan.ipaddr === 'string' : lan.ipaddr === undefined || lan.ipaddr === '') &&
          lan.dns.every(validUnicastIPv6)));
    }
    if (key === 'routes' || key === 'static-routes') {
      const route = item => item && ['protocol', 'target', 'mask', 'gateway', 'interface'].every(field => typeof item[field] === 'string') &&
        (item.distance === '—' || (typeof item.distance === 'string' || typeof item.distance === 'number') && number(item.distance) !== null) &&
        (typeof item.metric === 'string' || typeof item.metric === 'number') && number(item.metric) !== null;
      const configuredRoute = item => item && ['ipv4', 'ipv6'].includes(item.family) && ['target', 'mask', 'gateway', 'interface'].every(field => typeof item[field] === 'string') &&
        (typeof item.metric === 'string' || typeof item.metric === 'number') && number(item.metric) !== null &&
        typeof item.enabled === 'boolean' && (item.id === undefined || typeof item.id === 'string' && item.id.length <= 128);
      const tablesValid = Array.isArray(data.ipv4) && Array.isArray(data.ipv6) && data.ipv4.length <= 256 && data.ipv6.length <= 256 &&
        data.ipv4.every(route) && data.ipv6.every(route);
      const configuredValid = data.routes === undefined
        ? key === 'routes'
        : Array.isArray(data.routes) && data.routes.length <= MAX_ROUTES && data.routes.every(configuredRoute);
      return tablesValid && configuredValid;
    }
    if (key === 'wifi') return Array.isArray(data.radios) && data.radios.length <= 8 && data.radios.every(radio => Array.isArray(radio.interfaces) && radio.interfaces.length <= 32);
    if (key === 'dhcp' || key === 'dhcp-static' || key === 'dhcp-blacklist' || key === 'dhcp-clients') {
      const server = item => item && typeof item.id === 'string' && typeof item.interface === 'string' &&
        typeof item.ipaddr === 'string' && typeof item.netmask === 'string' && typeof item.gateway === 'string' &&
        Array.isArray(item.dns) && item.dns.length <= 3 && item.dns.every(validDNS) &&
        number(item.start) !== null && number(item.limit) !== null && typeof item.leasetime === 'string' && typeof item.disabled === 'boolean';
      const macEntries = items => Array.isArray(items) && items.length <= MAX_LEASES &&
        items.every(item => item && typeof item.mac === 'string' && validMac(item.mac) &&
          typeof item.disabled === 'boolean');
      const lease = item => item && ['id', 'name', 'mac', 'ip'].every(field => typeof item[field] === 'string') &&
        typeof item.disabled === 'boolean' && Array.isArray(item.dns) && item.dns.length <= 3 &&
        item.dns.every(value => typeof value === 'string' && validDNS(value));
      return typeof data.disabled === 'boolean' && typeof data.leasetime === 'string' &&
        Array.isArray(data.leases) && data.leases.length <= MAX_LEASES && data.leases.every(lease) &&
        number(data.start) !== null && number(data.limit) !== null &&
        Array.isArray(data.servers) && data.servers.length >= 1 && data.servers.length <= MAX_DHCP_SERVERS && data.servers.every(server) &&
        data.blacklist && macEntries(data.blacklist.ipv4) && macEntries(data.blacklist.ipv6);
    }
    if (key === 'firewall') return typeof data.flow_offloading === 'boolean' && typeof data.flow_offloading_hw === 'boolean';
    if (key === 'system') return typeof data.hostname === 'string' && typeof data.timezone === 'string' && typeof data.zonename === 'string';
    return false;
  }
  function configAction(key) {
    if (key === 'static-routes') return 'routes';
    if (key === 'dhcp-static' || key === 'dhcp-blacklist' || key === 'dhcp-clients') return 'dhcp';
    return key;
  }
  async function loadConfiguration(key) {
    if (!CONFIG_VIEWS.includes(key) || !state.session || !state.session.authenticated || state.view !== key) return;
    const epoch = state.epoch;
    const viewEpoch = ++state.viewEpoch;
    if (state.viewController) state.viewController.abort();
    const controller = new AbortController();
    state.viewController = controller;
    state.viewLoading = true;
    state.ready.delete(key);
    const view = $('view-' + key);
    view.classList.add('is-loading');
    $('view-loading').hidden = false;
    if (['dhcp-clients', 'dhcp-blacklist'].includes(key)) {
      state.statusEpoch++;
      if (state.statusController) state.statusController.abort();
      state.statusPromise = null;
      state.statusController = null;
      if (key === 'dhcp-clients') state.dhcpClientDraft = null;
      if (key === 'dhcp-blacklist') {
        state.status = null;
        state.statusError = '';
        updateDhcpClientNameMap(null);
      }
    }
    if (key === 'ddns') {
      clearSecrets(view);
      state.ddnsEditor = null;
    }
    syncWriteAccess();
    try {
      const needsVlan = key === 'dhcp' || key === 'static-routes';
      const needsClients = key === 'dhcp-clients';
      const needsStatusNames = key === 'dhcp-blacklist';
      const statusResponse = () => needsStatusNames
        ? (validDhcpClientsStatus(state.status)
          ? Promise.resolve(state.status)
          : api('status', { signal: controller.signal }).catch(error => {
            if (error.code === 'ABORTED' || authError(error)) throw error;
            return null;
          }))
        : Promise.resolve(null);
      const responses = key === 'static-routes'
        ? await Promise.all([
          api('vlan', { signal: controller.signal }),
          api(configAction(key), { signal: controller.signal })
        ])
        : await Promise.all([
          api(configAction(key), { signal: controller.signal }),
          needsVlan ? api('vlan', { signal: controller.signal }) :
            needsClients ? api('status', { signal: controller.signal }) :
              needsStatusNames ? statusResponse() : Promise.resolve(null)
        ]);
      const [data, related] = key === 'static-routes' ? [responses[1], responses[0]] : responses;
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch) return;
      if (!validConfig(key, data)) throw new ApiError('INVALID_RESPONSE', '配置数据不完整或规模超出此轻量界面支持范围，保存已禁用。');
      if (needsClients && !validDhcpClientsStatus(related)) throw new ApiError('INVALID_RESPONSE', '设备未返回完整的 DHCP 客户端状态，快捷操作与保存已禁用。');
      if (needsStatusNames && related && Array.isArray(related.clients) && !validDhcpClientsStatus(related)) {
        throw new ApiError('INVALID_RESPONSE', '设备返回的 DHCP 客户端状态含有不受支持的状态值，设备名称匹配已停止。');
      }
      if (needsStatusNames) {
        if (validDhcpClientsStatus(related)) {
          state.status = related;
          state.lastUpdated = new Date();
          state.statusError = '';
          updateDhcpClientNameMap(related);
        } else {
          state.status = null;
          state.statusError = '';
          updateDhcpClientNameMap(null);
        }
      }
      if (needsVlan) {
        const vlan = related;
        if (!validConfig('vlan', vlan)) throw new ApiError('INVALID_RESPONSE', '未能读取完整端口 VLAN 配置，无法核实可用的 VLAN 接口；保存已禁用。');
        const lan1 = vlan.ports.find(port => port.id === 'lan1');
        const lan2 = vlan.ports.find(port => port.id === 'lan2');
        const lanPorts = [
          ['lan1', 'lan', 'LAN 1（lan）'],
          ['lan2', 'r3g_lan2', 'LAN 2（r3g_lan2）']
        ];
        const lanInterfaces = lanPorts
          .filter(([id]) => {
            const port = id === 'lan1' ? lan1 : lan2;
            return port.enabled && (id !== 'lan2' || Number(lan2.vid) !== Number(lan1.vid));
          })
          .map(([, iface, label]) => [iface, label]);
        state.dhcpInterfaces = lanInterfaces;
        state.routeInterfaces = [
          ...(vlan.ports.find(port => port.id === 'wan').enabled ? [['wan', 'WAN（wan）']] : []),
          ...lanInterfaces
        ];
      }
      state.config[key] = data;
      state.config[configAction(key)] = data;
      if (key === 'network') renderNetwork(data);
      if (key === 'dns') renderDns(data);
      if (key === 'ddns') renderDdns(data);
      if (key === 'vlan') renderVlan(data);
      if (key === 'ipv6') renderIPv6(data);
      if (key === 'static-routes') renderStaticRoutes(data);
      if (key === 'wifi') renderWifi(data);
      if (key === 'dhcp') renderDhcpServers(data);
      if (key === 'dhcp-static') renderDhcpStatic(data);
      if (key === 'dhcp-blacklist') renderDhcpBlacklist(data);
      if (needsClients) {
        state.dhcpClientDraft = clone(data);
        state.status = related;
        state.lastUpdated = new Date();
        state.statusError = '';
        renderStatus(related);
        renderDhcpClients(related);
        updateConnection();
      }
      if (key === 'firewall') renderFirewall(data);
      if (key === 'system') renderSystem(data);
      if (key === 'ddns' && !data.available) {
        state.dirty.delete(key);
        updateDirty(key);
        view.classList.add('is-unavailable');
        text('last-updated', 'DDNS 不可用');
        return;
      }
      state.ready.add(key);
      state.dirty.delete(key);
      updateDirty(key);
      view.classList.remove('is-unavailable');
      text('last-updated', '读取于 ' + timeLabel());
    } catch (error) {
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || error.code === 'ABORTED') return;
      view.classList.add('is-unavailable');
      if (key === 'ddns') {
        clearSecrets(view);
        delete state.config.ddns;
        state.ddnsDraft = [];
        state.ddnsRows = [];
        state.ddnsProviders = [];
        state.ddnsEditor = null;
        $('ddns-editor').replaceChildren();
        $('ddns-editor').hidden = true;
        emptyRow($('ddns-body'), 10, '未取得可管理的 DDNS 配置，未生成替代条目。');
        renderDdnsProviders([]);
        $('ddns-unavailable').textContent = '设备未提供完整、安全的 DDNS 契约，添加与保存已禁用。更新结果未知，不会生成替代数据。';
        $('ddns-unavailable').hidden = false;
      }
      text('last-updated', '读取失败');
      handleError(error, '读取' + PAGES[key][0] + '失败，保存已禁用');
    } finally {
      if (epoch === state.epoch && viewEpoch === state.viewEpoch) {
        controller.abort();
        state.viewLoading = false;
        state.viewController = null;
        view.classList.remove('is-loading');
        $('view-loading').hidden = true;
        if (key === 'dhcp-blacklist') updateConnection();
        syncWriteAccess();
      }
    }
  }

  async function loadRouteTable() {
    if (!state.session || !state.session.authenticated || state.view !== 'routes') return;
    const epoch = state.epoch;
    const viewEpoch = ++state.viewEpoch;
    if (state.viewController) state.viewController.abort();
    const controller = new AbortController();
    state.viewController = controller;
    state.viewLoading = true;
    const view = $('view-routes');
    view.classList.add('is-loading');
    view.classList.remove('is-unavailable');
    $('view-loading').hidden = false;
    syncWriteAccess();
    try {
      const data = await api('routes', { signal: controller.signal });
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch) return;
      if (!validConfig('routes', data)) throw new ApiError('INVALID_RESPONSE', '路由表数据不完整或规模超出此轻量界面支持范围。');
      renderRouteTables(data);
      text('last-updated', '读取于 ' + timeLabel());
    } catch (error) {
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || error.code === 'ABORTED') return;
      view.classList.add('is-unavailable');
      text('last-updated', '读取失败');
      handleError(error, '读取' + PAGES.routes[0] + '失败');
    } finally {
      if (epoch === state.epoch && viewEpoch === state.viewEpoch) {
        state.viewLoading = false;
        state.viewController = null;
        view.classList.remove('is-loading');
        $('view-loading').hidden = true;
        syncWriteAccess();
      }
    }
  }

  function setNetworkTab(name, focus = false) {
    all('[data-network-tab]').forEach(button => {
      const active = button.dataset.networkTab === name;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-selected', str(active));
      button.tabIndex = active ? 0 : -1;
      $('network-' + button.dataset.networkTab).hidden = !active;
      if (active && focus) button.focus();
    });
  }
  function setRoutesTab(family, focus = false) {
    if (!['ipv4', 'ipv6'].includes(family)) return;
    state.routeTab = family;
    ['ipv4', 'ipv6'].forEach(name => {
      const button = $('routes-tab-' + name);
      const panel = $('routes-' + name + '-panel');
      const active = name === family;
      button.setAttribute('role', 'tab');
      button.setAttribute('aria-controls', panel.id);
      panel.setAttribute('role', 'tabpanel');
      panel.setAttribute('aria-labelledby', button.id);
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-selected', str(active));
      button.tabIndex = active ? 0 : -1;
      panel.hidden = !active;
      if (active && focus) button.focus();
    });
  }
  function setDhcpBlacklistTab(family, focus = false) {
    if (!['ipv4', 'ipv6'].includes(family)) return;
    state.dhcpBlacklistTab = family;
    ['ipv4', 'ipv6'].forEach(name => {
      const button = $('dhcp-blacklist-tab-' + name);
      const panel = $('dhcp-blacklist-' + name + '-panel');
      const active = name === family;
      button.setAttribute('role', 'tab');
      button.setAttribute('aria-controls', panel.id);
      button.setAttribute('aria-selected', str(active));
      button.classList.toggle('is-active', active);
      button.tabIndex = active ? 0 : -1;
      panel.setAttribute('role', 'tabpanel');
      panel.setAttribute('aria-labelledby', button.id);
      panel.hidden = !active;
      const unavailable = !active || Boolean(writeBlocked()) || !state.ready.has('dhcp-blacklist');
      all('input,select,button', panel).forEach(control => { control.disabled = unavailable; });
      if (active && focus) button.focus();
    });
  }
  function selectValue(select, value, label = '设备当前值：') {
    value = str(value);
    if (!Array.from(select.options).some(option => option.value === value)) {
      const option = document.createElement('option'); option.value = value; option.textContent = label + value; select.append(option);
    }
    select.value = value;
  }
  function renderNetwork(data) {
    selectValue($('wan-proto'), data.wan.proto);
    ['username', 'ipaddr', 'netmask', 'gateway'].forEach(key => inputValue('wan-' + key, data.wan[key]));
    $('wan-password').value = '';
    $('wan-password-clear').checked = false;
    $('wan-password-state').textContent = modeText(data.wan.password_set ? '设备已保存密码。留空可保留，已有密码永不回填。' : '设备尚未保存宽带密码。', data.wan.password_set ? '本地演示：仅模拟已保存密码的状态，不保存或回填真实密码。' : '本地演示：尚未模拟保存宽带密码，不会读取设备密码。');
    $('wan-peerdns').checked = Boolean(data.wan.peerdns);
    inputValue('wan-dns', Array.isArray(data.wan.dns) ? data.wan.dns.join(', ') : '');
    inputValue('lan-ipaddr', data.lan.ipaddr);
    inputValue('lan-netmask', data.lan.netmask);
    inputValue('wan-macaddr', data.wan.macaddr);
    inputValue('lan-macaddr', data.lan.macaddr);
    $('network-form').append($('network-mac-conflict'));
    updateNetworkMacConflict();
    updateWANControls();
  }
  function updateNetworkMacConflict() {
    const wan = $('wan-macaddr').value.trim().toUpperCase();
    const lan = $('lan-macaddr').value.trim().toUpperCase();
    const conflict = Boolean(wan && lan && wan === lan);
    $('network-mac-conflict').hidden = !conflict;
    $('network-mac-conflict').setAttribute('aria-live', conflict ? 'assertive' : 'off');
    return conflict;
  }
  async function cloneRemoteMac(target) {
    const blocked = writeBlocked();
    if (blocked || !state.ready.has('network')) { flash(blocked || '请先成功读取网络配置。', 'warning'); return; }
    const button = all('[data-clone-mac]').find(item => item.dataset.cloneMac === target);
    if (!button || button.disabled) return;
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    const input = $(target + '-macaddr');
    state.macCloneBusy = true;
    button.disabled = true;
    input.disabled = true;
    button.textContent = '正在查询…';
    syncWriteAccess();
    try {
      const result = await api('mac.clone');
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || state.view !== 'network') return;
      if (!result || typeof result.mac !== 'string' || !validMac(result.mac)) {
        throw new ApiError('INVALID_RESPONSE', '设备未返回有效的管理客户端 ARP 邻居 MAC；没有填入替代值。');
      }
      input.value = result.mac.toUpperCase();
      updateNetworkMacConflict();
      markDirty('network');
      flash('已从当前管理客户端 IPv4 的 ARP 邻居读取 MAC 并填入 ' + (target === 'wan' ? 'WAN' : 'LAN') + ' 输入框；尚未写入设备。', 'success');
    } catch (error) {
      if (epoch === state.epoch && viewEpoch === state.viewEpoch) handleError(error, '克隆客户端 MAC 失败，未填入替代值');
    } finally {
      if (epoch === state.epoch) {
        state.macCloneBusy = false;
        button.textContent = '克隆客户端 MAC';
        input.disabled = false;
        syncWriteAccess();
      }
    }
  }
  function updateWANControls(blocked = Boolean(writeBlocked())) {
    const proto = $('wan-proto').value;
    all('.wan-pppoe').forEach(row => { row.hidden = proto !== 'pppoe'; all('input', row).forEach(input => { input.disabled = blocked || proto !== 'pppoe'; }); });
    all('.wan-static').forEach(row => { row.hidden = proto !== 'static'; all('input', row).forEach(input => { input.disabled = blocked || proto !== 'static'; }); });
    $('wan-password').disabled = blocked || proto !== 'pppoe' || $('wan-password-clear').checked;
    $('wan-dns').disabled = blocked || $('wan-peerdns').checked;
  }
  function validDNS(value) {
    if (validIPv4(value)) return true;
    return validUnicastIPv6(value);
  }
  function validDnsAddress(value) {
    return validIPv4(value) || validIPv6(value);
  }
  function validDnsHttps(value) {
    if (typeof value !== 'string' || value.length > 255 ||
      !/^https:\/\//.test(value) || /[^\x21-\x7e]|[#'"\\]/.test(value)) return false;
    const authority = value.slice(8).split('/')[0];
    if (!authority || !value.slice(8).includes('/') || authority.includes('@')) return false;
    let host = authority; let port = '';
    if (authority.startsWith('[')) {
      const close = authority.indexOf(']');
      if (close < 0 || !validIPv6(authority.slice(1, close))) return false;
      if (authority.slice(close + 1)) {
        if (authority[close + 1] !== ':') return false;
        port = authority.slice(close + 2);
        if (!port) return false;
      }
    } else {
      const parts = authority.split(':');
      if (parts.length > 2) return false;
      host = parts[0];
      if (!validIPv4(host) && !validDnsDomain(host)) return false;
      if (parts.length === 2) {
        port = parts[1];
        if (!port) return false;
      }
    }
    return !port || /^\d{1,5}$/.test(port) && Number(port) > 0 && Number(port) <= 65535;
  }
  function validDnsDomain(value) {
    if (typeof value !== 'string' || !value || value.length > 253 || value.includes('/')) return false;
    return value.split('.').every(label => label.length > 0 && label.length <= 63 &&
      !label.startsWith('-') && !label.endsWith('-') && /^[A-Za-z0-9-]+$/.test(label));
  }
  function validDnsGroup(value) {
    return typeof value === 'string' && /^[A-Za-z0-9_]{1,63}$/.test(value);
  }
  function validMask(value) {
    if (!validIPv4(value)) return false;
    const binary = value.split('.').map(part => Number(part).toString(2).padStart(8, '0')).join('');
    return /^1+0{2,}$/.test(binary);
  }
  function collectNetwork() {
    const value = id => $(id).value.trim();
    const proto = value('wan-proto');
    fail(['dhcp', 'pppoe', 'static'].includes(proto), '请选择受支持的 WAN 连接方式。', $('wan-proto'), 'wan');
    if (proto === 'pppoe') fail(Boolean(value('wan-username')), '请填写宽带拨号账户。', $('wan-username'), 'wan');
    if (proto === 'static') {
      fail(validIPv4(value('wan-ipaddr')), 'WAN IPv4 地址格式不正确。', $('wan-ipaddr'), 'wan');
      fail(validMask(value('wan-netmask')), 'WAN 子网掩码必须连续，支持 /1 至 /30。', $('wan-netmask'), 'wan');
      fail(validIPv4(value('wan-gateway')), '默认网关 IPv4 地址格式不正确。', $('wan-gateway'), 'wan');
    }
    const dns = value('wan-dns').split(/[\s,，]+/).filter(Boolean);
    fail(dns.length <= 3 && dns.every(validDNS) && new Set(dns).size === dns.length, 'DNS 应为不重复的有效 IP 地址，最多 3 个，以逗号或空格分隔。', $('wan-dns'), 'wan');
    fail($('wan-peerdns').checked || dns.length > 0, '不使用上游 DNS 时，请填写至少一个自定义 DNS。', $('wan-dns'), 'wan');
    fail(validIPv4(value('lan-ipaddr')), 'LAN IPv4 地址格式不正确。', $('lan-ipaddr'), 'lan');
    fail(validMask(value('lan-netmask')), 'LAN 子网掩码必须连续，支持 /1 至 /30。', $('lan-netmask'), 'lan');
    const wanMac = value('wan-macaddr').toUpperCase();
    const lanMac = value('lan-macaddr').toUpperCase();
    fail(!wanMac || validMac(wanMac), 'WAN MAC 地址应为有效的单播 MAC 地址，或留空保留当前值。', $('wan-macaddr'), 'wan');
    fail(!lanMac || validMac(lanMac), 'LAN MAC 地址应为有效的单播 MAC 地址，或留空保留当前值。', $('lan-macaddr'), 'lan');
    fail(!(wanMac && lanMac && wanMac === lanMac), 'WAN 与 LAN MAC 地址相同，请修改其中一项或留空。', $('lan-macaddr'), 'lan');
    const wan = {
      proto, username: value('wan-username'), password: proto === 'pppoe' && !$('wan-password-clear').checked ? $('wan-password').value : '',
      password_clear: proto === 'pppoe' && $('wan-password-clear').checked, ipaddr: value('wan-ipaddr'), netmask: value('wan-netmask'), gateway: value('wan-gateway'), macaddr: wanMac, dns, peerdns: $('wan-peerdns').checked
    };
    return { wan, lan: { ipaddr: value('lan-ipaddr'), netmask: value('lan-netmask'), macaddr: lanMac } };
  }

  function element(tag, className = '', content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = str(content);
    return node;
  }
  function makeStatusToggle(enabled, label = '状态') {
    const button = element('button', 'table-status-toggle', enabled ? '启用' : '停用');
    button.type = 'button';
    button.setAttribute('role', 'button');
    button.setAttribute('aria-label', label);
    button.tabIndex = 0;
    setStatusToggle(button, enabled);
    return button;
  }
  function setStatusToggle(button, enabled) {
    button.value = enabled ? 'enabled' : 'disabled';
    button.textContent = enabled ? '启用' : '停用';
    button.setAttribute('aria-pressed', str(Boolean(enabled)));
    button.classList.toggle('is-disabled', !enabled);
  }
  function requireApplied(result) {
    if (result && result.pending === true) {
      state.legacyPending = true;
      updateConnection();
      throw new ApiError('INCOMPATIBLE_PENDING', '设备返回旧版待确认事务，已暂停写入；当前页面不会自动确认。请通过原管理界面或可信本地维护通道处理。');
    }
    if (!result || result.applied !== true) {
      throw new ApiError('INCOMPATIBLE_APPLY', '设备未返回 applied:true，无法核实配置已保存。');
    }
  }
  async function commitImmediateToggle(view, payload, successMessage, reload = view) {
    const blocked = writeBlocked();
    if (blocked || state.view !== view || !state.ready.has(view)) { flash(blocked || '请先成功读取当前配置。', 'warning'); return false; }
    if (state.dirty.has(view) ||
      all('[data-secret]', $('view-' + view)).some(input => input.value !== '')) {
      flash('本页有未保存的编辑；请先保存或刷新后再单独切换状态。未提交其他编辑。', 'warning');
      return false;
    }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    state.writing = true;
    syncWriteAccess();
    let saved = false;
    try {
      fail(bytesOf(JSON.stringify(payload)) <= MAX_BODY, '配置超过 16,384 字节，未发送状态切换。');
      const result = await api(configAction(view), { method: 'POST', body: payload });
      if (epoch !== state.epoch) return false;
      requireApplied(result);
      if (viewEpoch !== state.viewEpoch || state.view !== view) return false;
      saved = true;
      flash(modeText(successMessage, '演示状态已保存到本页内存，未写入真实设备。'), 'success');
      state.dirty.delete(view);
      updateDirty(view);
      return true;
    } catch (error) {
      if (epoch === state.epoch) {
        if (['TIMEOUT', 'NETWORK_ERROR', 'ABORTED', 'RESPONSE_TOO_LARGE', 'INVALID_RESPONSE', 'INCOMPATIBLE_APPLY', 'INCOMPATIBLE_PENDING'].includes(error.code)) {
          state.ready.delete(view);
          flash('状态写入结果未核实，不会自动重发。请刷新核实设备配置。' + ' ' + describeError(error), 'error');
        } else handleError(error, '保存状态失败');
      }
      return false;
    } finally {
      if (epoch === state.epoch) {
        state.writing = false;
        syncWriteAccess();
        if (saved && reload && state.view === reload && viewEpoch === state.viewEpoch) await loadConfiguration(reload);
        scheduleStatus();
      }
    }
  }
  function makeInput(id, type = 'text', value = '') {
    const input = element('input'); if (id) input.id = id; input.type = type; input.autocomplete = 'off';
    if (type !== 'password') input.value = str(value);
    else { input.autocomplete = 'new-password'; input.dataset.secret = 'true'; }
    return input;
  }
  function makeCheck(id, checked, label) {
    const input = makeInput(id, 'checkbox'); input.checked = Boolean(checked);
    const wrapper = element('label', 'check-line'); wrapper.htmlFor = id; wrapper.append(input, document.createTextNode(label));
    return { input, wrapper };
  }
  function addFormRow(parent, labelText, control, help, id) {
    const row = element('div', 'form-row');
    const label = element('label', '', labelText); if (id) label.htmlFor = id;
    const field = element('div', 'field-control'); field.append(control);
    row.append(label, field, element('p', 'field-help', help)); parent.append(row); return row;
  }
  function option(select, value, label) { const item = element('option', '', label); item.value = str(value); select.append(item); }
  function makeSelect(id, values, selected) {
    const select = element('select'); if (id) select.id = id;
    values.forEach(([value, label]) => option(select, value, label));
    selectValue(select, selected);
    return select;
  }

  function setVlanTab(id, focus = false) {
    if (!['wan', 'lan1', 'lan2'].includes(id)) return;
    state.vlanTab = id;
    const blocked = Boolean(writeBlocked()) || !state.ready.has('vlan');
    state.vlanRows.forEach(row => {
      const active = row.id === id;
      row.tab.setAttribute('role', 'tab');
      row.tab.setAttribute('aria-controls', row.panel.id);
      row.tab.setAttribute('aria-selected', str(active));
      row.tab.classList.toggle('is-active', active);
      row.tab.tabIndex = active ? 0 : -1;
      row.tab.disabled = false;
      row.panel.setAttribute('role', 'tabpanel');
      row.panel.setAttribute('aria-labelledby', row.tab.id);
      row.panel.hidden = !active;
      all('input,select,button', row.panel).forEach(control => { control.disabled = blocked || !active; });
      if (active && focus) row.tab.focus();
    });
    updateVlanSharedState(blocked);
  }
  function updateVlanSharedState(blocked = Boolean(writeBlocked()) || !state.ready.has('vlan')) {
    const lan1 = state.vlanRows.find(row => row.id === 'lan1');
    const lan2 = state.vlanRows.find(row => row.id === 'lan2');
    if (!lan1 || !lan2) return;
    const shared = lan1.enabled.checked && lan2.enabled.checked &&
      Number(lan1.vid.value) === Number(lan2.vid.value);
    lan2.sharedNote.hidden = !shared;
    [lan2.ipaddr, lan2.netmask, lan2.macaddr].forEach(control => {
      control.disabled = blocked || state.vlanTab !== 'lan2' || shared;
    });
  }

  function renderVlan(data) {
    const container = $('vlan-ports');
    container.replaceChildren();
    const tabs = $('vlan-port-tabs');
    tabs.replaceChildren();
    state.vlanRows = [];
    const labels = { lan1: 'LAN 1', lan2: 'LAN 2', wan: 'WAN' };
    ['wan', 'lan1', 'lan2'].forEach(id => {
      const port = data.ports.find(item => item.id === id);
      const panel = element('article', 'panel');
      panel.id = 'vlan-panel-' + id;
      panel.tabIndex = 0;
      const heading = element('div', 'panel-heading');
      heading.append(element('h2', '', labels[id]), element('span', 'mono', id));
      panel.append(heading);
      const prefix = 'vlan-' + id;
      const enabled = makeCheck(prefix + '-enabled', port.enabled, '启用此端口配置');
      addFormRow(panel, '端口状态', enabled.wrapper, '关闭后保留下方参数，但不启用此端口配置。', enabled.input.id);
      const vid = makeInput(prefix + '-vid', 'number', port.vid); vid.min = '1'; vid.max = '4094'; vid.step = '1';
      addFormRow(panel, 'VLAN ID', vid, '范围 1–4094；设备可能对端口成员关系另有限制。', vid.id);
      const ipaddr = makeInput(prefix + '-ipaddr', 'text', port.ipaddr); ipaddr.inputMode = 'decimal'; ipaddr.maxLength = 15;
      addFormRow(panel, 'IPv4 地址', ipaddr, 'WAN 端口可留空；填写时需同时填写有效掩码。', ipaddr.id);
      const netmask = makeInput(prefix + '-netmask', 'text', port.netmask); netmask.inputMode = 'decimal'; netmask.maxLength = 15;
      addFormRow(panel, '子网掩码', netmask, '连续掩码 /1 至 /30；无地址时可留空。', netmask.id);
      const macaddr = makeInput(prefix + '-macaddr', 'text', port.macaddr); macaddr.maxLength = 17; macaddr.spellcheck = false; macaddr.placeholder = '留空保留当前值';
      addFormRow(panel, 'MAC 地址', macaddr, '留空保留设备当前值；不会从设备状态推测或填入 MAC。', macaddr.id);
      const sharedNote = element('div', 'inset-note vlan-shared-note',
        'LAN 1 与 LAN 2 当前启用且使用相同 VID，共享同一个 LAN IPv4 地址、掩码与 MAC；提交时以 LAN 1 的值为准。');
      sharedNote.hidden = true;
      if (id === 'lan2') panel.append(sharedNote);
      container.append(panel);
      const tab = element('button', 'tab vlan-port-tab', labels[id]);
      tab.type = 'button';
      tab.id = 'vlan-tab-' + id;
      tab.addEventListener('click', () => setVlanTab(id));
      tab.addEventListener('keydown', event => {
        const order = ['wan', 'lan1', 'lan2'];
        const index = order.indexOf(id);
        let next;
        if (event.key === 'ArrowRight') next = (index + 1) % order.length;
        else if (event.key === 'ArrowLeft') next = (index + order.length - 1) % order.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = order.length - 1;
        if (next !== undefined) { event.preventDefault(); setVlanTab(order[next], true); }
      });
      const row = { id, enabled: enabled.input, vid, ipaddr, netmask, macaddr, panel, tab, sharedNote };
      state.vlanRows.push(row);
      [enabled.input, vid].forEach(control => {
        control.addEventListener('input', () => updateVlanSharedState());
        control.addEventListener('change', () => updateVlanSharedState());
      });
    });
    ['wan', 'lan1', 'lan2'].forEach(id => tabs.append(state.vlanRows.find(row => row.id === id).tab));
    setVlanTab(state.vlanTab);
  }
  function collectVlan() {
    fail(state.vlanRows.length === 3, '端口 VLAN 配置不完整，请重新读取。');
    const ports = ['lan1', 'lan2', 'wan'].map(id => {
      const row = state.vlanRows.find(item => item.id === id);
      fail(Boolean(row), '端口 VLAN 配置缺少 ' + id + '，请重新读取。');
      const vid = Number(row.vid.value);
      const ipaddr = row.ipaddr.value.trim();
      const netmask = row.netmask.value.trim();
      const macaddr = row.macaddr.value.trim().toUpperCase();
      fail(Number.isInteger(vid) && vid >= 1 && vid <= 4094, 'VLAN ID 应为 1–4094 的整数。', row.vid);
      return { id: row.id, enabled: row.enabled.checked, vid, ipaddr, netmask, macaddr };
    });
    const lan1 = ports.find(port => port.id === 'lan1');
    const lan2 = ports.find(port => port.id === 'lan2');
    const sharedLan = lan1.enabled && lan2.enabled && lan1.vid === lan2.vid;
    fail(lan1.enabled, 'LAN 1 管理 VLAN 必须保持启用。', state.vlanRows.find(row => row.id === 'lan1').enabled);
    if (sharedLan) {
      lan2.ipaddr = lan1.ipaddr;
      lan2.netmask = lan1.netmask;
      lan2.macaddr = lan1.macaddr;
    }
    ports.forEach(port => {
      fail(!port.macaddr || validMac(port.macaddr), '端口 MAC 地址应为有效的单播 MAC 地址，或留空。',
        state.vlanRows.find(row => row.id === port.id).macaddr);
      fail(!port.ipaddr && !port.netmask || validIPv4(port.ipaddr) && validMask(port.netmask),
        '端口 IPv4 地址与连续子网掩码必须同时有效，或同时留空。', state.vlanRows.find(row => row.id === port.id).ipaddr);
    });
    fail(!lan1.enabled || validIPv4(lan1.ipaddr) && validMask(lan1.netmask),
      '启用 LAN 1 时必须配置有效 IPv4 地址与连续子网掩码。', state.vlanRows.find(row => row.id === 'lan1').ipaddr);
    fail(!lan2.enabled || sharedLan || validIPv4(lan2.ipaddr) && validMask(lan2.netmask),
      '独立启用 LAN 2 VLAN 时必须配置自己的有效 IPv4 地址与连续子网掩码。', state.vlanRows.find(row => row.id === 'lan2').ipaddr);
    for (let i = 0; i < ports.length; i++) {
      for (let j = 0; j < i; j++) {
        const current = ports[i];
        const previous = ports[j];
        const allowedSharedLan = sharedLan &&
          ((current.id === 'lan1' && previous.id === 'lan2') ||
           (current.id === 'lan2' && previous.id === 'lan1'));
        fail(!current.enabled || !previous.enabled || current.vid !== previous.vid || allowedSharedLan,
          '只有 LAN 1 与 LAN 2 可以共享 VID；WAN 和其他启用端口必须使用不同 VID。',
          state.vlanRows.find(row => row.id === current.id).vid);
      }
    }
    return { ports };
  }

  function renderIPv6(data) {
    const wan = data.wan; const lan = data.lan;
    $('ipv6-wan-enabled').checked = wan.enabled;
    $('ipv6-lan-enabled').checked = lan.enabled;
    inputValue('ipv6-wan-interface', wan.interface);
    selectValue($('ipv6-wan-mode'), wan.mode);
    selectValue($('ipv6-wan-prefix'), wan.prefix);
    selectValue($('ipv6-wan-duid'), wan.duid);
    inputValue('ipv6-wan-ipaddr', wan.ipaddr);
    inputValue('ipv6-wan-prefixlen', wan.prefixlen);
    inputValue('ipv6-wan-gateway', wan.gateway);
    inputValue('ipv6-wan-dns', Array.isArray(wan.dns) ? wan.dns.join(', ') : '');
    selectValue($('ipv6-lan-mode'), lan.mode);
    selectValue($('ipv6-lan-type'), lan.type);
    inputValue('ipv6-lan-interface', lan.interface);
    selectValue($('ipv6-lan-prefix'), lan.prefix);
    inputValue('ipv6-lan-ipaddr', lan.ipaddr);
    inputValue('ipv6-lan-ra-bind', lan.ra_bind);
    inputValue('ipv6-lan-dns', Array.isArray(lan.dns) ? lan.dns.join(', ') : '');
    updateIPv6Controls();
  }
  function updateIPv6Controls(blocked = Boolean(writeBlocked()) || !state.ready.has('ipv6')) {
    const wanEnabled = $('ipv6-wan-enabled').checked;
    const lanEnabled = $('ipv6-lan-enabled').checked;
    const staticMode = $('ipv6-wan-mode').value === 'static';
    ['ipv6-wan-interface', 'ipv6-wan-mode', 'ipv6-wan-prefix', 'ipv6-wan-duid', 'ipv6-wan-dns'].forEach(id => {
      $(id).disabled = blocked || !wanEnabled;
    });
    all('.ipv6-wan-static').forEach(row => {
      row.hidden = !staticMode;
      all('input', row).forEach(input => { input.disabled = blocked || !wanEnabled || !staticMode; });
    });
    const dhcpMode = $('ipv6-wan-mode').value === 'dhcpv6';
    $('ipv6-wan-prefix').disabled = blocked || !wanEnabled || !dhcpMode;
    $('ipv6-wan-duid').disabled = blocked || !wanEnabled || !dhcpMode;
    const staticLan = $('ipv6-lan-type').value === 'static';
    ['ipv6-lan-mode', 'ipv6-lan-type', 'ipv6-lan-interface', 'ipv6-lan-prefix', 'ipv6-lan-ra-bind', 'ipv6-lan-dns'].forEach(id => {
      $(id).disabled = blocked || !lanEnabled;
    });
    all('.ipv6-lan-static').forEach(row => {
      row.hidden = !staticLan;
      all('input', row).forEach(input => { input.disabled = blocked || !lanEnabled || !staticLan; });
    });
  }
  function parseIPv6DNS(input, label, control) {
    const entries = input.trim().split(/[\s,，]+/).filter(Boolean);
    fail(entries.length <= 3 && entries.every(validUnicastIPv6) && new Set(entries.map(item => item.toLowerCase())).size === entries.length,
      label + '应为不重复的单播 IPv6 地址，最多 3 个。', control);
    return entries;
  }
  function collectIPv6() {
    const value = id => $(id).value.trim();
    const wanEnabled = $('ipv6-wan-enabled').checked;
    const lanEnabled = $('ipv6-lan-enabled').checked;
    const wanMode = value('ipv6-wan-mode');
    const wanInterface = value('ipv6-wan-interface');
    const wanStatic = wanMode === 'static';
    const wanAddress = wanStatic || !wanEnabled ? value('ipv6-wan-ipaddr') : '';
    const wanPrefixlen = wanStatic || !wanEnabled ? value('ipv6-wan-prefixlen') : '';
    const wanGateway = wanStatic || !wanEnabled ? value('ipv6-wan-gateway') : '';
    if (wanEnabled) {
      fail(validInterfaceName(wanInterface), 'WAN IPv6 逻辑接口应为 1–15 位设备接口名称。', $('ipv6-wan-interface'));
      fail(['dhcpv6', 'relay', 'static'].includes(wanMode), '请选择受支持的 WAN IPv6 获取方式。', $('ipv6-wan-mode'));
      fail(['auto', '60', '62', '64'].includes(value('ipv6-wan-prefix')), 'WAN IPv6 前缀应为自动、60、62 或 64。', $('ipv6-wan-prefix'));
      fail(['default', 'random'].includes(value('ipv6-wan-duid')), 'DHCPv6 标识策略应为默认或随机。', $('ipv6-wan-duid'));
      if (wanStatic) {
        fail(validUnicastIPv6(wanAddress), '静态 WAN IPv6 地址格式无效或不是单播地址。', $('ipv6-wan-ipaddr'));
        fail(/^(?:0|[1-9]\d{0,2})$/.test(wanPrefixlen) && Number(wanPrefixlen) <= 128, '静态 WAN IPv6 前缀长度应为 0–128。', $('ipv6-wan-prefixlen'));
        fail(!wanGateway || validUnicastIPv6(wanGateway), 'WAN IPv6 网关应为空或有效的单播地址。', $('ipv6-wan-gateway'));
      } else {
        fail(!wanAddress || validUnicastIPv6(wanAddress), 'WAN IPv6 地址格式无效。', $('ipv6-wan-ipaddr'));
        fail(!wanPrefixlen || /^(?:0|[1-9]\d{0,2})$/.test(wanPrefixlen) && Number(wanPrefixlen) <= 128, 'WAN IPv6 前缀长度应为 0–128 或留空。', $('ipv6-wan-prefixlen'));
        fail(!wanGateway || validUnicastIPv6(wanGateway), 'WAN IPv6 网关格式无效。', $('ipv6-wan-gateway'));
      }
    }
    const wanDNS = wanEnabled ? parseIPv6DNS(value('ipv6-wan-dns'), 'WAN DNS ', $('ipv6-wan-dns')) :
      value('ipv6-wan-dns').split(/[\s,，]+/).filter(Boolean);
    const lanMode = value('ipv6-lan-mode');
    const lanType = value('ipv6-lan-type');
    const lanInterface = value('ipv6-lan-interface');
    const lanAddress = lanType === 'static' || !lanEnabled ? value('ipv6-lan-ipaddr') : '';
    const raBind = value('ipv6-lan-ra-bind');
    if (lanEnabled) {
      fail(['stateful', 'stateless', 'both'].includes(lanMode), '请选择受支持的 LAN IPv6 地址分配模式。', $('ipv6-lan-mode'));
      fail(['auto', 'static', 'relay'].includes(lanType), '请选择受支持的 LAN IPv6 前缀来源。', $('ipv6-lan-type'));
      fail(lanType !== 'relay' || wanEnabled && wanMode === 'relay', '启用 LAN IPv6 中继时，WAN IPv6 必须同时启用并选择中继模式。', $('ipv6-lan-type'));
      fail(validInterfaceName(lanInterface), 'LAN IPv6 逻辑接口应为 1–15 位设备接口名称。', $('ipv6-lan-interface'));
      fail(['auto', '60', '62', '64'].includes(value('ipv6-lan-prefix')), 'LAN IPv6 前缀应为自动、60、62 或 64。', $('ipv6-lan-prefix'));
      fail(lanType !== 'static' || validUnicastIPv6(lanAddress), '静态 LAN IPv6 地址格式无效或不是单播地址。', $('ipv6-lan-ipaddr'));
      fail(lanType !== 'static' || ['60', '62', '64'].includes(value('ipv6-lan-prefix')), '静态 LAN IPv6 必须指定 60、62 或 64 的前缀长度；地址只填写单播 IPv6，不附加斜杠前缀。', $('ipv6-lan-prefix'));
      fail(!raBind || validInterfaceName(raBind), 'RA 绑定接口应为空或有效的设备接口名称。', $('ipv6-lan-ra-bind'));
    }
    const lanDNS = lanEnabled ? parseIPv6DNS(value('ipv6-lan-dns'), 'LAN DNS ', $('ipv6-lan-dns')) :
      value('ipv6-lan-dns').split(/[\s,，]+/).filter(Boolean);
    return {
      wan: { enabled: wanEnabled, interface: wanInterface, mode: wanMode, prefix: value('ipv6-wan-prefix'), duid: value('ipv6-wan-duid'), ipaddr: wanAddress, prefixlen: wanPrefixlen, gateway: wanGateway, dns: wanDNS },
      lan: { enabled: lanEnabled, mode: lanMode, type: lanType, interface: lanInterface, prefix: value('ipv6-lan-prefix'), ipaddr: lanAddress, ra_bind: raBind, dns: lanDNS }
    };
  }

  function routeTable(body, routes, family) {
    body.replaceChildren();
    routes.forEach(route => {
      const tr = element('tr');
      tr.append(cell(route.protocol), cell(route.target, 'mono break-anywhere'), cell(route.mask, 'mono'), cell(route.distance), cell(route.metric, 'priority-cell'), cell(route.gateway, 'mono'), cell(route.interface, 'mono'));
      body.append(tr);
    });
    if (!routes.length) emptyRow(body, 7, '设备未返回' + (family === 'ipv4' ? ' IPv4' : ' IPv6') + '路由。');
  }
  function renderRouteTables(data) {
    routeTable($('routes-ipv4-body'), data.ipv4, 'ipv4');
    routeTable($('routes-ipv6-body'), data.ipv6, 'ipv6');
    setRoutesTab(state.routeTab);
  }
  function renderStaticRoutes(data) {
    $('routes-editor').replaceChildren();
    state.routeRows = [];
    const tableWrap = element('div', 'table-scroll route-editor-scroll');
    const table = element('table', 'data-table route-editor-table');
    const head = element('thead');
    const header = element('tr');
    ['状态', '地址族', '目标地址', '掩码 / 前缀', '网关', '优先级', '接口', '操作'].forEach(label => {
      const th = element('th', '', label);
      th.scope = 'col';
      header.append(th);
    });
    head.append(header);
    const body = element('tbody');
    table.append(head, body);
    tableWrap.append(table);
    $('routes-editor').append(tableWrap);
    state.routeEditorBody = body;
    data.routes.forEach(route => appendRoute(route, true));
    updateEmptyRoutes();
  }
  function renderRoutes(data) {
    renderRouteTables(data);
    if (Array.isArray(data.routes)) renderStaticRoutes(data);
  }
  function updateEmptyRoutes() {
    if (!state.routeEditorBody) return;
    all('.route-empty', state.routeEditorBody).forEach(row => row.remove());
    if (!state.routeRows.length) {
      const row = element('tr', 'route-empty');
      const empty = cell('尚无静态路由。点击“添加路由”填写明确的目标、掩码、网关或接口。', 'table-empty');
      empty.colSpan = 8;
      row.append(empty);
      state.routeEditorBody.append(row);
    }
  }
  function appendRoute(route = {}, existing = false) {
    const index = ++state.routeCounter;
    const row = element('tr', 'route-editor-table-row');
    const active = makeStatusToggle(route.enabled !== false, '静态路由状态');
    const family = makeSelect('route-' + index + '-family', [['ipv4', 'IPv4'], ['ipv6', 'IPv6']], route.family || 'ipv4');
    family.setAttribute('aria-label', '静态路由地址族');
    const target = makeInput('route-' + index + '-target', 'text', route.target); target.maxLength = 39; target.spellcheck = false; target.placeholder = '目标地址';
    target.setAttribute('aria-label', '静态路由目标地址');
    const mask = makeInput('route-' + index + '-mask', 'text', route.mask); mask.maxLength = 39; mask.spellcheck = false; mask.placeholder = '掩码 / 前缀长度';
    mask.setAttribute('aria-label', '静态路由掩码或前缀长度');
    const gateway = makeInput('route-' + index + '-gateway', 'text', route.gateway); gateway.maxLength = 39; gateway.spellcheck = false; gateway.placeholder = '可留空';
    gateway.setAttribute('aria-label', '静态路由网关');
    const metric = makeInput('route-' + index + '-metric', 'number', route.metric); metric.min = '0'; metric.max = '65535'; metric.step = '1';
    metric.setAttribute('aria-label', '路由优先级');
    const iface = element('select'); iface.id = 'route-' + index + '-interface';
    const originalInterface = str(route.interface);
    const interfaceAvailable = state.routeInterfaces.some(([value]) => value === originalInterface);
    if (existing && !interfaceAvailable) {
      const current = element('option', '', originalInterface ?
        '当前接口不可用：' + originalInterface : '当前未指定逻辑接口');
      current.value = originalInterface;
      current.disabled = true;
      iface.append(current);
    }
    state.routeInterfaces.forEach(([value, label]) => option(iface, value, label));
    if (!originalInterface && !state.routeInterfaces.length) {
      const unavailable = element('option', '', '无已启用的 VLAN 逻辑接口');
      unavailable.value = '';
      unavailable.disabled = true;
      iface.append(unavailable);
    }
    iface.value = interfaceAvailable ? originalInterface :
      existing ? originalInterface : str(state.routeInterfaces[0] && state.routeInterfaces[0][0]);
    iface.setAttribute('aria-label', '静态路由逻辑接口');
    const remove = element('button', 'text-button remove-route table-delete-toggle', '删除'); remove.type = 'button';
    remove.setAttribute('aria-label', '删除静态路由 ' + (str(route.target) || '新规则'));
    [active, family, target, mask, gateway, metric, iface, remove].forEach(control => {
      const td = element('td');
      td.append(control);
      row.append(td);
    });
    const entry = {
      id: str(route.id), family, target, mask, gateway, metric, interface: iface,
      enabled: active, originalInterface, existingRoute: existing, row
    };
    state.routeRows.push(entry);
    active.addEventListener('click', () => toggleStaticRouteStatus(entry));
    remove.addEventListener('click', async () => {
      const epoch = state.epoch;
      const viewEpoch = state.viewEpoch;
      await confirmDynamicDelete({
        key: 'static-routes',
        view: 'static-routes',
        scope: '静态路由「' + (str(route.target) || '新规则') + '」',
        epoch,
        viewEpoch,
        current: () => state.routeRows.includes(entry),
        remove: () => {
          state.routeRows = state.routeRows.filter(item => item !== entry);
          row.remove();
          updateEmptyRoutes();
        }
      });
    });
    if (state.routeEditorBody) state.routeEditorBody.append(row);
    updateEmptyRoutes();
    return entry;
  }
  function validIPv4RouteMask(value) {
    if (!validIPv4(value)) return false;
    const bits = value.split('.').map(part => Number(part).toString(2).padStart(8, '0')).join('');
    return /^1*0*$/.test(bits);
  }
  function validIPv6RouteMask(value) {
    return /^(?:0|[1-9]\d{0,2})$/.test(value) && Number(value) <= 128;
  }
  function canonicalRouteTarget(family, target, mask) {
    if (family === 'ipv4') {
      const address = target.split('.').reduce((value, part) => ((value << 8) | Number(part)) >>> 0, 0);
      const netmask = mask.split('.').reduce((value, part) => ((value << 8) | Number(part)) >>> 0, 0);
      return ((address & netmask) >>> 0) === address;
    }
    const words = ipv6Words(target);
    if (!words) return false;
    const prefix = Number(mask);
    const address = words.reduce((value, word) => (value << 16n) | BigInt(word), 0n);
    const routeMask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);
    return (address & routeMask) === address;
  }
  function collectRoutes() {
    fail(state.routeRows.length <= MAX_ROUTES, '最多支持 ' + MAX_ROUTES + ' 条静态路由。');
    const seen = new Set();
    const routes = state.routeRows.map(row => {
      const family = row.family.value;
      const target = row.target.value.trim();
      const mask = row.mask.value.trim();
      const gateway = row.gateway.value.trim();
      const metric = Number(row.metric.value);
      const iface = row.interface.value.trim();
      fail(['ipv4', 'ipv6'].includes(family), '请选择 IPv4 或 IPv6 路由。', row.family);
      const validTarget = family === 'ipv4' ? validIPv4(target) : validIPv6(target);
      const validMask = family === 'ipv4' ? validIPv4RouteMask(mask) : validIPv6RouteMask(mask);
      fail(validTarget, '静态路由目标地址与所选地址族不匹配。', row.target);
      fail(validMask, family === 'ipv4' ? 'IPv4 路由掩码必须为连续掩码（允许默认路由 0.0.0.0）。' : 'IPv6 路由掩码应为 0–128 的十进制前缀长度。', row.mask);
      fail(canonicalRouteTarget(family, target, mask), '路由目标必须是掩码或前缀对应的网络地址。', row.target);
        const validGateway = !gateway || (family === 'ipv4' ? validIPv4(gateway) && gateway !== '0.0.0.0' && !gateway.startsWith('127.') &&
          Number(gateway.split('.')[0]) < 224 && gateway !== '255.255.255.255' : validUnicastIPv6(gateway));
      fail(validGateway, '路由网关应为空或与地址族相符的有效单播地址。', row.gateway);
      const availableInterface = state.routeInterfaces.some(([name]) => name === iface);
      const unchangedDisabledInterface = !row.enabled.value && row.existingRoute && row.originalInterface === iface;
      fail(availableInterface || unchangedDisabledInterface,
        '启用静态路由时必须选择当前已启用 VLAN 对应的 WAN、LAN 1 或独立 LAN 2 接口；已停用规则可保留未变化的旧接口。',
        row.interface);
      fail(!availableInterface || validInterfaceName(iface), '静态路由逻辑接口名称无效。', row.interface);
      fail(Number.isInteger(metric) && metric >= 0 && metric <= 65535, '优先级应为 0–65535 的整数。', row.metric);
      const enabled = row.enabled.value === 'enabled';
      if (enabled) {
        const signature = [family, target.toLowerCase(), mask.toLowerCase(), gateway.toLowerCase(), iface].join('|');
        fail(!seen.has(signature), '静态路由列表中有重复路由。', row.target);
        seen.add(signature);
      }
      const result = { family, target, mask, gateway, metric: Number.isInteger(metric) ? metric : 0, interface: iface, enabled };
      if (row.id) result.id = row.id;
      return result;
    });
    return { routes };
  }
  async function toggleStaticRouteStatus(entry) {
    if (writeBlocked() || state.view !== 'static-routes' || !state.ready.has('static-routes') ||
      !state.routeRows.includes(entry)) return false;
    if (!entry.id) { flash('新静态路由尚未保存，不能单独切换状态。', 'warning'); return; }
    const baseline = state.config['static-routes'];
    const matching = baseline && Array.isArray(baseline.routes) && baseline.routes.filter(item => item.id === entry.id);
    if (!matching || matching.length !== 1) { flash('找不到唯一的已保存静态路由记录，未切换状态。', 'warning'); return false; }
    const routes = baseline.routes.map(item => {
      const row = { family: item.family, target: item.target, mask: item.mask, gateway: item.gateway,
        metric: item.metric, interface: item.interface, enabled: item.id === entry.id ? !item.enabled : item.enabled };
      if (item.id) row.id = item.id;
      return row;
    });
    return commitImmediateToggle('static-routes', { routes }, '静态路由状态已保存。');
  }

  function renderWifi(data) {
    $('wifi-radios').replaceChildren();
    state.wifiRows = [];
    data.radios.forEach((radio, ri) => {
      const panel = element('article', 'panel');
      const heading = element('div', 'panel-heading');
      const title = element('div', 'panel-title-with-note');
      title.append(element('h2', '', str(radio.band) || '无线电 ' + (ri + 1)), element('span', 'wifi-radio-info', [radio.id, radio.htmode].filter(Boolean).join(' · ')));
      heading.append(title, element('span', 'panel-kicker', 'RADIO ' + (ri + 1))); panel.append(heading);
      const active = makeCheck('wifi-radio-' + ri + '-enabled', !radio.disabled, '启用此无线电');
      addFormRow(panel, '无线电状态', active.wrapper, '关闭此项会停用该频段下的所有无线网络。', active.input.id);
      const channel = element('select'); channel.id = 'wifi-radio-' + ri + '-channel';
      option(channel, 'auto', '自动选择');
      const channels = /2[.,]?4|2g/i.test(str(radio.band)) ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13] : [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];
      channels.forEach(value => option(channel, value, '信道 ' + value));
      selectValue(channel, radio.channel || 'auto', '信道 ');
      addFormRow(panel, '无线信道', channel, '可用信道受国家与驱动限制，设备会验证最终配置。', channel.id);
      const country = makeInput('wifi-radio-' + ri + '-country', 'text', radio.country); country.maxLength = 2; country.spellcheck = false;
      addFormRow(panel, '国家 / 地区代码', country, '两位国家代码，例如 CN；00 表示世界监管域。请遵守当地无线法规。', country.id);
      const row = { original: radio, active: active.input, channel, country, interfaces: [] };
      radio.interfaces.forEach((iface, ii) => {
        const prefix = 'wifi-' + ri + '-' + ii;
        const subheading = element('div', 'wifi-interface-heading'); subheading.append(element('strong', '', '无线网络 ' + (ii + 1)), element('span', 'mono', iface.id)); panel.append(subheading);
        const ifaceActive = makeCheck(prefix + '-enabled', !iface.disabled, '启用此无线网络');
        addFormRow(panel, '网络状态', ifaceActive.wrapper, '保留配置，仅切换该无线网络是否启用。', ifaceActive.input.id);
        const ssid = makeInput(prefix + '-ssid', 'text', iface.ssid); ssid.maxLength = 32; ssid.spellcheck = false;
        addFormRow(panel, '网络名称（SSID）', ssid, '1–32 字节；中文通常占用多个字节。', ssid.id);
        const encryption = element('select'); encryption.id = prefix + '-encryption';
        option(encryption, 'psk2', 'WPA2-Personal（推荐兼容）'); option(encryption, 'sae-mixed', 'WPA2 / WPA3-Personal 混合'); option(encryption, 'none', '开放网络（不安全）');
        selectValue(encryption, iface.encryption, '当前不受支持：');
        addFormRow(panel, '安全模式', encryption, 'WPA3 混合模式需要固件与客户端支持。', encryption.id);
        const key = makeInput(prefix + '-key', 'password'); key.maxLength = 64; key.placeholder = iface.key_set ? '留空保留已保存的密码' : '尚未保存密码，请设置';
        addFormRow(panel, '无线密码', key, '密码永不回填。UTF-8 编码 8–63 字节；WPA2 也支持 64 位十六进制密钥。', key.id);
        const warning = element('div', 'notice notice-warning wifi-open-warning');
        warning.append(document.createTextNode('开放网络不加密无线连接，附近人员可能接入并读取未加密流量。'));
        const ack = makeCheck(prefix + '-open-ack', false, '我了解风险，仍要启用此开放网络'); warning.append(ack.wrapper); panel.append(warning);
        const ifaceRow = { original: iface, active: ifaceActive.input, ssid, encryption, key, warning, ack: ack.input };
        row.interfaces.push(ifaceRow);
        encryption.addEventListener('change', () => { key.value = ''; ack.input.checked = false; updateWifiControls(); });
      });
      state.wifiRows.push(row);
      $('wifi-radios').append(panel);
    });
    if (!data.radios.length) { const panel = element('article', 'panel'); panel.append(element('div', 'table-empty', '设备未报告可管理的无线电。')); $('wifi-radios').append(panel); }
    updateWifiControls();
  }
  function updateWifiControls(blocked = Boolean(writeBlocked())) {
    state.wifiRows.forEach(radio => radio.interfaces.forEach(iface => {
      const open = iface.encryption.value === 'none';
      iface.warning.hidden = !open;
      iface.key.disabled = blocked || open;
      iface.ack.disabled = blocked || !open;
    }));
  }
  function collectWifi() {
    const radios = state.wifiRows.map(radio => {
      const country = radio.country.value.trim().toUpperCase();
      fail(/^(?:[A-Z]{2}|00)$/.test(country), '请填写有效的两位国家代码，例如 CN 或 00。', radio.country);
      const channel = radio.channel.value;
      fail(channel === 'auto' || /^\d{1,3}$/.test(channel) && Number(channel) > 0, '无线信道必须为 auto 或正整数。', radio.channel);
      const interfaces = radio.interfaces.map(iface => {
        const ssid = iface.ssid.value;
        const encryption = iface.encryption.value;
        const key = encryption === 'none' ? '' : iface.key.value;
        fail(bytesOf(ssid) >= 1 && bytesOf(ssid) <= 32 && !/[\u0000-\u001f\u007f]/.test(ssid), 'SSID 必须为 1–32 字节，且不能含控制字符。', iface.ssid);
        fail(['psk2', 'sae-mixed', 'none'].includes(encryption), '请选择 WPA2、WPA2/WPA3 混合或明确确认的开放模式。', iface.encryption);
        const validKey = bytesOf(key) >= 8 && bytesOf(key) <= 63 && !/[\u0000-\u001f\u007f]/.test(key) || encryption === 'psk2' && /^[a-fA-F0-9]{64}$/.test(key);
        fail(!key || validKey, '无线密码应为 UTF-8 编码 8–63 字节；64 位密钥仅限 WPA2 十六进制格式。', iface.key);
        fail(encryption === 'none' || Boolean(key) || iface.original.key_set && iface.original.encryption !== 'none', '此无线网络尚无密码，请先设置密码。', iface.key);
        fail(encryption !== 'none' || !radio.active.checked || !iface.active.checked || iface.ack.checked, '请明确确认开放无线网络的安全风险。', iface.ack);
        return { id: str(iface.original.id), ssid, encryption, key, disabled: !iface.active.checked };
      });
      return { id: str(radio.original.id), channel, country, disabled: !radio.active.checked, interfaces };
    });
    return { radios };
  }

  function validDhcpClientsStatus(data) {
    return data && typeof data === 'object' && Array.isArray(data.clients) && data.clients.length <= 4096 &&
      data.clients.every(client => client && typeof client === 'object' &&
        typeof client.ip === 'string' && typeof client.mac === 'string' &&
        (client.name === undefined || typeof client.name === 'string') &&
        (client.interface === undefined || client.interface === null || typeof client.interface === 'string') &&
        (client.status === undefined || client.status === null || ['static', 'dynamic'].includes(client.status)) &&
        (client.expires === undefined || client.expires === null ||
          typeof client.expires === 'number' && Number.isFinite(client.expires)));
  }
  function updateDhcpClientNameMap(data) {
    const map = new Map();
    const clients = data && Array.isArray(data.clients) ? data.clients.slice(0, 256) : [];
    clients.forEach(client => {
      const mac = str(client && client.mac).trim().toUpperCase();
      const name = str(client && client.name).trim();
      if (validMac(mac) && name && !map.has(mac)) map.set(mac, name);
    });
    state.dhcpClientNames = map;
    updateBlacklistDisplayNames();
  }
  function blacklistDeviceName(mac) {
    return state.dhcpClientNames.get(str(mac).trim().toUpperCase()) || '—';
  }
  function updateBlacklistDisplayNames() {
    Object.values(state.blacklistRows).forEach(rows => rows.forEach(row => {
      if (row.name) row.name.textContent = blacklistDeviceName(row.mac.value);
    }));
  }
  function dhcpClientLease(data, client, enabledOnly = true) {
    return data && Array.isArray(data.leases) && data.leases.find(lease =>
      (!enabledOnly || !lease.disabled) && lease.mac.toUpperCase() === client.mac.toUpperCase() && lease.ip === client.ip);
  }
  function dhcpClientHostIP(ip, data = state.dhcpClientDraft) {
    const lan = data && Array.isArray(data.servers) &&
      data.servers.find(server => ['lan', 'br-lan'].includes(server.interface));
    if (!lan || !validIPv4(ip) || !validIPv4(lan.ipaddr) || !validMask(lan.netmask)) return false;
    const ipNumber = value => value.split('.').reduce((total, part) => (total * 256 + Number(part)) >>> 0, 0);
    const address = ipNumber(ip); const router = ipNumber(lan.ipaddr); const mask = ipNumber(lan.netmask);
    const network = (router & mask) >>> 0; const broadcast = (network | ~mask) >>> 0;
    return ((address & mask) >>> 0) === network && address !== router && address !== network && address !== broadcast;
  }
  function validateDhcpClientDraft(data) {
    fail(data && Array.isArray(data.leases), '请先重新读取完整的 DHCP 配置。');
    fail(data.leases.length <= MAX_LEASES, '最多支持 ' + MAX_LEASES + ' 条静态租约。');
    fail(validConfig('dhcp', data), 'DHCP 草稿不完整或规模超出支持范围，请重新读取配置。');
    const macs = new Set(); const ips = new Set(); const ids = new Set();
    data.leases.forEach(lease => {
      const mac = lease.mac.toUpperCase();
      fail(!lease.name || lease.name.length <= 63 && /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(lease.name),
        '静态租约名称应留空或使用 1–63 个英文字母、数字、内部连字符。');
      fail(validMac(mac), '静态分配需要有效的单播 MAC 地址。');
      fail(!macs.has(mac), '静态租约中有重复的 MAC 地址。');
      fail(dhcpClientHostIP(lease.ip, data), '静态分配需要 LAN 1 子网内的可用 IPv4 地址，不能使用路由器、网络或广播地址。');
      fail(!ips.has(lease.ip), '静态租约中有重复的 IPv4 地址。');
      fail(!lease.id || !ids.has(lease.id), '静态租约中有重复的配置 ID。');
      fail(new Set(lease.dns.map(value => value.toLowerCase())).size === lease.dns.length, '静态租约 DNS 覆盖中有重复地址。');
      macs.add(mac); ips.add(lease.ip);
      if (lease.id) ids.add(lease.id);
    });
    ['ipv4', 'ipv6'].forEach(family => {
      const seen = new Set();
      fail(data.blacklist[family].length <= MAX_LEASES, '每个 DHCP 地址族最多支持 ' + MAX_LEASES + ' 个 MAC 黑名单条目。');
      data.blacklist[family].forEach(entry => {
        const mac = entry.mac.toUpperCase();
        fail(!seen.has(mac), '同一地址族的 DHCP 黑名单中有重复 MAC 地址。');
        seen.add(mac);
      });
    });
    fail(bytesOf(JSON.stringify(data)) <= MAX_BODY, '配置超过 16,384 字节，请减少配置条目。');
    return data;
  }
  function collectDhcpClients() {
    return clone(validateDhcpClientDraft(state.dhcpClientDraft));
  }
  function dhcpClientAssignment(client) {
    const before = Boolean(dhcpClientLease(state.config['dhcp-clients'], client));
    const after = Boolean(dhcpClientLease(state.dhcpClientDraft, client));
    const changed = before !== after;
    return { changed, after, static: changed ? after : client.status === 'static' };
  }
  function renderDhcpClients(data) {
    const body = $('dhcp-clients-body');
    const focused = state.dhcpClientRows.find(entry => entry.staticButton === document.activeElement || entry.blacklistButton === document.activeElement);
    const focusedAction = focused && (focused.staticButton === document.activeElement ? 'staticButton' : 'blacklistButton');
    body.replaceChildren();
    state.dhcpClientRows = [];
    if (!validDhcpClientsStatus(data)) {
      text('dhcp-clients-count', '—');
      emptyRow(body, 7, '尚无有效 DHCP 客户端状态，请刷新数据');
      return;
    }
    text('dhcp-clients-count', data.clients.length > 256 ? '前 256 / ' + data.clients.length : data.clients.length);
    data.clients.slice(0, 256).forEach(client => {
      const row = element('tr');
      const assignment = dhcpClientAssignment(client);
      const status = element('td');
      const tag = element('span', 'status-tag', client.status === 'static' ? '静态' : '动态');
      tag.title = '设备返回的分配类型，不代表客户端在线；未提供状态时按动态显示。';
      status.append(tag);
      const name = cell(client.name || '未命名设备', 'client-device');
      if (assignment.changed) name.append(element('span', 'client-draft-note', assignment.after ? '草稿：待加入静态分配' : '草稿：待移除静态分配'));
      else if (client.status === 'static' && !dhcpClientLease(state.dhcpClientDraft, client)) {
        name.append(element('span', 'client-draft-note', '不在可编辑的启用静态分配中，请在原有配置或外部工具中管理。'));
      }
      const mac = client.mac.toUpperCase();
      const blockedBefore = state.config['dhcp-clients'] && state.config['dhcp-clients'].blacklist.ipv4.some(entry => entry.mac.toUpperCase() === mac && !entry.disabled);
      const blockedAfter = state.dhcpClientDraft && state.dhcpClientDraft.blacklist.ipv4.some(entry => entry.mac.toUpperCase() === mac && !entry.disabled);
      if (blockedAfter && !blockedBefore) name.append(element('span', 'client-draft-note', '草稿：待加入 IPv4 DHCP 黑名单'));
      const staticAction = assignment.static ? 'remove-static' : 'add-static';
      const staticButton = element('button',
        assignment.static ? 'table-delete-toggle client-static-button client-static-remove' : 'button button-small client-static-button',
        assignment.static ? '移除静态分配' : '加入静态分配');
      const blacklistRule = state.dhcpClientDraft && state.dhcpClientDraft.blacklist.ipv4.find(rule => rule.mac.toUpperCase() === mac);
      const blacklistEnabled = Boolean(blacklistRule && !blacklistRule.disabled);
      const blacklistAction = blacklistEnabled ? 'remove-blacklist' : 'blacklist';
      const blacklistButton = element('button',
        blacklistEnabled ? 'table-delete-toggle client-blacklist-button client-blacklist-remove' : 'button button-small client-blacklist-button',
        blacklistEnabled ? '移除黑名单' : '加入黑名单');
      [staticButton, blacklistButton].forEach(button => {
        button.type = 'button';
        button.setAttribute('aria-label', button.textContent + '：' + (client.name || client.ip || client.mac));
      });
      staticButton.setAttribute('data-dhcp-client-action', staticAction);
      blacklistButton.setAttribute('data-dhcp-client-action', blacklistAction);
      const actions = element('td', 'client-actions');
      const controls = element('div', 'client-quick-actions');
      // Keep the two action controls in a fixed DOM order so labels never move columns.
      controls.append(staticButton, blacklistButton);
      actions.append(controls);
      row.append(status, name, cell(client.ip, 'mono'), cell(client.mac, 'mono'), cell(expiry(client.expires)), cell(str(client.interface).trim() || '—', 'mono'), actions);
      const entry = { client, row, staticButton, blacklistButton, staticAction };
      staticButton.addEventListener('click', () => changeDhcpClient(entry, staticAction));
      blacklistButton.addEventListener('click', () => changeDhcpClient(entry, blacklistAction));
      state.dhcpClientRows.push(entry);
      body.append(row);
    });
    if (!data.clients.length) emptyRow(body, 7, '设备当前没有 DHCP 租约或静态分配记录');
    syncDhcpClientActions();
    if (focused && !state.dialogOpen) {
      const replacement = state.dhcpClientRows.find(entry =>
        entry.client.mac.toUpperCase() === focused.client.mac.toUpperCase() && entry.client.ip === focused.client.ip);
      if (replacement && !replacement[focusedAction].disabled) replacement[focusedAction].focus();
    }
  }
  function syncDhcpClientActions() {
    const data = state.dhcpClientDraft;
    const blocked = Boolean(writeBlocked()) || !state.ready.has('dhcp-clients') || state.viewLoading || !data || Boolean(state.statusError);
    state.dhcpClientRows.forEach(entry => {
      const client = entry.client;
      const mac = client.mac.toUpperCase();
      const sameMac = data && data.leases.find(lease => lease.mac.toUpperCase() === mac);
      const sameIP = data && data.leases.find(lease => lease.ip === client.ip);
      let reason = state.statusError ? '客户端状态读取失败，请刷新核实后再操作。' : blocked ? '请先成功读取客户端与完整 DHCP 配置，并结束其他待确认操作。' :
        !validMac(mac) ? '此记录没有有效的单播 MAC 地址。' : '';
      let staticReason = reason;
      if (!staticReason) {
        if (entry.staticAction === 'remove-static') {
          if (!dhcpClientLease(data, client)) staticReason = '此静态记录不在可编辑的启用 MAC/IP 分配中，可能来自外部或不支持的配置；请在原有配置或外部工具中管理，不能在本页移除。';
        } else if (!dhcpClientHostIP(client.ip, data)) staticReason = '现有静态分配仅支持 LAN 1 子网内的可用 IPv4 地址。';
        else if ((sameMac && (sameMac.ip !== client.ip || !sameMac.disabled)) || (sameIP && sameIP.mac.toUpperCase() !== mac)) staticReason = '已有静态分配使用相同 MAC 或 IPv4 地址，请在静态分配页面核对，不能重复添加。';
        else if (!sameMac && data.leases.length >= MAX_LEASES) staticReason = '最多支持 ' + MAX_LEASES + ' 条静态租约。';
      }
      entry.staticButton.disabled = Boolean(staticReason);
      entry.staticButton.title = staticReason || (entry.staticAction === 'remove-static' ? '确认删除后只修改草稿，最终仍需保存。' :
        sameMac ? '启用已有匹配静态分配，保留配置 ID、名称与 DNS 覆盖；不会立即写入。' : '将此 MAC 与 IPv4 地址加入草稿，不会立即写入。');
      const rule = data && data.blacklist.ipv4.find(item => item.mac.toUpperCase() === mac);
      const blacklistEnabled = Boolean(rule && !rule.disabled);
      reason = reason || (blacklistEnabled ? '' :
        !rule && data.blacklist.ipv4.length >= MAX_LEASES ? 'IPv4 DHCP 黑名单最多支持 ' + MAX_LEASES + ' 个 MAC 条目。' : '');
      entry.blacklistButton.disabled = Boolean(reason);
      entry.blacklistButton.classList.toggle('client-blacklist-remove', blacklistEnabled);
      entry.blacklistButton.classList.toggle('table-delete-toggle', blacklistEnabled);
      entry.blacklistButton.classList.toggle('button', !blacklistEnabled);
      entry.blacklistButton.classList.toggle('button-small', !blacklistEnabled);
      entry.blacklistButton.textContent = blacklistEnabled ? '移除黑名单' : '加入黑名单';
      entry.blacklistButton.setAttribute('data-dhcp-client-action', blacklistEnabled ? 'remove-blacklist' : 'blacklist');
      entry.blacklistButton.setAttribute('aria-label', entry.blacklistButton.textContent + '：' + (client.name || client.ip || client.mac));
      entry.blacklistButton.title = reason || (blacklistEnabled
        ? '确认删除后只修改 IPv4 DHCP MAC 黑名单草稿，最终仍需保存。'
        : '仅加入或重新启用 IPv4 DHCP MAC 黑名单草稿，不是全流量封禁；不会添加 IPv6 或 DUID 规则。');
    });
  }
  async function changeDhcpClient(entry, action) {
    const blocked = writeBlocked();
    if (blocked) { flash(blocked, 'warning'); return; }
    if (state.view !== 'dhcp-clients' || !state.ready.has('dhcp-clients') || !state.dhcpClientRows.includes(entry)) return;
    if (state.statusError) { flash('客户端状态读取失败，请先刷新核实。草稿未更改。', 'warning'); return; }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    const originalDraft = state.dhcpClientDraft;
    try {
      const draft = collectDhcpClients();
      const client = entry.client;
      const mac = client.mac.toUpperCase(); const ip = client.ip;
      fail(validMac(mac), '快捷操作需要有效的单播客户端 MAC 地址。');
      if (action === 'remove-static') {
        const lease = dhcpClientLease(draft, client);
        fail(Boolean(lease), '当前配置中没有与此 MAC 和 IPv4 地址同时匹配的启用静态分配，请刷新核实。');
        draft.leases = draft.leases.filter(item => item !== lease);
        validateDhcpClientDraft(draft);
        const removed = await confirmDynamicDelete({
          key: 'dhcp-clients', view: 'dhcp-clients',
          scope: '静态租约「' + (lease.name || mac) + ' · ' + ip + '」',
          epoch, viewEpoch,
          current: () => state.dhcpClientDraft === originalDraft && Boolean(dhcpClientLease(state.dhcpClientDraft, client)),
          remove: () => { state.dhcpClientDraft = draft; renderDhcpClients(state.status); }
        });
        if (removed) flash(modeText('已从 DHCP 草稿移除静态分配；尚未写入设备，请保存。', '已从本页演示草稿移除静态分配；尚未保存到演示配置，未操作设备。'), 'info');
        return;
      }
      if (action === 'remove-blacklist') {
        const rule = draft.blacklist.ipv4.find(item => item.mac.toUpperCase() === mac && !item.disabled);
        fail(Boolean(rule), '当前配置中没有启用的 IPv4 DHCP 黑名单规则，请刷新核实。');
        draft.blacklist.ipv4 = draft.blacklist.ipv4.filter(item => item.mac.toUpperCase() !== mac);
        validateDhcpClientDraft(draft);
        const removed = await confirmDynamicDelete({
          key: 'dhcp-clients', view: 'dhcp-clients',
          scope: 'IPv4 DHCP 黑名单「' + mac + '」',
          epoch, viewEpoch,
          current: () => state.dhcpClientDraft === originalDraft &&
            state.dhcpClientDraft.blacklist.ipv4.some(item => item.mac.toUpperCase() === mac && !item.disabled),
          remove: () => { state.dhcpClientDraft = draft; renderDhcpClients(state.status); }
        });
        if (removed) flash(modeText('已从 DHCP 草稿移除 IPv4 DHCP 黑名单；尚未写入设备，请保存。', '已从本页演示草稿移除 IPv4 DHCP 黑名单；尚未保存到演示配置，未操作设备。'), 'info');
        return;
      }
      if (action === 'add-static') {
        fail(dhcpClientHostIP(ip, draft), '现有 DHCP 静态分配仅支持 LAN 1 子网内的可用 IPv4 地址，不能使用路由器、网络或广播地址。');
        const existing = draft.leases.find(lease => lease.mac.toUpperCase() === mac);
        fail(!existing || existing.ip === ip && existing.disabled, '已有静态分配使用相同 MAC 地址，不能重复添加。');
        fail(!draft.leases.some(lease => lease.ip === ip && lease.mac.toUpperCase() !== mac), '已有静态分配使用相同 IPv4 地址，不能重复添加。');
        if (existing) existing.disabled = false;
        else {
          fail(draft.leases.length < MAX_LEASES, '最多支持 ' + MAX_LEASES + ' 条静态租约。');
          const previous = dhcpClientLease(state.config['dhcp-clients'], client, false);
          const name = str(client.name).trim();
          draft.leases.push(previous ? { ...clone(previous), disabled: false } : {
            id: '', name: name.length <= 63 && /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(name) ? name : '',
            mac, ip, disabled: false, dns: []
          });
        }
      } else if (action === 'blacklist') {
        const existing = draft.blacklist.ipv4.find(rule => rule.mac.toUpperCase() === mac);
        fail(!existing || existing.disabled, '此 MAC 已在 IPv4 DHCP 黑名单中，不能重复添加。');
        if (existing) existing.disabled = false;
        else {
          fail(draft.blacklist.ipv4.length < MAX_LEASES, 'IPv4 DHCP 黑名单最多支持 ' + MAX_LEASES + ' 个 MAC 条目。');
          draft.blacklist.ipv4.push({ mac, disabled: false });
        }
      } else return;
      validateDhcpClientDraft(draft);
      state.dhcpClientDraft = draft;
      markDirty('dhcp-clients');
      renderDhcpClients(state.status);
      flash(modeText('已更新 DHCP 草稿，尚未写入设备。请点击“保存”；黑名单只针对 IPv4 DHCP。', '已更新本页演示草稿，尚未保存到演示配置；未操作真实设备。请点击“保存”继续模拟。'), 'info');
    } catch (error) { flash(error.message, 'error'); }
  }

  function renderDhcpServers(data) {
    $('dhcp-servers').replaceChildren();
    $('dhcp-server-tabs').replaceChildren();
    state.dhcpServerRows = [];
    state.dhcpActiveServer = null;
    data.servers.forEach(server => appendDhcpServer(server));
    updateDhcpServerTabs(state.dhcpServerRows[0]);
  }
  function normalizeEditableTable(table, widths, minWidth) {
    if (!table) return;
    if (table.style) {
      table.style.tableLayout = 'fixed';
      table.style.width = '100%';
      table.style.minWidth = minWidth;
    }
  }
  function replaceTableHeader(table, labels) {
    const header = table && table.querySelector('thead tr');
    if (!header) return;
    header.replaceChildren();
    labels.forEach(label => {
      const th = element('th', '', label);
      th.scope = 'col';
      header.append(th);
    });
  }
  function tableForBody(body) {
    return body && (body.parentElement || body.parentNode || body.parent);
  }
  function renderDhcpStatic(data) {
    const table = tableForBody($('leases-body'));
    replaceTableHeader(table, ['状态', '设备名称', 'MAC 地址', 'IPv4 地址', 'DNS 覆盖', '操作']);
    $('leases-body').replaceChildren(); state.leaseRows = [];
    data.leases.forEach(lease => appendLease(lease));
    updateEmptyLeases();
    normalizeEditableTable(table, ['76px', '112px', '140px', '112px', '145px', '70px'], '655px');
  }
  function renderDhcpBlacklist(data) {
    ['ipv4', 'ipv6'].forEach(family => {
      const body = $('blacklist-' + family + '-body');
      const table = tableForBody(body);
      replaceTableHeader(table, ['状态', '客户端 MAC 地址', '设备名称', '操作']);
      body.replaceChildren();
      state.blacklistRows[family] = [];
      data.blacklist[family].forEach(entry => appendBlacklistRow(family, entry));
      updateEmptyBlacklist(family);
      normalizeEditableTable(table, ['76px', '220px', '170px', '70px'], '580px');
    });
    setDhcpBlacklistTab(state.dhcpBlacklistTab);
  }
  function renderDhcp(data) {
    renderDhcpServers(data);
    renderDhcpStatic(data);
    renderDhcpBlacklist(data);
  }
  function setDhcpServerTab(entry, focus = false) {
    if (!state.dhcpServerRows.length) {
      state.dhcpActiveServer = null;
      return;
    }
    if (!state.dhcpServerRows.includes(entry)) entry = state.dhcpServerRows[0];
    state.dhcpActiveServer = entry;
    state.dhcpServerRows.forEach(server => {
      const active = server === entry;
      server.tab.classList.toggle('is-active', active);
      server.tab.setAttribute('aria-selected', str(active));
      server.tab.tabIndex = active ? 0 : -1;
      server.panel.hidden = !active;
      const unavailable = !active || Boolean(writeBlocked()) || !state.ready.has('dhcp');
      all('input,select,button', server.panel).forEach(control => { control.disabled = unavailable; });
    });
    if (focus) entry.tab.focus();
  }
  function updateDhcpServerTabs(preferred = state.dhcpActiveServer, focus = false) {
    const tabs = $('dhcp-server-tabs');
    tabs.setAttribute('role', 'tablist');
    tabs.setAttribute('aria-label', 'DHCP 服务实例');
    tabs.replaceChildren();
    all('.dhcp-server-empty', $('dhcp-servers')).forEach(node => node.remove());
    state.dhcpServerRows.forEach(server => {
      server.tab.textContent = server.id.value.trim() || '未命名服务';
      tabs.append(server.tab);
    });
    if (!state.dhcpServerRows.length) {
      $('dhcp-servers').append(element('div', 'dhcp-server-empty table-empty', '当前没有 DHCP 服务实例。添加服务以继续配置。'));
      state.dhcpActiveServer = null;
      return;
    }
    setDhcpServerTab(preferred, focus);
  }
  function updateEmptyLeases() {
    all('.lease-empty', $('leases-body')).forEach(row => row.remove());
    if (!state.leaseRows.length) { const tr = element('tr', 'lease-empty'); const td = cell('尚无静态租约。点击“添加租约”为设备固定地址。'); td.colSpan = 6; tr.append(td); $('leases-body').append(tr); }
  }
  function appendLease(lease = {}) {
    const row = element('tr');
    const name = makeInput('', 'text', lease.name); name.maxLength = 63; name.setAttribute('aria-label', '静态租约设备名称'); name.placeholder = '可选英文主机名';
    const mac = makeInput('', 'text', lease.mac); mac.maxLength = 17; mac.setAttribute('aria-label', '静态租约 MAC 地址'); mac.placeholder = 'AA:BB:CC:DD:EE:FF'; mac.spellcheck = false;
    const ip = makeInput('', 'text', lease.ip); ip.maxLength = 15; ip.setAttribute('aria-label', '静态租约 IPv4 地址'); ip.inputMode = 'decimal'; ip.placeholder = '192.168.8.10';
    const enabled = makeStatusToggle(lease.disabled !== true, '静态租约状态');
    const dns = makeInput('', 'text', Array.isArray(lease.dns) ? lease.dns.join(', ') : '');
    dns.maxLength = 128;
    dns.setAttribute('aria-label', '静态租约 DNS 覆盖');
    dns.title = '留空继承 DHCP 服务 DNS；填写后此租约只使用这里的 DNS。最多 3 个有效 IPv4 / IPv6 单播地址。';
    dns.placeholder = '留空继承服务 DNS';
    const remove = element('button', 'text-button remove-lease table-delete-toggle', '删除'); remove.type = 'button';
    remove.setAttribute('aria-label', '删除静态租约 ' + (str(lease.name) || str(lease.mac) || '新规则'));
    [enabled, name, mac, ip, dns, remove].forEach(control => { const td = element('td'); td.append(control); row.append(td); });
    const entry = { id: str(lease.id), name, mac, ip, enabled, dns, row };
    state.leaseRows.push(entry);
    enabled.addEventListener('click', () => {
      if (writeBlocked() || state.view !== 'dhcp-static' || !state.ready.has('dhcp-static') ||
        !state.leaseRows.includes(entry)) return;
      if (!entry.id) { flash('新静态租约尚未保存，不能单独切换状态。', 'warning'); return; }
      const base = clone(state.config['dhcp-static']);
      const matches = base && Array.isArray(base.leases) && base.leases.filter(item =>
        item.id === entry.id && item.mac.toUpperCase() === entry.mac.value.trim().toUpperCase() && item.ip === entry.ip.value.trim());
      if (!matches || matches.length !== 1) { flash('找不到唯一的静态租约已保存记录，未切换状态。', 'warning'); return; }
      const saved = matches[0];
      saved.disabled = entry.enabled.value === 'enabled';
      void commitImmediateToggle('dhcp-static', base, '静态租约状态已保存。');
    });
    remove.addEventListener('click', async () => {
      const epoch = state.epoch;
      const viewEpoch = state.viewEpoch;
      await confirmDynamicDelete({
        key: 'dhcp-static',
        view: 'dhcp-static',
        scope: '静态租约「' + (str(lease.name) || str(lease.mac) || '新规则') + '」',
        epoch,
        viewEpoch,
        current: () => state.leaseRows.includes(entry),
        remove: () => {
          state.leaseRows = state.leaseRows.filter(item => item !== entry);
          row.remove();
          updateEmptyLeases();
        }
      });
    });
    $('leases-body').append(row); updateEmptyLeases();
    return entry;
  }
  function appendDhcpServer(server = {}) {
    const index = ++state.dhcpServerCounter;
    let idValue = str(server.id);
    if (!idValue) {
      idValue = 'server_new_' + index;
      while (state.dhcpServerRows.some(item => item.id.value === idValue)) idValue = 'server_new_' + (++state.dhcpServerCounter);
    }
    const panel = element('article', 'panel dhcp-server-panel');
    const heading = element('div', 'panel-heading');
    const title = element('h3', '', 'DHCP 服务');
    const remove = element('button', 'text-button remove-lease table-delete-toggle', '删除服务'); remove.type = 'button';
    heading.append(title, remove); panel.append(heading);
    const prefix = 'dhcp-server-' + index;
    panel.id = prefix + '-panel';
    panel.setAttribute('role', 'tabpanel');
    const id = makeInput(prefix + '-id', 'text', idValue); id.maxLength = 32; id.spellcheck = false;
    addFormRow(panel, '服务 ID', id, '使用 1–32 位英文字母、数字或下划线；必须唯一。', id.id);
    const iface = element('select'); iface.id = prefix + '-interface';
    const available = state.dhcpInterfaces.some(([value]) => value === server.interface);
    if (!available) {
      const current = element('option', '', server.interface ? '当前接口不可用：' + str(server.interface) : '请选择已启用的 LAN 端口');
      current.value = str(server.interface);
      current.disabled = true;
      iface.append(current);
    }
    state.dhcpInterfaces.forEach(([value, label]) => option(iface, value, label));
    iface.value = str(server.interface);
    addFormRow(panel, '逻辑接口', iface, '仅提供设备端口 VLAN 返回的已启用 LAN 1 / LAN 2；不提供 WAN，也不会创建接口。', iface.id);
    const ipaddr = makeInput(prefix + '-ipaddr', 'text', server.ipaddr); ipaddr.maxLength = 15; ipaddr.inputMode = 'decimal';
    addFormRow(panel, '服务地址', ipaddr, '启用服务时需要有效 IPv4 地址。', ipaddr.id);
    const netmask = makeInput(prefix + '-netmask', 'text', server.netmask); netmask.maxLength = 15; netmask.inputMode = 'decimal';
    addFormRow(panel, '子网掩码', netmask, '启用服务时需要连续掩码 /1 至 /30。', netmask.id);
    const gateway = makeInput(prefix + '-gateway', 'text', server.gateway); gateway.maxLength = 15; gateway.inputMode = 'decimal';
    addFormRow(panel, '网关', gateway, 'IPv4 地址；可留空。', gateway.id);
    const dns = makeInput(prefix + '-dns', 'text', Array.isArray(server.dns) ? server.dns.join(', ') : ''); dns.maxLength = 128;
    addFormRow(panel, 'DNS 服务器', dns, 'IPv4 / IPv6 地址，以逗号或空格分隔，最多 3 个。', dns.id);
    const start = makeInput(prefix + '-start', 'number', server.start === undefined ? 1 : server.start); start.min = '1'; start.max = '65535'; start.step = '1';
    addFormRow(panel, '起始地址偏移', start, '相对于服务子网的地址偏移。', start.id);
    const limit = makeInput(prefix + '-limit', 'number', server.limit === undefined ? 1 : server.limit); limit.min = '1'; limit.max = '65535'; limit.step = '1';
    addFormRow(panel, '最大分配数量', limit, '地址池不得超出服务子网。', limit.id);
    const leasetime = makeInput(prefix + '-leasetime', 'text', server.leasetime || '12h'); leasetime.maxLength = 8;
    addFormRow(panel, '租期', leasetime, '正整数加 m / h / d，且不超过 30 天。', leasetime.id);
    const disabled = makeCheck(prefix + '-disabled', Boolean(server.disabled), '停用此 DHCP 服务');
    addFormRow(panel, '服务状态', disabled.wrapper, '停用时保留配置，不向客户端分配地址。', disabled.input.id);
    title.textContent = 'DHCP 服务 · ' + idValue;
    const tab = element('button', 'tab dhcp-server-tab', idValue);
    tab.type = 'button';
    tab.id = prefix + '-tab';
    tab.setAttribute('role', 'tab');
    tab.setAttribute('aria-controls', panel.id);
    panel.setAttribute('aria-labelledby', tab.id);
    panel.tabIndex = 0;
    const entry = { id, interface: iface, ipaddr, netmask, gateway, dns, start, limit, leasetime, disabled: disabled.input, panel, tab };
    state.dhcpServerRows.push(entry);
    remove.addEventListener('click', async () => {
      const epoch = state.epoch;
      const viewEpoch = state.viewEpoch;
      await confirmDynamicDelete({
        key: 'dhcp',
        view: 'dhcp',
        scope: 'DHCP 服务实例「' + idValue + '」',
        epoch,
        viewEpoch,
        current: () => state.dhcpServerRows.includes(entry),
        remove: () => {
          const oldIndex = state.dhcpServerRows.indexOf(entry);
          state.dhcpServerRows = state.dhcpServerRows.filter(item => item !== entry);
          panel.remove();
          const next = state.dhcpServerRows[Math.min(oldIndex, state.dhcpServerRows.length - 1)] || null;
          updateDhcpServerTabs(next);
        }
      });
    });
    id.addEventListener('input', () => { tab.textContent = id.value.trim() || '未命名服务'; });
    tab.addEventListener('click', () => setDhcpServerTab(entry));
    tab.addEventListener('keydown', event => {
      const index = state.dhcpServerRows.indexOf(entry);
      let next;
      if (event.key === 'ArrowRight') next = (index + 1) % state.dhcpServerRows.length;
      else if (event.key === 'ArrowLeft') next = (index + state.dhcpServerRows.length - 1) % state.dhcpServerRows.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = state.dhcpServerRows.length - 1;
      if (next !== undefined) {
        event.preventDefault();
        setDhcpServerTab(state.dhcpServerRows[next], true);
      }
    });
    $('dhcp-servers').append(panel);
    updateDhcpServerTabs(entry);
    return entry;
  }
  function updateEmptyBlacklist(family) {
    all('.blacklist-empty', $('blacklist-' + family + '-body')).forEach(row => row.remove());
    if (!state.blacklistRows[family].length) {
      const tr = element('tr', 'blacklist-empty');
      const td = cell('尚无 MAC 黑名单条目。'); td.colSpan = 4; tr.append(td);
      $('blacklist-' + family + '-body').append(tr);
    }
  }
  function appendBlacklistRow(family, entry = {}) {
    const tr = element('tr');
    const enabled = makeStatusToggle(entry.disabled !== true,
      (family === 'ipv4' ? 'IPv4 DHCP' : 'IPv6 DHCPv6') + ' 黑名单规则状态');
    const mac = makeInput('', 'text', entry.mac); mac.maxLength = 17; mac.spellcheck = false; mac.placeholder = 'AA:BB:CC:DD:EE:FF';
    mac.setAttribute('aria-label', (family === 'ipv4' ? 'IPv4 DHCP' : 'IPv6 DHCPv6') + ' 黑名单 MAC 地址');
    const remove = element('button', 'text-button remove-lease table-delete-toggle', '删除'); remove.type = 'button';
    remove.setAttribute('aria-label', '删除' + (family === 'ipv4' ? ' IPv4 DHCP' : ' IPv6 DHCPv6') +
      ' 黑名单规则 ' + (str(entry.mac) || '新规则'));
    const statusCell = element('td'); statusCell.append(enabled); tr.append(statusCell);
    const field = element('td'); field.append(mac); tr.append(field);
    const name = cell(blacklistDeviceName(entry.mac), 'blacklist-device-name'); tr.append(name);
    const action = element('td'); action.append(remove); tr.append(action);
    const row = { mac, enabled, name, originalMac: str(entry.mac).toUpperCase(), row: tr };
    state.blacklistRows[family].push(row);
    enabled.addEventListener('click', () => {
      if (writeBlocked() || state.view !== 'dhcp-blacklist' || !state.ready.has('dhcp-blacklist') ||
        !state.blacklistRows[family].includes(row)) return;
      const currentMac = row.mac.value.trim().toUpperCase();
      if (currentMac !== row.originalMac) { flash('请先保存或撤销未保存的 MAC 编辑，不能单独切换此规则状态。', 'warning'); return; }
      const base = clone(state.config['dhcp-blacklist']);
      const matches = base && base.blacklist && Array.isArray(base.blacklist[family]) &&
        base.blacklist[family].filter(item => item.mac.toUpperCase() === row.originalMac);
      if (!matches || matches.length !== 1) { flash('找不到唯一的黑名单规则已保存记录，未切换状态。', 'warning'); return; }
      const saved = matches[0];
      saved.disabled = row.enabled.value === 'enabled';
      void commitImmediateToggle('dhcp-blacklist', base, 'DHCP 黑名单规则状态已保存。');
    });
    remove.addEventListener('click', async () => {
      const epoch = state.epoch;
      const viewEpoch = state.viewEpoch;
      await confirmDynamicDelete({
        key: 'dhcp-blacklist',
        view: 'dhcp-blacklist',
        scope: (family === 'ipv4' ? 'IPv4 DHCP' : 'IPv6 DHCPv6') + ' 黑名单规则「' + (str(entry.mac) || '新规则') + '」',
        epoch,
        viewEpoch,
        current: () => state.blacklistRows[family].includes(row),
        remove: () => {
          state.blacklistRows[family] = state.blacklistRows[family].filter(item => item !== row);
          tr.remove();
          updateEmptyBlacklist(family);
        }
      });
    });
    mac.addEventListener('input', updateBlacklistDisplayNames);
    $('blacklist-' + family + '-body').append(tr);
    updateEmptyBlacklist(family);
    return row;
  }
  function dhcpConfigBase(key) {
    const data = state.config[key];
    fail(validConfig('dhcp', data), '请先重新读取完整的 DHCP 配置。');
    return clone(data);
  }
  function collectDhcpServers() {
    const base = dhcpConfigBase('dhcp');
    fail(state.dhcpServerRows.length >= 1 && state.dhcpServerRows.length <= MAX_DHCP_SERVERS, 'DHCP 服务实例应为 1–' + MAX_DHCP_SERVERS + ' 个。');
    const serverIDs = new Set();
    const servers = state.dhcpServerRows.map(row => {
      const id = row.id.value.trim();
      const iface = row.interface.value.trim();
      const ipaddr = row.ipaddr.value.trim();
      const netmask = row.netmask.value.trim();
      const gateway = row.gateway.value.trim();
      const dns = row.dns.value.trim().split(/[\s,，]+/).filter(Boolean);
      const serverStart = Number(row.start.value);
      const serverLimit = Number(row.limit.value);
      const serverLease = row.leasetime.value.trim();
      const disabled = row.disabled.checked;
      fail(/^[A-Za-z0-9_]{1,32}$/.test(id), 'DHCP 服务 ID 应为 1–32 位英文字母、数字或下划线。', row.id);
      fail(!serverIDs.has(id), 'DHCP 服务 ID 不能重复。', row.id);
      serverIDs.add(id);
      fail(state.dhcpInterfaces.some(([value]) => value === iface), 'DHCP 服务必须选择端口 VLAN 中实际启用的 LAN 1 或 LAN 2 接口。', row.interface);
      fail(validIPv4(ipaddr) && validMask(netmask), '每个 DHCP 接口都需要有效 IPv4 地址与连续掩码；停用服务会保留该地址。', row.ipaddr);
      fail(!gateway || validIPv4(gateway), 'DHCP 服务网关应为空或有效 IPv4 地址。', row.gateway);
      fail(dns.length <= 3 && dns.every(validDNS) && new Set(dns).size === dns.length, 'DHCP 服务 DNS 应为不重复的有效 IP 地址，最多 3 个。', row.dns);
      fail(Number.isInteger(serverStart) && serverStart >= 1 && serverStart <= 65535, 'DHCP 服务起始偏移应为 1–65535 的整数。', row.start);
      fail(Number.isInteger(serverLimit) && serverLimit >= 1 && serverLimit <= 65535, 'DHCP 服务数量应为 1–65535 的整数。', row.limit);
      const serverDuration = /^([1-9]\d{0,4})([mhd])$/.exec(serverLease);
      fail(serverDuration && Number(serverDuration[1]) * ({ m: 60, h: 3600, d: 86400 })[serverDuration[2]] <= 30 * 86400, 'DHCP 服务租期应为正整数加 m / h / d，且不超过 30 天。', row.leasetime);
      if (!disabled) {
        const maskBits = netmask.split('.').map(part => Number(part).toString(2).padStart(8, '0')).join('');
        const hostBits = 32 - maskBits.indexOf('0');
        const usable = Math.pow(2, hostBits) - 2;
        fail(serverStart + serverLimit - 1 <= usable, 'DHCP 地址池超出服务子网可用主机范围。', row.limit);
      }
      return { id, interface: iface, ipaddr, netmask, gateway, dns, start: serverStart, limit: serverLimit, leasetime: serverLease, disabled };
    });
    const lanServer = servers.find(server => server.interface === 'lan');
    fail(Boolean(lanServer), '必须保留 LAN 1（lan）DHCP 服务实例；请通过该服务标签编辑 LAN 地址池。');
    const payload = {
      ...base,
      start: lanServer.start,
      limit: lanServer.limit,
      leasetime: lanServer.leasetime,
      disabled: lanServer.disabled,
      servers
    };
    fail(validConfig('dhcp', payload), 'DHCP 服务配置与未编辑字段未组成完整的设备配置。');
    return payload;
  }
  function collectDhcpBlacklist() {
    const base = dhcpConfigBase('dhcp-blacklist');
    const collect = family => {
      fail(state.blacklistRows[family].length <= MAX_LEASES,
        '每个 DHCP 地址族最多支持 ' + MAX_LEASES + ' 个 MAC 黑名单条目。');
      const seen = new Set();
      return state.blacklistRows[family].map(row => {
        const mac = row.mac.value.trim().toUpperCase();
        fail(validMac(mac), 'DHCP 黑名单应填写有效的单播客户端 MAC 地址。', row.mac);
        fail(!seen.has(mac), '同一地址族的 DHCP 黑名单中有重复 MAC 地址。', row.mac);
        seen.add(mac);
        return { mac, disabled: row.enabled.value === 'disabled' };
      });
    };
    const payload = { ...base, blacklist: { ipv4: collect('ipv4'), ipv6: collect('ipv6') } };
    fail(validConfig('dhcp', payload), 'DHCP 黑名单与未编辑字段未组成完整的设备配置。');
    return payload;
  }
  function collectDhcpStatic() {
    const base = dhcpConfigBase('dhcp-static');
    fail(state.leaseRows.length <= MAX_LEASES, '最多支持 ' + MAX_LEASES + ' 条静态租约。');
    const macs = new Set(); const ips = new Set();
    const lanServer = base.servers.find(server => ['lan', 'br-lan'].includes(server.interface));
    const gateway = lanServer && lanServer.ipaddr;
    const leases = state.leaseRows.map(row => {
      const name = row.name.value.trim(); const mac = row.mac.value.trim().toUpperCase(); const ip = row.ip.value.trim();
      fail(!name || name.length <= 63 && /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(name), '静态租约名称应留空或使用 1–63 个英文字母、数字、内部连字符。', row.name);
      fail(/^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac) && mac !== '00:00:00:00:00:00' && !(parseInt(mac.slice(0, 2), 16) & 1), '请填写有效的单播 MAC 地址，例如 24:5E:BE:82:41:A0。', row.mac);
      fail(!macs.has(mac), '静态租约中有重复的 MAC 地址。', row.mac);
      fail(validIPv4(ip) && ip !== gateway && dhcpClientHostIP(ip, base), '请填写 LAN 1 子网内的可用 IPv4 地址，不能使用路由器、网络或广播地址。', row.ip);
      fail(!ips.has(ip), '静态租约中有重复的 IPv4 地址。', row.ip);
      const dns = row.dns.value.trim().split(/[\s,，]+/).filter(Boolean);
      fail(dns.length <= 3 && dns.every(validDNS) &&
        new Set(dns.map(value => value.includes(':') ? value.toLowerCase() : value)).size === dns.length,
      '静态租约 DNS 覆盖应为空（继承服务 DNS）或填写最多 3 个不重复的单播 IPv4 / IPv6 地址。', row.dns);
      macs.add(mac); ips.add(ip);
      return { id: row.id, name, mac, ip, disabled: row.enabled.value === 'disabled', dns };
    });
    const payload = { ...base, leases };
    fail(validConfig('dhcp', payload), '静态租约与黑名单配置未组成完整的设备 DHCP 配置。');
    return payload;
  }
  function collectDhcp() {
    const servers = collectDhcpServers();
    const reservations = collectDhcpStatic();
    return { ...servers, leases: reservations.leases };
  }
  function renderDns(data) {
    $('dns-enabled').checked = data.enabled;
    inputValue('dns-primary', data.primary);
    inputValue('dns-secondary', data.secondary);
    $('dns-block-aaaa').checked = data.block_aaaa;
    $('dns-mode').value = data.mode;
    $('dns-force-proxy').checked = data.force_proxy;
    $('dns-serve-expired').checked = data.serve_expired;
    inputValue('dns-upstream-port', data.upstream_port);
    inputValue('dns-cache-size', data.cache_size);
    renderDnsRules(data.rules);
  }
  function renderDdns(data) {
    state.ddnsProviders = data.providers.slice();
    state.ddnsDraft = clone(data.services).map(service => ({
      ...service,
      ip_network: service.ip_network || service.network || service.interface
    }));
    renderDdnsProviders(data.providers);
    renderDdnsTable();
    renderDdnsEditor(state.ddnsDraft[0] || null);
    const writable = data.available && data.providers.some(provider => provider.available) && data.interfaces.length > 0;
    $('ddns-unavailable').hidden = Boolean(writable);
    $('ddns-unavailable').textContent = !data.available
      ? 'DDNS 不可用，添加与保存已禁用。' + (data.reason ? ' ' + data.reason : '')
      : '设备尚无可用服务商或匹配的 WAN/WAN6 接口，添加与启用已禁用；更新结果未知。';
  }
  function renderDdnsProviders(providers) {
    const list = $('ddns-providers');
    list.replaceChildren();
    DDNS_PROVIDERS.forEach(([id, label]) => {
      const provider = providers.find(item => item.id === id);
      const item = element('li');
      item.append(element('strong', '', label), document.createTextNode('：' +
        (provider && provider.available ? '设备允许配置，实际更新未验证'
          : '不可用 · ' + (provider && provider.reason || '设备未返回可验证的能力信息。'))));
      list.append(item);
    });
  }
  function validDdnsFqdn(value) {
    return typeof value === 'string' && value.includes('.') && validDnsDomain(value);
  }
  function ddnsDomainHost(domain, provider) {
    if (typeof domain !== 'string' || bytesOf(domain) > 253) return '';
    if (!['cloudflare', 'dnspod'].includes(provider)) return validDdnsFqdn(domain) ? domain : '';
    const parts = domain.split('@');
    if (parts.length !== 2 || !validDdnsFqdn(parts[1]) || parts[0] && !validDnsDomain(parts[0])) return '';
    const host = (parts[0] ? parts[0] + '.' : '') + parts[1];
    return validDdnsFqdn(host) ? host : '';
  }
  function validDdnsUrl(value) {
    if (!validDnsHttps(value) || /[;|$'\"`<>\\{}!*()]/.test(value)) return false;
    const path = value.indexOf('/', 8);
    if (path < 0 || /[\[\]]/.test(value.slice(0, path))) return false;
    const literals = value.slice(path).replace(/\[(?:DOMAIN|USERNAME|PASSWORD|IP|PARAMENC|PARAMOPT)\]/g, '');
    return !/[\[\]]/.test(literals) && !/%(?![a-fA-F0-9]{2})/.test(literals);
  }
  function renderDdnsTable() {
    const body = $('ddns-body');
    body.replaceChildren();
    state.ddnsRows = [];
    state.ddnsDraft.forEach(service => appendDdnsRow(service));
    if (!state.ddnsRows.length) emptyRow(body, 10, '设备没有可管理的 DDNS 条目。');
  }
  function appendDdnsRow(service) {
    const tr = element('tr');
    const select = element('input', 'ddns-selection'); select.type = 'checkbox';
    select.setAttribute('aria-label', '选择 DDNS 条目 ' + (service.name || state.ddnsRows.length + 1));
    const index = cell(state.ddnsRows.length + 1);
    const name = cell(service.name);
    const capability = state.ddnsProviders.find(item => item.id === service.provider);
    const provider = cell(DDNS_PROVIDERS.find(item => item[0] === service.provider)?.[1] || '—');
    if (!capability || !capability.available) provider.append(element('small', 'ddns-provider-note', '不可用'));
    provider.title = capability && capability.reason || '';
    const domain = cell(service.domain, 'mono');
    const setting = cell((service.use_ipv6 ? 'IPv6' : 'IPv4') + ' · network');
    const iface = cell(service.interface);
    const mac = cell('—', 'mono'); mac.title = '设备未提供可核实的接口 MAC。';
    const result = cell('未知（未提供运行证据）');
    const actions = element('div', 'ddns-row-actions');
    const action = element('td');
    const edit = element('button', 'text-button', '编辑'); edit.type = 'button';
    const toggle = makeStatusToggle(service.enabled, 'DDNS 条目状态');
    const remove = element('button', 'text-button remove-lease table-delete-toggle', '删除'); remove.type = 'button';
    remove.setAttribute('aria-label', '删除 DDNS 条目 ' + (service.name || service.domain || '新条目'));
    actions.append(edit, toggle, remove); action.append(actions);
    const selection = element('td'); selection.append(select);
    tr.append(selection, index, name, provider, domain, setting, iface, mac, result, action);
    const row = { service, tr, select, edit, toggle, remove, name, provider, domain, setting, iface };
    state.ddnsRows.push(row);
    edit.addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('ddns') || !state.ddnsRows.includes(row)) return;
      renderDdnsEditor(service);
      $('ddns-name').focus();
    });
    toggle.addEventListener('click', () => { void toggleDdnsStatus(row); });
    remove.addEventListener('click', async () => {
      const epoch = state.epoch; const viewEpoch = state.viewEpoch;
      await confirmDynamicDelete({
        key: 'ddns', view: 'ddns', scope: 'DDNS 条目「' + (service.name || service.domain || '未命名') + '」',
        epoch, viewEpoch, current: () => state.ddnsRows.includes(row),
        remove: () => {
          state.ddnsDraft = state.ddnsDraft.filter(item => item !== service);
          renderDdnsTable();
          if (state.ddnsEditor && state.ddnsEditor.service === service) renderDdnsEditor(state.ddnsDraft[0] || null);
          syncDdnsControls();
        }
      });
    });
    $('ddns-body').append(tr);
    return row;
  }
  function renderDdnsEditor(service) {
    const editor = $('ddns-editor');
    clearSecrets(editor);
    editor.replaceChildren();
    state.ddnsEditor = null;
    if (!service) { editor.hidden = true; return; }
    editor.hidden = false;
    editor.append(element('div', 'panel-heading', service.id ? '编辑 DDNS 条目' : '添加 DDNS 条目'));
    const name = makeInput('ddns-name', 'text', service.name); name.maxLength = 64;
    const provider = element('select'); provider.id = 'ddns-provider';
    DDNS_PROVIDERS.forEach(([id, label]) => {
      const capability = state.ddnsProviders.find(item => item.id === id);
      option(provider, id, label + (!capability || !capability.available ? '（不可用）' : ''));
    });
    provider.value = service.provider;
    const domain = makeInput('ddns-domain', 'text', service.domain); domain.maxLength = 253; domain.spellcheck = false;
    const lookup = makeInput('ddns-lookup-host', 'text', service.lookup_host); lookup.maxLength = 253; lookup.spellcheck = false;
    lookup.placeholder = '例如 home.example.com；留空使用域名对应的 FQDN';
    const family = makeSelect('ddns-family', [['ipv4', 'IPv4'], ['ipv6', 'IPv6']], service.use_ipv6 ? 'ipv6' : 'ipv4');
    const iface = element('select'); iface.id = 'ddns-interface';
    const interfaces = state.config.ddns && state.config.ddns.interfaces || [];
    if (!interfaces.includes(service.interface)) option(iface, '', '没有匹配的设备接口');
    interfaces.forEach(value => option(iface, value, value));
    iface.value = service.interface;
    addFormRow(editor, '名称', name, '1–64 字节；仅作为条目标识，不表示更新成功。', name.id);
    addFormRow(editor, '服务商', provider, '不可用原因见上方能力列表。更换服务商必须明确替换或清除原凭据。', provider.id);
    const domainRow = addFormRow(editor, '域名', domain, '', domain.id);
    addFormRow(editor, '查询主机名', lookup, '独立的 lookup_host FQDN，不使用 host@zone 格式。', lookup.id);
    addFormRow(editor, '地址族', family, 'IPv4 只使用 wan；IPv6 只使用 wan6，并须由服务商声明支持。', family.id);
    addFormRow(editor, '解析网卡', iface, '仅显示设备返回的 WAN/WAN6 逻辑接口；ip_source 固定为 network，原生 ip_network 绑定相同接口。', iface.id);
    addFormRow(editor, '设备 / MAC', element('output', 'mono', '— / —'), '没有可核实的设备或 MAC 信息，不推测也不允许编辑。');
    const enabled = makeCheck('ddns-enabled', service.enabled, '启用此条目');
    addFormRow(editor, '状态', enabled.wrapper, '此复选框随“保存”提交；表格状态文字仅即时提交已保存条目的状态。', enabled.input.id);
    const fields = {}; const clears = {}; const credentialRows = {};
    [['username', '账户', 'username_set'], ['password', '密码 / API Key', 'password_set'],
      ['token', 'Cloudflare API Token', 'token_set'], ['update_url', '自定义 HTTPS URL', 'update_url_set']].forEach(([key, label, flag]) => {
      const input = makeInput('ddns-' + key, 'password'); input.maxLength = key === 'update_url' ? 255 : 256;
      input.spellcheck = false;
      input.placeholder = service[flag] ? '已保存；留空保留，不会读取或回填' : '未保存；不会读取或回填';
      const clear = makeCheck('ddns-' + key + '-clear', false, '明确清除已保存值');
      const wrapper = element('div'); wrapper.append(input, clear.wrapper);
      fields[key] = input; clears[key] = clear.input;
      credentialRows[key] = addFormRow(editor, label, wrapper, key === 'update_url'
        ? '最多 255 字节 HTTPS 模板；仅接受 [DOMAIN]、[USERNAME]、[PASSWORD]、[IP]、[PARAMENC]、[PARAMOPT] 六种原生替换变量。'
        : '只写不读，最多 256 字节，仅接受字母、数字及 -._~@:+/=；空白保留，勾选才清除。', input.id);
      clear.input.addEventListener('change', () => { if (clear.input.checked) input.value = ''; syncDdnsControls(); });
    });
    editor.append(element('div', 'inset-note', '切换编辑条目或离开页面会清空未提交的凭据与 URL；它们不会存入草稿或浏览器存储。保存/reload 不代表域名更新成功，当前更新结果未知。'));
    state.ddnsEditor = { service, name, provider, domain, lookup, family, iface, enabled: enabled.input,
      fields, clears, credentialRows, domainRow };
    const update = () => {
      service.name = name.value; service.provider = provider.value; service.domain = domain.value;
      service.lookup_host = lookup.value; service.use_ipv6 = family.value === 'ipv6';
      service.interface = iface.value; service.ip_network = iface.value; service.enabled = enabled.input.checked;
      renderDdnsTable();
      syncDdnsControls();
    };
    [name, domain, lookup].forEach(input => input.addEventListener('input', update));
    [provider, family, iface, enabled.input].forEach(input => input.addEventListener('change', () => {
      if (input === provider) {
        clearSecrets(editor);
        Object.values(clears).forEach(clear => { clear.checked = false; });
      }
      if (input === family) iface.value = family.value === 'ipv6' ? 'wan6' : 'wan';
      update();
    }));
    syncDdnsControls();
  }
  function syncDdnsControls() {
    const data = state.config.ddns;
    const blocked = Boolean(writeBlocked()) || !state.ready.has('ddns') || !data || !data.available;
    const hasWritablePath = Boolean(data && data.available && data.interfaces.length &&
      state.ddnsProviders.some(provider => provider.available &&
        (data.interfaces.includes('wan') || provider.ipv6 && data.interfaces.includes('wan6'))));
    $('ddns-save').disabled = blocked || !hasWritablePath;
    $('ddns-add').disabled = blocked || state.ddnsDraft.length >= MAX_DDNS_SERVICES ||
      !hasWritablePath;
    state.ddnsRows.forEach(row => {
      const provider = state.ddnsProviders.find(item => item.id === row.service.provider);
      row.toggle.disabled = blocked || !row.service.id || !provider || !provider.available ||
        row.service.use_ipv6 && !provider.ipv6;
      row.toggle.title = !row.service.id ? '新条目须先保存，不能单独切换状态。'
        : !provider || !provider.available ? provider && provider.reason || '服务商不可用。'
          : '只保存此已存条目的状态；其它未保存输入不会提交，随后重新读取本页。';
    });
    const editor = state.ddnsEditor;
    if (!editor) return;
    const provider = state.ddnsProviders.find(item => item.id === editor.provider.value);
    Array.from(editor.provider.options).forEach(option => {
      const capability = state.ddnsProviders.find(item => item.id === option.value);
      option.disabled = !capability || !capability.available;
      option.title = capability && capability.reason || '';
    });
    Array.from(editor.family.options).forEach(option => {
      option.disabled = option.value === 'ipv6' && (!provider || !provider.ipv6) ||
        !data || !data.interfaces.includes(option.value === 'ipv6' ? 'wan6' : 'wan');
    });
    Array.from(editor.iface.options).forEach(option => {
      option.disabled = option.value !== (editor.family.value === 'ipv6' ? 'wan6' : 'wan');
    });
    editor.domain.placeholder = ['cloudflare', 'dnspod'].includes(editor.provider.value) ? 'host@example.com；根域名用 @example.com' : '例如 home.example.com';
    editor.domainRow.querySelector('.field-help').textContent = ['cloudflare', 'dnspod'].includes(editor.provider.value)
      ? 'Cloudflare / DNSPod 使用 host@zone，根域名使用 @zone；查询主机名另填 FQDN。'
      : '填写完整域名（FQDN）。';
    Object.keys(editor.fields).forEach(key => {
      const applicable = key === 'token' ? editor.provider.value === 'cloudflare'
        : key === 'update_url' ? editor.provider.value === 'custom' : true;
      editor.credentialRows[key].hidden = !applicable;
      editor.fields[key].disabled = blocked || !applicable || editor.clears[key].checked;
      editor.clears[key].disabled = blocked || !applicable;
    });
  }
  function ddnsPayload(services, editor = null) {
    const data = state.config.ddns;
    fail(validConfig('ddns', data) && data.available, '请先读取完整、可用的 DDNS 契约。');
    fail(services.length <= MAX_DDNS_SERVICES, '最多支持 8 个 DDNS 服务。');
    const seen = new Set(); const ids = new Set();
    return { services: services.map(service => {
      const provider = data.providers.find(item => item.id === service.provider);
      fail(provider && provider.available && (!service.use_ipv6 || provider.ipv6), '此 DDNS 服务商或地址族不可用，请删除该草稿条目或选择可用服务商。');
      const host = ddnsDomainHost(service.domain.trim(), service.provider);
      const name = service.name.trim();
      fail(name && bytesOf(name) <= 64 && !/[\u0000-\u001f\u007f]/.test(name), 'DDNS 名称应为 1–64 字节且不能含控制字符。');
      fail(Boolean(host), 'DDNS 域名格式无效；Cloudflare / DNSPod 使用 host@zone 或 @zone，其他服务商使用 FQDN。');
      fail(!service.lookup_host.trim() || validDdnsFqdn(service.lookup_host.trim()), 'DDNS 查询主机名必须为 FQDN，不能使用 host@zone。');
      const iface = service.use_ipv6 ? 'wan6' : 'wan';
      fail(data.interfaces.includes(iface) && service.interface === iface && service.ip_network === iface && service.ip_source === 'network',
        'DDNS 必须绑定设备返回的匹配 WAN/WAN6 逻辑网络。');
      const before = service.id && data.services.find(item => item.id === service.id);
      fail(!service.id || Boolean(before) && !ids.has(service.id), 'DDNS 配置 ID 无法唯一匹配设备已保存条目。');
      if (service.id) ids.add(service.id);
      const identity = [service.provider, service.domain.toLowerCase(), service.use_ipv6].join('|');
      fail(!seen.has(identity), '同一服务商、域名与地址族不能重复。'); seen.add(identity);
      const item = { id: service.id || '', name, provider: service.provider, domain: service.domain.trim(),
        lookup_host: service.lookup_host.trim() || host, ip_source: 'network', interface: iface, ip_network: iface,
        use_ipv6: service.use_ipv6, enabled: service.enabled };
      if (editor && editor.service === service) {
        Object.keys(editor.fields).forEach(key => {
          if (editor.credentialRows[key].hidden) return;
          const value = editor.fields[key].value;
          fail(bytesOf(value) <= (key === 'update_url' ? 255 : 256) &&
            (key === 'update_url' ? !value || validDdnsUrl(value) : /^[A-Za-z0-9._~@:+/=-]*$/.test(value)),
          key === 'update_url' ? '自定义 URL 必须是有界 HTTPS 模板，只能使用六种原生替换变量：[DOMAIN]、[USERNAME]、[PASSWORD]、[IP]、[PARAMENC]、[PARAMOPT]。'
            : 'DDNS 凭据超长或包含服务端不接受的字符。', editor.fields[key]);
          fail(!value || !editor.clears[key].checked, '不能同时填写与清除同一凭据。', editor.fields[key]);
          if (value) item[key] = value;
          if (editor.clears[key].checked) item[key + '_clear'] = true;
        });
        fail(!(item.password && item.token), '密码 / API Key 与 Cloudflare API Token 不能同时填写。');
      }
      if (before && before.provider !== item.provider) {
        fail((!before.username_set || item.username || item.token || item.username_clear) &&
          (!before.password_set || item.password || item.token || item.password_clear || item.token_clear) &&
          (!before.update_url_set || item.provider !== 'custom' || item.update_url || item.update_url_clear),
        '更换服务商时必须在该条目明确替换或清除原账户、密钥与自定义 URL，不能沿用隐藏凭据。');
      }
      const sameProvider = before && before.provider === item.provider;
      const hasUser = Boolean(item.username || item.token || sameProvider && before.username_set && !item.username_clear);
      const hasSecret = Boolean(item.password || item.token || sameProvider && before.password_set && !item.password_clear && !item.token_clear);
      const hasUrl = Boolean(item.update_url || sameProvider && before.update_url_set && !item.update_url_clear);
      fail(!item.enabled || (item.provider === 'custom' ? hasUrl : hasUser && hasSecret),
        item.provider === 'custom' ? '启用自定义 DDNS 必须提供 HTTPS 更新 URL，已有值可留空保留。' : '启用此 DDNS 服务必须提供账户和密钥，或 Cloudflare API Token；已有值可留空保留。');
      return item;
    }) };
  }
  function collectDdns() {
    return ddnsPayload(state.ddnsDraft, state.ddnsEditor);
  }
  async function toggleDdnsStatus(row) {
    if (writeBlocked() || state.view !== 'ddns' || !state.ready.has('ddns') || !state.ddnsRows.includes(row)) return false;
    const data = state.config.ddns;
    const matches = data && data.services.filter(item => item.id === row.service.id);
    if (!row.service.id || !matches || matches.length !== 1) { flash('找不到唯一的已保存 DDNS 条目，未切换状态。', 'warning'); return false; }
    try {
      const services = clone(data.services);
      services.find(item => item.id === row.service.id).enabled = !matches[0].enabled;
      return await commitImmediateToggle('ddns', ddnsPayload(services), 'DDNS 条目状态已写入设备；域名更新结果仍未知。');
    } catch (error) { flash(error.message, 'error'); return false; }
  }
  function renderDnsRules(rules) {
    const body = $('dns-rules-body');
    state.dnsRows = [];
    body.replaceChildren();
    if (!rules.length) {
      emptyRow(body, 4, '尚未配置 SmartDNS 域名规则');
      return;
    }
    rules.forEach(rule => appendDnsRule(rule));
  }
  function appendDnsRule(rule = {}) {
    const body = $('dns-rules-body');
    if (body.querySelector('.table-empty')) body.replaceChildren();
    const domain = makeInput('', 'text', rule.domain || '');
    const mode = makeSelect('', [['forward', '按组转发'], ['proxy', '代理组']], rule.mode || 'forward');
    const target = makeInput('', 'text', rule.target || 'default');
    const remove = element('button', 'text-button table-delete-toggle', '删除');
    domain.maxLength = 253;
    target.maxLength = 63;
    domain.setAttribute('aria-label', 'DNS 规则域名');
    mode.setAttribute('aria-label', 'DNS 规则类型');
    target.setAttribute('aria-label', 'SmartDNS 上游组');
    domain.placeholder = '例如 example.com';
    target.placeholder = 'default';
    remove.type = 'button';
    remove.setAttribute('aria-label', '删除 DNS 域名规则');
    const row = { domain, mode, target, tr: element('tr') };
    [domain, mode, target, remove].forEach(control => {
      const td = element('td');
      td.append(control);
      row.tr.append(td);
    });
    remove.addEventListener('click', () => {
      const epoch = state.epoch;
      const viewEpoch = state.viewEpoch;
      void confirmDynamicDelete({
        key: 'dns', view: 'dns', scope: 'DNS 域名规则', epoch, viewEpoch,
        current: () => state.dnsRows.includes(row),
        remove: () => {
          state.dnsRows = state.dnsRows.filter(item => item !== row);
          row.tr.remove();
          if (!state.dnsRows.length) emptyRow(body, 4, '尚未配置 SmartDNS 域名规则');
        }
      });
    });
    body.append(row.tr);
    state.dnsRows.push(row);
    return row;
  }
  function renderFirewall(data) {
    text('firewall-enabled', data.enabled === true ? '已设为开机启用（不代表当前运行状态）' : data.enabled === false ? '未设为开机启用，请检查设备安全配置' : '设备未提供状态');
    text('firewall-input', data.wan_input);
    text('firewall-forward', data.wan_forward);
    $('flow-software').checked = data.flow_offloading;
    $('flow-hardware').checked = data.flow_offloading_hw;
  }
  function renderSystem(data) {
    ['hostname', 'timezone', 'zonename', 'description'].forEach(key => inputValue('system-' + key, data[key]));
    $('system-zone-preset').value = 'custom';
  }
  function collectDns() {
    const enabled = $('dns-enabled').checked;
    const selectedMode = $('dns-mode').value;
    const mode = enabled ? selectedMode : 'udp';
    const primary = $('dns-primary').value.trim();
    const secondary = $('dns-secondary').value.trim();
    const forceProxy = enabled && $('dns-force-proxy').checked;
    const serveExpired = enabled && $('dns-serve-expired').checked;
    const upstreamPort = Number($('dns-upstream-port').value);
    const cacheSize = Number($('dns-cache-size').value);
    fail(['udp', 'multi', 'doh', 'proxy'].includes(selectedMode), '请选择有效的 DNS 模式。', $('dns-mode'));
    fail(Number.isInteger(upstreamPort) && upstreamPort >= 1024 && upstreamPort <= 65535,
      'SmartDNS 端口必须为 1024–65535 之间的整数。', $('dns-upstream-port'));
    fail(/^\d+$/.test($('dns-cache-size').value) && Number.isInteger(cacheSize) && cacheSize >= 0 && cacheSize <= 65535,
      '缓存大小必须为 0–65535 之间的整数。', $('dns-cache-size'));
    if (enabled) {
      fail(Boolean(primary), '启用 DNS 自定义配置时必须填写主 DNS。', $('dns-primary'));
      const endpoint = mode === 'doh' ? validDnsHttps : validDnsAddress;
      fail(endpoint(primary), mode === 'doh' ? 'DoH 主 DNS 必须为 HTTPS 地址。' : '主 DNS 必须为有效的 IPv4 或 IPv6 地址。', $('dns-primary'));
      fail(!secondary || endpoint(secondary), mode === 'doh' ? 'DoH 备用 DNS 必须为 HTTPS 地址。' : '备用 DNS 必须为有效的 IPv4 或 IPv6 地址。', $('dns-secondary'));
      fail(!secondary || secondary.toLowerCase() !== primary.toLowerCase(),
        '主 DNS 与备用 DNS 必须不同。', $('dns-secondary'));
      if (mode === 'proxy') fail(forceProxy, '代理模式必须启用“强制代理”。', $('dns-force-proxy'));
      if (mode === 'multi') fail(!forceProxy, '多上游模式不使用代理；请改为代理或 DoH 模式。', $('dns-force-proxy'));
      if (mode === 'udp') {
        fail(!forceProxy && !serveExpired, '原生 UDP 模式不能使用代理或过期缓存，请切换到 SmartDNS 模式。', $('dns-mode'));
        fail(!state.dnsRows.length, '域名规则需要 SmartDNS 模式，请先切换解析模式。', $('dns-mode'));
      }
    }
    fail(state.dnsRows.length <= MAX_DNS_RULES, '最多支持 32 条 SmartDNS 域名规则。');
    const seen = new Set();
    const rules = state.dnsRows.map(row => {
      const domain = row.domain.value.trim().toLowerCase();
      const ruleMode = row.mode.value;
      const target = row.target.value.trim();
      fail(validDnsDomain(domain), '域名规则必须是有效的域名后缀。', row.domain);
      fail(!seen.has(domain), 'DNS 规则中存在重复域名。', row.domain);
      seen.add(domain);
      fail(['forward', 'proxy'].includes(ruleMode), '域名规则类型不受支持。', row.mode);
      fail(['default', 'primary', 'secondary'].includes(target), 'SmartDNS 组应为 default、primary 或 secondary。', row.target);
      if (enabled && mode !== 'udp') {
        fail(target !== 'secondary' || Boolean(secondary), 'secondary 规则组需要填写备用 DNS。', row.target);
        fail(forceProxy ? ruleMode === 'proxy' : ruleMode === 'forward',
          '规则类型必须与当前上游代理设置一致。', row.mode);
      }
      return { domain, mode: ruleMode, target };
    });
    if (enabled && mode === 'udp') {
      fail(!rules.length, '原生 UDP 模式不能提交 SmartDNS 域名规则。', $('dns-mode'));
    }
    return {
      enabled, primary, secondary, block_aaaa: $('dns-block-aaaa').checked,
      mode, force_proxy: forceProxy, serve_expired: serveExpired,
      upstream_port: upstreamPort, cache_size: cacheSize, rules
    };
  }
  function collectSystem() {
    const value = id => $('system-' + id).value.trim();
    const hostname = value('hostname');
    fail(hostname.length <= 63 && /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(hostname), '主机名应为 1–63 个英文字母、数字或连字符，首尾不能是连字符。', $('system-hostname'));
    const timezone = value('timezone'); const zonename = value('zonename'); const description = value('description');
    fail(timezone.length > 0 && bytesOf(timezone) <= 80 && /^[a-zA-Z0-9<>+\-:,./]+$/.test(timezone), '请填写有效的 POSIX 时区，最多 80 字节。', $('system-timezone'));
    fail(zonename.length > 0 && bytesOf(zonename) <= 80 && /^[a-zA-Z0-9_+\/-]+$/.test(zonename) && !zonename.startsWith('/') && !zonename.endsWith('/') && !zonename.includes('//'), '请填写有效的时区名称，最多 80 字节。', $('system-zonename'));
    fail(bytesOf(description) <= 128 && !/[\u0000-\u001f\u007f]/.test(description), '设备说明最多 128 字节，且不能含控制字符。', $('system-description'));
    return { hostname, timezone, zonename, description };
  }

  function configSummary(key, payload) {
    if (key === 'network') return ['WAN：' + ({ dhcp: '自动获取 DHCP', pppoe: 'PPPoE 拨号', static: '静态 IPv4' })[payload.wan.proto], 'LAN：' + payload.lan.ipaddr + ' / ' + payload.lan.netmask, 'WAN MAC：' + (payload.wan.macaddr || '保留当前值'), 'LAN MAC：' + (payload.lan.macaddr || '保留当前值'), payload.wan.password_clear ? '明确清除已保存的宽带密码' : payload.wan.password ? '更新宽带密码（不展示）' : '保留已保存的宽带密码'];
    if (key === 'dns') return [
      'DNS：' + (payload.enabled ? '启用' : '停用') + ' · ' + ({ udp: 'dnsmasq UDP', multi: 'SmartDNS 多上游', doh: 'SmartDNS DoH', proxy: 'SmartDNS 代理' })[payload.mode],
      '主 / 备用：' + (payload.primary || '未配置') + (payload.secondary ? ' / ' + payload.secondary : ''),
      'AAAA 过滤：' + (payload.block_aaaa ? '启用' : '停用') + ' · 缓存：' + payload.cache_size,
      'SmartDNS：本地端口 ' + payload.upstream_port + (payload.serve_expired ? ' · 允许过期缓存' : '') + (payload.force_proxy ? ' · 强制代理' : ''),
      '域名规则：' + payload.rules.length + ' 条'
    ];
    if (key === 'vlan') return payload.ports.map(port => ({ lan1: 'LAN 1', lan2: 'LAN 2', wan: 'WAN' })[port.id] + '：' + (port.enabled ? '启用' : '停用') + ' / VLAN ' + port.vid + (port.ipaddr ? ' / ' + port.ipaddr + ' ' + port.netmask : '') + (port.macaddr ? ' / MAC ' + port.macaddr : ''));
    if (key === 'ipv6') return ['WAN IPv6：' + (payload.wan.enabled ? '启用' : '停用') + ' · ' + ({ dhcpv6: 'DHCPv6', relay: '中继', static: '静态' })[payload.wan.mode] + ' / ' + payload.wan.interface + (payload.wan.ipaddr ? ' / ' + payload.wan.ipaddr + '/' + payload.wan.prefixlen : ''), 'LAN IPv6：' + (payload.lan.enabled ? '启用' : '停用') + ' · ' + ({ stateful: '有状态', stateless: '无状态', both: '有状态与无状态' })[payload.lan.mode] + ' / ' + payload.lan.interface + ' / ' + ({ auto: '自动前缀', static: '静态前缀', relay: '中继前缀' })[payload.lan.type] + (payload.lan.ipaddr ? ' / ' + payload.lan.ipaddr : ''), 'WAN DNS：' + (payload.wan.dns.join('、') || '无'), 'LAN 通告 DNS：' + (payload.lan.dns.join('、') || '无')];
    if (key === 'static-routes') return ['静态路由：' + payload.routes.filter(route => route.enabled).length + ' 条启用 / ' + payload.routes.length + ' 条配置', ...payload.routes.filter(route => route.enabled).slice(0, 12).map(route => (route.family === 'ipv4' ? 'IPv4 ' : 'IPv6 ') + route.target + ' / ' + route.mask + ' → ' + (route.gateway || route.interface) + ' · 优先级 ' + route.metric)];
    if (key === 'wifi') return payload.radios.flatMap(radio => ['无线电 ' + radio.id + '：' + (radio.disabled ? '停用' : '启用') + ' / 信道 ' + radio.channel, ...radio.interfaces.map(iface => 'SSID「' + iface.ssid + '」：' + (iface.disabled ? '停用' : iface.encryption === 'none' ? '开放网络（无加密）' : iface.encryption === 'psk2' ? 'WPA2' : 'WPA2 / WPA3') + (iface.key ? '，更新密码（不展示）' : ''))]);
    if (key === 'dhcp-blacklist') return [
      'IPv4 DHCP 黑名单：' + payload.blacklist.ipv4.length + ' 个 MAC（' + payload.blacklist.ipv4.filter(item => !item.disabled).length + ' 条启用）',
      'IPv6 DHCPv6 黑名单：' + payload.blacklist.ipv6.length + ' 个 MAC（' + payload.blacklist.ipv6.filter(item => !item.disabled).length + ' 条启用；firewall4 UDP 规则）'
    ];
    if (key === 'dhcp' || key === 'dhcp-static' || key === 'dhcp-clients') return ['DHCP：' + (payload.disabled ? '停用' : '启用'), '地址池：起始偏移 ' + payload.start + '，数量 ' + payload.limit + '，租期 ' + payload.leasetime,
      'DHCP 服务实例：' + payload.servers.length + ' 个',
      ...payload.servers.map(server => server.id + ' · ' + server.interface + ' · ' + (server.disabled ? 'DHCP 停用' : 'DHCP 启用') + ' · ' + (server.ipaddr || '未配置 IPv4') + (server.netmask ? ' / ' + server.netmask : '')),
      '静态租约：' + payload.leases.length + ' 条（' + payload.leases.filter(lease => lease.disabled).length + ' 条停用，' + payload.leases.filter(lease => lease.dns.length > 0).length + ' 条自定义 DNS 覆盖）',
      'IPv4 DHCP 黑名单：' + payload.blacklist.ipv4.length + ' 个 MAC',
      'IPv6 DHCPv6 黑名单：' + payload.blacklist.ipv6.length + ' 个 MAC（firewall4 UDP 规则）'];
    if (key === 'firewall') return ['软件流量卸载：' + (payload.flow_offloading ? '启用' : '停用'), '硬件流量卸载：' + (payload.flow_offloading_hw ? '启用' : '停用'), 'WAN 安全策略保持不变。'];
    return ['主机名：' + payload.hostname, '时区：' + payload.zonename + ' / ' + payload.timezone, '设备说明：' + (payload.description || '无')];
  }
  function collectConfiguration(key) {
    if (key === 'network') return collectNetwork();
    if (key === 'dns') return collectDns();
    if (key === 'vlan') return collectVlan();
    if (key === 'ipv6') return collectIPv6();
    if (key === 'static-routes') return collectRoutes();
    if (key === 'wifi') return collectWifi();
    if (key === 'dhcp') return collectDhcpServers();
    if (key === 'dhcp-static') return collectDhcpStatic();
    if (key === 'dhcp-blacklist') return collectDhcpBlacklist();
    if (key === 'dhcp-clients') return collectDhcpClients();
    if (key === 'ddns') return collectDdns();
    if (key === 'system') return collectSystem();
    fail(!$('flow-hardware').checked || $('flow-software').checked, '硬件卸载需要同时启用软件卸载。', $('flow-software'));
    return { flow_offloading: $('flow-software').checked, flow_offloading_hw: $('flow-hardware').checked };
  }
  async function saveConfiguration(event, key) {
    event.preventDefault();
    if (!CONFIG_VIEWS.includes(key)) return;
    const blocked = writeBlocked();
    if (blocked || !state.ready.has(key)) { flash(blocked || '请先成功读取当前配置。', 'warning'); return; }
    let payload;
    try {
      payload = collectConfiguration(key);
      fail(bytesOf(JSON.stringify(payload)) <= MAX_BODY, '配置超过 16,384 字节，请减少配置条目。');
    } catch (error) { flash(error.message, 'error'); return; }
    const changedLAN = key === 'network' && state.config.network.lan.ipaddr !== payload.lan.ipaddr;
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    if (writeBlocked() || state.view !== key || !state.ready.has(key)) return;
    const submit = configForm(key).querySelector('button[type="submit"]');
    const label = submit.textContent;
    submit.dataset.idleText = label;
    state.writing = true;
    submit.textContent = modeText('正在写入…', '正在保存演示…');
    window.clearTimeout(state.statusTimer); window.clearTimeout(state.logsTimer);
    syncWriteAccess();
    let saved = false;
    try {
      const result = await api(configAction(key), { method: 'POST', body: payload });
      if (epoch !== state.epoch) return;
      requireApplied(result);
      if (viewEpoch !== state.viewEpoch || state.view !== key) return;
      flash(DEMO ? '演示配置已保存到本页内存，未写入真实设备。' : changedLAN ? 'LAN 配置已保存。请重新读取并核对管理地址与连接状态。'
        : key === 'ddns' ? 'DDNS 配置已写入设备；域名更新结果仍未知。' : '配置已成功保存到设备。', 'success');
      saved = true;
      state.dirty.delete(key); updateDirty(key);
    } catch (error) {
      if (epoch !== state.epoch) return;
      if (['TIMEOUT', 'NETWORK_ERROR', 'ABORTED', 'RESPONSE_TOO_LARGE', 'INVALID_RESPONSE', 'INCOMPATIBLE_APPLY', 'INCOMPATIBLE_PENDING'].includes(error.code)) {
        state.ready.delete(key);
        delete state.config[key];
        flash(error.code === 'INCOMPATIBLE_PENDING'
          ? error.message
          : '写入结果未能核实，更改可能已生效；不会自动重试。请刷新当前配置核实，不要连续提交。' + ' ' + describeError(error),
        'error', changedLAN ? payload.lan.ipaddr : '');
      } else handleError(error, '保存失败');
    } finally {
      if (epoch === state.epoch) {
        clearSecrets(configForm(key));
        submit.textContent = label;
        state.writing = false;
        syncWriteAccess();
        if (saved && state.view === key && viewEpoch === state.viewEpoch) await loadConfiguration(key);
        scheduleStatus(); scheduleLogs();
      }
    }
  }

  async function savePassword(event) {
    event.preventDefault();
    if (writeBlocked()) { flash(writeBlocked(), 'warning'); return; }
    const current = $('password-current').value;
    const password = $('password-new').value;
    const confirm = $('password-confirm').value;
    try {
      fail(Boolean(current), modeText('请填写当前管理员密码。', '请填写演示用的当前密码；请勿使用真实密码。'), $('password-current'));
      fail(validAdminPassword(password), '新密码需为 UTF-8 编码 12–128 字节，且不能含冒号或控制字符。', $('password-new'));
      fail(password === confirm, '两次新密码输入不一致。', $('password-confirm'));
      fail(current !== password, '新密码不能与当前密码相同。', $('password-new'));
    } catch (error) { flash(error.message, 'error'); return; }
    const epoch = state.epoch;
    const confirmed = await askConfirm({ title: DEMO ? '模拟更改管理员密码？' : '确认更改管理员密码？', summary: [DEMO ? '仅演示改密流程，不保存或校验真实设备密码。' : '当前密码将被新密码替换。', '密码不会展示或写入浏览器存储。'], warning: DEMO ? '真实设备密码不会改变。' : '后端将注销旧会话并轮换当前会话凭据。', confirm: '确认更改密码' });
    if (epoch !== state.epoch) return;
    if (!confirmed) { clearSecrets($('password-form')); return; }
    if (writeBlocked()) return;
    state.writing = true; syncWriteAccess();
    try {
      const session = await api('password', { method: 'POST', body: { current, password, confirm } });
      if (epoch !== state.epoch) return;
      if (!session || !session.authenticated || typeof session.csrf !== 'string' || !session.csrf) {
        showAuth({ authenticated: false, needs_password: false }, modeText('密码可能已更改，但新会话响应不完整。请使用新密码重新登录，勿重复改密。', '本地演示会话信息不完整，请重新登录演示；未修改设备密码。'));
        return;
      }
      // The response cookie and CSRF rotate together. Preserve unsaved system inputs.
      state.session = session;
      state.lastInteraction = Date.now();
      text('session-timeout', Math.round((number(session.timeout) || 900) / 60) + ' 分钟闲置退出');
      scheduleIdle();
      flash(DEMO ? '已模拟更改管理员密码，未更改任何真实设备密码。演示登录不校验真实密码。' : '管理员密码已更改，当前会话凭据已更新，其他旧会话已注销。', 'success');
    } catch (error) {
      if (epoch === state.epoch) handleError(error, ['TIMEOUT', 'NETWORK_ERROR'].includes(error.code) ? '密码写入结果未知，请先核实，勿连续重试' : '更改密码失败');
    } finally { if (epoch === state.epoch) { clearSecrets($('password-form')); state.writing = false; syncWriteAccess(); scheduleStatus(); } }
  }

  function renderLogs() {
    const term = $('logs-filter').value.toLocaleLowerCase();
    const filtered = term ? state.logs.filter(line => line.toLocaleLowerCase().includes(term)) : state.logs;
    $('log-lines').textContent = filtered.length ? filtered.join('\n') : term ? '没有匹配的日志。' : '设备没有返回日志行。';
    text('logs-count', filtered.length + ' / ' + state.logs.length + ' 行');
    $('logs-download').disabled = !state.logs.length;
    if ($('logs-scroll').checked) $('log-lines').scrollTop = $('log-lines').scrollHeight;
  }
  async function loadLogs() {
    if (state.logsBusy || !state.session || !state.session.authenticated || !online() || document.hidden || state.rebooting) return;
    const epoch = state.epoch;
    state.logsBusy = true;
    try {
      const data = await api('logs');
      if (epoch !== state.epoch) return;
      if (!data || !Array.isArray(data.lines)) throw new ApiError('INVALID_RESPONSE', '日志响应缺少 lines 数组。');
      state.logs = data.lines.slice(-1000).map(line => str(line).slice(0, 8192));
      renderLogs();
      if (state.view === 'logs') text('last-updated', '读取于 ' + timeLabel());
    } catch (error) { if (epoch === state.epoch) { if (state.view === 'logs') text('last-updated', '读取失败'); handleError(error, '读取系统日志失败，未生成替代日志'); } }
    finally { if (epoch === state.epoch) { state.logsBusy = false; scheduleLogs(); } }
  }
  function scheduleLogs() {
    window.clearTimeout(state.logsTimer);
    if (!canPoll() || state.view !== 'logs' || !$('logs-auto').checked) return;
    state.logsTimer = window.setTimeout(loadLogs, 10000);
  }
  function downloadLogs() {
    if (!state.logs.length) return;
    const blob = new Blob([state.logs.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = element('a'); link.href = url; link.download = 'r3g-lite-logs-' + new Date().toISOString().slice(0, 10) + '.txt'; link.hidden = true;
    document.body.append(link); link.click(); link.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function refreshCurrent() {
    if (!state.session || !state.session.authenticated || state.writing || state.dialogOpen) return;
    const key = state.view;
    const epoch = state.epoch;
    clearSecrets($('view-' + key));
    state.dirty.delete(key);
    if (CONFIG_VIEWS.includes(key)) updateDirty(key);
    if (epoch !== state.epoch || !state.session || !state.session.authenticated) return;
    if (CONFIG_VIEWS.includes(key)) await loadConfiguration(key);
    else if (key === 'routes') await loadRouteTable();
    else if (key === 'logs') await loadLogs();
    else await refreshStatus();
    scheduleStatus();
  }
  async function logout() {
    if (state.writing || state.dialogOpen) return;
    const epoch = state.epoch;
    state.writing = true; syncWriteAccess();
    try {
      await api('logout', { method: 'POST', body: {} });
      if (epoch === state.epoch) showAuth({ authenticated: false, needs_password: false }, DEMO ? '已退出本页演示会话，未操作真实设备。' : '已安全退出管理员会话。');
    } catch (error) { if (epoch === state.epoch) handleError(error, '退出未成功，请勿在共享设备上直接离开'); }
    finally { if (epoch === state.epoch) { state.writing = false; syncWriteAccess(); scheduleStatus(); } }
  }
  async function reboot(event) {
    event.preventDefault();
    if (writeBlocked()) { flash(writeBlocked(), 'warning'); return; }
    if (!$('reboot-ack').checked) return;
    const epoch = state.epoch;
    if (!await askConfirm({ title: DEMO ? '模拟重启设备？' : '现在重启设备？', summary: DEMO ? ['仅退出本页演示会话，不会中断真实网络。', '没有向真实设备发送重启命令。'] : ['所有客户端将短暂失去网络连接。', '重启不会恢复出厂设置。'], warning: DEMO ? '可通过“重新打开本地演示”返回演示登录。' : '请勿断电。重启命令只发送一次，不会因超时自动重发。', confirm: modeText('确认重启', '确认模拟重启'), danger: true })) return;
    if (epoch !== state.epoch || writeBlocked()) return;
    state.writing = true; syncWriteAccess();
    try {
      await api('reboot', { method: 'POST', body: {}, timeout: 15000 });
      if (epoch !== state.epoch) return;
      state.rebooting = true;
      text('reboot-result', DEMO ? '已模拟重启并退出本页演示会话，未向真实设备发送重启命令。点击下方按钮可返回演示登录。' : '设备已接受重启请求。请等待设备启动，再点击下方按钮重新连接。此页不会猜测设备已恢复，也不会自动重发重启命令。');
    } catch (error) {
      if (epoch !== state.epoch) return;
      if (['TIMEOUT', 'NETWORK_ERROR'].includes(error.code)) {
        state.rebooting = true;
        text('reboot-result', '未收到设备确认；设备可能已开始重启。请稍候手动重新连接，不要连续发送重启。' + describeError(error));
      } else handleError(error, '重启请求失败');
    } finally {
      if (epoch === state.epoch) {
        state.writing = false;
        if (state.rebooting) { stopTimers(); $('reboot-result').hidden = false; $('reconnect-button').hidden = false; }
        syncWriteAccess(); updateConnection();
      }
    }
  }

  function resetReadouts() {
    ['metric-uptime', 'metric-memory', 'metric-memory-detail', 'metric-connections', 'metric-connections-detail', 'metric-wan', 'metric-wan-detail', 'status-hostname', 'status-model', 'status-board', 'status-firmware', 'status-kernel', 'status-load', 'status-memory', 'status-localtime', 'status-wan-proto', 'status-wan-ipv4', 'status-wan-ipv6', 'status-wan-uptime', 'status-lan', 'status-client-count', 'clients-count', 'last-updated'].forEach(id => text(id, '—'));
    text('status-wan-state', '—'); $('status-wan-state').className = 'status-tag'; $('memory-meter').hidden = true;
    emptyRow($('clients-body'), 4, '尚未读取客户端数据');
    text('dhcp-clients-count', '—');
    emptyRow($('dhcp-clients-body'), 7, '尚未读取 DHCP 客户端数据');
    emptyRow($('interfaces-body'), 5, '尚未读取接口计数');
    $('log-lines').textContent = '尚未读取设备日志。'; text('logs-count', '尚未读取');
    $('logs-download').disabled = true;
    $('reboot-result').hidden = true; $('reconnect-button').hidden = true; $('reboot-ack').checked = false;
    renderRates(); drawCharts();
  }

  function bindEvents() {
    const leaseTable = tableForBody($('leases-body'));
    replaceTableHeader(leaseTable, ['状态', '设备名称', 'MAC 地址', 'IPv4 地址', 'DNS 覆盖', '操作']);
    normalizeEditableTable(leaseTable, ['76px', '112px', '140px', '112px', '145px', '70px'], '655px');
    ['ipv4', 'ipv6'].forEach(family => {
      const blacklistTable = tableForBody($('blacklist-' + family + '-body'));
      replaceTableHeader(blacklistTable, ['状态', '客户端 MAC 地址', '设备名称', '操作']);
      normalizeEditableTable(blacklistTable, ['76px', '220px', '170px', '70px'], '580px');
    });
    $('auth-form').addEventListener('submit', login);
    $('auth-retry').addEventListener('click', bootstrap);
    $('logout-button').addEventListener('click', logout);
    $('refresh-button').addEventListener('click', refreshCurrent);
    $('notice-dismiss').addEventListener('click', () => { $('notice').hidden = true; });
    $('dialog-cancel').addEventListener('click', () => finishDialog(false));
    $('dialog-confirm').addEventListener('click', () => finishDialog(true));
    $('action-dialog').addEventListener('cancel', event => { event.preventDefault(); finishDialog(false); });
    $('action-dialog').addEventListener('close', () => { if (!$('action-dialog').open && state.dialogOpen) finishDialog(false); });
    $('menu-toggle').addEventListener('click', () => { const opened = $('app-shell').classList.toggle('nav-open'); $('menu-toggle').setAttribute('aria-expanded', str(opened)); });
    all('[data-view]').forEach(button => button.addEventListener('click', () => navigate(button.dataset.view)));
    all('[data-go]').forEach(button => button.addEventListener('click', () => navigate(button.dataset.go)));
    all('[data-network-tab]').forEach((button, index, buttons) => {
      button.addEventListener('click', () => setNetworkTab(button.dataset.networkTab));
      button.addEventListener('keydown', event => {
        let next;
        if (event.key === 'ArrowRight') next = (index + 1) % buttons.length;
        else if (event.key === 'ArrowLeft') next = (index + buttons.length - 1) % buttons.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = buttons.length - 1;
        if (next !== undefined) { event.preventDefault(); setNetworkTab(buttons[next].dataset.networkTab, true); }
      });
    });
    [['ipv4', 'routes-tab-ipv4'], ['ipv6', 'routes-tab-ipv6']].forEach(([family, id], index, tabs) => {
      const button = $(id);
      button.addEventListener('click', () => setRoutesTab(family));
      button.addEventListener('keydown', event => {
        let next;
        if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
        else if (event.key === 'ArrowLeft') next = (index + tabs.length - 1) % tabs.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = tabs.length - 1;
        if (next !== undefined) {
          event.preventDefault();
          setRoutesTab(tabs[next][0], true);
        }
      });
    });
    [['ipv4', 'dhcp-blacklist-tab-ipv4'], ['ipv6', 'dhcp-blacklist-tab-ipv6']].forEach(([family, id], index, tabs) => {
      const button = $(id);
      button.addEventListener('click', () => setDhcpBlacklistTab(family));
      button.addEventListener('keydown', event => {
        let next;
        if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
        else if (event.key === 'ArrowLeft') next = (index + tabs.length - 1) % tabs.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = tabs.length - 1;
        if (next !== undefined) {
          event.preventDefault();
          setDhcpBlacklistTab(tabs[next][0], true);
        }
      });
    });
    CONFIG_VIEWS.forEach(key => {
      const form = configForm(key); form.noValidate = true;
      form.addEventListener('submit', event => saveConfiguration(event, key));
      form.addEventListener('input', () => markDirty(key));
      form.addEventListener('change', () => markDirty(key));
    });
    $('wan-proto').addEventListener('change', () => updateWANControls());
    $('wan-peerdns').addEventListener('change', () => updateWANControls());
    $('wan-password-clear').addEventListener('change', () => { if ($('wan-password-clear').checked) $('wan-password').value = ''; updateWANControls(); });
    ['wan-macaddr', 'lan-macaddr'].forEach(id => $(id).addEventListener('input', updateNetworkMacConflict));
    all('[data-clone-mac]').forEach(button => button.addEventListener('click', () => { void cloneRemoteMac(button.dataset.cloneMac); }));
    $('ipv6-wan-mode').addEventListener('change', () => updateIPv6Controls());
    $('ipv6-lan-type').addEventListener('change', () => updateIPv6Controls());
    $('ipv6-wan-enabled').addEventListener('change', () => updateIPv6Controls());
    $('ipv6-lan-enabled').addEventListener('change', () => updateIPv6Controls());
    $('ipv6-wan-prefixlen').min = '0';
    $('flow-software').addEventListener('change', () => { if (!$('flow-software').checked) $('flow-hardware').checked = false; syncWriteAccess(); });
    $('add-lease').addEventListener('click', () => {
      if (writeBlocked()) return;
      if (!state.ready.has('dhcp-static')) return;
      if (state.leaseRows.length >= MAX_LEASES) { flash('最多支持 ' + MAX_LEASES + ' 条静态租约；提交仍受 16 KiB 限制。', 'warning'); return; }
      const row = appendLease(); markDirty('dhcp-static'); row.name.focus();
    });
    $('add-dhcp-server').addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('dhcp')) return;
      if (state.dhcpServerRows.length >= MAX_DHCP_SERVERS) { flash('最多支持 ' + MAX_DHCP_SERVERS + ' 个 DHCP 服务实例。', 'warning'); return; }
      const row = appendDhcpServer({ disabled: true, start: 1, limit: 1, leasetime: '12h' });
      markDirty('dhcp'); row.id.focus();
    });
    [['ipv4', 'add-blacklist-ipv4'], ['ipv6', 'add-blacklist-ipv6']].forEach(([family, id]) => {
      $(id).addEventListener('click', () => {
        if (writeBlocked() || !state.ready.has('dhcp-blacklist')) return;
        if (state.blacklistRows[family].length >= MAX_LEASES) { flash('每个 DHCP 地址族最多支持 ' + MAX_LEASES + ' 个 MAC 黑名单条目。', 'warning'); return; }
        const row = appendBlacklistRow(family); markDirty('dhcp-blacklist'); row.mac.focus();
      });
    });
    $('add-route').addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('static-routes')) return;
      if (state.routeRows.length >= MAX_ROUTES) { flash('最多支持 ' + MAX_ROUTES + ' 条静态路由。', 'warning'); return; }
      const row = appendRoute(); markDirty('static-routes'); row.target.focus();
    });
    $('dns-add-rule').addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('dns')) return;
      if (state.dnsRows.length >= MAX_DNS_RULES) { flash('最多支持 ' + MAX_DNS_RULES + ' 条 SmartDNS 域名规则。', 'warning'); return; }
      const row = appendDnsRule({ mode: 'forward', target: 'default' });
      markDirty('dns'); row.domain.focus();
    });
    $('ddns-add').addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('ddns') || !state.config.ddns || !state.config.ddns.available) return;
      if (state.ddnsDraft.length >= MAX_DDNS_SERVICES) { flash('最多支持 8 个 DDNS 服务。', 'warning'); return; }
      const firstProvider = state.ddnsProviders.find(provider => provider.available &&
        (state.config.ddns.interfaces.includes('wan') || provider.ipv6 && state.config.ddns.interfaces.includes('wan6')));
      if (!firstProvider) { flash('设备没有返回可安全配置的 DDNS 服务商与 WAN/WAN6 接口。', 'warning'); return; }
      const useIPv6 = !state.config.ddns.interfaces.includes('wan') && state.config.ddns.interfaces.includes('wan6') && firstProvider.ipv6;
      const iface = useIPv6 ? 'wan6' : 'wan';
      const service = {
        id: '', name: '', provider: firstProvider.id, domain: '', lookup_host: '',
        ip_source: 'network', interface: iface, ip_network: iface, use_ipv6: useIPv6,
        enabled: false, username_set: false, password_set: false, token_set: false, update_url_set: false
      };
      state.ddnsDraft.push(service);
      renderDdnsTable();
      renderDdnsEditor(service);
      markDirty('ddns');
      $('ddns-name').focus();
    });
    const zones = { shanghai: ['Asia/Shanghai', 'CST-8'], hongkong: ['Asia/Hong_Kong', 'HKT-8'], taipei: ['Asia/Taipei', 'CST-8'], tokyo: ['Asia/Tokyo', 'JST-9'], singapore: ['Asia/Singapore', 'SGT-8'], utc: ['Etc/UTC', 'UTC0'] };
    $('system-zone-preset').addEventListener('change', () => { const zone = zones[$('system-zone-preset').value]; if (zone) { inputValue('system-zonename', zone[0]); inputValue('system-timezone', zone[1]); } });
    $('password-form').addEventListener('submit', savePassword);
    $('logs-filter').addEventListener('input', renderLogs);
    $('logs-auto').addEventListener('change', scheduleLogs);
    $('logs-scroll').addEventListener('change', () => { if ($('logs-scroll').checked) $('log-lines').scrollTop = $('log-lines').scrollHeight; });
    $('logs-download').addEventListener('click', downloadLogs);
    $('reboot-form').addEventListener('submit', reboot);
    $('reconnect-button').addEventListener('click', bootstrap);
    ['pointerdown', 'keydown'].forEach(name => document.addEventListener(name, event => { if (event.isTrusted && state.session && state.session.authenticated) state.lastInteraction = Date.now(); }, { passive: true }));
    window.addEventListener('offline', () => { window.clearTimeout(state.statusTimer); window.clearTimeout(state.logsTimer); syncWriteAccess(); updateConnection(); });
    window.addEventListener('online', () => {
      updateConnection(); syncWriteAccess();
      if (state.session && state.session.authenticated && !state.rebooting) {
        if (['overview', 'traffic', 'dhcp-clients', 'dhcp-blacklist'].includes(state.view)) void refreshStatus();
        if (state.view === 'logs') void loadLogs();
        scheduleStatus(); scheduleLogs();
      }
    });
    document.addEventListener('visibilitychange', () => {
      window.clearTimeout(state.statusTimer); window.clearTimeout(state.logsTimer);
      if (document.hidden) { if (state.statusController) state.statusController.abort(); return; }
      scheduleIdle();
      if (state.session && state.session.authenticated && !state.rebooting) {
        if (['overview', 'traffic', 'dhcp-clients', 'dhcp-blacklist'].includes(state.view)) void refreshStatus();
        if (state.view === 'logs' && $('logs-auto').checked) void loadLogs();
        scheduleStatus(); scheduleLogs();
      }
    });
    if (DEMO) {
      document.body.classList.add('demo-active'); $('demo-banner').hidden = false;
      all('[data-demo-text]').forEach(node => { node.textContent = node.dataset.demoText; });
      $('demo-login').addEventListener('click', () => { if (state.writing) return; const store = demoData(); store.session.authenticated = false; store.session.needs_password = false; showAuth(clone(store.session)); });
      $('demo-setup').addEventListener('click', () => { if (state.writing) return; const store = demoData(); store.session.authenticated = false; store.session.needs_password = true; showAuth(clone(store.session)); });
    }
  }

  createCharts();
  bindEvents();
  void bootstrap();
})();
