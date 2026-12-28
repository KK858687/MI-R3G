(() => {
  'use strict';

  const DEMO = new URLSearchParams(window.location.search).get('demo') === '1';
  const API = '/cgi-bin/r3g-api';
  const DHCP_POLL_MS = 5000;
  const LIVE_STATUS_POLL_MS = 3000;
  const MAX_BODY = 16384;
  const MAX_LEASES = 64;
  const MAX_DHCP_SERVERS = 8;
  const MAX_ROUTES = 32;
  const MAX_ARP_ENTRIES = 64;
  const MAX_DNS_RULES = 32;
  const MAX_DNS_OVERRIDES = 32;
  const DNS_LISTS = ['blacklist', 'whitelist'];
  const MAX_DNS_SUBSCRIPTIONS = 4;
  const DNS_LIST_FIELDS = [
    ['blacklist_domains', 'dns-blacklist-domains', '黑名单域名', 64],
    ['whitelist_domains', 'dns-whitelist-domains', '白名单域名', 64]
  ];
  const MAX_DDNS_SERVICES = 8;
  const DDNS_PROVIDERS = [
    ['cloudflare', 'Cloudflare'], ['3322', '3322'], ['oray', '花生壳'],
    ['dnspod', 'DNSPod'], ['aliyun', '阿里云'], ['custom', '自定义']
  ];
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const CONFIG_VIEWS = ['network', 'dns', 'ddns', 'nat', 'vlan', 'ipv6', 'static-routes', 'wifi', 'dhcp', 'dhcp-static', 'dhcp-blacklist', 'dhcp-clients', 'firewall', 'system', 'arp'];
  const PAGES = {
    overview: ['运行概览', '查看设备运行时间、内存、WAN 接口状态和 DHCP 租约。'],
    traffic: ['实时流量', '查看已观测到的终端、接口收发统计和 WAN 近 5 分钟流量曲线。'],
    network: ['上网设置', '设置上网方式、WAN 参数和 LAN 1 管理地址。'],
    dns: ['DNS 加速', '设置上游 DNS、本地解析和域名黑白名单。'],
    ddns: ['动态 DNS', '让域名记录随外网接口的 IP 地址变化，最多可配置 8 条。'],
    nat: ['NAT设置', '配置 IPv4 端口映射和 DMZ。'],
    vlan: ['端口VLAN', '管理 LAN 与 WAN 物理端口的二层配置。'],
    ipv6: ['IPv6设置', '分别配置 WAN 获取方式与 LAN IPv6 通告。'],
    routes: ['路由表', '只读查看设备当前返回的 IPv4 与 IPv6 路由状态。'],
    'static-routes': ['静态路由', '为指定的 IPv4 或 IPv6 网段设置转发路径。保存后可在路由表查看实际路由。'],
    wifi: ['无线设置', '设置无线名称、密码和接入控制，可分别管理两个频段或使用双频合一。'],
    dhcp: ['DHCP服务器', '管理 DHCP 服务实例、地址池与服务状态。'],
    'dhcp-static': ['DHCP静态分配', '为常用设备保留地址，保留当前 DHCP 服务与黑名单设置。'],
    'dhcp-blacklist': ['DHCP黑名单', '按客户端 MAC 地址管理 IPv4 DHCP 与 IPv6 DHCPv6 黑名单。'],
    'dhcp-clients': ['DHCP客户端', '查看租约与静态分配记录；加入立即提交，移除在确认后立即提交。'],
    firewall: ['防火墙与加速', '查看 WAN 默认策略，设置软件和硬件转发加速。'],
    system: ['系统设置', '设置主机名、时区和 NTP 对时，或更改本机管理员密码。'],
    wol: ['网络唤醒', '仅向设备返回的已知 MAC 地址发送一次 Wake-on-LAN 请求。'],
    arp: ['ARP绑定', '管理局域网 IPv4 与 MAC 的一对一绑定策略；不等同于 ARP 防欺骗。'],
    logs: ['系统日志', '查看近期系统日志，可按接口名、服务名或报错关键词排查问题。'],
    reboot: ['重启设备', '重启会暂时中断网络连接，请在方便中断时操作。']
  };
  const $ = id => document.getElementById(id);
  const all = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const formId = key => (key === 'static-routes' ? 'routes' : key) + '-form';
  const configForm = key => document.querySelector('[id="' + formId(key) + '"]');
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
    status: null, statusEpoch: 0, statusError: '', statusPromise: null, statusController: null, statusTimer: null,
    viewController: null, viewLoading: false, logs: [], logsTimer: null, logsBusy: false,
    legacyPending: false,
    wifiRows: [], wifiCombinedRows: [], wifiCombinedAdd: null, wifiCombinedEnable: null, wifiCombinedActive: false, wifiTab: '', wifiCounter: 0, leaseRows: [], dhcpServerRows: [], dhcpInterfaces: [], blacklistRows: { ipv4: [], ipv6: [] },
    ddnsRows: [], ddnsProviders: [], ddnsDraft: [], ddnsEditor: null,
    natRows: [], natSubview: 'rules', dnsSubscriptions: {}, dnsDirty: new Set(),
    ntpAvailable: false, ntpSyncing: false, ntpPreset: 'manual',
    arpAvailable: false, arpRows: [], arpInterfaces: [], arpVlanInterfaces: [], arpMode: 'normal',
    arpEditing: null, arpCounter: 0, arpRequireInterface: false,
    wolData: null, wolAvailable: false, wolReady: false, wolSelectedMac: '',
    wolLoading: false, wolSending: false, wolController: null,
    dhcpClientRows: [], dhcpClientNames: new Map(),
    vlanRows: [], vlanTab: 'wan', ipv6Tab: 'wan', dnsRows: [], dnsOverrides: [], routeRows: [], routeInterfaces: [], routeCounter: 0, routeTab: 'ipv4', routeEditorBody: null, dhcpBlacklistTab: 'ipv4',
    inlineEditors: {},
    dhcpServerCounter: 0, dhcpActiveServer: null, chartNodes: [], demoSeeded: false,
    trafficTab: 'ipv4',
    traffic: {
      previous: new Map(), rates: new Map(), samples: [], device: '', note: '', tab: 'ipv4',
      deviceRows: [], deviceSourceAvailable: false, deviceSourceName: '',
      ipv6Rows: [], ipv6SourceAvailable: false, ipv6SourceName: '', ipv6UnavailableReason: ''
    },
    lastInteraction: Date.now(), idleTimer: null, controllers: new Set(), readControllers: new Set()
  };

  class ApiError extends Error {
    constructor(code, message, status = 0) { super(message); this.name = 'ApiError'; this.code = code; this.status = status; }
  }
  class ValidationError extends Error { constructor(message) { super(message); this.name = 'ValidationError'; } }

  async function api(action, options = {}) {
    const method = options.method || 'GET';
    const dnsTimeout = method === 'POST' && (action === 'dns' ? 90000 : action === 'dns.refresh' ? 130000 : 0);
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
    const lifetime = new AbortController();
    const abortLifetime = () => lifetime.abort();
    if (options.signal) {
      if (options.signal.aborted) lifetime.abort();
      else options.signal.addEventListener('abort', abortLifetime, { once: true });
    }
    if (!options.keepOnSessionReset) state.controllers.add(lifetime);
    if (method === 'GET' && state.readControllers) state.readControllers.add(lifetime);
    let attempt = 0;
    const retryableStatus = new Set([502, 503, 504]);
    const waitBeforeReadRetry = delay => new Promise((resolve, reject) => {
      if (lifetime.signal.aborted) {
        reject(new ApiError('ABORTED', '请求已取消。'));
        return;
      }
      const finish = () => {
        lifetime.signal.removeEventListener('abort', cancel);
        resolve();
      };
      const timer = window.setTimeout(finish, delay);
      const cancel = () => {
        window.clearTimeout(timer);
        lifetime.signal.removeEventListener('abort', cancel);
        reject(new ApiError('ABORTED', '请求已取消。'));
      };
      lifetime.signal.addEventListener('abort', cancel, { once: true });
    });
    try {
      while (true) {
        const controller = new AbortController();
        let timedOut = false;
        const abortRequest = () => controller.abort();
        if (lifetime.signal.aborted) controller.abort();
        else lifetime.signal.addEventListener('abort', abortRequest, { once: true });
        const timeout = window.setTimeout(() => { timedOut = true; controller.abort(); }, dnsTimeout || options.timeout || 12000);
        let retry = false;
        try {
          const response = await fetch(API + '?action=' + encodeURIComponent(action), {
            method, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
            headers, body, signal: controller.signal
          });
          if (method === 'GET' && retryableStatus.has(response.status)) {
            retry = true;
          } else {
            const raw = await response.text();
            if (raw.length > 2097152)
              throw new ApiError('RESPONSE_TOO_LARGE', '设备响应过大，已停止处理。', response.status);
            let result;
            try { result = JSON.parse(raw); }
            catch (_) {
              throw new ApiError('INVALID_RESPONSE',
                '设备未返回有效 JSON。请检查 API 路径、HTTPS 会话与服务状态。', response.status);
            }
            if (!result || typeof result !== 'object' || typeof result.ok !== 'boolean')
              throw new ApiError('INVALID_RESPONSE', '设备响应格式不符合接口约定。', response.status);
            if (!response.ok || !result.ok) {
              const error = result.error || {};
              throw new ApiError(str(error.code) || 'HTTP_' + response.status,
                str(error.message).slice(0, 500) || '设备拒绝了请求。', response.status);
            }
            return result.data;
          }
        } catch (error) {
          if (lifetime.signal.aborted)
            throw new ApiError('ABORTED', '请求已取消。');
          if (error.name === 'AbortError' && timedOut && method === 'GET') retry = true;
          else if (error instanceof ApiError) {
            if (method === 'GET' && retryableStatus.has(error.status)) retry = true;
            else {
              if (['APPLY_PENDING', 'APPLY_RECOVERING'].includes(str(error.code).toUpperCase())) {
                state.legacyPending = true;
                updateConnection();
              }
              throw error;
            }
          } else if (method === 'GET') retry = true;
          else if (error.name === 'AbortError')
            throw new ApiError(timedOut ? 'TIMEOUT' : 'ABORTED',
              timedOut ? '设备响应超时，请检查连接后重试。' : '请求已取消。');
          else throw new ApiError('NETWORK_ERROR', '无法连接设备，请检查局域网、HTTPS 地址与浏览器证书状态。');
        } finally {
          window.clearTimeout(timeout);
          lifetime.signal.removeEventListener('abort', abortRequest);
        }
        if (retry) {
          attempt++;
          const delay = Math.min(30000, 250 * (2 ** Math.min(attempt - 1, 16)));
          await waitBeforeReadRetry(delay);
        }
      }
    } finally {
      state.controllers.delete(lifetime);
      if (state.readControllers) state.readControllers.delete(lifetime);
      if (options.signal) options.signal.removeEventListener('abort', abortLifetime);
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

  function authMessage(message, info = false) {
    const node = $('auth-message');
    node.className = info ? 'notice notice-info' : 'notice notice-error';
    node.setAttribute('role', info ? 'status' : 'alert');
    node.textContent = message;
    node.hidden = !message;
  }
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
  function formatLocalTime(value) {
    if (number(value) === null) return str(value) || '—';
    const date = new Date(Number(value) * 1000);
    return Number.isFinite(date.getTime()) ? date.toLocaleString('zh-CN', { hour12: false }) : '—';
  }
  function cell(value, className = '') { const td = document.createElement('td'); td.textContent = str(value) || '—'; if (className) td.className = className; return td; }
  const deviceNameSegments = typeof Intl.Segmenter === 'function' ? new Intl.Segmenter('zh-CN', { granularity: 'grapheme' }) : null;
  function displayDeviceName(node, value) {
    const full = str(value) || '—';
    const chars = full.length <= 20 ? null : deviceNameSegments ? Array.from(deviceNameSegments.segment(full), part => part.segment) : Array.from(full);
    const limited = chars && chars.length > 20;
    node.textContent = limited ? chars.slice(0, 19).join('') + '…' : full;
    if (limited) {
      node.title = full;
      node.setAttribute('aria-label', full);
    } else {
      node.removeAttribute('title');
      node.removeAttribute('aria-label');
    }
    return node;
  }
  function deviceNameCell(value, className = '') {
    const td = cell('', className);
    td.replaceChildren(displayDeviceName(element('span', 'table-device-name'), value));
    return td;
  }
  function emptyRow(body, columns, message) { const tr = document.createElement('tr'); const td = cell(message, 'table-empty'); td.colSpan = columns; tr.append(td); body.replaceChildren(tr); }
  function inputValue(id, value) { $(id).value = str(value); }
  function fail(condition, message, element, networkTab) {
    if (condition) return;
    const dnsPanel = element?.closest?.('[data-dns-panel]');
    if (dnsPanel) setDnsTab(dnsPanel.dataset.dnsPanel);
    for (let parent = nodeParent(element); parent; parent = nodeParent(parent)) {
      if (parent.id === 'ipv6-wan-panel') setIPv6Tab('wan');
      if (parent.id === 'ipv6-lan-panel') setIPv6Tab('lan');
    }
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
    if (state.readControllers) state.readControllers.clear();
    if (state.statusController) state.statusController.abort();
    if (state.viewController) state.viewController.abort();
    state.viewLoading = false;
    state.statusPromise = null;
    state.legacyPending = false;
    state.ready.clear();
    state.dirty.clear();
    state.config = {};
    state.dhcpInterfaces = [];
    state.wifiRows = [];
    state.wifiCombinedRows = [];
    state.wifiCombinedAdd = null;
    state.wifiCombinedEnable = null;
    state.wifiCombinedActive = false;
    state.wifiTab = '';
    state.wifiCounter = 0;
    state.dhcpClientRows = [];
    state.dhcpClientNames = new Map();
    state.ddnsRows = [];
    state.ddnsProviders = [];
    state.ddnsDraft = [];
    state.ddnsEditor = null;
    state.natRows = [];
    state.natSubview = 'rules';
    state.ntpAvailable = false;
    state.ntpSyncing = false;
    state.ntpPreset = 'manual';
    clearArpEditor();
    state.inlineEditors = {};
    state.arpAvailable = false;
    state.arpRows = [];
    state.arpInterfaces = [];
    state.arpVlanInterfaces = [];
    state.arpMode = 'normal';
    state.arpEditing = null;
    state.arpCounter = 0;
    state.arpRequireInterface = false;
    state.wolData = null;
    state.wolAvailable = false;
    state.wolReady = false;
    state.wolSelectedMac = '';
    state.wolLoading = false;
    state.wolSending = false;
    if (state.wolController) state.wolController.abort();
    state.wolController = null;
    state.routeInterfaces = [];
    state.ipv6Tab = 'wan';
    state.dnsRows = [];
    state.dnsOverrides = [];
    state.dnsDirty.clear();
    DNS_LISTS.forEach(list => { if (state.dnsSubscriptions[list]) closeDnsSubscriptionEditor(list); });
    state.dnsSubscriptions = {};
    setDnsTab('settings');
    showNavGroup(null);
    state.authBusy = false;
    $('auth-form').removeAttribute('aria-busy');
    CONFIG_VIEWS.forEach(key => {
      const form = configForm(key);
      if (!form) return;
      const submit = form.querySelector('button[type="submit"]');
      if (submit?.dataset.idleText) submit.textContent = submit.dataset.idleText;
    });
    all('[data-clone-mac]').forEach(button => { button.textContent = '克隆当前客户端 MAC'; });
    state.writing = false;
    state.macCloneBusy = false;
    state.rebooting = false;
    state.status = null;
    state.statusError = '';
    state.traffic.previous.clear();
    state.traffic.rates.clear();
    state.traffic.samples = [];
    state.traffic.device = '';
    state.traffic.note = '';
    state.traffic.deviceRows = [];
    state.traffic.deviceSourceAvailable = false;
    state.traffic.deviceSourceName = '';
    state.traffic.ipv6Rows = [];
    state.traffic.ipv6SourceAvailable = false;
    state.traffic.ipv6SourceName = '';
    state.traffic.ipv6UnavailableReason = '';
    state.traffic.tab = 'ipv4';
    state.trafficTab = 'ipv4';
    state.demoSeeded = false;
    state.logs = [];
    state.logsBusy = false;
    if (state.dialogResolve) finishDialog(false);
    clearSecrets();
    $('notice').hidden = true;
    resetReadouts();
  }

  function showAuth(session, message = '', info = false) {
    resetSessionState();
    state.session = session;
    $('app-shell').hidden = true;
    $('auth-screen').hidden = false;
    $('auth-form').hidden = false;
    $('auth-retry').hidden = true;
    const setup = Boolean(session.needs_password);
    $('auth-heading').textContent = modeText(setup ? '首次设置管理员密码' : '管理员登录', setup ? '本地演示 · 首次设密' : '本地演示 · 登录');
    $('auth-description').textContent = modeText(setup ? '此设备尚无管理员密码。请先设置密码，再进入管理界面。' : '本机管理账号为 root，登录只需输入管理密码。', '仅演示本页交互，不会设置或验证设备密码。请勿输入真实密码。');
    $('auth-password-label').textContent = setup ? '新管理员密码' : '管理员密码';
    $('auth-confirm-row').hidden = !setup;
    $('auth-confirm').required = setup;
    $('auth-confirm').disabled = !setup;
    $('auth-password').minLength = 1;
    $('auth-password').maxLength = 128;
    $('auth-password').autocomplete = setup ? 'new-password' : 'current-password';
    $('auth-confirm').minLength = 1;
    $('auth-confirm').maxLength = 128;
    $('auth-password-help').textContent = modeText(setup ? 'UTF-8 编码 12–128 字节，不能含冒号或控制字符。密码不会回填或写入浏览器存储。' : '请在可信局域网使用 HTTPS，确认管理地址和设备证书。闲置会话会自动退出。', setup ? '演示输入仍需为 UTF-8 编码 12–128 字节，不含冒号或控制字符；不会保存密码。' : '填写任意非空演示密码即可，不验证设备密码，也不保存输入。');
    $('auth-submit').textContent = modeText(setup ? '设置密码并登录' : '登录', setup ? '演示设密并登录' : '登录本地演示');
    $('auth-submit').disabled = !secureTransport();
    authMessage(message || (!secureTransport() ? '真实设备仅允许 HTTPS 登录。请使用 HTTPS 管理地址并核验浏览器证书；开发预览请显式使用 ?demo=1。' : ''), info);
    document.title = (setup ? '首次设密' : '管理员登录') + ' · VenCI（闻西）';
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
    $('footer-mode').textContent = DEMO ? '演示数据（非设备） · 本页内存' : '实时设备数据 · 流量 3 秒采样';
    text('header-hostname', '正在读取');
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
    text('header-state', offline ? '浏览器离线' : state.rebooting ? DEMO ? '模拟重启' : '等待重新连接' : stale ? '读取失败' : DEMO ? '演示模式' : state.status ? '管理连接正常' : '正在读取');
    const banner = $('connection-banner');
    let message = '';
    if (!secureTransport()) message = '当前并非 HTTPS 连接。真实设备的登录与所有写入均已禁用，请核验设备证书后使用 HTTPS 管理地址。';
    else if (offline) message = '浏览器已离线，数据刷新已暂停。现有数据可能过时；网络恢复后会重新读取，不会自动重发保存操作。';
    else if (stale) message = '设备状态读取失败：' + state.statusError + (state.status ? ' 当前显示上次成功读取的数据。' : ' 尚无有效设备数据。');
    else if (state.legacyPending) message = '检测到旧版未结束的配置事务，写入已禁用。请通过原管理界面或可信本地维护通道完成恢复后重新登录。当前页面不会自动确认或重发写入。';
    banner.textContent = message;
    banner.hidden = !message;
  }

  function canPoll() { return state.session && state.session.authenticated && online() && !document.hidden && !state.rebooting && !state.writing && !state.dialogOpen; }
  function scheduleStatus() {
    window.clearTimeout(state.statusTimer);
    state.statusTimer = null;
    if (!canPoll() || !['overview', 'traffic', 'dhcp-clients', 'dhcp-blacklist'].includes(state.view)) return;
    const delay = ['overview', 'traffic'].includes(state.view) ? LIVE_STATUS_POLL_MS : DHCP_POLL_MS;
    state.statusTimer = window.setTimeout(async () => {
      if (canPoll()) await refreshStatus();
      scheduleStatus();
    }, delay);
  }

  function keepLiveScroll(render) {
    if (state.view !== 'overview' && state.view !== 'traffic') return render();
    const view = $('view-' + state.view);
    const positions = [document.scrollingElement, ...all('.table-scroll,.traffic-tabs', view)]
      .filter(Boolean)
      .map(node => ({ node, left: node.scrollLeft, top: node.scrollTop }));
    // Capture after the request, so scrolling while waiting for data is respected.
    // Restore before the browser paints the updated rows.
    try { return render(); }
    finally {
      positions.forEach(({ node, left, top }) => {
        if (node.scrollLeft !== left) node.scrollLeft = left;
        if (node.scrollTop !== top) node.scrollTop = top;
      });
    }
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
        state.statusError = '';
        keepLiveScroll(() => {
          renderStatus(data);
          updateConnection();
        });
      } catch (error) {
        if (epoch !== state.epoch || statusEpoch !== state.statusEpoch || error.code === 'ABORTED') return;
        if (authError(error)) handleError(error);
        else {
          state.statusError = describeError(error);
          if (state.view === 'dhcp-blacklist') updateDhcpClientNameMap(null);
          keepLiveScroll(() => {
            state.traffic.rates.clear(); renderRates(); drawCharts(); renderDeviceTraffic(null); renderIPv6Traffic(null); updateConnection();
          });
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
    text('sidebar-firmware', data.firmware);
    ['hostname', 'model', 'board', 'firmware', 'kernel'].forEach(key => text('status-' + key, data[key]));
    text('status-localtime', formatLocalTime(data.localtime));
    $('status-localtime').title = '设备时间按当前浏览器的时区显示';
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
    text('metric-connections-detail', number(conn.max) === null ? '设备未提供上限' : '系统表上限 ' + Number(conn.max).toLocaleString('zh-CN') + ' 条');
    text('metric-wan', wan.up ? listAddresses(wan.ipv4)[0] || '接口已就绪' : '未连接');
    text('metric-wan-detail', (str(wan.proto).toUpperCase() || '未知协议') + ' · ' + (wan.up ? '接口已就绪 · 未检测互联网可达性' : '请检查上联'));
    const tag = $('status-wan-state');
    tag.textContent = wan.up ? '接口已就绪' : '未连接';
    tag.className = 'status-tag ' + (wan.up ? 'is-up' : 'is-down');
    text('status-wan-proto', [str(wan.proto).toUpperCase(), wan.device].filter(Boolean).join(' / '));
    text('status-wan-ipv4', addresses(wan.ipv4));
    text('status-wan-ipv6', addresses(wan.ipv6));
    text('status-wan-uptime', formatDuration(wan.uptime));
    text('status-lan', [addresses(lan.ipv4), lan.device].filter(Boolean).join(' / '));
    text('status-client-count', clients.length + ' 条租约（含可能已离线的设备）');
    text('clients-count', clients.length > 256 ? '前 256 / ' + clients.length : clients.length);
    const body = $('clients-body');
    body.replaceChildren();
    clients.slice(0, 256).forEach(client => {
      const tr = document.createElement('tr');
      tr.append(deviceNameCell(client.name || '未命名设备'), cell(client.ip, 'mono'), cell(client.mac, 'mono'), cell(expiry(client.expires)));
      body.append(tr);
    });
    if (!clients.length) emptyRow(body, 4, '设备当前没有客户端租约');
    if (state.view === 'dhcp-clients' && state.ready.has('dhcp-clients')) renderDhcpClients(data);
    sampleTraffic(data);
    renderDeviceTraffic(data.device_traffic, data);
    renderIPv6Traffic(data.device_traffic_ipv6, data);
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
    state.traffic.samples = state.traffic.samples.filter(sample => sample.t >= now - 300000).slice(-101);
    state.traffic.note = !device || !interfaces.some(item => item.name === device) ? '缺少 WAN 接口计数，暂无法计算速率。' : current ? '曲线只显示有效采样，空白不表示零流量。' : '正在等待连续采样，暂停期间的曲线会留空。';
    if (DEMO) state.traffic.note = '演示曲线（非设备历史） · 每 3 秒更新。';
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

  function optionalId(id) {
    return document.querySelector('[id="' + id + '"]');
  }
  function nodeParent(node) {
    return node && (node.parentElement || node.parentNode || node.parent);
  }
  function trafficTabName(value) {
    value = str(value).toLowerCase();
    if (['device', 'devices', 'online', 'online-devices', 'ipv4'].includes(value)) return 'ipv4';
    if (value === 'ipv6') return 'ipv6';
    if (['interface', 'interfaces', 'ifaces'].includes(value)) return 'interfaces';
    return value;
  }
  function trafficPanel(name) {
    const names = name === 'ipv4' ? ['ipv4', 'devices', 'device', 'online']
      : name === 'ipv6' ? ['ipv6'] : ['interfaces', 'interface'];
    for (const value of names) {
      const panel = document.querySelector('[data-traffic-panel="' + value + '"]');
      if (panel) return panel;
    }
    const ids = name === 'ipv4' ? ['traffic-devices-panel', 'traffic-ipv4-panel', 'traffic-device-panel', 'device-traffic-panel']
      : name === 'ipv6' ? ['traffic-ipv6-panel']
        : ['traffic-interfaces-panel', 'traffic-interface-panel', 'interface-traffic-panel'];
    return ids.map(optionalId).find(Boolean) || null;
  }
  function trafficBody(family = 'ipv4') {
    if (family === 'ipv6') {
      return ['traffic-ipv6-body', 'device-traffic-ipv6-body', 'traffic-ipv6-tbody']
        .map(optionalId).find(Boolean) ||
        document.querySelector('[data-traffic-tbody="ipv6"]') ||
        document.querySelector('[data-device-traffic-body="ipv6"]') ||
        document.querySelector('[data-traffic-body="ipv6"]');
    }
    return ['traffic-ipv4-body', 'device-traffic-body', 'traffic-devices-body', 'traffic-device-body']
      .map(optionalId).find(Boolean) ||
      document.querySelector('[data-traffic-tbody="ipv4"]') ||
      document.querySelector('[data-device-traffic-body="ipv4"]') ||
      document.querySelector('[data-device-traffic-body]') ||
      document.querySelector('[data-traffic-body="devices"]');
  }
  function trafficTabContainer() {
    return document.querySelector('[data-traffic-tabs]') || optionalId('traffic-tabs');
  }
  function makeTrafficTab(name, label) {
    const button = element('button', 'tab', label);
    button.type = 'button';
    button.id = 'traffic-tab-' + name;
    button.setAttribute('role', 'tab');
    button.setAttribute('data-traffic-tab', name);
    return button;
  }
  function trafficHeader(table, family = 'ipv4') {
    const labels = [
      '设备名称',
      family === 'ipv6' ? 'IPv6 地址' : 'IPv4 地址',
      'MAC 地址', '上行速率', '下行速率', 'TCP/UDP 连接数', '今日流量', '在线时长'
    ];
    let header = table && table.querySelector('thead tr');
    if (!header) {
      const thead = element('thead');
      header = element('tr');
      thead.append(header);
      if (table) table.insertBefore(thead, table.children[0] || null);
    }
    if (header) {
      header.replaceChildren();
      labels.forEach(label => {
        const th = element('th', '', label);
        th.scope = 'col';
        header.append(th);
      });
    }
  }
  let trafficViewParts = null;
  function initTrafficView() {
    // Keep the tab panels mounted while live data updates their rows.
    if (trafficViewParts) return trafficViewParts;
    const view = optionalId('view-traffic');
    if (!view) return null;
    let tabs = trafficTabContainer();
    if (!tabs) {
      tabs = element('div', 'tabs');
      tabs.id = 'traffic-tabs';
      tabs.setAttribute('data-traffic-tabs', '');
      tabs.setAttribute('role', 'tablist');
      tabs.setAttribute('aria-label', '实时流量类别');
      const first = Array.from(view.children).find(node => node.tagName !== '#text') || null;
      view.insertBefore(tabs, first);
    } else {
      tabs.setAttribute('role', 'tablist');
      tabs.setAttribute('aria-label', '实时流量类别');
    }
    const tabFor = name => all('[data-traffic-tab]', tabs)
      .find(button => trafficTabName(button.dataset.trafficTab) === name);
    let deviceTab = tabFor('ipv4');
    if (!deviceTab) {
      deviceTab = makeTrafficTab('ipv4', 'IPV4流量');
    }
    deviceTab.setAttribute('data-traffic-tab', 'ipv4');
    deviceTab.textContent = 'IPV4流量';
    if (!deviceTab.id) deviceTab.id = 'traffic-tab-ipv4';
    let ipv6Tab = tabFor('ipv6');
    if (!ipv6Tab) ipv6Tab = makeTrafficTab('ipv6', 'IPV6流量');
    ipv6Tab.textContent = 'IPV6流量';
    let interfaceTab = tabFor('interfaces');
     if (!interfaceTab) {
       interfaceTab = makeTrafficTab('interfaces', '接口流量 / 曲线');
    }
    deviceTab.setAttribute('data-traffic-tab', 'ipv4');
    ipv6Tab.setAttribute('data-traffic-tab', 'ipv6');
    interfaceTab.setAttribute('data-traffic-tab', 'interfaces');
     interfaceTab.textContent = '接口流量 / 曲线';
    tabs.append(deviceTab, ipv6Tab, interfaceTab);

    let devicePanel = trafficPanel('ipv4');
    let ipv6Panel = trafficPanel('ipv6');
    let interfacePanel = trafficPanel('interfaces');
    if (!devicePanel) {
      devicePanel = element('article', 'panel');
      devicePanel.id = 'traffic-devices-panel';
      devicePanel.setAttribute('data-traffic-panel', 'ipv4');
    }
    devicePanel.setAttribute('data-traffic-panel', 'ipv4');
    if (!ipv6Panel) {
      ipv6Panel = element('section', 'traffic-tabpanel');
      ipv6Panel.id = 'traffic-ipv6-panel';
      ipv6Panel.setAttribute('data-traffic-panel', 'ipv6');
    }
    if (!interfacePanel) {
      interfacePanel = element('section');
      interfacePanel.id = 'traffic-interfaces-panel';
      interfacePanel.setAttribute('data-traffic-panel', 'interfaces');
    }
    ipv6Panel.setAttribute('data-traffic-panel', 'ipv6');
    interfacePanel.setAttribute('data-traffic-panel', 'interfaces');

    const existingInterfaceContent = Array.from(view.children).filter(node => {
      if (node.tagName === '#text' || node === tabs || node === devicePanel || node === ipv6Panel || node === interfacePanel) return false;
      return node.classList.contains('traffic-panel') ||
        Boolean(node.querySelector('[data-traffic-chart]')) ||
        Boolean(node.querySelector('[id="interfaces-body"]'));
    });
    existingInterfaceContent.forEach(node => interfacePanel.append(node));
    view.append(devicePanel, ipv6Panel, interfacePanel);

    const ensureDeviceTable = (panel, family) => {
      let body = trafficBody(family);
      let table = body ? tableForBody(body) : null;
      if (!table) {
        const scroll = element('div', 'table-scroll');
        scroll.tabIndex = 0;
        scroll.setAttribute('role', 'region');
        scroll.setAttribute('aria-label', (family === 'ipv6' ? 'IPv6' : 'IPv4') + ' 流量表格滚动区域');
        table = element('table', 'data-table device-traffic-table');
        const thead = element('thead');
        thead.append(element('tr'));
        body = element('tbody');
        table.append(thead, body);
        scroll.append(table);
        panel.append(scroll);
      } else if (!body) {
        body = element('tbody');
        table.append(body);
      }
      if (!table.classList.contains('device-traffic-table')) table.classList.add('device-traffic-table');
      table.setAttribute('data-device-traffic-table', family);
      body.id = family === 'ipv6' ? (body.id || 'traffic-ipv6-body') : (body.id || 'device-traffic-body');
      body.setAttribute('data-device-traffic-body', family);
      trafficHeader(table, family);
      let note = panel.querySelector('[data-device-traffic-note="' + family + '"]') ||
        optionalId('traffic-' + family + '-notice') ||
        (family === 'ipv4' ? panel.querySelector('[data-device-traffic-note]') : null);
      if (!note) {
        note = element('div', 'panel-foot');
        note.textContent = '仅显示设备返回 online=true 的当前在线设备；尚未读取。';
        panel.append(note);
      }
      note.setAttribute('data-device-traffic-note', family);
      return { body, note };
    };
    const ipv4Table = ensureDeviceTable(devicePanel, 'ipv4');
    const ipv6Table = ensureDeviceTable(ipv6Panel, 'ipv6');
    devicePanel.setAttribute('role', 'tabpanel');
    ipv6Panel.setAttribute('role', 'tabpanel');
    interfacePanel.setAttribute('role', 'tabpanel');
    deviceTab.setAttribute('aria-controls', devicePanel.id);
    ipv6Tab.setAttribute('aria-controls', ipv6Panel.id);
    interfaceTab.setAttribute('aria-controls', interfacePanel.id);
    devicePanel.setAttribute('aria-labelledby', deviceTab.id);
    ipv6Panel.setAttribute('aria-labelledby', ipv6Tab.id);
    interfacePanel.setAttribute('aria-labelledby', interfaceTab.id);
    trafficViewParts = { view, tabs, deviceTab, ipv6Tab, interfaceTab, devicePanel, ipv6Panel, interfacePanel,
      ipv4Body: ipv4Table.body, ipv4Note: ipv4Table.note, ipv6Body: ipv6Table.body, ipv6Note: ipv6Table.note };
    return trafficViewParts;
  }
  function trafficSource(data) {
    if (!data || typeof data !== 'object') return null;
    const status = data.device_traffic_status && typeof data.device_traffic_status === 'object'
      ? data.device_traffic_status : null;
    const statusName = status && str(status.status).toLowerCase();
    const statusAvailable = Boolean(status) && ['available', 'empty'].includes(statusName);
    const unavailableReason = status && str(status.reason);
    const candidates = [];
    const add = (value, name) => {
      if (Array.isArray(value)) candidates.push({
        rows: statusName === 'available' ? value : [],
        name, available: Boolean(status) ? statusAvailable : DEMO,
        status: statusName || (DEMO ? 'available' : 'unavailable'),
        reason: unavailableReason
      });
      else if (value && typeof value === 'object') {
        ['devices', 'online_devices', 'rows', 'items', 'online'].forEach(key => {
          if (Array.isArray(value[key])) candidates.push({
            rows: statusName === 'available' ? value[key] : [],
            name: name + '.' + key,
            available: Boolean(status) ? statusAvailable : DEMO,
            status: statusName || (DEMO ? 'available' : 'unavailable'),
            reason: unavailableReason
          });
        });
      }
    };
    add(data.device_traffic, 'device_traffic');
    add(data.deviceTraffic, 'deviceTraffic');
    add(data.traffic_devices, 'traffic_devices');
    add(data.online_devices, 'online_devices');
    if (data.traffic && typeof data.traffic === 'object') add(data.traffic, 'traffic');
    add(data.devices, 'devices');
    // The normal clients[] response is DHCP lease data and is deliberately not
    // a traffic source. It is accepted only when the backend explicitly adds
    // the online boolean to those rows.
    if (Array.isArray(data.clients) && data.clients.some(row => row && Object.hasOwn(row, 'online'))) {
      add(data.clients, 'clients');
    }
    if (candidates.length) return candidates[0];
    return {
      rows: [],
      available: Boolean(status) && statusAvailable,
      reason: unavailableReason || (status
        ? '设备未提供可用的 IPv4 流量观测。'
        : '后端未提供 IPv4 流量来源状态；不显示 DHCP 租约或接口推测设备。'),
      status: statusName || 'unavailable',
      parseErrors: status && number(status.parse_errors) || 0
    };
  }
  function trafficIPv6Source(data) {
    if (!data || typeof data !== 'object') return null;
    const status = data.device_traffic_ipv6_status && typeof data.device_traffic_ipv6_status === 'object'
      ? data.device_traffic_ipv6_status : null;
    const identityStatus = status && str(status.identity_status) || 'unavailable';
    const conntrackStatus = status && str(status.conntrack_status) || 'unavailable';
    const available = identityStatus === 'available' && conntrackStatus === 'available';
    const reason = !status ? '后端未提供 IPv6 身份 / conntrack 来源状态；不显示任何远端端点。'
      : identityStatus !== 'available' ? 'IPv6 租约身份来源：' + identityStatus + ' · ' + str(status.identity_reason)
        : conntrackStatus !== 'available' ? 'IPv6 conntrack 来源：' + conntrackStatus + ' · ' + str(status.conntrack_reason)
          : '';
    return {
      rows: available && Array.isArray(data.device_traffic_ipv6) ? data.device_traffic_ipv6 : [],
      available,
      reason,
      name: 'device_traffic_ipv6'
    };
  }
  function trafficField(row, keys) {
    for (const key of keys) {
      const parts = key.split('.');
      let value = row;
      let present = true;
      for (const part of parts) {
        if (!value || typeof value !== 'object' || !Object.hasOwn(value, part)) {
          present = false;
          break;
        }
        value = value[part];
      }
      if (present) return { present: true, value, key };
    }
    return { present: false, value: null, key: '' };
  }
  function trafficNumber(value) {
    if (typeof value === 'number') return Number.isFinite(value) ? value : null;
    if (typeof value === 'string' && value.trim()) {
      const parsed = Number(value);
      return Number.isFinite(parsed) ? parsed : null;
    }
    return null;
  }
  function trafficScalar(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
    for (const key of ['value', 'amount', 'kbps', 'bytes_per_second', 'bits_per_second', 'bps']) {
      if (Object.hasOwn(value, key)) return value[key];
    }
    return null;
  }
  function trafficRateLabel(row, direction) {
    const fields = direction === 'up'
      ? [
        ['speed.upload_kbps', 1], ['speed.up_kbps', 1], ['upload_speed_kbps', 1], ['up_speed_kbps', 1],
        ['upload_speed_kb', 1], ['up_speed_kb', 1], ['upload_kb', 1], ['up_kb', 1], ['tx_kb', 1],
        ['upload_kbps', 1], ['up_kbps', 1], ['tx_kbps', 1],
        ['speed.upload_bps', 1 / 8192], ['speed.up_bps', 1 / 8192], ['upload_speed_bps', 1 / 8192 /* bits/s -> KB/s */], ['upload_bps', 1 / 8192], ['up_bps', 1 / 8192], ['tx_bps', 1 / 8192],
        ['speed.upload_bytes_per_second', 1 / 1024], ['upload_speed_bytes_per_second', 1 / 1024],
        ['upload_bytes_per_second', 1 / 1024], ['up_bytes_per_second', 1 / 1024], ['tx_bytes_per_second', 1 / 1024],
        ['speed.upload', 1], ['speed.up', 1], ['upload_speed', 1], ['up_speed', 1], ['upload_rate', 1], ['up_rate', 1], ['tx_rate', 1], ['upload', 1], ['up', 1]
      ]
      : [
        ['speed.download_kbps', 1], ['speed.down_kbps', 1], ['download_speed_kbps', 1], ['down_speed_kbps', 1],
        ['download_speed_kb', 1], ['down_speed_kb', 1], ['download_kb', 1], ['down_kb', 1], ['rx_kb', 1],
        ['download_kbps', 1], ['down_kbps', 1], ['rx_kbps', 1],
        ['speed.download_bps', 1 / 8192], ['speed.down_bps', 1 / 8192], ['download_speed_bps', 1 / 8192 /* bits/s -> KB/s */], ['download_bps', 1 / 8192], ['down_bps', 1 / 8192], ['rx_bps', 1 / 8192],
        ['speed.download_bytes_per_second', 1 / 1024], ['download_speed_bytes_per_second', 1 / 1024],
        ['download_bytes_per_second', 1 / 1024], ['down_bytes_per_second', 1 / 1024], ['rx_bytes_per_second', 1 / 1024],
        ['speed.download', 1], ['speed.down', 1], ['download_speed', 1], ['down_speed', 1], ['download_rate', 1], ['down_rate', 1], ['rx_rate', 1], ['download', 1], ['down', 1]
      ];
    for (const [key, factor] of fields) {
      const found = trafficField(row, [key]);
      if (!found.present) continue;
      let multiplier = factor;
      let value = found.value;
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        const unit = str(value.unit || value.units).toLowerCase();
        value = trafficScalar(value);
        if (unit.includes('byte')) multiplier = 1 / 1024;
        else if (unit.includes('bit')) multiplier = 1 / 8192;
        else if (unit.includes('kb')) multiplier = 1;
      }
      if (typeof value === 'string' && /^\s*\d+(?:\.\d+)?\s*KB\/s\s*$/i.test(value)) {
        return value.trim().replace(/kb\/s$/i, 'KB/s');
      }
      const n = trafficNumber(value);
      if (n === null || n < 0) return '—';
      const kb = n * multiplier;
      const digits = kb >= 100 ? 0 : kb >= 10 ? 1 : 2;
      return Number(kb.toFixed(digits)).toLocaleString('zh-CN') + ' KB/s';
    }
    return '—';
  }
  function trafficConnectionValue(row, protocol) {
    const keys = protocol === 'tcp'
      ? ['connections.tcp', 'connection_counts.tcp', 'tcp_connections', 'tcp_count', 'connections_tcp', 'tcp']
      : ['connections.udp', 'connection_counts.udp', 'udp_connections', 'udp_count', 'connections_udp', 'udp'];
    const found = trafficField(row, keys);
    if (!found.present) return '—';
    const value = trafficNumber(found.value);
    return value === null || value < 0 ? '—' : Number(value).toLocaleString('zh-CN');
  }
  function trafficConnectionsLabel(row) {
    const pair = trafficField(row, ['tcp_udp', 'tcpUdp', 'connections_tcp_udp']);
    if (pair.present) {
      if (typeof pair.value === 'string' && pair.value.trim()) return pair.value.trim();
      if (Array.isArray(pair.value) && pair.value.length >= 2) {
        const tcp = trafficNumber(pair.value[0]); const udp = trafficNumber(pair.value[1]);
        return (tcp === null || tcp < 0 ? '—' : Number(tcp).toLocaleString('zh-CN')) + '/' +
          (udp === null || udp < 0 ? '—' : Number(udp).toLocaleString('zh-CN'));
      }
      if (pair.value && typeof pair.value === 'object') {
        const tcp = trafficField(pair.value, ['tcp', 'tcp_connections']);
        const udp = trafficField(pair.value, ['udp', 'udp_connections']);
        if (tcp.present || udp.present) {
          const tcpValue = trafficNumber(tcp.value); const udpValue = trafficNumber(udp.value);
          return (tcpValue === null || tcpValue < 0 ? '—' : Number(tcpValue).toLocaleString('zh-CN')) + '/' +
            (udpValue === null || udpValue < 0 ? '—' : Number(udpValue).toLocaleString('zh-CN'));
        }
      }
    }
    return trafficConnectionValue(row, 'tcp') + '/' + trafficConnectionValue(row, 'udp');
  }
  function trafficDailyLabel(row) {
    const formatDailyBytes = value => formatBytes(value);
    const direct = trafficField(row, ['daily_traffic_bytes', 'daily_bytes', 'day_bytes', 'daily_traffic', 'daily']);
    const toBytes = value => {
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        for (const key of ['bytes', 'total_bytes', 'total', 'value']) {
          if (Object.hasOwn(value, key)) {
            const n = trafficNumber(value[key]);
            if (n !== null && n >= 0) return n;
          }
        }
        const down = trafficNumber(value.download_bytes ?? value.rx_bytes ?? value.download ?? value.down_bytes ?? value.down);
        const up = trafficNumber(value.upload_bytes ?? value.tx_bytes ?? value.upload ?? value.up_bytes ?? value.up);
        if (down !== null && up !== null && down >= 0 && up >= 0) return down + up;
        return null;
      }
      const n = trafficNumber(value);
      return n !== null && n >= 0 ? n : null;
    };
    if (direct.present) {
      const bytes = toBytes(direct.value);
      if (bytes !== null) return formatDailyBytes(bytes);
      return typeof direct.value === 'string' && direct.value.trim() ? direct.value : '—';
    }
    const down = trafficField(row, ['daily_download_bytes', 'daily_rx_bytes', 'day_download_bytes']);
    const up = trafficField(row, ['daily_upload_bytes', 'daily_tx_bytes', 'day_upload_bytes']);
    if (down.present && up.present) {
      const downBytes = toBytes(down.value); const upBytes = toBytes(up.value);
      if (downBytes !== null && upBytes !== null) return formatDailyBytes(downBytes + upBytes);
    }
    return '—';
  }
  function trafficDurationLabel(row) {
    const found = trafficField(row, ['online_duration', 'online_seconds' /* formatDuration( */, 'online_time', 'online_uptime', 'duration', 'uptime']);
    if (!found.present || found.value === null || found.value === '') return '—';
    const n = trafficNumber(found.value);
    if (n !== null) return formatDuration(n);
    return typeof found.value === 'string' ? found.value : '—';
  }
  function trafficAddressLabel(value) {
    if (Array.isArray(value)) return value.map(str).filter(Boolean).join(' · ') || '—';
    return str(value) || '—';
  }
  function trafficDeviceLabel(row) {
    const found = trafficField(row, ['name', 'device_name', 'hostname', 'label', 'device']);
    return found.present && found.value !== null && found.value !== '' ? found.value : '—';
  }
  function renderDeviceTraffic(data, statusData = null) {
    return renderTrafficFamily(data, statusData, 'ipv4');
  }
  function renderTrafficFamily(data, statusData, family) {
    const parts = initTrafficView();
    if (!parts) return;
    const status = statusData || (Array.isArray(data) ? { device_traffic: data } : data);
    if (data && typeof data === 'object' || status && typeof status === 'object') {
      let source;
      if (Array.isArray(data) && statusData && typeof statusData === 'object') {
        source = family === 'ipv6' ? trafficIPv6Source(statusData) : trafficSource(statusData);
      } else if (Array.isArray(data)) {
        source = { rows: data, name: family === 'ipv6' ? 'device_traffic_ipv6' : 'device_traffic',
          available: true };
      } else {
        source = family === 'ipv6' ? trafficIPv6Source(status) : trafficSource(status);
      }
      if (family === 'ipv6') {
        state.traffic.ipv6SourceAvailable = Boolean(source && source.available);
        state.traffic.ipv6SourceName = source ? source.name : '';
        state.traffic.ipv6UnavailableReason = source && source.reason || '';
        state.traffic.ipv6Rows = source
          ? source.rows.filter(row => row && typeof row === 'object' && row.online === true &&
            (DEMO && row.demo === true || typeof row.evidence === 'string' && row.evidence.trim() !== '')).slice(0, 256)
          : [];
      } else {
        state.traffic.deviceSourceAvailable = Boolean(source && source.available);
        state.traffic.deviceSourceName = source ? source.name : '';
        state.traffic.deviceRows = source && source.available
          ? source.rows.filter(row => row && typeof row === 'object' && row.online === true).slice(0, 256)
          : [];
      }
    }
    const rows = family === 'ipv6' ? state.traffic.ipv6Rows : state.traffic.deviceRows;
    const sourceAvailable = family === 'ipv6' ? state.traffic.ipv6SourceAvailable : state.traffic.deviceSourceAvailable;
    const body = family === 'ipv6' ? parts.ipv6Body : parts.ipv4Body;
    const count = optionalId('traffic-' + family + '-count');
    if (count) count.textContent = sourceAvailable ? '当前在线设备:' + rows.length + '个' : '—';
    body.replaceChildren();
    if (!rows.length) {
      const message = state.statusError
        ? '读取失败，设备在线流量表停止更新；没有生成替代数据。'
        : sourceAvailable
          ? '本次未观测到符合条件的在线终端。'
          : family === 'ipv6'
            ? state.traffic.ipv6UnavailableReason || '设备暂未提供可用的本地 IPv6 终端观测数据。'
            : '设备未提供可用的 IPv4 在线流量数据。';
      emptyRow(body, 8, message);
    } else {
      rows.forEach(row => {
        const tr = document.createElement('tr');
        const ip = family === 'ipv6'
          ? trafficField(row, ['ip', 'ipv6', 'ip_address', 'address'])
          : trafficField(row, ['ip', 'ipv4', 'ip_address', 'address']);
        const mac = trafficField(row, ['mac', 'macaddr', 'mac_address']);
        const nameCell = deviceNameCell(trafficDeviceLabel(row));
        const macCell = cell(mac.present ? mac.value : '—', 'mono');
        if (family === 'ipv4' && !DEMO) {
          const nameSource = str(row.name_source);
          if (nameSource === 'dhcp_lease_or_static_config') {
            nameCell.title = '名称来自 DHCP 租约或静态配置提示，未由当前 ARP 邻居确认。';
            nameCell.append(element('small', 'traffic-source-note', '配置提示'));
          }
          const macSource = str(row.mac_source);
          if (macSource === 'dhcp_lease_or_static_config') {
            macCell.title = 'MAC 来自 DHCP 租约或静态配置提示，未由当前 ARP 邻居确认。';
            macCell.append(element('small', 'traffic-source-note', '配置提示'));
          } else if (macSource === 'arp_neighbor') {
            macCell.title = 'MAC 由当前 ARP 邻居观测关联。';
          }
        } else if (DEMO && row.demo === true) {
          nameCell.title = '演示数据（非设备），仅存在于本地演示会话内存。';
          macCell.title = '演示数据（非设备），仅存在于本地演示会话内存。';
        }
        const connections = trafficConnectionsLabel(row); // TCP/UDP
        tr.append(
          nameCell,
          cell(ip.present ? trafficAddressLabel(ip.value) : '—', 'mono'),
          macCell,
          cell(trafficRateLabel(row, 'up'), 'mono'),
          cell(trafficRateLabel(row, 'down'), 'mono'),
          cell(connections, 'mono'),
          cell(trafficDailyLabel(row), 'mono'),
          cell(trafficDurationLabel(row), 'mono')
        );
        body.append(tr);
      });
    }
    const note = family === 'ipv6' ? parts.ipv6Note : parts.ipv4Note;
    let message;
    if (DEMO) {
      message = state.statusError ? '演示数据（非设备）读取失败；没有生成替代数据。'
        : (family === 'ipv6' ? 'IPv6 演示数据（非设备）' : 'IPv4 演示数据（非设备）') + ' · 仅显示 online=true；缺失字段显示“—”。';
    } else if (state.statusError) {
      message = '读取失败，若仍有终端数据，则来自上一次成功读取。';
    } else if (rows.length) {
      message = '仅显示路由器已观测到的在线终端。速率、今日流量或在线时长无可靠数据时显示“—”。';
    } else if (sourceAvailable) {
      message = '本次未观测到符合条件的在线终端；仅有 DHCP 租约的设备不会列入。';
    } else {
      message = family === 'ipv6'
        ? state.traffic.ipv6UnavailableReason || '设备暂无法确认本地 IPv6 终端；只有 DHCPv6 租约或远端连接记录的设备不列入。'
        : '设备暂未提供 IPv4 在线流量数据，无法判断终端状态。';
    }
    note.textContent = message;
  }
  function renderIPv6Traffic(data, statusData = null) {
    return renderTrafficFamily(data, statusData, 'ipv6');
  }

  function renderRates() {
    const rate = state.traffic.rates.get(state.traffic.device);
    all('[data-rate]').forEach(node => { node.textContent = formatRate(rate && rate[node.dataset.rate]); });
    all('[data-chart-note]').forEach(node => { node.textContent = state.statusError ? '读取失败，保留已有曲线；速率暂停更新。' : state.traffic.note || '正在等待两次有效采样。'; });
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
        network: { wan: { proto: 'dhcp', mtu: null, redial_enabled: false, redial_time: '04:30', username: '', password_set: false, ipaddr: '', netmask: '', gateway: '', macaddr: '02:11:22:33:44:50', dns: ['223.5.5.5', '1.1.1.1'], peerdns: true }, lan: { ipaddr: '192.168.8.1', netmask: '255.255.255.0', macaddr: '02:11:22:33:44:51' } },
       vlan: { ports: [
         { id: 'lan1', enabled: true, vid: 1, ipaddr: '192.168.8.1', netmask: '255.255.255.0', macaddr: '02:11:22:33:44:51' },
          { id: 'lan2', enabled: true, vid: 3, ipaddr: '192.168.9.1', netmask: '255.255.255.0', macaddr: '02:11:22:33:44:52' },
         { id: 'wan', enabled: true, vid: 2, ipaddr: '', netmask: '', macaddr: '02:11:22:33:44:53' }
       ] },
         ipv6: { wan: { enabled: true, interface: 'wan6', mode: 'dhcpv6', prefix: 'auto', duid: 'default', ipaddr: '', prefixlen: '', gateway: '', dns: [] }, lan: { enabled: true, mode: 'stateful', type: 'auto', interface: 'lan', prefix: 'auto', ipaddr: '', ra_bind: '', dns: [] } },
          dns: { enabled: false, primary: '223.5.5.5', secondary: '1.1.1.1', block_aaaa: false,
            dualstack: false, intercept: false, mode: 'udp', force_proxy: false, serve_expired: false,
            upstream_port: 6053, cache_size: 1500, rules: [], overrides: [],
            blacklist_urls: [], whitelist_urls: [], blacklist_subscriptions: [], whitelist_subscriptions: [],
            blacklist_domains: [], whitelist_domains: [] },
        routes: {
         ipv4: [{ protocol: 'static', target: '192.168.20.0', mask: '255.255.255.0', distance: '1', metric: '0', gateway: '192.168.8.2', interface: 'lan' }],
         ipv6: [{ protocol: 'ra', target: '2001:db8:1234:5678::', mask: '64', distance: '1', metric: '1024', gateway: 'fe80::a2b3:4cff:fe5d:6e7f', interface: 'wan6' }],
         routes: [{ id: 'demo_route_1', family: 'ipv4', target: '192.168.20.0', mask: '255.255.255.0', gateway: '192.168.8.2', metric: 0, interface: 'lan', enabled: true }]
       },
       wifi: { combined: [], radios: [
          { id: 'radio0', band: '2.4 GHz', channel: '6', htmode: 'HT20', country: 'CN', disabled: false,
            capabilities: { txpower: false, work_mode: false, bandwidth: false },
            interfaces: [{ id: 'default_radio0', ssid: 'R3G-Home', encryption: 'psk2', key_set: true,
              disabled: false, removable: true, macfilter: 'disable', macfilter_schedule_available: false, maclist: [] }] },
          { id: 'radio1', band: '5 GHz', channel: '149', htmode: 'VHT80', country: 'CN', disabled: false,
            capabilities: { txpower: false, work_mode: false, bandwidth: false },
            interfaces: [{ id: 'default_radio1', ssid: 'R3G-Home-5G', encryption: 'sae-mixed', key_set: true,
              disabled: false, removable: true, macfilter: 'disable', macfilter_schedule_available: false, maclist: [] }] }
        ] },
       nat: { rules: [], dmz: { enabled: false, host: '' },
         upnp: { supported: false, installed: false, status: 'unsupported',
           reason: 'UPnP is not installed in this firmware.' } },
       ddns: {
         available: true, reason: '本地演示配置；不代表设备实际安装或 DDNS 更新能力。',
         max_services: 8, interfaces: ['wan', 'wan6'],
         providers: [
           { id: 'cloudflare', label: 'Cloudflare', service: 'cloudflare.com-v4', available: true, ipv6: true, reason: '' },
           { id: '3322', label: '3322', service: '3322.org', available: false, ipv6: false, reason: '安全 HTTPS 服务不可用。' },
           { id: 'oray', label: '花生壳', service: 'oray.com', available: false, ipv6: false, reason: '安全 HTTPS 服务不可用。' },
           { id: 'dnspod', label: 'DNSPod', service: 'dnspod.cn', available: false, ipv6: false, reason: '演示中不可用。' },
           { id: 'aliyun', label: '阿里云', service: '', available: false, ipv6: false, reason: '固定固件没有已核实的 Aliyun updater。' },
           { id: 'custom', label: '自定义', service: '', available: true, ipv6: false, reason: '' }
         ], services: []
       },
       dhcp: {
         start: 100, limit: 100, leasetime: '12h', disabled: false,
          leases: [{ id: 'demo_lease_1', name: 'Home-NAS', mac: '24:5E:BE:82:41:A0', ip: '192.168.8.10', netmask: '', disabled: false, dns: [] }],
         servers: [{ id: 'lan_server', name: 'DHCP_1', interface: 'lan', ipaddr: '192.168.8.1', netmask: '255.255.255.0', gateway: '192.168.8.1', dns: ['192.168.8.1'], start: 100, limit: 100, leasetime: '12h', disabled: false }],
         blacklist: { ipv4: [], ipv6: [] }
       },
      firewall: { enabled: true, flow_offloading: true, flow_offloading_hw: false, wan_input: 'DROP', wan_forward: 'REJECT' },
       system: { hostname: 'R3G-Livingroom', timezone: 'CST-8', zonename: 'Asia/Shanghai', description: '客厅主路由' },
       ntp: { available: true, reason: '', enabled: true, use_dhcp: true, enable_server: false, interface: '',
         servers: ['ntp.aliyun.com'], dhcp_interface: [],
         capability: { available: true, reason: '', implementation: 'busybox-ntpd', max_servers: 4, server_mode_lan_only: true } },
       arp: { available: true, reason: '', interfaces: ['lan'], entries: [
         { id: 'demo_arp_1', name: 'Home-NAS', interface: 'lan', ip: '192.168.8.10', mac: '24:5E:BE:82:41:A0', mode: 'normal', enabled: true }
       ] },
       wol: { available: true, devices: [
         { id: 'demo-wol-1', name: 'Home-NAS', ip: '192.168.8.10', mac: '24:5E:BE:82:41:A0', interface: 'lan', online: null }
       ] },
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
          // Explicitly demo-only. Real status responses are never populated
          // from DHCP leases by the traffic renderer.
           device_traffic: [
             { demo: true, online: true, name_source: 'demo_only', mac_source: 'demo_only', name: 'Studio-MacBook', ip: '192.168.8.102', mac: 'A8:5E:45:3C:21:06',
               upload_speed_kbps: 128.5, download_speed_kbps: 820.2, tcp_connections: 30, udp_connections: 65,
               daily_traffic_bytes: 734003200, online_duration: 38620 }
           ],
           device_traffic_status: {
             source: 'demo', status: 'available', reason: '演示数据（非设备）',
             parse_errors: 0, client_identity_status: 'demo'
           },
           // Clearly marked, in-memory-only samples for IPv6 layout inspection.
           device_traffic_ipv6_status: {
             identity_source: 'demo', identity_status: 'available',
             identity_reason: '演示数据（非设备）', conntrack_source: 'demo',
             conntrack_status: 'available', conntrack_reason: '演示数据（非设备）',
             lease_address_count: 3
           },
           device_traffic_ipv6: [
             { demo: true, online: true, evidence: '演示数据（非设备）',
               name: 'IPv6演示设备-长地址', ip: '2001:0db8:0008:0001:0211:22ff:fe33:4455', mac: '02:00:00:00:00:61',
               upload_speed_kbps: 12.4, download_speed_kbps: 356.8, upload_bytes: 12976128, download_bytes: 373293056,
               tcp_connections: 18, udp_connections: 7, daily_traffic_bytes: 402653184, online_seconds: 12850 },
             { demo: true, online: true, evidence: '演示数据（非设备）',
               name: 'IPv6演示设备-ULA', ip: 'fd00:0000:0000:0000:0000:0000:0000:0108', mac: '02:00:00:00:00:62',
               upload_speed_kbps: 4.6, download_speed_kbps: 89.2, upload_bytes: 4823449, download_bytes: 93532979,
               tcp_connections: 9, udp_connections: 11, daily_traffic_bytes: 100663296, online_seconds: 8440 },
             { demo: true, online: true, evidence: '演示数据（非设备）',
               name: 'IPv6演示设备-测试', ip: '2001:0db8:1234:0008:0000:0000:0000:0113', mac: '02:00:00:00:00:63',
               upload_speed_kbps: 0.8, download_speed_kbps: 22.7, upload_bytes: 838861, download_bytes: 23802675,
               tcp_connections: 3, udp_connections: 2, daily_traffic_bytes: 25165824, online_seconds: 3720 }
          ],
          interfaces: [{ name: 'eth0.2', rx_bytes: counter, tx_bytes: 1127132000 + Math.floor(elapsed * 225000 + Math.sin(elapsed / 16) * 500000) }, { name: 'br-lan', rx_bytes: 1237291280 + Math.floor(elapsed * 271000), tx_bytes: 5680189000 + Math.floor(elapsed * 1710000) }, { name: 'wlan0', rx_bytes: 821251000 + Math.floor(elapsed * 120000), tx_bytes: 2931592000 + Math.floor(elapsed * 840000) }, { name: 'wlan1', rx_bytes: 413621000 + Math.floor(elapsed * 152000), tx_bytes: 2518292000 + Math.floor(elapsed * 702000) }]
      };
    }
    if (method === 'GET' && ['network', 'dns', 'vlan', 'ipv6', 'routes', 'wifi', 'dhcp',
      'firewall', 'system', 'ntp', 'arp', 'wol', 'ddns', 'nat'].includes(action)) return clone(store[action]);
    if (action === 'logs') return { lines: store.logs.slice(-1000) };
    if (action === 'password') { store.session.csrf = 'demo-only-rotated-' + Date.now(); return clone(store.session); }
    if (action === 'reboot') { store.session.authenticated = false; return {}; }
    if (method === 'POST' && action === 'ddns') {
      if (!store.ddns.available) throw new ApiError('DEMO_UNAVAILABLE', '演示 DDNS 契约不可用。');
      if (!Array.isArray(payload.services) || payload.services.length > 8)
        throw new ApiError('DEMO_INVALID_DDNS', '演示 DDNS 配置条目数量无效。');
      const previous = new Map(store.ddns.services.map(item => [item.id, item]));
      store.ddns.services = payload.services.map((service, index) => {
        const before = previous.get(service.id) || {};
        const provider = store.ddns.providers.find(item => item.id === service.provider);
        if (!provider || !provider.available || service.use_ipv6 && !provider.ipv6)
          throw new ApiError('DEMO_UNAVAILABLE_PROVIDER', '该 DDNS 服务商在本地演示中不可用；未保存。');
        const id = service.id || 'demo_ddns_' + (index + 1);
        return {
          id, name: service.name, provider: service.provider, domain: service.domain,
          lookup_host: service.lookup_host, ip_source: 'network',
          interface: service.interface, ip_network: service.ip_network,
          use_ipv6: service.use_ipv6, record_type: service.use_ipv6 ? 'AAAA' : 'A',
          enabled: service.enabled, available: true, family_supported: !service.use_ipv6 || provider.ipv6,
          mac: '', last_result: 'unknown', last_update: null,
          credentials_set: Boolean(before.credentials_set || service.username || service.password || service.token ||
            service.token_id || service.token_key || service.update_url),
          username_set: Boolean(before.username_set || service.username || service.token_id),
          password_set: Boolean(before.password_set || service.password || service.token_key),
          token_set: Boolean(before.token_set || service.token),
          token_id_set: Boolean(before.token_id_set || service.token_id),
          token_key_set: Boolean(before.token_key_set || service.token_key),
          update_url_set: Boolean(before.update_url_set || service.update_url)
        };
      });
      return { applied: true, demo: true };
    }
    if (method === 'POST' && action === 'nat') {
      store.nat = { rules: clone(payload.rules || []), dmz: clone(payload.dmz),
        upnp: clone(store.nat.upnp) };
      return { applied: true, demo: true };
    }
    if (method === 'POST' && action === 'dns') {
      const before = clone(store.dns);
      const next = { ...before, ...clone(payload), upstream_port: 6053 };
      DNS_LISTS.forEach(list => {
        const key = list + '_subscriptions';
        next[key] = next[key].map(row => ({ ...row, count: null, updated_at: null }));
        next[list + '_urls'] = next[key].filter(row => row.enabled).map(row => row.url);
      });
      if (!next.enabled) {
        next.mode = 'udp'; next.force_proxy = false; next.serve_expired = false;
        next.primary = ''; next.secondary = ''; next.upstreams = [];
      }
      if (next.mode === 'udp') {
        next.intercept = false;
        next.rules = clone(before.rules);
      }
      store.dns = next;
      return { applied: true };
    }
    if (method === 'POST' && (action === 'network' || action === 'wifi')) {
      const before = clone(store[action]);
      if (action === 'network') {
        const wan = { ...before.wan, ...payload.wan };
        store.network = { ...before, ...clone(payload), wan: { ...wan, password_set: wan.password_clear ? false : Boolean(wan.password) || before.wan.password_set } };
        delete store.network.wan.password; delete store.network.wan.password_clear;
      } else {
        if (Object.hasOwn(payload, 'remove_combined')) {
          const keys = Object.keys(payload);
          const removeCombined = payload.remove_combined;
          if (keys.length !== 1 || !Array.isArray(removeCombined) ||
            removeCombined.length < 1 || removeCombined.length > 4 ||
            removeCombined.some(id => typeof id !== 'string' || !id) ||
            new Set(removeCombined).size !== removeCombined.length)
            throw new ApiError('INVALID_REQUEST', '演示解除配对请求必须只指定 1–4 个不重复的稳定配对 ID。');
          const pairs = store.wifi.combined || [];
          const targets = removeCombined.map(id => pairs.filter(pair => pair.id === id));
          if (targets.some(matches => matches.length !== 1))
            throw new ApiError('DEMO_PAIR_UNKNOWN', '演示设备未找到唯一的指定双频配对。');
          if (targets.some(matches => matches[0].removable !== true))
            throw new ApiError('DEMO_PAIR_UNAVAILABLE', '演示设备未确认指定双频 SSID 可删除。');
          const memberIds = new Set(targets.flatMap(matches =>
            [matches[0].interface_2g, matches[0].interface_5g]));
          const interfaces = store.wifi.radios.flatMap(radio => radio.interfaces);
          if ([...memberIds].some(id => interfaces.filter(iface => iface.id === id).length !== 1))
            throw new ApiError('DEMO_PAIR_INVALID', '演示设备未能唯一核实双频 SSID 的两个 AP。');
          store.wifi.combined = pairs.filter(pair => !removeCombined.includes(pair.id));
          store.wifi.radios = store.wifi.radios.map(radio => ({
            ...radio, interfaces: radio.interfaces.filter(iface => !memberIds.has(iface.id))
          }));
          return { applied: true, demo: true };
        }
        if (Object.hasOwn(payload, 'remove_interfaces')) {
          const keys = Object.keys(payload);
          const removeInterfaces = payload.remove_interfaces;
          if (keys.length !== 1 || !Array.isArray(removeInterfaces) ||
            removeInterfaces.length < 1 || removeInterfaces.length > 8 ||
            removeInterfaces.some(id => typeof id !== 'string' || !id) ||
            new Set(removeInterfaces).size !== removeInterfaces.length)
            throw new ApiError('INVALID_REQUEST', '演示移除请求必须只指定 1–8 个不重复的稳定 AP ID。');
          const ids = new Set(removeInterfaces);
          const interfaces = store.wifi.radios.flatMap(radio => radio.interfaces);
          const targets = removeInterfaces.map(id => interfaces.find(iface => iface.id === id));
          if (targets.some(target => !target))
            throw new ApiError('DEMO_AP_UNKNOWN', '演示设备未找到指定的无线网络。');
          if (targets.some(target => target.removable !== true))
            throw new ApiError('DEMO_AP_UNAVAILABLE', '演示设备未确认指定 AP 可移除。');
          const pairs = store.wifi.combined || [];
          pairs.forEach(pair => {
            const selected = [pair.interface_2g, pair.interface_5g].filter(id => ids.has(id)).length;
            if (selected === 1)
              throw new ApiError('DEMO_PAIR_INCOMPLETE', '双频配对必须同时移除 2.4 GHz 与 5 GHz AP。');
            if (selected === 2 && pair.removable !== true)
              throw new ApiError('DEMO_PAIR_UNAVAILABLE', '演示设备未确认此双频配对可移除。');
          });
          store.wifi.combined = pairs.filter(pair =>
            !(ids.has(pair.interface_2g) && ids.has(pair.interface_5g)));
          store.wifi.radios = store.wifi.radios.map(radio => ({
            ...radio, interfaces: radio.interfaces.filter(iface => !ids.has(iface.id))
          }));
          return { applied: true, demo: true };
        }
        const oldCombined = new Map((before.combined || []).map(item => [item.id, item]));
        const combined = (payload.combined || []).map(item => {
          const old = oldCombined.get(item.id) || {};
          const result = { ...item, key_set: item.encryption !== 'none' &&
            (Boolean(item.key) || Boolean(old.key_set)), removable: old.removable === true };
          delete result.key;
          return result;
        });
        const pairByInterface = new Map();
        combined.forEach(pair => {
          pairByInterface.set(pair.interface_2g, pair);
          pairByInterface.set(pair.interface_5g, pair);
        });
        store.wifi = { combined, radios: payload.radios.map(radio => {
          const previous = before.radios.find(item => item.id === radio.id) || {};
          const interfaces = radio.interfaces.map(iface => {
            const old = (previous.interfaces || []).find(item => item.id === iface.id) || {};
            const result = { ...iface, key_set: iface.encryption !== 'none' && (Boolean(iface.key) || old.key_set),
              removable: old.removable === true, macfilter_schedule_available: false };
            delete result.key; return result;
          });
          (previous.interfaces || []).forEach(old => {
            const pair = pairByInterface.get(old.id);
            if (!pair || interfaces.some(item => item.id === old.id)) return;
            interfaces.push({ ...old, ssid: pair.ssid, encryption: pair.encryption,
              key_set: pair.key_set, disabled: pair.disabled, macfilter_schedule_available: false });
          });
          return { ...radio, band: previous.band, htmode: previous.htmode, interfaces,
            capabilities: clone(previous.capabilities || { txpower: false, work_mode: false, bandwidth: false }) };
        }) };
      }
      return { applied: true };
    }
    if (method === 'POST' && ['vlan', 'ipv6', 'routes', 'dhcp'].includes(action)) {
      if (action === 'routes') {
        const ipv4 = []; const ipv6 = store.routes.ipv6.filter(route => route.protocol === 'ra');
        const configured = payload.routes.map((route, index) => ({ ...route, id: route.id || 'demo_route_' + (index + 1) }));
        payload.routes.forEach(route => {
          if (!route.enabled) return;
          const item = { protocol: 'static', target: route.target, mask: route.mask, distance: '1', metric: str(route.metric), gateway: route.gateway, interface: route.interface };
          (route.family === 'ipv6' ? ipv6 : ipv4).push(item);
        });
        store.routes = { ipv4, ipv6, routes: configured };
      } else if (action === 'dhcp') {
        const previous = store.dhcp;
        store.dhcp = clone(payload);
        const ids = new Set(store.dhcp.leases.map(lease => lease.id));
        let nextId = 1;
        store.dhcp.leases.forEach(lease => {
          if (!lease.id) {
            while (ids.has('demo_lease_' + nextId)) nextId++;
            lease.id = 'demo_lease_' + nextId++;
            ids.add(lease.id);
          }
          if (!Array.isArray(lease.dns)) lease.dns = clone(previous.leases.find(item => item.id === lease.id)?.dns || []);
        });
        store.dhcp.servers.forEach(server => {
          if (!server.id) server.id = 'demo_' + server.interface;
          if (!Array.isArray(server.dns)) server.dns = clone(previous.servers.find(item => item.interface === server.interface)?.dns || []);
        });
        const lan = payload.servers.find(server => ['lan', 'br-lan'].includes(server.interface));
        if (lan && validIPv4(lan.ipaddr) && validMask(lan.netmask)) {
          store.network.lan.ipaddr = lan.ipaddr;
          store.network.lan.netmask = lan.netmask;
        }
      } else store[action] = clone(payload);
      return { applied: true };
    }
    if (method === 'POST' && ['firewall', 'system', 'ntp', 'arp'].includes(action)) {
      if (action === 'arp') store.arp = { ...store.arp, entries: clone(payload.entries || []) };
      else store[action] = { ...store[action], ...clone(payload) };
      return { applied: true, demo: true };
    }
    if (method === 'POST' && ['sync', 'ntp.sync'].includes(action)) return { synced: true, demo: true };
    if (method === 'POST' && action === 'wol') {
      const mac = str(payload.mac).toUpperCase();
      if (!store.wol.devices.some(device => device.mac.toUpperCase() === mac)) {
        throw new ApiError('WOL_UNKNOWN_DEVICE', '演示设备未返回此 MAC，未发送网络唤醒。');
      }
      return { sent: true, demo: true };
    }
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
      if (!form) return;
      const unavailable = blocked || !state.ready.has(key);
      all('input,select,textarea,button', form).forEach(control => { control.disabled = unavailable; });
      form.setAttribute('aria-busy', state.writing ? 'true' : 'false');
    });
    setVlanTab(state.vlanTab);
    all('[role="tab"]', $('dhcp-server-tabs')).forEach(tab => { tab.disabled = false; });
    setDhcpBlacklistTab(state.dhcpBlacklistTab);
    ['ipv4', 'ipv6'].forEach(family => { $('dhcp-blacklist-tab-' + family).disabled = false; });
    state.dhcpServerRows.forEach(server => {
      const unavailable = blocked || !state.ready.has('dhcp') || server !== state.dhcpActiveServer;
      all('input,select,button', server.panel).forEach(control => { control.disabled = unavailable; });
      updateDnsAddressList(server.dns.id, unavailable);
    });
    all('input,button', $('password-form')).forEach(control => { control.disabled = blocked; });
    all('input,button', $('reboot-form')).forEach(control => { control.disabled = blocked; });
    $('logout-button').disabled = state.writing || state.dialogOpen;
    if (state.ready.has('network')) updateWANControls(blocked || !state.ready.has('network'));
    if (state.ready.has('wifi')) updateWifiControls(blocked || !state.ready.has('wifi'));
    if (state.ready.has('ipv6')) updateIPv6Controls(blocked || !state.ready.has('ipv6'));
    if (state.ready.has('firewall')) $('flow-hardware').disabled = blocked || !$('flow-software').checked;
    syncDhcpClientActions();
    syncDnsControls();
    syncDdnsControls();
    syncNatControls();
    syncNtpControls();
    syncArpControls();
    syncWolControls();
    if (!state.wifiRows.length) $('wifi-save').disabled = true;
  }
  function markDirty(key, scope = 'settings') {
    if (!state.ready.has(key) || state.writing) return;
    if (key === 'dns') state.dnsDirty.add(scope);
    state.dirty.add(key);
    updateDirty(key);
    if (key === 'wifi') updateWifiControls();
  }
  function updateDirty(key) {
    const form = configForm(key);
    if (!form) return;
    if (key === 'dns') {
      for (const scope of ['settings', 'lists']) {
        const bar = optionalId('dns-panel-' + scope)?.querySelector('.save-bar');
        const note = bar?.querySelector('p');
        if (!note) continue;
        const dirty = state.dirty.has(key) && state.dnsDirty.has(scope);
        if (!note.dataset.defaultText) note.dataset.defaultText = note.textContent;
        bar.classList.toggle('has-changes', dirty);
        note.textContent = (dirty ? modeText('有尚未写入设备的更改。', '有尚未保存到本页内存的演示更改。') : '') + note.dataset.defaultText;
      }
      return;
    }
    const bar = form.querySelector('.save-bar');
    if (!bar) return;
    const note = bar.querySelector('p');
    if (!note.dataset.defaultText) note.dataset.defaultText = note.textContent;
    bar.classList.toggle('has-changes', state.dirty.has(key));
    note.textContent = (state.dirty.has(key) ? modeText('有尚未写入设备的更改。', '有尚未保存到本页内存的演示更改。') : '') + note.dataset.defaultText;
  }

  function scrollPageTop() {
    if (typeof window.scrollTo === 'function') window.scrollTo(0, 0);
  }
  function abortReadRequests() {
    if (state.readControllers) Array.from(state.readControllers).forEach(controller => controller.abort());
  }
  async function navigate(view, options = {}) {
    if (!Object.hasOwn(PAGES, view) || !state.session || !state.session.authenticated) return;
    if (!optionalId('view-' + view)) return;
    if (state.rebooting) { flash(modeText('设备正在重启。请等待启动完成，再点击“重新连接管理界面”。', '本地演示已模拟重启，未操作设备；请点击“重新打开本地演示”。'), 'warning'); return; }
    if (view === state.view && !options.initial) {
      showNavGroup(view, options.fromGroup);
      if (view === 'nat') setNatSubview(options.natSubview || state.natSubview);
      scrollPageTop();
      if (!options.fromGroup) $('page-title').focus({ preventScroll: true });
      return;
    }
    if (state.writing) { flash(modeText('正在写入设备，请等待结果后再切换页面。', '正在保存本页内存中的演示更改，请等待结果；不会写入设备。'), 'warning'); return; }
    if (view === 'nat') state.natSubview = options.natSubview || 'rules';
    abortReadRequests();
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
    showNavGroup(view, options.fromGroup);
    state.viewEpoch++;
    if (state.viewController) state.viewController.abort();
    state.viewLoading = false;
    $('view-loading').hidden = true;
    Object.keys(PAGES).forEach(key => { $('view-' + key).hidden = key !== view; });
    if (view === 'dns') setDnsTab('settings');
    if (view === 'network') setNetworkTab('wan');
    if (view === 'traffic') setTrafficTab('ipv4');
    if (view === 'routes') setRoutesTab('ipv4');
    if (view === 'dhcp-blacklist') setDhcpBlacklistTab('ipv4');
    if (view === 'dhcp') setDhcpServerTab(state.dhcpServerRows[0]);
    if (view === 'vlan') setVlanTab('wan');
    if (view === 'ipv6') setIPv6Tab('wan');
    if (view === 'wifi') {
      state.wifiTab = '';
      const firstRadio = state.wifiRows[0];
      if (firstRadio) setWifiBandTab(firstRadio.original.id);
    }
    scrollPageTop();
    if (['vlan', 'ipv6', 'routes'].includes(view)) $('view-' + view).setAttribute('aria-label', PAGES[view][0]);
    all('[data-view]').forEach(button => {
      const active = button.dataset.view === view &&
        (view !== 'nat' || button.dataset.natSubview === state.natSubview);
      button.classList.toggle('is-active', active);
      if (active) button.setAttribute('aria-current', 'page'); else button.removeAttribute('aria-current');
    });
    text('page-title', PAGES[view][0]);
    text('breadcrumb-page', PAGES[view][0]);
    text('page-description', DEMO && view === 'reboot' ? '本地演示：仅模拟重启与退出演示会话，不会操作设备。' : PAGES[view][1]);
    if (view === 'nat') setNatSubview(state.natSubview);
    else document.title = PAGES[view][0] + ' · VenCI（闻西）';
    if (!options.initial) {
      $('notice').hidden = true;
      if (!options.fromGroup) $('page-title').focus({ preventScroll: true });
    }
    window.clearTimeout(state.statusTimer);
    window.clearTimeout(state.logsTimer);
    if (CONFIG_VIEWS.includes(view)) await loadConfiguration(view);
    else if (view === 'routes') await loadRouteTable();
    else if (view === 'logs') await loadLogs();
    else if (view === 'wol') await loadWol();
    else if (view === 'overview' || view === 'traffic') { await refreshStatus(); drawCharts(); }
    scheduleStatus();
    scheduleLogs();
    syncWriteAccess();
  }

  const NTP_PRESETS = [
    ['ntp.aliyun.com', 'ntp.aliyun.com'], ['ntp.tencent.com', 'ntp.tencent.com'],
    ['ntp.ntsc.ac.cn', 'ntp.ntsc.ac.cn'], ['custom', '自定义']
  ];
  const NTP_FIELD_BY_ID = {
    'ntp-enabled': 'enabled', 'ntp-use-dhcp': 'use_dhcp', 'ntp-server': 'server', 'ntp-servers': 'servers',
    'ntp-enable-server': 'enable_server', 'ntp-server-enabled': 'enable_server', 'ntp-server-mode': 'enable_server',
    'ntp-bind-interface': 'interface', 'ntp-interface': 'interface', 'ntp-network': 'interface',
    'ntp-dhcp-interface': 'dhcp_interface', 'ntp-dhcp-interfaces': 'dhcp_interface'
  };
  const NTP_WRITABLE_FIELDS = new Set(['enabled', 'use_dhcp', 'server', 'servers', 'enable_server', 'interface', 'dhcp_interface']);
  function viewNode(key) { return optionalId('view-' + key); }
  function ntpPayloadObject(data) {
    if (data && data.config && typeof data.config === 'object' && !Array.isArray(data.config)) return data.config;
    if (data && data.settings && typeof data.settings === 'object' && !Array.isArray(data.settings)) return data.settings;
    return data;
  }
  function ntpCapabilityAvailable(data) {
    if (!data || typeof data !== 'object') return false;
    if (data.available === false || data.supported === false || data.capability === false || data.unavailable === true) return false;
    if (data.capability && typeof data.capability === 'object' && data.capability.available === false) return false;
    if (data.capabilities && data.capabilities.ntp === false) return false;
    return true;
  }
  function ntpReason(data) {
    return str(data && (data.reason || data.message || data.error || data.capability_reason ||
      data.capability && data.capability.reason)) ||
      '设备未提供可用的 NTP 配置能力；编辑与保存已禁用。';
  }
  function ntpField(data, field) {
    const payload = ntpPayloadObject(data);
    if (payload && Object.hasOwn(payload, field)) return payload[field];
    if (field === 'servers' && payload && Object.hasOwn(payload, 'server')) return [payload.server];
    return undefined;
  }
  function ntpControls() {
    const view = viewNode('system');
    if (!view) return [];
    const controls = all('[data-ntp-field]', view);
    Object.keys(NTP_FIELD_BY_ID).forEach(id => {
      const control = optionalId(id);
      if (control && (nodeParent(control) === view || view.querySelector('[id="' + id + '"]')) && !controls.includes(control)) controls.push(control);
    });
    return controls;
  }
  function ntpControlField(control, data = ntpPayloadObject(state.config.ntp || {})) {
    const field = str(control.dataset.ntpField || NTP_FIELD_BY_ID[control.id] || '');
    return ({ 'local-server': 'enable_server', 'lan-only': 'lan_only' })[field] || field;
  }
  function ntpSaveButtons() {
    const view = viewNode('system');
    if (!view) return [];
    const buttons = all('[data-ntp-save]', view);
    ['ntp-save', 'ntp-save-button', 'system-ntp-save'].forEach(id => {
      const button = optionalId(id);
      if (button && !buttons.includes(button)) buttons.push(button);
    });
    return buttons;
  }
  function ntpForms() {
    const view = viewNode('system');
    if (!view) return [];
    const forms = all('[data-ntp-form]', view);
    ['ntp-form', 'system-ntp-form'].forEach(id => {
      const form = optionalId(id);
      if (form && view.querySelector('[id="' + id + '"]') && !forms.includes(form)) forms.push(form);
    });
    return forms;
  }
  function ntpSyncButtons() {
    const view = viewNode('system');
    if (!view) return [];
    const buttons = all('[data-ntp-sync]', view);
    ['ntp-sync', 'ntp-sync-now', 'ntp-sync-button'].forEach(id => {
      const button = optionalId(id);
      if (button && !buttons.includes(button)) buttons.push(button);
    });
    return buttons;
  }
  function ntpPresetControl() {
    const view = viewNode('system');
    if (!view) return null;
    return ['ntp-preset', 'ntp-server-preset', 'ntp-server-select', 'ntp-preset-server', 'ntp-server-choice', 'ntp-server'].map(optionalId).find(node =>
      node && node.tagName === 'select' &&
      node && view.querySelector('[id="' + node.id + '"]')) ||
      view.querySelector('[data-ntp-preset]');
  }
  function ntpManualControls() {
    const view = viewNode('system');
    if (!view) return [];
    const controls = all('[data-ntp-manual]', view);
    ['ntp-server', 'ntp-servers', 'ntp-custom-server', 'ntp-manual-server', 'ntp-server-manual', 'ntp-custom-address'].forEach(id => {
      const node = optionalId(id);
      if (node && node.tagName !== 'select' && view.querySelector('[id="' + id + '"]') && !controls.includes(node)) controls.push(node);
    });
    return controls;
  }
  function ntpCanonicalPreset(value) {
    if (value === 'aliyun') return 'ntp.aliyun.com';
    if (value === 'tencent') return 'ntp.tencent.com';
    if (value === 'ntsc') return 'ntp.ntsc.ac.cn';
    if (value === 'manual') return 'custom';
    return NTP_PRESETS.some(item => item[0] === value) ? value : 'custom';
  }
  function ntpRoot() {
    const view = viewNode('system');
    if (!view) return null;
    return view.querySelector('[data-ntp-panel]') || view.querySelector('[data-ntp-section]') ||
      optionalId('ntp-panel') || optionalId('ntp-section') || null;
  }
  function isNtpControl(control) {
    return Boolean(control && (control.dataset.ntpField || NTP_FIELD_BY_ID[control.id] ||
      ['ntp-preset', 'ntp-server-preset'].includes(control.id) ||
      control.hasAttribute('data-ntp-preset') || control.hasAttribute('data-ntp-save') ||
      control.hasAttribute('data-ntp-sync') || ntpSaveButtons().includes(control) || ntpSyncButtons().includes(control)));
  }
  function ntpIntervalControls() {
    const view = viewNode('system');
    if (!view) return [];
    return all('[data-ntp-field="interval"],[data-ntp-field="sync_interval"],[data-ntp-field="minpoll"],[data-ntp-field="maxpoll"]', view)
      .concat(['ntp-interval', 'ntp-sync-interval', 'ntp-sync_interval', 'ntp-minpoll', 'ntp-maxpoll'].map(optionalId).filter(Boolean))
      .filter((control, index, controls) => controls.indexOf(control) === index);
  }
  function hideNtpIntervalControls() {
    ntpIntervalControls().forEach(control => {
      let row = control;
      while (row && row !== viewNode('system') && !row.classList.contains('form-row')) row = nodeParent(row);
      (row && row !== viewNode('system') ? row : control).hidden = true;
    });
  }
  function ntpScheduleNote() {
    const view = viewNode('system');
    if (!view) return null;
    return view.querySelector('[data-ntp-schedule]') || optionalId('ntp-schedule-note') || optionalId('ntp-help');
  }
  function ntpBindNote() {
    const view = viewNode('system');
    if (!view) return null;
    return view.querySelector('[data-ntp-bind]') || optionalId('ntp-bind-note') || optionalId('ntp-scope');
  }
  function setNtpControl(control, value) {
    if (control.type === 'checkbox') control.checked = Boolean(value);
    else if (Array.isArray(value)) control.value = value.map(item => {
      if (item && typeof item === 'object') return str(item.host || item.server || item.name);
      return str(item);
    }).filter(Boolean).join('\n');
    else control.value = value === undefined || value === null ? '' : str(value);
  }
  function updateNtpControls(blocked = Boolean(writeBlocked())) {
    const disabled = blocked || !state.ntpAvailable || !state.ready.has('system') || state.ntpSyncing;
    ntpControls().forEach(control => {
      const manual = ntpManualControls().includes(control);
      control.disabled = disabled || manual && state.ntpPreset !== 'custom';
    });
    ntpSaveButtons().forEach(button => { button.disabled = disabled; });
    ntpSyncButtons().forEach(button => { button.disabled = disabled; });
    const preset = ntpPresetControl();
    if (preset) preset.disabled = disabled;
    const lanOnly = optionalId('ntp-server-lan-only');
    if (lanOnly) { lanOnly.checked = true; lanOnly.disabled = true; }
    ntpManualControls().forEach(control => {
      let row = control;
      while (row && row !== viewNode('system') && !row.classList.contains('form-row')) row = nodeParent(row);
      (row && row !== viewNode('system') ? row : control).hidden = state.ntpPreset !== 'custom';
    });
    const customRow = optionalId('ntp-custom-server');
    if (customRow) customRow.hidden = state.ntpPreset !== 'custom';
    const builtin = optionalId('ntp-builtin-config');
    if (builtin) builtin.hidden = false;
  }
  function syncNtpControls() {
    updateNtpControls(Boolean(writeBlocked()));
  }
  function renderNtp(data) {
    const view = viewNode('system');
    if (!view) return;
    const available = ntpCapabilityAvailable(data);
    state.ntpAvailable = available;
    const root = ntpRoot();
    if (root) root.classList.toggle('is-unavailable', !available);
    const unavailable = (root && root.querySelector('[data-ntp-unavailable]')) || view.querySelector('[data-ntp-unavailable]') ||
      optionalId('ntp-unavailable') || optionalId('ntp-capability');
    if (unavailable) {
      unavailable.textContent = available
        ? ''
        : (DEMO ? '本地演示暂不提供真实设备 NTP 能力；编辑与保存不会操作设备。' : ntpReason(data));
      unavailable.hidden = available;
    }
    if (available) {
      const payload = ntpPayloadObject(data);
      ntpControls().forEach(control => {
        const field = ntpControlField(control, payload);
        if (field === 'lan_only') control.checked = true;
        else if (NTP_WRITABLE_FIELDS.has(field)) setNtpControl(control, ntpField(data, field));
      });
      const preset = ntpPresetControl();
      if (preset) {
        const options = NTP_PRESETS.map(([value, label]) => [value, label]);
        options.forEach(([value, label]) => {
          if (!Array.from(preset.options).some(option => option.value === value)) {
            const option = element('option', '', label); option.value = value; preset.append(option);
          }
        });
        const servers = ntpServerList(ntpField(data, 'servers') ?? ntpField(data, 'server'));
        const match = NTP_PRESETS.find(([value, address]) => value !== 'custom' && servers.length === 1 && servers[0] === address);
        state.ntpPreset = match ? match[0] : 'custom';
        preset.value = state.ntpPreset;
        ntpApplyPreset(state.ntpPreset, false);
      }
    }
    hideNtpIntervalControls();
    const schedule = ntpScheduleNote();
    if (schedule) schedule.textContent = '自动对时由设备内置服务调度，页面暂不能设置对时间隔。';
    const bind = ntpBindNote();
    if (bind) bind.textContent = DEMO ? '本地演示仅展示 LAN 绑定说明；设备实际监听与同步状态未验证。' : '本机授时仅绑定管理 LAN；实际监听和同步状态需单独核实。';
    const iface = optionalId('ntp-interface');
    if (iface) {
      iface.replaceChildren();
      option(iface, '', '仅客户端对时 / 不提供服务');
      option(iface, 'lan', 'LAN（lan）');
      iface.value = ntpField(data, 'interface') || '';
    }
    updateNtpControls(Boolean(writeBlocked()));
  }
  function ntpServerList(value) {
    if (Array.isArray(value)) return value.map(item => item && typeof item === 'object' ? str(item.host || item.server) : str(item))
      .map(item => item.trim()).filter(Boolean);
    return str(value).split(/[\s,，]+/).map(item => item.trim()).filter(Boolean);
  }
  function validNtpServer(value) {
    return typeof value === 'string' && value.length > 0 && value.length <= 253 &&
      !/[\u0000-\u001f\u007f]/.test(value) &&
      (validIPv4(value) && Number(value.split('.')[0]) > 0 && Number(value.split('.')[0]) < 224 ||
        validUnicastIPv6(value) || validDnsDomain(value));
  }
  function collectNtp() {
    const original = state.config.ntp;
    fail(validConfig('ntp', original) && ntpCapabilityAvailable(original), 'NTP 能力不可用或配置读取不完整，未发送保存请求。');
    const payload = clone(original);
    const target = ntpPayloadObject(payload);
    if (state.ntpPreset !== 'custom') {
      const preset = NTP_PRESETS.find(item => item[0] === state.ntpPreset);
      fail(Boolean(preset), 'NTP 预置地址无效，未发送保存请求。');
      const field = Object.hasOwn(target, 'servers') ? 'servers' : 'server';
      target[field] = field === 'servers' ? [preset[1]] : preset[1];
    }
    ntpControls().forEach(control => {
      let field = ntpControlField(control, target);
      if (field === 'server' && !Object.hasOwn(target, 'server') && Object.hasOwn(target, 'servers')) field = 'servers';
      if (!NTP_WRITABLE_FIELDS.has(field) || control === ntpPresetControl() ||
        state.ntpPreset !== 'custom' && ntpManualControls().includes(control)) return;
      if (field === 'servers' || field === 'server' && Array.isArray(target.servers)) {
        const servers = ntpServerList(control.value);
        fail(servers.length <= 4 && servers.every(validNtpServer), 'NTP 服务器地址最多 4 个，且不能含控制字符。', control);
        target[field === 'server' ? 'servers' : field] = servers;
      } else if (control.type === 'checkbox') {
        target[field] = Boolean(control.checked);
      } else if (field === 'interface') {
        target[field] = target.enable_server === true ? 'lan' : str(control.value).trim();
      } else if (field === 'dhcp_interface') {
        const interfaces = str(control.value).split(/[\s,，]+/).map(item => item.trim()).filter(Boolean);
        fail(interfaces.length <= 4 && interfaces.every(item => /^[A-Za-z0-9_]{1,63}$/.test(item)) &&
          new Set(interfaces).size === interfaces.length, 'NTP DHCP 接口最多 4 个且必须是唯一的合法接口名。', control);
        target[field] = interfaces;
      } else {
        const value = str(control.value).trim();
        fail(!value || validNtpServer(value), 'NTP 服务器地址格式无效。', control);
      target[field] = value;
    }
    if (target.enable_server === true) target.interface = 'lan';
    });
    ['available', 'supported', 'capability', 'unavailable', 'reason', 'message', 'capability_reason', 'last_sync', 'synced_at', 'status',
      'interval', 'sync_interval', 'minpoll', 'maxpoll'].forEach(field => {
      delete payload[field];
    });
    return payload;
  }
  function ntpApplyPreset(value, focus = true) {
    value = ntpCanonicalPreset(value);
    const preset = NTP_PRESETS.find(item => item[0] === value);
    if (!preset) return;
    state.ntpPreset = value;
    updateNtpControls(Boolean(writeBlocked()));
    if (focus) markDirty('system');
  }
  function ntpPresetChanged() {
    const control = ntpPresetControl();
    if (control) ntpApplyPreset(control.value);
  }
  async function saveNtp() {
    const blocked = writeBlocked();
    if (blocked || state.view !== 'system' || !state.ntpAvailable || !state.ready.has('system')) {
      flash(blocked || 'NTP 能力不可用或尚未读取完成，未发送保存请求。', 'warning');
      return false;
    }
    let payload;
    try { payload = collectNtp(); }
    catch (error) { flash(error.message, 'error'); return false; }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    state.writing = true;
    syncWriteAccess();
    try {
      const result = await api('ntp', { method: 'POST', body: payload });
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || state.view !== 'system') return false;
      requireApplied(result);
      flash(DEMO ? '演示 NTP 配置已保存到本页内存，未写入真实设备。' : 'NTP 设置已保存，可用“立即对时”检查。', 'success');
      state.config.ntp = { ...state.config.ntp, ...clone(payload) };
      return true;
    } catch (error) {
      if (epoch === state.epoch && viewEpoch === state.viewEpoch) handleError(error, '保存 NTP 失败，未自动重试');
      return false;
    } finally {
      if (epoch === state.epoch) {
        state.writing = false;
        syncWriteAccess();
      }
    }
  }
  async function syncNtpNow() {
    const blocked = writeBlocked();
    if (blocked || state.view !== 'system' || !state.ntpAvailable || !state.ready.has('system')) {
      flash(blocked || 'NTP 能力不可用或尚未读取完成，未发送立即对时请求。', 'warning');
      return false;
    }
    if (state.ntpSyncing) return false;
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    state.ntpSyncing = true;
    state.writing = true;
    syncWriteAccess();
    const button = ntpSyncButtons()[0];
    const label = button && button.textContent;
    if (button) button.textContent = '正在对时…';
    try {
      const action = button && (button.dataset.ntpSyncAction || button.dataset.action) || 'ntp.sync';
      const result = await api(action, { method: 'POST', body: {} });
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || state.view !== 'system') return false;
      if (!result || result.synced !== true) {
        throw new ApiError('NTP_SYNC_FAILED', '设备未确认本次对时成功。请先核对服务器地址、DNS 与网络；不会自动重试。');
      }
      flash(DEMO ? '演示对时已记录到本页内存，未执行真实设备命令。' : '设备确认本次对时命令执行成功。', 'success');
      return true;
    } catch (error) {
      if (epoch === state.epoch && viewEpoch === state.viewEpoch) handleError(error, '立即对时失败，未自动重试');
      return false;
    } finally {
      if (epoch === state.epoch) {
        if (button) button.textContent = label;
        state.ntpSyncing = false;
        state.writing = false;
        syncWriteAccess();
      }
    }
  }
  function bindNtpControls() {
    const preset = ntpPresetControl();
    if (preset && !preset.hasAttribute('data-ntp-bound')) {
      preset.setAttribute('data-ntp-bound', '1');
      preset.addEventListener('change', ntpPresetChanged);
    }
    ntpSaveButtons().forEach(button => {
      if (button.hasAttribute('data-ntp-bound')) return;
      button.setAttribute('data-ntp-bound', '1');
      button.addEventListener('click', event => { event.preventDefault(); void saveNtp(); });
    });
    ntpSyncButtons().forEach(button => {
      if (button.hasAttribute('data-ntp-bound')) return;
      button.setAttribute('data-ntp-bound', '1');
      button.addEventListener('click', () => { void syncNtpNow(); });
    });
    ntpForms().forEach(form => {
      if (form.hasAttribute('data-ntp-bound')) return;
      form.setAttribute('data-ntp-bound', '1');
      form.addEventListener('submit', event => { event.preventDefault(); void saveNtp(); });
    });
  }
  function arpViewNode() { return viewNode('arp'); }
  function arpNode(ids, selector = '') {
    const view = arpViewNode();
    if (!view) return null;
    for (const id of ids) {
      const node = optionalId(id);
      if (node && view.querySelector('[id="' + id + '"]')) return node;
    }
    return selector ? view.querySelector(selector) : null;
  }
  function arpBody() {
    return arpNode(['arp-bindings-body', 'arp-entries-body', 'arp-table-body', 'arp-body'],
      '[data-arp-bindings],[data-arp-entries-body]');
  }
  function arpModeControl() {
    return arpNode(['arp-binding-type', 'arp-mode', 'arp-policy-mode'], '[data-arp-mode]');
  }
  function arpEditorControl(id) { return optionalId(id); }
  function arpAddButtons() {
    const view = arpViewNode();
    if (!view) return [];
    const buttons = all('[data-arp-add],[data-arp-action="add"]', view);
    ['arp-add-binding', 'arp-add', 'add-arp', 'arp-add-entry'].forEach(id => {
      const node = optionalId(id);
      if (node && !buttons.includes(node)) buttons.push(node);
    });
    return buttons;
  }
  function arpSaveButtons() {
    const view = arpViewNode();
    if (!view) return [];
    const buttons = all('[data-arp-save],[data-arp-action="save"]', view);
    ['arp-save', 'arp-save-button'].forEach(id => {
      const node = optionalId(id);
      if (node && !buttons.includes(node)) buttons.push(node);
    });
    return buttons;
  }
  function arpCapabilityAvailable(data) {
    return Boolean(data && typeof data === 'object' && data.available === true);
  }
  function arpReason(data) {
    return str(data && (data.reason || data.message || data.error || data.capability_reason)) ||
      '设备未提供可用的 ARP 绑定能力；添加与保存已禁用。';
  }
  function arpBackendInterfaces(data) {
    if (!data || !Array.isArray(data.interfaces)) return [];
    return data.interfaces.map(item => item && typeof item === 'object' ? str(item.name || item.id) : str(item))
      .filter(item => /^[A-Za-z0-9_]{1,63}$/.test(item));
  }
  function arpVlanInterfaces(vlan) {
    if (!validConfig('vlan', vlan)) return [];
    const lan1 = vlan.ports.find(port => port.id === 'lan1');
    const lan2 = vlan.ports.find(port => port.id === 'lan2');
    return [
      lan1 && lan1.enabled ? 'lan' : '',
      lan2 && lan2.enabled && Number(lan2.vid) !== Number(lan1.vid) ? 'r3g_lan2' : ''
    ].filter(Boolean);
  }
  function arpEntryValue(entry, key) {
    if (!entry || typeof entry !== 'object') return '';
    if (key === 'interface') return str(entry.interface || entry.iface);
    if (key === 'mac') return str(entry.mac || entry.macaddr || entry.mac_address);
    return str(entry[key]);
  }
  function validArpName(value) {
    return typeof value === 'string' && value.length > 0 && bytesOf(value) <= 64 &&
      !/[\u0000-\u001f\u007f]/.test(value);
  }
  function validArpEntry(entry, interfaces = [], mode = 'normal') {
    return Boolean(entry && typeof entry.id === 'string' && /^[A-Za-z0-9_]{1,63}$/.test(entry.id) &&
      validArpName(arpEntryValue(entry, 'name')) && validIPv4(arpEntryValue(entry, 'ip')) &&
      validMac(arpEntryValue(entry, 'mac')) && interfaces.includes(arpEntryValue(entry, 'interface')) &&
      ['normal', 'unique'].includes(entry.mode) && entry.mode === mode && typeof entry.enabled === 'boolean');
  }
  function validArpConfig(data) {
    if (!data || typeof data !== 'object') return false;
    const allowed = new Set(['available', 'reason', 'interfaces', 'entries']);
    if (Object.keys(data).some(key => !allowed.has(key)) || typeof data.available !== 'boolean' ||
      typeof data.reason !== 'string' || data.reason.length > 512 || !Array.isArray(data.interfaces) ||
      data.interfaces.length > 8 || !Array.isArray(data.entries) || data.entries.length > MAX_ARP_ENTRIES) return false;
    const interfaces = arpBackendInterfaces(data);
    if (interfaces.length !== data.interfaces.length || new Set(interfaces).size !== interfaces.length) return false;
    if (!data.available) return data.entries.length === 0;
    const mode = data.entries.length ? data.entries[0].mode : 'normal';
    const ids = new Set(), names = new Set(), pairs = new Set(), macs = new Set();
    for (const entry of data.entries) {
      if (!validArpEntry(entry, interfaces, mode)) return false;
      const id = entry.id; const name = entry.name; const ip = entry.ip; const mac = entry.mac.toUpperCase();
      const pair = entry.interface + '|' + ip;
      if (ids.has(id) || names.has(name) || pairs.has(pair) || mode === 'unique' && macs.has(mac)) return false;
      ids.add(id); names.add(name); pairs.add(pair); macs.add(mac);
    }
    return true;
  }
  function arpTable() {
    const body = arpBody();
    if (!body) return null;
    const table = tableForBody(body);
    if (!table) return null;
    const head = table.querySelector('thead tr');
    if (head && !head.children.length) {
      ['设备名称', 'IPv4 地址', 'MAC 地址', '接口', '绑定类型', '操作'].forEach(label => {
        const th = element('th', '', label); th.scope = 'col'; head.append(th);
      });
    }
    return table;
  }
  function arpNote() {
    return optionalId('arp-capability-notice') || optionalId('arp-save-help') ||
      (arpViewNode() && arpViewNode().querySelector('[data-arp-note]'));
  }
  function arpInterfaceLabel(value) {
    return value === 'lan' ? 'LAN1（lan）' : value === 'r3g_lan2' ? 'LAN2（r3g_lan2）' : value;
  }
  function arpHostIPValid(ip, iface) {
    const vlan = state.config.vlan;
    if (!validIPv4(ip) || !validConfig('vlan', vlan)) return false;
    const port = vlan.ports.find(item =>
      iface === 'lan' ? item.id === 'lan1' : iface === 'r3g_lan2' ? item.id === 'lan2' : false);
    if (!port || !port.enabled || !validIPv4(port.ipaddr) || !validMask(port.netmask)) return false;
    if (iface === 'r3g_lan2') {
      const lan1 = vlan.ports.find(item => item.id === 'lan1');
      if (!lan1 || Number(lan1.vid) === Number(port.vid)) return false;
    }
    const toNumber = value => value.split('.').reduce((total, part) =>
      (total * 256 + Number(part)) >>> 0, 0);
    const address = toNumber(ip); const router = toNumber(port.ipaddr);
    const mask = toNumber(port.netmask); const network = (router & mask) >>> 0;
    const broadcast = (network | ~mask) >>> 0;
    return ((address & mask) >>> 0) === network &&
      address !== router && address !== network && address !== broadcast;
  }
  function updateArpCount() {
    const count = optionalId('arp-bindings-count');
    if (count) count.textContent = state.arpRows.length ? String(state.arpRows.length) : '0';
  }
  function populateArpInterfaces(selected = '', requireChoice = state.arpRequireInterface) {
    const select = arpEditorControl('arp-entry-interface');
    if (!select) return;
    select.replaceChildren();
    if (!state.arpInterfaces.length) {
      const empty = element('option', '', '请先配置端口VLAN接口'); empty.value = ''; select.append(empty);
    } else {
      if (requireChoice) {
        const choice = element('option', '', '请选择已核验的 LAN 接口');
        choice.value = '';
        select.append(choice);
      }
      state.arpInterfaces.forEach(value => option(select, value, arpInterfaceLabel(value)));
    }
    select.value = requireChoice ? '' : state.arpInterfaces.includes(selected) ? selected : state.arpInterfaces[0] || '';
  }
  function clearArpEditor(show = false, requireInterface = false) {
    const editor = optionalId('arp-entry-editor');
    const previous = state.arpEditing;
    if (previous && editor) {
      editor.replaceChildren(...previous.tr.children);
      previous.tr.classList.remove('inline-entry-editor');
      updateArpRow(previous);
    }
    state.arpEditing = null;
    state.arpRequireInterface = Boolean(requireInterface);
    if (editor) editor.hidden = !show;
    ['arp-entry-name', 'arp-entry-ip', 'arp-entry-mac'].forEach(id => {
      const control = arpEditorControl(id); if (control) control.value = '';
    });
    populateArpInterfaces('', state.arpRequireInterface);
    const mode = arpModeControl(); if (mode) mode.value = state.arpMode;
    const save = arpEditorControl('arp-entry-save'); if (save) setRowIcon(save, '加入列表');
  }
  function editArpRow(row) {
    if (writeBlocked() || !state.arpAvailable || !state.ready.has('arp') || !state.arpRows.includes(row)) return;
    const editor = optionalId('arp-entry-editor');
    if (!editor || !canOpenInlineEditor('arp')) return;
    state.arpEditing = row;
    state.arpRequireInterface = false;
    row.tr.replaceChildren(...editor.children);
    row.tr.classList.add('inline-entry-editor');
    const entry = row.entry;
    const name = arpEditorControl('arp-entry-name'); if (name) name.value = entry.name;
    const ip = arpEditorControl('arp-entry-ip'); if (ip) ip.value = entry.ip;
    const mac = arpEditorControl('arp-entry-mac'); if (mac) mac.value = entry.mac;
    populateArpInterfaces(entry.interface);
    const mode = arpModeControl(); if (mode) mode.value = entry.mode;
    const save = arpEditorControl('arp-entry-save'); if (save) setRowIcon(save, '更新条目');
    if (name) name.focus();
  }
  function updateArpRow(row) {
    const entry = row.entry;
    row.tr.replaceChildren(
      deviceNameCell(entry.name, 'arp-device-name'), cell(entry.ip, 'mono'), cell(entry.mac, 'mono'),
      cell(arpInterfaceLabel(entry.interface)), cell(entry.mode === 'unique' ? '唯一' : '普通')
    );
    const actions = element('td');
    const actionGroup = element('div', 'arp-row-actions');
    const toggle = makeStatusToggle(entry.enabled, (entry.enabled ? '停用' : '启用') + ' ARP 绑定 ' + entry.ip);
    toggle.classList.toggle('is-disabled', !entry.enabled);
    toggle.setAttribute('data-arp-action', 'toggle');
    toggle.title = (entry.enabled ? '停用' : '启用') + ' · ' + (row.persisted ? '当前配置' : '未保存草稿') + (entry.enabled ? '已启用' : '已停用') +
      '；' + (row.persisted ? '点击后立即提交此绑定状态。' : '点击只改草稿，保存后生效。') +
      '不代表邻居可达状态。';
    toggle.addEventListener('click', () => {
      if (writeBlocked() || !state.arpAvailable || !state.ready.has('arp') || !state.arpRows.includes(row)) return;
      const baseline = state.config.arp;
      const matches = baseline && Array.isArray(baseline.entries)
        ? baseline.entries.filter(item => item.id === entry.id && item.ip === entry.ip &&
          item.mac.toUpperCase() === entry.mac.toUpperCase() && item.interface === entry.interface) : [];
      if (!row.persisted) {
        entry.enabled = !entry.enabled;
        updateArpRow(row);
        markDirty('arp');
        syncArpControls();
        return;
      }
      if (matches.length !== 1) {
        flash('找不到唯一的已保存 ARP 绑定；未切换状态。请刷新核实。', 'warning');
        return;
      }
      const payload = { entries: clone(baseline.entries) };
      const saved = payload.entries.find(item => item.id === entry.id);
      saved.enabled = !matches[0].enabled;
      void commitImmediateToggle('arp', payload, 'ARP 绑定状态已保存。');
    });
    row.toggle = toggle;
    const edit = element('button', 'button button-small table-action-button table-edit-toggle', '编辑'); edit.type = 'button';
    edit.setAttribute('data-arp-action', 'edit'); edit.addEventListener('click', () => editArpRow(row));
    const remove = element('button', 'table-action-button table-delete-toggle', '删除'); remove.type = 'button';
    remove.setAttribute('aria-label', '删除 ARP 绑定');
    remove.addEventListener('click', () => removeArpRow(row));
    actionGroup.append(toggle, edit, remove);
    actions.append(actionGroup); row.tr.append(actions);
  }
  function removeArpRow(row) {
    const baseline = state.config.arp;
    const entry = row.entry;
    const matches = baseline && Array.isArray(baseline.entries)
      ? baseline.entries.filter(item => item.id === entry.id && item.ip === entry.ip &&
        item.mac.toUpperCase() === entry.mac.toUpperCase() && item.interface === entry.interface) : [];
    if (!row.persisted) {
      state.arpRows = state.arpRows.filter(item => item !== row);
      row.tr.remove();
      if (state.arpEditing === row) clearArpEditor();
      updateArpCount();
      if (!state.arpRows.length) emptyRow(arpBody(), 6, '尚未添加 ARP 绑定。');
      markDirty('arp');
      return;
    }
    if (matches.length !== 1) {
      flash('找不到唯一的已保存 ARP 绑定；未删除。请刷新核实。', 'warning');
      return;
    }
    const payload = { entries: baseline.entries.filter(item => item.id !== entry.id).map(item => clone(item)) };
    const epoch = state.epoch; const viewEpoch = state.viewEpoch;
    void confirmImmediateDelete({
      view: 'arp', scope: 'ARP 绑定「' + entry.name + '」', payload,
      successMessage: 'ARP 绑定已删除并保存。',
      current: () => epoch === state.epoch && viewEpoch === state.viewEpoch &&
        state.arpRows.includes(row) && state.config.arp.entries.filter(item => item.id === entry.id).length === 1
    });
  }
  function appendArpRow(entry, persisted = false) {
    const body = arpBody();
    if (!body) return null;
    if (body.querySelector('.table-empty')) body.replaceChildren();
    const row = { entry: clone(entry), persisted, tr: element('tr') };
    row.tr.setAttribute('data-arp-id', entry.id);
    body.append(row.tr); state.arpRows.push(row); updateArpRow(row);
    return row;
  }
  function syncArpControls() {
    const view = arpViewNode();
    if (!view) return;
    const blocked = Boolean(writeBlocked());
    const disabled = blocked || !state.arpAvailable || !state.ready.has('arp');
    all('input,select,button', view).forEach(control => { control.disabled = disabled; });
    arpAddButtons().forEach(button => { button.disabled = disabled || !state.arpInterfaces.length || state.arpRows.length >= MAX_ARP_ENTRIES; });
    arpSaveButtons().forEach(button => { button.disabled = disabled; });
    const editorSave = arpEditorControl('arp-entry-save');
    const editorCancel = arpEditorControl('arp-entry-cancel');
    if (editorSave) editorSave.disabled = disabled || !state.arpInterfaces.length;
    if (editorCancel) editorCancel.disabled = disabled;
    populateArpInterfaces(arpEditorControl('arp-entry-interface') && arpEditorControl('arp-entry-interface').value,
      state.arpRequireInterface);
  }
  function renderArp(data) {
    const view = arpViewNode();
    if (!view) return;
    clearArpEditor();
    const backendInterfaces = arpBackendInterfaces(data);
    state.arpInterfaces = state.arpVlanInterfaces.filter(value => backendInterfaces.includes(value));
    state.arpAvailable = arpCapabilityAvailable(data) && state.arpInterfaces.length > 0;
    state.arpMode = data.entries && data.entries.length ? data.entries[0].mode : 'normal';
    const unavailable = optionalId('arp-capability-notice') || view.querySelector('[data-arp-unavailable]');
    if (unavailable) {
      unavailable.textContent = state.arpAvailable
        ? 'ARP 绑定为路由器设置固定的 IPv4 与 MAC 对应关系，不提供全网 ARP 防护。'
        : (arpCapabilityAvailable(data) && !state.arpInterfaces.length
          ? '没有可用于 ARP 绑定的 LAN 接口，请检查端口VLAN设置。'
          : (DEMO ? '本地演示未提供可用 ARP 能力；不会操作真实设备。' : arpReason(data)));
      unavailable.hidden = false;
    }
    const status = optionalId('arp-bindings-state'); if (status) status.textContent = state.arpAvailable ? '可用' : '不可用';
    populateArpInterfaces('');
    const mode = arpModeControl(); if (mode) mode.value = state.arpMode;
    const body = arpBody(); arpTable();
    if (body) {
      body.replaceChildren(); state.arpRows = [];
      if (state.arpAvailable) (data.entries || []).forEach(entry => appendArpRow(entry, true));
      if (!state.arpRows.length) emptyRow(body, 6, state.arpAvailable ? '尚未添加 ARP 绑定。' : 'ARP 绑定不可用，未生成替代条目。');
    }
    updateArpCount();
    const help = optionalId('arp-save-help');
    if (help) help.textContent = state.arpAvailable
      ? '启用或停用已保存绑定会立即提交，删除须确认。新增和编辑点击“保存”应用。'
      : '暂不可添加或保存，请先确认可用的 LAN 接口。';
    syncArpControls();
  }
  async function readArpSnapshot(signal = undefined) {
    const [vlan, data] = await Promise.all([
      api('vlan', { signal }),
      api('arp', { signal })
    ]);
    if (!validConfig('vlan', vlan) || !validArpConfig(data))
      throw new ApiError('INVALID_RESPONSE', '未能读取完整且可验证的 ARP / 端口VLAN 配置。');
    state.config.vlan = vlan;
    state.config.arp = data;
    state.arpVlanInterfaces = arpVlanInterfaces(vlan);
    state.arpInterfaces = state.arpVlanInterfaces.filter(value => arpBackendInterfaces(data).includes(value));
    state.dirty.delete('arp');
    updateDirty('arp');
    state.arpAvailable = arpCapabilityAvailable(data) && state.arpInterfaces.length > 0;
    renderArp(data);
    state.ready.add('arp');
    syncArpControls();
    return true;
  }
  function stageArpEntry() {
    if (writeBlocked() || !state.arpAvailable || !state.ready.has('arp')) return;
    const name = str(arpEditorControl('arp-entry-name') && arpEditorControl('arp-entry-name').value).trim();
    const ip = str(arpEditorControl('arp-entry-ip') && arpEditorControl('arp-entry-ip').value).trim();
    const mac = str(arpEditorControl('arp-entry-mac') && arpEditorControl('arp-entry-mac').value).trim().toUpperCase();
    const iface = str(arpEditorControl('arp-entry-interface') && arpEditorControl('arp-entry-interface').value).trim();
    const mode = str(arpModeControl() && arpModeControl().value);
    const id = state.arpEditing ? state.arpEditing.entry.id : (() => {
      let next;
      do { next = 'arp_' + (++state.arpCounter); } while (state.arpRows.some(row => row.entry.id === next));
      return next;
    })();
    try {
      fail(validArpName(name), '设备名称不能为空且最多 64 字节。', arpEditorControl('arp-entry-name'));
      fail(validIPv4(ip), 'ARP 绑定 IPv4 地址格式无效。', arpEditorControl('arp-entry-ip'));
      fail(validMac(mac), 'ARP 绑定 MAC 地址格式无效。', arpEditorControl('arp-entry-mac'));
      fail(state.arpInterfaces.includes(iface), 'ARP 绑定接口必须来自端口VLAN的 LAN 接口。', arpEditorControl('arp-entry-interface'));
      fail(arpHostIPValid(ip, iface), 'ARP IPv4 地址必须位于所选 LAN 接口子网内，且不能是路由器、网络或广播地址。',
        arpEditorControl('arp-entry-ip'));
      fail(['normal', 'unique'].includes(mode), 'ARP 绑定类型无效。', arpModeControl());
      const entry = {
        id, name, ip, mac, interface: iface, mode,
        enabled: state.arpEditing ? state.arpEditing.entry.enabled : true
      };
      const duplicate = state.arpRows.find(row => row !== state.arpEditing &&
        (row.entry.id === id || row.entry.name === name || row.entry.interface + '|' + row.entry.ip === iface + '|' + ip));
      fail(!duplicate, 'ARP 绑定的 ID、设备名称或接口/IP 已存在。');
      if (mode === 'unique') {
        const others = state.arpRows.filter(row => row !== state.arpEditing).map(row => row.entry);
        fail(new Set([ip, ...others.map(item => item.ip)]).size === others.length + 1, '唯一模式下 IPv4 地址不能重复。');
        fail(new Set([mac, ...others.map(item => item.mac.toUpperCase())]).size === others.length + 1, '唯一模式下 MAC 地址不能重复。');
      }
      const edited = state.arpEditing;
      if (state.arpEditing) {
        state.arpEditing.entry = entry;
      } else {
        if (state.arpRows.length >= MAX_ARP_ENTRIES) { flash('ARP 绑定最多 64 条。', 'warning'); return; }
        appendArpRow(entry);
      }
      state.arpMode = mode;
      clearArpEditor();
      state.arpRows.forEach(row => { row.entry.mode = mode; updateArpRow(row); });
      markDirty('arp'); updateArpCount(); syncArpControls();
      if (edited) edited.tr.querySelector('[data-arp-action="edit"]')?.focus({ preventScroll: true });
      else arpAddButtons()[0]?.focus({ preventScroll: true });
    } catch (error) { flash(error.message, 'error'); }
  }
  function bindArpControls() {
    arpAddButtons().forEach(button => {
      if (button.hasAttribute('data-arp-bound')) return;
      button.setAttribute('data-arp-bound', '1');
      button.addEventListener('click', () => {
        if (writeBlocked() || !state.arpAvailable || state.arpRows.length >= MAX_ARP_ENTRIES || !canOpenInlineEditor('arp')) return;
        clearArpEditor(true);
        arpEditorControl('arp-entry-name')?.focus();
      });
    });
    const stage = arpEditorControl('arp-entry-save');
    if (stage && !stage.hasAttribute('data-arp-bound')) {
      stage.setAttribute('data-arp-bound', '1'); stage.addEventListener('click', stageArpEntry);
    }
    const cancel = arpEditorControl('arp-entry-cancel');
    if (cancel && !cancel.hasAttribute('data-arp-bound')) {
      setRowIcon(cancel, '取消');
      cancel.setAttribute('data-arp-bound', '1'); cancel.addEventListener('click', () => {
        const edited = state.arpEditing;
        clearArpEditor();
        if (edited) edited.tr.querySelector('[data-arp-action="edit"]')?.focus({ preventScroll: true });
        else arpAddButtons()[0]?.focus({ preventScroll: true });
      });
    }
    arpSaveButtons().forEach(button => {
      if (button.hasAttribute('data-arp-bound')) return;
      button.setAttribute('data-arp-bound', '1');
      button.addEventListener('click', event => {
        event.preventDefault();
        void saveConfiguration({ preventDefault() {} }, 'arp');
      });
    });
    ['arp-entry-name', 'arp-entry-ip', 'arp-entry-mac', 'arp-entry-interface', 'arp-binding-type'].forEach(id => {
      const control = arpEditorControl(id);
      if (control) control.setAttribute('data-inline-field', '');
    });
  }
  function collectArp() {
    const data = state.config.arp;
    fail(validArpConfig(data) && arpCapabilityAvailable(data) && state.arpInterfaces.length,
      'ARP 能力或端口VLAN接口不可用，未发送保存请求。');
    fail(state.arpRows.length <= MAX_ARP_ENTRIES, 'ARP 绑定最多 64 条。');
    const mode = state.arpRows.length ? state.arpRows[0].entry.mode : state.arpMode;
    const ids = new Set(), names = new Set(), pairs = new Set(), macs = new Set();
    const entries = state.arpRows.map(row => {
      const entry = row.entry;
      fail(validArpEntry(entry, state.arpInterfaces, mode), 'ARP 绑定条目不完整或接口不是端口VLAN的 LAN 接口。');
      fail(arpHostIPValid(entry.ip, entry.interface),
        'ARP IPv4 地址必须是所选 LAN1 / LAN2 子网内可用的主机地址。');
      const mac = entry.mac.toUpperCase(); const pair = entry.interface + '|' + entry.ip;
      fail(!ids.has(entry.id) && !names.has(entry.name) && !pairs.has(pair), 'ARP 绑定中存在重复的 ID、名称或接口/IP。');
      if (mode === 'unique') fail(!macs.has(mac), '唯一模式下 MAC 地址不能重复。');
      ids.add(entry.id); names.add(entry.name); pairs.add(pair); macs.add(mac);
      return { id: entry.id, name: entry.name, ip: entry.ip, mac, interface: entry.interface, mode,
        enabled: entry.enabled };
    });
    return { entries };
  }
  function arpClientEligibility(client) {
    if (!client || !validIPv4(client.ip) || !validMac(str(client.mac).trim().toUpperCase()))
      return { ok: false, kind: 'invalid-client', reason: '客户端没有有效的 IPv4 / 单播 MAC 地址。' };
    if (!state.ready.has('arp')) return { ok: false, kind: 'unloaded', reason: '点击后会先读取当前 ARP 配置与接口能力。' };
    if (!state.arpAvailable || !validArpConfig(state.config.arp))
      return { ok: false, kind: 'unavailable', reason: 'ARP 能力或端口VLAN接口不可用。' };
    const iface = str(client.interface).trim();
    if (!['lan', 'r3g_lan2'].includes(iface) || !state.arpVlanInterfaces.includes(iface) ||
      !state.arpInterfaces.includes(iface))
      return { ok: false, kind: 'interface', reason: '客户端接口为空、歧义或不属于已核验的 LAN1 / 独立 LAN2；不能猜测绑定接口。' };
    if (!arpHostIPValid(client.ip, iface))
      return { ok: false, kind: 'interface', reason: '客户端 IPv4 地址不属于其已核验 LAN 子网；不能保存 ARP 接口绑定。' };
    const mac = str(client.mac).trim().toUpperCase();
    const exact = state.arpRows.filter(row => row.entry.interface === iface &&
      row.entry.ip === client.ip && row.entry.mac.toUpperCase() === mac);
    if (exact.length === 1) return { ok: true, kind: 'bound', interface: iface, binding: exact[0] };
    if (exact.length > 1)
      return { ok: false, kind: 'conflict', reason: '存在多个完全匹配的 ARP 条目，无法安全判断要移除哪一条。' };
    if (state.arpRows.length >= MAX_ARP_ENTRIES)
      return { ok: false, kind: 'capacity', reason: 'ARP 绑定已达到 64 条上限。' };
    if (state.arpRows.length && state.arpMode !== 'normal')
      return { ok: false, kind: 'mode', reason: '现有 ARP 配置为唯一模式；不能混入普通绑定，请先在 ARP页面审阅并统一绑定类型。' };
    if (state.arpRows.some(row => row.entry.interface === iface && row.entry.ip === client.ip))
      return { ok: false, kind: 'conflict', reason: '该接口与 IPv4 地址已存在 ARP 条目。' };
    if (state.arpRows.some(row => row.entry.ip === client.ip && row.entry.mac.toUpperCase() !== mac))
      return { ok: false, kind: 'conflict', reason: '此 IPv4 地址已绑定到另一个 MAC，不能自动创建冲突条目。' };
    if (state.arpRows.some(row => row.entry.ip === client.ip && row.entry.interface !== iface))
      return { ok: false, kind: 'conflict', reason: '此 IPv4 地址已绑定到另一个逻辑接口，不能自动创建冲突条目。' };
    return { ok: true, interface: iface };
  }
  function arpClientFallbackName(client) {
    const names = new Set(state.arpRows.map(row => row.entry.name.toLowerCase()));
    const supplied = str(client.name).trim();
    if (validArpName(supplied) && !names.has(supplied.toLowerCase()))
      return { name: supplied, source: '客户端租约名称' };
    const ipName = 'DHCP-' + str(client.ip).replace(/\./g, '-');
    if (validArpName(ipName) && !names.has(ipName.toLowerCase()))
      return { name: ipName, source: 'IP地址生成的标识' };
    const macName = 'ARP-' + str(client.mac).replace(/:/g, '-').toUpperCase();
    if (validArpName(macName) && !names.has(macName.toLowerCase()))
      return { name: macName, source: 'MAC地址生成的标识' };
    let suffix = 2;
    while (suffix < 1000) {
      const name = (macName.slice(0, 58) + '-' + suffix).slice(0, 64);
      if (!names.has(name.toLowerCase())) return { name, source: 'MAC地址生成的唯一标识' };
      suffix++;
    }
    return null;
  }
  function nextArpEntryId() {
    let id;
    do { id = 'arp_' + (++state.arpCounter); }
    while (state.arpRows.some(row => row.entry.id === id));
    return id;
  }
  async function stageArpFromDhcpClient(row) {
    if (!row || !state.dhcpClientRows.includes(row) || state.view !== 'dhcp-clients') return;
    const blocked = writeBlocked();
    if (blocked) { flash(blocked, 'warning'); return; }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    try {
      // This quick action has its own bounded read-before-write sequence.
      // Do not reuse the destination-view controller (and do not reference an
      // out-of-scope controller): a current verified snapshot is required
      // before deciding whether the exact interface/IP/MAC tuple is addable.
      await readArpSnapshot();
    } catch (error) {
      if (epoch === state.epoch) handleError(error, '读取 ARP 配置失败；未发送写入请求');
      return;
    }
    if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || state.view !== 'dhcp-clients' ||
      !state.dhcpClientRows.includes(row)) return;
    const client = row.client;
    const eligibility = arpClientEligibility(client);
    if (!eligibility.ok) {
      if (eligibility.kind === 'conflict') {
        await askConfirm({
          title: 'ARP条目冲突',
          description: '当前客户端与已有 ARP 条目冲突。未发送写入请求。',
          summary: [eligibility.reason],
          warning: '请在 ARP 页面检查或编辑现有条目。',
          confirm: '知道了'
        });
      } else if (eligibility.kind === 'interface') {
        flash(eligibility.reason + ' 此按钮保持禁用；请到 ARP 页面手动选择已核验的 LAN1 / 独立 LAN2 接口。', 'warning');
      } else flash(eligibility.reason + ' 未发送写入请求。', 'warning');
      return;
    }
    if (eligibility.kind === 'bound') {
      const binding = eligibility.binding.entry;
      const confirmed = await askConfirm({
        title: '确认移除 ARP绑定？',
        description: modeText('此操作会直接提交完整 ARP 配置；只有确认后才发送一次请求。',
          '本地演示只修改本页内存；确认后模拟一次保存，不会写入设备。'),
        summary: ['条目：' + binding.name, '地址：' + binding.ip + ' / ' + binding.mac,
          '接口：' + arpInterfaceLabel(binding.interface)],
        warning: modeText('移除只针对精确匹配的接口、IPv4 和 MAC；其他 ARP 条目会保留。',
          '仅本地演示；移除只针对精确匹配项，其他 ARP 条目保留。'),
        confirm: '确认移除',
        danger: true
      });
      if (!confirmed || epoch !== state.epoch || viewEpoch !== state.viewEpoch ||
        state.view !== 'dhcp-clients' || writeBlocked()) return;
      const baseline = state.config.arp;
      const matches = baseline && Array.isArray(baseline.entries)
        ? baseline.entries.filter(item => item.id === binding.id && item.ip === binding.ip &&
          item.mac.toUpperCase() === binding.mac.toUpperCase() && item.interface === binding.interface) : [];
      if (matches.length !== 1) {
        flash('找不到唯一且未变更的已保存 ARP 绑定；未删除。请刷新核实。', 'warning');
        return;
      }
      const payload = { entries: baseline.entries.filter(item => item.id !== binding.id).map(item => clone(item)) };
      await saveArpClientBinding(payload, {
        operation: 'remove',
        ip: binding.ip,
        mac: binding.mac,
        iface: binding.interface
      });
      return;
    }
    const chosenName = arpClientFallbackName(client);
    if (!chosenName) {
      await askConfirm({
        title: 'ARP 名称冲突',
        description: '不能生成唯一的安全 ARP 标识；未发送写入请求。',
        summary: ['请在 ARP 页面手动编辑条目名称。'],
        confirm: '知道了'
      });
      return;
    }
    const entry = {
      id: nextArpEntryId(),
      name: chosenName.name,
      ip: str(client.ip).trim(),
      mac: str(client.mac).trim().toUpperCase(),
      interface: eligibility.interface,
      mode: 'normal',
      enabled: true
    };
    const payload = makeArpPayload(state.arpRows.concat({ entry }), 'normal');
    if (!payload) return;
    const origin = chosenName.source === '客户端租约名称'
      ? '使用客户端返回的租约名称作为条目标识'
      : chosenName.source + '，未声称为设备真实名称';
    await saveArpClientBinding(payload, {
      operation: 'add', entry, nameOrigin: origin,
      iface: entry.interface, ip: entry.ip, mac: entry.mac
    });
  }
  function makeArpPayload(rows, mode = state.arpMode) {
    const previous = state.arpRows;
    state.arpRows = rows;
    state.arpMode = mode;
    try {
      const payload = collectArp();
      fail(bytesOf(JSON.stringify(payload)) <= MAX_BODY, 'ARP 配置超过请求大小上限。');
      return payload;
    } catch (error) {
      flash(error.message, 'error');
      return null;
    } finally {
      state.arpRows = previous;
    }
  }
  async function saveArpClientBinding(payload, detail) {
    if (!state.ready.has('arp') || writeBlocked()) return;
    if (state.dirty.has('arp')) {
      flash('ARP 页面存在未保存编辑；请先保存或刷新，再从 DHCP 客户端执行此即时操作。未提交其他编辑。', 'warning');
      return;
    }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    state.writing = true;
    window.clearTimeout(state.statusTimer);
    syncWriteAccess();
    let applied = false;
    try {
      const result = await api('arp', { method: 'POST', body: payload });
      if (epoch !== state.epoch) return;
      requireApplied(result);
      applied = true;
      state.dirty.delete('arp');
      updateDirty('arp');
    } catch (error) {
      if (epoch !== state.epoch) return;
      const uncertain = ['TIMEOUT', 'NETWORK_ERROR', 'ABORTED', 'RESPONSE_TOO_LARGE',
        'INVALID_RESPONSE', 'INCOMPATIBLE_APPLY', 'INCOMPATIBLE_PENDING'].includes(error.code);
      if (uncertain) {
        state.ready.delete('arp');
        delete state.config.arp;
        flash('ARP 写入结果不确定，可能已生效；没有自动重试。请刷新 ARP 配置核实后再操作。 ' +
          describeError(error), 'error');
      } else handleError(error, 'ARP 绑定保存失败');
    } finally {
      if (epoch === state.epoch) {
        state.writing = false;
        syncWriteAccess();
        scheduleStatus();
      }
    }
    if (!applied || epoch !== state.epoch || viewEpoch !== state.viewEpoch ||
      !['arp', 'dhcp-clients'].includes(state.view)) return;
    try {
      await readArpSnapshot();
    } catch (error) {
      state.ready.delete('arp');
      flash('设备确认了 ARP 保存，但重新读取失败，当前绑定状态未知；请刷新核实，不要重复操作。 ' +
        describeError(error), 'warning');
      return;
    }
    if (epoch !== state.epoch) return;
    if (state.view === 'dhcp-clients' && state.status) renderDhcpClients(state.status);
    const exists = state.arpRows.some(row =>
      row.entry.interface === detail.iface && row.entry.ip === detail.ip &&
      row.entry.mac.toUpperCase() === detail.mac.toUpperCase());
    if (detail.operation === 'add' && exists) {
      flash(modeText('已直接保存 ARP绑定：' + detail.entry.ip + ' / ' + detail.entry.mac + ' · ' +
        arpInterfaceLabel(detail.entry.interface) + ' · 普通绑定。' + detail.nameOrigin +
        '；其余条目已保留。',
        '演示 ARP绑定已保存到本页内存（非设备）：' + detail.entry.ip + ' / ' +
        detail.entry.mac + ' · ' + arpInterfaceLabel(detail.entry.interface) +
        '；其他条目已保留。'), 'success');
    } else if (detail.operation === 'remove' && !exists) {
      flash(modeText('已确认移除匹配 ARP绑定：' + detail.ip + ' / ' + detail.mac + ' · ' +
        arpInterfaceLabel(detail.iface) + '；其余条目已保留。',
        '演示已在本页内存移除精确匹配的 ARP绑定（非设备）：' + detail.ip + ' / ' +
        detail.mac + ' · ' + arpInterfaceLabel(detail.iface) + '；其他条目已保留。'), 'success');
    } else flash(modeText('设备确认了保存请求，但重新读取的 ARP 列表与操作不一致；请检查设备配置，不要重复点击。',
      '演示本地内存列表与操作不一致；没有设备写入。请重新读取本页演示配置。'), 'warning');
  }
  function validNtpConfig(data) {
    if (!data || typeof data !== 'object') return false;
    const capability = data.capability;
    const boundedText = value => typeof value === 'string' && value.length <= 512 &&
      !/[\u0000-\u001f\u007f]/.test(value);
    const allowedRoot = new Set(['enabled', 'use_dhcp', 'enable_server', 'interface', 'servers',
      'dhcp_interface', 'available', 'reason', 'capability']);
    const allowedCapability = new Set(['available', 'reason', 'implementation', 'max_servers', 'server_mode_lan_only']);
    if (Object.keys(data).some(key => !allowedRoot.has(key)) ||
      Object.keys(capability || {}).some(key => !allowedCapability.has(key))) return false;
    if (typeof data.available !== 'boolean' || !boundedText(data.reason) ||
      !capability || typeof capability !== 'object' ||
      typeof capability.available !== 'boolean' || capability.available !== data.available ||
      !boundedText(capability.reason) || capability.implementation !== 'busybox-ntpd' ||
      !Number.isInteger(Number(capability.max_servers)) || Number(capability.max_servers) !== 4 ||
      capability.server_mode_lan_only !== true) return false;
    if (typeof data.enabled !== 'boolean' || typeof data.use_dhcp !== 'boolean' ||
      typeof data.enable_server !== 'boolean' || typeof data.interface !== 'string' ||
      data.interface.length > 63 || data.interface && !/^[A-Za-z0-9_]{1,63}$/.test(data.interface) ||
       !['', 'lan'].includes(data.interface) ||
      data.enable_server && data.interface !== 'lan') return false;
    const servers = data.servers;
    if (!Array.isArray(servers) || servers.length > 4 ||
      !servers.every(validNtpServer) || new Set(servers).size !== servers.length) return false;
    const dhcpInterfaces = data.dhcp_interface;
    if (!Array.isArray(dhcpInterfaces) || dhcpInterfaces.length > 4 ||
      !dhcpInterfaces.every(value => typeof value === 'string' && /^[A-Za-z0-9_]{1,63}$/.test(value)) ||
      new Set(dhcpInterfaces).size !== dhcpInterfaces.length) return false;
    return true;
  }
  function wolDeviceList(data) {
    if (!data || typeof data !== 'object') return { present: false, rows: [] };
    if (data.wol && typeof data.wol === 'object') {
      for (const key of ['devices', 'known_devices', 'knownDevices']) {
        if (Array.isArray(data.wol[key])) return { present: true, rows: data.wol[key] };
      }
    }
    for (const key of ['devices', 'known_devices', 'knownDevices', 'known']) {
      if (Array.isArray(data[key])) return { present: true, rows: data[key] };
    }
    return { present: false, rows: [] };
  }
  function wolCapabilityAvailable(data) {
    return Boolean(data && typeof data === 'object' && data.available !== false &&
      data.supported !== false && data.capability !== false && data.unavailable !== true);
  }
  function wolReason(data) {
    return str(data && (data.reason || data.message || data.error || data.capability_reason)) ||
      '设备未提供可用的网络唤醒能力；发送已禁用。';
  }
  function validWolResponse(data) {
    if (!data || typeof data !== 'object') return false;
    if (!wolCapabilityAvailable(data)) return true;
    const devices = wolDeviceList(data);
    return devices.present && devices.rows.length <= 256 && devices.rows.every(row => row && typeof row === 'object');
  }
  function validWifiConfig(data) {
    if (!data || typeof data !== 'object' || !Array.isArray(data.radios) ||
      data.radios.length > 8) return false;
    const validMacList = value => value === undefined ||
      Array.isArray(value) && value.length <= 64 &&
      value.every(item => typeof item === 'string' && validMac(item)) &&
      new Set(value.map(item => item.toUpperCase())).size === value.length;
    const validInterface = item => item && typeof item.id === 'string' &&
      item.id.length > 0 && typeof item.ssid === 'string' &&
      ['psk2', 'sae-mixed', 'none'].includes(item.encryption) &&
      typeof item.key_set === 'boolean' && typeof item.disabled === 'boolean' &&
      typeof item.removable === 'boolean' &&
      (item.macfilter === undefined || ['disable', 'allow', 'deny'].includes(item.macfilter)) &&
      (item.macfilter_schedule_available === undefined ||
        item.macfilter_schedule_available === false) && validMacList(item.maclist);
    const validRadio = radio => radio && typeof radio.id === 'string' &&
      typeof radio.band === 'string' && typeof radio.channel === 'string' &&
      typeof radio.country === 'string' && typeof radio.disabled === 'boolean' &&
      Array.isArray(radio.interfaces) && radio.interfaces.length <= 4 &&
      radio.interfaces.every(validInterface) &&
      (radio.capabilities === undefined || radio.capabilities &&
        typeof radio.capabilities === 'object' &&
        ['txpower', 'work_mode', 'bandwidth'].every(key =>
          radio.capabilities[key] === undefined || radio.capabilities[key] === false));
    if (!data.radios.every(validRadio)) return false;
    if (!Array.isArray(data.combined) || data.combined.length > 4) return false;
    const ids = new Set();
    const paired = new Set();
    return data.combined.every(item => {
      if (!(item && typeof item.id === 'string' &&
      /^r3g_pair_[A-Za-z0-9_.-]{1,55}$/.test(item.id) &&
      typeof item.interface_2g === 'string' && typeof item.interface_5g === 'string' &&
       item.interface_2g !== item.interface_5g && typeof item.ssid === 'string' &&
       ['psk2', 'sae-mixed', 'none'].includes(item.encryption) &&
       typeof item.key_set === 'boolean' && typeof item.disabled === 'boolean' &&
       typeof item.removable === 'boolean' &&
       !ids.has(item.id) && !paired.has(item.interface_2g) && !paired.has(item.interface_5g))) return false;
      const two = data.radios.flatMap(radio => radio.interfaces.map(iface => ({ band: radio.band, iface })))
        .find(value => value.iface.id === item.interface_2g);
      const five = data.radios.flatMap(radio => radio.interfaces.map(iface => ({ band: radio.band, iface })))
        .find(value => value.iface.id === item.interface_5g);
      if (!two || !five || !/2g|2\.4/i.test(two.band) || !/5g|5 ghz/i.test(five.band)) return false;
      ids.add(item.id); paired.add(item.interface_2g); paired.add(item.interface_5g);
      return true;
    });
  }
  function wolViewNode() { return viewNode('wol'); }
  function wolNode(ids, selector = '') {
    const view = wolViewNode();
    if (!view) return null;
    for (const id of ids) {
      const node = optionalId(id);
      if (node && (node === view || view.querySelector('[id="' + id + '"]'))) return node;
    }
    return selector ? view.querySelector(selector) : null;
  }
  function wolBody() {
    return wolNode(['wol-known-devices-body', 'wol-devices-body', 'wol-body'], '[data-wol-devices-body]');
  }
  function wolSendButtons() {
    const view = wolViewNode();
    if (!view) return [];
    const buttons = all('[data-wol-send]', view);
    ['wol-send', 'wol-wake', 'wol-send-button', 'wol-wake-button'].forEach(id => {
      const button = optionalId(id);
      if (button && !buttons.includes(button)) buttons.push(button);
    });
    return buttons;
  }
  function wolRowButtons() {
    const view = wolViewNode();
    return view ? all('[data-wol-action="wake"]', view) : [];
  }
  function wolTargetControl() {
    return wolNode(['wol-device', 'wol-target', 'wol-mac'], '[data-wol-target]');
  }
  function wolCurrentMac() {
    const control = wolTargetControl();
    if (state.wolSelectedMac) return state.wolSelectedMac;
    if (!control) return '';
    if (control.tagName === 'select') {
      const option = Array.from(control.options).find(item => item.value === control.value);
      return str(option && (option.dataset.wolMac || option.value)).trim().toUpperCase();
    }
    return str(control.value).trim().toUpperCase();
  }
  function wolDeviceName(row) {
    return str(row.name || row.hostname || row.device_name || row.label) || '—';
  }
  function wolDeviceMac(row) {
    return str(row.mac || row.macaddr || row.mac_address).trim().toUpperCase();
  }
  function wolDeviceIp(row) {
    return trafficAddressLabel(row.ip || row.ipv4 || row.ip_address);
  }
  function wolDeviceInterface(row) {
    return str(row.interface || row.iface) || '—';
  }
  function wolDeviceId(row) {
    return str(row.id) || '—';
  }
  function wolOnlineLabel(row) {
    if (row && row.online === true) return '在线';
    if (row && row.online === false) return '离线';
    return '未知';
  }
  function wolHeader(body) {
    const table = body && tableForBody(body);
    const header = table && table.querySelector('thead tr');
    if (!header) return;
    header.replaceChildren();
    ['设备名称', 'MAC 地址', '接口', '在线状态', '操作'].forEach(label => {
      const th = element('th', '', label);
      th.scope = 'col';
      header.append(th);
    });
  }
  function renderWol(data) {
    const view = wolViewNode();
    if (!view) return;
    state.wolData = data;
    state.wolAvailable = wolCapabilityAvailable(data);
    const devices = wolDeviceList(data).rows.filter(row => row && typeof row === 'object').slice(0, 256);
    const unavailable = view.querySelector('[data-wol-unavailable]') ||
      optionalId('wol-unavailable') || optionalId('wol-capability');
    if (unavailable) {
      unavailable.textContent = state.wolAvailable
        ? ''
        : (DEMO ? '本地演示未连接真实设备；网络唤醒不会发送到路由器。' : wolReason(data));
      unavailable.hidden = state.wolAvailable;
    }
    view.classList.toggle('is-unavailable', !state.wolAvailable);
    const body = wolBody();
    if (body) {
      wolHeader(body);
      body.replaceChildren();
      if (!devices.length) {
        emptyRow(body, 5, state.wolAvailable ? '暂无可唤醒的设备。请先在 LAN 1 添加并启用 DHCP 静态分配。' : '暂无法发送网络唤醒请求。');
      } else {
        devices.forEach(row => {
          const tr = document.createElement('tr');
          const mac = wolDeviceMac(row);
          const wake = element('button', 'button button-small', '立即唤醒');
          wake.type = 'button';
          wake.setAttribute('data-wol-action', 'wake');
          wake.setAttribute('data-wol-mac', mac);
          wake.setAttribute('data-wol-id', wolDeviceId(row));
          wake.disabled = !validMac(mac) || !state.wolAvailable;
          wake.addEventListener('click', () => sendWol(mac));
          tr.setAttribute('data-wol-id', wolDeviceId(row));
          const action = element('td');
          action.append(wake);
          tr.append(deviceNameCell(wolDeviceName(row)), cell(mac || '—', 'mono'),
            cell(wolDeviceInterface(row), 'mono'), cell(wolOnlineLabel(row)), action);
          body.append(tr);
        });
      }
    }
    const control = wolTargetControl();
    if (control && control.tagName === 'select') {
      const selected = state.wolSelectedMac;
      control.replaceChildren();
      const placeholder = element('option', '', '请选择设备');
      placeholder.value = '';
      control.append(placeholder);
      devices.forEach(row => {
        const mac = wolDeviceMac(row);
        const option = element('option', '', wolDeviceName(row) + (mac ? ' · ' + mac : ''));
        option.value = mac;
        option.setAttribute('data-wol-mac', mac);
        option.disabled = !validMac(mac);
        control.append(option);
      });
      control.value = selected;
    }
    const status = wolNode(['wol-status', 'wol-result'], '[data-wol-status]');
    if (status && !status.textContent) status.textContent = state.wolAvailable
      ? '只可向上方列表中的 MAC 地址发送唤醒包。'
      : wolReason(data);
    syncWolControls();
  }
  function syncWolControls() {
    const blocked = Boolean(writeBlocked());
    const disabled = blocked || !state.wolReady || !state.wolAvailable || state.wolSending || !validMac(wolCurrentMac());
    wolSendButtons().forEach(button => { button.disabled = disabled; });
    wolRowButtons().forEach(button => {
      button.disabled = blocked || !state.wolReady || !state.wolAvailable || state.wolSending || !validMac(button.dataset.wolMac);
    });
    const control = wolTargetControl();
    if (control && control.tagName === 'select') control.disabled = blocked || !state.wolReady || !state.wolAvailable || state.wolSending;
  }
  async function loadWol() {
    if (!state.session || !state.session.authenticated || !online() || document.hidden || state.rebooting || state.writing || state.view !== 'wol') return;
    if (state.wolLoading) return;
    const epoch = state.epoch;
    const viewEpoch = ++state.viewEpoch;
    if (state.viewController) state.viewController.abort();
    const controller = new AbortController();
    state.viewController = controller;
    state.wolController = controller;
    state.wolLoading = true;
    const view = wolViewNode();
    if (view) view.classList.add('is-loading');
    $('view-loading').hidden = false;
    syncWolControls();
    try {
      const data = await api('wol', { signal: controller.signal });
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || state.view !== 'wol') return;
      if (!validWolResponse(data)) throw new ApiError('INVALID_RESPONSE', '网络唤醒响应缺少有效的 available/known_devices 数据。');
      state.wolReady = true;
      renderWol(data);
      if (!wolCapabilityAvailable(data)) state.wolReady = false;
    } catch (error) {
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || error.code === 'ABORTED') return;
      state.wolReady = false;
      state.wolData = null;
      state.wolAvailable = false;
      if (view) view.classList.add('is-unavailable');
      const unavailable = view && (view.querySelector('[data-wol-unavailable]') || optionalId('wol-unavailable'));
      if (unavailable) {
        unavailable.textContent = DEMO ? '本地演示未读取网络唤醒能力；不会生成替代设备。' : '未取得网络唤醒能力，未生成替代设备。' + describeError(error);
        unavailable.hidden = false;
      }
      handleError(error, '读取网络唤醒失败，发送已禁用');
    } finally {
      if (epoch === state.epoch && viewEpoch === state.viewEpoch) {
        state.wolLoading = false;
        state.wolController = null;
        state.viewController = null;
        if (view) view.classList.remove('is-loading');
        $('view-loading').hidden = true;
        syncWolControls();
      }
    }
  }
  async function sendWol(rowMac) {
    const blocked = writeBlocked();
    if (blocked || state.view !== 'wol' || !state.wolReady || !state.wolAvailable) {
      flash(blocked || '网络唤醒能力不可用或尚未读取完成，未发送请求。', 'warning');
      return false;
    }
    if (state.wolSending) return false;
    const mac = rowMac === undefined ? wolCurrentMac() : rowMac;
    if (!validMac(mac)) {
      flash('请选择设备返回的有效 MAC 地址，未发送网络唤醒请求。', 'warning');
      return false;
    }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    if (rowMac === undefined) state.wolSelectedMac = mac;
    state.wolSending = true;
    state.writing = true;
    syncWriteAccess();
    try {
      const result = await api('wol', { method: 'POST', body: { mac } });
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || state.view !== 'wol') return false;
      if (!result || result.sent !== true) throw new ApiError('WOL_NOT_SENT', '未能确认唤醒包已发出。请求未自动重发。');
      flash(DEMO ? '演示：已模拟唤醒，未发送唤醒包。' : '唤醒包已发送，请查看设备是否开机。', 'success');
      return true;
    } catch (error) {
      if (epoch === state.epoch && viewEpoch === state.viewEpoch) {
        if (error.code === 'ABORTED') return false;
        handleError(error, '网络唤醒失败，未自动重试');
      }
      return false;
    } finally {
      if (epoch === state.epoch) {
        state.wolSending = false;
        state.writing = false;
        syncWriteAccess();
      }
    }
  }
  function bindWolControls() {
    const control = wolTargetControl();
    if (control && !control.hasAttribute('data-wol-bound')) {
      control.setAttribute('data-wol-bound', '1');
      control.addEventListener('change', () => { state.wolSelectedMac = ''; syncWolControls(); });
      control.addEventListener('input', () => { state.wolSelectedMac = ''; syncWolControls(); });
    }
    const form = wolNode(['wol-form']);
    if (form && !form.hasAttribute('data-wol-bound')) {
      form.setAttribute('data-wol-bound', '1');
      form.addEventListener('submit', event => { event.preventDefault(); return sendWol(); });
    }
    wolSendButtons().forEach(button => {
      if (form && button.type === 'submit' && button.form === form) return;
      if (button.hasAttribute('data-wol-bound')) return;
      button.setAttribute('data-wol-bound', '1');
      button.addEventListener('click', event => { event.preventDefault(); return sendWol(); });
    });
  }

  function validConfig(key, data) {
    if (!data || typeof data !== 'object') return false;
    if (key === 'network') return data.wan && typeof data.wan === 'object' &&
      ['proto', 'username', 'ipaddr', 'netmask', 'gateway', 'macaddr'].every(field => typeof data.wan[field] === 'string') &&
      typeof data.wan.password_set === 'boolean' && typeof data.wan.peerdns === 'boolean' &&
      Array.isArray(data.wan.dns) && data.wan.dns.length <= MAX_INTERFACE_DNS && data.wan.dns.every(item => typeof item === 'string') &&
      data.lan && typeof data.lan.ipaddr === 'string' && typeof data.lan.netmask === 'string' &&
      typeof data.lan.macaddr === 'string';
    if (key === 'dns') {
      const mode = data.mode;
      const endpoint = value => mode === 'doh' ? validDnsHttps(value) : validDnsAddress(value);
      const rule = item => item && validDnsDomain(item.domain) &&
        ['forward', 'proxy'].includes(item.mode) && validDnsGroup(item.target);
      const override = item => item && validDnsDomain(item.domain) &&
        typeof item.ip === 'string' && validDNS(item.ip);
      return typeof data.enabled === 'boolean' && typeof data.primary === 'string' &&
        typeof data.secondary === 'string' && typeof data.block_aaaa === 'boolean' &&
        typeof data.dualstack === 'boolean' && typeof data.intercept === 'boolean' &&
        (!data.intercept || data.enabled && mode !== 'udp') &&
        DNS_LIST_FIELDS.every(([key, , , max]) => Array.isArray(data[key]) &&
          data[key].length <= max && data[key].every(validDnsListDomain)) &&
        DNS_LISTS.every(list => validDnsSubscriptions(data, list)) &&
        ['udp', 'multi', 'doh', 'proxy'].includes(mode) &&
        typeof data.force_proxy === 'boolean' && typeof data.serve_expired === 'boolean' &&
        data.upstream_port === 6053 && Number.isInteger(data.cache_size) &&
        data.cache_size >= 0 && data.cache_size <= 65535 &&
        (!data.enabled || (Boolean(data.primary) && endpoint(data.primary) &&
          (!data.secondary || endpoint(data.secondary)))) &&
        (!data.primary || endpoint(data.primary)) &&
        (!data.secondary || endpoint(data.secondary)) &&
        (data.upstreams === undefined ||
          Array.isArray(data.upstreams) && data.upstreams.length <=
            (['multi', 'doh'].includes(mode) ? 4 : 2) &&
          data.upstreams.every(item => typeof item === 'string' && endpoint(item)) &&
          new Set(data.upstreams.map(item => item.toLowerCase())).size === data.upstreams.length &&
          (!data.upstreams.length || data.upstreams[0] === data.primary) &&
          (!data.upstreams[1] || data.upstreams[1] === data.secondary)) &&
        Array.isArray(data.rules) && data.rules.length <= MAX_DNS_RULES && data.rules.every(rule) &&
        (data.overrides === undefined || Array.isArray(data.overrides) &&
          data.overrides.length <= MAX_DNS_OVERRIDES && data.overrides.every(override));
    }
    if (key === 'ntp') return validNtpConfig(data);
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
        ['credentials_set', 'username_set', 'password_set', 'token_set', 'token_id_set', 'token_key_set', 'update_url_set'].every(field => typeof item[field] === 'boolean') &&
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
    if (key === 'nat') {
      const rule = item => item && (item.id === undefined || typeof item.id === 'string' && /^[A-Za-z0-9_]{1,63}$/.test(item.id)) &&
        typeof item.name === 'string' && item.name.length > 0 && bytesOf(item.name) <= 80 &&
        typeof item.enabled === 'boolean' && ['tcp', 'udp', 'tcpudp'].includes(item.protocol) &&
        item.src_zone === 'wan' && typeof item.src_port === 'string' &&
        item.dest_zone === 'lan' && typeof item.dest_ip === 'string' &&
        typeof item.dest_port === 'string' && typeof item.reflection === 'boolean';
      return Array.isArray(data.rules) && data.rules.length <= 32 && data.rules.every(rule) &&
        data.dmz && typeof data.dmz.enabled === 'boolean' && typeof data.dmz.host === 'string' &&
        data.upnp && data.upnp.supported === false && data.upnp.installed === false &&
        data.upnp.status === 'unsupported' && typeof data.upnp.reason === 'string';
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
        typeof wan.gateway === 'string' && Array.isArray(wan.dns) && wan.dns.length <= MAX_INTERFACE_DNS && wan.dns.every(item => typeof item === 'string');
      const lanShape = lan && typeof lan.enabled === 'boolean' && typeof lan.mode === 'string' &&
        typeof lan.type === 'string' && typeof lan.interface === 'string' && typeof lan.prefix === 'string' &&
        (lan.ipaddr === undefined || typeof lan.ipaddr === 'string') && typeof lan.ra_bind === 'string' &&
        Array.isArray(lan.dns) && lan.dns.length <= MAX_INTERFACE_DNS && lan.dns.every(item => typeof item === 'string');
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
    if (key === 'wifi') return validWifiConfig(data);
    if (key === 'dhcp' || key === 'dhcp-static' || key === 'dhcp-blacklist' || key === 'dhcp-clients') {
      const server = item => item && typeof item.id === 'string' && typeof item.interface === 'string' &&
        typeof item.ipaddr === 'string' && typeof item.netmask === 'string' && typeof item.gateway === 'string' &&
        Array.isArray(item.dns) && item.dns.length <= MAX_INTERFACE_DNS && item.dns.every(validDNS) &&
        number(item.start) !== null && number(item.limit) !== null && typeof item.leasetime === 'string' && typeof item.disabled === 'boolean';
      const macEntries = items => Array.isArray(items) && items.length <= MAX_LEASES &&
        items.every(item => item && typeof item.mac === 'string' && validMac(item.mac) &&
          typeof item.disabled === 'boolean');
      const lease = item => item && ['id', 'name', 'mac', 'ip'].every(field => typeof item[field] === 'string') &&
        typeof item.disabled === 'boolean' && typeof item.netmask === 'string' &&
        (!item.netmask || validMask(item.netmask)) &&
        Array.isArray(item.dns) && item.dns.length <= 3 &&
        item.dns.every(value => typeof value === 'string' && validDNS(value)); // Display legacy DNS for explicit correction.
      return typeof data.disabled === 'boolean' && typeof data.leasetime === 'string' &&
        Array.isArray(data.leases) && data.leases.length <= MAX_LEASES && data.leases.every(lease) &&
        number(data.start) !== null && number(data.limit) !== null &&
        Array.isArray(data.servers) && data.servers.length >= 1 && data.servers.length <= MAX_DHCP_SERVERS && data.servers.every(server) &&
        data.blacklist && macEntries(data.blacklist.ipv4) && macEntries(data.blacklist.ipv6);
    }
    if (key === 'arp') return validArpConfig(data);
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
    const view = viewNode(key);
    if (!view) return;
    view.classList.add('is-loading');
    $('view-loading').hidden = false;
    if (['dhcp-clients', 'dhcp-blacklist'].includes(key)) {
      state.statusEpoch++;
      if (state.statusController) state.statusController.abort();
      state.statusPromise = null;
      state.statusController = null;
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
      const needsVlan = ['dhcp', 'static-routes', 'arp'].includes(key);
      const needsClients = key === 'dhcp-clients';
      const needsStatusNames = key === 'dhcp-blacklist';
      const needsNtp = key === 'system';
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
              needsStatusNames ? statusResponse() :
                needsNtp ? api('ntp', { signal: controller.signal }).catch(error => {
                  if (error.code === 'ABORTED' || authError(error)) throw error;
                  return { __ntpError: error };
                }) : Promise.resolve(null)
        ]);
      const [data, related] = key === 'static-routes' ? [responses[1], responses[0]] : responses;
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch) return;
      if (!validConfig(key, data)) throw new ApiError('INVALID_RESPONSE', '配置数据不完整或规模超出此轻量界面支持范围，保存已禁用。');
      if (needsClients && !validDhcpClientsStatus(related)) throw new ApiError('INVALID_RESPONSE', '设备未返回完整的 DHCP 客户端状态，快捷操作与保存已禁用。');
      if (needsStatusNames && related && Array.isArray(related.clients) && !validDhcpClientsStatus(related)) {
        throw new ApiError('INVALID_RESPONSE', '设备返回的 DHCP 客户端状态含有不受支持的状态值，设备名称匹配已停止。');
      }
      if (needsNtp) {
        if (related && !related.__ntpError && validConfig('ntp', related)) {
          state.config.ntp = related;
          renderNtp(related);
        } else {
          state.config.ntp = null;
          renderNtp({ available: false, reason: related && related.__ntpError ? describeError(related.__ntpError) : '设备返回的 NTP 能力数据不完整，编辑与保存已禁用。' });
        }
      }
      if (needsClients) {
        try {
          await readArpSnapshot(controller.signal);
        } catch (error) {
          if (error.code === 'ABORTED' || authError(error)) throw error;
          state.ready.delete('arp');
          state.arpAvailable = false;
          state.arpInterfaces = [];
          state.arpVlanInterfaces = [];
          state.arpRows = [];
        }
        if (epoch !== state.epoch || viewEpoch !== state.viewEpoch) return;
      }
      if (needsStatusNames) {
        if (validDhcpClientsStatus(related)) {
          state.status = related;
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
        state.config.vlan = vlan;
        if (key === 'arp') {
          state.arpVlanInterfaces = arpVlanInterfaces(state.config.vlan);
          if (arpCapabilityAvailable(data) &&
            (!state.arpVlanInterfaces.length ||
             !arpBackendInterfaces(data).some(item => state.arpVlanInterfaces.includes(item)))) {
            throw new ApiError('INVALID_RESPONSE', 'ARP 接口与端口VLAN的 LAN 接口没有安全交集，保存已禁用。');
          }
        }
      }
      state.config[key] = data;
      state.config[configAction(key)] = data;
      if (key === 'network') renderNetwork(data);
      if (key === 'dns') renderDns(data);
      if (key === 'ddns') renderDdns(data);
      if (key === 'nat') renderNat(data);
      if (key === 'vlan') renderVlan(data);
      if (key === 'ipv6') renderIPv6(data);
      if (key === 'static-routes') renderStaticRoutes(data);
      if (key === 'wifi') renderWifi(data);
      if (key === 'dhcp') renderDhcpServers(data);
      if (key === 'dhcp-static') renderDhcpStatic(data);
      if (key === 'dhcp-blacklist') renderDhcpBlacklist(data);
      if (needsClients) {
        state.status = related;
        state.statusError = '';
        renderStatus(related);
        renderDhcpClients(related);
        updateConnection();
      }
      if (key === 'firewall') renderFirewall(data);
      if (key === 'system') renderSystem(data);
      if (key === 'arp') renderArp(data);
      if (key === 'ddns' && !data.available) {
        state.dirty.delete(key);
        updateDirty(key);
        view.classList.add('is-unavailable');
        return;
      }
      if (key === 'arp' && !arpCapabilityAvailable(data)) {
        state.dirty.delete(key);
        updateDirty(key);
        view.classList.add('is-unavailable');
        return;
      }
      state.ready.add(key);
      state.dirty.delete(key);
      updateDirty(key);
      view.classList.remove('is-unavailable');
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
        $('ddns-unavailable').textContent = '未能读取完整的动态 DNS 设置，暂时无法添加或保存。';
        $('ddns-unavailable').hidden = false;
      }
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
    } catch (error) {
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || error.code === 'ABORTED') return;
      view.classList.add('is-unavailable');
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
  function setTrafficTab(name, focus = false) {
    name = trafficTabName(name);
    if (!['ipv4', 'ipv6', 'interfaces'].includes(name)) return;
    state.trafficTab = name;
    state.traffic.tab = name;
    const parts = initTrafficView();
    if (!parts) return;
    const panels = { ipv4: parts.devicePanel, ipv6: parts.ipv6Panel, interfaces: parts.interfacePanel };
    all('[data-traffic-tab]', parts.tabs).forEach(button => {
      const buttonName = trafficTabName(button.dataset.trafficTab);
      if (!panels[buttonName]) return;
      const active = buttonName === name;
      const panel = panels[buttonName];
      button.setAttribute('role', 'tab');
      button.setAttribute('aria-controls', panel.id);
      button.setAttribute('aria-selected', str(active));
      button.classList.toggle('is-active', active);
      button.tabIndex = active ? 0 : -1;
      panel.setAttribute('role', 'tabpanel');
      panel.setAttribute('aria-labelledby', button.id);
      panel.hidden = !active;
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
  const MAX_INTERFACE_DNS = 4;
  const INTERFACE_DNS_FIELDS = {
    'wan-dns': { view: 'network', label: '自定义 DNS', validator: validDNS },
    'ipv6-wan-dns': { view: 'ipv6', label: 'WAN DNS', validator: validUnicastIPv6 },
    'ipv6-lan-dns': { view: 'ipv6', label: 'LAN 通告 DNS', validator: validUnicastIPv6 }
  };
  function dnsField(id) {
    return INTERFACE_DNS_FIELDS[id] || { view: 'dhcp', label: 'DHCP 服务器 DNS', validator: validDhcpLeaseDNS };
  }
  function dnsAddressList(id) {
    const first = $(id);
    const row = nodeParent(first);
    const list = nodeParent(row);
    return list?.hasAttribute('data-dns-address-list') ? list : null;
  }
  function dnsAddressInputs(id) {
    const list = dnsAddressList(id);
    return list ? all('input', list) : [$(id)];
  }
  function updateDnsAddressList(id, disabled = $(id).disabled) {
    const inputs = dnsAddressInputs(id);
    inputs.forEach(input => {
      if (disabled && input === document.activeElement) input.blur();
      input.disabled = disabled;
    });
    const list = dnsAddressList(id);
    if (!list) return;
    const add = list.querySelector('[data-dns-add]');
    const lastRow = nodeParent(inputs.at(-1));
    if (nodeParent(add) !== lastRow) lastRow.append(add);
    add.disabled = disabled || inputs.length >= MAX_INTERFACE_DNS;
    inputs.slice(1).forEach((input, index) => {
      const suffix = '第 ' + (index + 2) + ' 个地址';
      input.setAttribute('aria-label', dnsField(id).label + ' ' + suffix);
      const remove = nodeParent(input).querySelector('[data-dns-remove]');
      remove.disabled = disabled;
      remove.title = '移除' + suffix;
      remove.setAttribute('aria-label', '移除' + dnsField(id).label + ' ' + suffix);
    });
  }
  function addDnsAddressInput(id, value = '') {
    const list = dnsAddressList(id);
    if (!list || dnsAddressInputs(id).length >= MAX_INTERFACE_DNS) return null;
    const row = element('div', 'dns-address-row');
    const input = makeInput('', 'text', value);
    input.placeholder = $(id).placeholder;
    input.maxLength = dnsField(id).view === 'dhcp' ? 15 : 45;
    input.spellcheck = false;
    input.setAttribute('aria-describedby', id + '-help');
    const remove = element('button', 'dns-address-button', '−');
    remove.type = 'button';
    remove.setAttribute('data-dns-remove', '');
    remove.addEventListener('click', () => {
      if (remove.disabled) return;
      const inputs = dnsAddressInputs(id);
      const next = inputs[inputs.indexOf(input) + 1] || inputs[inputs.indexOf(input) - 1];
      const add = list.querySelector('[data-dns-add]');
      if (nodeParent(add) === row) nodeParent(next).append(add);
      row.remove();
      updateDnsAddressList(id);
      next.focus({ preventScroll: true });
      if (input.value.trim()) markDirty(dnsField(id).view);
    });
    row.append(input, remove);
    list.append(row);
    updateDnsAddressList(id);
    return input;
  }
  function renderDnsAddressList(id, addresses) {
    const list = dnsAddressList(id);
    const first = $(id);
    if (list) {
      const add = list.querySelector('[data-dns-add]');
      if (nodeParent(add) !== nodeParent(first)) nodeParent(first).append(add);
      dnsAddressInputs(id).slice(1).forEach(input => nodeParent(input).remove());
    }
    const values = Array.isArray(addresses) ? addresses : [];
    first.value = values[0] || '';
    values.slice(1).forEach(value => addDnsAddressInput(id, value));
    updateDnsAddressList(id);
  }
  function collectDnsAddressList(id, validate = true) {
    const { view, label, validator } = dnsField(id);
    const values = [];
    const seen = new Set();
    for (const input of dnsAddressInputs(id)) {
      const value = input.value.trim();
      if (!value) continue;
      if (validate) {
        const tab = view === 'network' ? 'wan' : undefined;
        fail(validator(value), label + '每行只能填写一个有效' + (view === 'ipv6' ? '的单播 IPv6' : view === 'dhcp' ? '的 IPv4' : '的 IP') + '地址。', input, tab);
        const canonical = validIPv4(value) ? value : ipv6Words(value).join(':');
        fail(!seen.has(canonical), label + '地址不能重复。', input, tab);
        seen.add(canonical);
      }
      values.push(value);
    }
    return values;
  }
  function renderNetwork(data) {
    selectValue($('wan-proto'), data.wan.proto);
    const mtu = $('wan-mtu');
    mtu.dataset.auto = str(data.wan.mtu == null);
    mtu.value = str(data.wan.mtu ?? defaultWanMtu());
    $('wan-redial-enabled').checked = Boolean(data.wan.redial_enabled);
    inputValue('wan-redial-time', data.wan.redial_time ?? '04:30');
    closeRedialPicker();
    ['username', 'ipaddr', 'netmask', 'gateway'].forEach(key => inputValue('wan-' + key, data.wan[key]));
    $('wan-password').value = '';
    $('wan-password-clear').checked = false;
    $('wan-password-state').textContent = modeText(data.wan.password_set ? '已有密码不会显示。留空且不勾选清除可保留原密码。' : '设备尚未保存宽带密码。', data.wan.password_set ? '本地演示：仅模拟已保存密码的状态，不保存或回填真实密码。' : '本地演示：尚未模拟保存宽带密码，不会读取设备密码。');
    $('wan-peerdns').checked = Boolean(data.wan.peerdns);
    renderDnsAddressList('wan-dns', data.wan.dns);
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
        button.textContent = '克隆当前客户端 MAC';
        input.disabled = false;
        syncWriteAccess();
      }
    }
  }
  function defaultWanMtu() { return $('wan-proto').value === 'pppoe' ? 1492 : 1500; }
  function validRedialTime(value) { return /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(value); }
  function closeRedialPicker() {
    $('wan-redial-options').hidden = true;
    $('wan-redial-picker').setAttribute('aria-expanded', 'false');
  }
  function bindRedialPicker() {
    const clock = $('wan-redial-time'), toggle = $('wan-redial-picker');
    const hour = $('wan-redial-hour'), minute = $('wan-redial-minute');
    for (let i = 0; i < 60; i++) {
      const value = str(i).padStart(2, '0');
      if (i < 24) option(hour, value, value);
      option(minute, value, value);
    }
    toggle.addEventListener('click', () => {
      if (!$('wan-redial-options').hidden) return closeRedialPicker();
      [hour.value, minute.value] = (validRedialTime(clock.value) ? clock.value : '04:30').split(':');
      $('wan-redial-options').hidden = false;
      toggle.setAttribute('aria-expanded', 'true');
      hour.focus();
    });
    $('wan-redial-apply').addEventListener('click', () => {
      clock.value = hour.value + ':' + minute.value;
      markDirty('network');
      closeRedialPicker();
      clock.focus();
    });
    $('wan-redial-options').addEventListener('keydown', event => {
      if (event.key === 'Escape') { event.preventDefault(); closeRedialPicker(); toggle.focus(); }
    });
    clock.addEventListener('focus', closeRedialPicker);
  }
  function updateWANControls(blocked = Boolean(writeBlocked())) {
    const proto = $('wan-proto').value;
    all('.wan-pppoe').forEach(row => { row.hidden = proto !== 'pppoe'; all('input', row).forEach(input => { input.disabled = blocked || proto !== 'pppoe'; }); });
    all('.wan-static').forEach(row => { row.hidden = proto !== 'static'; all('input', row).forEach(input => { input.disabled = blocked || proto !== 'static'; }); });
    $('wan-password').disabled = blocked || proto !== 'pppoe' || $('wan-password-clear').checked;
    const redial = proto === 'pppoe' && $('wan-redial-enabled').checked;
    const row = $('wan-redial-time').closest('.wan-pppoe');
    if (row) row.hidden = !redial;
    if (!redial || blocked) closeRedialPicker();
    ['time', 'picker', 'hour', 'minute', 'apply'].forEach(id => { $('wan-redial-' + id).disabled = blocked || !redial; });
    updateDnsAddressList('wan-dns', blocked || $('wan-peerdns').checked);
  }
  function validDNS(value) {
    if (validIPv4(value)) {
      const first = Number(value.split('.')[0]);
      return first > 0 && first !== 127 && first < 224;
    }
    const words = ipv6Words(value);
    if (!validUnicastIPv6(value) || !words) return false;
    const loopback = words.slice(0, 7).every(word => word === 0) && words[7] === 1;
    const linkLocal = (words[0] & 0xffc0) === 0xfe80;
    const mappedIPv4 = words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff;
    return !loopback && !linkLocal && !mappedIPv4;
  }
  function validDhcpLeaseDNS(value) {
    return validIPv4(value) && validDNS(value);
  }
  function validDnsAddress(value) {
    return validDNS(value);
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
  function validDnsListDomain(value) {
    return validDnsDomain(value) && /[A-Za-z-]/.test(value) && !/[^A-Za-z0-9.-]/.test(value);
  }
  function validDnsListUrl(value) {
    if (typeof value !== 'string' || value.length > 512 || !value.startsWith('https://')) return false;
    const rest = value.slice(8);
    const host = rest.split(/[/?]/, 1)[0];
    const path = rest.slice(host.length);
    return validDnsListDomain(host) && /\.[a-z][a-z0-9-]*$/i.test(host) &&
      !/(?:^|\.)(?:localhost|local|lan|internal|onion|intranet|test|invalid|home\.arpa)$/i.test(host) &&
      !/[^A-Za-z0-9._~!$&()*+;=:%@/?-]|%(?![0-9a-f]{2})/i.test(path);
  }
  function validDnsSubscriptionName(value) {
    return typeof value === 'string' && value.trim() !== '' && bytesOf(value) <= 64 &&
      !/[\u0000-\u001f\u007f-\u009f]/.test(value);
  }
  function validDnsSubscriptions(data, list) {
    const rows = data[list + '_subscriptions'];
    const urls = data[list + '_urls'];
    if (rows === undefined) return Array.isArray(urls) && urls.length <= MAX_DNS_SUBSCRIPTIONS &&
      urls.every(validDnsListUrl) && new Set(urls).size === urls.length;
    return Array.isArray(rows) && rows.length <= MAX_DNS_SUBSCRIPTIONS && rows.every(row => row &&
      validDnsSubscriptionName(row.name) && validDnsListUrl(row.url) && typeof row.enabled === 'boolean' &&
      (row.count === null && row.updated_at === null || Number.isInteger(row.count) && row.count >= 0 && row.count <= 8192 &&
        Number.isSafeInteger(row.updated_at) && row.updated_at > 0 && row.updated_at <= 8640000000000)) &&
      new Set(rows.map(row => row.url)).size === rows.length;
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
    const dns = collectDnsAddressList('wan-dns');
    fail($('wan-peerdns').checked || dns.length > 0, '不使用上游 DNS 时，请填写至少一个自定义 DNS。', $('wan-dns'), 'wan');
    fail(validIPv4(value('lan-ipaddr')), 'LAN IPv4 地址格式不正确。', $('lan-ipaddr'), 'lan');
    fail(validMask(value('lan-netmask')), 'LAN 子网掩码必须连续，支持 /1 至 /30。', $('lan-netmask'), 'lan');
    const wanMac = value('wan-macaddr').toUpperCase();
    const lanMac = value('lan-macaddr').toUpperCase();
    fail(!wanMac || validMac(wanMac), 'WAN MAC 地址须为有效的单播 MAC。留空会取消自定义。', $('wan-macaddr'), 'wan');
    fail(!lanMac || validMac(lanMac), 'LAN MAC 地址须为有效的单播 MAC。留空会取消自定义。', $('lan-macaddr'), 'lan');
    fail(!(wanMac && lanMac && wanMac === lanMac), 'WAN 与 LAN MAC 地址相同，请修改其中一项或留空。', $('lan-macaddr'), 'lan');
    const wan = {
      proto, username: value('wan-username'), password: proto === 'pppoe' && !$('wan-password-clear').checked ? $('wan-password').value : '',
      password_clear: proto === 'pppoe' && $('wan-password-clear').checked, ipaddr: value('wan-ipaddr'), netmask: value('wan-netmask'), gateway: value('wan-gateway'), macaddr: wanMac, dns, peerdns: $('wan-peerdns').checked
    };
    const saved = state.config.network?.wan || {};
    const mtu = value('wan-mtu'), max = defaultWanMtu();
    if ('mtu' in saved || $('wan-mtu').dataset.auto === 'false') {
      fail(!mtu || (/^\d{4}$/.test(mtu) && Number(mtu) >= 1280 && Number(mtu) <= max), 'MTU 请填写 1280–' + max + ' 之间的整数，或留空使用默认值。', $('wan-mtu'), 'wan');
      wan.mtu = !mtu || ($('wan-mtu').dataset.auto === 'true' && Number(mtu) === max) ? null : Number(mtu);
    }
    if (proto === 'pppoe' && ('redial_enabled' in saved || $('wan-redial-enabled').checked)) {
      wan.redial_enabled = $('wan-redial-enabled').checked;
      if (wan.redial_enabled) {
        wan.redial_time = value('wan-redial-time');
        fail(validRedialTime(wan.redial_time), '重拨时间请按 24 小时制填写，例如 04:30。', $('wan-redial-time'), 'wan');
      }
    }
    return { wan, lan: { ipaddr: value('lan-ipaddr'), netmask: value('lan-netmask'), macaddr: lanMac } };
  }

  function element(tag, className = '', content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = str(content);
    if (tag === 'button' && className.includes('table-action-button') &&
        ['编辑', '删除', '立即更新', '加入列表', '更新条目', '取消'].includes(content)) {
      setRowIcon(node, content);
    }
    return node;
  }
  function setRowIcon(button, action) {
    const check = 'M3.5 12l5.5 5.5L20.5 6';
    const paths = {
      '编辑': 'M3 21h18M4 18l1-5L15.4 2.6a2.1 2.1 0 0 1 3 0l1 1a2.1 2.1 0 0 1 0 3L9 17l-5 1ZM13.5 4.5l4 4M5 13l4 4',
      '删除': 'M3 6h18M9 6V3h6v3M5.5 9l1 11a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1l1-11M10 10v7m4-7v7',
      '立即更新': 'M20 5v5h-5M4 19v-5h5M4.6 9A8 8 0 0 1 20 10M19.4 15A8 8 0 0 1 4 14',
      '加入列表': check,
      '更新条目': check,
      '保存订阅': check,
      '取消': 'M4.5 4.5l15 15M19.5 4.5l-15 15'
    };
    const icon = svgNode('svg', { viewBox: '0 0 24 24', width: 20, height: 20, fill: 'none',
      stroke: 'currentColor', 'stroke-width': 1.85, 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
      'aria-hidden': 'true', focusable: 'false' });
    icon.append(svgNode('path', { d: paths[action] }));
    button.setAttribute('data-row-icon', action);
    button.title = action;
    button.replaceChildren(icon, element('span', 'row-icon-label', action));
  }
  function hasInlineEditor(view) {
    return view === 'arp' ? Boolean(state.arpEditing || optionalId('arp-entry-editor')?.hidden === false) :
      Boolean(state.inlineEditors?.[view]);
  }
  function canOpenInlineEditor(view) {
    if (!hasInlineEditor(view)) return true;
    flash('请先完成或取消正在编辑的条目。', 'warning');
    return false;
  }
  function inlineAction(label, className, handler) {
    const button = element('button', 'table-action-button ' + className, label);
    button.type = 'button';
    button.addEventListener('click', handler);
    return button;
  }
  function openConfigRowEditor({ view, entry, rows, adding, body, addButton, controls, validate, render, empty, focus }) {
    if (writeBlocked() || !state.ready.has(view) || !body || !canOpenInlineEditor(view)) return;
    const { row } = entry;
    const initial = controls.map(control => control.value);
    state.inlineEditors[view] = entry;
    const close = committed => {
      delete state.inlineEditors[view];
      controls.forEach((control, index) => {
        if (!committed && initial[index] !== undefined) control.value = initial[index];
        control.removeAttribute('data-inline-field');
      });
      if (adding && !committed) row.remove();
      else render(entry);
      empty();
      (adding ? addButton : row.querySelector('.table-edit-toggle'))?.focus({ preventScroll: true });
    };
    const actions = element('div', 'config-row-actions');
    actions.append(inlineAction(adding ? '加入列表' : '更新条目', 'table-edit-toggle', () => {
      if (writeBlocked() || !state.ready.has(view) || state.inlineEditors[view] !== entry) return;
      try {
        validate(adding ? [...rows, entry] : rows);
      } catch (error) { flash(error.message, 'error'); return; }
      if (adding) { rows.push(entry); body.append(row); }
      close(true);
      markDirty(view);
    }), inlineAction('取消', '', () => close(false)));
    row.classList.add('inline-entry-editor');
    row.replaceChildren();
    controls.forEach(control => { control.setAttribute('data-inline-field', ''); });
    [...controls, actions].forEach(control => {
      const td = element('td'); td.append(control); row.append(td);
    });
    if (adding) { body.prepend(row); empty(); }
    focus.focus();
  }
  function makeStatusToggle(enabled, label = '状态') {
    const button = element('button', 'table-action-button table-status-toggle', enabled ? '启用' : '停用');
    button.type = 'button';
    button.setAttribute('role', 'button');
    button.setAttribute('data-status-label', label.replace(/^(启用|停用)\s*/, ''));
    button.tabIndex = 0;
    setStatusToggle(button, enabled);
    return button;
  }
  function setStatusToggle(button, enabled) {
    button.value = enabled ? 'enabled' : 'disabled';
    const action = enabled ? '停用' : '启用';
    button.title = action;
    button.replaceChildren(element('span', 'row-icon-label', action));
    button.setAttribute('aria-label', action + ' ' + button.getAttribute('data-status-label'));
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
  function immediateDraftClear(view) {
    if (!['arp', 'static-routes', 'nat', 'dhcp', 'dhcp-static', 'dhcp-blacklist', 'ddns'].includes(view)) return true;
    if (!canOpenInlineEditor(view)) return false;
    if (!state.dirty.has(view) || view === 'dhcp-static' || view === 'dhcp-blacklist') return true;
    flash('请先保存尚未提交的更改，再操作已保存条目。', 'warning');
    return false;
  }
  function mergeDhcpRowChange(view, payload) {
    const baseline = state.config[view];
    const merge = (rows, before, after, savedKey, rowKey, updateEmpty) => {
      const previous = new Map(before.map(item => [savedKey(item), item]));
      const next = new Map(after.map(item => [savedKey(item), item]));
      for (let i = rows.length - 1; i >= 0; i--) {
        const row = rows[i];
        const key = rowKey(row);
        if (!previous.has(key)) continue;
        const saved = next.get(key);
        if (!saved) {
          row.row.remove();
          rows.splice(i, 1);
        } else if (previous.get(key).disabled !== saved.disabled) {
          setStatusToggle(row.enabled, !saved.disabled);
        }
      }
      updateEmpty();
    };
    if (view === 'dhcp-static') {
      merge(state.leaseRows, baseline.leases, payload.leases,
        item => item.id, row => row.id, updateEmptyLeases);
    } else {
      for (const family of ['ipv4', 'ipv6']) {
        merge(state.blacklistRows[family], baseline.blacklist[family], payload.blacklist[family],
          item => item.mac.toUpperCase(), row => row.originalMac, () => updateEmptyBlacklist(family));
      }
    }
    state.config[view] = payload;
  }
  async function commitImmediateToggle(view, payload, successMessage, reload = view) {
    const blocked = writeBlocked();
    if (blocked || state.view !== view || !state.ready.has(view)) { flash(blocked || '请先成功读取当前配置。', 'warning'); return false; }
    if (!immediateDraftClear(view)) return false;
    const preserveDraft = (view === 'dhcp-static' || view === 'dhcp-blacklist') && state.dirty.has(view);
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    state.writing = true;
    syncWriteAccess();
    let saved = false;
    let requestStarted = false;
    try {
      fail(bytesOf(JSON.stringify(payload)) <= MAX_BODY, '配置超过 16,384 字节，未发送状态切换。');
      requestStarted = true;
      const result = await api(configAction(view), { method: 'POST', body: configWritePayload(view, payload) });
      if (epoch !== state.epoch) return false;
      requireApplied(result);
      if (viewEpoch !== state.viewEpoch || state.view !== view) return false;
      saved = true;
      flash(modeText(successMessage, '演示状态已保存到本页内存，未写入真实设备。'), 'success');
      if (preserveDraft) mergeDhcpRowChange(view, payload);
      else state.dirty.delete(view);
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
        if (!preserveDraft && (saved || requestStarted) && reload && state.view === reload && viewEpoch === state.viewEpoch)
          await loadConfiguration(reload);
        scheduleStatus();
      }
    }
  }
  async function confirmImmediateDelete({
    view, scope, payload, current, successMessage, confirmation = {}, baselineClean = false, commit
  }) {
    const blocked = writeBlocked();
    if (blocked || !state.ready.has(view) || state.view !== view) {
      flash(blocked || '请先成功读取当前配置。', 'warning');
      return false;
    }
    if (!immediateDraftClear(view)) return false;
    if (baselineClean && state.dirty.has(view)) {
      flash('存在尚未保存的配置草稿；请先保存或刷新配置，再执行即时移除。', 'warning');
      return false;
    }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    const confirmed = await askConfirm({
      title: confirmation.title || '确认删除' + scope + '？',
      description: confirmation.description ||
        modeText('确认后将立即提交这一项的删除；不包含其他表单编辑。', '确认后只删除本页演示内存中的这一项，不会写入设备。'),
      summary: confirmation.summary || ['项目：' + scope, modeText('删除会立即应用到设备。', '本地演示仅更新内存。')],
      warning: confirmation.warning ||
        modeText('确认后立即提交一次；失败时不会自动重发。', '此操作仅在本页演示内存生效。'),
      confirm: confirmation.confirm || '确认删除',
      danger: true
    });
    if (!confirmed || epoch !== state.epoch || viewEpoch !== state.viewEpoch ||
      state.view !== view || !state.ready.has(view) || writeBlocked()) return false;
    if (baselineClean && state.dirty.has(view)) {
      flash('确认期间出现尚未保存的配置草稿；未发送移除请求。', 'warning');
      return false;
    }
    if (!current()) return false;
    return commit ? commit(payload, successMessage) : commitImmediateToggle(view, payload, successMessage);
  }
  function makeInput(id, type = 'text', value = '') {
    const input = element('input'); if (id) input.id = id; input.type = type; input.autocomplete = 'off';
    if (type !== 'password') input.value = str(value);
    else { input.autocomplete = 'new-password'; input.dataset.secret = 'true'; }
    return input;
  }
  function makeCheck(id, checked, label) {
    const input = makeInput(id, 'checkbox'); input.checked = Boolean(checked);
    if (id.endsWith('-enabled')) input.setAttribute('role', 'switch');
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
      addFormRow(panel, '端口状态', enabled.wrapper, 'LAN 1 必须保持启用；关闭其他端口并保存会断开该口的连接。', enabled.input.id);
      const vid = makeInput(prefix + '-vid', 'number', port.vid); vid.min = '1'; vid.max = '4094'; vid.step = '1';
      addFormRow(panel, 'VLAN ID', vid, '填写 1–4094。只有 LAN 1 与 LAN 2 可以共用同一个 VLAN ID。', vid.id);
      const ipaddr = makeInput(prefix + '-ipaddr', 'text', port.ipaddr); ipaddr.inputMode = 'decimal'; ipaddr.maxLength = 15;
      addFormRow(panel, 'IPv4 地址', ipaddr, 'LAN 1 和独立启用的 LAN 2 必填。WAN 地址、掩码都留空时保留现有上网配置；填写两栏会切换为固定 IP。', ipaddr.id);
      const netmask = makeInput(prefix + '-netmask', 'text', port.netmask); netmask.inputMode = 'decimal'; netmask.maxLength = 15;
      addFormRow(panel, '子网掩码', netmask, '填写 /1–/30 的连续掩码；须与地址一起填写。不同 VLAN 的已配置 IPv4 网段不得重叠。', netmask.id);
      const macaddr = makeInput(prefix + '-macaddr', 'text', port.macaddr); macaddr.maxLength = 17; macaddr.spellcheck = false; macaddr.placeholder = '留空取消自定义 MAC';
      addFormRow(panel, 'MAC 地址', macaddr, '启用且独立配置的接口，留空保存会取消自定义 MAC。', macaddr.id);
      const sharedNote = element('div', 'inset-note vlan-shared-note',
        'LAN 2 与 LAN 1 共用一个 VLAN，并使用 LAN 1 的地址、掩码和 MAC。请在 LAN 1 修改这些值。');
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
    renderDnsAddressList('ipv6-wan-dns', wan.dns);
    selectValue($('ipv6-lan-mode'), lan.mode);
    selectValue($('ipv6-lan-type'), lan.type);
    inputValue('ipv6-lan-interface', lan.interface);
    selectValue($('ipv6-lan-prefix'), lan.prefix);
    inputValue('ipv6-lan-ipaddr', lan.ipaddr);
    inputValue('ipv6-lan-ra-bind', lan.ra_bind);
    renderDnsAddressList('ipv6-lan-dns', lan.dns);
    setIPv6Tab(state.ipv6Tab);
    updateIPv6Controls();
  }
  function setIPv6Tab(name, focus = false) {
    if (!['wan', 'lan'].includes(name)) return;
    state.ipv6Tab = name;
    ['wan', 'lan'].forEach(value => {
      const tab = optionalId('ipv6-tab-' + value);
      const panel = optionalId('ipv6-' + value + '-panel');
      if (!tab || !panel) return;
      const active = value === name;
      tab.setAttribute('role', 'tab');
      tab.setAttribute('aria-controls', panel.id);
      tab.setAttribute('aria-selected', str(active));
      tab.tabIndex = active ? 0 : -1;
      tab.classList.toggle('is-active', active);
      panel.setAttribute('role', 'tabpanel');
      panel.setAttribute('aria-labelledby', tab.id);
      panel.hidden = !active;
      if (active && focus) tab.focus();
    });
  }
  function updateIPv6Controls(blocked = Boolean(writeBlocked()) || !state.ready.has('ipv6')) {
    const wanEnabled = $('ipv6-wan-enabled').checked;
    const lanEnabled = $('ipv6-lan-enabled').checked;
    const staticMode = $('ipv6-wan-mode').value === 'static';
    ['ipv6-wan-interface', 'ipv6-wan-mode', 'ipv6-wan-prefix', 'ipv6-wan-duid'].forEach(id => {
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
    ['ipv6-lan-mode', 'ipv6-lan-type', 'ipv6-lan-interface', 'ipv6-lan-prefix', 'ipv6-lan-ra-bind'].forEach(id => {
      $(id).disabled = blocked || !lanEnabled;
    });
    all('.ipv6-lan-static').forEach(row => {
      row.hidden = !staticLan;
      all('input', row).forEach(input => { input.disabled = blocked || !lanEnabled || !staticLan; });
    });
    updateDnsAddressList('ipv6-wan-dns', blocked || !wanEnabled);
    updateDnsAddressList('ipv6-lan-dns', blocked || !lanEnabled);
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
        fail(/^(?:0|[1-9]\d{0,2})$/.test(wanPrefixlen) && Number(wanPrefixlen) <= 128, '静态 WAN IPv6 前缀长度须填写 1–128。', $('ipv6-wan-prefixlen'));
        fail(!wanGateway || validUnicastIPv6(wanGateway), 'WAN IPv6 网关应为空或有效的单播地址。', $('ipv6-wan-gateway'));
      } else {
        fail(!wanAddress || validUnicastIPv6(wanAddress), 'WAN IPv6 地址格式无效。', $('ipv6-wan-ipaddr'));
        fail(!wanPrefixlen || /^(?:0|[1-9]\d{0,2})$/.test(wanPrefixlen) && Number(wanPrefixlen) <= 128, 'WAN IPv6 前缀长度应为 0–128 或留空。', $('ipv6-wan-prefixlen'));
        fail(!wanGateway || validUnicastIPv6(wanGateway), 'WAN IPv6 网关格式无效。', $('ipv6-wan-gateway'));
      }
    }
    const wanDNS = collectDnsAddressList('ipv6-wan-dns', wanEnabled);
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
    const lanDNS = collectDnsAddressList('ipv6-lan-dns', lanEnabled);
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
    delete state.inlineEditors['static-routes'];
    $('routes-editor').replaceChildren();
    state.routeRows = [];
    const tableWrap = element('div', 'table-scroll route-editor-scroll');
    tableWrap.tabIndex = 0;
    tableWrap.setAttribute('role', 'region');
    tableWrap.setAttribute('aria-label', '静态路由表格滚动区域');
    const table = element('table', 'data-table route-editor-table');
    const head = element('thead');
    const header = element('tr');
    ['地址族', '目标地址', '子网掩码 / 前缀长度', '网关', '优先级', '接口', '操作'].forEach(label => {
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
    if (!state.routeRows.length && !state.inlineEditors?.['static-routes']) {
      const row = element('tr', 'route-empty');
      const empty = cell('暂无静态路由。点击“添加路由”开始配置。', 'table-empty');
      empty.colSpan = 7;
      row.append(empty);
      state.routeEditorBody.append(row);
    }
  }
  function appendRoute(route = {}, existing = false, adding = false) {
    const index = ++state.routeCounter;
    const row = element('tr', 'route-editor-table-row');
    const active = makeStatusToggle(route.enabled !== false, '静态路由状态');
    const family = makeSelect('route-' + index + '-family', [['ipv4', 'IPv4'], ['ipv6', 'IPv6']], route.family || 'ipv4');
    family.setAttribute('aria-label', '静态路由地址族');
    const updateFamilyLayout = () => { row.dataset.family = family.value; };
    family.addEventListener('change', updateFamilyLayout);
    updateFamilyLayout();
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
    const remove = element('button', 'table-action-button remove-route table-delete-toggle', '删除'); remove.type = 'button';
    remove.setAttribute('aria-label', '删除静态路由 ' + (str(route.target) || '新规则'));
    const actions = element('div', 'config-row-actions route-row-actions');
    const entry = {
      id: str(route.id), family, target, mask, gateway, metric, interface: iface,
      enabled: active, originalInterface, existingRoute: existing, row
    };
    const render = () => {
      row.classList.remove('inline-entry-editor');
      updateFamilyLayout();
      const interfaceLabel = state.routeInterfaces.find(([name]) => name === iface.value)?.[1];
      const td = element('td'); td.append(actions);
      row.replaceChildren(cell(family.value === 'ipv6' ? 'IPv6' : 'IPv4'), cell(target.value, 'mono'),
        cell(mask.value, 'mono'), cell(gateway.value, 'mono'), cell(metric.value || '0'),
        cell(interfaceLabel || ('不可用：' + (iface.value || '未指定'))), td);
    };
    const open = isNew => openConfigRowEditor({ view: 'static-routes', entry, rows: state.routeRows,
      adding: isNew, body: state.routeEditorBody, addButton: $('add-route'),
      controls: [family, target, mask, gateway, metric, iface], validate: collectRoutes,
      render, empty: updateEmptyRoutes, focus: target });
    const edit = inlineAction('编辑', 'table-edit-toggle', () => open(false));
    actions.append(active, edit, remove);
    active.addEventListener('click', () => toggleStaticRouteStatus(entry));
    remove.addEventListener('click', async () => {
      if (!entry.id) {
        state.routeRows = state.routeRows.filter(item => item !== entry);
        row.remove();
        updateEmptyRoutes();
        return;
      }
      const baseline = state.config['static-routes'];
      const matches = baseline && Array.isArray(baseline.routes)
        ? baseline.routes.filter(item => item.id === entry.id) : [];
      if (matches.length !== 1) {
        flash('找不到唯一的已保存静态路由，未删除。请刷新核实。', 'warning');
        return;
      }
      const payload = { routes: baseline.routes.filter(item => item.id !== entry.id).map(item => ({
        id: item.id, family: item.family, target: item.target, mask: item.mask, gateway: item.gateway,
        metric: item.metric, interface: item.interface, enabled: item.enabled
      })) };
      void confirmImmediateDelete({
        view: 'static-routes', scope: '静态路由「' + (str(route.target) || '新规则') + '」',
        payload, successMessage: '静态路由已删除并保存。',
        current: () => state.routeRows.includes(entry) &&
          state.config['static-routes'].routes.filter(item => item.id === entry.id).length === 1
      });
    });
    if (adding) { open(true); return entry; }
    state.routeRows.push(entry);
    render();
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
  function collectRoutes(rows = state.routeRows) {
    fail(rows.length <= MAX_ROUTES, '最多支持 ' + MAX_ROUTES + ' 条静态路由。');
    const seen = new Set();
    const routes = rows.map(row => {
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
      fail(canonicalRouteTarget(family, target, mask), '请填写网段起始地址。例如，掩码为 255.255.255.0 时，可填 192.168.10.0。', row.target);
        const validGateway = !gateway || (family === 'ipv4' ? validIPv4(gateway) && gateway !== '0.0.0.0' && !gateway.startsWith('127.') &&
          Number(gateway.split('.')[0]) < 224 && gateway !== '255.255.255.255' : validUnicastIPv6(gateway));
      fail(validGateway, '网关可留空。填写时请使用与目标地址相同 IP 版本的单播地址。', row.gateway);
      const availableInterface = state.routeInterfaces.some(([name]) => name === iface);
      const unchangedDisabledInterface = row.enabled.value === 'disabled' && row.existingRoute && row.originalInterface === iface;
      fail(availableInterface || unchangedDisabledInterface,
        '新增或启用路由时请选择已启用的 WAN、LAN 1 或独立 LAN 2。已停用的旧路由可保留原接口。',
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

  function nextWifiId(prefix) {
    const ids = new Set([
      ...state.wifiRows.flatMap(row => row.original.interfaces.map(iface => iface.id)),
      ...state.wifiRows.flatMap(row => row.interfaces.map(iface => iface.original.id)),
      ...state.wifiCombinedRows.map(row => row.original.id)
    ]);
    let value;
    do { value = prefix + (++state.wifiCounter); } while (ids.has(value));
    return value;
  }
  function wifiBand(radio) {
    const band = str(radio && radio.band);
    if (/2[.,]?4|2g/i.test(band)) return '2g';
    if (/5g|5\s*ghz/i.test(band)) return '5g';
    return 'other';
  }
  function renderWifi(data) {
    $('wifi-radios').replaceChildren();
    state.wifiRows = [];
    state.wifiCombinedRows = Array.isArray(data.combined)
      ? data.combined.map(item => ({ original: clone(item), saved: clone(item), secretDraft: '', isNew: false })) : [];
    state.wifiCombinedActive = state.wifiCombinedRows.length > 0;
    const pairedIds = new Set(state.wifiCombinedRows.flatMap(row =>
      [row.original.interface_2g, row.original.interface_5g]));
    const tabs = element('div', 'tabs wifi-band-tabs');
    tabs.id = 'wifi-band-tabs';
    tabs.setAttribute('role', 'tablist');
    tabs.setAttribute('aria-label', '无线频段');
    const panels = element('div', 'wifi-band-panels');
    data.radios.forEach((radio, ri) => {
      const band = wifiBand(radio);
      const tab = element('button', 'tab', band === '2g' ? '2.4 GHz' :
        band === '5g' ? '5 GHz' : str(radio.band) || '无线电 ' + (ri + 1));
      tab.type = 'button'; tab.id = 'wifi-band-tab-' + radio.id;
      tab.dataset.wifiBandTab = radio.id; tab.setAttribute('role', 'tab');
      const bandPanel = element('section', 'wifi-band-panel');
      bandPanel.id = 'wifi-band-panel-' + radio.id;
      bandPanel.setAttribute('role', 'tabpanel');
      bandPanel.setAttribute('aria-labelledby', tab.id);
      const panel = element('article', 'panel');
      const heading = element('div', 'panel-heading');
      const title = element('div', 'panel-title-with-note');
      title.append(element('h2', '', str(radio.band) || '无线电 ' + (ri + 1)), element('span', 'wifi-radio-info', [radio.id, radio.htmode].filter(Boolean).join(' · ')));
      const add = element('button', 'button button-small', '＋ 添加 SSID');
      add.type = 'button';
      heading.append(title, add); panel.append(heading);
      const active = makeCheck('wifi-radio-' + ri + '-enabled', !radio.disabled, '启用此无线电');
      addFormRow(panel, '无线电状态', active.wrapper, '关闭并保存后，该频段的所有无线网络都会停止提供连接。', active.input.id);
      const channel = element('select'); channel.id = 'wifi-radio-' + ri + '-channel';
      option(channel, 'auto', '自动选择');
      const channels = /2[.,]?4|2g/i.test(str(radio.band)) ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13] : [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];
      channels.forEach(value => option(channel, value, '信道 ' + value));
      selectValue(channel, radio.channel || 'auto', '信道 ');
      addFormRow(panel, '无线信道', channel, '不确定时可选自动。手动信道须符合当地法规和设备驱动限制。', channel.id);
      const country = makeInput('wifi-radio-' + ri + '-country', 'text', radio.country); country.maxLength = 2; country.spellcheck = false;
      addFormRow(panel, '国家 / 地区代码', country, '填写实际使用地的两位代码，例如中国大陆填 CN。00 为通用监管域，仍须遵守当地法规。', country.id);
      panel.append(element('div', 'panel-foot',
        '本页面暂不能设置发射功率、无线工作模式、信道带宽或单个无线网络的接入数量上限。'));
      const row = { original: radio, active: active.input, channel, country, interfaces: [], panel, add, tab, bandPanel };
      radio.interfaces.forEach((iface, ii) => {
        const prefix = 'wifi-' + ri + '-' + ii;
        const subheading = element('div', 'wifi-interface-heading');
        const ordinal = element('strong', '', '无线网络 ' + (ii + 1));
        subheading.append(ordinal, element('span', 'mono', iface.id));
        const pairedLabel = element('span', 'wifi-paired-note', '由双频合一管理');
        pairedLabel.hidden = !pairedIds.has(iface.id);
        const remove = element('button', 'table-action-button table-delete-toggle wifi-ap-remove', '移除');
        remove.type = 'button';
        remove.disabled = true;
        remove.title = '设备未确认可以删除此无线网络。';
        remove.setAttribute('aria-label', '移除无线网络 ' + (ii + 1));
        subheading.append(pairedLabel, remove); panel.append(subheading);
        const domNodes = [subheading];
        const ifaceActive = makeCheck(prefix + '-enabled', !iface.disabled, '启用此无线网络');
        domNodes.push(addFormRow(panel, '网络状态', ifaceActive.wrapper, '保存后仅启停此无线网络，保留已有配置。', ifaceActive.input.id));
        const ssid = makeInput(prefix + '-ssid', 'text', iface.ssid); ssid.maxLength = 32; ssid.spellcheck = false;
        domNodes.push(addFormRow(panel, '网络名称（SSID）', ssid, '显示在终端的 Wi-Fi 列表，限 UTF-8 1–32 字节；中文通常占多个字节。', ssid.id));
        const encryption = element('select'); encryption.id = prefix + '-encryption';
        option(encryption, 'psk2', 'WPA2-Personal（推荐兼容）'); option(encryption, 'sae-mixed', 'WPA2 / WPA3-Personal 混合'); option(encryption, 'none', '开放网络（不安全）');
        selectValue(encryption, iface.encryption, '当前不受支持：');
        domNodes.push(addFormRow(panel, '安全模式', encryption, '优先兼容旧设备可选 WPA2；混合模式取决于固件和终端支持。', encryption.id));
        const key = makeInput(prefix + '-key', 'password'); key.maxLength = 64; key.placeholder = iface.key_set ? '留空保留已保存的密码' : '尚未保存密码，请设置';
        domNodes.push(addFormRow(panel, '无线密码', key, '密码不会回填。填写 UTF-8 8–63 字节，WPA2 也接受 64 个十六进制字符；留空可保留有效旧密码。', key.id));
        const macfilter = makeSelect(prefix + '-macfilter', [
          ['disable', '不筛选'], ['allow', '仅允许名单内设备'], ['deny', '禁止名单内设备']
        ], iface.macfilter || 'disable');
        domNodes.push(addFormRow(panel, 'MAC 筛选模式', macfilter, '只影响此无线网络的接入。终端使用随机 MAC 时，可能需要更新名单。', macfilter.id));
        const maclist = makeInput(prefix + '-maclist', 'text', (iface.maclist || []).join(', '));
        maclist.maxLength = 64 * 18; maclist.placeholder = 'AA:BB:CC:DD:EE:FF, …';
        domNodes.push(addFormRow(panel, 'MAC 地址名单', maclist, '最多填 64 个不同的单播 MAC 地址，多条用逗号或空格分开。', maclist.id));
        const scheduleNote = element('div', 'inset-note', '暂不能按时段自动切换 MAC 筛选。');
        domNodes.push(scheduleNote); panel.append(scheduleNote);
        const warning = element('div', 'notice notice-warning wifi-open-warning');
        domNodes.push(warning);
        warning.append(document.createTextNode('开放网络无加密，附近人员可能接入并读取未加密流量。保存开放模式会清除原密码。'));
        const ack = makeCheck(prefix + '-open-ack', false, '我了解风险，仍要启用此开放网络'); warning.append(ack.wrapper); panel.append(warning);
        const ifaceRow = { original: iface, saved: clone(iface), active: ifaceActive.input, ssid, encryption, key,
          macfilter, maclist, warning, ack: ack.input, pairedLabel, paired: pairedIds.has(iface.id),
          isNew: false, heading: subheading, ordinal, remove, domNodes };
        row.interfaces.push(ifaceRow);
        remove.addEventListener('click', () => {
          const stable = ifaceRow.saved;
          const id = stable.id;
          if (ifaceRow.isNew) return;
          const baseline = state.config.wifi;
          const baselineInterfaces = baseline && Array.isArray(baseline.radios)
            ? baseline.radios.flatMap(item => Array.isArray(item.interfaces) ? item.interfaces : [])
              .filter(item => item && item.id === id) : [];
          const baselinePaired = baseline && Array.isArray(baseline.combined) &&
            baseline.combined.some(pair => pair &&
              (pair.interface_2g === id || pair.interface_5g === id));
          void confirmImmediateDelete({
            view: 'wifi',
            scope: '无线网络「' + (ifaceRow.ssid.value.trim() || ifaceRow.original.ssid || id) + '」',
            payload: { remove_interfaces: [id] },
             current: () => state.wifiRows.includes(row) && row.interfaces.includes(ifaceRow) &&
               stable && stable.id === id && stable.removable === true &&
               !ifaceRow.paired && !ifaceRow.savedPairMember && state.config.wifi === baseline &&
               baselineInterfaces.length === 1 && !baselinePaired && !state.dirty.has('wifi'),
             baselineClean: true,
             successMessage: '无线网络已移除。'
          });
        });
        encryption.addEventListener('change', () => { key.value = ''; ack.input.checked = false; updateWifiControls(); });
        macfilter.addEventListener('change', () => updateWifiControls());
      });
      state.wifiRows.push(row);
      add.disabled = radio.interfaces.length >= 4;
      add.addEventListener('click', () => {
        if (writeBlocked() || !state.ready.has('wifi')) return;
        if (row.original.interfaces.length + row.interfaces.filter(item => item.isNew).length >= 4) {
          flash('每个 2.4 GHz / 5 GHz 无线电最多支持 4 个 SSID。', 'warning');
          return;
        }
        appendWifiApEditor(row);
        markDirty('wifi');
        updateWifiControls();
      });
      renumberWifiSsidSlots(row);
      [active.input, channel, country].forEach(control => control.addEventListener('change', () => markDirty('wifi')));
      tab.addEventListener('click', () => setWifiBandTab(radio.id));
      tab.addEventListener('keydown', event => {
        const index = state.wifiRows.findIndex(item => item.original.id === radio.id);
        let next;
        if (event.key === 'ArrowRight') next = (index + 1) % state.wifiRows.length;
        else if (event.key === 'ArrowLeft') next = (index + state.wifiRows.length - 1) % state.wifiRows.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = state.wifiRows.length - 1;
        if (next !== undefined && state.wifiRows.length) {
          event.preventDefault();
          setWifiBandTab(state.wifiRows[next].original.id, true);
        }
      });
      bandPanel.append(panel);
      tabs.append(tab); panels.append(bandPanel);
    });
    $('wifi-radios').append(tabs, panels);
    if (!data.radios.length) {
      const panel = element('article', 'panel');
      panel.append(element('div', 'table-empty', '设备暂未提供可管理的无线频段。'));
      panels.append(panel);
    } else {
      const defaultRadio = data.radios[0];
      if (!data.radios.some(radio => radio.id === state.wifiTab)) state.wifiTab = defaultRadio.id;
      setWifiBandTab(state.wifiTab);
    }
    renderWifiCombined();
    updateWifiControls();
  }
  function setWifiBandTab(id, focus = false) {
    const selected = state.wifiRows.find(row => row.original.id === id);
    if (!selected) return;
    state.wifiTab = id;
    state.wifiRows.forEach(row => {
      const active = row === selected;
      row.tab.setAttribute('aria-controls', row.bandPanel.id);
      row.tab.setAttribute('aria-selected', str(active));
      row.tab.classList.toggle('is-active', active);
      row.tab.tabIndex = active ? 0 : -1;
      row.bandPanel.hidden = !active;
      if (active && focus) row.tab.focus();
    });
  }
  function appendWifiApEditor(radio) {
    const index = radio.interfaces.length;
    const prefix = 'wifi-' + state.wifiRows.indexOf(radio) + '-' + index;
    const original = { id: nextWifiId('r3g_ap_'), ssid: '', encryption: 'psk2',
      key_set: false, disabled: false, macfilter: 'disable', maclist: [] };
    const heading = element('div', 'wifi-interface-heading');
    const pairedLabel = element('span', 'wifi-paired-note', '由双频合一管理');
    pairedLabel.hidden = true;
    const ordinal = element('strong', '', '无线网络 ' + (index + 1));
    const remove = element('button', 'table-action-button table-delete-toggle wifi-ap-remove', '移除');
    remove.type = 'button';
    remove.setAttribute('aria-label', '移除无线网络 ' + (index + 1));
    heading.append(ordinal, element('span', 'mono', '新 SSID · ' + original.id), pairedLabel, remove);
    radio.panel.append(heading);
    const domNodes = [heading];
    const active = makeCheck(prefix + '-enabled', true, '启用此无线网络');
    domNodes.push(addFormRow(radio.panel, '网络状态', active.wrapper, '保存后按此设置启用或停用新网络。', active.input.id));
    const ssid = makeInput(prefix + '-ssid', 'text'); ssid.maxLength = 32; ssid.spellcheck = false;
    domNodes.push(addFormRow(radio.panel, '网络名称（SSID）', ssid, '限 UTF-8 1–32 字节；中文通常占多个字节。', ssid.id));
    const encryption = makeSelect(prefix + '-encryption', [
      ['psk2', 'WPA2-Personal（推荐兼容）'], ['sae-mixed', 'WPA2 / WPA3-Personal 混合'],
      ['none', '开放网络（不安全）']
    ], 'psk2');
    domNodes.push(addFormRow(radio.panel, '安全模式', encryption, '优先兼容旧设备可选 WPA2；混合模式取决于固件和终端支持。', encryption.id));
    const key = makeInput(prefix + '-key', 'password'); key.maxLength = 64; key.placeholder = '请设置无线密码';
    domNodes.push(addFormRow(radio.panel, '无线密码', key, '密码不会回填。填写 UTF-8 8–63 字节，WPA2 也接受 64 个十六进制字符。', key.id));
    const macfilter = makeSelect(prefix + '-macfilter', [
      ['disable', '不筛选'], ['allow', '仅允许名单内设备'], ['deny', '禁止名单内设备']
    ], 'disable');
    domNodes.push(addFormRow(radio.panel, 'MAC 筛选模式', macfilter, '只影响此无线网络的接入。终端使用随机 MAC 时，可能需要更新名单。', macfilter.id));
    const maclist = makeInput(prefix + '-maclist', 'text'); maclist.maxLength = 64 * 18;
    maclist.placeholder = 'AA:BB:CC:DD:EE:FF, …';
    domNodes.push(addFormRow(radio.panel, 'MAC 地址名单', maclist, '最多填 64 个不同的单播 MAC 地址，多条用逗号或空格分开。', maclist.id));
    const scheduleNote = element('div', 'inset-note', '暂不能按时段自动切换 MAC 筛选。');
    domNodes.push(scheduleNote); radio.panel.append(scheduleNote);
    const warning = element('div', 'notice notice-warning wifi-open-warning');
    domNodes.push(warning);
    warning.append(document.createTextNode('开放网络无加密，附近人员可能接入并读取未加密流量。'));
    const ack = makeCheck(prefix + '-open-ack', false, '我了解风险，仍要启用此开放网络');
    warning.append(ack.wrapper); radio.panel.append(warning);
    const model = { original, saved: null, active: active.input, ssid, encryption, key, macfilter, maclist,
      warning, ack: ack.input, pairedLabel, paired: false, isNew: true, heading, ordinal, remove, domNodes };
    radio.interfaces.push(model);
    remove.addEventListener('click', () => {
      const epoch = state.epoch;
      const viewEpoch = state.viewEpoch;
      void confirmDynamicDelete({
        key: 'wifi',
        view: 'wifi',
        scope: '尚未保存的无线网络「' + (ssid.value.trim() || '新 SSID') + '」',
        epoch,
        viewEpoch,
        current: () => state.wifiRows.includes(radio) && radio.interfaces.includes(model) &&
          model.isNew === true && model.saved === null,
        remove: () => {
          radio.interfaces = radio.interfaces.filter(item => item !== model);
          domNodes.forEach(node => node.remove());
          renumberWifiSsidSlots(radio);
          updateWifiControls();
        }
      });
    });
    encryption.addEventListener('change', () => { key.value = ''; ack.input.checked = false; updateWifiControls(); });
    macfilter.addEventListener('change', () => updateWifiControls());
    ssid.focus();
  }
  function renumberWifiSsidSlots(radio) {
    radio.interfaces.forEach((iface, index) => {
      iface.ordinal.textContent = '无线网络 ' + (index + 1);
      iface.remove.setAttribute('aria-label', '移除无线网络 ' + (index + 1));
    });
  }
  function addWifiCombinedPair() {
    if (writeBlocked() || !state.ready.has('wifi') || state.wifiCombinedRows.length >= 4) return false;
    const claimed = new Set(state.wifiCombinedRows.flatMap(row =>
      [row.original.interface_2g, row.original.interface_5g]));
    const pick = band => state.wifiRows.filter(row => wifiBand(row.original) === band)
      .flatMap(row => row.interfaces)
      .find(iface => !iface.isNew && !claimed.has(iface.original.id));
    const two = pick('2g'); const five = pick('5g');
    if (!two || !five) {
      flash('两个频段都需要一个已保存且未配对的无线网络。请先单独保存新增网络。', 'warning');
      return false;
    }
    const macDraftChanged = iface => iface.macfilter.value !== (iface.original.macfilter || 'disable') ||
      iface.maclist.value.trim().split(/[\s,，]+/).filter(Boolean).map(value => value.toUpperCase()).join(',') !==
      (iface.original.maclist || []).map(value => value.toUpperCase()).join(',');
    if ([two, five].some(macDraftChanged)) {
      flash('所选网络有未保存的 MAC 名单。请先保存名单，再启用双频合一。', 'warning');
      return false;
    }
    state.wifiCombinedRows.push({ original: {
      id: nextWifiId('r3g_pair_'), interface_2g: two.original.id, interface_5g: five.original.id,
      ssid: two.ssid.value, encryption: two.encryption.value, key_set: false,
      disabled: !two.active.checked || !five.active.checked
     }, saved: null, secretDraft: '', openAcknowledged: false, isNew: true });
    state.wifiCombinedActive = true;
    markDirty('wifi');
    renderWifiCombined();
    updateWifiControls();
    return true;
  }
  function renderWifiCombined() {
    state.wifiCombinedRows.forEach(row => {
      if (!row.ssid) return;
      row.original.ssid = row.ssid.value;
      row.original.encryption = row.encryption.value;
      row.original.disabled = !row.active.checked;
      row.original.interface_2g = row.two.value;
      row.original.interface_5g = row.five.value;
      row.secretDraft = row.key.value;
      row.openAcknowledged = row.ack && row.ack.checked;
    });
    const panel = element('article', 'panel wifi-combined-panel');
    const host = optionalId('wifi-combined-slot') || $('wifi-radios');
    const previousPanel = host.querySelector('.wifi-combined-panel');
    if (previousPanel) previousPanel.remove();
    const heading = element('div', 'panel-heading');
    heading.append(element('h2', '', '双频合一网络'));
    const add = element('button', 'button button-small', '＋ 添加双频合一');
    add.type = 'button';
    add.id = 'wifi-combined-add';
    add.hidden = !state.wifiCombinedActive;
    add.disabled = !state.wifiRows.some(row => /2g|2\.4/i.test(row.original.band)) ||
      !state.wifiRows.some(row => /5g|5 ghz/i.test(row.original.band)) || state.wifiCombinedRows.length >= 4;
    const enabled = makeCheck('wifi-combined-enabled', state.wifiCombinedActive, '启用双频合一');
    heading.append(enabled.wrapper, add); panel.append(heading);
    state.wifiCombinedAdd = add;
    state.wifiCombinedEnable = enabled.input;
    panel.append(element('div', 'panel-foot',
      '最多 4 组，每组共用名称、加密方式和密码。各频段保留原有 MAC 名单，解除配对后可编辑。关闭双频合一并保存可解除配对，保留当前无线设置。'));
    const used = new Set(state.wifiCombinedRows.flatMap(row =>
      [row.original.interface_2g, row.original.interface_5g]));
    state.wifiCombinedRows.forEach((row, index) => {
      const original = row.original;
      const box = element('section', 'wifi-combined-entry');
      box.hidden = !state.wifiCombinedActive;
      const heading = element('div', 'wifi-interface-heading');
      heading.append(element('strong', '', '双频网络 ' + (index + 1)),
        element('span', 'mono', original.id));
      const remove = element('button', 'table-action-button table-delete-toggle wifi-ap-remove', '删除双频 SSID');
      remove.type = 'button';
      remove.disabled = true;
       remove.title = row.isNew
         ? '只从本页草稿移除未保存的双频 SSID；不会写入设备。'
         : original.removable === true
         ? '确认后删除此双频 SSID 及其 2.4/5 GHz 两个 AP；其他网络和设置不变。'
          : '设备未明确报告此双频 SSID 可删除；操作已禁用。';
       remove.setAttribute('aria-label', '删除双频 SSID ' + (index + 1) + '「' + (original.ssid || original.id) + '」');
      heading.append(remove);
      box.append(heading);
      const makeApSelect = (band, selected) => {
        const select = element('select');
        state.wifiRows.filter(item => wifiBand(item.original) === band).forEach(item => {
          item.original.interfaces.forEach(iface => {
            if (!used.has(iface.id) || iface.id === selected)
              option(select, iface.id, (iface.ssid || iface.id) + ' · ' + iface.id);
          });
        });
        select.value = selected;
        return select;
      };
      const two = makeApSelect('2g', original.interface_2g);
      const five = makeApSelect('5g', original.interface_5g);
      addFormRow(box, '2.4 GHz AP', two, '选择一个已保存且未加入其他组的 2.4 GHz 无线网络。', '');
      addFormRow(box, '5 GHz AP', five, '选择一个已保存且未加入其他组的 5 GHz 无线网络。', '');
      const ssid = makeInput('wifi-combined-' + index + '-ssid', 'text', original.ssid); ssid.maxLength = 32;
      addFormRow(box, '统一 SSID', ssid, '1–32 字节。', ssid.id);
      const encryption = makeSelect('wifi-combined-' + index + '-encryption', [
        ['psk2', 'WPA2-Personal'], ['sae-mixed', 'WPA2 / WPA3-Personal 混合'],
        ['none', '开放网络（不安全）']
      ], original.encryption);
      addFormRow(box, '统一安全模式', encryption, '两频 AP 共用安全模式。', encryption.id);
      const key = makeInput('wifi-combined-' + index + '-key', 'password');
      key.maxLength = 64; key.value = row.secretDraft || '';
      key.placeholder = original.key_set ? '留空保留已保存的配对密码' : '尚未保存密码，请设置';
      addFormRow(box, '统一无线密码', key, '新建加密配对须填写统一密码。已有配对可留空保留有效密码；密码不会回填。', key.id);
      const active = makeCheck('wifi-combined-' + index + '-enabled', !original.disabled, '启用此双频配对');
      addFormRow(box, '配对状态', active.wrapper, '保存后同时启停配对的两个无线网络；对应频段本身仍须启用。', active.input.id);
      const warning = element('div', 'notice notice-warning wifi-open-warning');
      warning.append(document.createTextNode('开放网络无加密，附近人员可能接入并读取未加密流量。保存开放模式会清除原密码。'));
      const ack = makeCheck('wifi-combined-' + index + '-open-ack', row.openAcknowledged === true,
        '我了解风险，仍要启用此开放双频网络');
      warning.append(ack.wrapper); box.append(warning);
          Object.assign(row, { two, five, ssid, encryption, key, active: active.input, warning, ack: ack.input, remove });
           remove.addEventListener('click', () => {
              if (row.isNew) {
                const epoch = state.epoch;
                const viewEpoch = state.viewEpoch;
                void confirmDynamicDelete({
                  key: 'wifi',
                  view: 'wifi',
                  scope: '尚未保存的双频 SSID「' + (ssid.value.trim() || original.ssid || original.id) + '」',
                  epoch,
                  viewEpoch,
                  current: () => state.wifiCombinedRows.includes(row) && row.isNew === true &&
                    row.original.id === original.id,
                  remove: () => {
                    state.wifiCombinedRows = state.wifiCombinedRows.filter(item => item !== row);
                    state.wifiCombinedActive = state.wifiCombinedRows.length > 0;
                    renderWifiCombined();
                    updateWifiControls();
                  }
                });
                return;
              }
            const stable = row.saved;
            if (!stable || stable.removable !== true) return;
            const id = stable.id;
            const baseline = state.config.wifi;
            void confirmImmediateDelete({
              view: 'wifi',
             scope: '双频合一网络「' + (ssid.value.trim() || original.ssid || id) + '」',
                 payload: { remove_combined: [id] },
                 current: () => state.wifiCombinedRows.includes(row) && row.isNew === false &&
                  row.saved === stable && stable.id === id && stable.removable === true &&
                  state.config.wifi === baseline && !state.dirty.has('wifi') &&
                  baseline && Array.isArray(baseline.combined) &&
                  baseline.combined.filter(pair => pair.id === id &&
                      pair.interface_2g === stable.interface_2g &&
                      pair.interface_5g === stable.interface_5g && pair.removable === true).length === 1 &&
                     baseline.combined.filter(pair => pair && pair.id === id).length === 1,
                  confirmation: {
                     title: '确认删除双频 SSID？',
                     description: '确认后将删除此配对 SSID，以及它对应的 2.4 GHz AP section 和 5 GHz AP section。两个 AP section 的 SSID、密码、安全与 MAC 名单配置都会一并删除。',
                     summary: ['双频 SSID：' + (ssid.value.trim() || original.ssid || id),
                       '2.4 GHz AP：' + stable.interface_2g, '5 GHz AP：' + stable.interface_5g],
                     warning: modeText('确认后立即删除列出的两个频段的无线网络，其他网络不受影响。结果不明时请先重新读取核对，勿重复删除。',
                       '仅删除本页演示内存中的此配对 SSID 和两个 AP；未操作真实设备。'),
                    confirm: '确认删除'
                  },
                  baselineClean: true,
                  successMessage: '双频 SSID 及其两个 AP 已删除。'
          });
       });
      [two, five].forEach(select => select.addEventListener('change', () => {
        original.key_set = false;
        row.openAcknowledged = false; ack.input.checked = false;
        markDirty('wifi');
        renderWifiCombined();
        updateWifiControls();
      }));
      ssid.addEventListener('input', () => { original.ssid = ssid.value; markDirty('wifi'); });
      active.input.addEventListener('change', () => { original.disabled = !active.input.checked; markDirty('wifi'); });
      key.addEventListener('input', () => { row.secretDraft = key.value; markDirty('wifi'); });
      encryption.addEventListener('change', () => {
        key.value = ''; row.secretDraft = ''; row.openAcknowledged = false; ack.input.checked = false;
        original.encryption = encryption.value; updateWifiControls();
      });
      ack.input.addEventListener('change', () => { row.openAcknowledged = ack.input.checked; markDirty('wifi'); });
      panel.append(box);
    });
    enabled.input.disabled = Boolean(writeBlocked()) || !state.ready.has('wifi');
    enabled.input.addEventListener('change', () => {
      if (writeBlocked() || !state.ready.has('wifi')) {
        enabled.input.checked = state.wifiCombinedRows.length > 0;
        return;
      }
      if (!enabled.input.checked) {
        state.wifiCombinedActive = false;
        markDirty('wifi');
        renderWifiCombined();
        updateWifiControls();
        return;
      }
      if (state.wifiCombinedRows.length) {
        state.wifiCombinedActive = true;
        markDirty('wifi');
        renderWifiCombined();
        updateWifiControls();
        return;
      }
      if (!addWifiCombinedPair()) {
        state.wifiCombinedActive = false;
        enabled.input.checked = false;
      }
    });
    add.addEventListener('click', () => { addWifiCombinedPair(); });
    host.append(panel);
  }
  function updateWifiControls(blocked = Boolean(writeBlocked())) {
    const claimed = new Set(state.wifiCombinedActive ? state.wifiCombinedRows.flatMap(row =>
      [row.original.interface_2g, row.original.interface_5g]) : []);
    const savedPairIds = new Set(state.config.wifi && Array.isArray(state.config.wifi.combined)
      ? state.config.wifi.combined.flatMap(pair => [pair.interface_2g, pair.interface_5g]) : []);
    const radios = optionalId('wifi-radios');
    if (radios) radios.hidden = state.wifiCombinedActive;
    const combinedSlot = optionalId('wifi-combined-slot');
    if (combinedSlot) combinedSlot.setAttribute('aria-label', state.wifiCombinedActive
      ? '双频合一设置，独立频段设置已隐藏' : '双频合一开关');
    state.wifiRows.forEach(radio => {
      const count = radio.original.interfaces.length + radio.interfaces.filter(item => item.isNew).length;
      const radioUnavailable = blocked || state.wifiCombinedActive;
      radio.active.disabled = radioUnavailable;
      radio.channel.disabled = radioUnavailable;
      radio.country.disabled = radioUnavailable;
      radio.add.disabled = radioUnavailable || count >= 4;
      radio.interfaces.forEach(iface => {
        const open = iface.encryption.value === 'none';
        iface.paired = claimed.has(iface.original.id);
         const unavailable = radioUnavailable || iface.paired;
         const removable = iface.saved && iface.saved.removable === true;
         const dirty = state.dirty.has('wifi');
         iface.savedPairMember = Boolean(iface.saved && savedPairIds.has(iface.saved.id));
         iface.pairedLabel.hidden = !iface.paired;
         iface.remove.disabled = unavailable ||
           (!iface.isNew && (!removable || iface.savedPairMember || dirty));
         iface.remove.title = iface.isNew
           ? '确认后只移除未保存的草稿，不会写入设备。'
           : dirty
             ? '请先保存或放弃未保存的无线设置，再移除此网络。'
             : iface.paired
             ? '此 AP 属于双频合一配对，请使用配对行的移除操作。'
            : iface.savedPairMember
              ? '此 AP 仍属于已保存双频配对；请使用配对行的移除操作，不能单独删除。'
            : !removable
              ? '设备未确认可以删除此无线网络。'
              : '确认后只移除此 AP；其他无线网络及设置不变。';
        iface.active.disabled = unavailable;
        iface.ssid.disabled = unavailable;
        iface.encryption.disabled = unavailable;
        iface.warning.hidden = !open || iface.paired;
        iface.key.disabled = unavailable || open;
        iface.ack.disabled = unavailable || !open;
        iface.macfilter.disabled = unavailable;
        iface.maclist.disabled = unavailable || iface.macfilter.value === 'disable';
      });
    });
    state.wifiCombinedRows.forEach(row => {
      const unavailable = blocked || !state.wifiCombinedActive;
      const removable = row.saved && row.saved.removable === true;
      const dirty = state.dirty.has('wifi');
      if (row.remove) {
        row.remove.disabled = unavailable || (!row.isNew && (!removable || dirty));
        row.remove.title = row.isNew
          ? '只从本页草稿移除此未保存双频配对；两个 AP 配置仍保留。'
          : dirty
          ? '请先保存或放弃未保存的无线设置，再删除双频网络。'
          : !removable
          ? '设备未明确报告此双频 SSID 可删除；操作已禁用。'
          : '确认后删除此双频 SSID 及两条频段 AP。';
      }
      [row.two, row.five, row.ssid, row.encryption, row.active].forEach(control => {
        if (control) control.disabled = unavailable;
      });
      if (row.key) row.key.disabled = unavailable || row.encryption.value === 'none';
      if (row.ack) row.ack.disabled = unavailable || row.encryption.value !== 'none';
      if (row.warning) row.warning.hidden = row.encryption.value !== 'none';
    });
    const combinedPanel = optionalId('wifi-combined-slot') &&
      optionalId('wifi-combined-slot').querySelector('.wifi-combined-panel');
    const combinedFoot = combinedPanel && combinedPanel.querySelector('.panel-foot');
    if (combinedFoot) combinedFoot.hidden = !state.wifiCombinedActive;
    const addCombined = state.wifiCombinedAdd;
    if (addCombined) {
      const available = band => state.wifiRows.filter(row => wifiBand(row.original) === band)
        .some(row => row.interfaces.some(iface => !iface.isNew && !claimed.has(iface.original.id)));
      addCombined.hidden = !state.wifiCombinedActive;
      addCombined.disabled = blocked || !state.wifiCombinedActive || state.wifiCombinedRows.length >= 4 ||
        !available('2g') || !available('5g');
      if (state.wifiCombinedEnable) state.wifiCombinedEnable.disabled =
        blocked || !state.ready.has('wifi') ||
        (!state.wifiCombinedRows.length && (!available('2g') || !available('5g')));
    }
  }
  function collectWifiMacList(iface) {
    const values = iface.maclist.value.trim().split(/[\s,，]+/).filter(Boolean).map(value => value.toUpperCase());
    fail(values.length <= 64 && values.every(validMac), 'MAC 名单最多 64 个有效单播地址。', iface.maclist);
    fail(new Set(values).size === values.length, 'MAC 名单不能包含重复地址。', iface.maclist);
    return values;
  }
  function collectWifi() {
    const combinedUsed = new Set();
    const combined = state.wifiCombinedActive ? state.wifiCombinedRows.map(row => {
      const source = row.original;
      const ssid = row.ssid.value;
      const encryption = row.encryption.value;
      const key = row.key.value;
      fail(bytesOf(ssid) >= 1 && bytesOf(ssid) <= 32 && !/[\u0000-\u001f\u007f]/.test(ssid),
        '双频合一 SSID 必须为 1–32 字节。', row.ssid);
      fail(['psk2', 'sae-mixed', 'none'].includes(encryption), '请选择受支持的双频安全模式。', row.encryption);
      const validKey = bytesOf(key) >= 8 && bytesOf(key) <= 63 &&
        !/[\u0000-\u001f\u007f]/.test(key) || encryption === 'psk2' && /^[a-fA-F0-9]{64}$/.test(key);
      fail(!key || validKey, '双频密码应为 8–63 字节，或 WPA2 的 64 位十六进制密钥。', row.key);
      fail(encryption === 'none' || Boolean(key) || source.key_set,
        '双频配对尚无可保留密码，请输入新密码。', row.key);
      fail(encryption !== 'none' || !row.active.checked || row.ack.checked,
        '请明确确认开放双频网络的安全风险。', row.ack);
      fail(!combinedUsed.has(row.two.value) && !combinedUsed.has(row.five.value),
        '同一 AP 不能属于多个双频配对。', row.two);
      combinedUsed.add(row.two.value); combinedUsed.add(row.five.value);
      return { id: source.id, interface_2g: row.two.value, interface_5g: row.five.value,
        ssid, encryption, key: encryption === 'none' ? '' : key, disabled: !row.active.checked };
    }) : [];
    const radios = state.wifiRows.map(radio => {
      const country = radio.country.value.trim().toUpperCase();
      fail(/^(?:[A-Z]{2}|00)$/.test(country), '请填写有效的两位国家代码，例如 CN 或 00。', radio.country);
      const channel = radio.channel.value;
      fail(channel === 'auto' || /^\d{1,3}$/.test(channel) && Number(channel) > 0, '无线信道必须为 auto 或正整数。', radio.channel);
      const interfaces = radio.interfaces.filter(iface => !combinedUsed.has(iface.original.id)).map(iface => {
        const ssid = iface.ssid.value;
        const encryption = iface.encryption.value;
        const key = encryption === 'none' ? '' : iface.key.value;
        fail(bytesOf(ssid) >= 1 && bytesOf(ssid) <= 32 && !/[\u0000-\u001f\u007f]/.test(ssid), 'SSID 必须为 1–32 字节，且不能含控制字符。', iface.ssid);
        fail(['psk2', 'sae-mixed', 'none'].includes(encryption), '请选择 WPA2、WPA2/WPA3 混合或明确确认的开放模式。', iface.encryption);
        const validKey = bytesOf(key) >= 8 && bytesOf(key) <= 63 && !/[\u0000-\u001f\u007f]/.test(key) || encryption === 'psk2' && /^[a-fA-F0-9]{64}$/.test(key);
        fail(!key || validKey, '无线密码应为 UTF-8 编码 8–63 字节；64 位密钥仅限 WPA2 十六进制格式。', iface.key);
        fail(encryption === 'none' || Boolean(key) || iface.original.key_set && iface.original.encryption !== 'none', '此无线网络尚无密码，请先设置密码。', iface.key);
        fail(encryption !== 'none' || !radio.active.checked || !iface.active.checked || iface.ack.checked, '请明确确认开放无线网络的安全风险。', iface.ack);
        return { id: str(iface.original.id), ssid, encryption, key, disabled: !iface.active.checked,
          macfilter: iface.macfilter.value, maclist: collectWifiMacList(iface) };
      });
      fail(radio.original.interfaces.length + radio.interfaces.filter(item => item.isNew).length <= 4,
        '每个 2.4 GHz / 5 GHz 无线电最多支持 4 个 SSID。');
      fail(!interfaces.some(iface => combinedUsed.has(iface.id)),
        '双频合一 AP 不能同时作为单独无线网络提交。');
      return { id: str(radio.original.id), channel, country, disabled: !radio.active.checked, interfaces };
    });
    const existing = new Set(state.wifiRows.flatMap(radio => radio.original.interfaces.map(iface => iface.id)));
    combined.forEach(item => fail(existing.has(item.interface_2g) && existing.has(item.interface_5g),
      '双频合一只能关联设备返回的现有 AP；新增 SSID 须先单独保存。'));
    return { radios, combined };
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
      if (row.name) displayDeviceName(row.name, blacklistDeviceName(row.mac.value));
    }));
  }
  function dhcpClientLease(data, client) {
    return data && Array.isArray(data.leases) && data.leases.find(lease =>
      !lease.disabled && lease.mac.toUpperCase() === client.mac.toUpperCase() && lease.ip === client.ip);
  }
  function dhcpClientHostIP(ip, data) {
    const lan = data && Array.isArray(data.servers) &&
      data.servers.find(server => ['lan', 'br-lan'].includes(server.interface));
    if (!lan || !validIPv4(ip) || !validIPv4(lan.ipaddr) || !validMask(lan.netmask)) return false;
    const ipNumber = value => value.split('.').reduce((total, part) => (total * 256 + Number(part)) >>> 0, 0);
    const address = ipNumber(ip); const router = ipNumber(lan.ipaddr); const mask = ipNumber(lan.netmask);
    const network = (router & mask) >>> 0; const broadcast = (network | ~mask) >>> 0;
    return ((address & mask) >>> 0) === network && address !== router && address !== network && address !== broadcast;
  }
  function validateDhcpClientPayload(data) {
    fail(data && Array.isArray(data.leases), '请先重新读取完整的 DHCP 配置。');
    fail(data.leases.length <= MAX_LEASES, '最多支持 ' + MAX_LEASES + ' 条静态租约。');
    fail(validConfig('dhcp', data), 'DHCP 配置不完整或规模超出支持范围，请重新读取配置。');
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
    return clone(state.config['dhcp-clients']);
  }
  function validDhcpLeaseDNSSlots(dns) {
    return dns.length <= 2 && dns.every(validDhcpLeaseDNS) && new Set(dns).size === dns.length;
  }
  function configWritePayload(view, data) {
    if (configAction(view) !== 'dhcp') return data;
    const payload = clone(data);
    const saved = state.config[view];
    for (const lease of payload.leases) {
      if (validDhcpLeaseDNSSlots(lease.dns)) continue;
      const old = lease.id && saved?.leases.find(item => item.id === lease.id);
      if (old && JSON.stringify(old.dns) === JSON.stringify(lease.dns)) delete lease.dns;
    }
    for (const server of payload.servers) {
      if (server.dns.every(validDhcpLeaseDNS)) continue;
      const old = saved?.servers.find(item => item.interface === server.interface);
      if (old && JSON.stringify(old.dns) === JSON.stringify(server.dns)) delete server.dns;
    }
    return payload;
  }
  function renderDhcpClients(data) {
    const body = $('dhcp-clients-body');
    const focused = state.dhcpClientRows.find(entry => entry.staticButton === document.activeElement ||
      entry.blacklistButton === document.activeElement || entry.arpButton === document.activeElement);
    const focusedAction = focused && (focused.staticButton === document.activeElement ? 'staticButton'
      : focused.blacklistButton === document.activeElement ? 'blacklistButton' : 'arpButton');
    body.replaceChildren();
    state.dhcpClientRows = [];
    if (!validDhcpClientsStatus(data)) {
      text('dhcp-clients-count', '—');
      emptyRow(body, 7, '尚无有效 DHCP 客户端状态，请重新打开此页。');
      return;
    }
    text('dhcp-clients-count', data.clients.length > 256 ? '前 256 / ' + data.clients.length : data.clients.length);
    const saved = state.config['dhcp-clients'];
    data.clients.slice(0, 256).forEach(client => {
      const row = element('tr');
      const savedLease = dhcpClientLease(saved, client);
      const isStatic = Boolean(savedLease) || client.status === 'static';
      const status = element('td');
      const tag = element('span', 'status-tag', isStatic ? '静态' : '动态');
      tag.title = '根据已保存的静态分配与设备返回的状态显示，不代表客户端在线。';
      status.append(tag);
      const name = deviceNameCell(client.name || '未命名设备', 'client-device');
      if (client.status === 'static' && !savedLease) {
        name.append(element('span', 'client-draft-note', '这是设备已有的静态分配，本页无法移除；请在原配置中管理。'));
      }
      const mac = client.mac.toUpperCase();
      const staticAction = isStatic ? 'remove-static' : 'add-static';
      const staticButton = element('button',
        isStatic ? 'table-action-button table-delete-toggle client-static-button client-static-remove' : 'table-action-button button button-small client-static-button',
        isStatic ? '移除静态分配' : '加入静态分配');
      const blacklistRule = saved && saved.blacklist.ipv4.find(rule => rule.mac.toUpperCase() === mac);
      const blacklistEnabled = Boolean(blacklistRule && !blacklistRule.disabled);
      const blacklistAction = blacklistEnabled ? 'remove-blacklist' : 'blacklist';
      const blacklistButton = element('button',
        blacklistEnabled ? 'table-action-button table-delete-toggle client-blacklist-button client-blacklist-remove' : 'table-action-button button button-small client-blacklist-button',
        blacklistEnabled ? '移除黑名单' : '加入黑名单');
      const arpButton = element('button', 'table-action-button button button-small client-arp-button', '加入ARP绑定');
      [staticButton, blacklistButton, arpButton].forEach(button => {
        button.type = 'button';
        button.setAttribute('aria-label', button.textContent + '：' + (client.name || client.ip || client.mac));
      });
      staticButton.setAttribute('data-dhcp-client-action', staticAction);
      blacklistButton.setAttribute('data-dhcp-client-action', blacklistAction);
      const actions = element('td', 'client-actions');
      const controls = element('div', 'client-quick-actions');
      // Keep the two action controls in a fixed DOM order so labels never move columns.
      controls.append(staticButton, blacklistButton, arpButton);
      actions.append(controls);
      row.append(status, name, cell(client.ip, 'mono'), cell(client.mac, 'mono'), cell(expiry(client.expires)), cell(str(client.interface).trim() || '—', 'mono'), actions);
      const entry = { client, row, staticButton, blacklistButton, arpButton, staticAction };
      staticButton.addEventListener('click', () => changeDhcpClient(entry, staticAction));
      blacklistButton.addEventListener('click', () => changeDhcpClient(entry, blacklistAction));
      arpButton.addEventListener('click', () => { void stageArpFromDhcpClient(entry); });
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
    const data = state.config['dhcp-clients'];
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
      entry.staticButton.title = staticReason || (entry.staticAction === 'remove-static' ? '确认后立即移除此静态分配，无需再次保存。' :
        sameMac ? '立即启用已有匹配静态分配，保留配置 ID、名称与 DNS 覆盖。' : '点击后立即保存此 MAC 与 IPv4 地址的静态分配。');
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
        ? '确认后立即移除此 IPv4 DHCP MAC 黑名单规则，无需再次保存。'
        : '点击后立即加入或重新启用 IPv4 DHCP MAC 黑名单规则，不是全流量封禁；不会添加 IPv6 或 DUID 规则。');
      const arpAvailability = arpClientEligibility(client);
      entry.arpButton.disabled = Boolean(blocked || !arpAvailability.ok);
      if (arpAvailability.kind === 'conflict') entry.arpButton.disabled = Boolean(blocked);
      if (arpAvailability.kind === 'bound') entry.arpButton.textContent = '移除ARP绑定';
      else entry.arpButton.textContent = '加入ARP绑定';
      entry.arpButton.setAttribute('aria-label', entry.arpButton.textContent + '：' + (client.name || client.ip || client.mac));
      entry.arpButton.classList.toggle('client-arp-remove', arpAvailability.kind === 'bound');
      entry.arpButton.classList.toggle('table-delete-toggle', arpAvailability.kind === 'bound');
      entry.arpButton.classList.toggle('button', arpAvailability.kind !== 'bound');
      entry.arpButton.classList.toggle('button-small', arpAvailability.kind !== 'bound');
      entry.arpButton.title = blocked ? '请先成功读取 DHCP 客户端与完整配置。' :
        arpAvailability.kind === 'bound'
          ? '已按已核验接口、精确 IPv4 和 MAC 匹配到条目；点击后先确认删除，再直接保存完整 ARP 配置。'
          : arpAvailability.reason || '点击后立即保存完整 ARP 配置；不需要额外确认。';
    });
  }
  async function changeDhcpClient(entry, action) {
    const blocked = writeBlocked();
    if (blocked) { flash(blocked, 'warning'); return; }
    const view = 'dhcp-clients';
    if (state.view !== view || state.viewLoading || !state.ready.has(view) || !state.dhcpClientRows.includes(entry)) return;
    if (state.statusError) { flash('客户端状态读取失败，请先刷新核实。未提交操作。', 'warning'); return; }
    const baseline = state.config[view];
    const client = entry.client;
    const mac = client.mac.toUpperCase();
    const ip = client.ip;
    const current = () => state.config[view] === baseline && !state.statusError &&
      state.dhcpClientRows.some(row => row.client.mac.toUpperCase() === mac && row.client.ip === ip);
    try {
      const payload = collectDhcpClients();
      fail(validConfig('dhcp', payload), '请先重新读取完整的 DHCP 配置。');
      fail(validMac(mac), '快捷操作需要有效的单播客户端 MAC 地址。');
      let successMessage;
      let scope;
      if (action === 'add-static') {
        fail(entry.staticAction === action, '此记录已标记为静态分配，请先核对设备配置。');
        fail(dhcpClientHostIP(ip, payload), '现有 DHCP 静态分配仅支持 LAN 1 子网内的可用 IPv4 地址，不能使用路由器、网络或广播地址。');
        const existing = payload.leases.find(lease => lease.mac.toUpperCase() === mac);
        fail(!existing || existing.ip === ip && existing.disabled, '已有静态分配使用相同 MAC 地址，不能重复添加。');
        fail(!payload.leases.some(lease => lease.ip === ip && lease.mac.toUpperCase() !== mac), '已有静态分配使用相同 IPv4 地址，不能重复添加。');
        if (existing) existing.disabled = false;
        else {
          fail(payload.leases.length < MAX_LEASES, '最多支持 ' + MAX_LEASES + ' 条静态租约。');
          const name = str(client.name).trim();
          payload.leases.push({
            id: '', name: name.length <= 63 && /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(name) ? name : '',
            mac, ip, netmask: '', disabled: false, dns: []
          });
        }
        successMessage = '静态分配已保存。';
      } else if (action === 'blacklist') {
        const existing = payload.blacklist.ipv4.find(rule => rule.mac.toUpperCase() === mac);
        fail(!existing || existing.disabled, '此 MAC 已在 IPv4 DHCP 黑名单中，不能重复添加。');
        if (existing) existing.disabled = false;
        else {
          fail(payload.blacklist.ipv4.length < MAX_LEASES, 'IPv4 DHCP 黑名单最多支持 ' + MAX_LEASES + ' 个 MAC 条目。');
          payload.blacklist.ipv4.push({ mac, disabled: false });
        }
        successMessage = 'IPv4 DHCP 黑名单规则已保存。';
      } else if (action === 'remove-static') {
        const matches = payload.leases.filter(lease => !lease.disabled && lease.mac.toUpperCase() === mac && lease.ip === ip);
        const lease = matches[0];
        fail(matches.length === 1 && lease.id && payload.leases.filter(item => item.id === lease.id).length === 1,
          '找不到唯一且有稳定 ID 的已保存静态分配；未删除。请刷新核实。');
        payload.leases.splice(payload.leases.indexOf(lease), 1);
        scope = '静态租约「' + (lease.name || mac) + ' · ' + ip + '」';
        successMessage = '静态分配已删除。';
      } else if (action === 'remove-blacklist') {
        const matches = payload.blacklist.ipv4.filter(item => item.mac.toUpperCase() === mac);
        fail(matches.length === 1 && !matches[0].disabled,
          '找不到唯一且启用的已保存 IPv4 DHCP 黑名单规则；未删除。请刷新核实。');
        payload.blacklist.ipv4.splice(payload.blacklist.ipv4.indexOf(matches[0]), 1);
        scope = 'IPv4 DHCP 黑名单「' + mac + '」';
        successMessage = 'IPv4 DHCP 黑名单规则已删除。';
      } else return;
      validateDhcpClientPayload(payload);
      if (scope) await confirmImmediateDelete({
        view, scope, payload, current, successMessage,
        confirmation: { description: modeText(
          '确认后将立即提交这一项的删除，无需在页底再次保存。',
          '确认后只删除本页演示内存中的这一项，无需再次保存，不会写入设备。') }
      });
      else await commitImmediateToggle(view, payload, successMessage);
    } catch (error) { flash(error.message, 'error'); }
  }

  function renderDhcpServers(data) {
    const activeId = state.dhcpActiveServer?.id.value;
    $('dhcp-servers').replaceChildren();
    $('dhcp-server-tabs').replaceChildren();
    state.dhcpServerRows = [];
    state.dhcpActiveServer = null;
    data.servers.forEach(server => appendDhcpServer(server));
    updateDhcpServerTabs(state.dhcpServerRows.find(server => server.id.value === activeId) || state.dhcpServerRows[0]);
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
    delete state.inlineEditors['dhcp-static'];
    const table = tableForBody($('leases-body'));
    replaceTableHeader(table, ['设备名称', 'MAC 地址', 'IPv4 地址', '子网掩码', '首选 DNS', '备选 DNS', '操作']);
    $('leases-body').replaceChildren(); state.leaseRows = [];
    data.leases.forEach(lease => appendLease(lease));
    updateEmptyLeases();
  }
  function renderDhcpBlacklist(data) {
    delete state.inlineEditors['dhcp-blacklist'];
    ['ipv4', 'ipv6'].forEach(family => {
      const body = $('blacklist-' + family + '-body');
      const table = tableForBody(body);
      replaceTableHeader(table, ['设备名称', 'MAC 地址', '操作']);
      body.replaceChildren();
      state.blacklistRows[family] = [];
      data.blacklist[family].forEach(entry => appendBlacklistRow(family, entry));
      updateEmptyBlacklist(family);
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
      updateDnsAddressList(server.dns.id, unavailable);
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
    if (!state.leaseRows.length && !state.inlineEditors?.['dhcp-static']) { const tr = element('tr', 'lease-empty'); const td = cell('尚无静态租约。点击“添加租约”为设备固定地址。'); td.colSpan = 7; tr.append(td); $('leases-body').append(tr); }
  }
  function appendLease(lease = {}, adding = false) {
    const row = element('tr');
    const name = makeInput('', 'text', lease.name); name.maxLength = 63; name.setAttribute('aria-label', '静态租约设备名称'); name.placeholder = '可选英文主机名';
    const mac = makeInput('', 'text', lease.mac); mac.maxLength = 17; mac.setAttribute('aria-label', '静态租约 MAC 地址'); mac.placeholder = 'AA:BB:CC:DD:EE:FF'; mac.spellcheck = false;
    const ip = makeInput('', 'text', lease.ip); ip.maxLength = 15; ip.setAttribute('aria-label', '静态租约 IPv4 地址'); ip.inputMode = 'decimal'; ip.placeholder = '192.168.8.10';
    const netmask = makeInput('', 'text', typeof lease.netmask === 'string' ? lease.netmask : ''); netmask.maxLength = 15;
    netmask.setAttribute('aria-label', '静态租约子网掩码');
    netmask.placeholder = '留空继承 DHCP';
    netmask.title = '留空沿用 LAN 1 掩码。自定义掩码只下发给此设备，不改变路由器接口。';
    const enabled = makeStatusToggle(lease.disabled !== true, '静态租约状态');
    const dnsValues = Array.isArray(lease.dns) ? lease.dns : [];
    const legacyDNS = !validDhcpLeaseDNSSlots(dnsValues);
    const dnsPrimary = makeInput('', 'text', dnsValues[0] || '');
    dnsPrimary.maxLength = 15;
    dnsPrimary.setAttribute('aria-label', '静态租约首选 DNS');
    dnsPrimary.title = '填一个可用 IPv4 地址；两栏均留空时使用路由器 DNS。';
    dnsPrimary.placeholder = '路由器 DNS';
    const dnsAlternate = makeInput('', 'text', dnsValues.slice(1).join(', '));
    dnsAlternate.maxLength = 15;
    dnsAlternate.setAttribute('aria-label', '静态租约备选 DNS');
    dnsAlternate.title = '可留空。请先填首选 DNS，再填一个不同的 IPv4 地址。';
    dnsAlternate.placeholder = '可留空';
    for (const field of [dnsPrimary, dnsAlternate]) {
      field.spellcheck = false;
      field.inputMode = 'decimal';
      field.addEventListener('paste', event => {
        const pasted = event.clipboardData?.getData('text');
        if (pasted && pasted.length > 15) {
          event.preventDefault();
          flash('每个 DNS 输入框只能填写一个 IPv4 地址。', 'warning');
        }
      });
    }
    const remove = element('button', 'table-action-button remove-lease table-delete-toggle', '删除'); remove.type = 'button';
    remove.setAttribute('aria-label', '删除静态租约 ' + (str(lease.name) || str(lease.mac) || '新规则'));
    const actions = element('div', 'config-row-actions lease-row-actions');
    const entry = { id: str(lease.id), name, mac, ip, netmask, enabled, dnsPrimary, dnsAlternate, legacyDNS, row };
    const render = () => {
      row.classList.remove('inline-entry-editor');
      const td = element('td'); td.append(actions);
      const currentDNS = [dnsPrimary.value.trim(), dnsAlternate.value.trim()];
      const primary = cell(currentDNS[0] || '路由器 DNS', 'mono');
      const alternate = cell(currentDNS[1] || '—', 'mono');
      if (!validDhcpLeaseDNSSlots(currentDNS.filter(Boolean))) {
        const note = '旧 DNS 可保持原样；如需修改，每栏只填一个 IPv4 地址。清空两栏可恢复使用路由器 DNS。';
        primary.title = primary.textContent + '。' + note;
        alternate.title = alternate.textContent + '。' + note;
        primary.append(element('span', 'lease-legacy-note', '旧配置'));
      }
      row.replaceChildren(deviceNameCell(name.value.trim()), cell(mac.value.trim().toUpperCase(), 'mono'),
        cell(ip.value.trim(), 'mono'), cell(netmask.value.trim() || '继承'),
        primary, alternate, td);
    };
    const open = isNew => openConfigRowEditor({ view: 'dhcp-static', entry, rows: state.leaseRows,
      adding: isNew, body: $('leases-body'), addButton: $('add-lease'),
      controls: [name, mac, ip, netmask, dnsPrimary, dnsAlternate], validate: collectDhcpStatic,
      render, empty: updateEmptyLeases, focus: name });
    const edit = inlineAction('编辑', 'table-edit-toggle', () => open(false));
    actions.append(enabled, edit, remove);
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
      if (!entry.id) {
        state.leaseRows = state.leaseRows.filter(item => item !== entry);
        row.remove();
        updateEmptyLeases();
        return;
      }
      const baseline = state.config['dhcp-static'];
      const matches = baseline && Array.isArray(baseline.leases) ? baseline.leases.filter(item =>
        item.id === entry.id && item.mac.toUpperCase() === entry.mac.value.trim().toUpperCase() &&
        item.ip === entry.ip.value.trim()) : [];
      if (matches.length !== 1) {
        flash('找不到唯一的已保存静态租约，未删除。请刷新核实。', 'warning');
        return;
      }
      const payload = clone(baseline);
      payload.leases = payload.leases.filter(item => item.id !== entry.id);
      void confirmImmediateDelete({
        view: 'dhcp-static',
        scope: '静态租约「' + (str(lease.name) || str(lease.mac) || '未命名') + '」',
        payload, successMessage: '静态租约已删除并保存。',
        current: () => state.config['dhcp-static'] === baseline && state.leaseRows.includes(entry) &&
          entry.mac.value.trim().toUpperCase() === matches[0].mac.toUpperCase() && entry.ip.value.trim() === matches[0].ip
      });
    });
    if (adding) { open(true); return entry; }
    state.leaseRows.push(entry);
    render();
    $('leases-body').append(row); updateEmptyLeases();
    return entry;
  }
  function appendDhcpServer(server = {}) {
    const index = ++state.dhcpServerCounter;
    let idValue = server.name || (server.id === 'lan_server' ? 'DHCP_1' : str(server.id));
    if (!idValue) {
      const used = new Set(state.dhcpServerRows.map(item => item.id.value.trim()));
      let number = state.dhcpServerRows.length + 1;
      while (used.has('DHCP_' + number)) number++;
      idValue = 'DHCP_' + number;
    }
    const panel = element('div', 'dhcp-server-panel');
    const remove = server.id ? element('button', 'table-action-button remove-lease table-delete-toggle', '删除服务')
      : element('button', 'dhcp-cancel-add', '取消添加');
    remove.type = 'button';
    const prefix = 'dhcp-server-' + index;
    panel.id = prefix + '-panel';
    panel.setAttribute('role', 'tabpanel');
    const id = makeInput(prefix + '-id', 'text', idValue); id.maxLength = 32; id.spellcheck = false;
    const enabled = makeCheck(prefix + '-enabled', !server.disabled, '启用此 DHCP 服务');
    const status = element('div', 'dhcp-server-status');
    status.append(enabled.wrapper, remove);
    addFormRow(panel, '服务状态', status, '随页面保存。停用后停止分配和续租，保留接口地址及地址池配置。', enabled.input.id);
    addFormRow(panel, '服务器名', id, '新建时自动带入。可用 1–32 位英文字母、数字或下划线，不能重复。', id.id);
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
    addFormRow(panel, '逻辑接口', iface, '可选 LAN 1 或已启用的独立 LAN 2。两口共用 VLAN 时使用 LAN 1 服务。', iface.id);
    const ipaddr = makeInput(prefix + '-ipaddr', 'text', server.ipaddr); ipaddr.maxLength = 15; ipaddr.inputMode = 'decimal';
    addFormRow(panel, '服务地址', ipaddr, '停用服务时也须填写。修改此地址会同时改变对应 LAN 接口的 IPv4 地址。', ipaddr.id);
    const netmask = makeInput(prefix + '-netmask', 'text', server.netmask); netmask.maxLength = 15; netmask.inputMode = 'decimal';
    addFormRow(panel, '子网掩码', netmask, '停用服务时也须填写 /1–/30 的连续掩码。修改会同时改变对应 LAN 接口的掩码。', netmask.id);
    const gateway = makeInput(prefix + '-gateway', 'text', server.gateway); gateway.maxLength = 15; gateway.inputMode = 'decimal';
    addFormRow(panel, '网关', gateway, '可留空。手动指定时，请填写同网段的有效 IPv4 地址。', gateway.id);
    const dns = makeInput(prefix + '-dns', 'text', '');
    dns.maxLength = 15; dns.placeholder = '例如 223.5.5.5'; dns.spellcheck = false;
    dns.setAttribute('aria-describedby', dns.id + '-help');
    const dnsList = element('div', 'dns-address-list');
    dnsList.setAttribute('data-dns-address-list', '');
    const firstRow = element('div', 'dns-address-row');
    const add = element('button', 'dns-address-button', '+');
    add.type = 'button'; add.setAttribute('data-dns-add', '');
    add.title = '添加 DHCP 服务器 DNS 地址'; add.setAttribute('aria-label', add.title);
    add.addEventListener('click', () => { if (!add.disabled) addDnsAddressInput(dns.id)?.focus(); });
    firstRow.append(dns, add); dnsList.append(firstRow);
    const dnsRow = addFormRow(panel, 'DNS 服务器', dnsList, '每行一个 IPv4 地址，最多 4 个。留空取消地址池的自定义 DNS。', dns.id);
    dnsRow.querySelector('.field-help').id = dns.id + '-help';
    const start = makeInput(prefix + '-start', 'number', server.start === undefined ? 1 : server.start); start.min = '1'; start.max = '65535'; start.step = '1';
    addFormRow(panel, '起始地址偏移', start, '从网段地址起算。例如 192.168.8.0/24 中，填 100 从 192.168.8.100 开始。', start.id);
    const limit = makeInput(prefix + '-limit', 'number', server.limit === undefined ? 1 : server.limit); limit.min = '1'; limit.max = '65535'; limit.step = '1';
    addFormRow(panel, '最大分配数量', limit, '从起始地址连续计算。地址池不能超出网段的可用范围，也不能包含路由器地址。', limit.id);
    const leasetime = makeInput(prefix + '-leasetime', 'text', server.leasetime || '12h'); leasetime.maxLength = 8;
    addFormRow(panel, '租期', leasetime, '输入正整数加 m（分钟）、h（小时）或 d（天），例如 12h；最长 30 天。', leasetime.id);
    const tab = element('button', 'tab dhcp-server-tab', idValue);
    tab.type = 'button';
    tab.id = prefix + '-tab';
    tab.setAttribute('role', 'tab');
    tab.setAttribute('aria-controls', panel.id);
    panel.setAttribute('aria-labelledby', tab.id);
    panel.tabIndex = 0;
    const entry = { id, original: server, initialName: idValue, interface: iface, ipaddr, netmask, gateway, dns, start, limit, leasetime, enabled: enabled.input, panel, tab };
    state.dhcpServerRows.push(entry);
    remove.addEventListener('click', async () => {
      if (!server || !server.id) {
        const oldIndex = state.dhcpServerRows.indexOf(entry);
        state.dhcpServerRows = state.dhcpServerRows.filter(item => item !== entry);
        panel.remove();
        const next = state.dhcpServerRows[Math.min(oldIndex, state.dhcpServerRows.length - 1)] || null;
        updateDhcpServerTabs(next, true);
        if (!next) $('add-dhcp-server').focus();
        if (state.dhcpServerRows.every(item => item.original.id && item.snapshot() === item.initialValues)) {
          state.dirty.delete('dhcp');
          updateDirty('dhcp');
        } else markDirty('dhcp');
        return;
      }
      const baseline = state.config.dhcp;
      const savedID = str(server.id);
      const matches = baseline && Array.isArray(baseline.servers)
        ? baseline.servers.filter(item => item.id === savedID &&
          item.interface === server.interface) : [];
      if (matches.length !== 1 || entry.id.value.trim() !== idValue) {
        flash('找不到唯一且未编辑的已保存 DHCP 服务实例；未删除。请刷新核实。', 'warning');
        return;
      }
      const payload = clone(baseline);
      payload.servers = payload.servers.filter(item => item.id !== savedID);
      void confirmImmediateDelete({
        view: 'dhcp', scope: 'DHCP 服务实例「' + idValue + '」',
        payload, successMessage: 'DHCP 服务实例已删除并保存。',
        current: () => state.dhcpServerRows.includes(entry) &&
          state.config.dhcp.servers.filter(item => item.id === savedID).length === 1
      });
    });
    id.addEventListener('input', () => {
      tab.textContent = id.value.trim() || '未命名服务';
    });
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
    renderDnsAddressList(dns.id, server.dns);
    if (!server.dns || server.dns.length < 2) addDnsAddressInput(dns.id);
    entry.snapshot = () => JSON.stringify([enabled.input.checked, id.value, iface.value, ipaddr.value,
      netmask.value, gateway.value, start.value, limit.value, leasetime.value,
      dnsAddressInputs(dns.id).map(input => input.value).filter(Boolean)]);
    entry.initialValues = entry.snapshot();
    updateDhcpServerTabs(entry);
    return entry;
  }
  function updateEmptyBlacklist(family) {
    all('.blacklist-empty', $('blacklist-' + family + '-body')).forEach(row => row.remove());
    if (!state.blacklistRows[family].length && state.inlineEditors?.['dhcp-blacklist']?.family !== family) {
      const tr = element('tr', 'blacklist-empty');
      const td = cell('尚无 MAC 黑名单条目。'); td.colSpan = 3; tr.append(td);
      $('blacklist-' + family + '-body').append(tr);
    }
  }
  function appendBlacklistRow(family, entry = {}, adding = false) {
    const tr = element('tr');
    const enabled = makeStatusToggle(entry.disabled !== true,
      (family === 'ipv4' ? 'IPv4 DHCP' : 'IPv6 DHCPv6') + ' 黑名单规则状态');
    const mac = makeInput('', 'text', entry.mac); mac.maxLength = 17; mac.spellcheck = false; mac.placeholder = 'AA:BB:CC:DD:EE:FF';
    mac.setAttribute('aria-label', (family === 'ipv4' ? 'IPv4 DHCP' : 'IPv6 DHCPv6') + ' 黑名单 MAC 地址');
    const remove = element('button', 'table-action-button remove-lease table-delete-toggle', '删除'); remove.type = 'button';
    remove.setAttribute('aria-label', '删除' + (family === 'ipv4' ? ' IPv4 DHCP' : ' IPv6 DHCPv6') +
      ' 黑名单规则 ' + (str(entry.mac) || '新规则'));
    const name = displayDeviceName(element('span', 'blacklist-device-name'), blacklistDeviceName(entry.mac));
    const actions = element('div', 'config-row-actions blacklist-row-actions');
    const edit = inlineAction('编辑', 'table-edit-toggle', () => openEditor(false));
    actions.append(edit);
    if (!adding) actions.append(enabled);
    actions.append(remove);
    const row = { family, mac, enabled, name, originalMac: str(entry.mac).toUpperCase(), row: tr };
    const render = () => {
      tr.classList.remove('inline-entry-editor');
      const address = mac.value.trim().toUpperCase();
      displayDeviceName(name, blacklistDeviceName(address));
      const label = (family === 'ipv4' ? ' IPv4 DHCP' : ' IPv6 DHCPv6') + ' 黑名单规则 ' + address;
      edit.setAttribute('aria-label', '编辑' + label);
      remove.setAttribute('aria-label', '删除' + label);
      const field = cell(address, 'mono');
      const device = element('td'); device.append(name);
      const action = element('td'); action.append(actions);
      tr.replaceChildren(device, field, action);
    };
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
      if (!row.originalMac) {
        state.blacklistRows[family] = state.blacklistRows[family].filter(item => item !== row);
        tr.remove();
        updateEmptyBlacklist(family);
        markDirty('dhcp-blacklist');
        return;
      }
      const baseline = state.config['dhcp-blacklist'];
      const matches = baseline && baseline.blacklist && Array.isArray(baseline.blacklist[family])
        ? baseline.blacklist[family].filter(item => item.mac.toUpperCase() === row.originalMac) : [];
      if (matches.length !== 1 || row.mac.value.trim().toUpperCase() !== row.originalMac) {
        flash('找不到唯一且未编辑的已保存黑名单规则；未删除。请先刷新核实。', 'warning');
        return;
      }
      const payload = clone(baseline);
      payload.blacklist[family] = payload.blacklist[family].filter(item =>
        item.mac.toUpperCase() !== row.originalMac);
      void confirmImmediateDelete({
        view: 'dhcp-blacklist',
        scope: (family === 'ipv4' ? 'IPv4 DHCP' : 'IPv6 DHCPv6') + ' 黑名单规则「' + row.originalMac + '」',
        payload, successMessage: 'DHCP 黑名单规则已删除并保存。',
        current: () => state.config['dhcp-blacklist'] === baseline && state.blacklistRows[family].includes(row) &&
          row.mac.value.trim().toUpperCase() === row.originalMac
      });
    });
    mac.addEventListener('input', () => displayDeviceName(name, blacklistDeviceName(mac.value)));
    const body = $('blacklist-' + family + '-body');
    const openEditor = isNew => openConfigRowEditor({ view: 'dhcp-blacklist', entry: row, rows: state.blacklistRows[family], adding: isNew, body,
      addButton: $('add-blacklist-' + family), controls: [name, mac], focus: mac, render,
      empty: () => updateEmptyBlacklist(family), validate: rows => collectDhcpBlacklist({ ...state.blacklistRows, [family]: rows }) });
    if (adding) {
      openEditor(true);
      return row;
    }
    state.blacklistRows[family].push(row);
    render();
    body.append(tr);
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
      const dns = collectDnsAddressList(row.dns.id);
      const serverStart = Number(row.start.value);
      const serverLimit = Number(row.limit.value);
      const serverLease = row.leasetime.value.trim();
      const disabled = !row.enabled.checked;
      fail(/^[A-Za-z0-9_]{1,32}$/.test(id), 'DHCP 服务器名应为 1–32 位英文字母、数字或下划线。', row.id);
      fail(!serverIDs.has(id), 'DHCP 服务器名不能重复。', row.id);
      serverIDs.add(id);
      fail(state.dhcpInterfaces.some(([value]) => value === iface), 'DHCP 服务必须选择端口 VLAN 中实际启用的 LAN 1 或 LAN 2 接口。', row.interface);
      fail(validIPv4(ipaddr) && validMask(netmask), '每个 DHCP 接口都需要有效 IPv4 地址与连续掩码；停用服务会保留该地址。', row.ipaddr);
      fail(!gateway || validIPv4(gateway), '网关可留空，填写时请使用有效的 IPv4 地址。', row.gateway);
      fail(dns.length <= MAX_INTERFACE_DNS, 'DHCP 服务 DNS 最多 4 个。', row.dns);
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
      const item = { id: row.original.id || '', interface: iface, ipaddr, netmask, gateway, dns, start: serverStart, limit: serverLimit, leasetime: serverLease, disabled };
      if (!item.id || row.original.name || id !== row.initialName) item.name = id;
      return item;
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
  function collectDhcpBlacklist(rows = state.blacklistRows) {
    const base = dhcpConfigBase('dhcp-blacklist');
    const collect = family => {
      fail(rows[family].length <= MAX_LEASES,
        '每个 DHCP 地址族最多支持 ' + MAX_LEASES + ' 个 MAC 黑名单条目。');
      const seen = new Set();
      return rows[family].map(row => {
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
  function collectDhcpStatic(rows = state.leaseRows) {
    const base = dhcpConfigBase('dhcp-static');
    fail(rows.length <= MAX_LEASES, '最多支持 ' + MAX_LEASES + ' 条静态租约。');
    const macs = new Set(); const ips = new Set();
    const lanServer = base.servers.find(server => ['lan', 'br-lan'].includes(server.interface));
    const gateway = lanServer && lanServer.ipaddr;
    const leases = rows.map(row => {
      const name = row.name.value.trim(); const mac = row.mac.value.trim().toUpperCase(); const ip = row.ip.value.trim();
      fail(!name || name.length <= 63 && /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(name), '静态租约名称应留空或使用 1–63 个英文字母、数字、内部连字符。', row.name);
      fail(/^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac) && mac !== '00:00:00:00:00:00' && !(parseInt(mac.slice(0, 2), 16) & 1), '请填写有效的单播 MAC 地址，例如 24:5E:BE:82:41:A0。', row.mac);
      fail(!macs.has(mac), '静态租约中有重复的 MAC 地址。', row.mac);
      fail(validIPv4(ip) && ip !== gateway && dhcpClientHostIP(ip, base), '请填写 LAN 1 子网内的可用 IPv4 地址，不能使用路由器、网络或广播地址。', row.ip);
      fail(!ips.has(ip), '静态租约中有重复的 IPv4 地址。', row.ip);
      const leaseMask = row.netmask.value.trim();
      if (leaseMask) {
        fail(validMask(leaseMask), '静态租约子网掩码必须是连续的 IPv4 掩码。', row.netmask);
        const serverMask = lanServer && lanServer.netmask;
        const maskBits = value => value.split('.').map(part => Number(part).toString(2).padStart(8, '0')).join('');
        const prefix = mask => maskBits(mask).indexOf('0');
        fail(serverMask && validMask(serverMask) && prefix(leaseMask) >= prefix(serverMask),
          '静态租约子网掩码不能比 LAN1 DHCP 服务掩码更宽。', row.netmask);
        const ipNumber = value => value.split('.').reduce((total, part) => (total * 256 + Number(part)) >>> 0, 0);
        fail(serverMask && ((ipNumber(ip) & ipNumber(leaseMask)) >>> 0) ===
          ((ipNumber(lanServer.ipaddr) & ipNumber(leaseMask)) >>> 0),
          '静态租约子网掩码必须使租约地址与 LAN1 DHCP 服务地址处于同一子网。', row.netmask);
      }
      const primaryText = row.dnsPrimary.value.trim();
      const alternate = row.dnsAlternate.value.trim();
      const original = row.legacyDNS && base.leases.find(lease => lease.id === row.id);
      const keepLegacy = original && state.inlineEditors?.['dhcp-static'] !== row &&
        primaryText === (original.dns[0] || '') && alternate === original.dns.slice(1).join(', ');
      const dns = primaryText ? [primaryText] : [];
      if (!keepLegacy) {
        fail(!primaryText || validDhcpLeaseDNS(primaryText),
          '首选 DNS 必须是一个可用的 IPv4 地址；留空使用路由器 DNS。', row.dnsPrimary);
        fail(primaryText || !alternate,
          '填写备选 DNS 前必须先填写首选 DNS。', row.dnsAlternate);
        fail(!alternate || validDhcpLeaseDNS(alternate), '备选 DNS 只能填写一个可用的 IPv4 地址。', row.dnsAlternate);
        fail(!alternate || alternate !== primaryText, '首选 DNS 与备选 DNS 不得重复。', row.dnsAlternate);
        if (alternate) dns.push(alternate);
      }
      macs.add(mac); ips.add(ip);
      return { id: row.id, name, mac, ip, netmask: leaseMask,
        disabled: row.enabled.value === 'disabled', dns: keepLegacy ? original.dns : dns };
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
    state.dnsDirty.clear();
    renderDnsSettings(data);
    renderDnsDomains(data);
    renderDnsSubscriptions(data);
    syncDnsControls();
  }
  function renderDnsSettings(data) {
    $('dns-enabled').checked = data.enabled;
    const initialUpstreams = Array.isArray(data.upstreams) ? data.upstreams : [data.primary, data.secondary];
    inputValue('dns-primary', initialUpstreams[0] || data.primary);
    inputValue('dns-secondary', initialUpstreams[1] || data.secondary);
    inputValue('dns-upstream-3', initialUpstreams[2] || '');
    inputValue('dns-upstream-4', initialUpstreams[3] || '');
    $('dns-block-aaaa').checked = data.block_aaaa;
    $('dns-dualstack').checked = data.dualstack;
    $('dns-intercept').checked = data.intercept;
    $('dns-mode').value = data.mode;
    $('dns-force-proxy').checked = data.force_proxy;
    $('dns-serve-expired').checked = data.serve_expired;
    inputValue('dns-cache-size', data.cache_size);
    renderDnsRules(data.rules);
    renderDnsOverrides(Array.isArray(data.overrides) ? data.overrides : []);
  }
  function renderDnsDomains(data) {
    DNS_LIST_FIELDS.forEach(([key, id]) => inputValue(id, data[key].join('\n')));
  }
  function renderDdns(data) {
    state.ddnsProviders = data.providers.slice();
    state.ddnsDraft = clone(data.services).map(service => ({
      ...service,
      ip_network: service.ip_network || service.network || service.interface
    }));
    renderDdnsProviders(data.providers);
    renderDdnsTable();
    renderDdnsEditor(null);
    const writable = data.available && data.providers.some(provider => provider.available) && data.interfaces.length > 0;
    $('ddns-unavailable').hidden = Boolean(writable);
    $('ddns-unavailable').textContent = !data.available
      ? '本机动态 DNS 不可用，无法添加或保存。' + (data.reason ? ' ' + data.reason : '')
      : '没有可用的服务商或匹配的外网接口，无法添加、导入或保存。';
    const imports = optionalId('ddns-import');
    const exports = optionalId('ddns-export');
    if (imports) imports.disabled = !data.available || !data.interfaces.length;
    if (exports) exports.disabled = !state.ddnsDraft.length;
  }
  function renderDdnsProviders(providers) {
    const list = $('ddns-providers');
    list.replaceChildren();
    DDNS_PROVIDERS.forEach(([id, label]) => {
      const provider = providers.find(item => item.id === id);
      const item = element('li');
      item.append(element('strong', '', label), document.createTextNode('：' +
        (provider && provider.available ? DEMO ? '本地演示样例（非设备），不执行 DDNS 更新' : '可配置'
          : '不可用 · ' + (provider && provider.reason || '未读到服务商支持信息。'))));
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
    const selectedRows = state.ddnsRows.filter(row => row.select.checked);
    const selectedIds = new Set(selectedRows.map(row => row.service.id).filter(Boolean));
    const selectedDrafts = new Set(selectedRows.map(row => row.service));
    const body = $('ddns-body');
    body.replaceChildren();
    state.ddnsRows = [];
    state.ddnsDraft.forEach(service => {
      const row = appendDdnsRow(service);
      row.select.checked = Boolean(service.id && selectedIds.has(service.id)) || selectedDrafts.has(service);
    });
    if (!state.ddnsRows.length) emptyRow(body, 10, '暂无可管理的动态 DNS 条目。');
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
    const setting = cell(service.use_ipv6 ? 'AAAA（IPv6）' : 'A（IPv4）');
    const iface = cell(service.interface);
    const mac = cell('—', 'mono'); mac.title = '设备未提供可核实的接口 MAC。';
    const result = cell('未知'); result.title = '本页无法确认域名是否已更新，请到服务商处查看。';
    const actions = element('div', 'ddns-row-actions');
    const action = element('td');
    const edit = element('button', 'table-action-button table-edit-toggle', '编辑'); edit.type = 'button';
    const toggle = makeStatusToggle(service.enabled, 'DDNS 条目状态');
    const remove = element('button', 'table-action-button remove-lease table-delete-toggle', '删除'); remove.type = 'button';
    const label = ' DDNS 条目 ' + (service.name || service.domain || '新条目');
    edit.setAttribute('aria-label', '编辑' + label);
    remove.setAttribute('aria-label', '删除' + label);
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
      if (!service.id) {
        state.ddnsDraft = state.ddnsDraft.filter(item => item !== service);
        renderDdnsTable();
        if (state.ddnsEditor && state.ddnsEditor.service === service) renderDdnsEditor(null);
        syncDdnsControls();
        return;
      }
      const baseline = state.config.ddns;
      const matches = baseline && Array.isArray(baseline.services)
        ? baseline.services.filter(item => item.id === service.id && item.domain === service.domain) : [];
      if (matches.length !== 1) {
        flash('找不到唯一的已保存 DDNS 条目；未删除。请刷新核实。', 'warning');
        return;
      }
      let payload;
      try {
        const remaining = baseline.services.filter(item => item.id !== service.id).map(item => ({
          ...item, ip_network: item.ip_network || item.interface, lookup_host: item.lookup_host || ''
        }));
        payload = ddnsPayload(remaining);
      } catch (error) {
        flash(error.message, 'error');
        return;
      }
      void confirmImmediateDelete({
        view: 'ddns', scope: 'DDNS 条目「' + (service.name || service.domain || '未命名') + '」',
        payload, successMessage: 'DDNS 条目已删除并保存；其余条目与凭据保持不变。',
        current: () => state.ddnsRows.includes(row) && state.config.ddns === baseline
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
    const name = makeInput('ddns-name', 'text', service.name); name.maxLength = 64; name.required = true;
    const provider = element('select'); provider.id = 'ddns-provider';
    DDNS_PROVIDERS.forEach(([id, label]) => {
      const capability = state.ddnsProviders.find(item => item.id === id);
      option(provider, id, label + (!capability || !capability.available ? '（不可用）' : ''));
    });
    provider.value = service.provider;
    const domain = makeInput('ddns-domain', 'text', service.domain); domain.maxLength = 253; domain.spellcheck = false;
    const lookup = makeInput('ddns-lookup-host', 'text', service.lookup_host); lookup.maxLength = 253; lookup.spellcheck = false;
    lookup.placeholder = '例如 home.example.com';
    const family = makeSelect('ddns-family', [['ipv4', 'A（IPv4）'], ['ipv6', 'AAAA（IPv6）']], service.use_ipv6 ? 'ipv6' : 'ipv4');
    family.setAttribute('aria-label', 'DDNS 记录类型');
    const iface = element('select'); iface.id = 'ddns-interface';
    const interfaces = state.config.ddns && state.config.ddns.interfaces || [];
    if (!interfaces.includes(service.interface)) option(iface, '', '没有匹配的设备接口');
    interfaces.forEach(value => option(iface, value, value));
    iface.value = service.interface;
    addFormRow(editor, '名称', name, '填写便于识别的名称，长度为 1–64 字节。', name.id);
    addFormRow(editor, '服务商', provider, '更换服务商时，请替换或清除原凭据。', provider.id);
    const domainRow = addFormRow(editor, '域名', domain, '', domain.id);
    addFormRow(editor, '查询主机名', lookup, '留空时查询要更新的域名。另填时请使用完整域名，如 home.example.com。', lookup.id);
    const mainDomain = element('output', 'mono');
    const mainDomainRow = addFormRow(editor, 'DNSPod 主域名', mainDomain,
      '自动显示上方域名中 @ 后面的部分。', 'ddns-main-domain');
    mainDomainRow.hidden = service.provider !== 'dnspod';
    addFormRow(editor, '记录类型', family, 'A 记录使用 IPv4。AAAA 记录使用 IPv6，需服务商支持。', family.id);
    addFormRow(editor, '地址来源接口', iface, 'A 记录取 WAN 地址，AAAA 记录取 WAN6 地址。接口地址可能不是公网地址。', iface.id);
    addFormRow(editor, '设备 / MAC', element('output', 'mono', '— / —'), '未读到设备名称和 MAC 地址。');
    const enabled = makeCheck('ddns-enabled', service.enabled, '启用此条目');
    addFormRow(editor, '状态', enabled.wrapper, '此处勾选后需点击“保存”。在表格中启停已保存的条目会立即提交。', enabled.input.id);
    const fields = {}; const clears = {}; const credentialRows = {};
    [['username', '账户', 'username_set'], ['password', '密码 / API Key', 'password_set'],
      ['token', 'Cloudflare API Token', 'token_set'], ['token_id', 'DNSPod Token ID', 'token_id_set'],
      ['token_key', 'DNSPod Token Key', 'token_key_set'], ['update_url', '自定义 HTTPS URL', 'update_url_set']].forEach(([key, label, flag]) => {
      const input = makeInput('ddns-' + key, 'password'); input.maxLength = key === 'update_url' ? 255 : 256;
      input.spellcheck = false;
      input.placeholder = service[flag] ? '已设置，留空保留原值' : '尚未设置';
      const clear = makeCheck('ddns-' + key + '-clear', false, '明确清除已保存值');
      const wrapper = element('div'); wrapper.append(input, clear.wrapper);
      fields[key] = input; clears[key] = clear.input;
      credentialRows[key] = addFormRow(editor, label, wrapper, key === 'update_url'
        ? '填写 HTTPS 网址，最多 255 字节。可用变量：[DOMAIN]、[USERNAME]、[PASSWORD]、[IP]、[PARAMENC]、[PARAMOPT]。'
        : key === 'token_id' || key === 'token_key'
          ? '请填写经典 DNSPod API 的对应凭据。'
        : '最多 256 字节，仅限英文字母、数字和 -._~@:+/=。', input.id);
      clear.input.addEventListener('change', () => { if (clear.input.checked) input.value = ''; syncDdnsControls(); });
    });
    editor.append(element('div', 'inset-note', '已保存的凭据和自定义更新网址不会回显。留空保留原值；如需删除，请勾选清除后保存。'));
    state.ddnsEditor = { service, name, provider, domain, lookup, family, iface, enabled: enabled.input,
      fields, clears, credentialRows, domainRow, mainDomain, mainDomainRow };
    const update = () => {
      service.name = name.value; service.provider = provider.value; service.domain = domain.value;
      service.lookup_host = lookup.value; service.use_ipv6 = family.value === 'ipv6';
      service.interface = iface.value; service.ip_network = iface.value; service.enabled = enabled.input.checked;
      renderDdnsTable();
      syncDdnsControls();
    };
    [name, domain, lookup].forEach(input => input.addEventListener('input', () => {
      if (input === domain && state.ddnsEditor) {
        const zone = domain.value.trim().split('@').at(-1);
        state.ddnsEditor.mainDomain.textContent = provider.value === 'dnspod' && validDdnsFqdn(zone) ? zone : '—';
      }
      update();
    }));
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
    const importButton = optionalId('ddns-import');
    const exportButton = optionalId('ddns-export');
    if (importButton) importButton.disabled = blocked || !hasWritablePath ||
      state.ddnsDraft.length >= MAX_DDNS_SERVICES;
    if (exportButton) exportButton.disabled = !state.ddnsDraft.length;
    state.ddnsRows.forEach(row => {
      const provider = state.ddnsProviders.find(item => item.id === row.service.provider);
      row.toggle.disabled = blocked || !row.service.id || !provider || !provider.available ||
        row.service.use_ipv6 && !provider.ipv6;
      row.toggle.title = !row.service.id ? '新条目须先保存，不能单独切换状态。'
        : !provider || !provider.available ? provider && provider.reason || '服务商不可用。'
          : '只保存此条目的启停状态，随后重新读取本页。请先保存其他修改。';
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
        ? '例如，更新 home.example.com 填 home@example.com，更新根域名填 @example.com。'
        : '填写完整域名，如 home.example.com。';
      editor.mainDomainRow.hidden = editor.provider.value !== 'dnspod';
      const zone = editor.domain.value.trim().split('@').at(-1);
      editor.mainDomain.textContent = editor.provider.value === 'dnspod' && validDdnsFqdn(zone) ? zone : '—';
    Object.keys(editor.fields).forEach(key => {
      const applicable = key === 'token' ? editor.provider.value === 'cloudflare'
        : key === 'token_id' || key === 'token_key' ? editor.provider.value === 'dnspod'
          : key === 'update_url' ? editor.provider.value === 'custom' : true;
      editor.credentialRows[key].hidden = !applicable;
      editor.fields[key].disabled = blocked || !applicable || editor.clears[key].checked;
      editor.clears[key].disabled = blocked || !applicable;
    });
  }
  function ddnsPayload(services, editor = null) {
    const data = state.config.ddns;
    fail(validConfig('ddns', data) && data.available, '请先重新读取动态 DNS 设置。');
    fail(services.length <= MAX_DDNS_SERVICES, '最多支持 8 个 DDNS 服务。');
    const seen = new Set(); const ids = new Set();
    return { services: services.map(service => {
      const provider = data.providers.find(item => item.id === service.provider);
      fail(provider && provider.available && (!service.use_ipv6 || provider.ipv6), '此 DDNS 服务商或地址族不可用，请删除该草稿条目或选择可用服务商。');
      const host = ddnsDomainHost(service.domain.trim(), service.provider);
      const name = service.name.trim();
      fail(name && bytesOf(name) <= 64 && !/[\u0000-\u001f\u007f]/.test(name), 'DDNS 名称应为 1–64 字节且不能含控制字符。');
      fail(Boolean(host), 'Cloudflare 和 DNSPod 请填 home@example.com 或 @example.com，其他服务商请填完整域名。');
      fail(!service.lookup_host.trim() || validDdnsFqdn(service.lookup_host.trim()), '查询主机名可留空，或填写完整域名，如 home.example.com。');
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
          const outputKey = key === 'token_id' ? 'token_id' : key === 'token_key' ? 'token_key' : key;
          if (value) item[outputKey] = value;
          if (editor.clears[key].checked) {
            const clearKey = key === 'token_id' ? 'username_clear'
              : key === 'token_key' ? 'password_clear' : key + '_clear';
            item[clearKey] = true;
          }
        });
        fail(!(item.password && item.token), '密码 / API Key 与 Cloudflare API Token 不能同时填写。');
      }
      if (before && before.provider !== item.provider) {
        fail((!before.username_set || item.username || item.token || item.token_id || item.username_clear) &&
          (!before.password_set || item.password || item.token || item.token_key || item.password_clear || item.token_clear) &&
          (!before.update_url_set || item.provider !== 'custom' || item.update_url || item.update_url_clear),
        '更换服务商时必须在该条目明确替换或清除原账户、密钥与自定义 URL，不能沿用隐藏凭据。');
      }
      const sameProvider = before && before.provider === item.provider;
      const hasUser = Boolean(item.username || item.token_id || item.token || sameProvider && before.username_set && !item.username_clear);
      const hasSecret = Boolean(item.password || item.token_key || item.token ||
        sameProvider && before.password_set && !item.password_clear && !item.token_clear);
      const hasUrl = Boolean(item.update_url || sameProvider && before.update_url_set && !item.update_url_clear);
      fail(!item.enabled || (item.provider === 'custom' ? hasUrl : hasUser && hasSecret),
        item.provider === 'custom' ? '启用自定义 DDNS 必须提供 HTTPS 更新 URL，已有值可留空保留。' : '启用此 DDNS 服务必须提供账户和密钥，或 Cloudflare API Token；已有值可留空保留。');
      return item;
    }) };
  }
  function collectDdns() {
    return ddnsPayload(state.ddnsDraft, state.ddnsEditor);
  }
  function exportDdnsTemplate() {
    if (!state.ddnsDraft.length) {
      flash('没有 DDNS 条目可导出；未生成文件。', 'info');
      return false;
    }
    const selected = state.ddnsRows.filter(row => row.select.checked).map(row => row.service);
    const exportRows = selected.length ? selected : state.ddnsDraft;
    const services = exportRows.map(service => ({
      name: service.name,
      provider: service.provider,
      domain: service.domain,
      lookup_host: service.lookup_host || '',
      use_ipv6: service.use_ipv6 === true
    }));
    const documentData = { format: 'r3g-lite-ddns-template', version: 1, services };
    const content = JSON.stringify(documentData, null, 2) + '\n';
    if (bytesOf(content) > MAX_BODY) {
      flash('DDNS 安全模板超过 16 KiB；未导出。', 'error');
      return false;
    }
    const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = element('a');
    link.href = url;
    link.download = 'r3g-lite-ddns-template-v1.json';
    link.hidden = true;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    flash('已导出 ' + services.length + ' 条本地 DDNS 模板（' +
      (selected.length ? '已选择条目' : '全部条目') +
      '）；不含账户、密码、Token 或自定义更新 URL。', 'success');
    return true;
  }
  function validateDdnsImport(value) {
    const rootKeys = ['format', 'version', 'services'];
    fail(value && typeof value === 'object' && !Array.isArray(value) &&
      Object.keys(value).sort().join('|') === rootKeys.sort().join('|') &&
      value.format === 'r3g-lite-ddns-template' && value.version === 1 &&
      Array.isArray(value.services) && value.services.length <= MAX_DDNS_SERVICES,
    '导入文件必须是 version 1 的安全 DDNS 模板，且最多 8 条。');
    fail(validConfig('ddns', state.config.ddns) && state.config.ddns.available,
      '设备 DDNS 能力不可用，不能导入草稿。');
    fail(state.ddnsDraft.length + value.services.length <= MAX_DDNS_SERVICES,
      '导入会超过 8 条 DDNS 服务上限；未更改现有草稿。');
    const keys = ['name', 'provider', 'domain', 'lookup_host', 'use_ipv6'];
    const seen = new Set(state.ddnsDraft.map(item =>
      [item.provider, item.domain.toLowerCase(), item.use_ipv6].join('|')));
    const names = new Set(state.ddnsDraft.map(item => item.name.toLowerCase()));
    const imported = value.services.map((item, index) => {
      fail(item && typeof item === 'object' && !Array.isArray(item) &&
        Object.keys(item).sort().join('|') === keys.slice().sort().join('|'),
      '第 ' + (index + 1) + ' 条字段不符合安全模板；未知字段（包括凭据）一律拒绝。');
      fail(typeof item.name === 'string' && bytesOf(item.name) > 0 && bytesOf(item.name) <= 64 &&
        !/[\u0000-\u001f\u007f]/.test(item.name) &&
        typeof item.provider === 'string' && DDNS_PROVIDERS.some(provider => provider[0] === item.provider) &&
        typeof item.domain === 'string' && typeof item.lookup_host === 'string' &&
        typeof item.use_ipv6 === 'boolean',
      '第 ' + (index + 1) + ' 条名称、服务商、域名、查询主机名或地址族类型无效。');
      const capability = state.ddnsProviders.find(provider => provider.id === item.provider);
      fail(capability && capability.available,
        '第 ' + (index + 1) + ' 条服务商当前不可用；不能导入为可写配置。');
      fail(!item.use_ipv6 || capability.ipv6,
        '第 ' + (index + 1) + ' 条服务商未声明 IPv6 支持。');
      const iface = item.use_ipv6 ? 'wan6' : 'wan';
      fail(state.config.ddns.interfaces.includes(iface),
        '第 ' + (index + 1) + ' 条所需 ' + iface + ' 接口未由设备声明。');
      fail(Boolean(ddnsDomainHost(item.domain.trim(), item.provider)) &&
        (!item.lookup_host || validDdnsFqdn(item.lookup_host)),
      '第 ' + (index + 1) + ' 条域名或 lookup_host 格式无效。');
      const identity = [item.provider, item.domain.trim().toLowerCase(), item.use_ipv6].join('|');
      fail(!seen.has(identity), '导入模板包含与草稿重复的服务商/域名/地址族。');
      fail(!names.has(item.name.trim().toLowerCase()), '导入模板包含重复的条目名称。');
      seen.add(identity);
      names.add(item.name.trim().toLowerCase());
      return {
        id: '', name: item.name.trim(), provider: item.provider, domain: item.domain.trim(),
        lookup_host: item.lookup_host.trim(), ip_source: 'network', interface: iface,
        ip_network: iface, use_ipv6: item.use_ipv6, enabled: false,
        credentials_set: false, username_set: false, password_set: false,
        token_set: false, update_url_set: false
      };
    });
    return imported;
  }
  async function importDdnsFile(file) {
    if (!file) return false;
    if (writeBlocked() || !state.ready.has('ddns')) {
      flash(writeBlocked() || '请先读取完整 DDNS 能力。', 'warning');
      return false;
    }
    if (file.size > MAX_BODY) {
      flash('DDNS 导入文件超过 16 KiB；未读取或更改草稿。', 'error');
      return false;
    }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    try {
      const content = await file.text();
      if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || state.view !== 'ddns') return false;
      fail(bytesOf(content) <= MAX_BODY, 'DDNS 导入文件超过 16 KiB；未更改草稿。');
      const parsed = JSON.parse(content);
      const imported = validateDdnsImport(parsed);
      state.ddnsDraft = state.ddnsDraft.concat(imported);
      renderDdnsTable();
      renderDdnsEditor(imported[0] || state.ddnsDraft[0] || null);
      markDirty('ddns');
      syncDdnsControls();
      flash('已将 ' + imported.length + ' 条记录导入草稿，均已停用。请补齐凭据后保存。', 'info');
      return true;
    } catch (error) {
      flash(error instanceof SyntaxError ? 'DDNS JSON 无法解析；草稿未更改。' : error.message, 'error');
      return false;
    }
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
  function dnsJoinActions(row, rows, validate, discard) {
    const actions = element('div', 'config-row-actions');
    const join = element('button', 'table-action-button table-edit-toggle', '加入列表');
    const cancel = element('button', 'table-action-button', '取消');
    join.type = cancel.type = 'button';
    join.addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('dns') || !rows().includes(row) || !row.adding) return;
      try { validate(); }
      catch (error) { flash(error.message, 'error'); return; }
      row.adding = false;
      row.fields.forEach(control => control.removeAttribute('data-inline-field'));
      row.actions.replaceChildren(row.remove);
      markDirty('dns');
      row.domain.focus();
    });
    cancel.addEventListener('click', () => {
      if (!writeBlocked() && rows().includes(row) && row.adding) discard();
    });
    row.fields.forEach(control => control.setAttribute('data-inline-field', ''));
    actions.append(join, cancel);
    row.actions.replaceChildren(actions);
  }
  function appendDnsRule(rule = {}) {
    const body = $('dns-rules-body');
    if (body.querySelector('.table-empty')) body.replaceChildren();
    const domain = makeInput('', 'text', rule.domain || '');
    const mode = makeSelect('', [['forward', '直接查询'], ['proxy', '经代理查询']], rule.mode ||
      ($('dns-mode').value === 'proxy' || $('dns-mode').value === 'doh' && $('dns-force-proxy').checked ? 'proxy' : 'forward'));
    const targets = [['default', '所有上游'], ['primary', '第一个上游'], ['secondary', '其余上游（从第 2 个起）']];
    if (rule.target && !targets.some(([value]) => value === rule.target)) {
      targets.push([rule.target, '不支持的旧分组：' + rule.target]);
    }
    const target = makeSelect('', targets, rule.target || 'default');
    const remove = element('button', 'table-action-button table-delete-toggle', '删除');
    domain.maxLength = 253;
    domain.setAttribute('aria-label', 'DNS 规则域名');
    mode.setAttribute('aria-label', '查询方式');
    target.setAttribute('aria-label', '上游组');
    domain.placeholder = '例如 example.com';
    remove.type = 'button';
    remove.setAttribute('aria-label', '删除 DNS 域名规则');
    const row = { domain, mode, target, remove, adding: !rule.domain, original: rule.domain ? clone(rule) : null, tr: element('tr') };
    row.fields = [domain, mode, target];
    [domain, mode, target, remove].forEach(control => {
      const td = element('td');
      if (control === remove) row.actions = td;
      td.append(control);
      row.tr.append(td);
    });
    const discard = () => {
      state.dnsRows = state.dnsRows.filter(item => item !== row);
      row.tr.remove();
      if (!state.dnsRows.length) emptyRow(body, 4, '尚未配置 SmartDNS 域名规则');
    };
    if (row.adding) dnsJoinActions(row, () => state.dnsRows, () => {
      const value = domain.value.trim().toLowerCase();
      fail(validDnsDomain(value), '域名规则必须是有效的域名后缀。', domain);
      fail(!state.dnsRows.some(item => item !== row && !item.adding && item.domain.value.trim().toLowerCase() === value),
        'DNS 规则中存在重复域名。', domain);
    }, discard);
    remove.addEventListener('click', () => {
      if (row.adding) return;
      if (!row.original) {
        discard();
        markDirty('dns');
        return;
      }
      const baseline = state.config.dns;
      const matches = baseline && Array.isArray(baseline.rules) ? baseline.rules.filter(item =>
        item.domain === row.original.domain && item.mode === row.original.mode &&
        item.target === row.original.target) : [];
      if (matches.length !== 1) {
        flash('找不到唯一的已保存 DNS 域名规则；未删除。请刷新核实。', 'warning');
        return;
      }
      const payload = dnsPayloadFromBaseline(baseline, baseline.rules.filter(item =>
        !(item.domain === row.original.domain && item.mode === row.original.mode &&
          item.target === row.original.target)), baseline.overrides);
      void confirmImmediateDelete({
        view: 'dns', scope: 'DNS 域名规则「' + row.original.domain + '」', payload,
        successMessage: 'DNS 域名规则已删除并保存。',
        commit: (body, message) => commitDns(body, message, () => {
          state.dnsRows = state.dnsRows.filter(item => item !== row);
          row.tr.remove();
          if (!state.dnsRows.length) emptyRow($('dns-rules-body'), 4, '尚未配置 SmartDNS 域名规则');
        }, data => !data.rules.some(item => item.domain === row.original.domain)),
        current: () => state.dnsRows.includes(row) &&
          state.config.dns.rules.filter(item => item.domain === row.original.domain &&
            item.mode === row.original.mode && item.target === row.original.target).length === 1
      });
    });
    body.append(row.tr);
    state.dnsRows.push(row);
    return row;
  }
  function renderDnsOverrides(overrides) {
    const body = optionalId('dns-overrides-body');
    if (!body) return;
    body.replaceChildren();
    state.dnsOverrides = [];
    if (!Array.isArray(overrides) || !overrides.length) {
      emptyRow(body, 3, '尚未配置 DNS 覆盖');
      return;
    }
    overrides.forEach(item => appendDnsOverride(item));
  }
  function appendDnsOverride(override = {}) {
    const body = optionalId('dns-overrides-body');
    if (!body) return null;
    if (body.querySelector('.table-empty')) body.replaceChildren();
    const domain = makeInput('', 'text', override.domain || '');
    const ip = makeInput('', 'text', override.ip || '');
    const remove = element('button', 'table-action-button table-delete-toggle', '删除');
    domain.maxLength = 253; ip.maxLength = 45;
    domain.spellcheck = false; ip.spellcheck = false;
    domain.placeholder = '例如 home.example.net';
    ip.placeholder = '例如 192.168.8.20 或 IPv6 地址';
    domain.setAttribute('aria-label', 'DNS 覆盖域名');
    ip.setAttribute('aria-label', 'DNS 覆盖解析地址');
    remove.type = 'button';
    remove.setAttribute('aria-label', '删除 DNS 覆盖');
    const row = { domain, ip, remove, adding: !override.domain, original: override.domain ? clone(override) : null, tr: element('tr') };
    row.fields = [domain, ip];
    [domain, ip, remove].forEach(control => {
      const td = element('td');
      if (control === remove) row.actions = td;
      td.append(control);
      row.tr.append(td);
    });
    const discard = () => {
      state.dnsOverrides = state.dnsOverrides.filter(item => item !== row);
      row.tr.remove();
      if (!state.dnsOverrides.length) emptyRow(body, 3, '尚未配置 DNS 覆盖');
    };
    if (row.adding) dnsJoinActions(row, () => state.dnsOverrides, () => {
      const value = domain.value.trim().toLowerCase();
      fail(validDnsDomain(value), 'DNS 覆盖必须使用有效域名。', domain);
      fail(validDNS(ip.value.trim()), 'DNS 覆盖地址必须是有效的单播 IPv4 或 IPv6 地址。', ip);
      fail(!state.dnsOverrides.some(item => item !== row && !item.adding && item.domain.value.trim().toLowerCase() === value),
        'DNS 覆盖中存在重复域名。', domain);
    }, discard);
    remove.addEventListener('click', () => {
      if (row.adding) return;
      if (!row.original) {
        discard();
        markDirty('dns');
        return;
      }
      const baseline = state.config.dns;
      const matches = baseline && Array.isArray(baseline.overrides) ? baseline.overrides.filter(item =>
        item.domain === row.original.domain && item.ip === row.original.ip) : [];
      if (matches.length !== 1) {
        flash('找不到唯一的已保存 DNS 覆盖；未删除。请刷新核实。', 'warning');
        return;
      }
      const payload = dnsPayloadFromBaseline(baseline, baseline.rules, baseline.overrides.filter(item =>
        !(item.domain === row.original.domain && item.ip === row.original.ip)));
      if (baseline.mode === 'udp') delete payload.rules;
      void confirmImmediateDelete({
        view: 'dns', scope: 'DNS 覆盖「' + row.original.domain + '」', payload,
        successMessage: 'DNS 覆盖已删除并保存。',
        commit: (body, message) => commitDns(body, message, () => {
          state.dnsOverrides = state.dnsOverrides.filter(item => item !== row);
          row.tr.remove();
          if (!state.dnsOverrides.length) emptyRow($('dns-overrides-body'), 3, '尚未配置 DNS 覆盖');
        }, data => !data.overrides?.some(item => item.domain === row.original.domain)),
        current: () => state.dnsOverrides.includes(row) &&
          state.config.dns.overrides.filter(item => item.domain === row.original.domain &&
            item.ip === row.original.ip).length === 1
      });
    });
    body.append(row.tr);
    state.dnsOverrides.push(row);
    return row;
  }
  function dnsModeHelp(mode) {
    const descriptions = {
      udp: '使用路由器内置 DNS。自定义上游时，首选DNS 必填，备用DNS 可留空。',
      multi: 'SmartDNS 可向多个上游查询。请填写 1–4 个 IPv4 或 IPv6 地址。',
      doh: '填写 1–4 个 DoH 地址。路由器到上游的 DNS 查询使用 HTTPS 加密。',
      proxy: 'SmartDNS 通过已配置的代理查询。请填写 1–2 个上游 DNS 的 IPv4 或 IPv6 地址。'
    };
    return (descriptions[mode] || descriptions.udp) + (mode !== 'udp' ? ' 保存时会检查 SmartDNS 是否可用。' : '');
  }
  function setDnsTab(name, focus = false) {
    all('[data-dns-tab]').forEach(button => {
      const active = button.dataset.dnsTab === name;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-selected', String(active));
      button.tabIndex = active ? 0 : -1;
      if (active && focus) button.focus();
    });
    all('[data-dns-panel]').forEach(panel => { panel.hidden = panel.dataset.dnsPanel !== name; });
  }
  function dnsSubscriptionControl(list, suffix) {
    return optionalId('dns-' + list + '-subscription-' + suffix);
  }
  function renderDnsSubscriptions(data) {
    DNS_LISTS.forEach(list => {
      if (state.dnsSubscriptions[list]) closeDnsSubscriptionEditor(list);
      const rows = data[list + '_subscriptions'];
      state.dnsSubscriptions[list] = {
        writable: Array.isArray(rows),
        rows: rows ? clone(rows) : data[list + '_urls'].map(url => ({
          name: url.slice(8).split(/[/?]/, 1)[0], url, enabled: true, count: null, updated_at: null
        })),
        editing: null, controls: new Map()
      };
      closeDnsSubscriptionEditor(list);
      renderDnsSubscriptionTable(list);
    });
  }
  function closeDnsSubscriptionEditor(list) {
    const group = state.dnsSubscriptions[list];
    const editor = dnsSubscriptionControl(list, 'editor');
    if (!editor) return;
    const editing = group.editing;
    if (editing?.tr) {
      editor.replaceChildren(...editing.tr.children);
      editing.tr.replaceChildren(...editing.cells);
      editing.tr.classList.remove('dns-subscription-editor');
    }
    group.editing = null;
    editor.hidden = true;
    dnsSubscriptionControl(list, 'name').value = '';
    dnsSubscriptionControl(list, 'url').value = '';
  }
  function openDnsSubscriptionEditor(list, row = null) {
    const group = state.dnsSubscriptions[list];
    if (!group?.writable || writeBlocked() || !state.ready.has('dns') ||
      (row ? !group.rows.includes(row) : group.rows.length >= MAX_DNS_SUBSCRIPTIONS)) return;
    const editor = dnsSubscriptionControl(list, 'editor');
    if (!editor) return;
    if (group.editing) { flash('请先完成或取消正在编辑的订阅。', 'warning'); return; }
    const tr = group.controls.get(row)?.tr;
    if (row && !tr) return;
    group.editing = { row, tr, cells: tr ? Array.from(tr.children) : [] };
    if (tr) {
      tr.replaceChildren(...editor.children);
      tr.classList.add('dns-subscription-editor');
    } else editor.hidden = false;
    const name = dnsSubscriptionControl(list, 'name');
    name.value = row?.name || '';
    dnsSubscriptionControl(list, 'url').value = row?.url || '';
    setRowIcon(dnsSubscriptionControl(list, 'stage'), '保存订阅');
    setRowIcon(dnsSubscriptionControl(list, 'cancel'), '取消');
    syncDnsControls();
    name.focus();
  }
  function dnsSubscriptionButton(caption, action, label, onClick, className = 'button button-small table-action-button') {
    const button = element('button', className, caption);
    if (action === 'toggle') {
      button.title = caption;
      button.replaceChildren(element('span', 'row-icon-label', caption));
    }
    button.type = 'button';
    button.setAttribute('data-dns-subscription-action', action);
    button.setAttribute('aria-label', caption + '订阅 ' + label);
    button.addEventListener('click', onClick);
    return button;
  }
  function renderDnsSubscriptionTable(list) {
    const body = optionalId('dns-' + list + '-subscriptions');
    const group = state.dnsSubscriptions[list];
    if (!body || !group) return;
    const previous = group.controls;
    group.controls = new Map();
    const elements = [];
    group.rows.forEach(row => {
      if (group.editing?.row === row) {
        const saved = previous.get(row);
        saved.count.textContent = row.count === null ? '—' : str(row.count);
        saved.updated.textContent = row.updated_at === null ? '—' : formatLocalTime(row.updated_at);
        group.controls.set(row, saved);
        elements.push(saved.tr);
        return;
      }
      const tr = previous.get(row)?.tr || element('tr');
      tr.replaceChildren();
      const count = cell(row.count === null ? '—' : row.count, 'mono');
      const url = cell(row.url, 'dns-subscription-url mono');
      const updated = cell(row.updated_at === null ? '—' : formatLocalTime(row.updated_at), 'mono');
      const name = cell(row.name);
      if (!row.enabled) name.append(element('span', 'read-only', '已停用'));
      tr.append(name, url, count, updated);
      const actions = element('td');
      const buttons = element('div', 'dns-subscription-actions');
      const toggle = dnsSubscriptionButton(row.enabled ? '停用' : '启用', 'toggle', row.name, () => {
        return saveDnsSubscription(list, row, { name: row.name, url: row.url, enabled: !row.enabled }, 'toggle');
      }, 'table-action-button table-status-toggle');
      toggle.classList.toggle('is-disabled', !row.enabled);
      toggle.setAttribute('aria-pressed', String(row.enabled));
      const edit = dnsSubscriptionButton('编辑', 'edit', row.name, () => openDnsSubscriptionEditor(list, row),
        'button button-small table-action-button table-edit-toggle');
      const remove = dnsSubscriptionButton('删除', 'delete', row.name, () => deleteDnsSubscription(list, row),
        'table-action-button table-delete-toggle');
      const refresh = dnsSubscriptionButton('立即更新', 'refresh', row.name, () => refreshDnsSubscription(list, row));
      group.controls.set(row, { toggle, edit, remove, refresh, tr, count, updated });
      buttons.append(toggle, edit, remove, refresh);
      actions.append(buttons); tr.append(actions); elements.push(tr);
    });
    body.replaceChildren(...elements);
    if (!group.rows.length) emptyRow(body, 5, '尚未添加订阅。');
  }
  function stageDnsSubscription(list) {
    const group = state.dnsSubscriptions[list];
    if (writeBlocked() || !state.ready.has('dns') || !group?.writable || !group.editing) return;
    const editing = group.editing.row;
    const nameInput = dnsSubscriptionControl(list, 'name');
    const urlInput = dnsSubscriptionControl(list, 'url');
    const name = nameInput.value.trim();
    const url = urlInput.value.trim();
    try {
      fail(validDnsSubscriptionName(name), '请填写订阅名称，最多 64 字节。', nameInput);
      fail(validDnsListUrl(url), '请填写以 https:// 开头、使用公开域名的订阅 URL，最长 512 字符。', urlInput);
      fail(!group.rows.some(row => row !== editing && row.url === url), '这份名单已有相同的订阅 URL。', urlInput);
      fail(editing || group.rows.length < MAX_DNS_SUBSCRIPTIONS, '每份名单最多 4 个订阅。');
      return saveDnsSubscription(list, editing, { name, url, enabled: editing?.enabled ?? true }, 'edit');
    } catch (error) { flash(error.message, 'error'); }
  }
  async function deleteDnsSubscription(list, row) {
    const group = state.dnsSubscriptions[list];
    if (writeBlocked() || state.view !== 'dns' || !state.ready.has('dns') ||
      !group?.writable || !group.controls.has(row) || group.editing?.row === row) return;
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    const confirmed = await askConfirm({ title: '确认删除订阅「' + row.name + '」？',
      description: modeText('确认后立即保存此项删除。', '确认后立即从本页演示内存移除此项。'),
      summary: [row.url], confirm: '确认删除', danger: true });
    if (epoch !== state.epoch || viewEpoch !== state.viewEpoch || !confirmed) return;
    return saveDnsSubscription(list, row, null, 'delete');
  }
  async function saveDnsSubscription(list, row, details, action) {
    if (writeBlocked() || state.view !== 'dns' || !state.ready.has('dns')) return;
    const group = state.dnsSubscriptions[list];
    const baseline = state.config.dns;
    const key = list + '_subscriptions';
    if (!group?.writable || !Array.isArray(baseline?.[key])) return;
    const payload = dnsPayloadFromBaseline(baseline, baseline.rules, baseline.overrides);
    if (baseline.mode === 'udp') delete payload.rules;
    const index = row ? payload[key].findIndex(item => item.url === row.url && item.name === row.name && item.enabled === row.enabled) : -1;
    if (row && (!group.rows.includes(row) || index < 0)) {
      flash('未找到对应的已保存订阅，请重新读取。', 'warning');
      return;
    }
    if (!details) payload[key].splice(index, 1);
    else if (row) payload[key][index] = details;
    else payload[key].push(details);
    const matches = data => Array.isArray(data[key]) && data[key].length === payload[key].length &&
      payload[key].every(expected => data[key].some(item => item.url === expected.url &&
        item.name === expected.name && item.enabled === expected.enabled));
    const saved = await commitDns(payload, details ? '订阅已保存。' : '订阅已删除。', data => {
      if (action === 'edit') closeDnsSubscriptionEditor(list);
      if (details && row) Object.assign(row, details);
      const existing = new Map(group.rows.map(item => [item.url, item]));
      group.rows = data[key].map(item => Object.assign(existing.get(item.url) || {}, item));
      renderDnsSubscriptionTable(list);
    }, matches);
    if (saved && state.view === 'dns' && !optionalId('dns-panel-lists')?.hidden && !group.editing) {
      const next = details && row ? group.controls.get(row)?.[action] : null;
      (next || optionalId('dns-add-' + list + '-subscription'))?.focus({ preventScroll: true });
    }
  }
  function canRefreshDnsSubscription(list, row) {
    const saved = state.config.dns;
    return !DEMO && saved?.enabled && saved.mode !== 'udp' &&
      row.enabled && saved[list + '_subscriptions']?.some(item => item.enabled && item.url === row.url);
  }
  async function refreshDnsSubscription(list, row) {
    if (writeBlocked() || state.view !== 'dns' || !state.ready.has('dns') ||
      !state.dnsSubscriptions[list]?.rows.includes(row) || !canRefreshDnsSubscription(list, row)) return;
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    const current = () => epoch === state.epoch && viewEpoch === state.viewEpoch && state.view === 'dns';
    state.writing = true;
    syncWriteAccess();
    let updated = false;
    try {
      const result = await api('dns.refresh', { method: 'POST', body: { list, url: row.url } });
      if (!current()) return;
      if (result?.updated !== true) throw new ApiError('INVALID_RESPONSE', '设备没有确认更新结果。');
      updated = true;
      // Read only the subscription metadata; leave unsaved rows, editors and DNS settings alone.
      const data = await readDnsAfterWrite();
      if (!current()) return;
      if (!validConfig('dns', data) || !data[list + '_subscriptions']?.some(item =>
        item.url === row.url && item.updated_at !== null)) throw new ApiError('INVALID_RESPONSE', '未读到此订阅的规则数和更新时间。');
      const details = data[list + '_subscriptions'].find(item => item.url === row.url);
      const saved = state.config.dns[list + '_subscriptions'].find(item => item.url === row.url);
      const controls = state.dnsSubscriptions[list].controls.get(row);
      for (const item of [saved, row]) { item.count = details.count; item.updated_at = details.updated_at; }
      controls.count.textContent = row.count === null ? '—' : str(row.count);
      controls.updated.textContent = formatLocalTime(row.updated_at);
      flash('订阅规则已更新。', 'success');
    } catch (error) {
      if (!current()) return;
      if (updated && error.status !== 401 && error.status !== 403) {
        flash('订阅已更新，但未能读取规则数和更新时间。请重新进入页面核实。', 'warning');
      } else if (['TIMEOUT', 'NETWORK_ERROR', 'ABORTED', 'INVALID_RESPONSE', 'RESPONSE_TOO_LARGE'].includes(error.code)) {
        flash('未能核实订阅更新结果。请重新进入页面查看更新时间；请求未自动重试。', 'warning');
      } else handleError(error, '订阅更新失败');
    } finally {
      if (epoch === state.epoch) {
        state.writing = false;
        syncWriteAccess();
        if (current()) state.dnsSubscriptions[list].controls.get(row)?.refresh.focus({ preventScroll: true });
        scheduleStatus(); scheduleLogs();
      }
    }
  }
  function bindDnsSubscriptionControls() {
    optionalId('dns-save-domains')?.addEventListener('click', () => saveDnsSection('lists'));
    DNS_LISTS.forEach(list => {
      ['name', 'url'].forEach(key => dnsSubscriptionControl(list, key)?.setAttribute('data-inline-field', ''));
      optionalId('dns-add-' + list + '-subscription')?.addEventListener('click', () => openDnsSubscriptionEditor(list));
      dnsSubscriptionControl(list, 'stage')?.addEventListener('click', () => stageDnsSubscription(list));
      dnsSubscriptionControl(list, 'cancel')?.addEventListener('click', () => {
        const group = state.dnsSubscriptions[list];
        if (writeBlocked() || !group?.editing) return;
        const row = group.editing?.row;
        closeDnsSubscriptionEditor(list);
        syncDnsControls();
        (row ? group.controls.get(row)?.edit : optionalId('dns-add-' + list + '-subscription'))?.focus({ preventScroll: true });
      });
    });
  }
  function syncDnsControls() {
    const form = optionalId('dns-form');
    if (!form) return;
    const blocked = Boolean(writeBlocked()) || !state.ready.has('dns');
    const enabled = $('dns-enabled').checked;
    const mode = ['udp', 'multi', 'doh', 'proxy'].includes($('dns-mode').value) ? $('dns-mode').value : 'udp';
    const smart = enabled && mode !== 'udp';
    const fourUpstreams = enabled && ['multi', 'doh'].includes(mode);
    $('dns-enabled').disabled = blocked;
    $('dns-mode').disabled = blocked || !enabled;
    ['dns-primary-row', 'dns-secondary-row'].forEach(id => { const row = optionalId(id); if (row) row.hidden = false; });
    ['dns-primary', 'dns-secondary'].forEach(id => { $(id).disabled = blocked || !enabled; });
    const doh = mode === 'doh';
    const endpointType = doh ? 'url' : 'text';
    ['dns-primary', 'dns-secondary', 'dns-upstream-3', 'dns-upstream-4']
      .forEach(id => { $(id).type = endpointType; });
    const dnsLabels = mode === 'doh'
      ? ['上游DoH1', '上游DoH2', '上游DoH3', '上游DoH4']
      : mode === 'multi'
        ? ['上游DNS1', '上游DNS2', '上游DNS3', '上游DNS4']
        : ['首选DNS', '备用DNS', '上游DNS3', '上游DNS4'];
    ['dns-primary-label', 'dns-secondary-label', 'dns-upstream-3-label', 'dns-upstream-4-label']
      .forEach((id, index) => {
        const label = optionalId(id);
        if (label) label.textContent = dnsLabels[index];
      });
    $('dns-primary').placeholder = doh ? 'https://dns.example/dns-query' : '例如 223.5.5.5';
    $('dns-secondary').placeholder = doh ? '可留空；HTTPS DoH URL' : '可留空';
    $('dns-upstream-3').placeholder = doh ? '可留空；HTTPS DoH URL' : '可留空';
    $('dns-upstream-4').placeholder = doh ? '可留空；HTTPS DoH URL' : '可留空';
    const format = doh ? 'HTTPS 上游 URL' : '单播 IPv4 或 IPv6 地址';
    const prefix = { doh: 'DoH', multi: 'SmartDNS 多上游', proxy: 'SmartDNS 代理', udp: 'dnsmasq UDP' }[mode];
    ['dns-primary-help', 'dns-secondary-help', 'dns-upstream-3-help', 'dns-upstream-4-help'].forEach((id, index) => {
      text(id, !enabled ? '启用自定义上游 DNS 后可填写。' : index === 0
        ? prefix + '模式：必填，使用' + format + '。'
        : prefix + '模式：可留空。请填' + format + '，各上游地址不能重复。');
    });
    $('dns-block-aaaa').disabled = blocked;
    $('dns-dualstack').disabled = blocked || !smart;
    $('dns-intercept').disabled = blocked || !smart;
    text('dns-dualstack-help', $('dns-block-aaaa').checked
      ? '已勾选 AAAA 过滤。保存后暂停双栈优选，保留本项设置。'
      : '仅适用于 SmartDNS。开启 AAAA 过滤后暂停优选，保留原设置。');
    $('dns-force-proxy').disabled = blocked || !enabled || !['doh', 'proxy'].includes(mode) || mode === 'proxy';
    $('dns-serve-expired').disabled = blocked || !enabled || mode === 'udp';
    $('dns-cache-size').disabled = blocked;
    const upstream3Row = optionalId('dns-upstream-3-row');
    const upstream4Row = optionalId('dns-upstream-4-row');
    if (upstream3Row) upstream3Row.hidden = !fourUpstreams;
    if (upstream4Row) upstream4Row.hidden = !fourUpstreams;
    ['dns-upstream-3', 'dns-upstream-4'].forEach(id => { $(id).disabled = blocked || !fourUpstreams; });
    const forceRow = optionalId('dns-force-proxy-row');
    const expiredRow = optionalId('dns-serve-expired-row');
    if (forceRow) forceRow.hidden = !enabled || !['doh', 'proxy'].includes(mode);
    if (expiredRow) expiredRow.hidden = !enabled || mode === 'udp';
    const modeHelp = optionalId('dns-mode-help');
    if (modeHelp) modeHelp.textContent = dnsModeHelp(enabled ? mode : 'udp');
    const ruleNote = optionalId('dns-rules-mode-note');
    if (ruleNote) ruleNote.textContent = !smart
      ? '要使用域名转发，请启用自定义上游 DNS 并选择 SmartDNS 模式。'
      : '指定由哪组上游 DNS 解析该域名。查询方式须与上方的代理设置一致。';
    text('dns-lists-mode-note', smart ? '黑白名单只对经 SmartDNS 解析的查询生效。'
      : '可先保存名单。启用 SmartDNS 并保存 DNS 设置后，名单才会生效。');
    DNS_LISTS.forEach(list => {
      const group = state.dnsSubscriptions[list];
      const locked = blocked || !group?.writable;
      ['name', 'url', 'stage', 'cancel'].forEach(suffix => {
        const control = dnsSubscriptionControl(list, suffix);
        if (control) control.disabled = locked || !group.editing;
      });
      const add = optionalId('dns-add-' + list + '-subscription');
      if (add) {
        add.disabled = locked || Boolean(group.editing) || group.rows.length >= MAX_DNS_SUBSCRIPTIONS;
        add.title = group && !group.writable ? '本机只支持查看订阅。' : '';
      }
      group?.controls?.forEach(({ toggle, edit, remove, refresh }, row) => {
        toggle.disabled = remove.disabled = locked || group.editing?.row === row;
        edit.disabled = locked || Boolean(group.editing);
        refresh.disabled = locked || !canRefreshDnsSubscription(list, row);
        refresh.title = DEMO ? '本地演示不会下载订阅。' : refresh.disabled ? '请先启用 SmartDNS 和此订阅，并分别保存。' : '立即更新';
      });
    });
  }
  const NAT_SUBVIEWS = {
    rules: ['NAT规则', 'rules'],
    ports: ['端口映射', 'ports'],
    dmz: ['DMZ主机', 'dmz'],
    upnp: ['UPnP', 'upnp']
  };
  function setNatSubview(name = state.natSubview) {
    if (!Object.hasOwn(NAT_SUBVIEWS, name)) name = 'rules';
    state.natSubview = name;
    const [, panelName] = NAT_SUBVIEWS[name];
    all('[data-nat-panel]').forEach(panel => { panel.hidden = panel.dataset.natPanel !== panelName; });
    all('[data-nat-subview]').forEach(button => {
      const active = button.dataset.natSubview === name;
      button.classList.toggle('is-active', active);
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
    const title = NAT_SUBVIEWS[name][0];
    $('nat-save-bar').hidden = !['ports', 'dmz'].includes(name);
    text('nat-rules-heading', '端口映射');
    text('page-title', title);
    text('breadcrumb-page', title);
    document.title = title + ' · VenCI（闻西）';
    syncNatControls();
  }
  function renderNat(data) {
    delete state.inlineEditors.nat;
    state.natRows = [];
    $('nat-rules-body').replaceChildren();
    (Array.isArray(data.rules) ? data.rules : []).forEach(rule => appendNatRule(rule));
    if (!state.natRows.length) emptyRow($('nat-rules-body'), 7, modeText('暂无端口映射。', '本页演示内存没有端口映射样例（非设备）。'));
    $('nat-dmz-enabled').checked = data.dmz.enabled === true;
    inputValue('nat-dmz-host', data.dmz.host);
    const reason = data.upnp.reason || '设备未提供 UPnP 能力。';
    $('nat-upnp-settings-notice').textContent = 'UPnP 设置与映射列表不可用：' + reason + ' 未显示启用控件。';
    $('nat-upnp-status-notice').textContent = data.upnp.status === 'unsupported'
      ? '运行状态未知 / 不可用：' + reason
      : '设备没有提供 UPnP 服务运行证据；状态未知。';
    $('nat-upnp-state').textContent = data.upnp.status === 'unsupported' ? '不可用 / 运行状态未知' : '运行状态未知';
    $('nat-capability-notice').textContent = DEMO
      ? '本地演示：端口映射和 DMZ 仅保存在本页内存。通用 NAT 规则和 UPnP 不可用。'
      : '支持 IPv4 端口映射和 DMZ。当前版本不支持通用 NAT 规则和 UPnP。';
    setNatSubview(state.natSubview);
    syncNatControls();
  }
  function appendNatRule(rule = {}, adding = false) {
    const body = $('nat-rules-body');
    const updateEmpty = () => {
      if (!state.natRows.length && !hasInlineEditor('nat')) {
        emptyRow(body, 7, modeText('暂无端口映射。', '本页演示内存没有端口映射样例（非设备）。'));
      } else if (!state.natRows.length) body.replaceChildren(state.inlineEditors.nat.row);
      syncNatControls();
    };
    const rowRule = {
      id: str(rule.id), name: str(rule.name), enabled: rule.enabled !== false,
      protocol: ['tcp', 'udp', 'tcpudp'].includes(rule.protocol) ? rule.protocol : 'tcp',
      src_zone: 'wan', src_port: str(rule.src_port), dest_zone: 'lan',
      dest_ip: str(rule.dest_ip), dest_port: str(rule.dest_port), reflection: rule.reflection === true
    };
    const status = makeStatusToggle(rowRule.enabled, '端口映射状态');
    const name = makeInput('', 'text', rowRule.name); name.maxLength = 80; name.setAttribute('aria-label', 'NAT 规则名称');
    const protocol = makeSelect('', [['tcp', 'TCP'], ['udp', 'UDP'], ['tcpudp', 'TCP/UDP']], rowRule.protocol);
    protocol.setAttribute('aria-label', 'NAT 协议');
    const sourcePort = makeInput('', 'text', rowRule.src_port); sourcePort.maxLength = 11; sourcePort.placeholder = '80 或 8000-8010'; sourcePort.setAttribute('aria-label', 'WAN 端口');
    const host = makeInput('', 'text', rowRule.dest_ip); host.maxLength = 15; host.placeholder = '192.168.8.20'; host.inputMode = 'decimal'; host.setAttribute('aria-label', 'LAN IPv4 地址');
    const destPort = makeInput('', 'text', rowRule.dest_port); destPort.maxLength = 11; destPort.placeholder = '80 或 8000-8010'; destPort.setAttribute('aria-label', 'LAN 端口');
    const reflection = makeInput('', 'checkbox');
    reflection.setAttribute('role', 'switch');
    reflection.checked = rowRule.reflection;
    reflection.setAttribute('aria-label', '启用回环');
    const remove = element('button', 'table-action-button table-delete-toggle', '删除');
    remove.type = 'button';
    const actions = element('div', 'config-row-actions nat-row-actions');
    const tr = element('tr');
    const row = { rule: rowRule, status, name, protocol, sourcePort, host, destPort, reflection, tr, row: tr };
    const matchesOriginal = item => item.name === rowRule.name && item.protocol === rowRule.protocol &&
      item.enabled === rowRule.enabled && item.reflection === rowRule.reflection &&
      item.src_port === rowRule.src_port && item.dest_ip === rowRule.dest_ip && item.dest_port === rowRule.dest_port;
    status.addEventListener('click', () => {
      if (!canOpenInlineEditor('nat') || !state.natRows.includes(row)) return;
      if (!rowRule.id) {
        rowRule.enabled = !rowRule.enabled;
        setStatusToggle(status, rowRule.enabled);
        markDirty('nat');
        return;
      }
      const baseline = state.config.nat;
      const matches = baseline && Array.isArray(baseline.rules) ? baseline.rules.filter(item => item.id === rowRule.id) : [];
      if (matches.length !== 1 || !matchesOriginal(matches[0])) {
        flash('找不到唯一且未编辑的已保存端口映射；未切换状态。请刷新核实。', 'warning');
        return;
      }
      const payload = { rules: clone(baseline.rules), dmz: clone(baseline.dmz) };
      const saved = payload.rules.find(item => item.id === rowRule.id);
      saved.enabled = !matches[0].enabled;
      void commitImmediateToggle('nat', payload, '端口映射状态已保存。');
    });
    const controls = [name, protocol, sourcePort, host, destPort, reflection];
    let stagedReflection = rowRule.reflection;
    const render = () => {
      tr.classList.remove('inline-entry-editor');
      reflection.checked = stagedReflection;
      const label = name.value.trim() || '新映射';
      edit.setAttribute('aria-label', '编辑端口映射 ' + label);
      remove.setAttribute('aria-label', '删除端口映射 ' + label);
      const td = element('td'); td.append(actions);
      tr.replaceChildren(cell(label), cell(protocol.value === 'tcpudp' ? 'TCP/UDP' : protocol.value.toUpperCase()),
        cell(sourcePort.value.trim(), 'mono'), cell(host.value.trim(), 'mono'), cell(destPort.value.trim(), 'mono'),
        cell(reflection.checked ? '启用' : '停用'), td);
    };
    const open = isNew => openConfigRowEditor({ view: 'nat', entry: row, rows: state.natRows,
      adding: isNew, body, addButton: $('nat-add-rule'), controls, focus: name, render, empty: updateEmpty,
      validate: rows => {
        collectNatRules(rows);
        stagedReflection = reflection.checked;
      } });
    const edit = inlineAction('编辑', 'table-edit-toggle', () => open(false));
    actions.append(status, edit, remove);
    remove.addEventListener('click', () => {
      if (!canOpenInlineEditor('nat') || !state.natRows.includes(row)) return;
      if (!rowRule.id) {
        state.natRows = state.natRows.filter(item => item !== row);
        tr.remove();
        updateEmpty();
        markDirty('nat');
        return;
      }
      const baseline = state.config.nat;
      const matches = baseline && Array.isArray(baseline.rules) ? baseline.rules.filter(item => item.id === rowRule.id) : [];
      if (matches.length !== 1 || !matchesOriginal(matches[0])) {
        flash('找不到唯一且未编辑的已保存端口映射；未删除。请刷新核实。', 'warning');
        return;
      }
      const payload = { rules: baseline.rules.filter(item => item.id !== rowRule.id), dmz: clone(baseline.dmz) };
      void confirmImmediateDelete({
        view: 'nat', scope: '端口映射「' + (rowRule.name || '未命名') + '」', payload,
        successMessage: '端口映射已删除并保存。',
        current: () => !hasInlineEditor('nat') && state.config.nat === baseline && state.natRows.includes(row) &&
          state.config.nat.rules.filter(item => item.id === rowRule.id).length === 1
      });
    });
    if (adding) { open(true); return row; }
    render();
    body.append(tr);
    state.natRows.push(row);
    return row;
  }
  function natPortRange(value) {
    if (!/^\d{1,5}(?:-\d{1,5})?$/.test(value)) return false;
    const parts = value.split('-').map(Number);
    return parts.every(port => port >= 1 && port <= 65535) && (parts.length === 1 || parts[0] <= parts[1]);
  }
  function collectNatRules(rows) {
    fail(rows.length <= 32, '端口映射最多 32 条。');
    return rows.map(row => {
      const name = row.name.value.trim();
      const srcPort = row.sourcePort.value.trim();
      const destPort = row.destPort.value.trim();
      const destIp = row.host.value.trim();
      fail(name.length > 0 && bytesOf(name) <= 80 && !/[\u0000-\u001f\u007f]/.test(name),
        '端口映射名称为必填，最多 80 字节。', row.name);
      fail(['tcp', 'udp', 'tcpudp'].includes(row.protocol.value), '请选择 TCP、UDP 或 TCP/UDP。', row.protocol);
      fail(natPortRange(srcPort), 'WAN 端口必须为 1–65535 的端口或递增范围。', row.sourcePort);
      fail(validIPv4(destIp), 'LAN 主机必须填写 IPv4 地址。', row.host);
      fail(natPortRange(destPort), 'LAN 端口必须为 1–65535 的端口或递增范围。', row.destPort);
      return { ...(row.rule.id ? { id: row.rule.id } : {}), name, enabled: row.rule.enabled,
        protocol: row.protocol.value, src_zone: 'wan', src_port: srcPort, dest_zone: 'lan',
        dest_ip: destIp, dest_port: destPort, reflection: row.reflection.checked };
    });
  }
  function collectNat() {
    fail(!hasInlineEditor('nat'), '请先完成或取消正在编辑的端口映射。');
    const rules = collectNatRules(state.natRows);
    const dmzEnabled = $('nat-dmz-enabled').checked;
    const dmzHost = $('nat-dmz-host').value.trim();
    fail(!dmzHost || validIPv4(dmzHost), 'DMZ 主机地址必须是 IPv4 地址。', $('nat-dmz-host'));
    fail(!dmzEnabled || Boolean(dmzHost), '启用 DMZ 前必须填写 LAN IPv4 主机地址。', $('nat-dmz-host'));
    return { rules, dmz: { enabled: dmzEnabled, host: dmzHost } };
  }
  function syncNatControls() {
    const blocked = Boolean(writeBlocked()) || !state.ready.has('nat');
    $('nat-save').disabled = blocked || !['ports', 'dmz'].includes(state.natSubview);
    $('nat-add-rule').disabled = blocked || state.natRows.length >= 32;
    ['nat-dmz-enabled', 'nat-dmz-host'].forEach(id => { $(id).disabled = blocked; });
    all('input,select,button', $('nat-rules-body')).forEach(control => { control.disabled = blocked; });
  }
  function renderFirewall(data) {
    text('firewall-enabled', data.enabled === true ? '已设为开机启用' : data.enabled === false ? '未设为开机启用，请检查防火墙设置。' : '设备未提供状态');
    text('firewall-input', data.wan_input);
    text('firewall-forward', data.wan_forward);
    $('flow-software').checked = data.flow_offloading;
    $('flow-hardware').checked = data.flow_offloading_hw;
  }
  function renderSystem(data) {
    ['hostname', 'timezone', 'zonename', 'description'].forEach(key => inputValue('system-' + key, data[key]));
    $('system-zone-preset').value = 'custom';
  }
  function collectDns(settingsOnly = false) {
    const enabled = $('dns-enabled').checked;
    const selectedMode = $('dns-mode').value;
    const mode = enabled ? selectedMode : 'udp';
    const dnsLabel1 = mode === 'doh' ? '上游DoH1' : mode === 'multi' ? '上游DNS1' : '首选DNS';
    const dnsLabel2 = mode === 'doh' ? '上游DoH2' : mode === 'multi' ? '上游DNS2' : '备用DNS';
    const enteredPrimary = $('dns-primary').value.trim();
    const enteredSecondary = $('dns-secondary').value.trim();
    const extraUpstreams = ['dns-upstream-3', 'dns-upstream-4']
      .map(id => $(id).value.trim()).filter(Boolean);
    // Slots 3 and 4 are intentionally retained in the form when the
    // administrator changes modes, but never enter a UDP/proxy payload.
    // This prevents stale hidden values from making an otherwise valid
    // two-server configuration fail the backend's <=2 contract.
    const upstreams = enabled && ['multi', 'doh'].includes(mode)
      ? [enteredPrimary, enteredSecondary, ...extraUpstreams].filter(Boolean)
      : enabled ? [enteredPrimary, enteredSecondary].filter(Boolean) : [];
    // Keep the legacy aliases aligned with compacted upstreams[] when an
    // empty input slot precedes a later nonempty multi/DoH slot.
    const primary = upstreams[0] || '';
    const secondary = upstreams[1] || '';
    const forceProxy = enabled && (mode === 'proxy' || mode === 'doh' && $('dns-force-proxy').checked);
    const serveExpired = enabled && mode !== 'udp' && $('dns-serve-expired').checked;
    const cacheSize = Number($('dns-cache-size').value);
    fail(['udp', 'multi', 'doh', 'proxy'].includes(selectedMode), '请选择有效的 DNS 模式。', $('dns-mode'));
    fail(/^\d+$/.test($('dns-cache-size').value) && Number.isInteger(cacheSize) && cacheSize >= 0 && cacheSize <= 65535,
      '缓存大小必须为 0–65535 之间的整数。', $('dns-cache-size'));
    if (enabled) {
      fail(Boolean(enteredPrimary), '启用 DNS 自定义配置时必须填写' + dnsLabel1 + '。', $('dns-primary'));
      const endpoint = mode === 'doh' ? validDnsHttps : validDnsAddress;
      fail(endpoint(primary), dnsLabel1 + (mode === 'doh' ? ' 必须为 HTTPS 地址。' : ' 必须为有效的 IPv4 或 IPv6 地址。'), $('dns-primary'));
      fail(!enteredSecondary || endpoint(enteredSecondary), dnsLabel2 + (mode === 'doh' ? ' 必须为 HTTPS 地址。' : ' 必须为有效的 IPv4 或 IPv6 地址。'), $('dns-secondary'));
      if (mode === 'multi' || mode === 'doh') {
        fail(upstreams.length <= 4, '多上游 / DoH 模式最多支持 4 个上游。', $('dns-upstream-4'));
        for (const id of ['dns-upstream-3', 'dns-upstream-4']) {
          const value = $(id).value.trim();
          fail(!value || endpoint(value), mode === 'doh' ? '每个 DoH 上游都必须是 HTTPS URL。' : '每个上游必须是有效的 IPv4 或 IPv6 地址。', $(id));
        }
        const normalized = upstreams.map(value => value.toLowerCase());
        fail(new Set(normalized).size === normalized.length, '所有非空 DNS 上游必须互不重复。', $('dns-secondary'));
      } else {
        fail(!enteredSecondary || enteredSecondary.toLowerCase() !== enteredPrimary.toLowerCase(),
          dnsLabel1 + ' 与 ' + dnsLabel2 + ' 必须不同。', $('dns-secondary'));
      }
      if (mode === 'udp') fail(!state.dnsRows.length, '域名规则需要 SmartDNS 模式；请删除规则或切换解析模式。', $('dns-mode'));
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
      fail(['default', 'primary', 'secondary'].includes(target), '请选择受支持的上游。', row.target);
      if (enabled && mode !== 'udp') {
        fail(target !== 'secondary' || Boolean(secondary), '选择“其余上游”时，至少要填两个上游地址。', row.target);
        fail(forceProxy ? ruleMode === 'proxy' : ruleMode === 'forward',
          '查询方式必须与上方的上游代理设置一致。', row.mode);
      }
      return { domain, mode: ruleMode, target };
    });
    fail(state.dnsOverrides.length <= MAX_DNS_OVERRIDES, '最多支持 32 条 DNS 覆盖。');
    const overrideDomains = new Set();
    const overrides = state.dnsOverrides.map(row => {
      const domain = row.domain.value.trim().toLowerCase();
      const ip = row.ip.value.trim();
      fail(validDnsDomain(domain), 'DNS 覆盖必须使用有效域名。', row.domain);
      fail(!overrideDomains.has(domain), 'DNS 覆盖中存在重复域名。', row.domain);
      overrideDomains.add(domain);
      fail(validDNS(ip), 'DNS 覆盖地址必须是有效的单播 IPv4 或 IPv6 地址。', row.ip);
      return { domain, ip };
    });
    return {
      enabled, primary, secondary, block_aaaa: $('dns-block-aaaa').checked,
      dualstack: $('dns-dualstack').checked, intercept: enabled && mode !== 'udp' && $('dns-intercept').checked,
      mode, force_proxy: forceProxy, serve_expired: serveExpired,
      cache_size: cacheSize, rules, overrides, upstreams, ...(!settingsOnly ? collectDnsLists() : {})
    };
  }
  function collectDnsLists() {
    const lists = collectDnsDomains();
    DNS_LISTS.forEach(list => {
      const group = state.dnsSubscriptions[list];
      if (group?.writable) lists[list + '_subscriptions'] = group.rows.map(({ name, url, enabled }) => ({ name, url, enabled }));
      else lists[list + '_urls'] = clone(state.config.dns?.[list + '_urls'] || []);
    });
    return lists;
  }
  function collectDnsDomains() {
    return Object.fromEntries(DNS_LIST_FIELDS.map(([key, id, label, max]) => {
      const input = $(id);
      const values = [];
      const seen = new Set();
      input.value.split(/\r?\n/).forEach((line, index) => {
        const value = line.trim();
        if (!value) return;
        fail(validDnsListDomain(value), label + '第 ' + (index + 1) + ' 行：请填写有效域名，无需协议、路径或通配符。', input);
        const normalized = value.toLowerCase();
        fail(!seen.has(normalized), label + '第 ' + (index + 1) + ' 行重复。', input);
        seen.add(normalized);
        values.push(normalized);
      });
      fail(values.length <= max, label + '最多 ' + max + ' 条。', input);
      return [key, values];
    }));
  }
  function dnsPayloadFromBaseline(data, rules, overrides) {
    const payload = {
      enabled: data.enabled, primary: data.primary, secondary: data.secondary,
      block_aaaa: data.block_aaaa, mode: data.mode, force_proxy: data.force_proxy,
      dualstack: data.dualstack, intercept: data.intercept, serve_expired: data.serve_expired,
      cache_size: data.cache_size, rules: clone(rules || []), overrides: clone(overrides || [])
    };
    DNS_LIST_FIELDS.forEach(([key]) => { payload[key] = clone(data[key]); });
    DNS_LISTS.forEach(list => {
      const rows = data[list + '_subscriptions'];
      if (Array.isArray(rows)) payload[list + '_subscriptions'] = rows.map(({ name, url, enabled }) => ({ name, url, enabled }));
      else payload[list + '_urls'] = clone(data[list + '_urls']);
    });
    if (Array.isArray(data.upstreams)) payload.upstreams = clone(data.upstreams);
    return payload;
  }
  async function saveDnsSection(scope) {
    if (writeBlocked() || state.view !== 'dns' || !state.ready.has('dns')) return;
    const baseline = state.config.dns;
    let payload;
    try {
      if (scope === 'settings') {
        const adding = [...state.dnsRows, ...state.dnsOverrides].find(row => row.adding);
        fail(!adding, '请先将新增条目加入列表，或取消新增。', adding?.domain);
      }
      payload = { ...dnsPayloadFromBaseline(baseline, baseline.rules, baseline.overrides),
        ...(scope === 'lists' ? collectDnsDomains() : collectDns(true)) };
      if (scope === 'lists' && baseline.mode === 'udp') delete payload.rules;
    } catch (error) { flash(error.message, 'error'); return; }
    await commitDns(payload, scope === 'lists' ? '手填域名已保存。' : 'DNS 设置已保存。', data => {
      if (scope === 'lists') renderDnsDomains(data);
      else renderDnsSettings(data);
      state.dnsDirty.delete(scope);
      if (!state.dnsDirty.size) state.dirty.delete('dns');
      updateDirty('dns');
    }, scope === 'lists' ? data => DNS_LIST_FIELDS.every(([key]) => {
      const domains = new Set(data[key]);
      return domains.size === payload[key].length && payload[key].every(domain => domains.has(domain));
    }) : undefined);
  }
  async function readDnsAfterWrite() {
    const controller = new AbortController();
    const deadline = window.setTimeout(() => controller.abort(), 8000);
    try { return await api('dns', { signal: controller.signal }); }
    finally { window.clearTimeout(deadline); }
  }
  async function commitDns(payload, successMessage, update, matches = () => true) {
    if (writeBlocked() || state.view !== 'dns' || !state.ready.has('dns')) return false;
    if (bytesOf(JSON.stringify(payload)) > MAX_BODY) {
      flash('DNS 配置超过 16,384 字节，请减少条目。', 'error');
      return false;
    }
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    const current = () => epoch === state.epoch && viewEpoch === state.viewEpoch && state.view === 'dns';
    state.writing = true;
    window.clearTimeout(state.statusTimer); window.clearTimeout(state.logsTimer);
    syncWriteAccess();
    let applied = false;
    try {
      requireApplied(await api('dns', { method: 'POST', body: payload }));
      if (!current()) return false;
      applied = true;
      const data = await api('dns');
      if (!current()) return false;
      if (!validConfig('dns', data) || !matches(data)) throw new ApiError('INVALID_RESPONSE', '未能核实保存后的 DNS 配置。');
      state.config.dns = data;
      update(data);
      flash(modeText(successMessage, '演示配置已保存到本页内存，未写入真实设备。'), 'success');
      return true;
    } catch (error) {
      if (!current()) return false;
      if (authError(error)) handleError(error, '保存 DNS 配置失败');
      else if (applied || ['TIMEOUT', 'NETWORK_ERROR', 'ABORTED', 'RESPONSE_TOO_LARGE', 'INVALID_RESPONSE', 'INCOMPATIBLE_APPLY', 'INCOMPATIBLE_PENDING'].includes(error.code)) {
        state.ready.delete('dns');
        flash('未能核实 DNS 写入结果。草稿仍显示在本页；不会自动重试。请重新进入页面读取设备配置。 ' + describeError(error), 'warning');
      } else handleError(error, '保存 DNS 配置失败');
      return false;
    } finally {
      if (epoch === state.epoch) {
        state.writing = false;
        syncWriteAccess();
        scheduleStatus(); scheduleLogs();
      }
    }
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
    if (key === 'network') {
      const { wan, lan } = payload;
      const pppoe = wan.proto === 'pppoe';
      return [
        'WAN：' + ({ dhcp: '自动获取 DHCP', pppoe: 'PPPoE 拨号', static: '静态 IPv4' })[wan.proto],
        'MTU：' + (wan.mtu === undefined ? '保留当前设置' : wan.mtu ?? '自动（' + (pppoe ? 1492 : 1500) + '）'),
        ...(pppoe ? ['定时重拨：' + (wan.redial_enabled === undefined ? '保留当前设置' :
          wan.redial_enabled ? '每日 ' + wan.redial_time + '（路由器本地时间）' : '关闭')] : []),
        'LAN：' + lan.ipaddr + ' / ' + lan.netmask,
        'WAN MAC：' + (wan.macaddr || '不使用自定义 MAC'),
        'LAN MAC：' + (lan.macaddr || '不使用自定义 MAC'),
        ...(pppoe ? [wan.password_clear ? '明确清除已保存的宽带密码' : wan.password ? '更新宽带密码（不展示）' : '保留已保存的宽带密码'] : [])
      ];
    }
    if (key === 'dns') return [
      'DNS：' + (payload.enabled ? '启用' : '停用') + ' · ' + ({ udp: 'dnsmasq UDP', multi: 'SmartDNS 多上游', doh: 'SmartDNS DoH', proxy: 'SmartDNS 代理' })[payload.mode],
      '首选DNS / 备用DNS：' + (payload.primary || '未配置') + (payload.secondary ? ' / ' + payload.secondary : ''),
      'AAAA 过滤：' + (payload.block_aaaa ? '启用' : '停用') + ' · 缓存：' + payload.cache_size,
      '双栈优选：' + (!payload.dualstack ? '关闭' : payload.block_aaaa ? '已勾选（AAAA 过滤优先）' : '已勾选') +
        ' · 局域网强制 DNS：' + (payload.intercept ? '开启' : '关闭'),
      '上游经代理查询：' + (payload.force_proxy ? '开启' : '关闭') + ' · 过期缓存：' + (payload.serve_expired ? '允许' : '关闭'),
      'SmartDNS 域名规则：' + payload.rules.length + ' 条 · DNS 覆盖：' + payload.overrides.length + ' 条'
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
      ...payload.servers.map(server => (server.name || server.id) + ' · ' + server.interface + ' · ' + (server.disabled ? 'DHCP 停用' : 'DHCP 启用') + ' · ' + (server.ipaddr || '未配置 IPv4') + (server.netmask ? ' / ' + server.netmask : '')),
      '静态租约：' + payload.leases.length + ' 条（' + payload.leases.filter(lease => lease.disabled).length + ' 条停用，' + payload.leases.filter(lease => lease.dns.length > 0).length + ' 条自定义 DNS 覆盖）',
      'IPv4 DHCP 黑名单：' + payload.blacklist.ipv4.length + ' 个 MAC',
      'IPv6 DHCPv6 黑名单：' + payload.blacklist.ipv6.length + ' 个 MAC（firewall4 UDP 规则）'];
    if (key === 'firewall') return ['软件转发加速：' + (payload.flow_offloading ? '启用' : '停用'), '硬件转发加速：' + (payload.flow_offloading_hw ? '启用' : '停用'), 'WAN 安全策略保持不变。'];
    if (key === 'arp') return ['ARP 绑定：' + payload.entries.length + ' 条', '模式：' + (payload.mode === 'unique' ? '唯一（一对一配置策略）' : '普通'), '提示：不等同于 ARP 防欺骗。'];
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
    if (key === 'arp') return collectArp();
    if (key === 'nat') return collectNat();
    fail(!$('flow-hardware').checked || $('flow-software').checked, '硬件转发加速需要同时启用软件转发加速。', $('flow-software'));
    return { flow_offloading: $('flow-software').checked, flow_offloading_hw: $('flow-hardware').checked };
  }
  async function saveConfiguration(event, key) {
    event.preventDefault();
    if (!CONFIG_VIEWS.includes(key) || key === 'dhcp-clients') return;
    if (key === 'dns') {
      if (optionalId('dns-panel-settings')?.hidden) return;
      return saveDnsSection('settings');
    }
    if (key === 'nat' && !['ports', 'dmz'].includes(state.natSubview)) {
      flash(state.natSubview === 'rules' ? '独立 NAT 策略接口尚未确认，未发送配置。' : 'UPnP 当前不可用，未发送配置。', 'warning');
      return;
    }
    const blocked = writeBlocked();
    if (blocked || !state.ready.has(key)) { flash(blocked || '请先成功读取当前配置。', 'warning'); return; }
    if (!canOpenInlineEditor(key)) return;
    let payload;
    try {
      payload = collectConfiguration(key);
      fail(bytesOf(JSON.stringify(payload)) <= MAX_BODY, '配置超过 16,384 字节，请减少配置条目。');
    } catch (error) { flash(error.message, 'error'); return; }
    const changedLAN = key === 'network' && state.config.network.lan.ipaddr !== payload.lan.ipaddr;
    const epoch = state.epoch;
    const viewEpoch = state.viewEpoch;
    if (writeBlocked() || state.view !== key || !state.ready.has(key)) return;
      const form = configForm(key);
      if (!form) return;
      const submit = form.querySelector('button[type="submit"]');
    const label = submit.textContent;
    submit.dataset.idleText = label;
    state.writing = true;
    submit.textContent = modeText('正在写入…', '正在保存演示…');
    window.clearTimeout(state.statusTimer); window.clearTimeout(state.logsTimer);
    syncWriteAccess();
    let saved = false;
    try {
      const result = await api(configAction(key), { method: 'POST', body: configWritePayload(key, payload) });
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
        if (form) clearSecrets(form);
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
    const confirmed = await askConfirm({ title: DEMO ? '模拟更改管理员密码？' : '确认更改管理员密码？', summary: [DEMO ? '仅演示改密流程，不保存或校验真实设备密码。' : '当前密码将被新密码替换。', '密码不会展示或写入浏览器存储。'], warning: DEMO ? '真实设备密码不会改变。' : '其他旧会话将退出，当前会话凭据会更新。', confirm: '确认更改密码' });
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
      if (epoch === state.epoch) handleError(error, ['TIMEOUT', 'NETWORK_ERROR'].includes(error.code) ? '未确认密码是否已更改。请先核实登录状态，勿连续提交' : '更改密码失败');
    } finally { if (epoch === state.epoch) { clearSecrets($('password-form')); state.writing = false; syncWriteAccess(); scheduleStatus(); } }
  }

  function renderLogs() {
    const term = $('logs-filter').value.toLocaleLowerCase();
    const filtered = term ? state.logs.filter(line => line.toLocaleLowerCase().includes(term)) : state.logs;
    $('log-lines').textContent = filtered.length ? filtered.join('\n') : term ? '没有匹配的日志。' : '本次读取没有返回日志。';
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
    } catch (error) { if (epoch === state.epoch) handleError(error, '读取系统日志失败。若页面仍有内容，则为上次读取的日志'); }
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

  async function logout() {
    if (state.writing || state.dialogOpen) return;
    const epoch = state.epoch;
    state.writing = true; syncWriteAccess();
    try {
      await api('logout', { method: 'POST', body: {} });
      if (epoch === state.epoch) showAuth({ authenticated: false, needs_password: false }, DEMO ? '已退出本页演示会话，未操作真实设备。' : '已安全退出管理员会话。', true);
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
      text('reboot-result', DEMO ? '已模拟重启并退出本页演示会话，未向真实设备发送重启命令。点击下方按钮可返回演示登录。' : '设备已接受重启请求。请等待设备启动，再点击“重新连接管理界面”。');
    } catch (error) {
      if (epoch !== state.epoch) return;
      if (['TIMEOUT', 'NETWORK_ERROR'].includes(error.code)) {
        state.rebooting = true;
        text('reboot-result', '未收到设备确认，设备可能正在重启。请稍候重新连接，勿反复发送重启命令。' + describeError(error));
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
    ['metric-uptime', 'metric-memory', 'metric-memory-detail', 'metric-connections', 'metric-connections-detail', 'metric-wan', 'metric-wan-detail', 'status-hostname', 'status-model', 'status-board', 'status-firmware', 'status-kernel', 'status-load', 'status-memory', 'status-localtime', 'status-wan-proto', 'status-wan-ipv4', 'status-wan-ipv6', 'status-wan-uptime', 'status-lan', 'status-client-count', 'clients-count'].forEach(id => text(id, '—'));
    text('status-wan-state', '—'); $('status-wan-state').className = 'status-tag'; $('memory-meter').hidden = true;
    emptyRow($('clients-body'), 4, '尚未读取客户端数据');
    text('dhcp-clients-count', '—');
    emptyRow($('dhcp-clients-body'), 7, '尚未读取 DHCP 客户端数据');
    emptyRow($('interfaces-body'), 5, '尚未读取接口计数');
    const traffic = initTrafficView();
    if (traffic) {
      text('traffic-ipv4-count', '—');
      text('traffic-ipv6-count', '—');
      emptyRow(traffic.ipv4Body, 8, '尚未读取 IPv4 在线设备流量；仅接受后端 online=true 的设备行。');
      emptyRow(traffic.ipv6Body, 8, '尚未读取 IPv6 在线设备流量；仅接受后端 online=true 的设备行。');
      traffic.ipv4Note.textContent = DEMO
        ? '演示数据（非设备）· 尚未读取。'
        : '尚未读取 IPv4 在线设备流量；设备未返回 online=true 前不会显示 DHCP 租约。';
      traffic.ipv6Note.textContent = DEMO
        ? 'IPv6 演示数据（非设备）· 尚未读取。'
        : '尚未读取 IPv6 在线设备流量；设备未返回 online=true 前不会显示 DHCPv6 租约。';
      setTrafficTab('ipv4');
    }
    $('log-lines').textContent = '尚未读取设备日志。'; text('logs-count', '尚未读取');
    $('logs-download').disabled = true;
    $('reboot-result').hidden = true; $('reconnect-button').hidden = true; $('reboot-ack').checked = false;
    renderRates(); drawCharts();
  }

  function setNavExpanded(toggle, expanded) {
    const items = $(toggle.getAttribute('aria-controls'));
    items.hidden = !expanded;
    toggle.setAttribute('aria-expanded', str(expanded));
  }
  function showNavGroup(view, fromGroup = false) {
    all('.nav-group-toggle').forEach(toggle => {
      const items = $(toggle.getAttribute('aria-controls'));
      const active = all('[data-view]', items).some(button => button.dataset.view === view);
      toggle.classList.toggle('has-current', active);
      setNavExpanded(toggle, active);
    });
    if (!fromGroup) {
      $('app-shell').classList.remove('nav-open');
      $('menu-toggle').setAttribute('aria-expanded', 'false');
    }
  }

  function bindEvents() {
    // Confirmation and selection checkboxes retain their native semantics.
    ['wan-redial-enabled', 'wan-peerdns', 'dns-enabled', 'dns-block-aaaa', 'dns-dualstack',
      'dns-intercept', 'dns-force-proxy', 'dns-serve-expired', 'ipv6-wan-enabled', 'ipv6-lan-enabled',
      'flow-software', 'flow-hardware', 'nat-dmz-enabled', 'ntp-enabled', 'ntp-local-server-enabled',
      'ntp-server-lan-only', 'logs-auto', 'logs-scroll'].forEach(id => $(id).setAttribute('role', 'switch'));
    const traffic = initTrafficView();
    if (traffic) {
      const tabs = all('[data-traffic-tab]', traffic.tabs)
        .filter(button => ['ipv4', 'ipv6', 'interfaces'].includes(trafficTabName(button.dataset.trafficTab)));
      tabs.forEach((button, index) => {
        button.addEventListener('click', () => setTrafficTab(button.dataset.trafficTab));
        button.addEventListener('keydown', event => {
          let next;
          if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
          else if (event.key === 'ArrowLeft') next = (index + tabs.length - 1) % tabs.length;
          else if (event.key === 'Home') next = 0;
          else if (event.key === 'End') next = tabs.length - 1;
          if (next !== undefined) {
            event.preventDefault();
            setTrafficTab(tabs[next].dataset.trafficTab, true);
          }
        });
      });
      setTrafficTab('ipv4');
    }
    $('auth-form').addEventListener('submit', login);
    $('auth-retry').addEventListener('click', bootstrap);
    $('logout-button').addEventListener('click', logout);
    $('notice-dismiss').addEventListener('click', () => { $('notice').hidden = true; });
    $('dialog-cancel').addEventListener('click', () => finishDialog(false));
    $('dialog-confirm').addEventListener('click', () => finishDialog(true));
    $('action-dialog').addEventListener('cancel', event => { event.preventDefault(); finishDialog(false); });
    $('action-dialog').addEventListener('close', () => { if (!$('action-dialog').open && state.dialogOpen) finishDialog(false); });
    $('menu-toggle').addEventListener('click', () => { const opened = $('app-shell').classList.toggle('nav-open'); $('menu-toggle').setAttribute('aria-expanded', str(opened)); });
    all('[data-view]').forEach(button => button.addEventListener('click', () => {
      if (button.dataset.view === 'nat' && button.dataset.natSubview) {
        void navigate('nat', { natSubview: button.dataset.natSubview });
      } else void navigate(button.dataset.view);
    }));
    all('.nav-group-toggle').forEach(toggle => toggle.addEventListener('click', () => {
      const items = $(toggle.getAttribute('aria-controls'));
      if (!items.hidden) return setNavExpanded(toggle, false);
      const first = items.querySelector('[data-view]');
      if (first) return navigate(first.dataset.view, { natSubview: first.dataset.natSubview, fromGroup: true });
    }));
    all('[data-go]').forEach(button => button.addEventListener('click', () => navigate(button.dataset.go)));
    all('[data-dns-tab]').forEach((button, index, buttons) => {
      button.addEventListener('click', () => setDnsTab(button.dataset.dnsTab));
      button.addEventListener('keydown', event => {
        let next;
        if (event.key === 'ArrowRight') next = (index + 1) % buttons.length;
        else if (event.key === 'ArrowLeft') next = (index + buttons.length - 1) % buttons.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = buttons.length - 1;
        if (next !== undefined) { event.preventDefault(); setDnsTab(buttons[next].dataset.dnsTab, true); }
      });
    });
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
      const form = configForm(key);
      if (!form) return;
      form.noValidate = true;
      form.addEventListener('submit', event => saveConfiguration(event, key));
        const recordEdit = event => {
          if (!isNtpControl(event.target) && !event.target?.hasAttribute?.('data-inline-field') &&
            !(key === 'network' && ['wan-redial-hour', 'wan-redial-minute'].includes(event.target?.id)) &&
            !(key === 'ddns' && event.target?.classList?.contains('ddns-selection'))) {
          markDirty(key, key === 'dns' && DNS_LIST_FIELDS.some(([, id]) => id === event.target?.id) ? 'lists' : undefined);
        }
      };
      form.addEventListener('input', recordEdit);
      form.addEventListener('change', recordEdit);
    });
    bindNtpControls();
    bindArpControls();
    bindDnsSubscriptionControls();
    bindWolControls();
    const ipv6Tabs = all('[data-ipv6-tab]');
    ipv6Tabs.forEach((button, index) => {
      button.addEventListener('click', () => setIPv6Tab(button.dataset.ipv6Tab));
      button.addEventListener('keydown', event => {
        let next;
        if (event.key === 'ArrowRight') next = (index + 1) % ipv6Tabs.length;
        else if (event.key === 'ArrowLeft') next = (index + ipv6Tabs.length - 1) % ipv6Tabs.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = ipv6Tabs.length - 1;
        if (next !== undefined) {
          event.preventDefault();
          setIPv6Tab(ipv6Tabs[next].dataset.ipv6Tab, true);
        }
      });
    });
    setIPv6Tab(state.ipv6Tab);
    bindRedialPicker();
    $('wan-mtu').addEventListener('input', () => { $('wan-mtu').dataset.auto = str(!$('wan-mtu').value.trim()); });
    $('wan-proto').addEventListener('change', () => {
      if ($('wan-mtu').dataset.auto === 'true') inputValue('wan-mtu', defaultWanMtu());
      updateWANControls();
    });
    $('wan-redial-enabled').addEventListener('change', () => updateWANControls());
    $('wan-peerdns').addEventListener('change', () => updateWANControls());
    Object.keys(INTERFACE_DNS_FIELDS).forEach(id => {
      const button = dnsAddressList(id)?.querySelector('[data-dns-add]');
      button?.addEventListener('click', () => {
        if (!button.disabled) addDnsAddressInput(id)?.focus({ preventScroll: true });
      });
    });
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
      appendLease({}, true);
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
        appendBlacklistRow(family, {}, true);
      });
    });
    $('add-route').addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('static-routes')) return;
      if (state.routeRows.length >= MAX_ROUTES) { flash('最多支持 ' + MAX_ROUTES + ' 条静态路由。', 'warning'); return; }
      appendRoute({ metric: 0 }, false, true);
    });
    $('dns-add-rule').addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('dns')) return;
      if (state.dnsRows.length >= MAX_DNS_RULES) { flash('最多支持 ' + MAX_DNS_RULES + ' 条 SmartDNS 域名规则。', 'warning'); return; }
      const row = appendDnsRule();
      row.domain.focus();
    });
    $('dns-add-override').addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('dns')) return;
      if (state.dnsOverrides.length >= MAX_DNS_OVERRIDES) { flash('最多支持 ' + MAX_DNS_OVERRIDES + ' 条 DNS 覆盖。', 'warning'); return; }
      const row = appendDnsOverride();
      if (row) row.domain.focus();
    });
    $('nat-add-rule').addEventListener('click', () => {
      if (writeBlocked() || !state.ready.has('nat')) return;
      if (state.natRows.length >= 32) { flash('端口映射最多 32 条。', 'warning'); return; }
      appendNatRule({}, true);
    });
    $('dns-mode').addEventListener('change', () => {
      if ($('dns-mode').value === 'proxy') $('dns-force-proxy').checked = true;
      else if (['udp', 'multi'].includes($('dns-mode').value)) $('dns-force-proxy').checked = false;
      syncDnsControls();
    });
    ['dns-enabled', 'dns-block-aaaa', 'dns-force-proxy', 'dns-serve-expired'].forEach(id =>
      $(id).addEventListener('change', syncDnsControls));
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
    $('ddns-export').addEventListener('click', exportDdnsTemplate);
    $('ddns-import').addEventListener('click', () => {
      if (!writeBlocked() && state.ready.has('ddns')) $('ddns-import-file').click();
    });
    $('ddns-import-file').addEventListener('change', event => {
      const file = event.target.files && event.target.files[0];
      event.target.value = '';
      if (file) void importDdnsFile(file);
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
    window.addEventListener('offline', () => { abortReadRequests(); window.clearTimeout(state.statusTimer); window.clearTimeout(state.logsTimer); syncWriteAccess(); updateConnection(); });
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
      if (document.hidden) { abortReadRequests(); if (state.statusController) state.statusController.abort(); return; }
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
