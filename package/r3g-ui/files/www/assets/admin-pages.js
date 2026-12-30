// SPDX-License-Identifier: GPL-2.0-only
(() => {
  'use strict';

  const BOARD = 'xiaomi,mi-router-3g';
  const FORMAT = 'r3g-lite-settings-v1';
  const LIMITS = { backup: 2 * 1024 * 1024, firmware: 64 * 1024 * 1024 };
  const PHRASES = { backup: 'RESTORE R3G V1', firmware: 'UPGRADE R3G V1' };
  const KINDS = ['backup', 'firmware'];
  const BACKUP_REQUIRED = ['/etc/config/network', '/etc/config/wireless', '/etc/config/system', '/etc/config/dhcp', '/etc/config/firewall'];
  const BACKUP_FILES = [...BACKUP_REQUIRED, '/etc/config/smartdns', '/etc/config/ddns', '/etc/config/upnpd', '/etc/config/mwan3',
    ...['nat-policies', 'mac-groups', 'ipv6-groups', 'time-groups', 'connection-limits', 'mac-access'].map(name => '/etc/r3g-ui/' + name + '.json'),
    ...['frp', 'pptp', 'l2tp', 'ikev2', 'ipsec', 'wireguard'].flatMap(protocol => ['server', 'client'].map(role => '/etc/r3g-ui/vpn-' + protocol + '-' + role + '.json')),
    '/etc/r3g-ui/vpn-accounts.json'];
  const bytes = value => new TextEncoder().encode(value).length;
  const safeText = (value, maximum) => typeof value === 'string' && bytes(value) > 0 && bytes(value) <= maximum &&
    !/[\u0000-\u001f\u007f-\u009f\ud800-\udfff]/u.test(value);
  const validName = value => typeof value === 'string' && bytes(value) <= 64 && !/[\u0000-\u001f\u007f-\u009f\ud800-\udfff]/u.test(value);
  const MAX_ACCOUNT_TIME = 4102444800; // Backend metadata range, through 2100-01-01 UTC.
  const validTime = value => value === null || (Number.isSafeInteger(value) && value >= 0 && value <= MAX_ACCOUNT_TIME);
  const validId = value => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
  const validHash = value => typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value);
  const validToken = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value);
  const problem = (message, code = 'INVALID_RESPONSE', status = 0) => Object.assign(new Error(message), { code, status });

  function create(ctx) {
    const { state, $, all } = ctx;
    let active = '', generation = 0, reading = false, ownWrite = null;
    let accounts = [], rows = [], editor = null, accountsReady = false, accountsAvailable = false, accountsUncertain = false;
    let maintenance = null, maintenanceUnknown = false;
    const stages = { backup: null, firmware: null };
    const controllers = new Set();
    const node = (tag, className = '', value) => {
      const result = document.createElement(tag);
      if (className) result.className = className;
      if (value !== undefined) result.textContent = String(value);
      return result;
    };
    const setText = (id, value) => { $(id).textContent = value; };
    const stamp = () => ({ generation, epoch: state.epoch, view: active });
    const current = ticket => ticket.generation === generation && ticket.epoch === state.epoch &&
      ticket.view === active && Boolean(state.session?.authenticated);
    const authenticated = () => Boolean(state.session?.authenticated);
    const blocked = () => ctx.writeBlocked() || (state.maintenanceQueued ? '维护操作已排队，请等待并手动重新连接；勿重复提交。' : '');
    const update = () => { if (ctx.syncWriteAccess) ctx.syncWriteAccess(); sync(); };
    const report = (error, context, ticket) => { if (!ticket || current(ticket)) ctx.handleError(error, context); };
    function controller() {
      const result = new AbortController();
      controllers.add(result);
      state.controllers.add(result);
      return result;
    }
    function untrack(value) { controllers.delete(value); state.controllers.delete(value); }
    function clearSecretInputs(root) {
      if (ctx.clearSecrets) ctx.clearSecrets(root);
      all('[data-secret]', root).forEach(input => {
        input.value = '';
        if (input.type !== 'file') input.type = 'password';
      });
    }
    async function writing(task) {
      const token = { epoch: state.epoch };
      ownWrite = token;
      state.writing = true;
      update();
      try { return await task(); }
      finally {
        if (ownWrite === token) {
          ownWrite = null;
          if (token.epoch === state.epoch) state.writing = false;
          update();
        }
      }
    }
    function allowWrite() {
      const reason = blocked();
      if (reason) { ctx.flash(reason, 'warning'); return false; }
      return true;
    }
    function bind(id, type, action) {
      $(id).addEventListener(type, async event => {
        event.preventDefault();
        const ticket = stamp();
        try { await action(event); }
        catch (error) { report(error, '操作未完成', ticket); }
      });
    }

    // Only metadata is retained. Passwords live in data-secret inputs, never in state/config or browser storage.
    function parseAccounts(result) {
      if (!result || typeof result !== 'object' || typeof result.available !== 'boolean' || typeof result.integrated !== 'boolean')
        throw problem('账号库响应缺少明确的能力标志。');
      if (!result.available) return { available: false, accounts: [] };
      if (!Array.isArray(result.accounts) || result.accounts.length > 32) throw problem('账号列表格式或数量无效。');
      const ids = new Set(), names = new Set();
      const list = result.accounts.map(entry => {
        if (!entry || !validId(entry.id) || ids.has(entry.id) || !safeText(entry.username, 64) || names.has(entry.username) ||
          (entry.name !== undefined && !validName(entry.name)) ||
          typeof entry.password_set !== 'boolean' || !validTime(entry.start) || !validTime(entry.expires) ||
          (entry.start !== null && entry.expires !== null && entry.expires <= entry.start))
          throw problem('账号库包含无效或重复记录，未开放写入。');
        ids.add(entry.id); names.add(entry.username);
        return { id: entry.id, name: entry.name || '', username: entry.username, password_set: entry.password_set, start: entry.start, expires: entry.expires };
      });
      return { available: true, accounts: list };
    }
    const metadata = entry => ({ id: entry.id, name: entry.name, username: entry.username, start: entry.start, expires: entry.expires });
    function inputTime(value) {
      if (value === null) return '';
      const date = new Date(value * 1000);
      if (!Number.isFinite(date.getTime())) return '';
      const pad = number => String(number).padStart(2, '0');
      return String(date.getFullYear()).padStart(4, '0') + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate()) +
        'T' + pad(date.getHours()) + ':' + pad(date.getMinutes()) + ':' + pad(date.getSeconds());
    }
    function readTime(input) {
      if (!input.value) return null;
      if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?$/.test(input.value)) throw problem('请填写有效的开始 / 到期时间。', 'VALIDATION');
      const value = new Date(input.value).getTime() / 1000;
      const normalized = input.value.length === 16 ? input.value + ':00' : input.value;
      if (!validTime(value) || inputTime(value) !== normalized) throw problem('时间无效或位于本地时区跳时区间，请重新选择。', 'VALIDATION');
      return value;
    }
    function timeLabel(value) { return value === null ? '不限' : new Date(value * 1000).toLocaleString('zh-CN', { hour12: false }); }
    function accountStatus(entry) {
      const now = Math.floor(Date.now() / 1000);
      return entry.expires !== null && now >= entry.expires ? '已到期' : entry.start !== null && now < entry.start ? '未开始' : '有效';
    }
    function accountButton(label, action, callback) {
      const button = node('button', 'button button-small', label);
      button.type = 'button'; button.dataset.accountAction = action;
      button.addEventListener('click', async () => {
        const ticket = stamp();
        try { await callback(); }
        catch (error) { report(error, '账号操作未完成', ticket); }
      });
      return button;
    }
    function field(type, name, value, label) {
      const input = node('input');
      input.type = type; input.value = value; input.autocomplete = 'off';
      input.dataset.accountField = name; input.setAttribute('aria-label', label);
      return input;
    }
    function dirty() { state.dirty.add('vpn-accounts'); sync(); }
    function snapshotEditor() {
      return editor ? { id: editor.entry?.id || '', name: editor.name.value, username: editor.username.value, password: editor.password.value,
        changed: editor.passwordDirty, visible: editor.password.type === 'text', start: editor.start.value, expires: editor.expires.value } : null;
    }
    function drawRow(row, editing = false, draft = null) {
      const entry = row.entry;
      const prior = draft || { password: row.password?.value || '', visible: row.password?.type === 'text', changed: false };
      if (row.password) row.password.value = '';
      row.tr.replaceChildren();
      row.tr.className = editing ? 'inline-entry-editor' : '';
      row.tr.dataset.accountId = entry?.id || '';
      row.tr.append(node('td', 'col-sequence', rows.indexOf(row) + 1));
      const nameCell = node('td', 'col-name');
      if (editing) {
        row.name = field('text', 'name', draft?.name ?? entry?.name ?? '', '账号自定义名称');
        row.name.maxLength = 64; row.name.placeholder = '可自定义中文名称';
        row.name.addEventListener('input', dirty); nameCell.append(row.name);
      } else { nameCell.textContent = entry.name || '—'; nameCell.title = entry.name; }
      row.tr.append(nameCell);
      const usernameCell = node('td', 'col-username');
      if (editing) {
        row.username = field('text', 'username', draft ? draft.username : entry?.username || '', '登录账号');
        row.username.maxLength = 64;
        row.username.addEventListener('input', dirty);
        usernameCell.append(row.username);
      } else { usernameCell.textContent = entry.username; usernameCell.title = entry.username; }
      row.tr.append(usernameCell);
      const passwordCell = node('td', 'col-password');
      row.password = field('password', 'password', prior.password, '账号密码');
      row.password.setAttribute('data-secret', '');
      row.password.maxLength = 128; row.password.spellcheck = false;
      row.password.readOnly = !editing;
      row.password.placeholder = entry?.password_set ? (editing ? '留空表示不修改密码' : '已设置，点击显示读取') : '未设置';
      row.passwordDirty = Boolean(prior.changed);
      if (prior.visible) row.password.type = 'text';
      row.password.addEventListener('input', () => { row.passwordDirty = true; dirty(); });
      row.reveal = accountButton(row.password.type === 'text' ? '隐藏' : '显示', 'reveal', () => reveal(row));
      passwordCell.append(row.password, row.reveal);
      row.tr.append(passwordCell);
      for (const key of ['start', 'expires']) {
        const cell = node('td', key === 'start' ? 'col-start' : 'col-expires');
        if (editing) {
          row[key] = field('datetime-local', key, draft ? draft[key] : inputTime(entry?.[key] ?? null), key === 'start' ? '开始时间（留空不限）' : '到期时间（留空不限）');
          row[key].step = '1'; row[key].min = inputTime(0); row[key].max = inputTime(MAX_ACCOUNT_TIME);
          row[key].addEventListener('input', dirty); cell.append(row[key]);
        } else { cell.textContent = timeLabel(entry[key]); cell.title = cell.textContent; }
        row.tr.append(cell);
      }
      const actions = node('td', 'col-actions');
      if (entry) actions.append(node('div', 'read-only', accountStatus(entry) + '（元数据）'));
      const buttons = node('div', 'config-row-actions');
      if (editing) {
        row.save = accountButton('保存', 'save', () => saveAccount(row));
        row.cancel = accountButton('取消', 'cancel', () => cancelEditor());
        buttons.append(row.save, row.cancel);
      } else {
        row.edit = accountButton('编辑', 'edit', () => {
          if (!allowWrite() || editor || !accountsReady || !accountsAvailable || accountsUncertain) return;
          editor = row; drawRow(row, true); dirty(); sync(); row.name.focus();
        });
        row.remove = accountButton('删除', 'delete', () => deleteAccount(row));
        buttons.append(row.edit, row.remove);
      }
      actions.append(buttons); row.tr.append(actions);
    }
    function emptyAccounts(message) {
      const cell = node('td', 'table-empty', message); cell.colSpan = 7;
      const tr = node('tr'); tr.append(cell); $('vpn-accounts-body').replaceChildren(tr);
    }
    function drawAccounts(draft = null) {
      clearSecretInputs($('view-vpn-accounts'));
      $('vpn-accounts-body').replaceChildren();
      rows = accounts.map(entry => ({ entry, tr: node('tr') })); editor = null;
      rows.forEach(row => { drawRow(row); $('vpn-accounts-body').append(row.tr); });
      if (draft) {
        let row = rows.find(item => item.entry.id === draft.id);
        // A request may have committed before its response was lost. Adopt only the freshly read stable ID.
        if (!row && !draft.id) row = rows.find(item => item.entry.username === draft.username);
        if (!row) {
          row = { entry: null, tr: node('tr') }; rows.push(row); $('vpn-accounts-body').append(row.tr);
        }
        if (row) { editor = row; drawRow(row, true, draft); dirty(); }
      }
      if (!rows.length) emptyAccounts(accountsAvailable ? '暂无账号，点击“新增账号”直接在表格中添加。' : '账号库当前不可用。');
    }
    function addAccount() {
      if (!allowWrite() || !accountsReady || !accountsAvailable || accountsUncertain || editor || accounts.length >= 32) return;
      if (!rows.length) $('vpn-accounts-body').replaceChildren();
      const row = { entry: null, tr: node('tr') }; rows.push(row); editor = row;
      drawRow(row, true); $('vpn-accounts-body').append(row.tr); dirty(); sync(); row.name.focus();
    }
    function cancelEditor() {
      if (!editor || state.writing || state.dialogOpen) return;
      const row = editor; editor = null; row.password.value = '';
      if (row.entry) drawRow(row);
      else { row.tr.remove(); rows = rows.filter(item => item !== row); }
      if (!rows.length) emptyAccounts('暂无账号，点击“新增账号”直接在表格中添加。');
      state.dirty.delete('vpn-accounts'); sync();
    }
    async function loadAccounts() {
      if (reading || state.writing || state.dialogOpen || !authenticated()) return;
      if (ctx.demo) {
        accountsReady = true; accountsAvailable = false;
        setText('vpn-accounts-status', '本地演示：账号库不可用，不读取、显示或保存真实账号；请勿输入真实密码。');
        drawAccounts(); sync(); return;
      }
      const ticket = stamp(), lifetime = controller();
      reading = true; accountsReady = false; sync();
      try {
        const parsed = parseAccounts(await ctx.api('vpn.accounts', { signal: lifetime.signal }));
        if (!current(ticket)) return;
        const draft = snapshotEditor();
        accounts = parsed.accounts; accountsAvailable = parsed.available; accountsUncertain = false; accountsReady = true;
        try { drawAccounts(draft); } finally { if (draft) draft.password = ''; }
        state.ready.add('vpn-accounts');
        setText('vpn-accounts-status', accountsAvailable ? '已读取 ' + accounts.length + ' / 32 个账号。自定义名称可留空；名称与登录账号各最多 64 UTF-8 字节。非空短弱密码允许保存（最多 128 字节），请自行评估风险。独立账号库尚未绑定 VPN 协议。' + (editor ? ' 先前草稿仍保留，请核对后再保存。' : '') : '设备未开放账号库，当前不能新增或修改。');
      } catch (error) {
        if (current(ticket)) { accountsReady = false; setText('vpn-accounts-status', '账号读取失败；现有草稿保留，重新读取成功后才能保存。'); report(error, '读取账号库失败', ticket); }
      } finally { untrack(lifetime); if (current(ticket)) { reading = false; sync(); } }
    }
    function intendedMatches(list, intended) {
      return list.length === intended.length && intended.every(entry => {
        const actual = entry.id ? list.find(item => item.id === entry.id) : list.find(item => item.username === entry.username);
        return actual && actual.name === entry.name && actual.username === entry.username && actual.start === entry.start && actual.expires === entry.expires &&
          (!entry.password || actual.password_set);
      });
    }
    async function persistAccounts(intended) {
      const ticket = stamp(), lifetime = controller();
      try {
        await writing(async () => {
          accountsUncertain = true;
          const result = await ctx.api('vpn.accounts', { method: 'POST', body: { accounts: intended }, signal: lifetime.signal });
          if (!current(ticket)) return;
          if (!result || result.applied !== true || !Array.isArray(result.accounts)) throw problem('设备未确认账号保存及列表回读，请重新读取核对。');
          // Check the POST list, then independently reread metadata; never reuse a provisional/local ID.
          const posted = parseAccounts({ available: true, integrated: false, accounts: result.accounts }).accounts;
          if (!intendedMatches(posted, intended)) throw problem('保存应答与提交列表不一致，请重新读取核对。');
          const readback = parseAccounts(await ctx.api('vpn.accounts', { signal: lifetime.signal }));
          if (!current(ticket)) return;
          if (!readback.available || !intendedMatches(readback.accounts, intended) ||
            posted.some(entry => !readback.accounts.some(actual => actual.id === entry.id && actual.username === entry.username)))
            throw problem('账号回读不一致，请重新读取核对；不会自动重试保存。');
          accounts = readback.accounts; accountsAvailable = true; accountsReady = true; accountsUncertain = false;
          state.dirty.delete('vpn-accounts'); drawAccounts();
          setText('vpn-accounts-status', '账号列表已保存并回读稳定 ID，共 ' + accounts.length + ' / 32 个。协议绑定尚未启用。');
          ctx.flash('账号列表已保存并回读；时间仅为元数据，不改变 VPN 登录控制。', 'success');
        });
      } catch (error) {
        if (current(ticket)) {
          setText('vpn-accounts-status', '保存未获完整回读确认，草稿保留。请先重新读取核对设备列表；不会自动重试写入。');
          report(error, '保存账号未完成', ticket);
        }
      } finally { intended.forEach(entry => { if ('password' in entry) entry.password = ''; }); untrack(lifetime); sync(); }
    }
    async function saveAccount(row) {
      if (!allowWrite() || row !== editor || !accountsReady || !accountsAvailable || accountsUncertain) return;
      const username = row.username.value;
      const name = row.name.value;
      if (!validName(name)) throw problem('自定义名称最多 64 个 UTF-8 字节，不能含控制字符，可留空。', 'VALIDATION');
      if (!safeText(username, 64)) throw problem('登录账号须为非空 UTF-8 文本，最多 64 字节，不能含控制字符。', 'VALIDATION');
      if (accounts.some(entry => entry.id !== row.entry?.id && entry.username === username)) throw problem('登录账号不能重复。', 'VALIDATION');
      const entry = { name, username, start: readTime(row.start), expires: readTime(row.expires) };
      if (entry.start !== null && entry.expires !== null && entry.expires <= entry.start) throw problem('到期时间须晚于开始时间，或留空不限。', 'VALIDATION');
      if (row.entry) entry.id = row.entry.id;
      if (!row.entry || row.passwordDirty) {
        if (!safeText(row.password.value, 128)) throw problem('密码须为非空 UTF-8 文本，最多 128 字节，不能含控制字符；没有强度或最短长度门槛。', 'VALIDATION');
        entry.password = row.password.value;
      }
      const intended = accounts.map(metadata);
      if (row.entry) {
        const index = intended.findIndex(item => item.id === row.entry.id);
        if (index < 0) throw problem('原账号已不在最近读取的列表，请重新读取后核对草稿。', 'VALIDATION');
        intended[index] = entry;
      } else { if (intended.length >= 32) throw problem('最多只能保存 32 个账号。', 'VALIDATION'); intended.push(entry); }
      await persistAccounts(intended);
    }
    async function deleteAccount(row) {
      if (!allowWrite() || editor || !accountsReady || !accountsAvailable || accountsUncertain || !row.entry) return;
      const ticket = stamp(), id = row.entry.id;
      const confirmed = await ctx.askConfirm({ title: '确认删除账号？', description: '确认后立即保存完整账号列表，仅删除选中的稳定 ID。',
        summary: ['名称：' + (row.entry.name || '未命名'), '登录账号：' + row.entry.username], warning: '此操作不会删除其它账号，也不会操作尚未绑定的 VPN 协议。', confirm: '确认删除', danger: true });
      if (!confirmed || !current(ticket) || !allowWrite() || !accounts.some(entry => entry.id === id)) return;
      await persistAccounts(accounts.filter(entry => entry.id !== id).map(metadata));
    }
    async function reveal(row) {
      if (row.password.type === 'text') { row.password.type = 'password'; row.reveal.textContent = '显示'; return; }
      if (row.password.value) { row.password.type = 'text'; row.reveal.textContent = '隐藏'; return; }
      if (!allowWrite() || ctx.demo || !accountsReady || !accountsAvailable || !row.entry?.password_set) return;
      const ticket = stamp(), lifetime = controller(), input = row.password;
      try {
        await writing(async () => {
          const result = await ctx.api('vpn.accounts.reveal', { method: 'POST', body: { id: row.entry.id }, signal: lifetime.signal });
          if (!current(ticket) || input !== row.password) { if (result && typeof result.password === 'string') result.password = ''; return; }
          if (!result || result.id !== row.entry.id || !safeText(result.password, 128)) throw problem('单条密码响应无效，未显示。');
          input.value = result.password; result.password = '';
          input.type = 'text'; row.reveal.textContent = '隐藏';
        });
      } finally { untrack(lifetime); }
    }

    function capability(name) {
      if (!maintenance || maintenance.available !== true || maintenance.board !== BOARD) return false;
      const flag = { backup: 'backup_available', restore: 'restore_available', upgrade: 'firmware_available' }[name];
      if (Object.hasOwn(maintenance, flag)) return maintenance[flag] === true;
      // Explicit booleans only; also accept the original nested capability proposal.
      return maintenance.capabilities && typeof maintenance.capabilities === 'object' ?
        maintenance.capabilities[name] === true : maintenance[name] === true;
    }
    function kindAvailable(kind) { return capability(kind === 'firmware' ? 'upgrade' : 'restore'); }
    function expected(kind) {
      const value = $('maintenance-' + kind + '-sha').value.trim();
      if (value && !validHash(value)) throw problem('预期 SHA-256 必须是 64 个十六进制字符，或留空。', 'VALIDATION');
      return value.toLowerCase();
    }
    function hashMatches(kind) {
      try { const hash = expected(kind); return !hash || hash === stages[kind]?.sha256; } catch (_) { return false; }
    }
    function stageNotice(kind) {
      if (stages[kind]) setText('maintenance-' + kind + '-result', stages[kind].validated && hashMatches(kind) ?
        kind === 'firmware' && stages[kind].allowKeep === false && $('maintenance-firmware-keep').checked ?
          '设备已完成暂存校验，但此镜像不允许保留配置。请取消升级，或核对发布说明并备份后手动取消“保留现有配置”。尚未写入。' :
          '设备已完成暂存校验，尚未写入。请核对大小、摘要和机型后再确认。' : '暂存信息或预期摘要不符合要求，禁止写入。请取消暂存后检查来源，勿直接重试。');
    }
    function clearStage(kind, message = '') {
      stages[kind] = null;
      const prefix = 'maintenance-' + kind + '-';
      $(prefix + 'stage').hidden = true; $(prefix + 'file').value = ''; $(prefix + 'sha').value = '';
      $(prefix + 'confirm').value = ''; $(prefix + 'ack').checked = false;
      ['size', 'board', 'hash'].forEach(key => setText(prefix + key, '—'));
      setText(prefix + 'result', message || (kind === 'firmware' ? '尚未选择固件文件。' : '尚未选择备份文件。'));
    }
    function showStage(kind, stage) {
      stages[kind] = stage;
      const prefix = 'maintenance-' + kind + '-';
      $(prefix + 'stage').hidden = false; $(prefix + 'file').value = '';
      setText(prefix + 'size', stage.size === null ? '未返回有效文件大小' : stage.size + ' 字节（' + (stage.size / 1048576).toFixed(2) + ' MiB）');
      setText(prefix + 'board', stage.board || '未返回明确机型'); setText(prefix + 'hash', stage.sha256 || '未返回有效摘要');
      stageNotice(kind);
    }
    function validBackup(root) {
      const value = root?.backup;
      return root && Object.keys(root).length === 1 && value && Object.keys(value).length === 3 &&
        value.format === FORMAT && value.board === BOARD && value.files && typeof value.files === 'object' && !Array.isArray(value.files) &&
        Object.keys(value.files).length === BACKUP_FILES.length && BACKUP_FILES.every(path => Object.hasOwn(value.files, path) &&
          (typeof value.files[path] === 'string' && bytes(value.files[path]) <= 262144 && !value.files[path].includes('\u0000') ||
            value.files[path] === null && !BACKUP_REQUIRED.includes(path)));
    }
    async function loadMaintenance() {
      if (reading || state.writing || state.dialogOpen || !authenticated()) return;
      if (ctx.demo) {
        maintenance = null;
        setText('maintenance-status', '本地演示：设备维护不可用，所有备份、上传、恢复及升级按钮均已禁用；不会上传任何文件或模拟真实成功。');
        sync(); return;
      }
      const ticket = stamp(), lifetime = controller(); reading = true; sync();
      try {
        const result = await ctx.api('maintenance', { signal: lifetime.signal });
        if (!current(ticket)) return;
        if (!result || typeof result.available !== 'boolean') throw problem('维护接口未返回明确的能力标志。');
        maintenance = result;
        const status = result.job?.state || result.operation?.status || result.status;
        if (result.queued === true || result.operation?.queued === true || ['queued', 'running', 'executing', 'reboot_queued'].includes(status)) state.maintenanceQueued = true;
        else if (result.queued === false || result.operation?.queued === false || ['failed', 'idle', 'cancelled'].includes(status) ||
          Object.hasOwn(result, 'job') && result.job === null && (result.stage === null || result.stage?.owned === true && result.stage.state === 'staged')) {
          state.maintenanceQueued = false; maintenanceUnknown = false; state.maintenanceUncertain = false;
        }
        if (Object.hasOwn(result, 'stage')) {
          const saved = result.stage;
          for (const kind of KINDS) {
            const local = stages[kind];
            if (local && (!saved || saved.owned !== true || saved.state !== 'staged' || saved.kind !== kind || saved.token !== local.token ||
              saved.validated !== true || saved.size !== local.size || !validHash(saved.sha256) || saved.sha256.toLowerCase() !== local.sha256 ||
              typeof saved.expires_in !== 'number' || saved.expires_in <= 0))
              clearStage(kind, '重新读取未确认原暂存仍有效，可能已到期、替换或结束。未提交或重试写入，请核对后重新选择文件。');
          }
        }
        if (status === 'failed') KINDS.forEach(kind => clearStage(kind, '设备报告上次任务失败。请核对状态和文件来源后重新选择；未自动重试。'));
        state.ready.add('maintenance');
        setText('maintenance-status', state.maintenanceQueued ? '维护操作仍在排队或执行中；未确认写入成功，等待重启后手动重新连接。' : status === 'failed' ?
          '设备报告上次维护操作失败；请核对设备及日志，不会自动重试。' : !result.available ? '设备维护功能当前不可用。' : result.board !== BOARD ?
            '设备未返回 R3G v1 的明确机型标识，所有维护写入已禁用。' : maintenanceUnknown ? '上次请求结果仍未知，设备未明确返回空闲 / 失败状态，写入保持禁用。' :
              result.stage?.owned === false ? '另一管理员会话持有设备暂存文件；不会覆盖，请等待暂存到期或由原会话取消。' :
                '已读取 R3G v1 维护能力；仅明确启用的功能可操作。上传校验不等于已完成写入或实机验证。');
      } catch (error) {
        if (current(ticket)) { maintenance = null; setText('maintenance-status', '读取维护状态失败，维护写入已禁用；请手动重新读取。'); report(error, '读取维护状态失败', ticket); }
      } finally { untrack(lifetime); if (current(ticket)) { reading = false; update(); } }
    }
    function maintenanceAllowed(kind) {
      if (ctx.demo || active !== 'maintenance' || !kindAvailable(kind) || maintenanceUnknown || state.maintenanceQueued || maintenance?.stage?.owned === false) return false;
      return allowWrite();
    }
    async function backup() {
      if (ctx.demo || active !== 'maintenance' || !capability('backup') || maintenanceUnknown || !allowWrite()) return;
      const ticket = stamp();
      const yes = await ctx.askConfirm({ title: '下载包含敏感信息的配置备份？', description: '备份含 Wi-Fi / VPN 凭据，请保存在可信位置。',
        summary: ['仅包含设备固定清单内的配置文件。', '不含管理员密码、NAND 原始内容和校准分区。'], confirm: '下载备份' });
      if (!yes || !current(ticket) || !allowWrite()) return;
      await writing(async () => {
        const result = await ctx.api('maintenance.backup', { method: 'POST', body: {} });
        if (!current(ticket)) return;
        if (!validBackup(result)) throw problem('设备未返回本项目 R3G v1 格式的完整配置备份。');
        const serialized = JSON.stringify(result);
        if (bytes(serialized) > LIMITS.backup) throw problem('配置备份超过 2 MiB，未下载。');
        const url = URL.createObjectURL(new Blob([serialized], { type: 'application/json' }));
        const anchor = node('a'); anchor.href = url; anchor.download = 'r3g-v1-settings.json';
        try { document.body.append(anchor); anchor.click(); }
        finally { anchor.remove(); URL.revokeObjectURL(url); }
        setText('maintenance-status', '已请求下载配置备份；请核对下载文件并妥善保管其中的敏感信息。');
      });
    }
    async function rawUpload(kind, file, lifetime) {
      if (ctx.demo || !ctx.secureTransport() || !ctx.online() || !authenticated() || typeof state.session.csrf !== 'string' || !state.session.csrf)
        throw problem('上传需要在线 HTTPS 管理会话及 CSRF 令牌，未发送文件。', 'UPLOAD_AUTH');
      let timedOut = false;
      const timeout = window.setTimeout(() => { timedOut = true; lifetime.abort(); }, 120000);
      try {
        const response = await fetch('/cgi-bin/r3g-api?action=maintenance.upload', {
          method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: lifetime.signal,
          headers: { Accept: 'application/json', 'Content-Type': 'application/octet-stream', 'X-R3G-Request': '1',
            'X-R3G-Upload-Kind': kind, 'X-CSRF-Token': state.session.csrf }, body: file
        });
        const raw = await response.text();
        if (raw.length > 2097152) throw problem('上传响应过大。');
        let result;
        try { result = JSON.parse(raw); } catch (_) { throw problem('设备未返回有效上传 JSON。'); }
        if (!result || typeof result.ok !== 'boolean') throw problem('设备上传响应格式无效。');
        if (!response.ok || !result.ok) throw problem('设备拒绝上传，请核对维护状态与文件。', String(result.error?.code || 'HTTP_' + response.status), response.status);
        return result.data;
      } catch (error) {
        if (error.name === 'AbortError') throw problem(timedOut ? '上传超时，结果未知；请重新读取状态，不会自动重传。' : '上传已取消，未自动重传。', timedOut ? 'TIMEOUT' : 'ABORTED');
        throw error.code ? error : problem('上传连接中断，结果未知；请重新读取状态，不会自动重传。', 'NETWORK_ERROR');
      } finally { window.clearTimeout(timeout); }
    }
    async function upload(kind) {
      if (!maintenanceAllowed(kind) || stages.backup || stages.firmware) return;
      const file = $('maintenance-' + kind + '-file').files?.[0];
      if (!file) return;
      const ticket = stamp(), lifetime = controller();
      let sent = false;
      try {
        if (!Number.isSafeInteger(file.size) || file.size <= 0 || file.size > LIMITS[kind]) throw problem(kind === 'firmware' ? '固件须为非空文件，最大 64 MiB。' : '备份须为非空文件，最大 2 MiB。', 'VALIDATION');
        const hash = expected(kind);
        await writing(async () => {
          if (kind === 'backup') {
            let value;
            try { value = JSON.parse(await file.text()); } catch (_) { throw problem('备份不是有效 JSON，未上传。', 'VALIDATION'); }
            if (!validBackup(value)) throw problem('只接受 R3G v1 的 r3g-lite-settings-v1 配置备份；普通归档、管理员密码及原始分区备份不能恢复。', 'VALIDATION');
          }
          if (!current(ticket)) return;
          setText('maintenance-' + kind + '-result', '正在上传并由设备校验，尚未提交写入；请勿重复操作。');
          sent = true;
          const result = await rawUpload(kind, file, lifetime);
          if (!current(ticket)) return;
          if (!result || !validToken(result.token)) throw problem('设备未返回有效暂存令牌，请重新读取维护状态。');
          const stageBoard = result.board === undefined ? maintenance?.board : result.board;
          const stage = { token: result.token, kind, sha256: validHash(result.sha256) ? result.sha256.toLowerCase() : '', allowKeep: result.allow_keep !== false,
            size: Number.isSafeInteger(result.size) && result.size > 0 && result.size <= LIMITS[kind] ? result.size : null,
            board: typeof stageBoard === 'string' && stageBoard.length <= 128 ? stageBoard : '', validated: result.validated === true && result.kind === kind &&
              stageBoard === BOARD && result.size === file.size && validHash(result.sha256) && (!hash || hash === result.sha256.toLowerCase()) };
          showStage(kind, stage);
          if (!stage.validated || (hash && hash !== stage.sha256)) throw problem('暂存校验、机型、大小或预期 SHA-256 不匹配；禁止写入，请手动取消暂存。', 'VALIDATION');
        });
      } catch (error) {
        if (current(ticket)) {
          if (sent && !stages[kind]) { maintenanceUnknown = true; state.maintenanceUncertain = true; }
          setText('maintenance-' + kind + '-result', stages[kind] ? '校验未通过，禁止写入；请检查文件来源并取消暂存。' :
            sent ? '上传结果未知，已暂停维护写入。请重新读取状态，不会自动重传。' : '文件检查未通过，未上传；请核对格式、大小及预期摘要。');
          report(error, '上传校验未完成', ticket);
        }
      } finally { if (current(ticket)) $('maintenance-' + kind + '-file').value = ''; untrack(lifetime); update(); }
    }
    async function cancel(kind) {
      const stage = stages[kind], ticket = stamp();
      if (!stage || !maintenanceAllowed(kind)) return;
      await writing(async () => {
        const result = await ctx.api('maintenance.cancel', { method: 'POST', body: { token: stage.token } });
        if (!current(ticket)) return;
        if (result?.cancelled !== true && result?.canceled !== true) throw problem('设备尚未确认取消暂存，请重新读取状态。');
        clearStage(kind, '设备已确认取消暂存，未提交恢复 / 升级。');
      });
    }
    async function commit(kind) {
      const stage = stages[kind], prefix = 'maintenance-' + kind + '-', ticket = stamp();
      if (!stage || !stage.validated || !maintenanceAllowed(kind)) return;
      if (!hashMatches(kind) || $(prefix + 'confirm').value !== PHRASES[kind] || !$(prefix + 'ack').checked)
        throw problem('请核对 SHA-256、完全输入指定确认文字并勾选风险确认。', 'VALIDATION');
      const keep = kind === 'firmware' && $('maintenance-firmware-keep').checked;
      if (keep && stage.allowKeep === false) throw problem('设备明确报告此镜像不允许保留配置，未提交升级。', 'VALIDATION');
      const yes = await ctx.askConfirm({ title: kind === 'firmware' ? '确认升级 R3G v1 固件？' : '确认恢复 R3G v1 配置？',
        description: '将提交一次不可自动重试的设备写入请求。排队应答不代表已经写入成功。',
        summary: ['机型：小米 R3G v1（不支持 v2）', 'SHA-256：' + stage.sha256, ...(kind === 'firmware' ? ['保留配置：' + (keep ? '是' : '否')] : [])],
        warning: '连接可能中断，请使用有线连接并保持供电，等待重启后手动重新连接。', confirm: '确认提交一次', danger: true });
      if (!yes || !current(ticket) || stages[kind] !== stage || !maintenanceAllowed(kind) || !hashMatches(kind) ||
        $(prefix + 'confirm').value !== PHRASES[kind] || !$(prefix + 'ack').checked) return;
      const body = { token: stage.token, sha256: stage.sha256, confirm: PHRASES[kind] };
      if (kind === 'firmware') body.keep = keep;
      try {
        await writing(async () => {
          const result = await ctx.api('maintenance.commit', { method: 'POST', body });
          if (!current(ticket)) return;
          if (result?.queued !== true) throw problem('设备未明确确认排队，不能认定已经恢复 / 刷写成功。');
          state.maintenanceQueued = true; maintenanceUnknown = false; state.maintenanceUncertain = false;
          KINDS.forEach(value => clearStage(value, '请求已排队；未确认写入成功，请等待重启后手动重新连接。'));
          setText('maintenance-status', '设备已接收排队请求，尚未确认恢复 / 刷写成功。请勿断电或重复提交，等待重启后手动重新连接。');
          ctx.flash('维护请求已排队，不代表已写入成功；请等待重启后手动重新连接。', 'warning');
        });
      } catch (error) {
        if (current(ticket)) {
          maintenanceUnknown = true; state.maintenanceUncertain = true;
          setText('maintenance-status', '写入结果未知，已禁止重复提交。请重新读取设备维护状态；不会自动重试。');
          report(error, '维护提交未获确认', ticket);
        }
      } finally { update(); }
    }

    function sync() {
      const busy = Boolean(blocked()), readBlocked = !authenticated() || !ctx.online() || state.writing || state.dialogOpen || reading;
      $('vpn-accounts-refresh').disabled = readBlocked || active !== 'vpn-accounts' || Boolean(ctx.demo);
      $('vpn-accounts-add').disabled = busy || reading || !accountsReady || !accountsAvailable || accountsUncertain || Boolean(editor) || accounts.length >= 32 || active !== 'vpn-accounts';
      for (const row of rows) {
        all('input,button', row.tr).forEach(input => { input.disabled = busy || !accountsReady || !accountsAvailable || active !== 'vpn-accounts'; });
        row.reveal.disabled = busy || !accountsReady || !accountsAvailable || (!row.password.value && !row.entry?.password_set);
        if (row === editor) {
          row.save.disabled ||= accountsUncertain || (!row.entry && accounts.length >= 32);
          row.cancel.disabled = state.writing || state.dialogOpen;
        } else { row.edit.disabled ||= Boolean(editor) || accountsUncertain; row.remove.disabled ||= Boolean(editor) || accountsUncertain; }
      }
      $('maintenance-refresh').disabled = readBlocked || active !== 'maintenance' || Boolean(ctx.demo);
      const disabled = busy || reading || maintenanceUnknown || Boolean(ctx.demo) || active !== 'maintenance';
      $('maintenance-backup').disabled = disabled || !capability('backup');
      const hasStage = Boolean(stages.backup || stages.firmware);
      for (const kind of KINDS) {
        const prefix = 'maintenance-' + kind + '-', stage = stages[kind], unavailable = disabled || !kindAvailable(kind);
        $(prefix + 'file').disabled = unavailable || hasStage || maintenance?.stage?.owned === false;
        $(prefix + 'sha').disabled = unavailable;
        $(prefix + 'confirm').disabled = unavailable || !stage?.validated;
        $(prefix + 'ack').disabled = unavailable || !stage?.validated;
        $(prefix + 'cancel').disabled = unavailable || !stage;
        $(prefix + 'commit').disabled = unavailable || !stage?.validated || !hashMatches(kind) ||
          $(prefix + 'confirm').value !== PHRASES[kind] || !$(prefix + 'ack').checked ||
          kind === 'firmware' && stage?.allowKeep === false && $('maintenance-firmware-keep').checked;
      }
      $('maintenance-firmware-keep').disabled = disabled || !kindAvailable('firmware');
      $('maintenance-queued').hidden = !state.maintenanceQueued;
      $('view-vpn-accounts').setAttribute('aria-busy', String(active === 'vpn-accounts' && (reading || Boolean(ownWrite))));
      $('view-maintenance').setAttribute('aria-busy', String(active === 'maintenance' && (reading || Boolean(ownWrite))));
    }
    function leave(view) {
      if (view && view !== active) return;
      generation++; active = ''; reading = false;
      controllers.forEach(value => value.abort());
      clearSecretInputs($('view-vpn-accounts')); clearSecretInputs($('view-maintenance'));
      accounts = []; rows = []; editor = null; accountsReady = false; accountsAvailable = false; accountsUncertain = false;
      emptyAccounts('尚未读取账号库。'); maintenance = null;
      KINDS.forEach(kind => clearStage(kind)); $('maintenance-firmware-keep').checked = true;
      state.ready.delete('vpn-accounts'); state.ready.delete('maintenance'); state.dirty.delete('vpn-accounts');
      sync();
    }
    function reset() {
      leave();
      if (ownWrite) { ownWrite = null; state.writing = false; }
      maintenanceUnknown = false; state.maintenanceQueued = false; state.maintenanceUncertain = false; sync();
    }
    async function enter(view) {
      if (!['maintenance', 'vpn-accounts'].includes(view)) return;
      if (active !== view) { leave(); active = view; generation++; }
      if (view === 'maintenance') await loadMaintenance(); else await loadAccounts();
    }

    bind('vpn-accounts-add', 'click', addAccount);
    bind('vpn-accounts-refresh', 'click', loadAccounts);
    bind('maintenance-refresh', 'click', loadMaintenance);
    bind('maintenance-backup', 'click', backup);
    bind('maintenance-reconnect', 'click', () => window.location.reload());
    bind('maintenance-firmware-keep', 'input', () => { stageNotice('firmware'); sync(); });
    for (const kind of KINDS) {
      bind('maintenance-' + kind + '-file', 'change', () => upload(kind));
      bind('maintenance-' + kind + '-cancel', 'click', () => cancel(kind));
      bind('maintenance-' + kind + '-form', 'submit', () => commit(kind));
      for (const suffix of ['sha', 'confirm', 'ack']) bind('maintenance-' + kind + '-' + suffix, 'input', () => { stageNotice(kind); sync(); });
    }
    sync();
    return { enter, leave, sync, reset };
  }

  window.R3GAdminPages = Object.freeze({ create });
})();
