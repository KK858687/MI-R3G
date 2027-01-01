// SPDX-License-Identifier: GPL-2.0-only
(() => {
  'use strict';

  const ACTION = 'reboot.schedule';
  const DAYS = [1, 2, 3, 4, 5, 6, 0];
  const MODES = ['once', 'weekly', 'daily'];
  // Capture page mode once: a later context mutation cannot turn a device instance into Demo.
  const DEMO_PAGE = new URLSearchParams(window.location.search).get('demo') === '1';
  const STATES = {
    disabled: '设备报告：计划已停用。',
    armed: '设备报告：计划待命；这不是已执行重启的验证。',
    clock_untrusted: '设备报告：路由器时钟不可信，计划不会触发。',
    expired: '设备报告：一次计划已过期，不会补执行。',
    busy: '设备报告：当前正忙，不能据此确认计划已触发。',
    unavailable: '设备报告：定时重启不可用。'
  };
  const defaults = () => ({ enabled: false, mode: 'daily', time: '03:00', date: '', weekdays: [] });
  // Router-local fixed snapshots relative to 2026-12-31 12:00:00, not browser time.
  const DEMO_SAMPLES = {
    once: { label: '一次', config: { ...defaults(), enabled: true, mode: 'once', date: '2027-01-01', time: '03:30' },
      state: 'armed', next_at: 1798745400, demo_next_local: '2027-01-01 03:30:00' },
    weekly: { label: '每周多天', config: { ...defaults(), enabled: true, mode: 'weekly', time: '04:15', weekdays: [1, 3, 5] },
      state: 'armed', next_at: 1798748100, demo_next_local: '2027-01-01 04:15:00' },
    daily: { label: '每天', config: { ...defaults(), enabled: true },
      state: 'armed', next_at: 1798743600, demo_next_local: '2027-01-01 03:00:00' },
    disabled: { label: '停用', config: defaults(), state: 'disabled' },
    clock_untrusted: { label: '时钟未同步', config: { ...defaults(), enabled: true }, state: 'clock_untrusted', clock_trusted: false },
    expired: { label: '一次已过期', config: { ...defaults(), enabled: true, mode: 'once', date: '2026-12-30', time: '06:00' }, state: 'expired' },
    busy: { label: '设备忙', config: { ...defaults(), enabled: true }, state: 'busy' }
  };
  const copy = value => JSON.parse(JSON.stringify(value));
  const problem = (message, code = 'INVALID_RESPONSE') => Object.assign(new Error(message), { code });
  const safeText = (value, limit) => typeof value === 'string' && value.length <= limit && !/[\u0000-\u001f\u007f-\u009f\ud800-\udfff]/u.test(value);
  const validTime = value => typeof value === 'string' && /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(value);
  function validDate(value, schedule = true) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const [year, month, day] = value.split('-').map(Number);
    if (year < (schedule ? 2024 : 1) || year > (schedule ? 2099 : 9999) || month < 1 || month > 12) return false;
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    return day >= 1 && day <= [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  }
  function validConfig(value) {
    return value && typeof value === 'object' && !Array.isArray(value) && typeof value.enabled === 'boolean' &&
      MODES.includes(value.mode) && validTime(value.time) && (value.mode === 'once' ? validDate(value.date) : value.date === '') &&
      Array.isArray(value.weekdays) && (value.mode === 'weekly' ? value.weekdays.length >= 1 && value.weekdays.length <= 7 &&
        value.weekdays.every(day => Number.isInteger(day) && day >= 0 && day <= 6) && new Set(value.weekdays).size === value.weekdays.length
        : value.weekdays.length === 0);
  }
  const writable = value => ({ enabled: value.enabled, mode: value.mode, time: value.time, date: value.date, weekdays: [...value.weekdays] });
  // Weekdays are a validated unique set; their JSON order is not a schedule change.
  const sameConfig = (left, right) => ['enabled', 'mode', 'time', 'date'].every(key => left[key] === right[key]) &&
    left.weekdays.length === right.weekdays.length && left.weekdays.every(day => right.weekdays.includes(day));
  function parseResponse(value, simulated = false) {
    if (!value || typeof value !== 'object' || Array.isArray(value) || typeof value.available !== 'boolean' || typeof value.clock_trusted !== 'boolean')
      throw problem('设备未返回明确的定时重启能力与时钟可信标志，未开放保存。');
    if (value.available && !validConfig(value)) throw problem('设备返回的定时重启配置不完整或无效，未开放保存。');
    if (value.timezone !== undefined && !safeText(value.timezone, 256)) throw problem('设备时区格式无效。');
    if (value.local_time !== undefined && value.local_time !== '' && (typeof value.local_time !== 'string' ||
      !/^\d{4}-\d{2}-\d{2} (?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/.test(value.local_time) || !validDate(value.local_time.slice(0, 10), false)))
      throw problem('设备本地时间格式无效。');
    if (value.clock_trusted && !value.local_time) throw problem('设备未提供可核对的本地时间，不能确认时钟可信。');
    if (value.next_at !== undefined && value.next_at !== null && (!Number.isSafeInteger(value.next_at) || value.next_at < 0))
      throw problem('设备下次计划时间格式无效。');
    if (value.state !== undefined && !safeText(value.state, 64)) throw problem('设备计划状态格式无效。');
    if (simulated && value.demo_next_local !== undefined && value.demo_next_local !== '' && (typeof value.demo_next_local !== 'string' ||
      !/^\d{4}-\d{2}-\d{2} (?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/.test(value.demo_next_local) ||
      !validDate(value.demo_next_local.slice(0, 10), false) || value.next_at === null || value.next_at === undefined))
      throw problem('模拟快照的本地计划时间无效。');
    return { config: value.available ? writable(value) : null, available: value.available && value.state !== 'unavailable',
      timezone: value.timezone || '', local_time: value.local_time || '', clock_trusted: value.clock_trusted,
      next_at: value.next_at ?? null, state: value.state || '', demo_next_local: simulated ? value.demo_next_local || '' : '' };
  }

  function create(ctx) {
    const { state, $, all } = ctx;
    const demo = DEMO_PAGE && ctx.demo === true;
    const form = $('reboot-schedule-form');
    const control = suffix => $('reboot-schedule-' + suffix);
    const dayInputs = DAYS.map(day => control('day-' + day));
    const sampleButtons = Object.keys(DEMO_SAMPLES).map(id => [id, control('demo-' + id)]).filter(([, button]) => button);
    let active = false, generation = 0, reading = false, ownWrite = null, bindingMark = null;
    let ready = false, available = false, dirty = false, uncertain = false;
    const controllers = new Set(), listeners = [];
    // Demo is deliberately a fixed sample and this module's page memory only.
    // It neither uses the device transport nor schedules a browser reboot timer.
    const demoMetadata = () => ({ available: true, timezone: 'Asia/Shanghai（模拟）', local_time: '2026-12-31 12:00:00',
      clock_trusted: true, next_at: null, demo_next_local: '', state: 'disabled' });
    let demoStore = { ...defaults(), ...demoMetadata() }, demoDraftSample = '';
    const ticket = () => ({ generation, epoch: state.epoch, viewEpoch: state.viewEpoch });
    const current = mark => active && state.view === 'reboot' && state.session?.authenticated &&
      mark.generation === generation && mark.epoch === state.epoch && mark.viewEpoch === state.viewEpoch;
    const update = () => { ctx.syncWriteAccess(); sync(); };
    function notice(message, kind = 'info') {
      control('status').textContent = message;
      control('status').className = 'notice notice-' + kind;
      control('status').setAttribute('role', kind === 'error' ? 'alert' : 'status');
    }
    function track() {
      const value = new AbortController(); controllers.add(value); state.controllers.add(value); return value;
    }
    function untrack(value) { controllers.delete(value); state.controllers.delete(value); }
    async function request(method, body, controller, readback = false) {
      if (demo) {
        if (ctx.demo !== true) throw problem('演示上下文已失效，未访问设备。', 'DEMO_INACTIVE');
        if (method === 'POST') {
          if (!validConfig(body)) throw problem('演示草稿无效。', 'VALIDATION');
          const sample = DEMO_SAMPLES[demoDraftSample];
          const snapshot = sample && sameConfig(body, sample.config) ? sample : sameConfig(body, demoStore) ? demoStore : null;
          demoStore = { ...writable(body), ...demoMetadata(), state: body.enabled ? 'armed' : 'disabled',
            ...(snapshot ? { state: snapshot.state, clock_trusted: snapshot.clock_trusted ?? true,
              next_at: snapshot.next_at ?? null, demo_next_local: snapshot.demo_next_local || '' } : {}) };
          return { applied: true };
        }
        return copy(demoStore);
      }
      if (readback) return ctx.readAfterWrite(ACTION, controller);
      return ctx.api(ACTION, { method, ...(body ? { body } : {}), signal: controller.signal });
    }
    function references(data) {
      control('timezone').textContent = data?.timezone || '未知（设备未提供，不采用浏览器时区）';
      control('local-time').textContent = '读取时路由器本地时间：' + (data?.local_time || '未知');
      control('clock').textContent = demo ? (!data ? '模拟快照的时钟标志尚未读取。' : !data.clock_trusted ? '模拟时钟未同步：计划不会触发。' : '模拟时钟可信标志仅为固定样本，未验证真实时钟同步。') +
        '模拟固定时间样本，不随浏览器计时；本页不运行计划。' : data?.clock_trusted
        ? '设备报告路由器时钟可信；日期与时间按上述路由器时区解释。'
        : '路由器时钟不可信或未知：可保存合法草稿，但设备不会在时钟不可信时触发计划。';
      control('state').textContent = demo ? (data && Object.hasOwn(STATES, data.state) ? STATES[data.state].replace('设备报告：', '模拟快照：') : '模拟快照：状态尚未核实。') +
        '本页内存模拟；不代表设备能力、待命状态或实际重启。' : data && !data.available
        ? '设备报告：定时重启不可用，不能确认计划待命。' : data?.state === 'armed' && !data.clock_trusted
        ? '设备报告的时钟不可信，不能把计划视为正常待命；计划不会触发。'
        : (data && Object.hasOwn(STATES, data.state) ? STATES[data.state] : '设备计划状态未知' + (data?.state ? '（' + data.state + '）' : '（未提供）') + '，不能确认计划待命。');
      const saved = data?.config;
      control('saved').textContent = (demo ? '模拟内存配置' : '读取时配置') + '（不代表运行状态）：' + (saved
        ? '开关=' + (saved.enabled ? '开' : '关') + ' · ' + ({ once: '一次', weekly: '每周', daily: '每天' })[saved.mode] +
          ' · ' + (saved.date ? saved.date + ' ' : '') + saved.time +
          (saved.weekdays.length ? ' · ' + saved.weekdays.map(day => '周' + '日一二三四五六'[day]).join('、') : '')
        : '未核实。');
      control('next').textContent = demo ? (data?.next_at !== null && data?.next_at !== undefined
        ? '模拟快照下次计划：' + (data.demo_next_local ? data.demo_next_local + '（路由器模拟本地时间） · ' : '') + 'Unix 秒 ' + data.next_at + '。固定示例，非实时计算。'
        : '模拟快照未给出下次计划时间。') + '本页不计算真实下次时间，不会自动重启，也不会发送 CGI 或设备命令。' : data?.next_at !== null && data?.next_at !== undefined
        ? '设备报告下次计划 Unix 秒：' + data.next_at + '。未转换为浏览器本地时间；执行仍取决于设备时钟与维护状态。'
        : '设备未报告下次计划时间；此页面不会自行计时或触发重启。';
    }
    function fill(value, clear = false) {
      control('enabled').checked = value.enabled;
      control('mode').value = value.mode;
      control('time').value = value.time;
      if (clear || value.mode === 'once') control('date').value = value.date;
      if (clear || value.mode === 'weekly') dayInputs.forEach(input => { input.checked = value.weekdays.includes(Number(input.value)); });
    }
    function invalid(condition, message, input) {
      if (condition) return;
      input.setAttribute('aria-invalid', 'true');
      (input.disabled ? control('enabled') : input).focus(); throw problem(message, 'VALIDATION');
    }
    function collect() {
      const mode = control('mode').value, time = control('time').value;
      invalid(MODES.includes(mode), '请选择定时一次、每周或每天。', control('mode'));
      invalid(validTime(time), '请填写有效的 24 小时时间（HH:MM），不能包含秒。', control('time'));
      const date = mode === 'once' ? control('date').value : '';
      if (mode === 'once') invalid(validDate(date), '一次计划需填写 2024–2099 年的有效路由器本地日期；停用时也须保留有效草稿。', control('date'));
      const weekdays = mode === 'weekly' ? dayInputs.filter(input => input.checked).map(input => {
        invalid(/^[0-6]$/.test(input.value), '执行星期无效，请重新读取配置。', input); return Number(input.value);
      }) : [];
      if (mode === 'weekly') invalid(weekdays.length > 0 && new Set(weekdays).size === weekdays.length,
        '每周至少选择一天，且执行星期不能重复；停用时也须保留有效草稿。', dayInputs[0]);
      return { enabled: Boolean(control('enabled').checked), mode, time, date, weekdays: weekdays.sort((left, right) => left - right) };
    }
    function sync() {
      const enabled = control('enabled').checked, mode = control('mode').value;
      const blocked = !active || state.view !== 'reboot' || Boolean(ctx.writeBlocked()) || reading || !ready || !available;
      control('enabled').setAttribute('aria-expanded', String(enabled));
      control('options').hidden = !enabled;
      control('date-row').hidden = mode !== 'once';
      control('weekdays-row').hidden = mode !== 'weekly';
      control('enabled').disabled = blocked;
      control('mode').disabled = blocked || !enabled;
      control('time').disabled = blocked || !enabled;
      control('date').disabled = blocked || !enabled || mode !== 'once';
      dayInputs.forEach(input => { input.disabled = blocked || !enabled || mode !== 'weekly'; });
      control('save').disabled = blocked || uncertain;
      control('save').textContent = ownWrite ? '保存并核对中…' : '保存';
      const examples = control('demo-examples');
      if (examples) examples.hidden = !demo || ctx.demo !== true;
      sampleButtons.forEach(([, button]) => { button.disabled = !demo || ctx.demo !== true || !bindingMark || !current(bindingMark) || blocked || uncertain; });
      control('refresh').disabled = !active || state.view !== 'reboot' || !state.session?.authenticated || !ctx.online() ||
        state.writing || state.dialogOpen || state.rebooting || reading;
      form.setAttribute('aria-busy', String(reading || Boolean(ownWrite)));
      control('save-bar').classList.toggle('has-changes', dirty);
      control('draft-note').textContent = (dirty ? '有尚未保存的草稿。' : '') + (demo
        ? (dirty ? '草稿未保存，点保存生效到本页模拟。' : '') + (demoDraftSample ? '示例：' + DEMO_SAMPLES[demoDraftSample].label + '。' : '') +
          '本地演示：仅保存到本页内存，不运行计划、不发送 CGI 或重启命令。'
        : '仅保存定时重启计划，不会立即重启；保存后将精确回读配置。');
    }
    function changed(event) {
      if (!active || state.view !== 'reboot' || ctx.writeBlocked() || reading || !ready || !available) return;
      event.target.removeAttribute('aria-invalid');
      if (dayInputs.includes(event.target)) dayInputs.forEach(input => input.removeAttribute('aria-invalid'));
      demoDraftSample = '';
      dirty = true; state.dirty.add(ACTION); sync();
    }
    function sampleDraft(id, mark) {
      if (!demo || ctx.demo !== true || !current(mark) || ctx.writeBlocked() || reading || ownWrite || !ready || !available || uncertain) return;
      const sample = DEMO_SAMPLES[id];
      if (!sample) return;
      fill(sample.config);
      all('[aria-invalid]', form).forEach(input => input.removeAttribute('aria-invalid'));
      demoDraftSample = id; dirty = true; state.dirty.add(ACTION); sync();
      notice('演示示例“' + sample.label + '”已填入草稿；草稿未保存，点保存生效到本页模拟。上方读取摘要与状态仍为上次保存结果。');
    }
    function bind() {
      const on = (input, type, callback) => { input.addEventListener(type, callback); listeners.push([input, type, callback]); };
      [control('enabled'), control('mode'), control('time'), control('date'), ...dayInputs].forEach(input => {
        on(input, 'input', changed); on(input, 'change', changed);
      });
      on(form, 'submit', save);
      on(control('refresh'), 'click', () => refresh());
      bindingMark = ticket();
      const mark = bindingMark;
      sampleButtons.forEach(([id, button]) => on(button, 'click', () => sampleDraft(id, mark)));
    }
    async function refresh() {
      if (!active || state.view !== 'reboot' || !state.session?.authenticated || !ctx.online() || state.writing || state.dialogOpen || state.rebooting || reading) return;
      const mark = ticket(), controller = track(); reading = true; sync();
      notice('正在读取' + (demo ? '本页内存中的模拟配置…' : '路由器定时重启配置…'));
      try {
        const data = parseResponse(await request('GET', null, controller), demo);
        if (!current(mark)) return;
        ready = true; available = data.available; uncertain = false;
        references(data);
        if (data.config && !dirty) fill(data.config);
        notice(!available ? '当前固件未提供可用的定时重启能力，已禁止保存；不会改为立即重启。' : dirty
          ? (demo ? '已重新读取本页内存模拟配置；未提交的草稿原样保留，请核对模拟状态后再保存。' : '已重新读取设备配置；未提交的草稿原样保留，请核对设备状态后再保存。')
          : demo ? '已读取本页内存模拟配置；不会执行计划或访问设备。' : '已读取路由器配置。修改滑块或时间不会立即提交。', available ? 'info' : 'warning');
      } catch (error) {
        if (!current(mark)) return;
        ready = false; available = false; references(null);
        notice('未能确认定时重启能力，已禁止保存；已有草稿未覆盖。' + (error.message ? ' ' + error.message : ''), 'warning');
        if (ctx.authError(error)) ctx.handleError(error, '读取定时重启配置失败');
      } finally {
        untrack(controller);
        if (current(mark)) { reading = false; sync(); }
      }
    }
    async function save(event) {
      event.preventDefault();
      if (!active || state.view !== 'reboot') return;
      const blocked = ctx.writeBlocked();
      if (blocked || reading || !ready || !available || uncertain) {
        notice(blocked || (uncertain ? '上次写入结果未核实，请先重新读取；不会自动重发。' : '请先成功读取可用的定时重启配置。'), 'warning'); return;
      }
      let payload;
      try { payload = collect(); }
      catch (error) { notice(error.message, 'error'); return; }
      const mark = ticket(), token = { epoch: state.epoch }, controller = track();
      ownWrite = token; state.writing = true; update();
      notice(demo ? '正在保存本页内存模拟草稿并核对…' : '正在保存并精确回读；请勿重复提交…');
      let applied = false;
      try {
        const result = await request('POST', payload, controller);
        if (!current(mark)) return;
        ctx.requireApplied(result); applied = true;
        const data = parseResponse(await request('GET', null, controller, true), demo);
        if (!current(mark)) return;
        if (!data.available || !data.config || !sameConfig(payload, data.config)) throw problem('GET 回读与本次提交不完全一致，未确认保存结果。');
        available = data.available; ready = true; uncertain = false; dirty = false;
        state.dirty.delete(ACTION); references(data);
        const known = Object.hasOwn(STATES, data.state);
        const feedback = !known
          ? '配置字段已精确回读，但设备计划状态未知，不能确认计划待命。'
          : !data.clock_trusted || data.state === 'clock_untrusted' ? '配置已保存并精确回读；路由器时钟不可信，计划不会触发。'
          : '配置已保存并精确回读。' + STATES[data.state];
        notice(demo ? '模拟配置已保存并精确回读到本页内存；' + feedback.replace('设备报告：', '模拟快照：').replace('路由器时钟', '模拟时钟') +
          '不运行计划、不访问设备、不触发重启。' : feedback,
        !known || !data.clock_trusted || ['clock_untrusted', 'busy', 'expired'].includes(data.state) ? 'warning' : demo ? 'info' : 'success');
      } catch (error) {
        if (!current(mark)) return;
        // Any sent write without the required applied+exact-read pair is uncertain.
        // Keep the form and hidden mode drafts intact; a new GET is explicit.
        uncertain = true; dirty = true; state.dirty.add(ACTION);
        control('state').textContent = demo ? '模拟保存后的计划状态未核实；不能把旧模拟快照当作本次结果。' : '设备当前计划状态未核实；上次读取信息不能代表本次写入后的状态。';
        control('next').textContent = (demo ? '模拟保存后的下次计划时间未核实；' : '本次保存后的下次计划时间未核实；') + '页面不会自行计时或触发重启。';
        notice((demo ? '模拟保存未获完整确认，本页内存配置可能已改变。' : applied ? '设备已确认写入，但回读未核实。' : '保存未获完整确认，设备配置可能已改变。') +
          '草稿已保留；请先重新读取，不会自动重发。' + (error.message ? ' ' + error.message : ''), 'warning');
        if (ctx.authError(error)) ctx.handleError(error, '定时重启保存未获确认');
      } finally {
        untrack(controller);
        if (ownWrite === token) {
          ownWrite = null;
          if (mark.epoch === state.epoch) { state.writing = false; update(); ctx.scheduleStatus(); ctx.scheduleLogs(); }
        }
      }
    }
    function leave(view) {
      if (view && view !== 'reboot') return;
      generation++; active = false; reading = false; bindingMark = null;
      controllers.forEach(value => { value.abort(); state.controllers.delete(value); }); controllers.clear();
      listeners.splice(0).forEach(([input, type, callback]) => input.removeEventListener(type, callback));
      sync();
    }
    function reset() {
      leave(); ownWrite = null; ready = false; available = false; dirty = false; uncertain = false; demoDraftSample = '';
      state.dirty.delete(ACTION); fill(defaults(), true);
      all('[aria-invalid]', form).forEach(input => input.removeAttribute('aria-invalid'));
      references(null); notice('尚未读取定时重启配置。'); sync();
    }
    async function enter() {
      if (!state.session?.authenticated || state.view !== 'reboot') return;
      if (!active) { generation++; active = true; bind(); }
      await refresh();
    }
    fill(defaults(), true); references(null); sync();
    return { enter, leave, reset, sync };
  }
  window.R3GRebootSchedule = Object.freeze({ create });
})();
