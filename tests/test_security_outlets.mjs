// SPDX-License-Identifier: GPL-2.0-only
// Outlet configuration and in-memory demo only; no device or firewall access.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const appSource = readFileSync(new URL('../package/r3g-ui/files/www/assets/app.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
const startup = /\r?\n  createCharts\(\);\r?\n  bindEvents\(\);\r?\n  void bootstrap\(\);(?=\r?\n\}\)\(\);)/;
assert.match(appSource, startup);

const actions = {
  'connection-limits': 'connection.limits',
  'mac-access': 'mac.access'
};
const schedule = { mode: 'group', name: '' };
const ruleFor = key => ({ name: '测试规则', enabled: true, schedule, ...(key === 'mac-access'
  ? { mac: '02:11:22:33:44:55' }
  : { source_type: 'ipv4', addresses: ['192.168.8.2'], group: '', tcp_limit: 10, udp_limit: 4 }) });

function demoHarness() {
  let requests = 0;
  const context = vm.createContext({
    URLSearchParams, TextEncoder, AbortController, document: {}, navigator: { onLine: true },
    window: { location: { search: '?demo=1', protocol: 'https:', hostname: 'router.invalid' } },
    fetch: async () => { requests++; throw new Error('Demo requests must stay local.'); }
  });
  vm.runInContext(appSource.replace(startup, `
  state.session = { authenticated: true, csrf: 'demo-outlet-test', timeout: 900 };
  globalThis.contract = { api, validConfig };`), context, { timeout: 1000 });
  return { ...context.contract, requests: () => requests };
}

for (const [key, action] of Object.entries(actions)) {
  test(`${key}: the editor labels the three outlets and explains when a rule applies`, () => {
    const section = html.match(new RegExp(`<section id="view-${key}"[\\s\\S]*?</section>`))?.[0];
    assert(section);
    assert.match(section, /<th scope="col">出口<\/th>/);
    const select = section.match(new RegExp(`<label>出口<select id="${key}-outlet" aria-describedby="${key}-outlet-help">([\\s\\S]*?)</select></label>`))?.[1];
    assert(select);
    assert.deepEqual([...select.matchAll(/<option value="([^"]+)">([^<]+)<\/option>/g)].map(match => match.slice(1)),
      [['all', '全部'], ['wan', 'WAN1'], ['wan2', 'WAN2']]);
    if (key === 'connection-limits') {
      assert.match(section, /id="connection-limits-outlet-help"[^>]*>[^<]*同一规则内两条线路共用计数[^<]*指定 WAN2 的规则在对应出口不可用时保留，暂不生效/);
    } else {
      assert.match(section, /id="mac-access-outlet-help"[^>]*>[^<]*WAN1 和 WAN2[^<]*已核实的 IPv4 和 IPv6 出口[^<]*停用 WAN2 时，指定 WAN2 的规则保留，但暂不生效/);
    }
  });

  test(`${key}: legacy rules default to all and the three outlets round-trip in demo`, async () => {
    const { api, validConfig, requests } = demoHarness();
    const post = rules => api(action, { method: 'POST', body: { rules } });
    const rule = ruleFor(key);
    const rules = [rule, ...['all', 'wan', 'wan2'].map(outlet => ({ ...rule, name: `测试-${outlet}`, outlet }))];
    assert.equal((await api('multiwan')).enabled, false);
    assert.equal(validConfig(key, { available: true, reason: '', rules }), true);
    assert.equal((await post(rules)).applied, true);
    const reread = await api(action);
    assert.equal(validConfig(key, reread), true);
    assert.deepEqual(Array.from(reread.rules, item => item.outlet), ['all', 'all', 'wan', 'wan2']);

    // These rules must survive enabling and disabling WAN2, even while enabled themselves.
    const switchLines = body => api('multiwan', { method: 'POST', body });
    await switchLines({ enabled: true, port: 'lan2', proto: 'dhcp', mode: 'failover', primary: 'wan', weight1: 1, weight2: 1 });
    assert.equal((await api('multiwan')).enabled, true);
    assert.deepEqual(await api(action), reread);
    await switchLines({ enabled: false });
    assert.equal((await api('multiwan')).enabled, false);
    assert.deepEqual(await api(action), reread);

    for (const outlet of [undefined, null, '', false, 1, 'WAN2', 'wan6', 'toString', ['wan']]) {
      const invalid = [{ ...rule, outlet }];
      assert.equal(validConfig(key, { available: true, reason: '', rules: invalid }), false);
      await assert.rejects(post(invalid), { code: 'DEMO_INVALID_RULES' });
    }
    assert.deepEqual(await api(action), reread);
    assert.equal(requests(), 0);
  });
}
