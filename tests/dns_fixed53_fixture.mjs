// SPDX-License-Identifier: GPL-2.0-only
// Complete saved-configuration fixtures, not service or runtime observations.
export const DNS_LIST_WRITE_FIELDS = ['blacklist_domains', 'whitelist_domains',
  'blacklist_subscriptions', 'blacklist_urls', 'whitelist_subscriptions', 'whitelist_urls'];
export const DNS_SETTINGS_WRITE_FIELDS = ['cache_size', 'serve_expired', 'block_aaaa', 'dualstack',
  'upstreams', 'force_proxy', 'overrides', 'rules', 'intercept'];

export const dnsUpstream = (address = '192.0.2.53', patch = {}) => ({
  id: 'resolver_a', address, type: 'udp', port: '', group: '', saved_outlet: '',
  enabled: true, use_proxy: false, excluded: false, editable: true, ...patch
});

export const fixed53Dns = (patch = {}) => ({
  contract: 'fixed53-page-v2', fixed_service: true, runtime_verified: false,
  service_enabled: true, service_configured: true, listen_port: 53, filter_linked: true,
  block_aaaa: false, dualstack: false, dualstack_effective: false, serve_expired: false,
  intercept: false, force_proxy: false, proxy_configured: false, cache_size: 1500,
  groups: ['default'], upstream_source: 'configured', transport: 'udp',
  system_resolver_file: '/tmp/resolv.conf.d/resolv.conf.auto', upstreams: [dnsUpstream()],
  blacklist_urls: [], whitelist_urls: [], blacklist_subscriptions: [], whitelist_subscriptions: [],
  blacklist_domains: [], whitelist_domains: [], rules: [], overrides: [],
  writable_fields: [...DNS_SETTINGS_WRITE_FIELDS, ...DNS_LIST_WRITE_FIELDS],
  overrides_status: 'managed-smartdns-include', rules_status: 'saved-managed-file-not-runtime-verified',
  ...patch
});

export const dnsListPayload = data => Object.fromEntries(DNS_LIST_WRITE_FIELDS
  .filter(key => !key.endsWith('_urls') || !Array.isArray(data[key.replace(/_urls$/, '_subscriptions')]))
  .map(key => [key, key.endsWith('_subscriptions')
    ? data[key].map(({ name, url, enabled }) => ({ name, url, enabled })) : structuredClone(data[key])]));
