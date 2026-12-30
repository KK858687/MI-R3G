{%-
// SPDX-License-Identifier: GPL-2.0-only
// Read each profile once. Only validated firewall operands leave this include;
// never save a profile in fw4.state or print parser errors containing its text.
let fs = require('fs');
let networks = fw4.state.networks || {}, zones = fw4.zones();
let vpn = { input: [], secondary: [], guard: [], forward: {}, srcnat: [], xfrm: false,
	    inbound: [], outbound: [], transit: [] };
let links = ['r3g-pptp-s', 'r3g-pptp-c', 'r3g-l2tp-s', 'r3g-l2tp-c', 'r3gwg0'];

// vpn.inc writes flat ASCII objects using JSON_C_TO_STRING_NOSLASHESCAPE.
// Check that grammar before json(), which also accepts duplicate keys,
// comments and trailing data. No profile string needs a JSON escape.
function profile(proto, role) {
	let path = `/etc/r3g-ui/vpn-${proto}-${role}.json`;
	let st = fs.lstat(path);
	if (!st && fs.error() == 'No such file or directory')
		return { enabled: false };
	let dir = fs.lstat('/etc/r3g-ui');
	if (dir?.type != 'directory' || dir.uid !== 0 || (dir.mode & 18) ||
	    st?.type != 'file' || st.uid !== 0 || st.mode !== 384 || st.nlink !== 1 ||
	    st.size < 2 || st.size > 16384)
		return null;
	let text = fs.readfile(path, 16385);
	if (type(text) != 'string' || length(text) != st.size || index(text, chr(0)) >= 0)
		return null;
	let start = match(text, /^[ \t\r\n]*\{/), seen = {};
	if (!start)
		return null;
	let rest = substr(text, length(start[0]));
	while (true) {
		let field = match(rest, /^[ \t\r\n]*"([a-z_]+)"[ \t\r\n]*:[ \t\r\n]*(true|false|0|[1-9][0-9]{0,4}|"[a-zA-Z0-9_.~+\/=\-]*")[ \t\r\n]*([,}])/);
		if (!field || exists(seen, field[1]) || length(keys(seen)) >= 10)
			return null;
		seen[field[1]] = true;
		rest = substr(rest, length(field[0]));
		if (field[3] == '}')
			break;
	}
	if (match(rest, /[^ \t\r\n]/))
		return null;
	let doc = json(text);
	if (exists(doc, 'role') || type(doc.enabled) != 'bool' || (exists(doc, 'allow_wan') &&
	    (role != 'server' || type(doc.allow_wan) != 'bool')))
		return null;
	return doc;
}

function subnet(text) {
	if (type(text) != 'string')
		return null;
	let parts = split(text, '/');
	if (length(parts) != 2 || !match(parts[1], /^[1-9][0-9]?$/))
		return null;
	let bits = int(parts[1], 10), ip = iptoarr(parts[0]);
	if (bits > 32 || length(ip) != 4 || arrtoip(ip) !== parts[0] ||
	    !((ip[0] == 10 && bits >= 8) ||
	      (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31 && bits >= 12) ||
	      (ip[0] == 192 && ip[1] == 168 && bits >= 16)))
		return null;
	let first = (ip[0] << 24) | (ip[1] << 16) | (ip[2] << 8) | ip[3];
	let size = 1 << (32 - bits);
	return first % size ? null : { first, last: first + size - 1 };
}

// Require an exact live device and unambiguous, unconditional IPv4 zone.
// wan6 may share the WAN device but cannot establish IPv4 WAN membership.
function device(logical, expected) {
	let net = networks[logical], dev = net?.device;
	if (net?.up !== true || type(dev) != 'string' || dev == 'lo' || dev in links ||
	    match(dev, /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/)?.[0] !== dev)
		return null;
	for (let name, other in networks)
		if (name != logical && other?.up === true && other.device === dev &&
		    !(logical == 'wan' && name == 'wan6'))
			return null;
	function matches(p) {
		return p === dev || (substr(p, -1) == '*' && index(dev, substr(p, 0, -1)) == 0);
	}
	let claims = 0, exact = false;
	for (let zone in zones) {
		let claimed = false;
		for (let rule in zone.match_rules) {
			let pos = rule.devices_pos || [];
			if ((rule.family != 0 && rule.family != 4) || (length(pos) && !length(filter(pos, matches))) ||
			    dev in (rule.devices_neg || []) || length(filter(rule.devices_neg_wildcard || [], matches)))
				continue;
			claimed = true;
			if (zone.name === expected && dev in pos && !length(rule.subnets_pos) &&
			    !length(rule.subnets_neg) && !length(rule.subnets_masked) &&
			    length(filter(zone.network || [], n => !n.invert && n.device === logical)))
				exact = true;
		}
		if (claimed) claims++;
	}
	return exact && claims == 1 ? dev : null;
}

function site(doc, wan, permit, id) {
	let target = id == 73 ? doc.remote_subnet : `${doc.peer_ip}/32`;
	let local = subnet(doc.local_subnet), remote = subnet(target);
	if (!local || !remote || (local.first <= remote.last && remote.first <= local.last))
		return false;
	let out = `ip saddr ${doc.local_subnet} ip daddr ${target}`;
	let incoming = `ip saddr ${target} ip daddr ${doc.local_subnet}`;
	let lan = [];
	for (let name in ['lan', 'r3g_lan2']) {
		let dev = device(name, 'lan');
		if (dev) push(lan, `"${dev}"`);
	}
	if (permit && wan && length(lan)) {
		let inside = length(lan) == 1 ? lan[0] : `{ ${join(', ', lan)} }`;
		let send = `iifname ${inside} oifname "${wan}" ${out} ipsec out reqid ${id}`;
		let receive = `iifname "${wan}" oifname ${inside} ${incoming} ipsec in reqid ${id}`;
		// Return to the normal fw4 path, including explicit zone rules.
		push(vpn.guard, `${send} return`, `${receive} return`);
		vpn.forward.lan = `${send} ct state new accept`;
		vpn.forward.wan = `${receive} ct state new accept`;
		push(vpn.srcnat, `oifname "${wan}" ${out} ipsec out reqid ${id} accept`);
	}
	// An absent XFRM state does not match an inverted reqid test. Fall
	// through to explicit drops, even during device loss and route changes.
	push(vpn.guard, `${out} drop`, `${incoming} drop`);
	return true;
}

function port(n) {
	return type(n) == 'int' && n >= 1024 && n <= 65535;
}

function host_ok(name) {
	if (type(name) != 'string' || length(name) > 253)
		return false;
	let ip = iptoarr(name);
	if (length(ip) == 4)
		return arrtoip(ip) === name && ip[0] > 0 && ip[0] != 127 && ip[0] < 224;
	let labels = split(name, '.');
	return length(labels) > 1 && match(labels[-1], /[a-zA-Z]/) &&
	       !length(filter(labels, s => !match(s, /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/)));
}

function ping_link(name, doc, dynamic) {
	let input = `iifname "${name}"`, output = `oifname "${name}"`;
	if (dynamic) {
		// PPP clients negotiate both /32 endpoints after fw4 renders. Check
		// the receiving address and the peer route on each echo packet.
		input += ` meta nfproto ipv4 fib daddr . iif type local fib saddr . iif oifname "${name}"`;
		output += ' meta nfproto ipv4 fib saddr . oif type local';
	}
	else {
		if (!subnet(`${doc.local_ip}/32`) || !subnet(`${doc.peer_ip}/32`) || doc.local_ip == doc.peer_ip)
			return false;
		input += ` ip saddr ${doc.peer_ip} ip daddr ${doc.local_ip}`;
		output += ` ip saddr ${doc.local_ip} ip daddr ${doc.peer_ip}`;
	}
	let echo = 'icmp type { echo-request, echo-reply } accept';
	push(vpn.inbound, `${input} ${echo}`);
	push(vpn.outbound, `${output} ${echo}`);
	return true;
}

function router_client(doc, wan, permit) {
	let remote = doc.remote_subnet;
	if (!subnet(remote))
		return false;
	// Only the router may use this dynamically assigned virtual address.
	// Reject plaintext fallbacks even when the WAN or child SA disappears.
	push(vpn.guard, `ip daddr ${remote} drop`, `ip saddr ${remote} drop`);
	let valid = host_ok(doc.host);
	if (permit && wan && valid) {
		let send = `oifname "${wan}" ip daddr ${remote} ipsec out reqid 74`;
		let reply = `iifname "${wan}" ip saddr ${remote} ipsec in reqid 74`;
		push(vpn.outbound, `${send} ct direction original return`);
		push(vpn.inbound, `${reply} ct direction reply ct state established accept`);
		push(vpn.srcnat, `${send} accept`);
	}
	if (wan)
		push(vpn.inbound, `iifname "${wan}" ip saddr ${remote} ct direction reply drop`);
	if (fw4.r3g_wan2)
		push(vpn.inbound, `iifname ${fw4.r3g_wan2.devices} ip saddr ${remote} ct direction reply drop`);
	push(vpn.outbound, `ip daddr ${remote} drop`, 'meta nfproto ipv4 ipsec out reqid 74 drop');
	return valid;
}

let wan = device('wan', 'wan');
// WireGuard applies the mark during its first IPv4 route lookup. Retain a
// separate high-bit guard through mwan3's mark updates and refuse fallback
// to any other interface, even during reload or if the policy table is gone.
for (let binding in [
    { name: 'wan', mark: '0x04000000', dev: wan },
    { name: 'wan2', mark: '0x08000000', dev: fw4.r3g_wan2?.device }
]) {
	let mark = `meta mark & ${binding.mark} != 0`;
	if (binding.dev)
		push(vpn.outbound, `${mark} meta nfproto ipv4 meta l4proto udp oifname "${binding.dev}" return`);
	push(vpn.outbound, `${mark} counter drop comment "r3g-wg-outlet-${binding.name}"`);
}
let profiles = {}, xfrm_count = 0, xfrm_ok = true;
for (let proto in ['frp', 'pptp', 'l2tp', 'wireguard', 'ikev2', 'ipsec']) {
	let pair = {};
	profiles[proto] = pair;
	try {
		pair.server = profile(proto, 'server');
		pair.client = profile(proto, 'client');
	}
	catch (e) {
		// No raw profile or exception text in diagnostics.
	}
	if (proto in ['ikev2', 'ipsec']) {
		// Keep plaintext guards even for an invalid inlet on a saved selector.
		if (!pair.server || !pair.client || exists(pair.server, 'inlet') || exists(pair.client, 'inlet'))
			xfrm_ok = false;
		if (pair.server?.enabled) xfrm_count++;
		if (pair.client?.enabled) xfrm_count++;
	}
}
for (let proto, pair in profiles) {
	let server = pair.server, client = pair.client;
	let valid = server && client && !(server.enabled && client.enabled) && !exists(client, 'inlet') &&
	            (!exists(server, 'inlet') || server.inlet === 'wan' || server.inlet === 'wan2');
	if (proto in ['ikev2', 'ipsec'] && (server?.enabled || client?.enabled)) {
		let id = proto == 'ikev2' ? 73 : 74;
		vpn.xfrm = true;
		valid = valid && xfrm_ok && xfrm_count == 1;
		if (server?.enabled && !site(server, wan, valid, id)) valid = false;
		if (client?.enabled && !(id == 73 ? site(client, wan, valid, id) : router_client(client, wan, valid)))
			valid = false;
		push(vpn.guard, `meta nfproto ipv4 ipsec in reqid ${id} drop`, `meta nfproto ipv4 ipsec out reqid ${id} drop`);
		push(vpn.inbound, `meta nfproto ipv4 ipsec in reqid ${id} drop`);
	}
	else if (valid && (server.enabled || client.enabled)) {
		let doc = server.enabled ? server : client;
		if (proto == 'wireguard')
			valid = port(doc.port) && ping_link('r3gwg0', doc, false);
		else if (proto in ['pptp', 'l2tp'])
			valid = ping_link(`r3g-${proto}-${server.enabled ? 's' : 'c'}`, doc, client.enabled);
	}
	if (!valid) {
		warn(`r3g-vpn: invalid or conflicting ${proto} profiles\n`);
		continue;
	}
	let secondary = server.inlet === 'wan2';
	let inlet = secondary ? fw4.r3g_wan2?.device : wan;
	if (!inlet || !server.enabled || server.allow_wan !== true)
		continue;
	let matches = [];
	if (proto == 'frp') {
		if (!port(server.port) || !port(server.remote_port) || server.port == server.remote_port)
			continue;
		push(matches, `tcp dport { ${server.port}, ${server.remote_port} }`);
	}
	else if (proto == 'pptp')
		push(matches, 'tcp dport 1723', 'ip protocol gre');
	else if (proto == 'l2tp')
		push(matches, 'udp dport 1701');
	else if (proto == 'wireguard')
		push(matches, `udp dport ${server.port}`);
	else if (proto in ['ikev2', 'ipsec'])
		push(matches, 'udp dport { 500, 4500 }', 'ip protocol esp');
	for (let match_expr in matches) {
		let path = `iifname "${inlet}" meta nfproto ipv4 fib daddr . iif type local `;
		if (secondary) {
			path += `ip daddr ${fw4.r3g_wan2.address} `;
			push(vpn.secondary, `${path}${match_expr} ct direction original return`);
		}
		push(vpn.input, `${path}${match_expr} ct state new accept`);
	}
}
if (vpn.xfrm && fw4.r3g_wan2) {
	let path = `oifname ${fw4.r3g_wan2.devices} meta nfproto ipv4`;
	push(vpn.outbound, `${path} udp sport { 500, 4500 } drop`, `${path} ip protocol esp drop`);
}
// Reserve even inactive names. No zone fallback, established shortcut or
// offload may turn a point-to-point link into a management or transit path.
let devices = `{ ${join(', ', map(links, dev => `"${dev}"`))} }`;
push(vpn.inbound, `iifname ${devices} drop`);
push(vpn.outbound, `oifname ${devices} drop`);
push(vpn.transit, `iifname ${devices} drop`, `oifname ${devices} drop`);
fw4.r3g_vpn = vpn;
-%}
