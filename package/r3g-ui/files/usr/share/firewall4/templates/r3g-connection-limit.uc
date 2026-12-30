{%-
// SPDX-License-Identifier: GPL-2.0-only
// Included at ruleset scope after flush table inet fw4, before the main table block.
let fs = require('fs');
let candidate = getenv('R3G_CONNECTION_LIMIT_CANDIDATE') == '1';
let ip_candidate = getenv('R3G_NAT_CANDIDATE') == '1';
let mac_candidate = getenv('R3G_MAC_GROUP_CANDIDATE') == '1';
let ipv6_candidate = getenv('R3G_IPV6_GROUP_CANDIDATE') == '1';
let strict = candidate || ip_candidate || mac_candidate || ipv6_candidate ||
             getenv('R3G_TIME_GROUP_CANDIDATE') == '1';
let groups = {};
let protocols = [ 'tcp', 'udp' ];
let outlets = [ 'all', 'wan', 'wan2' ];
let primary = [ 'wan', 'wan6' ];
let max_rules_per_family = 20;
let max_rules = 3 * max_rules_per_family;
let capacity_error = 'Supply at most 20 connection limit rules per source family (60 total), including disabled rules.';

function check(ok, message) {
	if (!ok)
		die(message);
}

function read_document(path, optional, limit) {
	let stat = fs.lstat(path);
	if (optional && !stat && fs.error() == 'No such file or directory')
		return { rules: [] };
	check(stat?.type == 'file' && stat.size > 0 && stat.size <= limit, 'invalid policy file');
	let text = fs.readfile(path, limit + 1);
	check(type(text) == 'string' && length(text) == stat.size, 'cannot read policy file');
	return json(text);
}

function name_ok(s) {
	if (type(s) != 'string' || !length(s) || length(s) > 48 || ord(s, 0) == 32 || ord(s, -1) == 32)
		return false;
	for (let i = 0; i < length(s); i++)
		if (ord(s, i) < 32 || ord(s, i) == 127)
			return false;
	return true;
}

function group_members(kind, name) {
	if (!exists(groups, kind)) {
		let path = kind == 'mac'
			? (mac_candidate ? '/tmp/r3g-ui/mac-groups.candidate' : '/etc/r3g-ui/mac-groups.json')
			: kind == 'ipv6'
			? (ipv6_candidate ? '/tmp/r3g-ui/ipv6-groups.candidate' : '/etc/r3g-ui/ipv6-groups.json')
			: (ip_candidate ? '/tmp/r3g-ui/nat-policies.candidate' : '/etc/r3g-ui/nat-policies.json');
		let rows = read_document(path, false, 16384)?.groups;
		check(type(rows) == 'array' && length(rows) <= 8, 'invalid source groups');
		let members = {};
		for (let row in rows) {
			check(name_ok(row?.name) && !exists(members, row.name) &&
			      type(row.addresses) == 'array' && length(row.addresses) <= 16, 'invalid source group');
			members[row.name] = row.addresses;
		}
		groups[kind] = members;
	}
	check(name_ok(name) && exists(groups[kind], name) && length(groups[kind][name]), 'unknown or empty source group');
	return groups[kind][name];
}

function ipv4(s) {
	let addr = iptoarr(s);
	check(length(addr) == 4 && arrtoip(addr) === s, 'invalid source IPv4 address');
	return (addr[0] << 24) | (addr[1] << 16) | (addr[2] << 8) | addr[3];
}

function interval(s) {
	check(type(s) == 'string' && length(s) <= 31, 'invalid source address');
	if (index(s, '-') >= 0) {
		let endpoints = split(s, '-');
		check(length(endpoints) == 2, 'invalid IPv4 range');
		let first = ipv4(endpoints[0]), last = ipv4(endpoints[1]);
		check(first <= last, 'reversed IPv4 range');
		return { first, last };
	}
	let parts = split(s, '/'), bits = length(parts) == 1 ? 32 : int(parts[1], 10);
	check(length(parts) == 1 || (length(parts) == 2 && type(bits) == 'int' &&
	      bits >= 0 && bits <= 32 && `${bits}` === parts[1]), 'invalid IPv4 prefix');
	let mask = (1 << (32 - bits)) - 1, first = ipv4(parts[0]) & ~mask;
	return { first, last: first + mask };
}

function ip_text(addr) {
	return arrtoip([addr >> 24, (addr >> 16) & 255, (addr >> 8) & 255, addr & 255]);
}

function operand(terms) {
	return length(terms) == 1 ? terms[0] : `{ ${join(', ', terms)} }`;
}

function ipv6(s) {
	check(length(s) <= 45 && match(s, /^[0-9a-fA-F:.]+$/)?.[0] === s, 'invalid source IPv6 address');
	let addr = iptoarr(s);
	check(length(addr) == 16, 'invalid source IPv6 address');
	return addr;
}

function compare6(a, b) {
	for (let i = 0; i < 16; i++)
		if (a[i] !== b[i]) return a[i] - b[i];
	return 0;
}

function interval6(s, allow_range) {
	check(type(s) == 'string' && length(s) <= 91, 'invalid source IPv6 selector');
	if (index(s, '-') >= 0) {
		let endpoints = split(s, '-');
		check(allow_range && length(endpoints) == 2, 'invalid IPv6 range');
		let first = ipv6(endpoints[0]), last = ipv6(endpoints[1]);
		check(compare6(first, last) <= 0, 'reversed IPv6 range');
		return { first, last };
	}
	let parts = split(s, '/'), bits = 128;
	if (length(parts) != 1) {
		check(length(parts) == 2 && match(parts[1], /^(0|[1-9][0-9]{0,2})$/)?.[0] === parts[1],
		      'invalid source IPv6 prefix');
		bits = int(parts[1], 10);
		check(bits <= 128, 'invalid source IPv6 prefix');
	}
	let first = ipv6(parts[0]), last = [];
	for (let i = 0; i < 16; i++) {
		let mask = (1 << min(8, max(0, (i + 1) * 8 - bits))) - 1;
		first[i] &= ~mask;
		push(last, first[i] | mask);
	}
	return { first, last };
}

function adjacent6(last, first) {
	let next = [...last];
	for (let i = 15; i >= 0; i--) {
		next[i] = (next[i] + 1) & 255;
		if (next[i]) return compare6(next, first) == 0;
	}
	return false;
}

function term6(range) {
	let { first, last } = range;
	let start = arrtoip(first), bits = 128;
	// An aligned prefix has an all-zero lower suffix and an all-one upper suffix.
	for (let i = 0; i < 16; i++) {
		for (let j = 7; j >= 0; j--) {
			let mask = 1 << j;
			if (bits == 128 && (first[i] & mask) == (last[i] & mask)) continue;
			if ((first[i] & mask) || !(last[i] & mask)) return `${start}-${arrtoip(last)}`;
			if (bits == 128) bits = i * 8 + 7 - j;
		}
	}
	return bits == 128 ? start : `${start}/${bits}`;
}

function selector6(rule) {
	check(length(rule.addresses) <= 1, 'invalid IPv6 source list');
	let ranges = map(rule.addresses, s => interval6(s, true));
	if (exists(rule, 'group') && rule.group !== '')
		ranges = [...ranges, ...map(group_members('ipv6', rule.group), s => interval6(s, true))];
	check(length(ranges), 'missing source selector');
	// Emit one operand with disjoint intervals, even when direct and group selectors overlap.
	let merged = [];
	for (let range in sort(ranges, (a, b) => compare6(a.first, b.first))) {
		let prior = merged[length(merged) - 1];
		if (prior && (compare6(range.first, prior.last) <= 0 || adjacent6(prior.last, range.first))) {
			if (compare6(range.last, prior.last) > 0) prior.last = range.last;
		} else {
			push(merged, range);
		}
	}
	let terms = map(merged, term6);
	return terms[0] === '::/0' ? '' : `ip6 saddr ${operand(terms)}`;
}

function selector(rule, kind) {
	let list = rule.addresses;
	check(type(list) == 'array' && length(list) <= 16, 'invalid source list');
	if (kind === 'ipv6') return selector6(rule);
	if (exists(rule, 'group') && rule.group !== '')
		list = [ ...list, ...group_members(kind, rule.group) ];
	check(length(list), 'missing source selector');
	if (kind == 'mac') {
		let terms = [];
		for (let mac in list) {
			check(type(mac) == 'string' && length(mac) == 17 &&
			      match(mac, /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/)?.[0] === mac &&
			      mac !== '00:00:00:00:00:00' && !(int(substr(mac, 0, 2), 16) & 1), 'invalid source MAC');
			if (!(uc(mac) in terms))
				push(terms, uc(mac));
		}
		return `meta iiftype ether ether saddr ${operand(terms)}`;
	}
	// Overlapping direct and grouped selectors must result in a single jump.
	let ranges = sort(map(list, interval), (a, b) => a.first - b.first), merged = [];
	for (let range in ranges) {
		let prior = merged[length(merged) - 1];
		if (prior && range.first <= prior.last + 1)
			prior.last = max(prior.last, range.last);
		else
			push(merged, range);
	}
	if (merged[0].first == 0 && merged[0].last == 4294967295)
		return '';
	let terms = map(merged, r => r.first == r.last ? ip_text(r.first) : `${ip_text(r.first)}-${ip_text(r.last)}`);
	return `ip saddr ${operand(terms)}`;
}

function limits(rule) {
	if (exists(rule, 'protocol') || exists(rule, 'limit')) {
		// Accept old files on reload and while checking a group edit. New
		// connection limit candidates must always supply both limits.
		check(!candidate && !exists(rule, 'tcp_limit') && !exists(rule, 'udp_limit') &&
		      type(rule.protocol) == 'string' && rule.protocol in [ 'any', 'tcp', 'udp' ] &&
		      type(rule.limit) == 'int' && rule.limit >= 1 && rule.limit <= 4096,
		      'invalid legacy connection limit');
		return map(protocols, p => rule.protocol == 'any' || rule.protocol == p ? rule.limit : 0);
	}
	return map(protocols, p => {
		let n = rule[`${p}_limit`];
		check(type(n) == 'int' && n >= 0 && n <= 4096, `invalid ${p} limit`);
		return n;
	});
}

function ruleset() {
	let doc = read_document(candidate ? '/tmp/r3g-ui/connection-limits.candidate' :
	                        '/etc/r3g-ui/connection-limits.json', !candidate, 65536);
	check(type(doc) == 'object' && length(keys(doc)) == 1 && type(doc.rules) == 'array', 'invalid rule document');
	check(length(doc.rules) <= max_rules, capacity_error);
	let names = {}, active = [], counts = { ipv4: 0, ipv6: 0, mac: 0 };
	let fields = [ 'name', 'enabled', 'source_type', 'addresses', 'group', 'tcp_limit', 'udp_limit',
	               'protocol', 'limit', 'schedule', 'outlet' ];
	for (let id, rule in doc.rules) try {
		check(type(rule) == 'object' && !length(filter(keys(rule), key => !(key in fields))) &&
		      name_ok(rule.name) && !exists(names, rule.name) && type(rule.enabled) == 'bool' &&
		      type(rule.schedule) == 'object' && rule.schedule.mode in [ 'group', 'weekly', 'period' ],
		      'invalid connection limit');
		names[rule.name] = true;
		let kind = exists(rule, 'source_type') ? rule.source_type : 'ipv4';
		check(kind === 'ipv4' || kind === 'ipv6' || kind === 'mac', 'invalid source type');
		check(++counts[kind] <= max_rules_per_family, capacity_error);
		let outlet = exists(rule, 'outlet') ? rule.outlet : 'all';
		check(type(outlet) == 'string' && outlet in outlets, 'invalid outlet');
		let caps = limits(rule), source = selector(rule, kind), conditions = fw4.r3g_schedule(rule.schedule);
		check(type(conditions) == 'array', 'invalid schedule');
		if (!rule.enabled || !length(conditions))
			continue;
		// Each rule owns a fixed pair of slots. A zero limit creates neither
		// a dynamic set nor a jump, even when the other protocol is limited.
		for (let index, protocol in protocols) {
			if (caps[index] > 0)
				push(active, { id: id * length(protocols) + index, kind, source, protocol, outlet,
				               conditions, limit: caps[index] });
		}
	}
	catch (e) {
		if (strict) die(e.message);
		warn(`r3g-connection-limit: ignoring invalid persistent rule ${id + 1}: ${e.message}\n`);
	}
	return active;
}

function device_match(pattern, device) {
	return pattern === device || (substr(pattern, -1) === '*' &&
	       substr(device, 0, length(pattern) - 1) === substr(pattern, 0, -1));
}

function exact_zone(zones, logical, device, family, expected) {
	let claims = 0, exact = false;
	for (let zone in zones) {
		let claimed = false, literal = false;
		for (let rule in zone.match_rules) {
			let pos = rule.devices_pos || [];
			if ((rule.family !== 0 && rule.family !== family) ||
			    (length(pos) && !length(filter(pos, p => device_match(p, device)))) ||
			    device in (rule.devices_neg || []) ||
			    length(filter(rule.devices_neg_wildcard || [], p => device_match(p, device))))
				continue;
			claimed = true;
			if (device in pos && !length(rule.subnets_pos) && !length(rule.subnets_neg) &&
			    !length(rule.subnets_masked))
				literal = true;
		}
		if (claimed) {
			claims++;
			if (literal && zone.name === expected &&
			    length(filter(zone.network || [], n => !n.invert && n.device === logical)) &&
			    !length(filter(zone.network || [], n => n.invert && n.device === logical)))
				exact = true;
		}
	}
	return exact && claims === 1;
}

function devices(networks, zones, logicals, family, zone) {
	let values = [];
	for (let logical in logicals) {
		let net = networks[logical], dev = net?.device;
		// wan-inlets.uc confirms the managed secondary interface against UCI,
		// its physical binding and the live IPv4 address in this render.
		if (net?.up !== true || type(dev) != 'string' || dev === 'lo' ||
		    match(dev, /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$/)?.[0] !== dev ||
		    (logical === 'wan2' && (fw4.r3g_wan2?.managed !== true || dev !== fw4.r3g_wan2.device)))
			continue;
		let ambiguous = false;
		for (let other, alias in networks) {
			if (other === logical || alias?.up !== true || alias.device !== dev)
				continue;
			let primary_pair = logical in primary && other in primary &&
				(family === 6 || !length(filter(alias.ipaddrs || [], a => a.family === 4)));
			let secondary_pair = family === 4 && logical === 'wan2' && other === 'wan2v6' &&
				fw4.r3g_wan2?.ipv4_alias === true;
			if (!primary_pair && !secondary_pair) {
				ambiguous = true;
				break;
			}
		}
		if (!ambiguous && !(dev in values) && exact_zone(zones, logical, dev, family, zone))
			push(values, dev);
	}
	return values;
}

function interfaces(devices) {
	return operand(map(devices, dev => `"${dev}"`));
}

function paths() {
	let networks = fw4.state.networks || {}, zones = fw4.zones(), result = [];
	for (let family in [4, 6]) {
		let lan = devices(networks, zones, ['lan', 'r3g_lan2'], family, 'lan');
		if (!length(lan)) continue;
		// A separate wan6 device does not establish an IPv4 WAN path.
		let wan = devices(networks, zones, family === 4 ? ['wan'] : primary, family, 'wan');
		let wan2 = family === 4 ? devices(networks, zones, ['wan2'], family, 'wan') :
			(fw4.r3g_wan2?.ipv6 ? [fw4.r3g_wan2.ipv6] : []);
		let all = [...wan, ...wan2];
		if (length(all))
			push(result, { family, lan: interfaces(lan), outlets: { all, wan, wan2 } });
	}
	return result;
}

let active = [];
try {
	active = ruleset();
}
catch (e) {
	if (strict)
		die(`r3g-connection-limit: candidate validation failed: ${e.message}`);
	warn(`r3g-connection-limit: ignoring invalid persistent limits: ${e.message}\n`);
}

// nft flush table leaves named sets intact. Replace these bounded slots in the
// same batch so reordering, lowering a limit or changing key type cannot reuse
// stale per-element expressions. A reload restarts counts without flushing CT.
for (let i = 0; i < max_rules * length(protocols); i++)
	print(`destroy set inet fw4 r3g_cl_${i}\n`);

if (length(active)) {
	let available = paths();
	for (let rule in active)
		rule.paths = filter(available, p => length(p.outlets[rule.outlet]) &&
		                    (p.family === 4 ? rule.kind !== 'ipv6' : rule.kind === 'ipv6' || rule.kind === 'mac'));
	active = filter(active, rule => length(rule.paths));
	if (!length(active)) {
		warn('r3g-connection-limit: no confirmed LAN-to-WAN path for enabled limits\n');
		return;
	}
	print('table inet fw4 {\n');
	for (let rule in active) {
		let mac = rule.kind == 'mac', ipv6 = rule.kind == 'ipv6', id = rule.id;
		print(`\tset r3g_cl_${id} { type ${mac ? 'ether_addr' : ipv6 ? 'ipv6_addr' : 'ipv4_addr'}; flags dynamic; size ${mac ? 32 : 1024}; }\n`);
		// Within limit: return to the next rule, never accept early. Over
		// limit or unable to allocate a source key: fall through to drop.
		print(`\tchain r3g_cl_check_${id} {\n`);
		print(`\t\tadd @r3g_cl_${id} { ${mac ? 'ether' : ipv6 ? 'ip6' : 'ip'} saddr ct count ${rule.limit} } return\n`);
		print('\t\tcounter drop\n\t}\n');
	}
	print('\tchain r3g_cl_rules {\n');
	// Both families and all selected devices jump to the same set for this
	// rule/protocol, so the all-outlet quota remains aggregate.
	for (let rule in active)
		for (let path in rule.paths) {
			let destination = `meta nfproto ipv${path.family} oifname ${interfaces(path.outlets[rule.outlet])}`;
			for (let condition in rule.conditions) {
				let terms = [destination, `meta l4proto ${rule.protocol}`, rule.source, condition];
				print(`\t\t${join(' ', filter(terms, term => length(term)))} jump r3g_cl_check_${rule.id}\n`);
			}
		}
	print('\t}\n\tchain r3g_cl_forward {\n\t\ttype filter hook forward priority filter - 1; policy accept;\n');
	for (let path in available) {
		let used = filter(active, rule => path in rule.paths);
		let egress = filter(path.outlets.all, dev => length(filter(used, rule => dev in path.outlets[rule.outlet])));
		if (length(egress))
			print(`\t\tmeta nfproto ipv${path.family} ct direction original ct state new iifname ${path.lan} oifname ${interfaces(egress)} jump r3g_cl_rules\n`);
	}
	print('\t}\n}\n');
}
-%}
