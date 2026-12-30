{%-
// SPDX-License-Identifier: GPL-2.0-only
let fs = require("fs");
let max_rules = 16, sides = ["src", "dst"];
let uplinks = ["wan", "wan2"];
let interfaces = ["lan", "r3g_lan2", ...uplinks];
// Bit 31 excludes managed DNAT from flow offload. Bit 29 pins the original
// uplink in both directions, even when both lines have identical selectors.
// Preserve the separate port-mapping bit (30) and mwan3's 0x3f00.
let marked = "ct mark & 0x80000000 != 0";

function check(ok, message) {
	if (!ok)
		die(message);
}

function fields(value, names) {
	return type(value) == "object" && length(keys(value)) == length(names) &&
	       !length(filter(names, name => !exists(value, name)));
}

function name_ok(name) {
	if (type(name) != "string" || !length(name) || length(name) > 48 ||
	    ord(name, 0) == 32 || ord(name, -1) == 32)
		return false;
	for (let i = 0; i < length(name); i++) {
		if (ord(name, i) < 32 || ord(name, i) == 127)
			return false;
	}
	return true;
}

function ipv4(text) {
	let octets = iptoarr(text);
	if (length(octets) != 4 || arrtoip(octets) !== text)
		return null;
	return (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
}

function unicast(addr) {
	return addr != null && (addr >> 24) > 0 && (addr >> 24) != 127 && (addr >> 24) < 224;
}

function subnet(addr, bits) {
	let size = 1 << (32 - bits);
	let first = addr & ~(size - 1);
	return { first, last: first + size - 1, bits };
}

function cidr(text) {
	check(type(text) == "string" && length(text) <= 18, "invalid IPv4 address list entry");
	let parts = split(text, "/");
	let addr = ipv4(parts[0]);
	let bits = (length(parts) == 2) ? +parts[1] : 32;
	check(addr !== null && (length(parts) == 1 || (length(parts) == 2 &&
	      type(bits) == "int" && `${bits}` == parts[1] && bits >= 0 && bits <= 32)),
	      "invalid IPv4 address list entry");
	return subnet(addr, bits);
}

function ip_text(addr) {
	return arrtoip([addr >> 24, (addr >> 16) & 255, (addr >> 8) & 255, addr & 255]);
}

function group_address(text) {
	if (type(text) != "string")
		die("invalid IP group address");
	if (index(text, "-") < 0)
		return cidr(text);
	let parts = split(text, "-");
	check(length(parts) == 2 && length(text) <= 31, "invalid IPv4 group range");
	let first = ipv4(parts[0]), last = ipv4(parts[1]);
	check(first !== null && last !== null && first <= last, "invalid IPv4 group range");
	return { first, last, bits: first == last ? 32 : null };
}

function address_list(list, group) {
	check(type(list) == "array" && length(list) <= 16, "invalid address list");
	return map(list, group ? group_address : cidr);
}

function union_term(terms, range) {
	let ip = ip_text(range.first);
	if (range.first == range.last)
		push(terms, ip);
	else if (range.bits !== null)
		push(terms, `${ip}/${range.bits}`);
	else
		push(terms, `${ip}-${ip_text(range.last)}`);
}

function selector(list, reference, invert, groups) {
	let union = address_list(list);
	check(type(invert) == "bool" && type(reference) == "string", "invalid address selector");
	if (reference != "") {
		check(exists(groups, reference), "unknown address group");
		push(union, ...groups[reference]);
	}
	check(!invert || length(union), "empty inverted address selector");

	// Group ranges and CIDRs can overlap partially. Merge the intersections
	// before emitting either an inline match or an nftables interval set.
	sort(union, (a, b) => (a.first - b.first) || (b.last - a.last));
	let current = null, count = 0, terms = [];
	for (let range in union) {
		if (current && range.first <= current.last) {
			if (range.last > current.last) {
				current.last = range.last;
				current.bits = null;
			}
			continue;
		}
		if (current) {
			count += current.last - current.first + 1;
			union_term(terms, current);
		}
		current = { ...range };
	}
	if (current) {
		count += current.last - current.first + 1;
		union_term(terms, current);
	}
	return { terms, invert, all: count == (1 << 32) };
}

function policy(value, candidate) {
	check(fields(value, ["groups", "rules"]) &&
	      type(value.groups) == "array" && length(value.groups) <= 8 &&
	      type(value.rules) == "array" && length(value.rules) <= max_rules,
	      "invalid policy document");
	let groups = {}, names = {}, rules = [];
	for (let group in value.groups) {
		check(fields(group, ["name", "addresses"]) && name_ok(group.name) &&
		      !exists(groups, group.name), "invalid or duplicate address group name");
		groups[group.name] = address_list(group.addresses, true);
	}
	for (let idx, entry in value.rules) {
		let expected = ["name", "enabled", "action", "ingress", "egress", "source",
		      "destination", "source_group", "destination_group", "source_invert",
		      "destination_invert", "translation"];
		if (exists(entry, "time_group")) push(expected, "time_group");
		let schedule = entry.time_group ?? "";
		check(fields(entry, expected) && name_ok(entry.name) &&
		      (!exists(entry, "time_group") || entry.time_group === "" || name_ok(entry.time_group)) &&
		      !exists(names, entry.name) && type(entry.enabled) == "bool" &&
		      entry.action in ["filter", "snat", "dnat"], "invalid or duplicate NAT rule");
		names[entry.name] = true;
		let action = entry.action, ingress = entry.ingress, egress = entry.egress;
		let translation = entry.translation;
		let dnat = action == "dnat";
		check(dnat ? (ingress in uplinks && egress === "") :
		      ((ingress === "" || ingress in interfaces) && egress in interfaces),
		      "invalid NAT interface selection");
		let host = ipv4(translation);
		check(action == "filter" ? translation === "" : unicast(host), "invalid translation address");
		let src = selector(entry.source, entry.source_group, entry.source_invert, groups);
		let dst = selector(entry.destination, entry.destination_group, entry.destination_invert, groups);
		// Only a selector without a group may use an empty list as a wildcard.
		if ((entry.source_group !== "" && !length(src.terms)) ||
		    (entry.destination_group !== "" && !length(dst.terms))) {
			check(!candidate, "empty address group without direct addresses");
			if (entry.enabled)
				warn(`r3g-nat: enabled rule ${idx + 1} is inactive: empty address group without direct addresses\n`);
			continue;
		}
		check(!dnat || (length(dst.terms) && !dst.invert && !dst.all), "DNAT destination must be scoped");
		if (entry.enabled)
			push(rules, { number: idx + 1, action, ingress, egress, host, src, dst, schedule });
	}
	return rules;
}

// ucode's json() accepts json-c extensions and collapses duplicate keys.
// Check the syntax of the policy's JSON types before decoding the document.
function decode_policy(text) {
	let i = 0, end = length(text);
	function ws() {
		while (i < end && ord(text, i) in [9, 10, 13, 32])
			i++;
	}
	function hex4() {
		let hex = substr(text, i, 4);
		check(match(hex, /^[0-9A-Fa-f]{4}$/)?.[0] === hex, "invalid JSON Unicode escape");
		i += 4;
		return int(hex, 16);
	}
	function string_token() {
		let start = i++;
		while (i < end) {
			let c = ord(text, i++);
			if (c == 34)
				return substr(text, start, i - start);
			check(c >= 32, "invalid JSON string");
			if (c == 92) {
				let esc = ord(text, i++);
				if (esc == 117) {
					let cp = hex4();
					check(cp != 0 && (cp < 0xdc00 || cp > 0xdfff), "invalid JSON Unicode escape");
					if (cp >= 0xd800 && cp <= 0xdbff) {
						check(substr(text, i, 2) === "\\u", "invalid JSON surrogate pair");
						i += 2;
						let low = hex4();
						check(low >= 0xdc00 && low <= 0xdfff, "invalid JSON surrogate pair");
					}
				} else {
					check(esc in [34, 47, 92, 98, 102, 110, 114, 116], "invalid JSON string escape");
				}
			} else if (c >= 128) {
				let extra = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : 1;
				check(c >= 0xc2 && c <= 0xf4 && i + extra <= end, "invalid UTF-8 in JSON string");
				let cp = c & (127 >> (extra + 1));
				for (let j = 0; j < extra; j++) {
					let next = ord(text, i++);
					check((next & 0xc0) == 0x80, "invalid UTF-8 in JSON string");
					cp = (cp << 6) | (next & 63);
				}
				check(cp >= [0, 0x80, 0x800, 0x10000][extra] && cp <= 0x10ffff &&
				      (cp < 0xd800 || cp > 0xdfff), "invalid UTF-8 in JSON string");
			}
		}
		die("unterminated JSON string");
	}
	function value(depth) {
		// The deepest values are address strings: document, list, row, list, entry.
		check(depth <= 4 && i < end, "invalid JSON policy structure");
		let open = ord(text, i);
		if (open == 34) {
			string_token();
			return;
		}
		if (open != 123 && open != 91) {
			if (substr(text, i, 4) === "true") i += 4;
			else if (substr(text, i, 5) === "false") i += 5;
			else die("invalid JSON policy value");
			return;
		}
		let object = open == 123, close = object ? 125 : 93, seen = {};
		i++;
		ws();
		if (ord(text, i) == close) { i++; return; }
		while (i < end) {
			if (object) {
				check(ord(text, i) == 34, "invalid JSON key");
				let key = json(string_token());
				check(!exists(seen, key), "duplicate JSON key");
				seen[key] = true;
				ws();
				check(ord(text, i++) == 58, "missing JSON colon");
				ws();
			}
			value(depth + 1);
			ws();
			let sep = ord(text, i++);
			if (sep == close) return;
			check(sep == 44, "invalid JSON separator");
			ws();
		}
		die("unterminated JSON container");
	}
	ws();
	value(0);
	ws();
	check(i == end, "trailing JSON data");
	return json(text);
}

function load_policy() {
	let candidate = getenv("R3G_NAT_CANDIDATE") == "1";
	let path = candidate ? "/tmp/r3g-ui/nat-policies.candidate" : "/etc/r3g-ui/nat-policies.json";
	try {
		let stat = fs.lstat(path);
		if (!stat && !candidate && fs.error() == "No such file or directory")
			return [];
		check(stat?.type == "file" && stat.size > 0 && stat.size <= 16384,
		      "missing, empty, or unreadable policy file");
		let text = fs.readfile(path, 16385);
		check(type(text) == "string" && length(text) <= 16384, "cannot read policy file");
		return policy(decode_policy(text), candidate);
	}
	catch (e) {
		if (candidate)
			die(`r3g-nat: candidate validation failed: ${e.message}`);
		warn(`r3g-nat: ignoring invalid persistent policy: ${e.message}\n`);
		return [];
	}
}

function runtime_devices(networks) {
	let devices = {};
	for (let logical in interfaces) {
		let net = networks[logical];
		let dev = net?.device;
		if (net?.up !== true || type(dev) != "string" || dev === "lo" ||
		    (logical == "wan2" && dev !== fw4.r3g_wan2?.device) ||
		    match(dev, /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/)?.[0] !== dev)
			continue;
		if (!length(filter(interfaces, other => other != logical &&
		                  networks[other]?.up === true && networks[other].device === dev)))
			devices[logical] = dev;
	}
	return devices;
}

function device_matches(pattern, device) {
	return pattern == device || (substr(pattern, -1) == "*" &&
	       substr(device, 0, length(pattern) - 1) == substr(pattern, 0, -1));
}

function exact_zone(zones, logical, device) {
	let possible = [], exact = false;
	for (let z in zones) {
		let claims = false, unconditional = false;
		for (let r in z.match_rules) {
			if ((r.family != 0 && r.family != 4) ||
			    (length(r.devices_pos) && !length(filter(r.devices_pos, p => device_matches(p, device)))) ||
			    device in (r.devices_neg || []) ||
			    length(filter(r.devices_neg_wildcard || [], p => device_matches(p, device))))
				continue;
			claims = true;
			if (device in (r.devices_pos || []) &&
			    !length(r.subnets_pos) && !length(r.subnets_neg) && !length(r.subnets_masked))
				unconditional = true;
		}
		if (claims) {
			push(possible, z);
			if (unconditional && length(filter(z.network || [], n => !n.invert && n.device == logical)))
				exact = true;
		}
	}
	return exact && length(possible) == 1 ? possible[0] : null;
}

function primary_lan(networks) {
	let result = null;
	for (let ip in (networks.lan?.ipaddrs || [])) {
		if (ip.family != 4)
			continue;
		let addr = ipv4(ip.addr);
		if (!unicast(addr) || type(ip.bits) != "int" || ip.bits < 1 || ip.bits > 30)
			return null;
		let range = subnet(addr, ip.bits);
		if (addr == range.first || addr == range.last ||
		    (result && (result.first != range.first || result.bits != range.bits)))
			return null;
		result = range;
	}
	return result;
}

function router_owned(networks, addr) {
	for (let _, net in networks)
		for (let ip in (net?.ipaddrs || []))
			if (ip.family == 4 && ipv4(ip.addr) == addr)
				return true;
	return false;
}

function inactive_reason(rule, iif, oif, networks, lan, wan_zone, lan_zone) {
	if ((rule.src.invert && rule.src.all) || (rule.dst.invert && rule.dst.all))
		return "an inverted selector excludes all IPv4 addresses";
	if (rule.ingress != "" && !iif)
		return `no usable live device for ingress ${rule.ingress}`;
	if (!oif)
		return `no usable live device for egress ${rule.action == "dnat" ? "lan" : rule.egress}`;
	if (rule.action == "dnat") {
		if (!lan)
			return "no unambiguous live primary LAN IPv4 subnet";
		if (!wan_zone || !lan_zone || wan_zone.name == lan_zone.name)
			return "DNAT requires distinct, unambiguous IPv4 firewall zones for WAN and LAN";
		if (rule.host <= lan.first || rule.host >= lan.last)
			return "DNAT translation is outside the usable live primary LAN host range";
		if (router_owned(networks, rule.host))
			return "DNAT translation is a router IPv4 address";
	}
	return null;
}

function active_policy() {
	let rules = load_policy();
	let networks = fw4.state.networks || {};
	let devices = runtime_devices(networks);
	let lan = length(filter(rules, rule => rule.action == "dnat")) &&
	          devices.lan && primary_lan(networks);
	let lan_zone = lan && exact_zone(fw4.zones(), "lan", devices.lan);
	let wan_zones = {};
	if (lan_zone)
		for (let name in uplinks)
			if (devices[name])
				wan_zones[name] = exact_zone(fw4.zones(), name, devices[name]);
	let active = [], dnats = [];
	for (let rule in rules) {
		let iif = devices[rule.ingress], oif = devices[rule.action == "dnat" ? "lan" : rule.egress];
		let wan_zone = wan_zones[rule.ingress];
		let reason = inactive_reason(rule, iif, oif, networks, lan, wan_zone, lan_zone);
		if (reason) {
			warn(`r3g-nat: enabled rule ${rule.number} is inactive: ${reason}\n`);
			continue;
		}
		let id = length(active);
		let windows = rule.schedule === "" ? [""] : fw4.r3g_schedule({ mode: "group", name: rule.schedule });
		if (!length(windows)) {
			warn(`r3g-nat: enabled rule ${rule.number} has no valid time window\n`);
			continue;
		}
		let row = { ...rule, iif, oif, id, windows, wan_zone: wan_zone?.name };
		push(active, row);
		if (rule.action == "dnat") {
			row.mark = rule.ingress == "wan2" ? "0xa0000000" : "0x80000000";
			push(dnats, row);
		}
	}
	return { rules: active, dnats };
}

function set_name(id, side) {
	return `r3g_nat_${id}_${side}`;
}

function match_address(rule, side, original) {
	let spec = rule[side];
	if (!length(spec.terms) || spec.all)
		return "";
	let field = side == "src" ? "saddr" : "daddr";
	let operand = length(spec.terms) == 1 ? spec.terms[0] : `@${set_name(rule.id, side)}`;
	return `${original ? "ct original " : ""}ip ${field} ${spec.invert ? "!= " : ""}${operand} `;
}

function address_match(rule, original, window) {
	return (window ? window + " " : "") + match_address(rule, "src", original) + match_address(rule, "dst", original);
}

function forward_path(rule, reverse) {
	let input = reverse ? rule.oif : rule.iif;
	let output = reverse ? rule.iif : rule.oif;
	let field = reverse ? "saddr" : "daddr";
	return `iifname "${input}" oifname "${output}" ip ${field} ${ip_text(rule.host)}`;
}

// flush table leaves named sets intact. Remove every slot in the same batch
// before the table hook reuses active rule IDs, even when the policy is gone.
if (mode == "cleanup") {
	for (let id = 0; id < max_rules; id++)
		for (let side in sides)
			print(`destroy set inet fw4 ${set_name(id, side)}\n`);
	return;
}

// Share the table hook's snapshot without adding fields to the fw4 state file.
if (mode == "table")
	fw4.r3g_nat_policy = active_policy();
let data = fw4.r3g_nat_policy;
-%}
{% if (mode == "table"): %}
{% for (let rule in data.rules): for (let side in sides): %}
{% if (length(rule[side].terms) > 1 && !rule[side].all): %}
	set {{ set_name(rule.id, side) }} {
		type ipv4_addr
		flags interval
		elements = { {{ join(", ", rule[side].terms) }} }
	}
{% endif; endfor; endfor %}
	chain r3g_dnat_guard {
		meta nfproto != ipv4 drop
		ct status ! dnat drop
{% for (let rule in data.dnats): for (let window in rule.windows): %}
{%
	// Only the first matching rule on the original uplink may admit a flow.
	let scope = `ct mark & 0xa0000000 == ${rule.mark} ` + address_match(rule, true, window);
%}
		{{ scope }}ct direction original ct state { new, established } {{ forward_path(rule, false) }} return
		{{ scope }}ct direction reply ct state established {{ forward_path(rule, true) }} return
		{{ scope }}drop
{% endfor; endfor %}
		drop
	}
{% elif (mode == "input"): %}
		{{ marked }} drop comment "!r3g: Block managed DNAT to the router"
{% elif (mode == "forward-guard"): %}
		{{ marked }} jump r3g_dnat_guard comment "!r3g: Check managed DNAT path"
{% elif (mode == "forward"): %}
{% for (let rule in data.dnats): if (zone.name == rule.wan_zone): for (let window in rule.windows): %}
		ct mark & 0xa0000000 == {{ rule.mark }} {{ address_match(rule, true, window) }}ct direction original ct state new {{ forward_path(rule, false) }} accept comment "!r3g: Admit managed DNAT"
{% endfor; endif; endfor %}
{% elif (mode == "dstnat"): %}
{% for (let rule in data.dnats): for (let window in rule.windows): %}
		meta nfproto ipv4 iifname "{{ rule.iif }}" {{ address_match(rule, false, window) }}ct mark set ct mark & 0x5fffffff | {{ rule.mark }} dnat ip to {{ ip_text(rule.host) }}
{% endfor; endfor %}
{% elif (mode == "srcnat"): %}
{% for (let rule in data.rules): if (rule.action != "dnat"): for (let window in rule.windows): %}
		meta nfproto ipv4 {{ rule.iif ? `iifname "${rule.iif}" ` : "" }}oifname "{{ rule.oif }}" {{ address_match(rule, false, window) }}{{ rule.action == "filter" ? "accept" : `snat ip to ${ip_text(rule.host)}` }}
{% endfor; endif; endfor %}
{% endif %}
