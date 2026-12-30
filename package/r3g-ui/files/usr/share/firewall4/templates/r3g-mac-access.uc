{%-
// SPDX-License-Identifier: GPL-2.0-only
let fs = require("fs");
let lan_networks = ["lan", "r3g_lan2"];
let wan_networks = ["wan", "wan6"];
let outlets = ["all", "wan", "wan2"];
let candidate = getenv("R3G_MAC_ACCESS_CANDIDATE") == "1";
let mac_candidate = getenv("R3G_MAC_GROUP_CANDIDATE") == "1";
let strict = candidate || mac_candidate || getenv("R3G_TIME_GROUP_CANDIDATE") == "1";

function check(ok, message) {
	if (!ok)
		die(message);
}

// json() alone accepts comments, duplicate keys and malformed Unicode. Only
// strings, booleans and containers occur here, including nested weekly days.
function decode(text) {
	let i = 0, end = length(text);
	function ws() {
		while (i < end && ord(text, i) in [9, 10, 13, 32])
			i++;
	}
	function hex4() {
		let hex = substr(text, i, 4);
		check(match(hex, /^[0-9A-Fa-f]{4}$/)?.[0] === hex, "invalid Unicode escape");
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
				if (esc != 117) {
					check(esc in [34, 47, 92, 98, 102, 110, 114, 116], "invalid escape");
					continue;
				}
				let cp = hex4();
				check(cp != 0 && (cp < 0xdc00 || cp > 0xdfff), "invalid Unicode escape");
				if (cp >= 0xd800 && cp <= 0xdbff) {
					check(substr(text, i, 2) === "\\u", "invalid surrogate pair");
					i += 2;
					let low = hex4();
					check(low >= 0xdc00 && low <= 0xdfff, "invalid surrogate pair");
				}
			} else if (c >= 128) {
				let extra = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : 1;
				check(c >= 0xc2 && c <= 0xf4 && i + extra <= end, "invalid UTF-8");
				let cp = c & (127 >> (extra + 1));
				for (let j = 0; j < extra; j++) {
					let next = ord(text, i++);
					check((next & 0xc0) == 0x80, "invalid UTF-8");
					cp = (cp << 6) | (next & 63);
				}
				check(cp >= [0, 0x80, 0x800, 0x10000][extra] && cp <= 0x10ffff &&
				      (cp < 0xd800 || cp > 0xdfff), "invalid UTF-8");
			}
		}
		die("unterminated JSON string");
	}
	function value(depth) {
		ws();
		check(i < end && depth <= 5, "invalid JSON structure");
		let open = ord(text, i);
		if (open == 34) { string_token(); return; }
		if (open != 123 && open != 91) {
			if (substr(text, i, 4) === "true") i += 4;
			else if (substr(text, i, 5) === "false") i += 5;
			else die("invalid JSON value");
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
	value(0);
	ws();
	check(i == end, "trailing JSON data");
	return json(text);
}

function clean(s, size) {
	if (type(s) != "string" || length(s) > size)
		return false;
	for (let i = 0; i < length(s); i++)
		if (ord(s, i) < 32 || ord(s, i) == 127)
			return false;
	return true;
}

function name_ok(name) {
	return clean(name, 48) && length(name) && ord(name, 0) != 32 && ord(name, -1) != 32;
}

function mac_ok(mac) {
	return type(mac) == "string" && length(mac) == 17 && mac !== "00:00:00:00:00:00" &&
	       match(mac, /^[0-9A-F][02468ACE](:[0-9A-F]{2}){5}$/)?.[0] === mac;
}

function read_document(path) {
	let stat = fs.lstat(path);
	check(stat?.type == "file" && stat.uid == 0 && stat.mode == 384 && stat.nlink == 1 &&
	      stat.size > 0 && stat.size <= 16384, "missing or invalid rule file");
	let text = fs.readfile(path, 16385);
	check(type(text) == "string" && length(text) == stat.size, "unreadable rule file");
	return decode(text);
}

function load_mac_groups() {
	let path = mac_candidate ? "/tmp/r3g-ui/mac-groups.candidate" : "/etc/r3g-ui/mac-groups.json";
	let doc = read_document(path), groups = {};
	check(type(doc) == "object" && length(keys(doc)) == 1 && type(doc.groups) == "array" &&
	      length(doc.groups) <= 8, "invalid MAC group document");
	for (let group in doc.groups) {
		check(type(group) == "object" && length(keys(group)) == 2 && name_ok(group.name) &&
		      !exists(groups, group.name) && type(group.addresses) == "array" &&
		      length(group.addresses) <= 16, "invalid MAC group");
		let members = [];
		for (let mac in group.addresses) {
			check(mac_ok(mac) && !(mac in members), "invalid or duplicate group MAC");
			push(members, mac);
		}
		groups[group.name] = members;
	}
	return groups;
}

function load_rules(fw4) {
	let path = candidate ? "/tmp/r3g-ui/mac-access.candidate" : "/etc/r3g-ui/mac-access.json";
	try {
		let stat = fs.lstat(path);
		if (!candidate && !stat && fs.error() == "No such file or directory")
			return [];
		let doc = read_document(path), names = {}, enabled = [], groups;
		check(type(doc) == "object" && length(keys(doc)) == 1 && type(doc.rules) == "array" &&
		      length(doc.rules) <= 32, "invalid rule document");
		for (let r in doc.rules) {
			check(type(r) == "object", "invalid rule");
			let outlet = exists(r, "outlet") ? r.outlet : "all";
			let group = exists(r, "group") ? r.group : "";
			let fields = ["name", "terminal", "mac", "group", "enabled", "schedule", "outlet"];
			check(!length(filter(keys(r), key => !(key in fields))) && outlet in outlets &&
			      name_ok(r.name) && !exists(names, r.name) &&
			      clean(r.terminal, 64) && type(r.enabled) == "bool" && type(r.schedule) == "object" &&
			      r.schedule.mode in ["group", "weekly", "period"], "invalid or duplicate rule");
			names[r.name] = true;
			check(type(r.mac) == "string" && type(group) == "string" &&
			      (length(group) ? r.mac === "" && name_ok(group) : mac_ok(r.mac)),
			      "Select exactly one nonzero unicast MAC address or one MAC group, not both.");
			let members = [r.mac];
			if (length(group)) {
				if (groups == null) groups = load_mac_groups();
				check(exists(groups, group) && length(groups[group]), "unknown or empty source MAC group");
				members = groups[group];
			}
			let mac = length(members) == 1 ? members[0] : `{ ${join(", ", members)} }`;
			let conditions = fw4.r3g_schedule(r.schedule);
			check(type(conditions) == "array" && !length(filter(conditions, c => type(c) != "string")),
			      "invalid schedule");
			if (r.enabled)
				push(enabled, { mac, outlet, conditions });
		}
		return enabled;
	}
	catch (e) {
		if (strict)
			die(`r3g-mac-access: candidate validation failed: ${e.message}`);
		warn(`r3g-mac-access: ignoring invalid persistent rules: ${e.message}\n`);
		return [];
	}
}

function device_match(pattern, device) {
	return pattern === device || (substr(pattern, -1) == "*" &&
	       substr(device, 0, length(pattern) - 1) === substr(pattern, 0, -1));
}

function exact_zone(zones, logical, device, family, expected) {
	let claims = 0, exact = false;
	for (let z in zones) {
		let claimed = false, unconditional = false;
		for (let r in z.match_rules) {
			let positive = r.devices_pos || [];
			if ((r.family != 0 && r.family != family) ||
			    (length(positive) && !length(filter(positive, p => device_match(p, device)))) ||
			    device in (r.devices_neg || []) ||
			    length(filter(r.devices_neg_wildcard || [], p => device_match(p, device))))
				continue;
			claimed = true;
			if (device in positive && !length(r.subnets_pos) &&
			    !length(r.subnets_neg) && !length(r.subnets_masked))
				unconditional = true;
		}
		if (claimed) {
			claims++;
			if (unconditional && z.name === expected &&
			    length(filter(z.network || [], n => !n.invert && n.device === logical)))
				exact = true;
		}
	}
	return exact && claims == 1;
}

function trusted_devices(networks, zones, logical_names, family, zone_name) {
	let devices = [];
	for (let logical in logical_names) {
		// wan6 alone does not establish a verified IPv4 egress.
		if (logical == "wan6" && family == 4)
			continue;
		let net = networks[logical], dev = net?.device;
		if (net?.up !== true || type(dev) != "string" ||
		    match(dev, /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/)?.[0] !== dev)
			continue;
		let ambiguous = false;
		for (let other, alias in networks) {
			if (other == logical || alias?.up !== true || alias.device !== dev)
				continue;
			// Only the configured IPv4/IPv6 pair can share one WAN device.
			let primary_pair = logical in wan_networks && other in wan_networks &&
				(family == 6 || !length(filter(alias.ipaddrs || [], a => a.family === 4)));
			let secondary_pair = family == 4 && logical == 'wan2' && other == 'wan2v6' &&
				fw4.r3g_wan2?.ipv4_alias === true;
			if (!primary_pair && !secondary_pair) {
				ambiguous = true;
				break;
			}
		}
		if (!ambiguous && !(dev in devices) && exact_zone(zones, logical, dev, family, zone_name))
			push(devices, dev);
	}
	return devices;
}

function interface_operand(devices) {
	let literals = map(devices, dev => `"${dev}"`);
	return length(literals) == 1 ? literals[0] : `{ ${join(", ", literals)} }`;
}

function mac_paths(fw4) {
	let networks = fw4.state.networks || {}, zones = fw4.zones(), paths = [];
	for (let family in [4, 6]) {
		let lan = trusted_devices(networks, zones, lan_networks, family, "lan");
		if (!length(lan))
			continue;
		let primary = trusted_devices(networks, zones, wan_networks, family, "wan");
		let secondary = [];
		if (family == 6 && fw4.r3g_wan2?.ipv6)
			secondary = [fw4.r3g_wan2.ipv6];
		else if (family == 4)
			secondary = trusted_devices(networks, zones, ["wan2"], family, "wan");
		let devices = {
			// Preserve the historical selection for legacy and explicit all rules.
			all: [...primary, ...secondary], wan: primary,
			// A WAN2-only rule requires the verified live WAN2 device.
			wan2: family == 6 ? secondary :
				(fw4.r3g_wan2?.managed === true ? filter(secondary, dev => dev === fw4.r3g_wan2.device) : [])
		};
		let by_outlet = {}, ingress = `meta nfproto ipv${family} iifname ${interface_operand(lan)}`;
		for (let outlet, wan in devices)
			if (length(wan))
				by_outlet[outlet] = `${ingress} oifname ${interface_operand(wan)}`;
		push(paths, by_outlet);
	}
	return paths;
}

if (mode == "init") {
	// Disable both directions of flow offload for the lifetime of any enabled
	// rule, including before a time window opens or a device comes up.
	let rules = load_rules(fw4);
	fw4.r3g_mac_access_enabled = length(rules) > 0;
	let paths = length(rules) ? mac_paths(fw4) : [];
	for (let outlet in outlets)
		if (length(filter(rules, rule => rule.outlet === outlet)) && !length(filter(paths, p => p[outlet])))
			warn(`r3g-mac-access: no confirmed LAN-to-WAN path for outlet ${outlet}; rules inactive\n`);
	fw4.r3g_mac_access = { rules, paths };
} else if (mode == "forward-guard") {
	let snapshot = fw4.r3g_mac_access;
	check(snapshot, "r3g-mac-access: missing init snapshot");
	for (let paths in snapshot.paths)
		for (let rule in snapshot.rules)
			if (paths[rule.outlet])
				for (let condition in rule.conditions)
					print(`\t\t${paths[rule.outlet]} meta iiftype ether ether saddr ${rule.mac} ${condition ? condition + ' ' : ''}counter drop\n`);
}
-%}
