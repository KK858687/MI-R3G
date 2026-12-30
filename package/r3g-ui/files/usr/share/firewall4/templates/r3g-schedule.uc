{%-
// SPDX-License-Identifier: GPL-2.0-only
// One clock and one group snapshot per fw4 render. nft 1.1.6 parses
// numeric meta time operands as unsigned long seconds (32 bits on MT7621).
let now = time(), max_epoch = 4294967295;
let uptime = getenv('ACTION') == 'start' ? require('fs').readfile('/proc/uptime', 64) : null;
let spans = null, groups = null, renderer = fw4;

// An unset wall clock must still leave a marker: schedule_tick() will
// refresh the initial windows once the router has acquired valid time.
if (type(now) != 'int' || now < 0 || now > max_epoch)
	now = 0;

// Called once at the end of an applying render, under the fw4 lock. The
// shell publishes the staged line only after nft and includes succeed.
fw4.r3g_schedule_stage = () => {
	if (!renderer.r3g_schedule_used)
		return;
	let fs = require('fs'), path = '/var/run/r3g-schedule.state.new';
	let boot = match(uptime, /^([0-9]{1,10})\.[0-9]+ /);
	let local = timegm(localtime(now));
	if (!boot || int(boot[1], 10) > max_epoch || local === null ||
	    local - now <= -86400 || local - now >= 86400)
		die('r3g-schedule: invalid render clock');
	let offset = local < now ? now - local : local - now;
	let zone = sprintf('%s%02d%02d', local < now ? '-' : '+', offset / 3600, (offset / 60) % 60);
	let line = `${now} ${boot[1]} ${zone}\n`;
	if (fs.writefile(path, line) !== length(line) || fs.readfile(path, 48) !== line)
		die('r3g-schedule: cannot stage render clock');
};

function condition(a, b) {
	renderer.r3g_schedule_used = true;
	return `meta time >= ${a} meta time < ${b}`;
}

function fields(value, names) {
	return type(value) == 'object' && length(keys(value)) == length(names) &&
	       !length(filter(names, k => !exists(value, k)));
}

function seconds(text, end) {
	if (end && text === '24:00')
		return 86400;
	if (type(text) != 'string' || length(text) != 5 ||
	    !match(text, /^([01][0-9]|2[0-3]):[0-5][0-9]$/))
		return null;
	return int(substr(text, 0, 2), 10) * 3600 + int(substr(text, 3), 10) * 60;
}

// As in cl_local_epoch(), round trip both DST choices. An absolute period
// needs a unique instant at each end, even when outside the weekly horizon.
function epoch(text) {
	if (type(text) != 'string' || length(text) != 16 ||
	    !match(text, /^[0-9]{4}-[0-9]{2}-[0-9]{2}T/) || seconds(substr(text, 11), false) === null)
		return null;
	let year = int(substr(text, 0, 4), 10), mon = int(substr(text, 5, 2), 10);
	let mday = int(substr(text, 8, 2), 10), hour = int(substr(text, 11, 2), 10);
	let min = int(substr(text, 14), 10), found = null;
	for (let isdst in [0, 1]) {
		let t = timelocal({ year, mon, mday, hour, min, isdst });
		if (t === null || t < 0 || t > max_epoch)
			continue;
		let tm = localtime(t);
		if (tm && tm.year == year && tm.mon == mon && tm.mday == mday &&
		    tm.hour == hour && tm.min == min && tm.sec == 0) {
			if (found !== null && found != t)
				return null;
			found = t;
		}
	}
	return found;
}

function weekly(value) {
	let start = seconds(value.start, false), end = seconds(value.end, true), mask = 0;
	if (start === null || end === null || start == end || type(value.days) != 'array' ||
	    !length(value.days) || length(value.days) > 7)
		return null;
	for (let day in value.days) {
		if (type(day) != 'string' || length(day) != 1 || !match(day, /^[0-6]$/) || (mask & (1 << +day)))
			return null;
		mask |= 1 << +day;
	}
	return { start, end, mask };
}

function name_ok(name) {
	if (type(name) != 'string' || !length(name) || length(name) > 48 ||
	    ord(name, 0) == 32 || ord(name, -1) == 32)
		return false;
	for (let i = 0; i < length(name); i++)
		if (ord(name, i) < 32 || ord(name, i) == 127)
			return false;
	return true;
}

// ucode's json() allows extensions such as comments and duplicate keys.
// Candidates contain only strings, arrays and objects. Check their syntax
// and encoding before applying the same schema used for persistent groups.
function decode_candidate(text) {
	let i = 0, end = length(text);
	function check(ok) {
		if (!ok)
			die('invalid JSON in time group file');
	}
	function ws() {
		while (i < end && ord(text, i) in [9, 10, 13, 32])
			i++;
	}
	function hex4() {
		let hex = substr(text, i, 4);
		check(match(hex, /^[0-9a-fA-F]{4}$/)?.[0] === hex);
		i += 4;
		return int(hex, 16);
	}
	function string_token() {
		let start = i++;
		while (i < end) {
			let c = ord(text, i++);
			if (c == 34)
				return substr(text, start, i - start);
			check(c >= 32);
			if (c == 92) {
				let esc = ord(text, i++);
				if (esc != 117) {
					check(esc in [34, 47, 92, 98, 102, 110, 114, 116]);
					continue;
				}
				let cp = hex4();
				check(cp != 0 && (cp < 0xdc00 || cp > 0xdfff));
				if (cp >= 0xd800 && cp <= 0xdbff) {
					check(substr(text, i, 2) === '\\u');
					i += 2;
					let low = hex4();
					check(low >= 0xdc00 && low <= 0xdfff);
				}
			} else if (c >= 128) {
				let extra = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : 1;
				check(c >= 0xc2 && c <= 0xf4 && i + extra <= end);
				let cp = c & (127 >> (extra + 1));
				for (let j = 0; j < extra; j++) {
					let next = ord(text, i++);
					check((next & 0xc0) == 0x80);
					cp = (cp << 6) | (next & 63);
				}
				check(cp >= [0, 0x80, 0x800, 0x10000][extra] && cp <= 0x10ffff &&
				      (cp < 0xd800 || cp > 0xdfff));
			}
		}
		die('unterminated JSON string in time group file');
	}
	function value(depth) {
		ws();
		check(i < end && depth <= 4);
		let open = ord(text, i);
		if (open == 34) { string_token(); return; }
		check(open == 123 || open == 91);
		let object = open == 123, close = object ? 125 : 93, seen = {};
		i++;
		ws();
		if (ord(text, i) == close) { i++; return; }
		while (i < end) {
			if (object) {
				check(ord(text, i) == 34);
				let key = json(string_token());
				check(!exists(seen, key));
				seen[key] = true;
				ws();
				check(ord(text, i++) == 58);
			}
			value(depth + 1);
			ws();
			let sep = ord(text, i++);
			if (sep == close) return;
			check(sep == 44);
			ws();
		}
		die('unterminated JSON container in time group file');
	}
	value(0);
	ws();
	check(i == end);
	return json(text);
}

function read_groups(candidate) {
	let result = {};
	try {
		let fs = require('fs');
		let path = candidate ? '/tmp/r3g-ui/time-groups.candidate' : '/etc/r3g-ui/time-groups.json';
		let stat = candidate ? fs.lstat(path) : null;
		if (candidate && (stat?.type != 'file' || stat.uid != 0 || stat.mode != 384 || stat.nlink != 1 ||
		                  stat.size <= 0 || stat.size > 4096))
			die('missing or invalid time group file');
		let text = fs.readfile(path, 4097);
		if (!text || length(text) > 4096 || (candidate && length(text) != stat.size))
			die('unreadable time group file');
		let doc = candidate ? decode_candidate(text) : json(text);
		if (!fields(doc, ['groups']) || type(doc.groups) != 'array' || length(doc.groups) > 8)
			die('invalid time group document');
		for (let item in doc.groups) {
			if (!fields(item, ['name', 'days', 'start', 'end']))
				die('invalid time group fields');
			let name = item.name, rule = weekly(item);
			if (!rule || !name_ok(name) || exists(result, name))
				die('invalid or duplicate time group');
			result[name] = rule;
		}
	}
	catch (e) {
		if (candidate)
			die(`r3g-schedule: time group candidate validation failed: ${e.message}`);
		return {};
	}
	return result;
}

// Load a candidate before any policy renderer can skip or catch a lookup.
if (getenv('R3G_TIME_GROUP_CANDIDATE') == '1')
	groups = read_groups(true);

function day_base(t, tm) {
	return t - tm.hour * 3600 - tm.min * 60 - tm.sec;
}

// On each span, wall seconds since midnight equal epoch - base. Probe at
// most an hour ahead, stopping at midnight or the exact offset change. This
// also handles non-hour jumps. A fold yields two spans over the same wall
// minutes; a gap has no matching span. The worker refreshes daily and on
// clock/zone changes. Include a day's history for small backward steps.
function calendar() {
	let result = [], t = max(0, now - 86400), limit = min(max_epoch, now + 8 * 86400);
	while (t < limit) {
		let tm = localtime(t), base = day_base(t, tm);
		let stop = min(t + 3600, base + 86400, limit);
		let lo = t, hi = stop - 1;
		if (day_base(hi, localtime(hi)) != base) {
			while (hi - lo > 1) {
				let mid = lo + ((hi - lo) >> 1);
				if (day_base(mid, localtime(mid)) == base)
					lo = mid;
				else
					hi = mid;
			}
			stop = hi;
		}
		if (length(result) && result[-1].base == base)
			result[-1].stop = stop;
		else
			push(result, { base, first: t, stop, day: tm.wday % 7 });
		t = stop;
	}
	return result;
}

function windows(rule) {
	if (!rule)
		return [];
	if (rule.mask == 127 && rule.start == 0 && rule.end == 86400)
		return [''];
	if (spans === null)
		spans = calendar();
	let ranges = [];
	function add(span, start, end) {
		let a = max(span.first, span.base + start), b = min(span.stop, span.base + end);
		if (a >= b)
			return;
		if (length(ranges) && ranges[-1].b == a)
			ranges[-1].b = b;
		else
			push(ranges, { a, b });
	}
	for (let span in spans) {
		let overnight = rule.start > rule.end;
		if (overnight && (rule.mask & (1 << ((span.day + 6) % 7))))
			add(span, 0, rule.end);
		if (rule.mask & (1 << span.day))
			add(span, rule.start, overnight ? 86400 : rule.end);
	}
	return map(ranges, r => condition(r.a, r.b));
}

fw4.r3g_schedule = (schedule) => {
	if (type(schedule) != 'object')
		return [];
	if (schedule.mode === 'group' && fields(schedule, ['mode', 'name'])) {
		if (schedule.name === '')
			return [''];
		if (!name_ok(schedule.name))
			return [];
		if (groups === null)
			groups = read_groups(false);
		return windows(groups[schedule.name]);
	}
	if (schedule.mode === 'weekly' && fields(schedule, ['mode', 'days', 'start', 'end']))
		return windows(weekly(schedule));
	if (schedule.mode === 'period' && fields(schedule, ['mode', 'start', 'end'])) {
		let a = epoch(schedule.start), b = epoch(schedule.end);
		if (a !== null && b !== null && a < b)
			return [condition(a, b)];
	}
	return [];
};
-%}
