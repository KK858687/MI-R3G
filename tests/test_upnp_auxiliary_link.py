"""Static-only auxiliary-link contracts for Xiaomi R3G v1's 925 patch.

These tests parse the actual patch, replay its Makefile hunks at exact offsets,
and mutate patch strings. They never compile, run make/C programs, access the
network, or execute the daemon/CGI. Passing is NOT real-library/target linking.
The original four upstream C exercises must have no source hunks at all.

The immutable production-section fingerprints and Makefile preimages come from
the independently reviewed 010 -> pinned 852-byte 020 -> 900 -> frozen 925 stack
(925 SHA256 5eee7d6fd866b61e45722a764642b7c60126f17a618d7880bd4282c2e67e182d).
No validation-directory or private-tool dependency is needed by this test.
"""

from collections import Counter
from dataclasses import dataclass
import difflib
import hashlib
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
PATCH_PATH = ROOT / 'patches/miniupnpd/925-r3g-mapping-wan.patch'
WAN_ENV = 'r3g_wan_test_env.o'
NFT_ENV = 'r3g_nft_test_env.o'
ENV_OBJECTS = {WAN_ENV, NFT_ENV}
OPTIONAL_TEST = 'testr3g_wan_test_env'
OPTIONAL_FILES = {
    # Independently read at the author's normal handback. Preserve ALL 51
    # assert() calls and the mode API, not a reduced replacement exercise.
    'r3g_wan_test_env.h': '63365812e1b513f22e9e663df7eb3639cee0f4fd2cbc64d25b2e9e8cccecb003',
    'testr3g_wan_test_env.c': 'c2f98ef50178ccd5f11b632c72a382742e572b91dff24cacb593959bfd15e7e8',
}
FIXTURES = {'testupnpdescgen.c', 'testminissdp.c', 'testportinuse.c', 'teststun.c'}
TARGETS = {
    'testupnpdescgen': ('testupnpdescgen.o upnpdescgen.o ' + WAN_ENV).split(),
    'testminissdp': ('testminissdp.o minissdp.o upnputils.o upnpglobalvars.o '
                    'asyncsendto.o getroute.o ' + WAN_ENV).split(),
    'testportinuse': ('testportinuse.o portinuse.o getifaddr.o upnputils.o getroute.o '
                      'nftnlrdr.o nftnlrdr_misc.o upnpredirect.o r3g_acl.o r3g_wan28.o '
                      'upnppermissions.o upnpevents.o upnpdescgen.o getconnstatus.o ' + NFT_ENV).split(),
    'teststun': ('teststun.o upnpstun.o upnputils.o getroute.o nftnlrdr.o nftnlrdr_misc.o '
                 'upnpredirect.o r3g_acl.o r3g_wan28.o upnppermissions.o upnpevents.o '
                 'upnpdescgen.o getconnstatus.o portinuse.o getifaddr.o ' + NFT_ENV).split(),
}
EXECUTABLES = ('miniupnpd miniupnpdctl testupnpdescgen testgetifstats '
               'testupnppermissions testgetifaddr testgetroute testasyncsendto '
               'testportinuse testssdppktgen testminissdp testifacewatcher teststun').split()
PRODUCTION_SECTIONS = {
    'minissdp.c': 'b8d4e3d03af0a5589022ae4dd7f4b8379aeeeda02577907b275090fb889fbbc8',
    'miniupnpd.c': 'a662ac42043da644a47b06cc9438649521ec31d09ae207b0018669c69a59ea56',
    'netfilter_nft/nftnlrdr.c': 'eae0ce59c92951ca916ffaca5c6bf99a5f101e5ccaff76ff6b20904fb6702229',
    'netfilter_nft/nftnlrdr_misc.c': 'a96e7311bc9bee2dcf82acc6c019eb24cb036e1e389f3da0a00442a97bb391aa',
    'netfilter_nft/nftnlrdr_misc.h': '76d68392ec581c09ae37d955b80d0852f2eef828a06a47ca961b9e1415f1f086',
    'netfilter_nft/r3g_mwan.inc': '40613af22abcb4d2386a991933beb847ae74936c0599dc28a1871c00d0980ad5',
    'r3g_control.c': 'c12c97a17934ef45e1fd7c8a6aac43ea6d00f9c7cbfdda652631857f70e133c0',
    'r3g_mapping.h': '4fac24cf3e6e1e39ba28a25457039affc2eb8f1d0d4a4632e016e881db8d535f',
    'r3g_wan28.c': '7f742781ce24177c82a432a11ca1a3f5107e93ad258141beaa66e833eb2927b8',
    'r3g_wan28.h': '8a7ecd5dba4af33ac8bb7abfcb628002991c6e4d29858b7cc5dadbbe1550db6f',
    'upnpdescgen.c': '6577a57bc685f02cab003a05453b319cbb1ee45bb0415efa14a675cf309891c9',
    'upnpevents.c': 'cbc819e3b3300994cdea94316dadc3c7bcfc52e78560d5660593f2cf55f0aa35',
    'upnpevents.h': '7802607acd9f59b526537a4fe1b701a276091f82df3b89fd698eb903d0329147',
    'upnphttp.c': '9eea13f61f4d3a250353a016765938fe77d10de1a976b66c4260a41af340c984',
    'upnphttp.h': '22a6a602439821f3995455c7fddb71a8d7ec7c9025caf0ad3e3c7ce67d13d5e6',
    'upnpredirect.c': 'de5cbc65c6c3e7d3f29de00464d9aa6dba1dd62be17224db72d7e0e0f60e3f46',
    'upnpsoap.c': 'cb202a8523fa1b2d64c32279c999a6a2c17615c3ffbb0ecfb55d6dd65c7c0eff',
}

# Verbatim small upstream Makefile preimages, after the already-reviewed 900.
BASE_COMMON = """# common targets for linux Makefile's

miniupnpd:\t$(BASEOBJS) $(LNXOBJS) $(NETFILTEROBJS)

testupnpdescgen:\ttestupnpdescgen.o upnpdescgen.o

testgetifstats:\ttestgetifstats.o getifstats.o

testupnppermissions:\ttestupnppermissions.o upnppermissions.o

testgetifaddr:\ttestgetifaddr.o getifaddr.o getconnstatus.o

testgetroute:\ttestgetroute.o getroute.o upnputils.o

testssdppktgen:\ttestssdppktgen.o

testasyncsendto:\ttestasyncsendto.o asyncsendto.o upnputils.o \\
\tgetroute.o

testminissdp:\ttestminissdp.o minissdp.o upnputils.o upnpglobalvars.o \\
\tasyncsendto.o getroute.o

testifacewatcher:\ttestifacewatcher.o ifacewatcher.o

miniupnpdctl:\tminiupnpdctl.o

dox:\t$(SRCDIR)/miniupnpd.doxyconf
\t(cat $< ; echo "INPUT=$(SRCDIR)" ) | $(DOXYGEN) -

# useful for debug :  make print-CPPFLAGS
print-%:
\t@echo "$* = $($*)"


"""
BASE_NFT = r'''# $Id: Makefile.linux_nft,v 1.19 2025/03/30 22:36:05 nanard Exp $
# MiniUPnP project
# (c) 2018-2025 Thomas Bernard
# (c) 2015 Tomofumi Hayashi
# http://miniupnp.free.fr/ or https://miniupnp.tuxfamily.org/
# Author : Tomofumi Hayashi
# for use with GNU Make
#
# options can be passed to configure through CONFIG_OPTIONS :
# $ CONFIG_OPTIONS="--ipv6 --igd2" make
#
# To install use :
# $ DESTDIR=/dummyinstalldir make install
# or :
# $ INSTALLPREFIX=/usr/local make install
# or :
# $ make install
# (default INSTALLPREFIX is /usr)
#
#
CONFIG_OPTIONS ?= $(shell cat .configure.cache)
ifeq ($(filter --firewall=nftables,$(CONFIG_OPTIONS)),)
CONFIG_OPTIONS += --firewall=nftables
endif

# Make sucks, prove me wrong
, := ,
ifeq ($(filter -D_FORTIFY_SOURCE=% -Wp$(,)-D_FORTIFY_SOURCE=%,$(CPPFLAGS) $(CFLAGS)),)
CPPFLAGS += -D_FORTIFY_SOURCE=2
endif
CPPFLAGS += -D_GNU_SOURCE

#CFLAGS = -O -g #-DDEBUG
CFLAGS ?= -Os
CFLAGS += -fno-strict-aliasing
CFLAGS += -fno-common
CFLAGS += -fstack-protector -fPIE
CFLAGS += -Wall
CFLAGS += -Wextra -Wstrict-prototypes -Wdeclaration-after-statement
#CFLAGS += -Wno-missing-field-initializers
LDFLAGS += -Wl,-z,now -Wl,-z,relro -pie
CC ?= gcc
RM = rm -f
INSTALL = install
STRIP ?= strip
CP = cp
DOXYGEN ?= doxygen

DEPDIR := .depend
DEPFLAGS = -MMD -MP -MF $(@:%.o=$(DEPDIR)/%.d) -MT $@
# -M : with system headers, -MM : without

INSTALLPREFIX ?= $(PREFIX)/usr
ETCDIR ?= $(PREFIX)/etc
SBINDIR ?= $(INSTALLPREFIX)/sbin
MANDIR ?= $(INSTALLPREFIX)/share/man
LIBDIR ?= $(INSTALLPREFIX)/lib

CONFIGDIR = $(ETCDIR)/miniupnpd
INITDIR = $(ETCDIR)/init.d
SYSTEMDUNITDIR = $(LIBDIR)/systemd/system

include config.mk
include $(SRCDIR)/gitrev.mk
include $(SRCDIR)/objects.mk

# sources in the netfilter_nft/ directory
NETFILTEROBJS = nftnlrdr.o nftpinhole.o nfct_get.o nftnlrdr_misc.o r3g_control.o r3g_acl.o

ALLOBJS = $(BASEOBJS) $(LNXOBJS) $(NETFILTEROBJS) $(OTHEROBJS)

NFT_SCRIPTS = $(addprefix $(SRCDIR)/netfilter_nft/scripts/, \
	nft_init.sh nft_removeall.sh nft_flush.sh nft_delete_chain.sh)

#LDLIBS += -lnfnetlink

EXECUTABLES = miniupnpd miniupnpdctl

ifeq ($(TESTS), 1)
EXECUTABLES += testupnpdescgen testgetifstats \
               testupnppermissions testgetifaddr \
               testgetroute testasyncsendto testportinuse \
               testssdppktgen testminissdp testifacewatcher \
               teststun
endif

.PHONY:	all clean install dox

all:	$(EXECUTABLES)

clean:
	$(RM) $(ALLOBJS)
	$(RM) -r $(DEPDIR)
	$(RM) $(EXECUTABLES)
	$(RM) validateupnppermissions validategetifaddr validatessdppktgen
	$(RM) validateversion
	$(RM) -r dox/

install:	miniupnpd $(SRCDIR)/miniupnpd.8 $(SRCDIR)/miniupnpd.conf \
		$(NFT_SCRIPTS) \
		$(SRCDIR)/linux/miniupnpd.init.d.script \
		$(SRCDIR)/linux/miniupnpd.iptables.service
	$(STRIP) miniupnpd
	$(INSTALL) -D -m 0755 miniupnpd -t $(DESTDIR)$(SBINDIR)
	$(INSTALL) -D -m 0755 $(NFT_SCRIPTS) -t $(DESTDIR)$(CONFIGDIR)
	$(INSTALL) -D -m 0644 -b $(SRCDIR)/miniupnpd.conf -t $(DESTDIR)$(CONFIGDIR)
	sed -i -e "s/^uuid=[-0-9a-f]*/uuid=$(shell $(UUIDBIN))/" $(DESTDIR)$(CONFIGDIR)/miniupnpd.conf
ifneq ($(USE_SYSTEMD),)
	$(INSTALL) -D -m 0644 $(SRCDIR)/linux/miniupnpd.nft.service $(DESTDIR)$(SYSTEMDUNITDIR)/miniupnpd.service
	sed -r \
		-e "s|%BINDIR%|$(SBINDIR)|" \
		-e "s|%CONFIGDIR%|$(CONFIGDIR)|" \
		-i $(DESTDIR)/$(SYSTEMDUNITDIR)/miniupnpd.service
	sed -r \
		-e "s|(#lease_file)=.*|\1=/var/lib/miniupnpd/upnp.leases|" \
		-i $(DESTDIR)/$(CONFIGDIR)/miniupnpd.conf
else
	$(INSTALL) -D -m 0755 $(SRCDIR)/linux/miniupnpd.init.d.script $(DESTDIR)$(INITDIR)/miniupnpd
endif
	$(INSTALL) -D -m 0644 $(SRCDIR)/miniupnpd.8 -t $(DESTDIR)$(MANDIR)/man8
	gzip -f $(DESTDIR)$(MANDIR)/man8/miniupnpd.8

include $(SRCDIR)/check.mk

include $(SRCDIR)/common.mk

testportinuse:	testportinuse.o portinuse.o getifaddr.o \
	upnputils.o getroute.o \
	nftnlrdr.o nftnlrdr_misc.o

teststun: teststun.o upnpstun.o \
	upnputils.o getroute.o \
	nftnlrdr.o nftnlrdr_misc.o

config.mk config.h:	$(SRCDIR)/configure $(SRCDIR)/VERSION
	$(SHELL) $< $(CONFIG_OPTIONS)

%.o:	$(SRCDIR)/%.c $(DEPDIR)/%.d | $(DEPDIR)
	$(CC) -c $(DEPFLAGS) $(CFLAGS) $(CPPFLAGS) $< -o $@

%.o:	$(SRCDIR)/linux/%.c $(DEPDIR)/%.d | $(DEPDIR)
	$(CC) -c $(DEPFLAGS) $(CFLAGS) $(CPPFLAGS) $< -o $@

%.o:	$(SRCDIR)/netfilter_nft/%.c $(DEPDIR)/%.d | $(DEPDIR)
	$(CC) -c $(DEPFLAGS) $(CFLAGS) $(CPPFLAGS) $< -o $@


DEPFILES := $(ALLOBJS:%.o=$(DEPDIR)/%.d)
$(DEPDIR): ; @mkdir -p $@
$(DEPFILES):

-include $(wildcard $(DEPFILES))
'''
BASES = {'common.mk': BASE_COMMON, 'Makefile.linux_nft': BASE_NFT}


def require(condition, message):
    # Deliberately not a Python assert: -O must not erase these contracts.
    if not condition:
        raise AssertionError(message)


@dataclass
class Hunk:
    old: int
    old_count: int
    new: int
    new_count: int
    body: list


@dataclass
class Section:
    path: str
    old_path: str
    hunks: list
    raw: str


def parse_patch(text):
    """Strict unified diff, no fuzz, ignored trailing text, or duplicate paths."""
    require(text.endswith('\n') and '\r' not in text, 'patch must be LF-terminated')
    lines = text.splitlines(keepends=True)
    sections = {}
    i = 0
    while i < len(lines):
        # git's presentation metadata is permitted, not interpreted as source.
        if lines[i].startswith('diff --git '):
            require(re.fullmatch(r'diff --git a/[^\s]+ b/[^\s]+\n', lines[i]), 'diff metadata')
            i += 1
            while i < len(lines) and re.fullmatch(
                    r'(?:index [0-9a-f]+\.\.[0-9a-f]+(?: [0-7]{6})?|new file mode [0-7]{6})\n', lines[i]):
                i += 1
        start = i
        require(i + 2 < len(lines) and lines[i].startswith('--- '), 'missing old file header')
        old_path = lines[i][4:].rstrip('\n')
        require(lines[i + 1].startswith('+++ b/'), 'missing new file header')
        path = lines[i + 1][6:].rstrip('\n')
        require(re.fullmatch(r'[A-Za-z0-9_./-]+', path) and '..' not in path.split('/'), 'unsafe path')
        require(path not in sections and old_path in ('a/' + path, '/dev/null'), 'duplicate/renamed file')
        i += 2
        hunks = []
        while i < len(lines) and lines[i].startswith('@@ '):
            match = re.fullmatch(r'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@[^\n]*\n', lines[i])
            require(match is not None, 'invalid hunk header')
            old, oc, new, nc = match.groups()
            hunk = Hunk(int(old), int(oc or 1), int(new), int(nc or 1), [])
            i += 1
            used_old = used_new = 0
            while used_old < hunk.old_count or used_new < hunk.new_count:
                require(i < len(lines) and lines[i][0] in ' +-'
                        and not lines[i].startswith(('--- ', '+++ ')), 'truncated hunk')
                line = lines[i]
                hunk.body.append(line)
                used_old += line[0] in ' -'
                used_new += line[0] in ' +'
                require(used_old <= hunk.old_count and used_new <= hunk.new_count, 'hunk count overrun')
                i += 1
            require(hunk.body, 'empty hunk')
            hunks.append(hunk)
        require(hunks, 'file has no hunks')
        if old_path == '/dev/null':
            require(len(hunks) == 1 and hunks[0].old == 0 and hunks[0].old_count == 0
                    and hunks[0].new == 1 and all(line.startswith('+') for line in hunks[0].body),
                    'new file must be one complete insertion at line 1')
        sections[path] = Section(path, old_path, hunks, ''.join(lines[start:i]))
    require(sections, 'empty patch')
    return sections


def replay(section, before):
    source = before.splitlines(keepends=True)
    result = []
    cursor = 0
    for h in section.hunks:
        index = h.old - 1 if h.old_count else h.old
        require(cursor <= index <= len(source), 'out-of-order/out-of-range hunk')
        result.extend(source[cursor:index])
        require(h.new == len(result) + (1 if h.new_count else 0), 'incorrect new hunk position')
        old = [line[1:] for line in h.body if line[0] in ' -']
        require(source[index:index + h.old_count] == old, 'full context/removal mismatch')
        result.extend(line[1:] for line in h.body if line[0] in ' +')
        cursor = index + h.old_count
    result.extend(source[cursor:])
    return ''.join(result)


def make_records(source):
    """Logical lines; recipe text/order is retained, never executed."""
    result = []
    pending = ''
    for line in source.splitlines():
        if not pending and (not line.strip() or line.lstrip().startswith('#')):
            continue
        pending += line[:-1] + ' ' if line.endswith('\\') else line
        if not line.endswith('\\'):
            result.append(('\t' if pending.startswith('\t') else '') + ' '.join(pending.split()))
            pending = ''
    require(not pending, 'unterminated make continuation')
    return result


ASSIGN = re.compile(r'([A-Za-z_][A-Za-z_0-9]*)\s*(:=|\+=|\?=|=)\s*(.*)\Z')
REF = re.compile(r'\$\(([A-Za-z_][A-Za-z_0-9]*)\)')
BASE_OBJECTS = ('miniupnpd.o upnphttp.o upnpdescgen.o upnpsoap.o upnpreplyparse.o minixml.o '
                'portinuse.o upnpredirect.o getifaddr.o daemonize.o options.o upnppermissions.o '
                'minissdp.o natpmp.o pcpserver.o upnpglobalvars.o upnpevents.o upnputils.o '
                'getconnstatus.o upnpstun.o upnppinhole.o pcplearndscp.o asyncsendto.o')
LNX_OBJECTS = 'getifstats.o ifacewatcher.o getroute.o'
OTHER_OBJECTS = ('miniupnpdctl.o testupnpdescgen.o testgetifstats.o testupnppermissions.o '
                 'testgetifaddr.o testgetroute.o testssdppktgen.o testasyncsendto.o '
                 'testportinuse.o testminissdp.o testifacewatcher.o teststun.o')


def make_contract(sources, optional=False):
    variables = {'BASEOBJS': BASE_OBJECTS, 'LNXOBJS': LNX_OBJECTS, 'OTHEROBJS': OTHER_OBJECTS}
    prerequisites = {}
    originals = make_records(BASE_COMMON) + make_records(BASE_NFT)
    original_vars = {m[1] for line in originals if (m := ASSIGN.fullmatch(line))}
    remaining = []
    optional_rule = []
    optional_clean = 0
    other_extensions = []
    for name in ('common.mk', 'Makefile.linux_nft'):
        for record in make_records(sources[name]):
            assignment = ASSIGN.fullmatch(record)
            if assignment:
                key, op, value = assignment.groups()
                if key not in original_vars:
                    require(re.fullmatch(r'(?:[A-Za-z_][A-Za-z_0-9]*\.o|\$\([A-Za-z_][A-Za-z_0-9]*\)|\s)+', value),
                            'new variables may only list objects/references')
                if key in ('BASEOBJS', 'LNXOBJS'):
                    require(False, 'production object inventory override')
                if key == 'OTHEROBJS':
                    require(op == '+=', 'may extend but not replace OTHEROBJS')
                    other_extensions.extend(value.split())
                if op == '+=':
                    variables[key] = variables.get(key, '') + ' ' + value
                else:
                    require(key not in variables, 'duplicate/conditional variable override')
                    variables[key] = value
                if key in ('ALLOBJS', 'OTHEROBJS') or key not in original_vars:
                    continue
            if optional and record == '\t$(RM) ' + OPTIONAL_TEST:
                optional_clean += 1
                continue
            if not record.startswith('\t') and ':' in record and not assignment:
                target, rhs = record.split(':', 1)
                if target in TARGETS:
                    require(target not in prerequisites and '|' not in rhs and ';' not in rhs,
                            'duplicate target/order-only/recipe substitution')
                    prerequisites[target] = rhs.strip()
                    continue
                if target in ENV_OBJECTS:
                    require(re.fullmatch(r'[A-Za-z0-9_.$()/ -]+', rhs), 'unsafe environment dependency')
                    require('.c' in rhs and 'config.h' in rhs, 'missing explicit source/config dependency')
                    continue
                if optional and target == OPTIONAL_TEST:
                    optional_rule.append(rhs.split())
                    continue
            remaining.append(record)
    expected = [line for line in originals if not (
        (m := ASSIGN.fullmatch(line)) and m[1] == 'ALLOBJS') and not any(
            line.startswith(target + ':') for target in TARGETS)]
    expected = [line + ' r3g_wan28.o' if line.startswith('NETFILTEROBJS = ') else line for line in expected]
    require(remaining == expected, 'changed original flags/features/recipes/all13/daemon rules')
    if other_extensions:
        expected_extension = ENV_OBJECTS | ({OPTIONAL_TEST + '.o'} if optional else set())
        require(Counter(other_extensions) == Counter(expected_extension), 'foreign/duplicate OTHEROBJS extension')
    require((optional_rule == [[OPTIONAL_TEST + '.o', WAN_ENV]] and optional_clean == 1) if optional else
            (not optional_rule and not optional_clean), 'optional input self-check must stay separate with exact clean bookkeeping')

    def expand(value, seen=()):
        def replace(match):
            key = match[1]
            require(key in variables and key not in seen, 'undefined/cyclic make object variable')
            return expand(variables[key], seen + (key,))
        result = REF.sub(replace, value)
        require('$' not in result and re.fullmatch(r'[A-Za-z0-9_.\s]+', result), 'make function/dynamic object list')
        return result

    require(set(prerequisites) == set(TARGETS), 'missing auxiliary target')
    actual = {}
    for target, expected_objects in TARGETS.items():
        objects = expand(prerequisites[target]).split()
        require(len(objects) == len(set(objects)), target + ': duplicate object')
        require(Counter(objects) == Counter(expected_objects), target + ': missing/foreign closure object')
        actual[target] = objects
    daemon = expand('$(BASEOBJS) $(LNXOBJS) $(NETFILTEROBJS)').split()
    require(not (set(daemon) & ENV_OBJECTS) and all(not x.startswith('test') for x in daemon), 'test provider in daemon')
    all_objects = expand(variables.get('ALLOBJS', '')).split()
    require(ENV_OBJECTS <= set(all_objects), 'missing dependency/clean inventory')
    require(all_objects.count(WAN_ENV) == all_objects.count(NFT_ENV) == 1, 'duplicate environment inventory')
    if optional:
        require(all_objects.count(OPTIONAL_TEST + '.o') == 1, 'optional test missing/duplicated in dependency inventory')
    require(expand(variables.get('EXECUTABLES', '')).split() == EXECUTABLES, 'all13 executable inventory')
    return actual


def c_without_comments(source):
    # Keep literal contents intact: they must not turn into executable tokens.
    token = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*[\s\S]*?\*/|//[^\n]*'
    return re.sub(token, lambda m: m[0] if m[0][0] in '\"\'' else ' ' + '\n' * m[0].count('\n'), source)


def c_contract(source, kind, optional=False):
    code = c_without_comments(source)
    require(not re.search(r'\b(?:__attribute__|__asm__|asm|weak|alias)\b|#\s*(?:define|undef|pragma|error)\b', code),
            'weak/alias/macro/pragma provider substitution')
    directives = re.findall(r'(?m)^\s*#\s*([^\n]+)', code)
    allowed_headers = {'config.h', 'upnpglobalvars.h', 'upnpdescstrings.h', 'r3g_wan28.h',
                       'r3g_wan_test_env.h', 'stddef.h', 'stdio.h', 'string.h', 'netinet/in.h', 'arpa/inet.h'}
    guards = []
    for directive in directives:
        inc = re.fullmatch(r'include\s*[<"]([^>"]+)[>"]\s*', directive)
        require((inc is not None and inc[1] in allowed_headers) or re.fullmatch(
            r'(?:ifdef\s+(?:ENABLE_MANUFACTURER_INFO_CONFIGURATION|ENABLE_LEASEFILE)|endif(?:\s*)?)', directive),
                'unsupported environment preprocessor branch/include')
        if directive.startswith('ifdef'):
            guards.append(directive)
        elif directive.strip() == 'endif':
            require(guards, 'unbalanced environment feature guard')
            guards.pop()
    require(not guards, 'unterminated environment feature guard')
    code = re.sub(r'(?m)^\s*#[^\n]*', '', code)
    if kind == 'nft':
        require('{' not in code and '(' not in code, 'nft environment must contain data only, not callbacks')
        declarations = [x.strip() for x in code.split(';') if x.strip()]
        names = []
        for declaration in declarations:
            match = re.fullmatch(r'(const\s+char\s*\*|struct\s+upnpperm\s*\*|unsigned\s+int|int|char)\s*'
                                 r'([A-Za-z_]\w*)\s*(\[[A-Za-z_0-9]*\])?\s*=\s*'
                                 r'(NULL|0|\d+|"[^"\n]+"|OS_NAME\s+"[^"\n]+"|ROOTDEV_[A-Z]+)', declaration)
            require(match is not None, 'non-explicit nft environment data declaration')
            typ, name, array, value = match.groups()
            names.append(name)
            typ = re.sub(r'\s+', '', typ)
            expected_type = ('constchar*' if name in ('ext_if_name', 'lease_file') else
                             'structupnpperm*' if name == 'upnppermlist' else
                             'int' if name == 'disable_port_forwarding' else
                             'unsignedint' if name in ('num_upnpperm', 'nextruletoclean_timestamp', 'upnp_configid')
                             else 'char')
            require(typ == expected_type, 'fixture data type differs from upstream declaration')
            if typ == 'char':
                require(array is not None and value not in ('NULL', '0') and not value.isdigit(),
                        'nonempty metadata array required')
            elif name in ('lease_file', 'upnppermlist'):
                require(value in ('NULL', '0'), 'fixture must not initialize persistent/backend state')
        expected = {'ext_if_name', 'lease_file', 'disable_port_forwarding', 'upnppermlist', 'num_upnpperm',
                    'nextruletoclean_timestamp', 'uuidvalue_igd', 'uuidvalue_wan', 'uuidvalue_wcd',
                    'serialnumber', 'modelnumber', 'presentationurl', 'upnp_configid', 'friendly_name',
                    'manufacturer_name', 'manufacturer_url', 'model_name', 'model_description', 'model_url'}
        require(set(names) == expected and len(names) == len(expected), 'missing/duplicate/foreign nft data owner')
        uuids = re.findall(r'\buuidvalue_(?:igd|wan|wcd)\s*\[[^\]]*\]\s*=\s*"([^"]+)"', code)
        require(len(uuids) == len(set(uuids)) == 3 and all(
            re.fullmatch(r'uuid:[0-9a-fA-F-]{36}', value) for value in uuids), 'three distinct nft fixture UUIDs required')
        guard = re.search(r'#\s*ifdef\s+ENABLE_MANUFACTURER_INFO_CONFIGURATION\s*\n([\s\S]*?)#\s*endif',
                          c_without_comments(source))
        require(guard is not None and all(re.search(r'\b' + n + r'\b', guard[1]) for n in (
            'friendly_name', 'manufacturer_name', 'manufacturer_url', 'model_name', 'model_description', 'model_url')),
                'manufacturer metadata must retain upstream feature guard')
        return

    require(not re.search(r'\b(?:while|for|goto|system|popen|fopen|open|socket|sendto|recvfrom|exit|abort)\s*\(', code),
            'WAN fixture must be bounded and must not perform production I/O')
    functions = {}
    # Function definitions only, not calls, declarations, or text in comments.
    pattern = re.compile(r'(?m)^[\t ]*(?:[A-Za-z_]\w*[\t \n*]+)+'
                         r'([A-Za-z_]\w*)\s*'
                         r'\(([^;{}]*)\)\s*\{')
    literals = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
    masked = literals.sub(lambda m: ' ' * len(m[0]), code)
    for match in pattern.finditer(masked):
        depth = 1
        end = match.end()
        while end < len(masked) and depth:
            depth += (masked[end] == '{') - (masked[end] == '}')
            end += 1
        require(depth == 0 and match[1] not in functions, 'malformed/duplicate WAN fixture function')
        functions[match[1]] = code[match.end():end - 1]
    expected = {'r3g_wan28_get', 'r3g_wan28_ifname', 'r3g_wan28_current',
                'r3g_wan28_count', 'r3g_wan28_external', 'r3g_wan28_ssdp_skip'}
    if optional:
        expected.add('r3g_wan_test_env_set')
    require(set(functions) == expected, 'WAN fixture may provide only isolated WAN API, not backend callbacks')
    for name, body in functions.items():
        require(not re.fullmatch(r'\s*(?:\(void\)\s*\w+\s*;\s*)*return\s+(?:0|1|42|NULL)\s*;\s*', body),
                name + ': unconditional success/missing-environment stub')
    for name in ('get', 'ifname', 'count', 'external'):
        body = functions['r3g_wan28_' + name]
        require(re.search(r'\bline\b', body) and re.search(r'\b(?:if|switch)\b|\?', body),
                name + ': missing line/refusal dispatch')
    require(re.search(r'\bNULL\b|return\s+-1', functions['r3g_wan28_get']), 'unknown WAN line must be refused')
    # The original count callback exists ONLY in testupnpdescgen.c, not in
    # SSDP's objects. A shared environment must keep its 42 INPUT without
    # introducing that unresolved callback into testminissdp.
    require(re.search(r'\b42\b', functions['r3g_wan28_count']), 'WAN1 must retain original 42 fixture input')
    require(not re.search(r'\b(?:upnp_get_portmapping_number_of_entries|getifaddr|r3g_mapping_\w+|'
                          r'r3g_redirect_on|r3g_delete_mapping|r3g_mwan_\w+|nftnl_\w+|'
                          r'check_upnp_rule_against_permissions|upnp_event_var_change_notify)\s*\(', code),
            'shared WAN environment must not add unresolved fixture/backend dependencies')
    external = functions['r3g_wan28_external']
    bounded_copy = bool(re.search(r'\b(?:snprintf|inet_ntop)\s*\(', external))
    if re.search(r'\bmemcpy\s*\(', external):
        compact = re.sub(r'\s+', '', external)
        addresses = re.findall(r'"([0-9.]+)"', external)
        bounded_copy = ('size<INET_ADDRSTRLEN' in compact and
                        'memcpy(text,address,strlen(address)+1);' in compact and
                        set(addresses) == {'1.2.3.4', '5.6.7.8'} and
                        compact.index('size<INET_ADDRSTRLEN') < compact.index('memcpy('))
    require(bounded_copy and re.search(r'\bsize\b', external)
            and re.search(r'return\s+-1', external), 'bounded external address output/refusal required')
    if optional:
        mode_setter = functions['r3g_wan_test_env_set']
        require(all(mode in mode_setter for mode in ('R3G_WAN_TEST_ON', 'R3G_WAN_TEST_OFF',
                    'R3G_WAN_TEST_STALE', 'R3G_WAN_TEST_NEGATIVE_COUNT')) and
                'return -1;' in mode_setter and mode_setter.index('return -1;') < mode_setter.index('test_mode = mode;'),
                'unknown fixture modes must fail before mode update')
        require('R3G_WAN_TEST_OFF' in functions['r3g_wan28_get'] and
                'R3G_WAN_TEST_STALE' in functions['r3g_wan28_current'] and
                'R3G_WAN_TEST_NEGATIVE_COUNT' in functions['r3g_wan28_count'], 'off/stale/negative-count inputs lost')
    uuids = re.findall(r'\b(r3g_wan28_uuid_(?:wan|wcd))\s*\[[^\]]*\]\s*=\s*"([^"]+)"', code)
    require(len(uuids) == 2 and len({x[0] for x in uuids}) == 2 and len({x[1] for x in uuids}) == 2
            and all(re.fullmatch(r'uuid:[0-9a-fA-F-]{36}', value) for _, value in uuids), 'distinct explicit WAN2 UUID data required')
    require(not re.search(r'(?m)^[^;{}()\n]*\b(?:lan_addrs|runtime_flags|startup_time|uuidvalue_\w+|'
                          r'ext_if_name|use_ext_ip_addr|serialnumber|modelnumber|presentationurl|upnp_configid)'
                          r'\s*(?:\[[^\]]*\])?\s*=', code), 'WAN fixture duplicates old environment')


def validate_patch(text):
    sections = parse_patch(text)
    require(not (set(sections) & FIXTURES), 'old four fixture sources/exercises must remain byte-identical')
    optional = bool(set(sections) & set(OPTIONAL_FILES))
    allowed = set(PRODUCTION_SECTIONS) | set(BASES) | {'r3g_wan_test_env.c', 'r3g_nft_test_env.c'}
    if optional:
        allowed |= set(OPTIONAL_FILES)
    require(set(sections) == allowed, 'missing repair section or out-of-scope source/configure/header edit')
    for name, digest in PRODUCTION_SECTIONS.items():
        require(hashlib.sha256(sections[name].raw.encode()).hexdigest() == digest,
                name + ': frozen production WAN/routing bytes changed')
    sources = {name: replay(sections[name], base) for name, base in BASES.items()}
    targets = make_contract(sources, optional)
    if optional:
        for name, digest in OPTIONAL_FILES.items():
            require(sections[name].old_path == '/dev/null', 'optional fixture must be new, not an old exercise rewrite')
            code = replay(sections[name], '')
            require(hashlib.sha256(code.encode()).hexdigest() == digest,
                    name + ': preserve reviewed mode API/all51 original new self-check assertions')
            if name.endswith('.c'):
                require(len(re.findall(r'\bassert\s*\(', c_without_comments(code))) == 51,
                        'optional fixture assertions removed or disabled')
    for kind in ('wan', 'nft'):
        section = sections['r3g_' + kind + '_test_env.c']
        require(section.old_path == '/dev/null', 'environment must be a new test-only source')
        c_contract(replay(section, ''), kind, optional)
    return targets


def replace_file(text, name, after):
    """Re-diff a single in-memory file, retaining valid counts/context."""
    section = parse_patch(text)[name]
    before = BASES.get(name, '')
    old_path = 'a/' + name if before else '/dev/null'
    replacement = ''.join(difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True),
                                              fromfile=old_path, tofile='b/' + name))
    require(replacement and section.raw in text, 'mutation must change a real parsed file')
    return text.replace(section.raw, replacement, 1)


def patch_mutations(text):
    """Every returned mutation must fail the SAME validate_patch assertion path."""
    sections = parse_patch(text)
    sources = {name: replay(sections[name], base) for name, base in BASES.items()}
    actual = validate_patch(text)
    for target, objects in actual.items():
        name = 'common.mk' if target in ('testupnpdescgen', 'testminissdp') else 'Makefile.linux_nft'
        records = make_records(sources[name])
        original_rule = next(x for x in records if x.startswith(target + ':'))
        # Flatten only this target rule; shared variables cannot hide a deletion.
        def target_variant(values):
            lines = sources[name].splitlines(keepends=True)
            start = next(i for i, line in enumerate(lines) if line.startswith(target + ':'))
            end = start + 1
            while lines[end - 1].rstrip('\n').endswith('\\'):
                end += 1
            lines[start:end] = [target + ': ' + ' '.join(values) + '\n']
            require(original_rule, 'mutation target not found')
            return replace_file(text, name, ''.join(lines))
        for obj in objects:
            yield target + '/remove/' + obj, target_variant([x for x in objects if x != obj])
        yield target + '/duplicate', target_variant(objects + [objects[0]])
        yield target + '/second-main', target_variant(objects + ['miniupnpd.o'])
        wrong = NFT_ENV if name == 'common.mk' else WAN_ENV
        yield target + '/wrong-provider', target_variant(objects + [wrong])
        original = next(x for x in make_records(BASES[name]) if x.startswith(target + ':'))
        yield target + '/old-missing-link', target_variant(original.split(':', 1)[1].split())
    for env in ENV_OBJECTS:
        polluted = sources['common.mk'] + '\nminiupnpd: ' + env + '\n'
        yield 'daemon/' + env, replace_file(text, 'common.mk', polluted)
    nft = sources['Makefile.linux_nft']
    for label, suffix in (
        ('undefined-ignore', '\nLDFLAGS += -Wl,--unresolved-symbols=ignore-all\n'),
        ('allow-multiple', '\nLDFLAGS += -Wl,--allow-multiple-definition\n'),
        ('gc', '\nLDFLAGS += -Wl,--gc-sections\n'),
        ('sections', '\nCFLAGS += -ffunction-sections -fdata-sections\n'),
        ('lto', '\nCFLAGS += -flto\n'),
        ('disable-tests', '\nTESTS = 0\n'),
        ('disable-feature', '\nCPPFLAGS += -UENABLE_EVENTS -UCHECK_PORTINUSE\n'),
        ('replace-all', '\nall: miniupnpd\n'),
        ('fake-library', '\nLDLIBS += -lfake_nftnl\n'),
    ):
        yield label, replace_file(text, 'Makefile.linux_nft', nft + suffix)
    yield 'remove-program', replace_file(text, 'Makefile.linux_nft', nft.replace('testifacewatcher', 'omitted', 1))
    yield 'disable-tests-conditional', replace_file(text, 'Makefile.linux_nft', nft.replace('ifeq ($(TESTS), 1)', 'ifeq ($(TESTS), 0)', 1))
    for kind in ('wan', 'nft'):
        name = 'r3g_' + kind + '_test_env.c'
        code = replay(sections[name], '')
        for label, suffix in (
            ('fake-backend', '\nint r3g_mapping_at(void) { return 0; }\n'),
            ('weak', '\nint fake __attribute__((weak)) = 0;\n'),
            ('feature-macro', '\n#undef ENABLE_EVENTS\n'),
            ('duplicate-owner', '\nint runtime_flags = 0;\n'),
        ):
            yield kind + '/' + label, replace_file(text, name, code + suffix)
        yield kind + '/missing-source', text.replace(sections[name].raw, '', 1)
    nft_code = replay(sections['r3g_nft_test_env.c'], '')
    declaration_names = re.findall(r'(?m)^\s*(?:const\s+char\s*\*|struct\s+upnpperm\s*\*|unsigned\s+int|int|char)'
                                   r'\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*=', nft_code)
    require(len(declaration_names) == 19, 'must mutate all nineteen parsed missing-data declarations')
    for datum in declaration_names:
        modified, changes = re.subn(r'(?m)^[^\n;]*\b' + re.escape(datum) + r'\s*(?:\[[^\]]*\])?\s*=[^;]+;\n', '', nft_code)
        require(changes == 1, 'data deletion must select one real declaration')
        yield 'nft/remove-data/' + datum, replace_file(text, 'r3g_nft_test_env.c', modified)
    wan = replay(sections['r3g_wan_test_env.c'], '')
    # Locate a complete function body without trusting a hardcoded line number.
    match = re.search(r'\br3g_wan28_count\s*\([^;{}]*\)\s*\{', wan)
    require(match is not None, 'count mutation target')
    depth, end = 1, match.end()
    while depth and end < len(wan):
        depth += (wan[end] == '{') - (wan[end] == '}')
        end += 1
    for label, body in (('unconditional-success', '\n return 42;\n'),
                        ('unbounded-success', '\n for (;;) { } return 42;\n'),
                        ('unresolved-shared-callback', '\n if (line == 1) return upnp_get_portmapping_number_of_entries(); return 42;\n')):
        yield label, replace_file(text, 'r3g_wan_test_env.c', wan[:match.end()] + body + wan[end - 1:])
    if set(OPTIONAL_FILES) <= set(sections):
        for name in OPTIONAL_FILES:
            yield 'optional/remove/' + name, text.replace(sections[name].raw, '', 1)
        optional_code = replay(sections['testr3g_wan_test_env.c'], '')
        reduced, changes = re.subn(r'(?m)^\s*assert\([^\n]+\);\n', '', optional_code, count=1)
        require(changes == 1, 'optional assertion mutation must change one real assert')
        yield 'optional/remove-one-of51', replace_file(text, 'testr3g_wan_test_env.c', reduced)
        for label, old, new in (
            ('lost-off-input', 'line == 2 && test_mode == R3G_WAN_TEST_OFF', 'line == 2 && 0'),
            ('lost-negative-count', 'line == 2 && test_mode == R3G_WAN_TEST_NEGATIVE_COUNT', 'line == 2 && 0'),
            ('undersized-write', 'size < INET_ADDRSTRLEN', 'size < 1'),
            ('old-count-drift', 'line == 1 ? 42 : 7', 'line == 1 ? 43 : 7'),
        ):
            require(wan.count(old) == 1, 'mode/bounds mutation must select actual provider source')
            yield label, replace_file(text, 'r3g_wan_test_env.c', wan.replace(old, new, 1))
    # A source hunk is forbidden even if it only claims to add more coverage.
    for name in FIXTURES:
        extra = '--- a/' + name + '\n+++ b/' + name + '\n@@ -0,0 +1 @@\n+/* changed old exercise */\n'
        yield 'fixture/' + name, text + extra
    yield 'configure-tests-off', text + '--- a/configure\n+++ b/configure\n@@ -33 +33 @@\n-TESTS=1\n+TESTS=0\n'
    production = sections['r3g_wan28.c']
    yield 'production-byte-change', text.replace(production.raw, production.raw.replace('BSD-3-Clause', 'BSD-2-Clause', 1), 1)


class PatchParserTests(unittest.TestCase):
    def test_exact_context_and_positions(self):
        text = '--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n'
        section = parse_patch(text)['x']
        self.assertEqual(replay(section, 'a\nb\n'), 'a\nc\n')
        with self.assertRaises(AssertionError):
            replay(section, 'a\nd\n')
        with self.assertRaises(AssertionError):
            replay(parse_patch(text.replace('+1,2', '+2,2'))['x'], 'a\nb\n')

    def test_rejects_malformed_duplicate_and_trailing_input(self):
        text = '--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+ok\n'
        self.assertEqual(replay(parse_patch(text)['x'], ''), 'ok\n')
        for bad in (text + text, text + 'ignored\n', text.replace('+1 @@', '+2 @@'), text[:-1],
                    text.replace('b/x', 'b/../x'), text.replace('+ok\n', '\\ No newline at end of file\n')):
            with self.subTest(patch=bad), self.assertRaises(AssertionError):
                parse_patch(bad)

    def test_contract_is_not_erased_by_python_optimization(self):
        with self.assertRaises(AssertionError):
            require(False, 'must always reject')


class AuxiliaryLinkContractTests(unittest.TestCase):
    # Read lazily: parser-only checks never read an in-flight candidate patch.
    def test_current_patch_static_contract(self):
        validate_patch(PATCH_PATH.read_text('utf-8'))

    def test_current_patch_mutations_raise_original_assertions(self):
        text = PATCH_PATH.read_text('utf-8')
        validate_patch(text)
        count = 0
        self.mutation_outcomes = []
        for label, mutant in patch_mutations(text):
            with self.subTest(mutation=label):
                self.assertNotEqual(mutant, text, 'mutation did not change actual patch')
                parsed = parse_patch(mutant)
                for name, before in BASES.items():
                    replay(parsed[name], before)
                with self.assertRaises(AssertionError) as caught:
                    validate_patch(mutant)
                self.mutation_outcomes.append({'mutation': label,
                                               'patch_sha256': hashlib.sha256(mutant.encode()).hexdigest(),
                                               'error_type': type(caught.exception).__name__,
                                               'assertion': str(caught.exception)})
            count += 1
        self.assertGreaterEqual(count, 80)


if __name__ == '__main__':
    unittest.main()
