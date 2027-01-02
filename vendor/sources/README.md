# Fixed source archives for Xiaomi R3G v1

These are ordinary Git files, not LFS. On this migration branch, only fortify is
verified offline and copied into the locked OpenWrt build's `dl/` before
`make download`. The old libbpf archive is preserved as historical material and
is not an active input. No automatic hash update or checksum bypass is involved.

| Archive | SHA256 (unchanged upstream recipe lock) | Source identity |
| --- | --- | --- |
| `fortify-headers-1.1.tar.zst` | `f2ce18b031aecbf43d18142941ece7c90691a8b4e96fbb1d5af94f24e5572dad` | `jvoisin/fortify-headers` commit `e3fee64643279c144efd3d6856ed4e818c0d5ca2`, tree `f97715a12bf54f09fbe2da3949e7b32511551b55` |
| `libbpf-1.7.0.tar.xz` | `c5ffaa91d22172cffb75439919876c1db8a75a82c5a2b8182db34f8867b8cab5` | `libbpf/libbpf` commit `f5dcbae736e5d7f83a35718e01be1a8e3010fa39`, tree `163d73b13e32bb3ce6b257d50f7d852e51428794` |

## Provenance and format correction

- This custom branch uses official OpenWrt v25.12.7 at
  `9b2171e9c4934faed2e074f9075c26686b55b505` plus the retained pinned
  coolsnowwolf/packages feed. Official libbpf 1.6.2 uses its own unmodified
  recipe and SHA256, not the historical 1.7.0 archive below. Official download
  rules already default to zstd; the new
  `patches/openwrt/910-r3g-dnsmasq-fortify.patch` makes the fortify filename
  explicit but is not fixing an official default-format bug.
- Historical LEDE base was `02072f4752abbdcea6276c79f284fc016b529fc6`.
  Its fortify recipe contains the original `f2ce18...` hash but defaults to
  `.tar.xz`. The upstream OpenWrt recipe introduced the same hash while its
  download rules use `.tar.zst`. The actual OpenWrt source mirror file
  <https://sources.openwrt.org/fortify-headers-1.1.tar.zst> is 5,061 bytes and
  matches that original hash exactly. `910-r3g-download.patch` therefore adds
  only the explicit `PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.zst` line to
  fortify; it does not change the version, commit, patches or source hash.
- Origin of the fortify hash:
  <https://github.com/openwrt/openwrt/commit/ee64e7f202821cc5b8583d34f63df174a3057b99>.
  Corresponding OpenWrt rules:
  <https://github.com/openwrt/openwrt/blob/openwrt-24.10/include/download.mk>.
  As corroboration, the historical upstream release
  <https://dl.2f30.org/releases/fortify-headers-1.1.tar.gz> matches historical
  SHA256 `6ba5d860a2d2ba4c3346924b93930c34856eafe148bdbdf271ecab8065201fb6`;
  its 13 files are byte-identical to the fixed Git commit and vendored zstd file.
- libbpf was reproduced locally from every blob of the fixed official Git commit,
  without checking out or executing upstream code. The LEDE packaging metadata
  (GNU tar format, numeric uid/gid zero, empty owner names, bytewise sorted
  directory traversal, commit timestamp `1773345742`, modes 0644/0755) and
  liblzma preset 7 extreme / CRC64 produce exactly the original locked archive.
  This is byte-for-byte original-hash recovery, not a replacement digest.
  All 124 files, including the nine `assets/` files omitted by GitHub's
  `export-ignore` archive route, are retained. There are 24 directory entries
  and eight executable files. Official source:
  <https://github.com/libbpf/libbpf/tree/f5dcbae736e5d7f83a35718e01be1a8e3010fa39>.
- Both actual archives were independently checked against all fixed Git blobs,
  paths and executable modes: no missing, extra, duplicate or special entries.
  This is source/archive validation, not a firmware build or hardware test.

## Licenses

Unmodified upstream license texts are in `licenses/` and inside the archives.
fortify-headers is 0BSD. libbpf contains LGPL-2.1 and BSD-2-Clause licensing;
individual source-file notices remain authoritative. See the libbpf `LICENSE`
for exceptions and `LICENSE.LGPL-2.1` / `LICENSE.BSD-2-Clause` for complete texts.

The seeding helper prechecks the active fortify source, installed recipe and existing
destinations before writing. Correct existing files are retained; changed,
missing or unsafe inputs fail closed. Preserve an old build directory and use
a fresh one after changing prepared project inputs. This is not a transaction
over the whole build tree; any error stops before download/build.
