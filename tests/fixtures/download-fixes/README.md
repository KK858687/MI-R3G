# Pinned download-rule fixtures

These are complete, unmodified upstream files used as data, not commands to run.
The original copyright/license notices are preserved verbatim. OpenWrt/LEDE
GPL-2.0 notices refer to the upstream root LICENSE (GPL-2.0 text also exists in
this project's `LICENSE`); the SmartDNS recipe is GPL-3.0-or-later as stated in
its header. No FreshTomato material is included.

- `lede/`: `coolsnowwolf/lede` commit
  `02072f4752abbdcea6276c79f284fc016b529fc6`.
- `packages/`: `coolsnowwolf/packages` commit
  `96f770111db45309b676bfb672a780ec95ef7091`.
- Supplied read-only by the main session under
  `build/validation/20261231-ci-build-52887654924-1/pinned-rules/`.

The production module anchors every managed file's exact before/after SHA-256.
Tests apply the fixed patches with real local Git in a temporary fixture tree.
GNU make/Bash behavior tests require those actual tools and skip explicitly
when unavailable; Python string checks are not represented as make execution.
No test contacts the network or imports/runs the complete upstream downloader.
