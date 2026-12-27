# R3G Lite continuation rules

- Target only Xiaomi R3G **v1**: MT7621, 128 MiB NAND, 256 MiB RAM; never imply R3G v2 support.
- Read `docs/PROGRESS.md` first when continuing. Keep it current before compaction or handoff.
- The user requests multiple parallel subagents. Give agents non-overlapping file ownership; integrate and re-test their results.
- Keep C99/libuci/json-c CGI and framework-free static HTML/CSS/JS. Do not introduce LuCI, runtime Node/Python, cloud services or fictional working menus.
- Preserve the existing pinned LEDE/feeds and original Tomato-inspired UI unless an evidence-backed change is required. Do not copy FreshTomato files with additional restrictions.
- Differentiate static checks, host tests, target link checks, firmware builds and hardware results. Never claim an image is safe to flash without the corresponding evidence.
- Never execute the production CGI/recovery/watchdog against a development host's real `/etc`; use the fixed Linux sandbox wrapper only.
- Retry transient read-only network timeouts with cancellable backoff; do not retry configuration writes, authentication submissions, checksum failures or compiler errors automatically.
- Roughly every 80 main-session exchanges, save progress and request actual OpenCode compaction if the harness exposes it. Do not claim that writing `/compact` in prose performed compaction. Automatic context compaction may occur sooner.
- Preserve unfamiliar/user changes. Use patches, no resets or broad recursive deletion. No GitHub publishing is authorized until the user supplies their repository.
- This checkout is on Windows; Node/Zig/Python may not be in PATH. Optional existing development tools are under `%LOCALAPPDATA%\Temp\opencode\r3g-tools`; never silently download or substitute mock libraries for real-library build checks.
