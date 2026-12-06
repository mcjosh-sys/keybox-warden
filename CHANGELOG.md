# Changelog

### v2.1.1 (2026-12-06)
- In-manager updates: `updateJson` in module.prop points to `update.json` on `main`, so
  APatch, KernelSU and Magisk show an **Update** button when a new release is published
- `CHANGELOG.md` (shown by the managers); `tools/build_zip.py` builds the release zip and
  refreshes `update.json`

### v2.1.0 (2026-12-06)
- Platform agnostic: one zip for APatch, KernelSU (Next) and Magisk. Layered root
  detection (manager env → value recorded at boot → live magiskd/SELinux domain →
  installed userspace), so leftovers from a previous root can't win.
- Per-platform busybox and resetprop, including Magisk's `magisk resetprop` applet;
  runs without busybox on toybox + `/system/bin/awk`; non-busybox wget fallbacks
- New `env` diagnostic command and WebUI Environment button; the dashboard shows the root
- Installer prints the detected root, plus Magisk notes (WebUI host, Action needs 28+)

### v2.0.2 (2026-12-06)
- APatch support: detects APatch / KernelSU / Magisk (launch env first, then installed
  manager) and uses that root's busybox and resetprop. Under APatch v2.0.1 only worked
  via leftover `/data/adb/ksu` files.
- New `start` command: one watcher launcher for service.sh, Action and the WebUI
  (no hardcoded busybox path in the WebUI any more)
- Adds `/system/bin` to PATH when started from minimal root shells (`content`, `cmd`)
- Log, daemon banner and JSON show the detected root implementation

### v2.0.1 (2026-12-06)
- Fix: every non-dry check failed with "another check is still running; giving up".
  Busybox `flock` has no `-w`, and mksh (`/system/bin/sh`, used by the WebUI) closes
  `exec`'d fds in children. Replaced with a portable mkdir + PID lock that clears stale
  locks; a second check now waits up to 120 s instead of failing.
- Fix: the daemon ignored SIGTERM (non-exiting TERM trap); `stop` now stops all
  watcher processes and their sleep children, with SIGKILL as a fallback

### v2.0.0 (2026-12-06)
- Resident watcher daemon: inbox, keybox tamper, expiry deadlines, 30-min re-check
- DER/X.509 parser: every cert's validity, chain linkage, software-root rejection,
  revocation check of all serials, private key ↔ leaf match; `inspect` command
- Yurikey GitHub prefetch 36 h before expiry (rate-limited)
- Notifications, live module description, new WebUI (dashboard, settings, rollback)
- Scans `Download/Telegram/Yurikey*.xml`; archives dead inbox files to `rejected/`
- Safe mode saves and restores Play-services target lines with their `!`/`?` suffixes
- Keeps TrickyStore `system=` patch choice; lock; log rotation; 8 rotating backups
- Fixes: XML comments inside PEM blocks (Yurikey files), broken WebUI `ksu.exec`
  bridge, `od` without `-v`, leading-zero serial normalization
- Settings persist in `/data/adb/integrity_keybox_guard/guard.conf`

### v1.0.2 (2026-12-04)
- First release: boot/Action keybox validation (leaf expiry + revocation),
  generation-ranked inbox, Yurikey GitHub fallback, BASIC-only safe mode,
  PIF + security patch sync, ROM `spoof_pif_config` removal
