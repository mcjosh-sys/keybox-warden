# Changelog

### v2.4.0 (2026-12-18)
- **Verify with Google.** Local checks can't see a key Google has blocked before it reaches
  the public revocation list. The new WebUI button (or `verify` on the command line) runs a
  real Play Integrity check through Play Integrity API Checker (SPIC), reads the verdict and
  returns, in about 20 seconds.
- Each keybox's verdict is remembered together with the setup it was measured under
  (PIF fingerprint, `DEVICE_INITIAL_SDK_INT`, patch levels, TrickyStore targets).
  A BASIC verdict only demotes the key while that setup is unchanged, and is only
  called a likely blocked key when the same setup previously passed STRONG; otherwise
  the status diffs the current setup against the last STRONG baseline and points at
  Play Integrity Fix first, so a fingerprint problem no longer brands good keys.
- Honest status: the description and WebUI no longer call every valid key "STRONG-capable".
  They show 🟢 STRONG confirmed by Google, 🔵 not verified yet, 🟡 DEVICE only or a
  stale previous-setup verdict, or 🔴 BASIC only. The keybox list marks keys that gave
  BASIC under the current setup.

### v2.3.1 (2026-12-07)
- Renamed to **Keybox Warden**; the project now lives at
  https://github.com/mcjosh-sys/keybox-warden and updates are served from there. The
  module ID and data folders are unchanged, so settings, backups and logs carry over.
- MIT license included in the module zip

### v2.3.0 (2026-12-07)
- **Device agnostic.** Nothing device-specific ships any more: the hard-coded
  `system.prop` (security patch 2026-11-05) and the bundled Pixel 6a fingerprint
  (`config/pif.prop`) are gone. Earlier versions forced both onto any phone they were
  installed on.
- Detects what the device runs and only acts where it is safe (`auto` defaults):
  - **PIF Inject / Inject-S:** `/data/adb/pif.prop` managed as before (spoof flags
    enforced, module copy synced)
  - **PlayIntegrityFork (osm0sis), chiteroman PIF:** config read-only; used as the
    source of the security patch
  - **No PIF:** keybox management only
- Security patch alignment (`system.prop`, TrickyStore `boot=`/`vendor=`) only when the
  active PIF config defines `SECURITY_PATCH`; otherwise an override this module made
  earlier is removed. `system.prop` is generated at install time, so the props are right
  from the first boot after an update.
- The ROM's `spoof_pif_config` setting is only deleted when a PIF module is installed
  to replace it; ROM-only spoofing setups are left alone
- Without TrickyStore the module says so (manager description, WebUI, install log)
  instead of silently failing; the watcher picks TrickyStore up as soon as it is installed
- New options: `PIF_SYNC`, `PIF_ENFORCE`, `PATCH_SYNC`, `ROM_SPOOF_CLEANUP` (auto/1/0),
  `TS_DIR`. `env` / WebUI Environment shows the device, TrickyStore, PIF variant, patch
  source and ROM spoof status
- Notifications fall back to a plain style on Android builds without `-S bigtext`

### v2.2.0 (2026-12-06)
- **WebUI redesign for responsiveness.** Check now, Fetch, Dry run and Rollback run as
  background jobs: the button reacts instantly, and a progress card shows each stage
  (revocation list → installed keybox → "Checking keybox 2 of 3" → install) with live,
  plain-language events. It ends in a result card ("All good", "Installed Yurikey76",
  "No valid keybox"…); the raw output moved behind *Technical details*. Before this, the
  page froze until the check finished and then printed raw terminal output.
- Dashboard loads in ~0.3 s (keybox verdicts cached by each check, instead of every
  keybox being re-validated on each refresh); reopening the page mid-check reattaches
  to its progress
- Formatted sheets instead of text dumps: certificate chain viewer (Inspect), Environment
  table, colour-coded newest-first Log; rollback confirmation sheet; toasts
- Fix: a junk keybox being replaced (e.g. TrickyStore's expired default `sw` keybox after
  a reinstall) no longer overwrites the good `keybox.xml.bak` rollback target; history
  copies of invalid keyboxes are labelled `-invalid`
- New CLI modes `job <action|fetch|dry|rollback>` for the WebUI; shorter, human-readable
  rejection reasons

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
