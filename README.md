# Integrity Keybox Guard (APatch / KernelSU / Magisk module)

**Version:** v2.1.0 · **Author:** mcjosh ·
**Repo:** https://github.com/mcjosh-sys/integrity-keybox-guard-vili

Automates the Play Integrity setup on a Xiaomi 11T Pro (vili) running
Infinity-X / Android 17. It manages the shared configuration of the modules
below; it does not replace them.

## Requirements

- **Any root solution: APatch, KernelSU (Next) or Magisk.** The same zip runs on all three
  (see *Platform support* below)
- Zygisk (Zygisk Next, ReZygisk or Magisk's built-in)
- PlayIntegrityFix (Inject-S): `/data/adb/pif.prop` is the canonical identity
- TrickyStore (OSS): `/data/adb/tricky_store/`
- Keyboxes from Yurikey (t.me/yuriiroot) or any other source

## Install

1. Download `IntegrityKeyboxGuard-vX.Y.Z.zip`, or build it by zipping the repo
   contents (no `.git`) with the files at the archive root.
2. Install it from the APatch / KernelSU / Magisk manager (Modules → Install), or run
   `apd module install <zip>` / `ksud module install <zip>`.
3. Reboot. The watcher starts automatically. Settings in
   `/data/adb/integrity_keybox_guard/guard.conf` survive updates.

## Platform support

The guard detects the active root solution at runtime and uses that platform's tools.

| | APatch | KernelSU / Next | Magisk |
|---|---|---|---|
| busybox | `/data/adb/ap/bin/busybox` | `/data/adb/ksu/bin/busybox` | `/data/adb/magisk/busybox` |
| resetprop | `/data/adb/ap/bin/resetprop` | `/data/adb/ksu/bin/resetprop` | PATH symlink or `magisk resetprop` |
| Action button | yes | yes | Magisk 28+ |
| WebUI | built in | built in | via WebUI X / KsuWebUI |
| install | manager or `apd module install` | manager or `ksud module install` | Magisk app |

Detection order:
1. Env exported by the manager to module scripts (`APATCH`, `KSU`, `MAGISK_VER_CODE`).
2. The value recorded by this boot's `service.sh`.
3. Live signals: `magiskd` running, or the SELinux root domain (`su` = KernelSU,
   `magisk` = Magisk/APatch).
4. Whichever root userspace is installed.

Because of this order, leftovers from a previous root (for example `/data/adb/ksu`
after moving to APatch) don't confuse it. If no busybox exists at all, it falls back to
toybox and `/system/bin/awk`.

Run `keybox_guard.sh env` (or the WebUI **Environment** button) to see what was detected.

## Resident watcher (new in v2)

`service.sh` starts a daemon after boot. Every 60 s it takes a cheap
fingerprint (stat only) of the inbox, `keybox.xml`, `target.txt` and
`pif.prop`, and runs a full check when:

- a file lands in the inbox → a new keybox is installed within about a minute, with no Action or reboot needed;
- `keybox.xml` is overwritten (for example by the Yurikey module's Action) → the
  best valid keybox is put back;
- the keybox hits its expiry → BASIC-only safe mode starts right at the deadline,
  not at the next reboot;
- 24 h / 6 h before expiry → a warning notification;
- every 30 min → the revocation list is refreshed (6 h cache) and the ROM's
  `spoof_pif_config` is deleted again if it came back.

If the clock isn't synced yet after boot, it skips keybox decisions and retries
in 2 min.

## Validation (every key, every certificate)

A small DER/X.509 parser (`common/der.awk`, busybox awk) checks:

- the validity window of **every** certificate in **every** key (ECDSA + RSA);
- chain linkage: each issuer must equal the next certificate's subject;
- AOSP *software* attestation roots are rejected;
- the Google attestation revocation list is checked for **every** serial,
  intermediates included;
- the private key must match the leaf certificate's public key (EC point / RSA
  modulus), which catches corrupted or mismatched keyboxes.

`keybox_guard.sh inspect FILE` prints the full per-certificate report.

## Keybox sources and ranking

1. `Download/Keybox/*.xml` and `Download/Telegram/Yurikey*.xml`
2. the installed keybox
3. Yurikey's GitHub `key`, fetched when nothing valid exists **or** the installed
   keybox has less than 36 h left (rate-limited, validated like everything else)

Highest Yurikey generation wins, then the latest expiry. Inbox files that are
permanently dead (expired, revoked, broken) are moved to `Download/Keybox/rejected/`.

## Safe mode

With no valid keybox, `com.google.android.gms`, `com.android.vending` and
`com.google.android.gsf` are detached from `target.txt`. Their exact lines,
including `!`/`?` suffixes, are saved and restored automatically when a valid
keybox returns. GMS integrity processes are restarted after every keybox or
target change.

## Other duties

The PIF identity (`/data/adb/pif.prop` is canonical) is synced to the PIF module.
`spoofBuild/Props/VendingBuild=true` and `DEBUG=false` are enforced. The
security patch is aligned in `system.prop` and in TrickyStore `boot=/vendor=`;
your `system=` choice is preserved.

## UI

- **Module description** in the root manager shows live state, for example
  `🟢 Yurikey75 · expires 2026-12-16 06:14 UTC (10d 2h)`.
- **WebUI**: live countdown, per-keybox verdicts, and buttons for Check now,
  Fetch from GitHub, Inspect, Dry run, Log, Start/Stop watcher and Rollback,
  plus a Settings panel.
- **Notifications**: keybox installed, expiry warnings, safe mode on/off.

## Files

- Defaults: module `guard.conf`. Overrides (kept across updates):
  `/data/adb/integrity_keybox_guard/guard.conf`
- Log: `/data/adb/integrity_keybox_guard/guard.log` (rotates at 256 KB)
- Backups: `/data/adb/integrity_keybox_guard/backups/` (8 newest) and
  `tricky_store/keybox.xml.bak`
- CLI: `keybox_guard.sh action|fetch|rollback|inspect FILE|json|env|start|stop|daemon`;
  `DRY_RUN=1` reports without changing anything.

## Manual renewal (Telegram gets new keys first)

Save the newest `YurikeyXX.xml` from t.me/yuriiroot. Telegram's own
`Download/Telegram` folder is watched too, so that is enough. Within about a
minute you should get an "Installed keybox" notification. Then re-check Play
Integrity.

## Changelog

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
