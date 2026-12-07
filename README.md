# Integrity Keybox Guard (APatch / KernelSU / Magisk module)

**Version:** v2.3.0 · **Author:** mcjosh ·
**Repo:** https://github.com/mcjosh-sys/integrity-keybox-guard

Keeps a valid keybox installed for TrickyStore on any rooted Android device, and
keeps the Play Integrity setup around it consistent. It manages the shared
configuration of the modules below; it does not replace them. Nothing
device-specific ships with it (see *Device support*).

## Requirements

- **Any root solution: APatch, KernelSU (Next) or Magisk.** The same zip runs on all three
  (see *Platform support* below)
- TrickyStore (or TrickyStore OSS): `/data/adb/tricky_store/` - **required**
- Optional: a Play Integrity Fix variant (Inject / Inject-S, PlayIntegrityFork,
  chiteroman PIF) plus Zygisk (Zygisk Next, ReZygisk or Magisk's built-in)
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

## Device support

The keybox side (validation, ranking, install, safe mode, watcher) is the same on every
device. The integrations adapt to what is installed and default to `auto`, which only
acts where it is known to be safe:

| Detected | PIF config | Security patch | ROM `spoof_pif_config` |
|---|---|---|---|
| PIF Inject / Inject-S | `/data/adb/pif.prop` managed: spoof flags enforced, module copy synced | aligned to its `SECURITY_PATCH` | deleted |
| PlayIntegrityFork (osm0sis) | read-only (`custom.pif.json` / `.prop`) | aligned to its `SECURITY_PATCH` | deleted |
| chiteroman PIF / other | read-only (`pif.json`) | aligned if it defines one | deleted |
| no PIF module | - | left stock | left alone |
| no TrickyStore | - | - | - (module reports it) |

"Aligned" means `ro.build.version.security_patch` / `ro.vendor.build.security_patch`
(via `system.prop` + resetprop) and TrickyStore `boot=`/`vendor=`; your `system=` choice
is kept. Override each piece with `PIF_SYNC`, `PATCH_SYNC` or `ROM_SPOOF_CLEANUP`
(`auto` / `1` / `0`) in `guard.conf`. `env` shows what was detected.

Tested on: Xiaomi 11T Pro (vili), Infinity-X / Android 17, APatch, PIF Inject-S,
TrickyStore OSS.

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
- every 30 min → the revocation list is refreshed (6 h cache) and, when a PIF module is
  installed, the ROM's `spoof_pif_config` is deleted again if it came back;
- TrickyStore gets installed → it is picked up without a reboot.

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

With PIF Inject / Inject-S, `/data/adb/pif.prop` is canonical: it is synced to the PIF
module and `PIF_ENFORCE` (default `spoofBuild/Props/VendingBuild=true`, `DEBUG=false`) is
enforced. With any PIF that defines `SECURITY_PATCH`, the security patch is aligned as
described under *Device support*. The module never ships a fingerprint; bring your own.

## UI

- **Module description** in the root manager shows live state, for example
  `🟢 Yurikey75 · expires 2026-12-16 06:14 UTC (10d 2h)`.
- **WebUI**: live countdown and per-keybox verdicts. Check now, Fetch latest, Dry run and
  Rollback run in the background with a live progress card and a plain-language result.
  Also has a certificate chain viewer, Environment and Log sheets, watcher control and
  Settings.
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

## Updates

`module.prop` has an `updateJson` entry pointing at
[`update.json`](https://raw.githubusercontent.com/mcjosh-sys/integrity-keybox-guard/main/update.json), so APatch, KernelSU
and Magisk show an **Update** button in the module list when a newer release is published.
The changelog shown there comes from [`CHANGELOG.md`](CHANGELOG.md).

### Releasing (maintainer)

1. Bump `version=` and `versionCode=` in `module.prop`, then add a `CHANGELOG.md` entry.
2. `python3 tools/build_zip.py` builds `IntegrityKeyboxGuard-<version>.zip` (repo root
   contents, without `.git`, `tools/` or `update.json`) and rewrites `update.json` for that version.
3. Commit and push `main`, then create the GitHub release `<version>` with the zip attached.
   The update URL resolves once the release exists.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).
