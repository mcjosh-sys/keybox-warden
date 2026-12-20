# Keybox Warden

[![Release](https://img.shields.io/github/v/release/mcjosh-sys/keybox-warden)](https://github.com/mcjosh-sys/keybox-warden/releases/latest)
[![License](https://img.shields.io/github/license/mcjosh-sys/keybox-warden)](LICENSE)
[![Downloads](https://img.shields.io/github/downloads/mcjosh-sys/keybox-warden/total)](https://github.com/mcjosh-sys/keybox-warden/releases)

A root module for APatch, KernelSU and Magisk that keeps a valid keybox installed for
TrickyStore.

Formerly *Integrity Keybox Guard*. The module ID (`integrity_keybox_guard`) is unchanged,
so new versions install over the old one and keep its settings.

Keyboxes expire and get revoked. When that happens, Play Integrity quietly drops from
STRONG to BASIC, and you usually find out when an app stops working. This module checks
the installed keybox continuously, swaps in a valid one when one is available, and tells
you before the current one runs out.

## Features

- Validates every certificate in a keybox: expiry, chain, revocation status and private
  key match
- Installs new keyboxes from your Download folder within about a minute, with no reboot
- Fetches the latest public Yurikey keybox when yours is about to expire
- Restores the best keybox if something else overwrites `keybox.xml`
- Falls back to a BASIC-only safe mode when no valid keybox exists, and undoes it when one
  returns
- Asks Google for a real Play Integrity verdict, scoped to the current fingerprint/patch
  setup, so a fingerprint problem is not mistaken for a blocked key
- Notifies you 24 h and 6 h before expiry
- Optional Play Integrity Fix integration: keeps the PIF config and security patch level
  consistent
- WebUI with live status, per-keybox verdicts, a certificate viewer and settings

## Requirements

- APatch, KernelSU (or KernelSU Next) or Magisk
- [TrickyStore](https://github.com/5ec1cff/TrickyStore) or TrickyStore OSS
- Optional: a Play Integrity Fix module and Zygisk
- Optional: [Play Integrity API Checker](https://play.google.com/store/apps/details?id=gr.nikolasspyr.integritycheck)
  (SPIC), for [Verify with Google](#verifying-with-google)

## Installation

1. Download the latest zip from [Releases](https://github.com/mcjosh-sys/keybox-warden/releases/latest).
2. Install it from your root manager (Modules > Install from storage).
3. Reboot.

The watcher starts on boot. Later updates appear in the root manager's module list.

## Adding keyboxes

Put a keybox XML file in `Download/Keybox/`. The module validates it and, if it is the
best valid one available, installs it within about a minute. Files named
`Yurikey*.xml` in `Download/Telegram/` are picked up as well.

Candidates are ranked by Yurikey generation, then by expiry date. Files in
`Download/Keybox/` that can never become valid (expired, revoked or malformed) are moved
to `Download/Keybox/rejected/`.

When nothing valid is available, or the installed keybox has less than 36 hours left, the
module downloads the current key from the Yurikey GitHub repository. Downloaded keys are
validated like any other file.

## How it works

### Validation

Each keybox is parsed with a small DER/X.509 reader written in awk, so no extra binaries
are needed. A keybox is accepted only if:

- every certificate in every key (ECDSA and RSA) is within its validity period
- each certificate is issued by the next one in the chain
- the chain does not end in an AOSP software attestation root
- no certificate serial appears on Google's
  [attestation revocation list](https://android.googleapis.com/attestation/status)
- the private key matches the leaf certificate's public key

### Watcher

A background process checks file sizes and modification times every 60 seconds. It runs a
full check when:

- a new file appears in the inbox
- `keybox.xml` or `target.txt` is changed by something else
- the installed keybox reaches its expiry time
- TrickyStore is installed
- 30 minutes have passed since the last full check

The revocation list is cached for 6 hours. If the system clock hasn't synced yet after
boot, keybox decisions are postponed for 2 minutes.

### Safe mode

Without a valid keybox, Google Play services, the Play Store and Google Services Framework
are removed from TrickyStore's `target.txt`. That keeps BASIC integrity working instead
of failing outright. Their original lines are saved and put back as soon as a valid keybox
is installed. Play services are restarted after every keybox or target change so the
result applies immediately.

### Verifying with Google

A keybox can pass every local check and still be refused by Google, which sometimes stops
trusting a widely shared key before it appears on the public revocation list. Only a real
Play Integrity verdict shows that.

**Verify with Google** in the WebUI (or `verify` on the command line) gets one. Getting a
verdict requires an app registered with Google, so the module uses
[Play Integrity API Checker](https://github.com/1nikolas/play-integrity-checker-app)
(SPIC): it opens SPIC, runs a check, reads the result and goes back, which takes 10 to 20
seconds. The phone must be unlocked, and you shouldn't touch the screen until it returns.
SPIC is never run in the background or on a schedule.

The verdict is stored for the installed keybox, together with a hash of the setup it was
measured under (PIF fingerprint, `DEVICE_INITIAL_SDK_INT`, security patch levels and
TrickyStore targets). A verdict only describes that setup:

- **STRONG:** confirmed. The setup is remembered as the last known-good baseline.
- **DEVICE:** Google accepts the device (so the fingerprint works) but not as STRONG.
- **BASIC:** `DEVICE` failed under the current setup. That is ranked below other valid
  keyboxes only while the setup is unchanged. It is only reported as a likely blocked key
  when the same setup previously passed STRONG; otherwise the status shows what changed
  since the last STRONG baseline (for example a different fingerprint donor or
  `DEVICE_INITIAL_SDK_INT`) and points at Play Integrity Fix first. Changing the
  fingerprint or patch makes old BASIC marks stale instead of blaming the keybox.

Verifying the same key again later replaces its verdict. Verdicts recorded by older
versions without a setup hash no longer demote a keybox; verify again to re-measure.

## Compatibility

### Root solutions

The root solution is detected at runtime, so one zip works on all three. Files left over
from a previously installed root solution are ignored.

| | APatch | KernelSU / Next | Magisk |
|---|---|---|---|
| Action button | Yes | Yes | Magisk 28+ |
| WebUI | Built in | Built in | WebUI X or KsuWebUI app |
| Tools used | `/data/adb/ap/bin` | `/data/adb/ksu/bin` | `/data/adb/magisk` |

If no busybox is available, the module falls back to toybox.

### Play Integrity Fix

Play Integrity Fix is optional. The module detects which variant is installed and only
changes what it recognises.

| Installed | PIF config | Security patch | ROM spoof setting |
|---|---|---|---|
| PIF Inject / Inject-S | Managed | Aligned | Removed |
| PlayIntegrityFork | Read only | Aligned | Removed |
| Other PIF variants | Read only | Aligned if defined | Removed |
| None | Not touched | Not touched | Not touched |

- **Managed:** the spoof flags in `PIF_ENFORCE` are enforced in `/data/adb/pif.prop`, and the
  file is copied into the PIF module.
- **Aligned:** `ro.build.version.security_patch`, `ro.vendor.build.security_patch` and
  TrickyStore's `boot=`/`vendor=` patch levels are set to the `SECURITY_PATCH` in your PIF
  config. Your `system=` setting is left as it is.
- **ROM spoof setting:** some custom ROMs ship their own Pixel spoof
  (`settings secure spoof_pif_config`), which conflicts with PIF. It is only removed when a
  PIF module is installed to replace it.

The module doesn't ship a fingerprint; use the one your PIF module provides or your own.

## Configuration

Edit `/data/adb/integrity_keybox_guard/guard.conf`, or use the Settings panel in the
WebUI. This file is kept across updates. The defaults and their descriptions are in the
module's [`guard.conf`](guard.conf).

| Option | Default | Description |
|---|---|---|
| `INBOX_GLOBS` | `Download/Keybox/*.xml`, `Download/Telegram/[Yy]urikey*.xml` | Where to look for new keyboxes |
| `AUTO_DOWNLOAD` | `1` | Fetch the Yurikey key when needed |
| `PREFETCH_HOURS` | `36` | Fetch early when less than this is left |
| `CHECK_REVOCATION` | `1` | Check serials against Google's revocation list |
| `CHECK_INTERVAL` | `1800` | Seconds between full checks |
| `POLL_INTERVAL` | `60` | Seconds between change checks |
| `NOTIFY` | `1` | Show notifications |
| `WARN_HOURS` | `24 6` | When to warn before expiry |
| `ARCHIVE_DEAD` | `1` | Move unusable keyboxes to `rejected/` |
| `KILL_GMS_ON_CHANGE` | `1` | Restart Play services after a change |
| `PIF_SYNC` | `auto` | Manage the PIF Inject config |
| `PATCH_SYNC` | `auto` | Align the security patch level |
| `ROM_SPOOF_CLEANUP` | `auto` | Remove the ROM's spoof setting |
| `TS_DIR` | `/data/adb/tricky_store` | TrickyStore directory |

`auto` acts only in the cases listed under [Play Integrity Fix](#play-integrity-fix).
`1` always acts and `0` never does.

## Usage

### WebUI

Open the module in your root manager to see the installed keybox, a countdown to its
expiry, and a verdict for every keybox found. Available actions:

- **Check now**
- **Verify with Google:** see [Verifying with Google](#verifying-with-google)
- **Fetch latest**
- **Dry run:** shows what a check would change without changing anything
- **Rollback:** restores the previous keybox

The **Environment** and **Log** panels show what was detected and what the module did.

The module description in the root manager also shows the current state, for example
`🟢 Yurikey77 · STRONG confirmed by Google 12-18 10:21 · expires 2026-12-28 06:14 UTC (9d 19h)`.

| Icon | Meaning |
|---|---|
| 🟢 | Google confirmed STRONG integrity with this keybox |
| 🔵 | Passes every local check; not verified with Google yet |
| 🟡 | Google gives DEVICE only, or less than 24 hours left |
| 🔴 | Google gives BASIC only, or no valid keybox is installed |

### Command line

```sh
G=/data/adb/modules/integrity_keybox_guard/common/keybox_guard.sh

su -c "sh $G action"            # run a full check now
su -c "sh $G fetch"             # fetch the latest Yurikey key
su -c "sh $G rollback"          # restore the previous keybox
su -c "sh $G verify"            # ask Google for a verdict (opens SPIC on screen)
su -c "sh $G inspect FILE"      # per-certificate report for a keybox
su -c "sh $G env"               # show detected root, TrickyStore and PIF
su -c "sh $G start"             # start the watcher (stop to stop it)
su -c "DRY_RUN=1 sh $G action"  # report without changing anything
```

### Files

| Path | Contents |
|---|---|
| `/data/adb/integrity_keybox_guard/guard.conf` | Your settings |
| `/data/adb/integrity_keybox_guard/guard.log` | Log, rotated at 256 KB |
| `/data/adb/integrity_keybox_guard/backups/` | The 8 most recent replaced keyboxes |
| `/data/adb/tricky_store/keybox.xml.bak` | The last valid keybox, used by Rollback |
| `/data/adb/integrity_keybox_guard/google_verdicts` | Google's verdict for each keybox verified |
| `/data/adb/integrity_keybox_guard/google_rejected` | Keyboxes Google gave BASIC only |

Uninstalling the module stops the watcher and removes its state directory. Your keyboxes
and TrickyStore config are kept.

## Building and releasing

```sh
python3 tools/build_zip.py
```

This builds `KeyboxWarden-<version>.zip` from the repository and updates
`update.json` for the version in `module.prop`. To release:

1. Bump `version` and `versionCode` in `module.prop` and add an entry to
   [CHANGELOG.md](CHANGELOG.md).
2. Build the zip, then commit and push `main`.
3. Create a GitHub release tagged with the version, with the zip attached.

Root managers read `update.json` from `main`, so the update appears once the release
exists.

## Disclaimer

This module is provided as is, without warranty of any kind (see the [license](LICENSE)).
Use it at your own risk.

- It changes files and system properties used by other modules (TrickyStore, Play
  Integrity Fix) and restarts Google Play services. Keep backups and know how to recover
  your device, for example by booting into safe mode or removing modules from recovery.
- Passing Play Integrity is not guaranteed. Google can change its checks or revoke a
  keybox at any time, and results depend on your device, ROM and other modules.
- Keyboxes come from third parties. The module checks that a keybox is currently valid,
  not where it came from or whether you are allowed to use it.
- Changing how your device reports its integrity may break the terms of service of Google
  or of individual apps, and could lead to restricted or banned accounts. You are
  responsible for how you use this module and for complying with the laws and terms that
  apply to you.
- This project is not affiliated with or endorsed by Google, the TrickyStore or Play
  Integrity Fix developers, or Yurikey.

The author is not responsible for bricked devices, lost data, banned accounts or any
other damage.

## Credits

- [TrickyStore](https://github.com/5ec1cff/TrickyStore) by 5ec1cff
- [Play Integrity Fix](https://github.com/chiteroman/PlayIntegrityFix) by chiteroman, and
  its forks by osm0sis and KOWX712
- [Yurikey](https://github.com/Yurii0307/yurikey) by Yurii0307
- [Play Integrity API Checker](https://github.com/1nikolas/play-integrity-checker-app) by 1nikolas

## License

[MIT](LICENSE)
