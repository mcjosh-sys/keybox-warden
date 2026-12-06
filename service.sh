#!/system/bin/sh
# Start the resident guard daemon once Android has booted (APatch, KernelSU
# or Magisk). The daemon checks immediately and keeps watching: inbox drops,
# keybox tampering, expiry deadlines, revocation list, ROM spoof re-creation.
MODDIR="${0%/*}"
until [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; do sleep 2; done
sleep 5
sh "$MODDIR/common/keybox_guard.sh" start >/dev/null 2>&1
