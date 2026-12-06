#!/system/bin/sh
# Start the resident guard daemon once Android has booted. The daemon does
# its first check immediately and keeps watching (inbox drops, keybox
# tampering, expiry deadlines, revocation list, ROM spoof re-creation).
MODDIR="${0%/*}"
until [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; do sleep 2; done
sleep 5
BB=/data/adb/ksu/bin/busybox; [ -x "$BB" ] || BB=busybox
$BB setsid nohup sh "$MODDIR/common/keybox_guard.sh" daemon >/dev/null 2>&1 &
