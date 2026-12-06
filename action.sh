#!/system/bin/sh
MODDIR="${0%/*}"
G="$MODDIR/common/keybox_guard.sh"
STATE_DIR=/data/adb/integrity_keybox_guard
echo "- Integrity Keybox Guard: checking now..."
sh "$G" action
if [ -s "$STATE_DIR/daemon.pid" ] && kill -0 "$(cat "$STATE_DIR/daemon.pid")" 2>/dev/null; then
  echo "- Watcher daemon running (pid $(cat "$STATE_DIR/daemon.pid"))"
else
  BB=/data/adb/ksu/bin/busybox; [ -x "$BB" ] || BB=busybox
  $BB setsid nohup sh "$G" daemon >/dev/null 2>&1 &
  echo "- Watcher daemon was not running - started"
fi
echo "- Log: $STATE_DIR/guard.log  |  WebUI has the full dashboard"
