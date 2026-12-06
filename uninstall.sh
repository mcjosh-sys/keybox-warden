#!/system/bin/sh
# Stop the watcher; keep user keyboxes and TrickyStore config.
STATE_DIR=/data/adb/integrity_keybox_guard
[ -s "$STATE_DIR/daemon.pid" ] && kill "$(cat "$STATE_DIR/daemon.pid")" 2>/dev/null
rm -rf "$STATE_DIR"
