#!/system/bin/sh
MODDIR="${0%/*}"
G="$MODDIR/common/keybox_guard.sh"
echo "- Integrity Keybox Guard: checking now..."
sh "$G" action
echo "- $(sh "$G" start)"
echo "- Log: /data/adb/integrity_keybox_guard/guard.log  |  WebUI has the full dashboard"
