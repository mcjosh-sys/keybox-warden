#!/system/bin/sh
# Early PIF sync (no settings/network/keybox work before boot_completed).
# Only for the PlayIntegrityFix *Inject* forks, whose module copies
# /data/adb/pif.prop; other forks and devices without PIF are left alone.
MODDIR="${0%/*}"
PIF_SYNC=auto
for c in "$MODDIR/guard.conf" /data/adb/integrity_keybox_guard/guard.conf; do [ -f "$c" ] && . "$c"; done
[ "$PIF_SYNC" = "0" ] && exit 0
P=${GUARD_PIF_CANON:-/data/adb/pif.prop}
M=${GUARD_PIF_MODULE_DIR:-/data/adb/modules/playintegrityfix}
[ -s "$P" ] && [ -f "$M/pif.prop" ] && [ -f "$M/module.prop" ] || exit 0
[ -f "$M/disable" ] || [ -f "$M/remove" ] && exit 0
if grep -qiE '^(name|version)=.*inject' "$M/module.prop" || grep -qs '/data/adb/pif.prop' "$M"/*.sh; then
  cmp -s "$P" "$M/pif.prop" 2>/dev/null || cp "$P" "$M/pif.prop"
fi
