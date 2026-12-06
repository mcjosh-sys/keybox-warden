#!/system/bin/sh
# Early PIF sync only (no settings/network/keybox work before boot_completed).
MODDIR="${0%/*}"
if [ ! -s /data/adb/pif.prop ] && [ -s "$MODDIR/config/pif.prop" ]; then
  cp "$MODDIR/config/pif.prop" /data/adb/pif.prop
fi
if [ -s /data/adb/pif.prop ] && [ -d /data/adb/modules/playintegrityfix ]; then
  cmp -s /data/adb/pif.prop /data/adb/modules/playintegrityfix/pif.prop 2>/dev/null || \
    cp /data/adb/pif.prop /data/adb/modules/playintegrityfix/pif.prop
fi
