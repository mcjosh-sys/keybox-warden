#!/system/bin/sh
SKIPUNZIP=0
STATE_DIR=/data/adb/integrity_keybox_guard
ui_print "- Integrity Keybox Guard v2"
if [ "$APATCH" = "true" ]; then ui_print "- Root: APatch ${APATCH_VER:-}"
elif [ "$KSU" = "true" ]; then ui_print "- Root: KernelSU ${KSU_VER:-} ${KSU_KERNEL_VER_CODE:+(kernel $KSU_KERNEL_VER_CODE)}"
elif [ -n "$MAGISK_VER_CODE" ]; then
  ui_print "- Root: Magisk ${MAGISK_VER:-$MAGISK_VER_CODE}"
  ui_print "  WebUI: open with WebUI X or KsuWebUI (Magisk has no built-in WebUI)"
  [ "$MAGISK_VER_CODE" -lt 28000 ] 2>/dev/null && ui_print "  Action button needs Magisk 28+; use the WebUI or CLI otherwise"
else ui_print "- Root: unknown manager (runtime detection will pick tools)"; fi
ui_print "- Inbox: /sdcard/Download/Keybox (+ Download/Telegram/Yurikey*.xml)"
ui_print "- Resident watcher: new keyboxes are installed within ~1 min,"
ui_print "  expiry/revocation is caught live, no reboot or Action needed"
mkdir -p "$STATE_DIR" 2>/dev/null
chmod 700 "$STATE_DIR"
if [ ! -f "$STATE_DIR/guard.conf" ]; then
  printf '# Overrides for Integrity Keybox Guard (see module guard.conf for options)\n' >"$STATE_DIR/guard.conf"
fi
# Carry over the live status line from the running version.
[ -f /data/adb/modules/integrity_keybox_guard/status.txt ] && \
  cp /data/adb/modules/integrity_keybox_guard/status.txt "$MODPATH/status.txt" 2>/dev/null
set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in service.sh post-fs-data.sh action.sh uninstall.sh common/keybox_guard.sh; do
  set_perm "$MODPATH/$f" 0 0 0755
done
if [ -s /data/adb/tricky_store/keybox.xml ]; then
  ui_print "- Installed keybox:"
  GUARD_NO_NET=1 sh "$MODPATH/common/keybox_guard.sh" inspect /data/adb/tricky_store/keybox.xml 2>/dev/null | \
    grep -E 'RESULT|subject: O=TEE|private key' | while read -r l; do ui_print "    $l"; done
fi
ui_print "- Reboot to start the watcher (or tap Action after reboot)"
ui_print "- Diagnostics: sh /data/adb/modules/integrity_keybox_guard/common/keybox_guard.sh env"
