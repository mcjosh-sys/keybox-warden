#!/system/bin/sh
# Keybox Warden v2 - keeps a valid keybox installed for TrickyStore,
# syncs PIF config + security patch when a supported PIF is present, and watches continuously.
#
# Usage: keybox_guard.sh <mode> [arg]
#   action        full check now (Action button / WebUI); kills GMS on change
#   boot          one-shot check (legacy; service.sh now starts the daemon)
#   daemon        resident watcher: inbox/tamper/expiry/periodic re-checks
#   fetch         force a Yurikey GitHub download + validation now
#   rollback      reinstall the previous keybox if it is still valid
#   verify        ask Google for a real Play Integrity verdict (drives SPIC on screen)
#   inspect FILE  print a full validation report for one keybox
#   json          machine-readable status for the WebUI
#   env           show detected root solution / tools (APatch, KernelSU, Magisk)
#   start         start the daemon if not running
#   stop          stop the daemon
# DRY_RUN=1 = report only (no writes, no notifications, no network caching).
#
# Validation (every key in the keybox, every certificate in each chain):
#   DER-parsed validity window, chain linkage (issuer == next subject),
#   software-attestation root rejection, Google revocation list for EVERY
#   certificate serial (intermediates get revoked too), and private key <->
#   leaf public key match (catches corrupted / mismatched keyboxes).
# Ranking: highest Yurikey generation wins, then latest expiry.
# No valid keybox -> Play services detached from target.txt (BASIC-only),
# restored automatically (with their original !/? suffixes) once a valid
# keybox appears.

MODE="${1:-action}"
ARG="$2"
DRY_RUN="${DRY_RUN:-0}"
GUARD_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." 2>/dev/null && pwd)
[ -n "$GUARD_DIR" ] || GUARD_DIR=/data/adb/modules/integrity_keybox_guard
SELF="$GUARD_DIR/common/keybox_guard.sh"
DER_AWK="$GUARD_DIR/common/der.awk"

TS_DIR=${GUARD_TS_DIR:-/data/adb/tricky_store}
PIF_CANON=${GUARD_PIF_CANON:-/data/adb/pif.prop}
PIF_MODULE_DIR=${GUARD_PIF_MODULE_DIR:-/data/adb/modules/playintegrityfix}
STATE_DIR=${GUARD_STATE_DIR:-/data/adb/integrity_keybox_guard}
LOG=$STATE_DIR/guard.log
STATUS=$GUARD_DIR/status.txt
STATE_ENV=$STATE_DIR/state.env
PIDFILE=$STATE_DIR/daemon.pid
REVOCATION_CACHE=$STATE_DIR/attestation_status.json
GITHUB_KB=$STATE_DIR/github_keybox.xml
REMOVED_TARGETS=$STATE_DIR/removed_targets
JOB_DIR=$STATE_DIR/job
WARNED=$STATE_DIR/warned
VERDICT_FILE=$STATE_DIR/google_verdicts      # sha level epoch [env] (history, newest last)
REJECTED=$STATE_DIR/google_rejected          # sha epoch [env] label - BASIC under that env
LAST_STRONG=$STATE_DIR/last_strong.env       # env snapshot Google last confirmed STRONG
UI_XML=$STATE_DIR/ui.xml
SPIC_PKG=gr.nikolasspyr.integritycheck
KEY_URL=https://raw.githubusercontent.com/Yurii0307/yurikey/main/key
STATUS_URL=https://android.googleapis.com/attestation/status

# ---- defaults (overridden by module guard.conf, then persistent conf) ----
AUTO_DOWNLOAD=1
CHECK_REVOCATION=1
INBOX_GLOBS="/storage/emulated/0/Download/Keybox/*.xml /storage/emulated/0/Download/Telegram/[Yy]urikey*.xml"
PREFETCH_HOURS=36
FETCH_MIN_INTERVAL_MIN=120
REVOCATION_MAX_AGE_MIN=360
CHECK_INTERVAL=1800
POLL_INTERVAL=60
NOTIFY=1
WARN_HOURS="24 6"
ARCHIVE_DEAD=1
KILL_GMS_ON_CHANGE=1
PIF_SYNC=auto
PIF_ENFORCE="spoofBuild=true spoofProps=true spoofVendingBuild=true DEBUG=false"
PATCH_SYNC=auto
ROM_SPOOF_CLEANUP=auto
[ -f "$GUARD_DIR/guard.conf" ] && . "$GUARD_DIR/guard.conf"
[ -f "$STATE_DIR/guard.conf" ] && . "$STATE_DIR/guard.conf"
# Legacy v1 option
[ -n "$INBOX_DIRS" ] && [ -z "$GUARD_INBOX_GLOBS" ] && case "$INBOX_DIRS" in
  /storage/emulated/0/Download/Keybox) ;;
  *) INBOX_GLOBS=""; for _d in $INBOX_DIRS; do INBOX_GLOBS="$INBOX_GLOBS $_d/*.xml"; done ;;
esac
[ -n "$GUARD_INBOX_GLOBS" ] && INBOX_GLOBS="$GUARD_INBOX_GLOBS"
[ -n "$GUARD_TS_DIR" ] && TS_DIR="$GUARD_TS_DIR"
[ -n "$GUARD_AUTO_DOWNLOAD" ] && AUTO_DOWNLOAD="$GUARD_AUTO_DOWNLOAD"
[ -n "$GUARD_NO_NET" ] && NO_NET=1

# ------------------------------------------------------- platform layer --
# Runs unchanged under APatch, KernelSU (Next) and Magisk, or plain root.
# Android tools (content, cmd, getprop) must resolve even from minimal root shells.
case ":$PATH:" in *:/system/bin:*) ;; *) PATH="$PATH:/system/bin:/system/xbin:/vendor/bin" ;; esac
export PATH
ROOT_FILE="$STATE_DIR/root_impl"

root_installed() { # impl -> true if that root solution's userspace is present
  case "$1" in
    apatch) [ -x /data/adb/ap/bin/apd ] ;;
    ksu)    [ -x /data/adb/ksud ] ;;
    magisk) [ -x /data/adb/magisk/magisk ] || [ -x /data/adb/magisk/magisk64 ] || \
            [ -x /data/adb/magisk/magisk32 ] || [ -x /data/adb/magisk/busybox ] ;;
    *) return 1 ;;
  esac
}

# Detection order:
#  1. env exported by the root manager to module scripts (service.sh, action.sh,
#     installer): APATCH=true / KSU=true / MAGISK_VER_CODE
#  2. what a manager-launched run recorded this boot (root_impl file newer than boot)
#  3. live signals: magiskd running, SELinux root domain (KSU = su; Magisk and
#     APatch = magisk)
#  4. whichever root userspace is installed (leftovers can confuse this, hence last)
ROOT_IMPL=""; ROOT_SRC=""
if [ "$APATCH" = "true" ]; then ROOT_IMPL=apatch; ROOT_SRC=env
elif [ "$KSU" = "true" ]; then ROOT_IMPL=ksu; ROOT_SRC=env
elif [ -n "$MAGISK_VER_CODE" ]; then ROOT_IMPL=magisk; ROOT_SRC=env
fi
if [ -z "$ROOT_IMPL" ] && [ -s "$ROOT_FILE" ]; then
  __saved=$(cat "$ROOT_FILE" 2>/dev/null)
  __up=$(cut -d. -f1 /proc/uptime 2>/dev/null)
  __mt=$(stat -c %Y "$ROOT_FILE" 2>/dev/null)
  if [ -n "$__up" ] && [ -n "$__mt" ] && [ "$__mt" -ge $(( $(date +%s) - __up )) ] && root_installed "$__saved"; then
    ROOT_IMPL=$__saved; ROOT_SRC=boot
  fi
fi
if [ -z "$ROOT_IMPL" ]; then
  __ctx=$(cat /proc/self/attr/current 2>/dev/null | tr -d '\0')
  if pidof magiskd >/dev/null 2>&1 && root_installed magisk; then ROOT_IMPL=magisk; ROOT_SRC=live
  else
    case "$__ctx" in
      *:su:*) root_installed ksu && { ROOT_IMPL=ksu; ROOT_SRC=live; } ;;
      *:magisk:*) if root_installed apatch; then ROOT_IMPL=apatch; ROOT_SRC=live
                  elif root_installed magisk; then ROOT_IMPL=magisk; ROOT_SRC=live; fi ;;
    esac
  fi
fi
if [ -z "$ROOT_IMPL" ]; then
  for __r in apatch ksu magisk; do root_installed $__r && { ROOT_IMPL=$__r; ROOT_SRC=installed; break; }; done
fi
[ -n "$ROOT_IMPL" ] || { ROOT_IMPL=unknown; ROOT_SRC=none; }

case "$ROOT_IMPL" in
  apatch) __bbs="/data/adb/ap/bin/busybox /data/adb/ksu/bin/busybox /data/adb/magisk/busybox"
          __rps="/data/adb/ap/bin/resetprop /data/adb/ksu/bin/resetprop" ;;
  magisk) __bbs="/data/adb/magisk/busybox /data/adb/ap/bin/busybox /data/adb/ksu/bin/busybox"
          __rps="" ;;   # Magisk: resetprop is a PATH symlink or a magisk applet (below)
  *)      __bbs="/data/adb/ksu/bin/busybox /data/adb/ap/bin/busybox /data/adb/magisk/busybox"
          __rps="/data/adb/ksu/bin/resetprop /data/adb/ap/bin/resetprop" ;;
esac
# busybox: root solution's own, then any on PATH, else none (toybox + /system/bin/awk).
# GUARD_BUSYBOX=<path>|none overrides (testing).
BB=""
if [ -n "$GUARD_BUSYBOX" ]; then [ "$GUARD_BUSYBOX" = "none" ] || BB="$GUARD_BUSYBOX"
else
  for __b in $__bbs; do [ -x "$__b" ] && { BB=$__b; break; }; done
  [ -z "$BB" ] && command -v busybox >/dev/null 2>&1 && BB=$(command -v busybox)
fi
# resetprop: root solution's own, then PATH (Magisk symlink), then `magisk resetprop`.
RESETPROP=""
for __b in $__rps; do [ -x "$__b" ] && { RESETPROP=$__b; break; }; done
[ -z "$RESETPROP" ] && command -v resetprop >/dev/null 2>&1 && RESETPROP=$(command -v resetprop)
if [ -z "$RESETPROP" ]; then
  for __b in /data/adb/magisk/magisk /data/adb/magisk/magisk64 /data/adb/magisk/magisk32; do
    [ -x "$__b" ] && { RESETPROP="$__b resetprop"; break; }
  done
fi
CMD=/system/bin/cmd
export LC_ALL=C
[ "$DRY_RUN" = "1" ] || mkdir -p "$STATE_DIR" 2>/dev/null
[ "$ROOT_SRC" = "env" ] && [ "$DRY_RUN" != "1" ] && [ "$(cat "$ROOT_FILE" 2>/dev/null)" != "$ROOT_IMPL" -o "$MODE" = "start" ] && \
  echo "$ROOT_IMPL" >"$ROOT_FILE" 2>/dev/null
TMPROOT="$STATE_DIR/.tmp.$$"
[ -d "$STATE_DIR" ] && [ -w "$STATE_DIR" ] || TMPROOT="${TMPDIR:-/data/local/tmp}/kbguard.$$"
LOCKDIR="$STATE_DIR/.lockdir"
__LOCKED=0
cleanup() {
  rm -rf "$TMPROOT" "$TMPROOT.cands"
  [ "$__LOCKED" = "1" ] && [ "$(cat "$LOCKDIR/pid" 2>/dev/null)" = "$$" ] && rm -rf "$LOCKDIR"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# ------------------------------------------------------------------ utils --
log() {
  __ll="$(date '+%Y-%m-%d %H:%M:%S') [$MODE] $*"
  [ "$QUIET" = "1" ] || echo "$__ll"
  [ "$DRY_RUN" = "1" ] && return 0
  echo "$__ll" >>"$LOG" 2>/dev/null
}

# WebUI job hooks (set only when run as a WebUI job; no-ops otherwise).
progress() { # pct "stage text"
  [ -n "$PROGRESS_FILE" ] || return 0
  printf '%s|%s\n' "$1" "$2" >"$PROGRESS_FILE.tmp" 2>/dev/null && mv -f "$PROGRESS_FILE.tmp" "$PROGRESS_FILE"
}
event() { # ok|change|warn|bad|info "text"
  [ -n "$EVENTS_FILE" ] || return 0
  printf '%s|%s\n' "$1" "$2" >>"$EVENTS_FILE" 2>/dev/null
}
short_reason() { # long KB_REASON -> short human phrase
  case "$1" in
    REVOKED*) echo "revoked by Google" ;;
    expired*) echo "expired" ;;
    "broken chain"*) echo "broken certificate chain" ;;
    *"does not match"*) echo "private key doesn't match its certificate" ;;
    "not a keybox") echo "not a keybox file" ;;
    software*) echo "software-only (AOSP) keybox" ;;
    "cannot parse"*|"no private key"|*"too short"*) echo "corrupt or incomplete file" ;;
    "not yet valid"*) echo "not valid yet (check the clock)" ;;
    missing*) echo "missing" ;;
    *) echo "$1" | cut -c1-70 ;;
  esac
}

rotate_log() {
  [ "$DRY_RUN" = "1" ] && return 0
  _sz=$($BB stat -c %s "$LOG" 2>/dev/null || echo 0)
  [ "${_sz:-0}" -gt 262144 ] 2>/dev/null && mv -f "$LOG" "$LOG.1"
}

now_ts() { date -u +%Y%m%d%H%M%S; }
now_epoch() { date +%s; }

# YYYYMMDDHHMMSS (UTC) -> epoch seconds
to_epoch() {
  echo "$1" | $BB awk '{y=substr($0,1,4)+0;m=substr($0,5,2)+0;d=substr($0,7,2)+0
    H=substr($0,9,2)+0;M=substr($0,11,2)+0;S=substr($0,13,2)+0
    if(m<=2){y--;m+=12}; era=int(y/400); yoe=y-era*400
    doy=int((153*(m-3)+2)/5)+d-1; doe=yoe*365+int(yoe/4)-int(yoe/100)+doy
    printf "%d\n", (era*146097+doe-719468)*86400+H*3600+M*60+S}'
}

fmt_ts() { # YYYYMMDDHHMMSS -> "YYYY-MM-DD HH:MM UTC"
  echo "$1" | sed -n 's/^\(....\)\(..\)\(..\)\(..\)\(..\).*/\1-\2-\3 \4:\5 UTC/p'
}

fmt_left() { # seconds -> "3d 4h" / "5h 12m" / "expired"
  __s=$1
  [ "${__s:-0}" -le 0 ] 2>/dev/null && { echo "expired"; return; }
  __d=$((__s / 86400)); __h=$(((__s % 86400) / 3600)); __m=$(((__s % 3600) / 60))
  if [ "$__d" -gt 0 ]; then echo "${__d}d ${__h}h"; elif [ "$__h" -gt 0 ]; then echo "${__h}h ${__m}m"; else echo "${__m}m"; fi
}

sha() { $BB sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

clock_sane() { [ "$(date -u +%Y)" -ge 2026 ] 2>/dev/null; }

older_than_min() { # file minutes -> true if missing or older
  [ -e "$1" ] || return 0
  [ -n "$($BB find "$1" -mmin +"$2" 2>/dev/null)" ]
}

download() { # url out
  [ "$NO_NET" = "1" ] && return 1
  rm -f "$2"
  if command -v curl >/dev/null 2>&1; then
    curl --connect-timeout 15 --max-time 60 -fsL "$1" -o "$2" 2>/dev/null && [ -s "$2" ] && return 0
  fi
  if [ -n "$BB" ]; then $BB wget -T 20 --no-check-certificate -qO "$2" "$1" 2>/dev/null && [ -s "$2" ] && return 0; fi
  command -v wget >/dev/null 2>&1 && wget -T 20 -qO "$2" "$1" 2>/dev/null && [ -s "$2" ] && return 0
  command -v toybox >/dev/null 2>&1 && toybox wget "$1" "$2" >/dev/null 2>&1 && [ -s "$2" ]
}

notify() { # tag title text
  [ "$NOTIFY" = "1" ] && [ "$DRY_RUN" != "1" ] || return 0
  [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] || return 0
  $CMD notification post -S bigtext -t "$2" "kbguard_$1" "$3" >/dev/null 2>&1 || \
    $CMD notification post -t "$2" "kbguard_$1" "$3" >/dev/null 2>&1
}

map_storage() { # /storage/emulated/0/... -> /data/media/0/... when FUSE path absent
  case "$1" in
    /storage/emulated/0/*)
      _dir=${1%/*}
      if [ -d /storage/emulated/0 ] && [ -d "$_dir" ]; then echo "$1"
      else echo "/data/media/0/${1#/storage/emulated/0/}"; fi ;;
    *) echo "$1" ;;
  esac
}

primary_inbox() { _g=$(echo "$INBOX_GLOBS" | awk '{print $1}'); echo "${_g%/*}"; }

list_candidates() {
  for _g in $INBOX_GLOBS; do
    _g=$(map_storage "$_g")
    for _f in $_g; do [ -f "$_f" ] && echo "$_f"; done
  done
  [ -s "$GITHUB_KB" ] && echo "$GITHUB_KB"
}

kb_num() { # Yurikey generation from DeviceID/filename, 0 if none
  _n=$(echo "$1" | sed -n 's/.*[Yy]urikey[^0-9]\{0,2\}\([0-9][0-9]*\).*/\1/p' | head -n 1)
  echo "${_n:-0}"
}

kb_label() { # short human label
  _n=$(kb_num "$1")
  if [ "$_n" != "0" ]; then echo "Yurikey$_n"; else echo "$1" | cut -c1-24 | tr -d "|&\\\\'\"\`$"; fi
}

# -------------------------------------------------------------- revocation --
refresh_revocation() { # $1=force(1)
  [ "$CHECK_REVOCATION" = "1" ] || return 0
  [ "$DRY_RUN" = "1" ] && [ -s "$REVOCATION_CACHE" ] && return 0
  if [ "$1" != "1" ] && [ -s "$REVOCATION_CACHE" ] && ! older_than_min "$REVOCATION_CACHE" "$REVOCATION_MAX_AGE_MIN"; then
    __age=$(( ( $(now_epoch) - $($BB stat -c %Y "$REVOCATION_CACHE" 2>/dev/null || now_epoch) ) / 60 ))
    event ok "Google's revocation list is up to date (fetched $( [ "$__age" -lt 60 ] && echo "${__age} min" || echo "$((__age / 60)) h") ago)"
  fi
  if [ "$1" = "1" ] || older_than_min "$REVOCATION_CACHE" "$REVOCATION_MAX_AGE_MIN"; then
    _rt="$TMPROOT/status.json"; mkdir -p "$TMPROOT"
    if download "$STATUS_URL" "$_rt" && grep -q '"entries"' "$_rt" 2>/dev/null; then
      [ "$DRY_RUN" = "1" ] && REVOCATION_CACHE="$_rt" || mv -f "$_rt" "$REVOCATION_CACHE"
      event ok "Downloaded Google's latest revocation list"
    elif [ -s "$REVOCATION_CACHE" ]; then
      event warn "Couldn't refresh Google's revocation list (offline?) - used the cached copy"
      log "revocation: refresh failed, using cached list ($( $BB stat -c %y "$REVOCATION_CACHE" 2>/dev/null | cut -c1-16))"
    else
      log "revocation: list unavailable (offline?) - revocation not checked"
      event warn "Google's revocation list is unavailable (offline?) - revocation not checked"
    fi
  fi
}

is_revoked() { # serial hex -> 0 if revoked
  [ -n "$1" ] && [ "$CHECK_REVOCATION" = "1" ] && [ -s "$REVOCATION_CACHE" ] || return 1
  grep -q "\"$1\"[[:space:]]*:" "$REVOCATION_CACHE" 2>/dev/null && return 0
  _rdec=$(echo "16i $(echo "$1" | tr 'a-f' 'A-F') p" | $BB dc 2>/dev/null | tr -d '\\ \n')
  [ -n "$_rdec" ] && grep -q "\"$_rdec\"[[:space:]]*:" "$REVOCATION_CACHE" 2>/dev/null
}

# -------------------------------------------------------------- validation --
# kb_extract FILE DIR: writes DIR/k<K>.key (+ .type) and DIR/k<K>_c<I>.b64
kb_extract() {
  $BB awk -v D="$2" '
  function handle(s,   e, body, h, t) {
    if (s ~ /<Key[ >]/) { k++; c = 0 }
    if (match(s, /-----BEGIN[^-]*-----/)) {
      h = substr(s, RSTART, RLENGTH)
      if (k == 0) k = 1
      if (h ~ /CERTIFICATE/) { c++; out = D "/k" k "_c" c ".b64" }
      else {
        t = "PKCS8"; if (h ~ /EC PRIVATE/) t = "EC"; else if (h ~ /RSA PRIVATE/) t = "RSA"
        out = D "/k" k ".key"; print t > (D "/k" k ".type"); close(D "/k" k ".type")
      }
      inb = 1; s = substr(s, RSTART + RLENGTH)
    }
    if (inb) {
      e = index(s, "-----END"); body = (e ? substr(s, 1, e - 1) : s)
      gsub(/[^A-Za-z0-9+\/=]/, "", body)
      if (body != "") print body > out
      if (e) { inb = 0; close(out) }
    }
  }
  { gsub(/\r/, ""); gsub(/<!--([^-]|-[^-])*-->/, ""); gsub(/-----BEGIN/, "\n-----BEGIN"); gsub(/-----END[^-]*-----/, "&\n")
    m = split($0, parts, "\n"); for (x = 1; x <= m; x++) handle(parts[x]) }' "$1"
}

der_parse() { # b64file mode [keytype]
  $BB base64 -d "$1" 2>/dev/null | $BB od -An -tx1 -v 2>/dev/null | \
    $BB awk -v MODE="$2" -v KEYTYPE="$3" -f "$DER_AWK" 2>/dev/null
}

# validate_keybox FILE [verbose]
# Sets: KB_DEVICEID KB_GEN KB_NOTAFTER (earliest expiry in any chain, 14-digit)
#       KB_REASON KB_FATAL (1 = can never become valid: expired/revoked/broken)
#       KB_KEYS KB_SERIAL (first leaf serial)
validate_keybox() {
  _f="$1"; _verbose="$2"
  KB_NOTAFTER=""; KB_DEVICEID=""; KB_REASON=""; KB_SERIAL=""; KB_FATAL=0; KB_GEN=0; KB_KEYS=""
  [ -s "$_f" ] || { KB_REASON="missing/empty"; return 1; }
  grep -q 'AndroidAttestation' "$_f" 2>/dev/null || { KB_REASON="not a keybox"; return 1; }
  KB_DEVICEID=$(sed -n 's/.*DeviceID="\([^"]*\)".*/\1/p' "$_f" 2>/dev/null | head -n 1)
  KB_GEN=$(kb_num "$KB_DEVICEID $(basename "$_f")")
  _x="$TMPROOT/kb.$$"; rm -rf "$_x"; mkdir -p "$_x" || { KB_REASON="tmp dir"; return 1; }
  kb_extract "$_f" "$_x"
  _now=$(now_ts); _min=""; _err=""; _nkeys=0
  for _kf in "$_x"/k*.key; do
    [ -f "$_kf" ] || continue
    _k=$(basename "$_kf" .key); _k=${_k#k}; _nkeys=$((_nkeys + 1))
    _alg=$(grep -o "<Key algorithm=\"[^\"]*\"" "$_f" | sed -n "${_k}s/.*=\"\(.*\)\"/\1/p")
    KB_KEYS="${KB_KEYS:+$KB_KEYS+}${_alg:-key$_k}"
    _ncert=0; _prev_iss=""; _leafpub=""; _topiss=""
    _i=1
    while [ -f "$_x/k${_k}_c${_i}.b64" ]; do
      _info=$(der_parse "$_x/k${_k}_c${_i}.b64" cert)
      case "$_info" in ""|ERR*) _err="${_err:-cannot parse certificate $_k.$_i (${_info:-decode failed})}"; break ;; esac
      _ncert=$_i
      _nb=$(printf '%s' "$_info" | cut -f1); _na=$(printf '%s' "$_info" | cut -f2)
      _ser=$(printf '%s' "$_info" | cut -f3); _pub=$(printf '%s' "$_info" | cut -f4)
      _sh=$(printf '%s' "$_info" | cut -f5); _ih=$(printf '%s' "$_info" | cut -f6)
      _st=$(printf '%s' "$_info" | cut -f7); _it=$(printf '%s' "$_info" | cut -f8)
      _role=leaf; [ "$_i" -gt 1 ] && _role="ca$((_i - 1))"
      [ "$_verbose" = "1" ] && printf '  key %s cert %s (%s)\n    subject: %s\n    issuer:  %s\n    valid:   %s -> %s\n    serial:  %s\n' \
        "$_k" "$_i" "$_role" "$_st" "$_it" "$(fmt_ts "$_nb")" "$(fmt_ts "$_na")" "$_ser"
      [ "$_i" = "1" ] && { _leafpub="$_pub"; [ -z "$KB_SERIAL" ] && KB_SERIAL="$_ser"; }
      { [ -z "$_min" ] || [ "$_na" \< "$_min" ]; } && _min="$_na"
      if [ -n "$_prev_iss" ] && [ "$_prev_iss" != "$_sh" ] && [ -z "$_err" ]; then
        _err="broken chain: cert $_k.$((_i - 1)) not issued by cert $_k.$_i"; KB_FATAL=1
      fi
      if [ ! "$_na" \> "$_now" ] && [ -z "$_err" ]; then
        _err="expired: $_role of key $_k ($_st) notAfter $(fmt_ts "$_na")"; KB_FATAL=1
      fi
      if [ "$_nb" \> "$_now" ] && [ -z "$_err" ]; then
        _err="not yet valid: $_role of key $_k (notBefore $(fmt_ts "$_nb"), clock?)"
      fi
      if is_revoked "$_ser" && [ -z "$_err" ]; then
        _err="REVOKED: $_role of key $_k serial $_ser ($_st)"; KB_FATAL=1
      fi
      _prev_iss="$_ih"; _topiss="$_it"
      _i=$((_i + 1))
    done
    [ -n "$_err" ] && break
    [ "$_ncert" -ge 2 ] || { _err="key $_k: certificate chain too short ($_ncert)"; KB_FATAL=1; break; }
    case "$_topiss" in *"Software Attestation"*|*"Android Keystore Software"*)
      _err="software (AOSP) attestation root - cannot pass DEVICE/STRONG"; KB_FATAL=1; break ;; esac
    case "$_topiss" in *"Key Attestation CA1"*|*f92009e853b6b045*|*"Droid CA"*) ;;
      *) [ "$_verbose" = "1" ] && echo "  note: key $_k root not a known Google root: $_topiss" ;; esac
    _kpub=$(der_parse "$_kf" key "$(cat "$_x/k$_k.type" 2>/dev/null)")
    case "$_kpub" in
      ec:*|rsa:*) if [ "$_kpub" != "$_leafpub" ]; then _err="key $_k: private key does not match leaf certificate"; KB_FATAL=1; break; fi
                  [ "$_verbose" = "1" ] && echo "  key $_k: private key matches leaf public key" ;;
      *) [ "$_verbose" = "1" ] && echo "  key $_k: private key match not verifiable (no embedded public key)" ;;
    esac
  done
  rm -rf "$_x"
  [ -z "$_err" ] && [ "$_nkeys" -eq 0 ] && _err="no private key"
  KB_NOTAFTER="$_min"
  if [ -n "$_err" ]; then KB_REASON="$_err"; return 1; fi
  KB_REASON="valid until $(fmt_ts "$KB_NOTAFTER") [$KB_KEYS]"
  return 0
}

# ----------------------------------------------------------- target.txt --
GOOGLE_PKGS="com.google.android.gms com.android.vending com.google.android.gsf"
CHANGED=0; KB_CHANGED=0

target_has() { grep -qE "^$(echo "$1" | sed 's/\./\\./g')[!?]?[[:space:]]*\$" "$TS_DIR/target.txt" 2>/dev/null; }

ensure_targets() {
  [ -f "$TS_DIR/target.txt" ] || return 0
  for _p in $GOOGLE_PKGS; do
    target_has "$_p" && continue
    _line=$(grep -E "^$(echo "$_p" | sed 's/\./\\./g')[!?]?\$" "$REMOVED_TARGETS" 2>/dev/null | head -n 1)
    _line=${_line:-$_p}
    log "target.txt: restoring $_line"
    [ "$DRY_RUN" = "1" ] || echo "$_line" >>"$TS_DIR/target.txt"
    CHANGED=1; KB_CHANGED=1; __restored=1
  done
  [ "$__restored" = "1" ] && event change "Re-attached Play services to TrickyStore"
  __restored=0
  [ "$DRY_RUN" = "1" ] || rm -f "$REMOVED_TARGETS"
}

remove_targets() {
  [ -f "$TS_DIR/target.txt" ] || return 0
  for _p in $GOOGLE_PKGS; do
    target_has "$_p" || continue
    _re="^$(echo "$_p" | sed 's/\./\\./g')[!?]?[[:space:]]*\$"
    log "target.txt: detaching $_p (BASIC-only safe mode)"
    if [ "$DRY_RUN" != "1" ]; then
      grep -E "$_re" "$TS_DIR/target.txt" | tr -d ' \t\r' >>"$REMOVED_TARGETS"
      grep -vE "$_re" "$TS_DIR/target.txt" >"$TS_DIR/target.txt.tmp" && \
        cat "$TS_DIR/target.txt.tmp" >"$TS_DIR/target.txt"
      rm -f "$TS_DIR/target.txt.tmp"
    fi
    CHANGED=1; KB_CHANGED=1; __detached=1
  done
  [ "$__detached" = "1" ] && event bad "Detached Play services from TrickyStore (BASIC-only safe mode)"
  __detached=0
}

# ---------------------------------------------------------------- PIF sync --
# ------------------------------------------------------------ integrations --
# Works with whatever the device runs; only touches what it recognises.
# Play Integrity Fix forks share the module id "playintegrityfix" but differ:
#   inject : PIF Inject / Inject-S (KOWX712)  /data/adb/pif.prop (+ module copy)  -> managed
#   fork   : osm0sis PlayIntegrityFork        custom.pif.json / custom.pif.prop   -> read-only
#   legacy : chiteroman PIF and similar        pif.json                            -> read-only
detect_integrations() {
  PIF_KIND=none; PIF_NAME=""; PIF_PATCH_SRC=""; PIF_PATCH=""; PIF_FP=""; PIF_DISI=""
  __pm="$PIF_MODULE_DIR/module.prop"
  if [ -f "$__pm" ] && [ ! -f "$PIF_MODULE_DIR/disable" ] && [ ! -f "$PIF_MODULE_DIR/remove" ]; then
    PIF_NAME="$(sed -n 's/^name=//p' "$__pm" | head -n 1) $(sed -n 's/^version=//p' "$__pm" | head -n 1)"
    if grep -qiE '^(name|version)=.*inject' "$__pm" || \
       { [ -f "$PIF_MODULE_DIR/pif.prop" ] && grep -qs '/data/adb/pif.prop' "$PIF_MODULE_DIR"/*.sh; }; then
      PIF_KIND=inject
      PIF_PATCH_SRC="$PIF_CANON"; [ -s "$PIF_CANON" ] || PIF_PATCH_SRC="$PIF_MODULE_DIR/pif.prop"
    elif [ -f "$PIF_MODULE_DIR/custom.pif.json" ] || [ -f "$PIF_MODULE_DIR/custom.pif.prop" ] || grep -qi 'PlayIntegrityFork' "$__pm"; then
      PIF_KIND=fork
      for __f in custom.pif.prop custom.pif.json pif.prop pif.json; do
        [ -s "$PIF_MODULE_DIR/$__f" ] && { PIF_PATCH_SRC="$PIF_MODULE_DIR/$__f"; break; }
      done
    else
      PIF_KIND=legacy
      for __f in "$PIF_MODULE_DIR/pif.json" /data/adb/pif.json "$PIF_MODULE_DIR/pif.prop"; do
        [ -s "$__f" ] && { PIF_PATCH_SRC="$__f"; break; }
      done
    fi
  fi
  [ -n "$PIF_PATCH_SRC" ] && PIF_PATCH=$(grep -oE '"?SECURITY_PATCH"?[[:space:]]*[:=][[:space:]]*"?[0-9]{4}-[0-9]{2}-[0-9]{2}' "$PIF_PATCH_SRC" 2>/dev/null | \
    grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -n 1)
  if [ -n "$PIF_PATCH_SRC" ] && [ -s "$PIF_PATCH_SRC" ]; then
    PIF_FP=$(sed -n 's/.*FINGERPRINT[^:=]*[:=][[:space:]]*"\{0,1\}\([^",}]*\).*/\1/p' "$PIF_PATCH_SRC" 2>/dev/null | head -n 1 | tr -d ' \r')
    PIF_DISI=$(sed -n 's/.*DEVICE_INITIAL_SDK_INT[^:=]*[:=][^0-9]*\([0-9][0-9]*\).*/\1/p' "$PIF_PATCH_SRC" 2>/dev/null | head -n 1)
  fi
  TS_NAME=""
  [ -f /data/adb/modules/tricky_store/module.prop ] && \
    TS_NAME="$(sed -n 's/^name=//p' /data/adb/modules/tricky_store/module.prop | head -n 1) $(sed -n 's/^version=//p' /data/adb/modules/tricky_store/module.prop | head -n 1 | cut -d' ' -f1)"
  # auto = act only where it is known to be safe
  PIF_SYNC_ON=0; [ "$PIF_SYNC" != "0" ] && [ "$PIF_KIND" = "inject" ] && [ -s "$PIF_CANON" ] && PIF_SYNC_ON=1
  PATCH_SYNC_ON=0; [ "$PATCH_SYNC" != "0" ] && [ -n "$PIF_PATCH" ] && PATCH_SYNC_ON=1
  ROM_CLEAN_ON=0
  case "$ROM_SPOOF_CLEANUP" in
    1) ROM_CLEAN_ON=1 ;;
    0) ;;
    *) [ "$PIF_KIND" != "none" ] && ROM_CLEAN_ON=1 ;;   # only when a PIF module replaces the ROM's spoof
  esac
}

rom_spoof_status() {
  __r=""
  case "$(content query --uri content://settings/secure/spoof_pif_config 2>/dev/null)" in
    ""|*"No result"*) ;;
    *) __r="spoof_pif_config setting present" ;;
  esac
  getprop 2>/dev/null | grep -qE '\[persist\.sys\.(pihooks|pixelprops)' && __r="${__r:+$__r; }pihooks/pixelprops props present (never touched)"
  echo "${__r:-none detected}"
}

# Inject-fork PIF only: keep spoof flags sane and the module copy in sync.
pif_manage() {
  [ "$PIF_SYNC_ON" = "1" ] || return 0
  for _kv in $PIF_ENFORCE; do
    _k=${_kv%%=*}
    grep -qx "$_kv" "$PIF_CANON" 2>/dev/null && continue
    log "pif: enforcing $_kv"
    event change "Set $_kv in pif.prop"
    if [ "$DRY_RUN" != "1" ]; then
      if grep -q "^$_k=" "$PIF_CANON"; then sed -i "s/^$_k=.*/$_kv/" "$PIF_CANON"; else echo "$_kv" >>"$PIF_CANON"; fi
    fi
    CHANGED=1
  done
  if [ -f "$PIF_MODULE_DIR/pif.prop" ] && ! cmp -s "$PIF_CANON" "$PIF_MODULE_DIR/pif.prop" 2>/dev/null; then
    log "pif: syncing module copy"
    event change "Synced pif.prop to the PlayIntegrityFix module"
    [ "$DRY_RUN" = "1" ] || cp "$PIF_CANON" "$PIF_MODULE_DIR/pif.prop"
    CHANGED=1
  fi
}

# Align the security patch level with the PIF fingerprint: TrickyStore boot/vendor
# patch + ro.*security_patch props. Only when the active PIF config defines one;
# otherwise any override this module created earlier is removed.
patch_sync() {
  if [ "$PATCH_SYNC_ON" != "1" ]; then
    if [ -f "$GUARD_DIR/system.prop" ]; then
      log "patch: sync inactive - removing this module's system.prop (props revert after reboot)"
      event change "Stopped overriding the security patch props (back to stock after reboot)"
      [ "$DRY_RUN" = "1" ] || rm -f "$GUARD_DIR/system.prop"
      CHANGED=1
    fi
    return 0
  fi
  _patch="$PIF_PATCH"
  if ! grep -qx "ro.build.version.security_patch=$_patch" "$GUARD_DIR/system.prop" 2>/dev/null; then
    log "patch: system.prop -> $_patch"
    [ "$DRY_RUN" = "1" ] || printf 'ro.build.version.security_patch=%s\nro.vendor.build.security_patch=%s\n' "$_patch" "$_patch" >"$GUARD_DIR/system.prop"
    CHANGED=1
  fi
  if [ -d "$TS_DIR" ]; then
    # Preserve the user's system= choice (prop / no / a date); default prop.
    _sys=$(sed -n 's/^system=//p' "$TS_DIR/security_patch.txt" 2>/dev/null | head -n 1 | tr -d ' \r')
    _want="system=${_sys:-prop}
boot=$_patch
vendor=$_patch"
    if [ "$(cat "$TS_DIR/security_patch.txt" 2>/dev/null)" != "$_want" ]; then
      log "patch: TrickyStore security_patch -> boot/vendor $_patch (system=${_sys:-prop})"
      event change "Aligned TrickyStore security patch to $_patch"
      [ "$DRY_RUN" = "1" ] || printf '%s\n' "$_want" >"$TS_DIR/security_patch.txt"
      CHANGED=1
    fi
    [ "$PIF_KIND" = "inject" ] && [ "$DRY_RUN" != "1" ] && [ ! -e "$TS_DIR/pif_auto_security_patch" ] && touch "$TS_DIR/pif_auto_security_patch" 2>/dev/null
  fi
  if [ "$DRY_RUN" != "1" ]; then
    for _p in ro.build.version.security_patch ro.vendor.build.security_patch; do
      [ "$(getprop "$_p" 2>/dev/null)" = "$_patch" ] && continue
      if [ -n "$RESETPROP" ]; then $RESETPROP -n "$_p" "$_patch" 2>/dev/null
      else log "patch: no resetprop found; $_p applies via system.prop after reboot"; fi
    done
  fi
}

delete_rom_spoof() {
  [ "$ROM_CLEAN_ON" = "1" ] || return 0
  _out=$(content query --uri content://settings/secure/spoof_pif_config 2>/dev/null)
  case "$_out" in ""|*"No result"*) return 0 ;; esac
  log "rom: deleting competing secure/spoof_pif_config"
  event change "Removed the ROM's competing Pixel spoof setting"
  [ "$DRY_RUN" = "1" ] || content delete --user 0 --uri content://settings/secure --where "name='spoof_pif_config'" >/dev/null 2>&1
  CHANGED=1
}

# --------------------------------------------------------- keybox install --
backup_keybox() {
  [ -f "$TS_DIR/keybox.xml" ] || return 0
  # Only a keybox that was valid becomes the rollback target; junk being replaced
  # (e.g. TrickyStore's expired default "sw" keybox after a reinstall) must not
  # overwrite a good backup. History in backups/ keeps everything, labelled.
  _bvalid="${inst_valid:-1}"
  [ "$_bvalid" = "1" ] && cp "$TS_DIR/keybox.xml" "$TS_DIR/keybox.xml.bak" 2>/dev/null
  mkdir -p "$STATE_DIR/backups"
  _id=$(sed -n 's/.*DeviceID="\([^"]*\)".*/\1/p' "$TS_DIR/keybox.xml" | head -n 1)
  _bn="$(date +%Y%m%d-%H%M%S)-$(kb_label "$_id" | tr -c 'A-Za-z0-9\n' '_')$( [ "$_bvalid" = "1" ] || echo "-invalid").xml"
  cp "$TS_DIR/keybox.xml" "$STATE_DIR/backups/$_bn" 2>/dev/null && chmod 600 "$STATE_DIR/backups/$_bn"
  # keep the 8 newest
  ls -1t "$STATE_DIR/backups"/*.xml 2>/dev/null | tail -n +9 | while read -r _o; do rm -f "$_o"; done
}

install_keybox() { # $1=validated source
  _src="$1"
  [ -d "$TS_DIR" ] || { log "TrickyStore dir missing, cannot install keybox"; return 1; }
  if [ -f "$TS_DIR/keybox.xml" ] && [ "$(sha "$_src")" = "$(sha "$TS_DIR/keybox.xml")" ]; then
    return 0
  fi
  log "keybox: installing $(kb_label "$KB_DEVICEID") from $_src ($KB_REASON)"
  progress 90 "Installing $(kb_label "$KB_DEVICEID")"
  event change "Installed $(kb_label "$KB_DEVICEID") - valid until $(fmt_ts "$KB_NOTAFTER")"
  if [ "$DRY_RUN" != "1" ]; then
    backup_keybox
    cp "$_src" "$TS_DIR/keybox.xml.new" && chmod 600 "$TS_DIR/keybox.xml.new" && \
      mv -f "$TS_DIR/keybox.xml.new" "$TS_DIR/keybox.xml" || { log "keybox: install FAILED"; return 1; }
    chcon u:object_r:adb_data_file:s0 "$TS_DIR/keybox.xml" 2>/dev/null
  fi
  CHANGED=1; KB_CHANGED=1
}

archive_dead() { # file -> move permanently-dead inbox files out of the way
  [ "$ARCHIVE_DEAD" = "1" ] && [ "$DRY_RUN" != "1" ] && [ "$KB_FATAL" = "1" ] || return 0
  case "$1" in
    "$GITHUB_KB") rm -f "$1"; return 0 ;;
  esac
  _pi=$(primary_inbox)
  case "$1" in
    "$_pi"/*)
      mkdir -p "$_pi/rejected" 2>/dev/null && mv -f "$1" "$_pi/rejected/" 2>/dev/null && {
        log "inbox: archived dead keybox to $_pi/rejected/$(basename "$1")"
        event info "Moved $(basename "$1") to Download/Keybox/rejected"; ARCHIVED_TO="$_pi/rejected/$(basename "$1")"; } ;;
  esac
}

fetch_github() { # downloads + validates; leaves $GITHUB_KB on success
  [ "$DRY_RUN" = "1" ] && { log "fetch: skipped (dry run)"; event info "GitHub download skipped (dry run)"; return 1; }
  progress 30 "Downloading Yurikey's latest keybox from GitHub"
  mkdir -p "$TMPROOT"; _raw="$TMPROOT/key.raw"; _dec="$TMPROOT/key.xml"
  touch "$STATE_DIR/.last_fetch"
  log "fetch: downloading Yurikey GitHub key"
  download "$KEY_URL" "$_raw" || { log "fetch: download failed"; event warn "Couldn't download Yurikey's GitHub keybox (offline?)"; return 1; }
  if grep -q AndroidAttestation "$_raw" 2>/dev/null; then cp "$_raw" "$_dec"
  else $BB base64 -d "$_raw" >"$_dec" 2>/dev/null || tr -d '\r\n ' <"$_raw" | $BB base64 -d >"$_dec" 2>/dev/null; fi
  if validate_keybox "$_dec"; then
    if [ -s "$GITHUB_KB" ] && [ "$(sha "$_dec")" = "$(sha "$GITHUB_KB")" ]; then
      log "fetch: GitHub key unchanged ($(kb_label "$KB_DEVICEID"), $KB_REASON)"
      event ok "Yurikey's GitHub keybox is $(kb_label "$KB_DEVICEID") - already downloaded"
    else
      cp "$_dec" "$GITHUB_KB" && chmod 600 "$GITHUB_KB"
      log "fetch: GitHub key valid: $(kb_label "$KB_DEVICEID") ($KB_REASON)"
      event ok "Downloaded $(kb_label "$KB_DEVICEID") from Yurikey's GitHub"
    fi
    return 0
  fi
  log "fetch: GitHub key unusable: $KB_REASON"
  event warn "Yurikey's GitHub keybox is unusable: $(short_reason "$KB_REASON")"
  return 1
}

kill_google() {
  [ "$DRY_RUN" = "1" ] || [ "$KILL_GMS_ON_CHANGE" != "1" ] && return 0
  for _p in $($BB pidof com.google.android.gms.unstable com.android.vending 2>/dev/null); do
    kill -9 "$_p" 2>/dev/null
  done
  log "restarted Play Integrity processes (gms.unstable, vending)"
  event change "Restarted Play Integrity services so the change applies now"
}

# --------------------------------------------------------------- environment --
# A Google verdict only describes the setup it was measured under: the PIF
# fingerprint/DISI, the security patch levels and which Play packages
# TrickyStore targets. Verdicts and BASIC rejections are therefore scoped to
# a hash of that environment; changing the setup makes old marks stale
# instead of blaming the keybox. The last STRONG environment is kept as a
# baseline so a later BASIC can be explained as a diff.
ENV_ID=""; ENV_FP=""; ENV_DISI=""; ENV_PATCH=""; ENV_TS_PATCH=""; ENV_TARGETS=""; ENV_DIFF=""
G_ENV=""; LS_ENV_ID=""; LS_FP=""; LS_DISI=""; LS_PATCH=""; LS_TS_PATCH=""; LS_TARGETS=""; LS_KB_SHA=""; LS_KB_LABEL=""; LS_EPOCH=0

target_signature() {
  _sig=""
  for _p in $GOOGLE_PKGS; do
    _line=$(grep -E "^$(echo "$_p" | sed 's/\./\\./g')[!?]?[[:space:]]*$" "$TS_DIR/target.txt" 2>/dev/null | head -n 1 | tr -d ' \t\r')
    _sig="${_sig:+$_sig;}${_p}=${_line:-absent}"
  done
  printf '%s' "$_sig"
}

ts_patch_signature() {
  [ -s "$TS_DIR/security_patch.txt" ] || return 0
  tr -d ' \t\r' <"$TS_DIR/security_patch.txt" 2>/dev/null | tr '\n' ';' | sed 's/;;*/;/g; s/;$//'
}

current_env() {
  detect_integrations
  ENV_FP="$PIF_FP"; ENV_DISI="$PIF_DISI"
  ENV_PATCH="$PIF_PATCH"; [ -n "$ENV_PATCH" ] || ENV_PATCH=$(getprop ro.build.version.security_patch 2>/dev/null)
  ENV_TS_PATCH=$(ts_patch_signature); ENV_TARGETS=$(target_signature)
  ENV_ID=$(printf '%s|%s|%s|%s|%s' "$ENV_FP" "$ENV_DISI" "$ENV_PATCH" "$ENV_TS_PATCH" "$ENV_TARGETS" | $BB md5sum 2>/dev/null | cut -c1-32)
}
ensure_env() { [ -n "$ENV_ID" ] || current_env; }

fp_donor() { # fingerprint -> product/donor short name
  _d=$(printf '%s' "$1" | cut -d/ -f2); echo "${_d%_beta}" | sed 's/^$/none/'
}

record_last_strong() { # sha label
  [ "$DRY_RUN" = "1" ] && return 0
  ensure_env
  cat >"$LAST_STRONG.tmp" <<EOF
LS_ENV_ID='$ENV_ID'
LS_FP='$ENV_FP'
LS_DISI='$ENV_DISI'
LS_PATCH='$ENV_PATCH'
LS_TS_PATCH='$ENV_TS_PATCH'
LS_TARGETS='$ENV_TARGETS'
LS_KB_SHA='$1'
LS_KB_LABEL='$2'
LS_EPOCH='$(now_epoch)'
EOF
  mv -f "$LAST_STRONG.tmp" "$LAST_STRONG" 2>/dev/null
  LS_ENV_ID="$ENV_ID"; LS_FP="$ENV_FP"; LS_DISI="$ENV_DISI"; LS_PATCH="$ENV_PATCH"
  LS_TS_PATCH="$ENV_TS_PATCH"; LS_TARGETS="$ENV_TARGETS"; LS_KB_SHA="$1"; LS_KB_LABEL="$2"; LS_EPOCH=$(now_epoch)
}

load_last_strong() {
  LS_ENV_ID=""; LS_FP=""; LS_DISI=""; LS_PATCH=""; LS_TS_PATCH=""; LS_TARGETS=""; LS_KB_SHA=""; LS_KB_LABEL=""; LS_EPOCH=0
  [ -s "$LAST_STRONG" ] && . "$LAST_STRONG" 2>/dev/null
}

env_diff() { # sets ENV_DIFF: current env vs last STRONG baseline
  ensure_env; load_last_strong
  if [ -z "$LS_ENV_ID" ]; then ENV_DIFF="no STRONG baseline yet"; return 0; fi
  if [ "$LS_ENV_ID" = "$ENV_ID" ]; then ENV_DIFF="same setup as last STRONG"; return 0; fi
  _parts=""
  [ "$LS_FP" != "$ENV_FP" ] && _parts="${_parts:+$_parts; }fingerprint $(fp_donor "$LS_FP") -> $(fp_donor "$ENV_FP")"
  [ "$LS_DISI" != "$ENV_DISI" ] && _parts="${_parts:+$_parts; }DEVICE_INITIAL_SDK_INT ${LS_DISI:-?} -> ${ENV_DISI:-?}"
  [ "$LS_PATCH" != "$ENV_PATCH" ] && _parts="${_parts:+$_parts; }security patch ${LS_PATCH:-?} -> ${ENV_PATCH:-?}"
  [ "$LS_TS_PATCH" != "$ENV_TS_PATCH" ] && _parts="${_parts:+$_parts; }TrickyStore patch changed"
  [ "$LS_TARGETS" != "$ENV_TARGETS" ] && _parts="${_parts:+$_parts; }Play-services targets changed"
  ENV_DIFF="${_parts:-setup changed since last STRONG}"
}

# ------------------------------------------------------------ Google verdict --
# Local checks can't see a key Google has blocked server-side before it reaches
# the public revocation list. A real Play Integrity verdict (via SPIC) can.
google_rejected() { # sha -> 0 only if BASIC was recorded under the current env
  [ -n "$1" ] && [ -s "$REJECTED" ] || return 1
  ensure_env
  $BB awk -v s="$1" -v e="$ENV_ID" '$1 == s && $3 == e { found = 1 } END { exit !found }' "$REJECTED" 2>/dev/null
}
google_status() { # sha -> G_LEVEL (STRONG|DEVICE|BASIC|NONE|"") + G_EPOCH + G_ENV
  G_LEVEL=""; G_EPOCH=0; G_ENV=""
  [ -n "$1" ] || return 0
  __gv=$(grep "^$1 " "$VERDICT_FILE" 2>/dev/null | tail -n 1)
  [ -z "$__gv" ] && __gv=$(grep "^$1 " "$REJECTED" 2>/dev/null | tail -n 1 | \
    $BB awk '{ e = ($3 ~ /^[0-9a-f][0-9a-f]*$/ && length($3) >= 32) ? $3 : ""; print $1, "BASIC", $2, e }')
  [ -n "$__gv" ] || return 0
  G_LEVEL=$(echo "$__gv" | cut -d' ' -f2); G_EPOCH=$(echo "$__gv" | cut -d' ' -f3); G_ENV=$(echo "$__gv" | cut -d' ' -f4)
}
kb_better() { # rej gen notAfter  vs  rej gen notAfter -> 0 if the first is better
  [ "$1" != "$4" ] && { [ "$1" = "0" ]; return; }      # not rejected by Google beats rejected
  [ "$2" -gt "$5" ] && return 0
  [ "$2" -eq "$5" ] && [ "$3" \> "$6" ] && return 0
  return 1
}

ui_dump() { rm -f "$UI_XML"; uiautomator dump "$UI_XML" >/dev/null 2>&1; [ -s "$UI_XML" ]; }
ui_node() { grep -o "<node [^>]*resource-id=\"$1\"[^>]*>" "$UI_XML" 2>/dev/null | head -n 1; }
ui_attr() { printf '%s' "$1" | sed -n "s/.* $2=\"\([^\"]*\)\".*/\1/p" | sed 's/&quot;/"/g; s/&apos;/'"'"'/g; s/&lt;/</g; s/&gt;/>/g; s/&amp;/\&/g'; }
ui_tap_node() { # node -> tap its centre
  __b=$(ui_attr "$1" bounds | sed 's/\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]/\1 \2 \3 \4/')
  [ -n "$__b" ] || return 1
  set -- $__b; input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
}
# Other apps' /data/data dirs are hidden inside a manager's mount namespace (the
# WebUI runs there), so ask the package list instead.
spic_installed() {
  grep -q "^$SPIC_PKG " /data/system/packages.list 2>/dev/null || pm path "$SPIC_PKG" >/dev/null 2>&1
}
spic_on_top() { dumpsys activity activities 2>/dev/null | grep -m 1 topResumedActivity | grep -q "$SPIC_PKG"; }
screen_ready() {
  dumpsys power 2>/dev/null | grep -q 'mWakefulness=Awake' || return 1
  ! dumpsys window 2>/dev/null | grep -qE 'isKeyguardShowing=true|mDreamingLockscreen=true|mShowingLockscreen=true'
}

write_vresult() { # state [level] [detail]
  [ -n "$RESULT_FILE" ] || return 0
  printf 'state=%s\ngoogle=%s\nlabel=%s\ndetail=%s\nswitched=%s\n' "$1" "$2" "$_klabel" "$3" "$_switched" >"$RESULT_FILE"
}

run_verify() {
  rotate_log
  log "=== verify with Google (via SPIC) ==="
  _klabel=""; _switched=""
  progress 5 "Getting ready"
  if ! spic_installed; then
    log "verify: SPIC ($SPIC_PKG) not installed"
    event bad "Play Integrity API Checker (SPIC) isn't installed"
    write_vresult nospic; return 1
  fi
  if [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] || ! screen_ready; then
    log "verify: screen off or locked"
    event bad "The phone has to be unlocked with the screen on"
    write_vresult locked; return 1
  fi
  refresh_revocation 0
  current_env
  _ksha=""; _kvalid=0
  if [ -s "$TS_DIR/keybox.xml" ]; then
    _ksha=$(sha "$TS_DIR/keybox.xml")
    validate_keybox "$TS_DIR/keybox.xml" && _kvalid=1
    _klabel=$(kb_label "$KB_DEVICEID")
  fi

  progress 15 "Opening Play Integrity API Checker"
  event info "Opening SPIC - don't touch the screen for a few seconds"
  am start -S -W -n "$SPIC_PKG/.MainActivity" >/dev/null 2>&1
  _i=0; _btn=""
  while [ "$_i" -lt 12 ]; do
    sleep 1; _i=$((_i + 1))
    ui_dump || continue
    _btn=$(ui_node "$SPIC_PKG:id/check_btn"); [ -n "$_btn" ] && break
  done
  if [ -z "$_btn" ]; then
    log "verify: SPIC's Check button not found"
    event bad "Couldn't find SPIC's Check button"
    spic_on_top && input keyevent KEYCODE_BACK
    write_vresult noui; return 1
  fi
  _d0=$(ui_attr "$(ui_node "$SPIC_PKG:id/basic_integrity_icon")" content-desc)

  progress 35 "Asking Google for a verdict"
  ui_tap_node "$_btn"
  _b=""; _dv=""; _s=""; _msg=""; _i=0
  while [ "$_i" -lt 45 ]; do
    sleep 1; _i=$((_i + 1))
    ui_dump || continue
    _b=$(ui_attr "$(ui_node "$SPIC_PKG:id/basic_integrity_icon")" content-desc)
    _dv=$(ui_attr "$(ui_node "$SPIC_PKG:id/device_integrity_icon")" content-desc)
    _s=$(ui_attr "$(ui_node "$SPIC_PKG:id/strong_integrity_icon")" content-desc)
    [ -n "$_b" ] && [ "$_b" != "$_d0" ] && break
    _msg=$(ui_attr "$(ui_node "android:id/message")" text)
    [ -n "$_msg" ] && break
  done
  progress 70 "Reading the verdict"
  __n=0; while spic_on_top && [ "$__n" -lt 3 ]; do input keyevent KEYCODE_BACK; sleep 0.7; __n=$((__n + 1)); done
  rm -f "$UI_XML"

  if [ -z "$_b" ] || [ "$_b" = "$_d0" ]; then
    log "verify: no verdict${_msg:+ (SPIC: $_msg)}"
    event bad "No verdict from Google${_msg:+: $_msg}"
    write_vresult timeout "" "$_msg"; return 1
  fi
  # Verdicts nest (STRONG > DEVICE > BASIC), so the pattern is readable in any UI language.
  _p=Pass
  if [ "$_b" != "Pass" ] && [ "$_b" != "Fail" ]; then
    if [ "$_b" != "$_dv" ] || [ "$_dv" != "$_s" ]; then _p=$_b
    else
      log "verify: can't read SPIC's result (all rows say '$_b')"
      event bad "Couldn't read SPIC's result - run the check in SPIC itself"
      write_vresult unreadable; return 1
    fi
  fi
  _lvl=NONE
  [ "$_b" = "$_p" ] && _lvl=BASIC
  [ "$_lvl" = BASIC ] && [ "$_dv" = "$_p" ] && _lvl=DEVICE
  [ "$_lvl" = DEVICE ] && [ "$_s" = "$_p" ] && _lvl=STRONG
  log "verify: Google verdict $_lvl (basic=$_b device=$_dv strong=$_s) for ${_klabel:-no keybox}"

  _now=$(now_epoch)
  { grep -v "^${_ksha:-none} " "$VERDICT_FILE" 2>/dev/null | tail -n 30; echo "${_ksha:-none} $_lvl $_now $ENV_ID"; } >"$VERDICT_FILE.tmp" && \
    mv -f "$VERDICT_FILE.tmp" "$VERDICT_FILE"
  env_diff
  case "$_lvl" in
    STRONG) event ok "Google confirms STRONG integrity with ${_klabel:-this setup}" ;;
    DEVICE) event warn "Google gives DEVICE but not STRONG integrity" ;;
    BASIC)  event bad "Google gives BASIC integrity only" ;;
    NONE)   event bad "Google gives no integrity at all - not a keybox problem" ;;
  esac
  if [ "$_kvalid" = "1" ]; then
    if [ "$_lvl" = BASIC ]; then
      { grep -v "^$_ksha " "$REJECTED" 2>/dev/null; echo "$_ksha $_now $ENV_ID $_klabel"; } >"$REJECTED.tmp" && \
        mv -f "$REJECTED.tmp" "$REJECTED"
      log "verify: $_klabel marked BASIC under current setup (env $ENV_ID; $ENV_DIFF)"
      if [ -n "$LS_ENV_ID" ] && [ "$LS_ENV_ID" = "$ENV_ID" ]; then
        event bad "$_klabel gives BASIC in the same setup that once passed STRONG, so Google has most likely blocked this key"
        notify google "Google rejects $_klabel" \
          "This setup previously passed STRONG, but Google now only gives BASIC integrity with $_klabel. Save a newer keybox to Download/Keybox - it is installed automatically."
      else
        event bad "Google gives BASIC under the current setup ($ENV_DIFF)"
        event warn "DEVICE failed, so check the PIF fingerprint first - this alone does not prove the key is blocked"
        notify google "BASIC integrity under current setup" \
          "Google only gives BASIC integrity with $_klabel. Changed since last STRONG: $ENV_DIFF. Check the Play Integrity Fix fingerprint first, then verify again."
      fi
    elif [ "$_lvl" = STRONG ] || [ "$_lvl" = DEVICE ]; then
      if [ -s "$REJECTED" ] && grep -q "^$_ksha " "$REJECTED" 2>/dev/null; then
        grep -v "^$_ksha " "$REJECTED" >"$REJECTED.tmp"; mv -f "$REJECTED.tmp" "$REJECTED"
        log "verify: $_klabel no longer marked as rejected"
      fi
      [ "$_lvl" = STRONG ] && record_last_strong "$_ksha" "$_klabel"
    fi
  fi

  # Re-run the check quietly so status, ranking and (if needed) a switch to
  # another keybox reflect the verdict.
  progress 85 "Updating the status"
  __pf=$PROGRESS_FILE; __ef=$EVENTS_FILE; PROGRESS_FILE=""; EVENTS_FILE=""; __rf=$RESULT_FILE; RESULT_FILE=""
  __q=$QUIET; QUIET=1; WHY=verify run_check; QUIET=$__q
  PROGRESS_FILE=$__pf; EVENTS_FILE=$__ef; RESULT_FILE=$__rf
  if [ "$KB_CHANGED" = "1" ] && [ -n "$st_id" ]; then
    _switched=$(kb_label "$st_id")
    event change "Switched to $_switched, which Google hasn't rejected - verify again to confirm"
  fi
  write_vresult verified "$_lvl" "$ENV_DIFF"
  progress 100 "Done"
  [ "$QUIET" = "1" ] || echo "Google verdict: $_lvl${_klabel:+ ($_klabel)}${_switched:+ - switched to $_switched}"
}

set_description() {
  [ "$DRY_RUN" = "1" ] && return 0
  _desc=$(echo "$1" | tr -d '\n|&\\')
  sed -i "s|^description=.*|description=$_desc|" "$GUARD_DIR/module.prop" 2>/dev/null
}

expiry_warnings() { # $1 = installed sha, $2 = seconds left, $3 = label, $4 = expiry ts
  for _h in $WARN_HOURS; do
    [ "$2" -le $((_h * 3600)) ] 2>/dev/null || continue
    grep -qx "$1 $_h" "$WARNED" 2>/dev/null && continue
    notify expiry "Keybox $3 expires in $(fmt_left "$2")" \
      "Valid until $(fmt_ts "$4"). Drop the next YurikeyXX.xml into Download/Keybox - it will be installed automatically. Without one, Play services drop to BASIC-only at expiry."
    log "warn: $3 expires in $(fmt_left "$2")"
    [ "$DRY_RUN" = "1" ] || echo "$1 $_h" >>"$WARNED"
    break
  done
}

write_state() { # state label gen expiry_ts
  [ "$DRY_RUN" = "1" ] && return 0
  _ep=0; [ -n "$4" ] && _ep=$(to_epoch "$4")
  cat >"$STATE_ENV.tmp" <<EOF
STATE='$1'
KB_LABEL='$2'
KB_GEN_INSTALLED='$3'
KB_EXPIRY='$4'
KB_EXPIRY_EPOCH='$_ep'
CHECKED_EPOCH='$(now_epoch)'
GOOGLE='$G_LEVEL'
GOOGLE_EPOCH='${G_EPOCH:-0}'
GOOGLE_ENV='$G_ENV'
ENV_ID='$ENV_ID'
EOF
  mv -f "$STATE_ENV.tmp" "$STATE_ENV"
}

write_result() { # state label expiry_ts seconds_left
  [ -n "$RESULT_FILE" ] || return 0
  cat >"$RESULT_FILE" <<EOF
state=$1
label=$2
expiry=$(fmt_ts "$3")
left=$( [ -n "$4" ] && fmt_left "$4")
changed=$CHANGED
keybox_changed=$KB_CHANGED
google=$G_LEVEL
envdiff=$ENV_DIFF
dry=$DRY_RUN
EOF
}

# Candidate verdict cache for the WebUI (json mode reads it instead of
# re-validating every keybox on each dashboard refresh).
cand_record() { # file valid(true|false) - uses current KB_* vars
  _ep=0; [ -n "$KB_NOTAFTER" ] && _ep=$(to_epoch "$KB_NOTAFTER")
  __cs=$(sha "$1"); __cr=false; google_rejected "$__cs" && __cr=true
  printf '%s\t{"file":%s,"label":%s,"gen":%s,"valid":%s,"installed":@INST@,"googleRejected":%s,"expiryEpoch":%s,"reason":%s,"short":%s}\n' \
    "$__cs" "$(json_str "$1")" "$(json_str "$(kb_label "$KB_DEVICEID")")" "${KB_GEN:-0}" "$2" "$__cr" "$_ep" \
    "$(json_str "$KB_REASON")" "$(json_str "$( [ "$2" = true ] && echo "valid until $(fmt_ts "$KB_NOTAFTER")" || short_reason "$KB_REASON")")" \
    >>"$TMPROOT.cands" 2>/dev/null
}
write_cand_cache() {
  [ "$DRY_RUN" = "1" ] && { rm -f "$TMPROOT.cands"; return 0; }
  [ -f "$TMPROOT.cands" ] || return 0
  _isha=$(sha "$TS_DIR/keybox.xml")
  {
    printf '['
    _first=1
    while IFS='	' read -r _s _j; do
      [ "$_first" = "1" ] || printf ','
      _first=0
      if [ "$_s" = "$_isha" ]; then printf '%s' "$_j" | sed 's/@INST@/true/'; else printf '%s' "$_j" | sed 's/@INST@/false/'; fi
    done <"$TMPROOT.cands"
    printf ']\n'
  } >"$STATE_DIR/candidates.json.tmp" && mv -f "$STATE_DIR/candidates.json.tmp" "$STATE_DIR/candidates.json"
  rm -f "$TMPROOT.cands"
}

# --------------------------------------------------------------------- main --
run_check() {
  rotate_log
  log "=== check (dry=$DRY_RUN${WHY:+ trigger=$WHY}, root=$ROOT_IMPL) ==="
  progress 5 "Syncing Play Integrity Fix config"
  detect_integrations
  pif_manage
  patch_sync
  [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && delete_rom_spoof
  current_env

  if [ ! -d "$TS_DIR" ]; then
    log "TrickyStore not found ($TS_DIR) - nothing to install keyboxes into"
    event bad "TrickyStore isn't installed - install it so keyboxes can be used"
    write_state notrickystore "" 0 ""
    write_result notrickystore "" "" ""
    set_description "⚪ TrickyStore not installed · checked $(date '+%m-%d %H:%M') | Install TrickyStore; this module then validates, installs and rotates its keyboxes."
    progress 100 "Done"
    return 0
  fi

  if ! clock_sane; then
    log "clock not set yet ($(date -u)); skipping keybox decisions"
    event warn "The system clock isn't set yet - keybox checks skipped"
    write_state unknown "" 0 ""
    write_result unknown "" "" ""
    return 0
  fi

  _force_fetch=0; [ "$MODE" = "fetch" ] && _force_fetch=1
  progress 12 "Checking Google's revocation list"
  refresh_revocation "$_force_fetch"

  progress 22 "Validating the installed keybox"
  : >"$TMPROOT.cands" 2>/dev/null || mkdir -p "$TMPROOT"
  inst_valid=0; inst_na=""; inst_id=""; inst_num=0; inst_sha=""; inst_rej=0
  if validate_keybox "$TS_DIR/keybox.xml"; then
    inst_valid=1; inst_na="$KB_NOTAFTER"; inst_id="$KB_DEVICEID"; inst_num=$KB_GEN
    inst_sha=$(sha "$TS_DIR/keybox.xml")
    log "installed: $(kb_label "$inst_id") $KB_REASON"
    event ok "Installed keybox $(kb_label "$inst_id") is valid until $(fmt_ts "$inst_na")"
    google_rejected "$inst_sha" && inst_rej=1 && \
      event warn "Google gave BASIC only with $(kb_label "$inst_id") when it was last verified"
    cand_record "$TS_DIR/keybox.xml" true
  else
    log "installed keybox invalid: $KB_REASON"
    if [ -s "$TS_DIR/keybox.xml" ]; then
      event bad "Installed keybox $(kb_label "$KB_DEVICEID") is unusable: $(short_reason "$KB_REASON")"
      cand_record "$TS_DIR/keybox.xml" false
    else event bad "No keybox is installed in TrickyStore"; fi
  fi

  # Proactive GitHub fetch: nothing valid, or installed expires soon.
  if [ "$AUTO_DOWNLOAD" = "1" ] || [ "$_force_fetch" = "1" ]; then
    _want=0
    [ "$inst_valid" != "1" ] && _want=1
    [ "$inst_rej" = "1" ] && _want=1
    if [ "$inst_valid" = "1" ]; then
      _left=$(( $(to_epoch "$inst_na") - $(now_epoch) ))
      [ "$_left" -lt $((PREFETCH_HOURS * 3600)) ] && _want=1
    fi
    if [ "$_force_fetch" = "1" ]; then fetch_github
    elif [ "$_want" = "1" ]; then
      _gap=$FETCH_MIN_INTERVAL_MIN; [ "$inst_valid" != "1" ] && _gap=20
      [ "$MODE" = "action" ] && _gap=0
      if [ "$_gap" = "0" ] || older_than_min "$STATE_DIR/.last_fetch" "$_gap"; then fetch_github; fi
    fi
  fi

  best_file=""; best_na=""; best_id=""; best_num=0; best_rej=0
  _cands=$(list_candidates)
  _ncand=$(printf '%s\n' "$_cands" | grep -c .); _icand=0; _nok=0; _nbad=0
  _ifs="$IFS"; IFS='
'
  for _f in $_cands; do
    IFS="$_ifs"
    _icand=$((_icand + 1))
    progress $((35 + 50 * _icand / (_ncand + 1))) "Checking keybox $_icand of $_ncand ($(basename "$_f"))"
    if validate_keybox "$_f"; then
      _nok=$((_nok + 1)); cand_record "$_f" true
      _crej=0; google_rejected "$(sha "$_f")" && _crej=1
      log "candidate ok: $_f ($(kb_label "$KB_DEVICEID"), gen=$KB_GEN, $KB_REASON)$( [ "$_crej" = 1 ] && echo " [BASIC under current setup]")"
      if [ -z "$best_file" ] || kb_better "$_crej" "$KB_GEN" "$KB_NOTAFTER" "$best_rej" "$best_num" "$best_na"; then
        best_file="$_f"; best_na="$KB_NOTAFTER"; best_id="$KB_DEVICEID"; best_num="$KB_GEN"; best_rej=$_crej
      fi
    else
      log "candidate rejected: $_f ($KB_REASON)"
      _nbad=$((_nbad + 1))
      event warn "Rejected $(basename "$_f"): $(short_reason "$KB_REASON")"
      ARCHIVED_TO=""; archive_dead "$_f"
      cand_record "${ARCHIVED_TO:-$_f}" false
    fi
    IFS='
'
  done
  IFS="$_ifs"
  [ "$_ncand" -gt 0 ] && event info "Scanned $_ncand keybox file(s): $_nok valid, $_nbad rejected"
  [ "$_ncand" -eq 0 ] && event info "No keybox files in Download/Keybox or Telegram"
  progress 88 "Deciding which keybox to use"

  st_id=""; st_na=""; st_num=0; _was_safe=0
  [ -s "$REMOVED_TARGETS" ] && _was_safe=1
  if [ -n "$best_file" ] && [ "$(sha "$best_file")" = "$inst_sha" ]; then
    st_id="$inst_id"; st_na="$inst_na"; st_num=$inst_num
  elif [ -n "$best_file" ] && { [ "$inst_valid" != "1" ] || { [ "$inst_rej" = "1" ] && [ "$best_rej" = "0" ]; } || \
       { [ "$best_rej" = "$inst_rej" ] && { [ "$best_num" -gt "$inst_num" ] || \
         { [ "$best_num" -eq "$inst_num" ] && [ "$best_num" -gt 0 ] && [ "$best_na" \> "$inst_na" ]; }; }; }; }; then
    if validate_keybox "$best_file" && install_keybox "$best_file"; then
      st_id="$best_id"; st_na="$best_na"; st_num=$best_num
      notify install "Installed keybox $(kb_label "$best_id")" \
        "Valid until $(fmt_ts "$best_na") ($(fmt_left $(( $(to_epoch "$best_na") - $(now_epoch) ))) left). Re-check Play Integrity in a minute."
    elif [ "$inst_valid" = "1" ]; then
      st_id="$inst_id"; st_na="$inst_na"; st_num=$inst_num
    fi
  elif [ "$inst_valid" = "1" ]; then
    [ -n "$best_file" ] && log "keeping installed $(kb_label "$inst_id") (gen=$inst_num) over $(kb_label "$best_id") (gen=$best_num)"
    [ -n "$best_file" ] && [ "$best_num" -lt "$inst_num" ] && [ "$best_rej" = "$inst_rej" ] && event info "Kept $(kb_label "$inst_id") - it's newer than anything in the inbox"
    [ -n "$best_file" ] && [ "$best_rej" = "1" ] && [ "$inst_rej" = "0" ] && event info "Kept $(kb_label "$inst_id") - Google rejected $(kb_label "$best_id")"
    st_id="$inst_id"; st_na="$inst_na"; st_num=$inst_num
  fi

  if [ -n "$st_id$st_na" ]; then
    ensure_targets
    _left=$(( $(to_epoch "$st_na") - $(now_epoch) ))
    _label=$(kb_label "$st_id")
    final_state="VALID ($_label, until $(fmt_ts "$st_na"), $(fmt_left "$_left") left)"
    current_env
    google_status "$(sha "$TS_DIR/keybox.xml")"
    env_diff
    if [ "$G_LEVEL" = "STRONG" ] && { [ -z "$G_ENV" ] || [ "$G_ENV" = "$ENV_ID" ]; } && [ "$LS_ENV_ID" != "$ENV_ID" ]; then
      record_last_strong "$(sha "$TS_DIR/keybox.xml")" "$_label"; env_diff
    fi
    case "$G_LEVEL" in
      STRONG) _icon="🟢"; _gtxt="STRONG confirmed by Google $(date -d "@$G_EPOCH" '+%m-%d %H:%M' 2>/dev/null)"; verdict_hint="Google confirmed STRONG integrity" ;;
      DEVICE) _icon="🟡"; _gtxt="Google: DEVICE only, no STRONG"; verdict_hint="Google gives DEVICE but not STRONG" ;;
      BASIC)
        if [ -n "$G_ENV" ] && [ "$G_ENV" != "$ENV_ID" ]; then
          _icon="🟡"; _gtxt="Google gave BASIC under a previous setup - verify again"
          verdict_hint="BASIC was measured under a previous setup ($ENV_DIFF); verify again under the current setup"
        elif [ -n "$LS_ENV_ID" ] && [ "$LS_ENV_ID" = "$ENV_ID" ]; then
          _icon="🔴"; _gtxt="Google gives BASIC only - key likely blocked"
          verdict_hint="Google gives BASIC only in the same setup that once passed STRONG; the key is most likely blocked"
        else
          _icon="🔴"; _gtxt="Google gives BASIC only under the current setup"
          verdict_hint="Google gives BASIC only under the current setup ($ENV_DIFF); check the PIF fingerprint first"
        fi ;;
      NONE)   _icon="🔴"; _gtxt="Google gives no integrity"; verdict_hint="Google gives no integrity (not a keybox problem)" ;;
      *)      _icon="🔵"; _gtxt="not yet verified with Google"; verdict_hint="passes local checks; not yet verified with Google" ;;
    esac
    [ "$_left" -lt 86400 ] && { [ "$_icon" = "🟢" ] || [ "$_icon" = "🔵" ]; } && _icon="🟡"
    [ "$_was_safe" = "1" ] && notify safe "Play services re-attached" "Valid keybox $_label is installed - STRONG integrity should be back after a re-check."
    expiry_warnings "$(sha "$TS_DIR/keybox.xml")" "$_left" "$_label" "$st_na"
    write_state valid "$_label" "$st_num" "$st_na"
    write_result valid "$_label" "$st_na" "$_left"
    set_description "$_icon $_label · $_gtxt · expires $(fmt_ts "$st_na") ($(fmt_left "$_left")) · checked $(date '+%m-%d %H:%M') | Validates/installs keyboxes from Download/Keybox, auto-fetches Yurikey, verifies with Google via SPIC, aligns PIF + patch when present."
  else
    G_LEVEL=""; G_EPOCH=0; G_ENV=""
    remove_targets
    current_env; env_diff
    final_state="NO VALID KEYBOX"
    verdict_hint="BASIC-only safe mode; drop a fresh keybox xml into Download/Keybox"
    [ "$_was_safe" = "1" ] || notify safe "No valid keybox - BASIC-only mode" \
      "The installed keybox is expired/revoked. Play services were detached from TrickyStore to keep BASIC integrity. Drop a new YurikeyXX.xml into Download/Keybox to restore STRONG."
    write_state safe "" 0 ""
    write_result safe "" "" ""
    set_description "🔴 No valid keybox - BASIC-only safe mode · checked $(date '+%m-%d %H:%M') | Drop a fresh YurikeyXX.xml into Download/Keybox; it is installed automatically."
  fi

  _status="state=$final_state
hint=$verdict_hint
checked=$(date '+%Y-%m-%d %H:%M:%S') mode=$MODE dry=$DRY_RUN changed=$CHANGED"
  log "result: $final_state - $verdict_hint (changed=$CHANGED)"
  [ "$DRY_RUN" = "1" ] || printf '%s\n' "$_status" >"$STATUS" 2>/dev/null
  [ "$KB_CHANGED" = "1" ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && kill_google
  write_cand_cache
  progress 100 "Done"
  [ "$QUIET" = "1" ] || echo "$_status"
}

# Portable lock: atomic mkdir + owner pid. Works under mksh (/system/bin/sh,
# used by the WebUI) and busybox ash alike; busybox flock has no -w and mksh
# closes exec'd fds >2 in children, so flock-on-fd is unusable here.
with_lock() {
  if [ "$DRY_RUN" = "1" ]; then "$@"; return; fi
  __waited=0
  until mkdir "$LOCKDIR" 2>/dev/null; do
    __holder=$(cat "$LOCKDIR/pid" 2>/dev/null)
    if [ -n "$__holder" ] && ! kill -0 "$__holder" 2>/dev/null; then
      rm -rf "$LOCKDIR"; continue                      # holder died: stale lock
    fi
    if [ -z "$__holder" ] && [ -n "$($BB find "$LOCKDIR" -maxdepth 0 -mmin +2 2>/dev/null)" ]; then
      rm -rf "$LOCKDIR"; continue                      # pid never written: stale
    fi
    if [ "$__waited" -ge 120 ]; then
      log "another check (pid ${__holder:-?}) is still running after 120s; giving up"
      event bad "Another check has been running for over 2 minutes - try again shortly"
      [ -n "$RESULT_FILE" ] && echo "state=error" >"$RESULT_FILE"
      return 1
    fi
    progress 2 "Waiting for the watcher's check to finish"
    [ "$__waited" = "0" ] && [ "$QUIET" != "1" ] && echo "- waiting for running check (pid ${__holder:-?})..."
    sleep 2; __waited=$((__waited + 2))
  done
  echo $$ >"$LOCKDIR/pid"
  __LOCKED=1
  "$@"
}

fingerprint() {
  {
    for _g in $INBOX_GLOBS; do
      _g=$(map_storage "$_g")
      for _f in $_g; do [ -f "$_f" ] && $BB stat -c '%n %s %Y' "$_f" 2>/dev/null; done
    done
    $BB stat -c '%n %s %Y' "$TS_DIR" "$TS_DIR/keybox.xml" "$TS_DIR/target.txt" "$PIF_CANON" 2>/dev/null
  } | $BB md5sum | cut -c1-32
}

daemon_running() { [ -s "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

run_daemon() {
  if daemon_running && [ "$(cat "$PIDFILE")" != "$$" ]; then echo "daemon already running (pid $(cat "$PIDFILE"))"; return 0; fi
  echo $$ >"$PIDFILE"
  QUIET=1
  log "daemon started (pid $$, root=$ROOT_IMPL via $ROOT_SRC, busybox=${BB:-none/toybox}, poll ${POLL_INTERVAL}s, recheck ${CHECK_INTERVAL}s)"
  _next=0; _lastfp=""
  while :; do
    [ -f "$GUARD_DIR/disable" ] || [ -f "$GUARD_DIR/remove" ] && { log "module disabled - daemon exiting"; break; }
    [ "$(cat "$PIDFILE" 2>/dev/null)" = "$$" ] || break
    _now=$(now_epoch); _fp=$(fingerprint); _why=""
    if [ -z "$_lastfp" ]; then _why=start
    elif [ "$_fp" != "$_lastfp" ]; then _why=change; sleep 5   # let writers finish
    elif [ "$_now" -ge "$_next" ]; then _why=scheduled; fi
    if [ -n "$_why" ]; then
      WHY="$_why" QUIET=1 sh "$SELF" daemon-run >/dev/null 2>&1
      KB_EXPIRY_EPOCH=0; STATE=""
      [ -f "$STATE_ENV" ] && . "$STATE_ENV"
      _now=$(now_epoch); _next=$((_now + CHECK_INTERVAL))
      [ "$STATE" = "unknown" ] && _next=$((_now + 120))
      if [ "${KB_EXPIRY_EPOCH:-0}" -gt 0 ] 2>/dev/null; then
        for _h in $WARN_HOURS 0; do
          _t=$((KB_EXPIRY_EPOCH - _h * 3600 + 30))
          [ "$_t" -gt "$_now" ] && [ "$_t" -lt "$_next" ] && _next=$_t
        done
      fi
      _lastfp=$(fingerprint)
    fi
    sleep "$POLL_INTERVAL"
  done
  [ "$(cat "$PIDFILE" 2>/dev/null)" = "$$" ] && rm -f "$PIDFILE"
}

stop_daemons() {
  # Every watcher process (pidfile owner and any strays), plus their sleep children.
  __pids=$( { cat "$PIDFILE" 2>/dev/null; $BB pgrep -f 'keybox_guard.sh daemon$' 2>/dev/null; } | sort -u | grep -vx "$$")
  rm -f "$PIDFILE"
  [ -n "$__pids" ] || return 0
  for __p in $__pids; do $BB pkill -P "$__p" 2>/dev/null; kill "$__p" 2>/dev/null; done
  __i=0
  while [ "$__i" -lt 5 ]; do
    __alive=""; for __p in $__pids; do kill -0 "$__p" 2>/dev/null && __alive="$__alive $__p"; done
    [ -z "$__alive" ] && return 0
    sleep 1; __i=$((__i + 1))
  done
  for __p in $__alive; do kill -9 "$__p" 2>/dev/null; done
}

json_str() { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\n\r\t')"; }

run_json() {
  NO_NET=1; QUIET=1; DRY_RUN=1
  STATE=""; KB_LABEL=""; KB_EXPIRY=""; KB_EXPIRY_EPOCH=0; CHECKED_EPOCH=0; GOOGLE=""; GOOGLE_EPOCH=0; GOOGLE_ENV=""
  [ -f "$STATE_ENV" ] && . "$STATE_ENV"
  current_env; env_diff
  _d=0; daemon_running && _d=1
  _rev=""; [ -s "$REVOCATION_CACHE" ] && _rev=$($BB stat -c %Y "$REVOCATION_CACHE" 2>/dev/null)
  printf '{"root":%s,"rootSource":%s,' "$(json_str "$ROOT_IMPL")" "$(json_str "$ROOT_SRC")"
  printf '"state":%s,"label":%s,"expiry":%s,"expiryEpoch":%s,"checkedEpoch":%s,"now":%s,"daemon":%s,"revocationEpoch":%s,' \
    "$(json_str "$STATE")" "$(json_str "$KB_LABEL")" "$(json_str "$(fmt_ts "$KB_EXPIRY")")" "${KB_EXPIRY_EPOCH:-0}" \
    "${CHECKED_EPOCH:-0}" "$(now_epoch)" "$_d" "${_rev:-0}"
  printf '"status":%s,' "$(json_str "$(cat "$STATUS" 2>/dev/null | head -n 1)")"
  _spic=false; grep -q "^$SPIC_PKG " /data/system/packages.list 2>/dev/null && _spic=true
  printf '"google":%s,"googleEpoch":%s,"spic":%s,' "$(json_str "$GOOGLE")" "${GOOGLE_EPOCH:-0}" "$_spic"
  printf '"env":%s,"googleEnv":%s,"envDiff":%s,"lastStrongEpoch":%s,' \
    "$(json_str "$ENV_ID")" "$(json_str "$GOOGLE_ENV")" "$(json_str "$ENV_DIFF")" "${LS_EPOCH:-0}"
  printf '"config":{"AUTO_DOWNLOAD":%s,"NOTIFY":%s,"ARCHIVE_DEAD":%s,"PREFETCH_HOURS":%s,"CHECK_INTERVAL":%s},' \
    "$(json_str "$AUTO_DOWNLOAD")" "$(json_str "$NOTIFY")" "$(json_str "$ARCHIVE_DEAD")" "$(json_str "$PREFETCH_HOURS")" "$(json_str "$CHECK_INTERVAL")"
  _busy=0; [ -d "$LOCKDIR" ] && kill -0 "$(cat "$LOCKDIR/pid" 2>/dev/null)" 2>/dev/null && _busy=1
  _job=none; if [ -d "$JOB_DIR" ]; then
    if [ -f "$JOB_DIR/exit" ]; then _job=done; elif kill -0 "$(cat "$JOB_DIR/pid" 2>/dev/null)" 2>/dev/null; then _job=running; fi
  fi
  printf '"busy":%s,"job":%s,' "$_busy" "$(json_str "$_job")"
  if [ -s "$STATE_DIR/candidates.json" ] && [ "$STATE_DIR/candidates.json" -nt "$TS_DIR/keybox.xml" ]; then
    printf '"candidatesCached":true,"candidates":'; cat "$STATE_DIR/candidates.json" | tr -d '\n'; printf '}\n'
    return 0
  fi
  _inst=""; [ -s "$TS_DIR/keybox.xml" ] && _inst=$(sha "$TS_DIR/keybox.xml")
  printf '"candidatesCached":false,"candidates":['
  _first=1
  { echo "$TS_DIR/keybox.xml"; list_candidates; } | while read -r _f; do
    [ -f "$_f" ] || continue
    if validate_keybox "$_f"; then _ok=true; else _ok=false; fi
    _ep=0; [ -n "$KB_NOTAFTER" ] && _ep=$(to_epoch "$KB_NOTAFTER")
    _fs=$(sha "$_f"); _isinst=false; [ "$_fs" = "$_inst" ] && _isinst=true
    _rj=false; google_rejected "$_fs" && _rj=true
    [ "$_first" = "1" ] || printf ','
    _first=0
    printf '{"file":%s,"label":%s,"gen":%s,"valid":%s,"installed":%s,"googleRejected":%s,"expiryEpoch":%s,"reason":%s,"short":%s}' \
      "$(json_str "$_f")" "$(json_str "$(kb_label "$KB_DEVICEID")")" "${KB_GEN:-0}" "$_ok" "$_isinst" "$_rj" "$_ep" "$(json_str "$KB_REASON")" \
      "$(json_str "$( [ "$_ok" = true ] && echo "valid until $(fmt_ts "$KB_NOTAFTER")" || short_reason "$KB_REASON")")"
  done
  printf ']}\n'
}

run_env() {
  echo "Keybox Warden $(sed -n 's/^version=//p' "$GUARD_DIR/module.prop" 2>/dev/null) - environment"
  echo "  root:       $ROOT_IMPL (detected via $ROOT_SRC)"
  for __r in apatch ksu magisk; do root_installed $__r && echo "  installed:  $__r userspace present"; done
  echo "  selinux:    $(cat /proc/self/attr/current 2>/dev/null | tr -d '\0')"
  echo "  busybox:    ${BB:-none (using toybox / system tools)}"
  echo "  resetprop:  ${RESETPROP:-NOT FOUND (patch props apply via system.prop after reboot)}"
  __miss=""
  for __t in awk od base64 sha256sum md5sum stat find pgrep pkill pidof setsid nohup sed grep cut tr head; do
    if [ -n "$BB" ] && $BB --list 2>/dev/null | grep -qx "$__t"; then :
    elif command -v "$__t" >/dev/null 2>&1; then :
    else __miss="$__miss $__t"; fi
  done
  echo "  tools:      ${__miss:+MISSING:$__miss}${__miss:-all required tools available}"
  __net=""; command -v curl >/dev/null 2>&1 && __net="curl"
  [ -n "$BB" ] && $BB --list 2>/dev/null | grep -qx wget && __net="${__net:+$__net, }busybox wget"
  echo "  network:    ${__net:-none (no curl/wget: GitHub fetch + revocation refresh disabled)}"
  echo "  module:     $GUARD_DIR"
  detect_integrations
  echo "  device:     $(getprop ro.product.manufacturer) $(getprop ro.product.model) ($(getprop ro.product.device)), Android $(getprop ro.build.version.release) / SDK $(getprop ro.build.version.sdk)"
  echo "  trickystore:$( [ -d "$TS_DIR" ] && echo " ${TS_NAME:-present} ($TS_DIR)" || echo " NOT FOUND ($TS_DIR) - required for keyboxes")"
  case "$PIF_KIND" in
    inject) __pd="$PIF_NAME - Inject fork; pif.prop $( [ "$PIF_SYNC_ON" = "1" ] && echo "managed" || echo "left alone")" ;;
    fork)   __pd="$PIF_NAME - PlayIntegrityFork; read-only" ;;
    legacy) __pd="$PIF_NAME - read-only" ;;
    *)      __pd="none detected (keybox management still works)" ;;
  esac
  echo "  pif:        $__pd"
  echo "  patchsync:  $( [ "$PATCH_SYNC_ON" = "1" ] && echo "on - $PIF_PATCH from $PIF_PATCH_SRC" || echo "off$( [ "$PATCH_SYNC" = "0" ] && echo " (disabled)" || echo " (PIF config has no SECURITY_PATCH)")")"
  echo "  romspoof:   $(rom_spoof_status); cleanup $( [ "$ROM_CLEAN_ON" = "1" ] && echo on || echo off)"
  echo "  watcher:    $(daemon_running && echo "running (pid $(cat "$PIDFILE"))" || echo stopped)"
  [ "$ROOT_IMPL" = "magisk" ] && echo "  webui:      Magisk has no built-in WebUI - open it with WebUI X or KsuWebUI"
  return 0
}

run_rollback() {
  _b="$TS_DIR/keybox.xml.bak"
  if validate_keybox "$_b"; then
    log "rollback: restoring $(kb_label "$KB_DEVICEID") ($KB_REASON)"
    progress 50 "Restoring $(kb_label "$KB_DEVICEID")"
    __rl="$(kb_label "$KB_DEVICEID")"; __rn="$KB_NOTAFTER"
    install_keybox "$_b"
    [ "$KB_CHANGED" = "1" ] && kill_google
    [ "$KB_CHANGED" = "1" ] || event info "The previous keybox is already the installed one"
    [ -n "$RESULT_FILE" ] && printf 'state=rolledback\nlabel=%s\nexpiry=%s\nchanged=%s\n' "$__rl" "$(fmt_ts "$__rn")" "$KB_CHANGED" >"$RESULT_FILE"
    progress 100 "Done"
  else
    log "rollback: previous keybox not usable: $KB_REASON"
    event bad "The previous keybox can't be used: $(short_reason "$KB_REASON")"
    [ -n "$RESULT_FILE" ] && printf 'state=rollback_failed\nreason=%s\n' "$(short_reason "$KB_REASON")" >"$RESULT_FILE"
    return 1
  fi
}

case "$MODE" in
  inspect)
    [ -n "$ARG" ] || { echo "usage: $0 inspect FILE"; exit 2; }
    QUIET=1; refresh_revocation 0
    echo "Keybox: $ARG"
    if validate_keybox "$ARG" 1; then echo "RESULT: VALID - $(kb_label "$KB_DEVICEID") (gen $KB_GEN) $KB_REASON"; exit 0
    else echo "RESULT: INVALID - $KB_REASON"; exit 1; fi ;;
  json) run_json ;;
  env) run_env ;;
  daemon) run_daemon ;;
  start)
    if daemon_running; then echo "watcher already running (pid $(cat "$PIDFILE"))"
    else
      $BB setsid nohup sh "$SELF" daemon >/dev/null 2>&1 </dev/null &
      sleep 1; daemon_running && echo "watcher started (pid $(cat "$PIDFILE"))" || echo "watcher starting"
    fi ;;
  stop) stop_daemons; echo "daemon stopped" ;;
  job)
    # Start a WebUI job in the background and return immediately; the WebUI
    # polls $JOB_DIR (progress, events, result, output, exit).
    if [ -d "$JOB_DIR" ] && [ ! -f "$JOB_DIR/exit" ] && kill -0 "$(cat "$JOB_DIR/pid" 2>/dev/null)" 2>/dev/null; then
      echo busy; exit 0
    fi
    case "$ARG" in
      dry) __jm=action; __jd=1 ;;
      action|fetch|rollback|verify) __jm=$ARG; __jd=0 ;;
      *) echo "usage: $0 job action|fetch|dry|rollback|verify"; exit 2 ;;
    esac
    rm -rf "$JOB_DIR"; mkdir -p "$JOB_DIR"
    echo "$ARG" >"$JOB_DIR/kind"; date +%s >"$JOB_DIR/started"; echo "0|Starting" >"$JOB_DIR/progress"
    : >"$JOB_DIR/events"
    DRY_RUN=$__jd PROGRESS_FILE="$JOB_DIR/progress" EVENTS_FILE="$JOB_DIR/events" RESULT_FILE="$JOB_DIR/result" \
      $BB setsid nohup sh -c 'echo $$ >"$3/pid"; sh "$1" "$2" >"$3/output" 2>&1; echo $? >"$3/exit"' _ "$SELF" "$__jm" "$JOB_DIR" \
      </dev/null >/dev/null 2>&1 &
    __i=0; while [ ! -s "$JOB_DIR/pid" ] && [ "$__i" -lt 20 ]; do sleep 0.1 2>/dev/null || sleep 1; __i=$((__i + 1)); done
    echo started ;;
  rollback) with_lock run_rollback ;;
  verify) with_lock run_verify ;;
  sysprop)
    # Install-time: write system.prop for this module dir so the patch props are
    # right from the first boot after an update (nothing else is touched).
    detect_integrations
    if [ "$PATCH_SYNC_ON" = "1" ]; then
      printf 'ro.build.version.security_patch=%s\nro.vendor.build.security_patch=%s\n' "$PIF_PATCH" "$PIF_PATCH" >"$GUARD_DIR/system.prop"
      echo "security patch props -> $PIF_PATCH (from $PIF_PATCH_SRC)"
    else
      rm -f "$GUARD_DIR/system.prop"; echo "security patch props left stock"
    fi ;;
  daemon-run) MODE=daemon; with_lock run_check ;;
  *) with_lock run_check ;;
esac
