#!/bin/sh
# Focused regression test: Google BASIC verdicts/rejections are scoped to the
# environment (PIF fingerprint, DISI, patches, TrickyStore targets) in which
# they were recorded, and the JSON status diffs the current environment
# against the last setup that Google confirmed as STRONG.
# Run: sh tools/test_env_verdict.sh
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." 2>/dev/null && pwd)
SCRIPT="$ROOT/common/keybox_guard.sh"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/kbw-envtest.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT INT TERM

STATE="$TMP/state"; TS="$TMP/tricky_store"; PIFMOD="$TMP/pifmod"; CANON="$TMP/pif.prop"
mkdir -p "$STATE" "$TS" "$PIFMOD" "$TMP/none" || exit 1

cat >"$PIFMOD/module.prop" <<'EOF'
id=playintegrityfix
name=Play Integrity Fix [INJECT]
version=v4.9-inject-s
EOF
cat >"$CANON" <<'EOF'
FINGERPRINT=google/bluejay_beta/bluejay:CANARY/ZP11.261120.006/17159518:user/release-keys
MANUFACTURER=Google
MODEL=Pixel 6a
SECURITY_PATCH=2026-12-05
DEVICE_INITIAL_SDK_INT=32
spoofBuild=true
EOF
cp "$CANON" "$PIFMOD/pif.prop"
printf '%s\n' 'com.google.android.gms!' 'com.android.vending!' 'com.google.android.gsf!' >"$TS/target.txt"
printf '%s\n' 'system=prop' 'boot=2026-12-05' 'vendor=2026-12-05' >"$TS/security_patch.txt"
printf '%s' 'dummy-keybox-for-sha' >"$TS/keybox.xml"
SHA=$(sha256sum "$TS/keybox.xml" 2>/dev/null | cut -d' ' -f1)
[ -n "$SHA" ] || { echo "FAIL: sha256sum unavailable"; exit 1; }

FAIL=0
note() { echo "- $*"; }
fail() { echo "FAIL: $*"; FAIL=1; }

run_json() {
  GUARD_STATE_DIR="$STATE" GUARD_TS_DIR="$TS" GUARD_PIF_MODULE_DIR="$PIFMOD" \
    GUARD_PIF_CANON="$CANON" GUARD_INBOX_GLOBS="$TMP/none/*.xml" GUARD_NO_NET=1 \
    sh "$SCRIPT" json 2>/dev/null
}

note "json exposes a current environment id"
OUT=$(run_json)
ENV=$(printf '%s' "$OUT" | sed -n 's/.*"env":"\([0-9a-f]\{32\}\)".*/\1/p' | head -n 1)
[ -n "$ENV" ] || fail "json has no 32-hex env field: $OUT"

note "rejection recorded under a different environment does not demote the key"
printf '%s %s %s %s\n' "$SHA" 1700000000 00000000000000000000000000000000 DummyKB >"$STATE/google_rejected"
OUT=$(run_json)
case "$OUT" in *'"googleRejected":false'*) ;; *) fail "other-env rejection still counts: $OUT" ;; esac

note "legacy unscoped rejection does not demote the key"
printf '%s %s %s\n' "$SHA" 1700000000 DummyKB >"$STATE/google_rejected"
OUT=$(run_json)
case "$OUT" in *'"googleRejected":false'*) ;; *) fail "legacy rejection still counts: $OUT" ;; esac

note "rejection recorded under the current environment demotes the key"
[ -n "$ENV" ] && printf '%s %s %s %s\n' "$SHA" 1700000000 "$ENV" DummyKB >"$STATE/google_rejected"
OUT=$(run_json)
case "$OUT" in *'"googleRejected":true'*) ;; *) fail "same-env rejection ignored: $OUT" ;; esac

note "json diffs current environment against the last STRONG baseline"
cat >"$STATE/last_strong.env" <<EOF
LS_ENV_ID='00000000000000000000000000000000'
LS_FP='google/comet_beta/comet:CANARY/ZP11.261120.006/17159518:user/release-keys'
LS_DISI='34'
LS_PATCH='2026-12-05'
LS_TS_PATCH='system=prop;boot=2026-12-05;vendor=2026-12-05'
LS_TARGETS=''
LS_KB_SHA='$SHA'
LS_KB_LABEL='DummyKB'
LS_EPOCH='1700000000'
EOF
OUT=$(run_json)
case "$OUT" in *comet*'->'*bluejay*|*comet*bluejay*) ;; *) fail "envDiff lacks fingerprint donor change: $OUT" ;; esac
case "$OUT" in *'34'*'32'*) ;; *) fail "envDiff lacks DISI change: $OUT" ;; esac

if [ "$FAIL" = 0 ]; then echo "PASS: env-scoped verdict behaviour"; else echo "FAILED"; exit 1; fi
