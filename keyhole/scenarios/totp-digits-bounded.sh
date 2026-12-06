#!/usr/bin/env bash
#
# TOTP parameters come from vault data, so a code length outside 6..=10 must
# come back as a refusal, not a trap, on every path a client reads the length
# from. Covers both: an `otpauth://` URI's `digits=`, and KeePassXC's
# `TOTP Seed` + `TOTP Settings` (`<period>;<digits>`) pair.
#
# Each case is written to the vault, the mirror is dropped, and a fresh
# keyhole process re-ingests the .kdbx before asking for the code — so the
# value under test is the one that round-tripped through the file, as it
# would arrive from an import or a sync peer.
#
# The secret is RFC 6238's SHA-1 key ("12345678901234567890"); at T=59 its
# 8-digit code is 94287082 and its full 31-bit truncation 1094287082.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
V="$TMP/totp.kdbx"

RFC6238_SEED="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
T59_MS=59000
# What `keyhole` exits with on an ordinary error; a Rust panic exits 101.
ERROR_EXIT=1

"$KEYHOLE" create "$V" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$V" "E" --username u >/dev/null
uuid="$("$KEYHOLE" list "$V" | awk '$2 == "E" && !seen++ {print $1}')"

set_field() { "$KEYHOLE" set-field "$V" "$uuid" "$1" "$2" >/dev/null; rm -rf "$V.mirror"; }

expect_code() { # field expected-code
    local got
    got="$("$KEYHOLE" --at "$T59_MS" totp "$V" "$uuid" "$1")"
    [ "$got" = "code=$2" ] || { echo "FAIL: $1 gave [$got], want code=$2"; exit 1; }
}

expect_refused() { # field case-label
    local out rc=0
    out="$("$KEYHOLE" --at "$T59_MS" totp "$V" "$uuid" "$1" 2>"$TMP/err")" || rc=$?
    [ "$rc" = "$ERROR_EXIT" ] \
        || { echo "FAIL: $2 exited $rc, want $ERROR_EXIT (a refusal, not a panic)"; cat "$TMP/err"; exit 1; }
    [ -z "$out" ] || { echo "FAIL: $2 printed [$out] instead of refusing"; exit 1; }
    grep -q 'refused' "$TMP/err" || { echo "FAIL: $2 failed for another reason:"; cat "$TMP/err"; exit 1; }
}

# --- 1. otpauth:// URI ----------------------------------------------------
set_field otp "otpauth://totp/x?secret=$RFC6238_SEED&digits=8"
expect_code otp 94287082
set_field otp "otpauth://totp/x?secret=$RFC6238_SEED&digits=10"
expect_code otp 1094287082
for d in 5 11 32 4294967295; do
    set_field otp "otpauth://totp/x?secret=$RFC6238_SEED&digits=$d"
    expect_refused otp "otpauth digits=$d"
done

# --- 2. KeePassXC TOTP Seed + TOTP Settings -------------------------------
set_field "TOTP Seed" "$RFC6238_SEED"
set_field "TOTP Settings" "30;8"
expect_code "TOTP Seed" 94287082
set_field "TOTP Settings" "30;10"
expect_code "TOTP Seed" 1094287082
for d in 5 11 32 4294967295; do
    set_field "TOTP Settings" "30;$d"
    expect_refused "TOTP Seed" "TOTP Settings 30;$d"
done

echo "PASS: TOTP digits outside 6..=10 are refused on both the otpauth and KeePassXC paths"
