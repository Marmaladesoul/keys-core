#!/usr/bin/env bash
#
# Scenario: KeePass 2's own login-code fields are read, and withheld.
#
# KeePass 2 keeps a TOTP secret in one of four custom fields, named for how
# the value is written (`TimeOtp-Secret`, `-Hex`, `-Base32`, `-Base64`), with
# `TimeOtp-Length`, `-Period` and `-Algorithm` beside it, and an HOTP secret
# in the same four under `HmacOtp-`.
#
# What must hold: an entry with any of the TOTP four reads as having a code,
# and the code is the right one; an HOTP secret makes no such claim; and an
# old version's listing withholds all eight, protected or not, while plain
# settings still show. Every read is after the mirror is dropped, so it is of
# what the file holds.
#
# Codes are RFC 6238's test vectors at T=59.
# The secret is the RFC's published one, so the secret scan is told to pass it.

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
V="$TMP/otp.kdbx"
T59_MS=59000

SECRET="12345678901234567890"
SECRET_HEX="3132333435363738393031323334353637383930"
SECRET_BASE32="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" # gitleaks:allow
SECRET_BASE64="MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=" # gitleaks:allow
SECRET_SHA256="${SECRET}123456789012"

failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
die() { echo "FAIL(setup): $*"; exit 1; }

# A new entry named $1; its uuid goes in $entry.
new_entry() {
    "$KEYHOLE" create-entry "$V" "$1" --username "$1" >/dev/null || die "create $1"
    entry="$("$KEYHOLE" list "$V" | awk -v n="<$1>" 'index($0, n) && !seen++ {print $1}')"
    [ -n "$entry" ] || die "no entry $1"
}
set_field() { "$KEYHOLE" set-field "$V" "$entry" "$@" >/dev/null || die "set $1"; }
drop_mirror() { rm -rf "$V.mirror"; }

expect_code() { # field code
    local got
    got="$("$KEYHOLE" --at "$T59_MS" totp "$V" "$entry" "$1" 2>&1)"
    [ "$got" = "code=$2" ] || fail "$1 gave [$got], want code=$2"
}
expect_has_totp() { # true|false label
    local got
    got="$("$KEYHOLE" has-totp "$V" "$entry" 2>&1)"
    [ "$got" = "has_totp=$1" ] || fail "$2: [$got], want has_totp=$1"
}

"$KEYHOLE" create "$V" >/dev/null || die "create"

# ── each encoding of the TOTP secret, with a companion setting ──
i=0
while read -r field value; do
    i=$((i + 1))
    new_entry "totp$i"
    set_field "$field" "$value" --protected
    set_field TimeOtp-Length 8
    drop_mirror
    expect_has_totp true "$field"
    expect_code "$field" 94287082
done <<PAIRS
TimeOtp-Secret $SECRET
TimeOtp-Secret-Hex $SECRET_HEX
TimeOtp-Secret-Base32 $SECRET_BASE32
TimeOtp-Secret-Base64 $SECRET_BASE64
PAIRS

# ── the other settings ──
new_entry sha256
set_field TimeOtp-Secret "$SECRET_SHA256"
set_field TimeOtp-Length 8
set_field TimeOtp-Algorithm HMAC-SHA-256
drop_mirror
expect_code TimeOtp-Secret 46119246
set_field TimeOtp-Algorithm HMAC-MD5
drop_mirror
"$KEYHOLE" --at "$T59_MS" totp "$V" "$entry" TimeOtp-Secret >"$TMP/out" 2>"$TMP/err" \
    && fail "an algorithm we can't follow still gave $(cat "$TMP/out")"
grep refused >/dev/null "$TMP/err" || fail "an unknown algorithm failed for another reason: $(cat "$TMP/err")"

# ── several secrets: the one KeePass takes, whichever the reader starts from ──
new_entry several
set_field TimeOtp-Secret ""
set_field TimeOtp-Secret-Base32 MZXW6
set_field TimeOtp-Secret-Hex "$SECRET_HEX"
set_field TimeOtp-Length 8
drop_mirror
expect_code TimeOtp-Secret-Hex 94287082
expect_code TimeOtp-Secret-Base32 94287082

# ── HOTP: withheld, but no TOTP code ──
new_entry hotp
set_field HmacOtp-Secret "$SECRET"
drop_mirror
expect_has_totp false HmacOtp-Secret

# ── an old version's listing ──
new_entry old
for kind in TimeOtp HmacOtp; do
    set_field "$kind-Secret" "$SECRET"
    set_field "$kind-Secret-Hex" "$SECRET_HEX"
    set_field "$kind-Secret-Base32" "$SECRET_BASE32"
    set_field "$kind-Secret-Base64" "$SECRET_BASE64"
done
set_field TimeOtp-Period 30
"$KEYHOLE" update-entry "$V" "$entry" --username newer >/dev/null || die "edit"
drop_mirror
listing="$("$KEYHOLE" history "$V" "$entry" --fields)" || die "history: $listing"
for kind in TimeOtp HmacOtp; do
    for suffix in "" -Hex -Base32 -Base64; do
        grep " $kind-Secret$suffix withheld\$" >/dev/null <<<"$listing" \
            || fail "$kind-Secret$suffix is not withheld from an old version"
    done
done
for secret in "$SECRET" "$SECRET_HEX" "$SECRET_BASE32" "$SECRET_BASE64"; do
    grep -F -- "=$secret" >/dev/null <<<"$listing" && fail "an old version's listing shows a secret"
done
grep ' TimeOtp-Period=30$' >/dev/null <<<"$listing" || fail "a plain setting no longer shows"

[ "$failures" -eq 0 ] || exit 1
echo "PASS: KeePass 2's login-code fields give the right codes and are withheld from old versions"
