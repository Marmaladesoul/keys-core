#!/usr/bin/env bash
#
# Scenario: a held conflict doesn't give away a login-code secret.
#
# A login-code secret is a secret whether or not the file protects the field
# that holds it, and some apps don't. A conflict's payload carries both sides'
# custom fields for the resolver to show, so it must withhold such a field by
# name, as an old version's listing does. A field that only one side protects
# must be withheld from both, or the other side gives it away, and so must one
# that only an old version protects.
#
# What must hold: every login-code name reads as withheld on both sides, so do
# a field one side protects and one an old version protects, a plain field
# still shows, and a secret withheld from the payload is whole in the file once
# the conflict is resolved. The last read is after the mirror is dropped.
#
# The secret is RFC 6238's published one, so the secret scan is told to pass
# it, and the codes are that RFC's test vectors at T=59.

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/a.kdbx"
B="$TMP/b.kdbx"
T59_MS=59000

SECRET="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" # gitleaks:allow
LOGIN_CODE_NAMES=(
    otp TOTP OTPAuth "TOTP Seed"
    TimeOtp-Secret TimeOtp-Secret-Hex TimeOtp-Secret-Base32 TimeOtp-Secret-Base64
    HmacOtp-Secret HmacOtp-Secret-Hex HmacOtp-Secret-Base32 HmacOtp-Secret-Base64
)

failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
die() { echo "FAIL(setup): $*"; exit 1; }
quietly() { "$@" >"$TMP/out" 2>&1 || die "$*: $(cat "$TMP/out")"; }

quietly "$KEYHOLE" create "$A"
quietly "$KEYHOLE" --at 1000000 create-entry "$A" E --username u0
entry="$("$KEYHOLE" list "$A" | awk '/E/ && !seen++ {print $1}')"
[ -n "$entry" ] || die "no entry"
for name in "${LOGIN_CODE_NAMES[@]}"; do
    quietly "$KEYHOLE" --at 1100000 set-field "$A" "$entry" "$name" "$SECRET"
done
quietly "$KEYHOLE" --at 1100000 set-field "$A" "$entry" plain shown
quietly "$KEYHOLE" --at 1100000 set-field "$A" "$entry" pin on-a
quietly "$KEYHOLE" --at 1100000 set-field "$A" "$entry" once was-protected --protected
quietly "$KEYHOLE" --at 1200000 set-field "$A" "$entry" once now-plain
cp "$A" "$B"

quietly "$KEYHOLE" --at 2000000 update-entry "$A" "$entry" --username uA
quietly "$KEYHOLE" --at 2100000 update-entry "$B" "$entry" --username uB
quietly "$KEYHOLE" --at 2100000 set-field "$B" "$entry" pin on-b --protected
quietly "$KEYHOLE" --at 3000000 ingest-peer "$A" "$B" --owner b

payload="$("$KEYHOLE" show-conflict "$A" --entry "$entry" --fields)" || die "show-conflict: $payload"
for side in local remote; do
    for name in "${LOGIN_CODE_NAMES[@]}"; do
        grep -xF "  $side $name withheld" >/dev/null <<<"$payload" \
            || fail "$name isn't withheld on the $side side"
    done
    grep -xF "  $side pin withheld" >/dev/null <<<"$payload" \
        || fail "a field the remote side protects isn't withheld on the $side side"
    grep -xF "  $side once withheld" >/dev/null <<<"$payload" \
        || fail "a field an old version protects isn't withheld on the $side side"
    grep -xF "  $side plain=shown" >/dev/null <<<"$payload" \
        || fail "a plain field no longer shows on the $side side"
done
grep -F "$SECRET" >/dev/null <<<"$payload" && fail "the payload shows a secret"

quietly "$KEYHOLE" --at 4000000 resolve "$A" --entry "$entry" --choose remote
rm -rf "$A.mirror"
got="$("$KEYHOLE" --at "$T59_MS" totp "$A" "$entry" "TOTP Seed" 2>&1)"
[ "$got" = "code=287082" ] || fail "after resolving, the secret gave [$got], want code=287082"

[ "$failures" -eq 0 ] || exit 1
echo "PASS: a held conflict withholds login-code secrets and fields protected on one side or in an old version"
