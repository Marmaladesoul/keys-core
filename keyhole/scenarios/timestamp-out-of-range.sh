#!/usr/bin/env bash
#
# Scenario: TIMESTAMP OUT OF RANGE — a vault whose entry carries a timestamp
# outside KDBX's range (years 0001–9999) must still save to a file that
# reopens.
#
# A KDBX4 file stores a timestamp as an i64 count of seconds since year 1,
# which can name years far past 9999 (or before year 1). If a reader accepts
# such a value and a writer then emits a form its own reader rejects, the
# first save after ingesting it replaces a readable vault with one that no
# longer opens. The seam's contract: every timestamp it holds is inside
# 0001-01-01T00:00:00Z..9999-12-31T23:59:59Z by the time it reaches a file,
# whether it came in from a file or from a client.
#
# Assertions:
#   1. FILE: a vault whose entry's expiry is 10000-01-01 (KDBX4 base64 form)
#      opens; an unrelated edit saves; a fresh re-ingest of the saved file
#      (mirror removed) succeeds and reads the expiry as 9999-12-31T23:59:59Z.
#   2. SEAM, high end: an expiry the seam is handed past 9999-12-31T23:59:59Z
#      saves, is stored by the live mirror already inside the range (at
#      9999-12-31T23:59:59.999Z, as the mirror keeps milliseconds), and reads
#      back as 9999-12-31T23:59:59Z after a re-ingest.
#   3. SEAM, low end: the same for an expiry before 0001-01-01T00:00:00Z,
#      which reads back as 0001-01-01T00:00:00Z.
#
# Fixture: far-expiry.kdbx, a keepass-core-written KDBX 4 vault with one entry
# ("Far Future") whose <Times> carries ExpiryTime 10000-01-01T00:00:00Z as
# base64 seconds, under a public test password (a test credential, not a
# secret).

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
HERE="$(cd "$(dirname "$0")" && pwd)"
FIXTURE="$HERE/fixtures/far-expiry.kdbx"
export KEYHOLE_PASSWORD="keyhole-far-expiry-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# KDBX's range, in ms since the Unix epoch.
KDBX_MAX_MS=253402300799000   # 9999-12-31T23:59:59Z
# The mirror keeps milliseconds (a file holds whole seconds), so its top is
# the range's last millisecond.
MIRROR_MAX_MS=253402300799999 # 9999-12-31T23:59:59.999Z
KDBX_MIN_MS=-62135596800000   # 0001-01-01T00:00:00Z
YEAR_10000_MS=253402300800000 # 10000-01-01T00:00:00Z, one second past the max
BEFORE_YEAR_ONE_MS=-62135596801000 # one second before the min

fail() { echo "FAIL($1): $2"; exit 1; }

# The entry's expiry as a fresh process reads it from the FILE (mirror gone).
expiry_from_disk() {
    rm -rf "$1.mirror"
    "$KEYHOLE" times "$1" "$2" 2>&1 | sed -n 's/^expires_at=//p'
}

# Fail unless a fresh process can open the file at all.
assert_reopens() {
    rm -rf "$2.mirror"
    out="$("$KEYHOLE" list "$2" 2>&1)" || fail "$1" "the saved vault no longer opens: $out"
}

# ── 1: a far-future expiry read from a file ──
V="$TMP/file.kdbx"
cp "$FIXTURE" "$V"
uuid="$("$KEYHOLE" list "$V" | awk '/Far Future/ {print $1}')"
[ -n "$uuid" ] || fail file "fixture entry not found"
out="$("$KEYHOLE" --at 1000000 update-entry "$V" "$uuid" --username edited 2>&1)" \
    || fail file "an unrelated edit failed to save: $out"
assert_reopens file "$V"
got="$(expiry_from_disk "$V" "$uuid")"
[ "$got" = "$KDBX_MAX_MS" ] || fail file "expiry read back as '$got', expected $KDBX_MAX_MS"

# ── 2 + 3: an out-of-range expiry handed to the seam ──
check_seam() {
    local leg="$1" given="$2" expected="$3" in_mirror="$4"
    local v="$TMP/$leg.kdbx"
    "$KEYHOLE" create "$v" >/dev/null
    "$KEYHOLE" --at 1000000 create-entry "$v" "E" >/dev/null
    local id
    id="$("$KEYHOLE" list "$v" | awk '/ E$/ {print $1}')"
    [ -n "$id" ] || fail "$leg" "entry not found"
    out="$("$KEYHOLE" --at 2000000 save-entry "$v" "$id" --expires-at "$given" 2>&1)" \
        || fail "$leg" "save failed: $out"
    case "$out" in *"(changed"*) ;; *) fail "$leg" "setting the expiry should save: $out" ;; esac
    got="$("$KEYHOLE" times "$v" "$id" | sed -n 's/^expires_at=//p')"
    [ "$got" = "$in_mirror" ] || fail "$leg" "the mirror holds '$got', expected $in_mirror"
    assert_reopens "$leg" "$v"
    got="$(expiry_from_disk "$v" "$id")"
    [ "$got" = "$expected" ] || fail "$leg" "expiry read back as '$got', expected $expected"
}
check_seam seam-high "$YEAR_10000_MS" "$KDBX_MAX_MS" "$MIRROR_MAX_MS"
check_seam seam-low "$BEFORE_YEAR_ONE_MS" "$KDBX_MIN_MS" "$KDBX_MIN_MS"

echo "PASS timestamp-out-of-range"
