#!/usr/bin/env bash
#
# An open that has to rebuild the mirror says what became of the unresolved
# conflicts with the vault file, whose other version was in the mirror alone.
#
# With a new session key the old mirror still opens, so they are counted. With
# a new mirror key it doesn't, so they may have been lost, and the open says
# that even where there were none. An ordinary open says nothing.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
NEW_KEY="$(printf 'c%.0s' {1..64})"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $CASE: $1" >&2; exit 1; }
# What an open says of lost conflicts, with these variables set for it.
said() { env "${@:2}" "$KEYHOLE" list "$1" 2>&1 >/dev/null | sed -n 's/^note: self-heal: unresolved conflicts //p'; }
expect() { [ "$2" = "$1" ] || fail "said <$2>, not <$1>"; }

# vault <name> <conflicts>: two entries, this many of them changed both here
# and by another writer of the file.
vault() {
    V="$TMP/$1.kdbx"
    "$KEYHOLE" create "$V" >/dev/null
    for title in One Two; do "$KEYHOLE" create-entry "$V" "$title" --entry-password secret >/dev/null; done
    cp "$V" "$TMP/other.kdbx"
    for id in $("$KEYHOLE" list "$V" | awk -v n="$2" '/One|Two/ && n-- > 0 {print $1}'); do
        "$KEYHOLE" save-entry "$V" "$id" --username ours --no-save >/dev/null
        "$KEYHOLE" update-entry "$TMP/other.kdbx" "$id" --username theirs >/dev/null
    done
    cp "$TMP/other.kdbx" "$V"
    rm -rf "$TMP/other.kdbx" "$TMP/other.kdbx.mirror"
    expect "" "$(said "$V")"
    held="$("$KEYHOLE" list-conflicts "$V" | grep -cE '[0-9a-f-]{36}' || true)"
    [ "$held" = "$2" ] || fail "$held conflicts held, not $2"
}

for count in 0 1 2; do
    CASE="a new session key, $count held"
    vault "session-$count" "$count"
    want="lost: $count"
    [ "$count" != 0 ] || want=""
    expect "$want" "$(said "$V" "KEYHOLE_FIELD_KEY=$NEW_KEY")"
    # Once only: the rebuilt mirror has nothing to lose.
    expect "" "$(said "$V" "KEYHOLE_FIELD_KEY=$NEW_KEY")"
    echo "ok: $CASE"
done

CASE="a new session key, another device's version held"
vault peer 0
id="$("$KEYHOLE" list "$V" | awk '/One/ {print $1}')"
cp "$V" "$TMP/b.kdbx"
"$KEYHOLE" update-entry "$V" "$id" --username ours >/dev/null
"$KEYHOLE" update-entry "$TMP/b.kdbx" "$id" --username theirs >/dev/null
"$KEYHOLE" ingest-peer "$V" "$TMP/b.kdbx" --owner b >/dev/null
grep -q "$id" <<<"$("$KEYHOLE" list-conflicts "$V")" || fail "no conflict held"
# It comes back from that device.
expect "" "$(said "$V" "KEYHOLE_FIELD_KEY=$NEW_KEY")"
echo "ok: $CASE"

for count in 0 1; do
    CASE="a new mirror key, $count held"
    vault "mirror-$count" "$count"
    expect "may have been lost" "$(said "$V" "KEYHOLE_DB_KEY=$NEW_KEY")"
    expect "" "$(said "$V" "KEYHOLE_DB_KEY=$NEW_KEY")"
    echo "ok: $CASE"
done

echo "PASS: self-heal-lost-conflicts"
