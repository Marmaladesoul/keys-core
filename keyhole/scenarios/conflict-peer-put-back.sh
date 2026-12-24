#!/usr/bin/env bash
#
# A value put back while another device's version is held is a choice.
#
# A and B change one username; A holds B's version. A's user then puts the
# username back to what it was before the clash. To a merge that reads as
# never changed, so B's version would replace it, unasked. The value put back
# must stand on both devices, with neither device's version lost, and what
# else B changed must still land.
#
# Read back after deleting the mirrors, from the vault files.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $CASE: $1" >&2; exit 1; }
username() { "$KEYHOLE" list "$1" | sed -n 's/.*<\(.*\)>.*/\1/p'; }
held() { grep -q "$uuid" <<<"$("$KEYHOLE" list-conflicts "$1")"; }
edit() { "$KEYHOLE" --at "$1" update-entry "$2" "$uuid" "${@:3}" >/dev/null || fail "edit"; }
# pull <at> <into> <from>
pull() { "$KEYHOLE" --at "$1" ingest-peer "$2" "$3" --owner "$(basename "$3" .kdbx)" >/dev/null || fail "pull"; }
exchange() { pull "$1" "$B" "$A"; pull "$(($1 + 1000))" "$A" "$B"; }

# clash <name> [B's other edits]: both change the username, and each holds the
# other's version.
clash() {
    A="$TMP/$1-a.kdbx"
    B="$TMP/$1-b.kdbx"
    shift
    "$KEYHOLE" create "$A" >/dev/null
    "$KEYHOLE" --at 1000000 create-entry "$A" Shared --username before >/dev/null
    uuid="$("$KEYHOLE" list "$A" | awk '/Shared/ && !seen++ {print $1}')"
    cp "$A" "$B"
    cp "$A" "$TMP/start.kdbx"
    edit 2000000 "$A" --username from-a
    edit 2100000 "$B" --username from-b "$@"
    pull 3000000 "$A" "$B"
    pull 3001000 "$B" "$A"
    held "$A" && held "$B" || fail "no conflict held"
}

# settled <username>: neither device asks, both have it and every version, from
# their files alone, and another exchange writes nothing.
settled() {
    rm -rf "$A.mirror" "$B.mirror"
    for vault in "$A" "$B"; do
        if held "$vault"; then fail "$(basename "$vault") still holds a conflict"; fi
        [ "$(username "$vault")" = "$1" ] || fail "$(basename "$vault") has <$(username "$vault")>, not <$1>"
        history="$("$KEYHOLE" history "$vault" "$uuid")"
        for value in from-a from-b; do
            grep -q "$value" <<<"$history" || fail "$(basename "$vault") lost <$value>: $history"
        done
    done
    [ "$("$KEYHOLE" digest "$A")" = "$("$KEYHOLE" digest "$B")" ] || fail "the devices differ"
    before="$(cksum <"$A") $(cksum <"$B")"
    exchange 20000000
    exchange 21000000
    [ "$before" = "$(cksum <"$A") $(cksum <"$B")" ] || fail "the files are still written"
}

CASE="put back alone"
clash alone
edit 4000000 "$A" --username before
[ "$(username "$A")" = before ] || fail "replaced by <$(username "$A")>, unasked"
exchange 5000000
settled before
echo "ok: $CASE"

CASE="put back beside another change of B's"
clash beside --title "Shared by B"
edit 4000000 "$A" --username before
[ "$(username "$A")" = before ] || fail "replaced by <$(username "$A")>, unasked"
exchange 5000000
settled before
for vault in "$A" "$B"; do
    grep -q "Shared by B" <<<"$("$KEYHOLE" list "$vault")" || fail "B's title is lost on $(basename "$vault")"
done
echo "ok: $CASE"

# B took A's changed version instead: which was meant is asked, or A's value
# put back stands, but neither device may end up apart or without a version.
CASE="B's user takes A's version"
clash taken
"$KEYHOLE" --at 3900000 resolve "$B" --entry "$uuid" --choose remote >/dev/null || fail "resolve"
edit 4000000 "$A" --username before
[ "$(username "$A")" = before ] || fail "replaced by <$(username "$A")>, unasked"
exchange 5000000
if held "$A" || held "$B"; then
    "$KEYHOLE" --at 7000000 resolve "$A" --entry "$uuid" --choose local >/dev/null || fail "resolve"
    exchange 8000000
fi
settled before
echo "ok: $CASE"

CASE="both put it back"
clash both
edit 4000000 "$A" --username before
edit 4100000 "$B" --username before
exchange 5000000
exchange 6000000
settled before
echo "ok: $CASE"

CASE="B changes it again meanwhile"
clash again
edit 4000000 "$A" --username before
edit 4100000 "$B" --username from-b-2
exchange 5000000
# Two choices, neither made knowing of the other: ask.
held "$A" && held "$B" || fail "one was taken unasked: <$(username "$A")>, <$(username "$B")>"
[ "$(username "$A")" = before ] || fail "A's is replaced"
[ "$(username "$B")" = from-b-2 ] || fail "B's is replaced"
"$KEYHOLE" --at 7000000 resolve "$A" --entry "$uuid" --choose remote >/dev/null || fail "resolve"
exchange 8000000
settled from-b-2
echo "ok: $CASE"

# Two choices that differ, as when each device resolves its own way: one
# stands on both, unasked. A knew of both versions when it put its own back.
for chosen_at in 3900000 4100000; do
    CASE="B's user keeps B's version, at $chosen_at"
    clash "choice-$chosen_at"
    "$KEYHOLE" --at "$chosen_at" resolve "$B" --entry "$uuid" --choose local >/dev/null || fail "resolve"
    edit 4000000 "$A" --username before
    [ "$(username "$A")" = before ] || fail "replaced by <$(username "$A")>, unasked"
    exchange 5000000
    settled before
    echo "ok: $CASE"
done

CASE="a third device's version, made without B's, is held too"
clash third
C="$TMP/third-c.kdbx"
cp "$TMP/start.kdbx" "$C"
edit 3500000 "$C" --username from-c
pull 3600000 "$A" "$C"
edit 4000000 "$A" --username before
[ "$(username "$A")" = before ] || fail "replaced by <$(username "$A")>, unasked"
if held "$A"; then fail "A still asks"; fi
exchange 5000000
pull 6000000 "$C" "$A"
[ "$(username "$C")" = before ] || fail "C has <$(username "$C")>"
grep -q from-c <<<"$("$KEYHOLE" history "$A" "$uuid")" || fail "C's version is lost"
settled before
echo "ok: $CASE"

CASE="a third device changed B's version further"
clash further
C="$TMP/further-c.kdbx"
cp "$B" "$C"
edit 3500000 "$C" --username from-c
pull 3600000 "$A" "$C"
edit 4000000 "$A" --username before
# Passing over B's leaves C's change to it, which is asked about in turn, as
# B's is looked at first here: owners go by name.
[ "$(username "$A")" = before ] || fail "replaced by <$(username "$A")>, unasked"
held "$A" || fail "C's version is gone unasked"
"$KEYHOLE" --at 4500000 resolve "$A" --entry "$uuid" --choose local >/dev/null || fail "resolve"
if held "$A"; then fail "A still asks"; fi
pull 6000000 "$C" "$A"
exchange 7000000
[ "$(username "$C")" = before ] || fail "C has <$(username "$C")>"
if held "$C"; then fail "C still asks"; fi
settled before
echo "ok: $CASE"

echo "PASS: conflict-peer-put-back"
