#!/usr/bin/env bash
#
# A delete the user was told goes to the Recycle Bin is never a permanent one.
# A client asks first, then deletes; a merge between the two can turn the bin
# off, or move the group being deleted into the bin, and either would make the
# same delete permanent. With `--expect-bin` the engine refuses instead,
# writing nothing, so the client can ask again.
#
# What we assert, each across a fresh disk read (`rm -rf "$V.mirror"`), and
# after a refusal in the mirror as it was left too, where a stray write would
# still be waiting to be saved (the vault's digest is unchanged in both):
#   1. bin turned off by a merge after the question: recycling the entry and
#      deleting the group are both refused with WouldDeletePermanently, and
#      the entries and the group are still there, live. Told it is permanent
#      (no `--expect-bin`), the same deletes go through.
#   2. group moved into the bin by a merge after the question: refused; the
#      group and its entry are still in the bin.
#   3. nothing changed after the question: both go to the bin.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }

# After the vault's creation, whose stamps are on the real clock.
LATER=$(( ($(date +%s) + 3600) * 1000 ))

group_named() { "$KEYHOLE" list-groups "$1" | awk -v n="$2" '$2 == n && !seen++ {print $1}'; }
entry_named() { "$KEYHOLE" list "$1" | awk -v n="$2" '$2 == n && !seen++ {print $1}'; }
# Whether a search of vault $1 with bin filter $2 lists entry $3. A failed read
# fails the scenario rather than reading as "absent".
finds() {
    local out
    out="$("$KEYHOLE" search "$1" "$4" --bin "$2")" || fail "keyhole" "search failed"
    grep -q "^$3 " <<<"$out"
}
# The rest of the arguments are a delete in vault $2: it is refused, and the
# vault is as it was, in the mirror and in the file.
expect_refusal() {
    local label="$1" v="$2" before out
    shift 2
    before="$("$KEYHOLE" digest "$v")"
    if out="$("$KEYHOLE" "$@" 2>&1)"; then fail "$label" "the delete went through: $out"; fi
    grep -q "WouldDeletePermanently" <<<"$out" || fail "$label" "refused for another reason: $out"
    [ "$("$KEYHOLE" digest "$v")" = "$before" ] || fail "$label" "a refused delete changed the mirror"
    rm -rf "$v.mirror"
    [ "$("$KEYHOLE" digest "$v")" = "$before" ] || fail "$label" "a refused delete changed the file"
}
plan_fate() {
    local out
    out="$("$KEYHOLE" discard-group "$1" "$2" --plan)" || fail "keyhole" "plan failed"
    echo "${out##*fate=}"
}

# Two copies of a vault with a bin, entry "loose" and group G holding "inside".
# Sets A, B, G, LOOSE and INSIDE.
pair() {
    A="$TMP/$1-a.kdbx" B="$TMP/$1-b.kdbx"
    "$KEYHOLE" create "$A" >/dev/null
    "$KEYHOLE" create-entry "$A" loose >/dev/null
    LOOSE="$(entry_named "$A" loose)"
    "$KEYHOLE" create-group "$A" G >/dev/null
    G="$(group_named "$A" G)"
    "$KEYHOLE" create-entry "$A" inside >/dev/null
    INSIDE="$(entry_named "$A" inside)"
    "$KEYHOLE" move-entry "$A" "$INSIDE" --to "$G" >/dev/null
    cp "$A" "$B"
    [ -n "$LOOSE" ] && [ -n "$G" ] && [ -n "$INSIDE" ] || fail "setup" "a uuid is missing"
}

# --- 1. a merge turns the bin off between the question and the delete ------
pair off
[ "$(plan_fate "$A" "$G")" = recycled ] || fail 1 "the question should promise the bin"
"$KEYHOLE" --at "$LATER" set-bin "$B" off >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
[ "$(plan_fate "$A" "$G")" = deleted ] || fail 1 "the merge should leave no bin"

expect_refusal 1 "$A" recycle "$A" "$LOOSE" --expect-bin
expect_refusal 1 "$A" discard-group "$A" "$G" --expect-bin
finds "$A" exclude "$LOOSE" loose || fail 1 "the entry is gone after a refused recycle"
finds "$A" exclude "$INSIDE" inside || fail 1 "the group's entry is gone after a refused delete"
[ "$(group_named "$A" G)" = "$G" ] || fail 1 "the group is gone after a refused delete"

"$KEYHOLE" recycle "$A" "$LOOSE" >/dev/null
"$KEYHOLE" discard-group "$A" "$G" >/dev/null
rm -rf "$A.mirror"
if finds "$A" include "$LOOSE" loose; then fail 1 "an agreed permanent delete kept the entry"; fi
if finds "$A" include "$INSIDE" inside; then fail 1 "an agreed permanent delete kept the group's entry"; fi

# --- 2. a merge moves the group into the bin between the two ---------------
pair binned
[ "$(plan_fate "$A" "$G")" = recycled ] || fail 2 "the question should promise the bin"
"$KEYHOLE" --at "$LATER" discard-group "$B" "$G" >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
[ "$(plan_fate "$A" "$G")" = deleted ] || fail 2 "the merge should put the group in the bin"

expect_refusal 2 "$A" discard-group "$A" "$G" --expect-bin
finds "$A" only "$INSIDE" inside || fail 2 "the group's entry isn't in the bin after a refused delete"

# --- 3. nothing changed: the bin keeps both --------------------------------
pair same
"$KEYHOLE" recycle "$A" "$LOOSE" --expect-bin >/dev/null
"$KEYHOLE" discard-group "$A" "$G" --expect-bin >/dev/null
rm -rf "$A.mirror"
finds "$A" only "$LOOSE" loose || fail 3 "the recycled entry isn't in the bin"
finds "$A" only "$INSIDE" inside || fail 3 "the deleted group's entry isn't in the bin"

echo "PASS: a delete promised to the bin is refused when it would be permanent, and nothing is lost"
