#!/usr/bin/env bash
#
# A user's group delete (`discard_group`) is one engine step, with KeePass's
# semantics: the group moves into the Recycle Bin whole, its subgroups and
# entries still inside it, so the folder structure survives (or, with no bin,
# or for a group already inside the bin, the group and everything under it
# are deleted permanently). Its plan (`discard_group_plan`) says beforehand exactly what
# the delete will do, so a client's confirmation needs no copy of the recycle
# rules. And it refuses, writing nothing, when the Recycle Bin sits inside the
# group: deleting the group would delete the bin and everything in it.
#
# What we assert, each across a fresh disk read (`rm -rf "$V.mirror"`):
#   1. bin elsewhere: G (entry e1) with subgroup S (entry e2). The plan says
#      entries=2 subgroups=1 fate=recycled and writes nothing; the delete says
#      the same; G sits in the bin, S still in G, e1 in G, e2 in S. Both
#      entries read as recycled (the flag AutoFill gates on), are out of a
#      live search, the AutoFill lookup and the live count, and are found
#      inside the bin. Restoring G brings the subtree back, live again.
#   2. bin inside the group, directly or two levels down, or the bin itself:
#      plan and delete both refuse with RecycleBinInsideGroup; G, the bin and
#      e1 are untouched.
#   3. no bin, none kept: fate=deleted; e1 is gone with G, and no bin appears.
#   4. group already inside the bin: fate=deleted; e1 is gone with G, the bin
#      stays.
#   5. the root: refused, nothing written.
#   6. restore where it came from: G inside P goes to the bin and back into
#      P (placement=original). If P is in the bin, or deleted for good, G is
#      restored to the top level and says so (placement=top-level).
#   7. restoring a group from inside a deleted group: S (once moved into G
#      from elsewhere) goes to the top level, not back to where it was
#      before that unrelated earlier move.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }

group_named() { "$KEYHOLE" list-groups "$1" | awk -v n="$2" '$2 == n && !seen++ {print $1}'; }
entry_named() { "$KEYHOLE" list "$1" | awk -v n="$2" '$2 == n && !seen++ {print $1}'; }
# A failed read fails the scenario rather than reading as "absent", and each
# check greps a here-string, not a pipe: under pipefail a writer killed by
# `grep -q`'s early exit would turn a match into a failed pipeline.
has_group() {
    local out
    out="$("$KEYHOLE" list-groups "$1")" || fail "keyhole" "list-groups failed"
    grep -q "^$2 " <<<"$out"
}
lists_entry() {
    local out
    out="$("$KEYHOLE" list "$1")" || fail "keyhole" "list failed"
    grep -qE "$2" <<<"$out"
}
has_bin() {
    local out
    out="$("$KEYHOLE" list-groups "$1")" || fail "keyhole" "list-groups failed"
    grep -q "\[bin\]" <<<"$out"
}
# Whether group $2 sits directly under group $3.
child_of() {
    local out
    out="$("$KEYHOLE" child-groups "$1" --parent "$3")" || fail "keyhole" "child-groups failed"
    grep -q "^$2 " <<<"$out"
}
# Uuids a search for "e" finds with bin filter $2, sorted, one per line.
search_hits() {
    local out
    out="$("$KEYHOLE" search "$1" e --bin "$2")" || fail "keyhole" "search failed"
    awk '$1 ~ /^[0-9a-f]+-[0-9a-f-]+$/ {print $1}' <<<"$out" | sort
}
lists_search() { grep -qE "$3" <<<"$(search_hits "$1" "$2")"; }
# Entries directly in group $2, one uuid per line.
entries_in() { "$KEYHOLE" list "$1" --group "$2" | awk '$1 ~ /^[0-9a-f]+-[0-9a-f-]+$/ {print $1}'; }

# A vault with a bin, group G (entry e1) and subgroup S of G (entry e2).
# Prints "<vault> <G> <S> <e1> <e2> <bin>".
fresh() {
    local v="$TMP/$1.kdbx" g s e1 e2 bin
    "$KEYHOLE" create "$v" >/dev/null
    "$KEYHOLE" ensure-bin "$v" >/dev/null
    "$KEYHOLE" create-group "$v" G >/dev/null
    g="$(group_named "$v" G)"
    "$KEYHOLE" create-group "$v" S --parent "$g" >/dev/null
    s="$(group_named "$v" S)"
    "$KEYHOLE" create-entry "$v" e1 >/dev/null
    e1="$(entry_named "$v" e1)"
    "$KEYHOLE" move-entry "$v" "$e1" --to "$g" >/dev/null
    "$KEYHOLE" create-entry "$v" e2 >/dev/null
    e2="$(entry_named "$v" e2)"
    "$KEYHOLE" move-entry "$v" "$e2" --to "$s" >/dev/null
    bin="$("$KEYHOLE" list-groups "$v" | awk '/Recycle Bin/ && !seen++ {print $1}')"
    [ -n "$bin" ] || fail "setup" "no Recycle Bin group"
    echo "$v $g $s $e1 $e2 $bin"
}

# expect_refused <case> <vault> <group> <error>: plan and delete both fail
# with <error>, and the file is unchanged.
expect_refused() {
    local case="$1" v="$2" g="$3" want="$4" before out
    before="$("$KEYHOLE" digest "$v")"
    if out="$("$KEYHOLE" discard-group "$v" "$g" --plan 2>&1)"; then
        fail "$case" "the plan did not refuse: $out"
    fi
    grep -q "$want" <<<"$out" || fail "$case" "the plan refused with [$out], not $want"
    if out="$("$KEYHOLE" discard-group "$v" "$g" 2>&1)"; then
        fail "$case" "the delete did not refuse: $out"
    fi
    grep -q "$want" <<<"$out" || fail "$case" "the delete refused with [$out], not $want"
    rm -rf "$v.mirror"
    [ "$("$KEYHOLE" digest "$v")" = "$before" ] || fail "$case" "a refused delete changed the vault"
}

# ── 1. bin elsewhere: the group moves into the bin whole ─────────────────────
read -r V G S E1 E2 BIN < <(fresh one)
"$KEYHOLE" update-entry "$V" "$E1" --url "https://bilby.example/login" >/dev/null
ROOT="$("$KEYHOLE" root-uuid "$V")"
[ "$("$KEYHOLE" live-count "$V")" = 2 ] || fail "1" "live count before: $("$KEYHOLE" live-count "$V")"
before="$("$KEYHOLE" digest "$V")"
[ "$("$KEYHOLE" discard-group "$V" "$G" --plan)" = "entries=2 subgroups=1 fate=recycled" ] \
    || fail "1" "plan: $("$KEYHOLE" discard-group "$V" "$G" --plan)"
rm -rf "$V.mirror"
[ "$("$KEYHOLE" digest "$V")" = "$before" ] || fail "1" "the plan changed the vault"
[ "$("$KEYHOLE" discard-group "$V" "$G")" = "entries=2 subgroups=1 fate=recycled" ] || fail "1" "delete output"
# Warm first: the mirror the delete wrote, before any re-read of the file.
for e in "$E1" "$E2"; do
    [ "$("$KEYHOLE" recycled "$V" "$e")" = "recycled=true" ] || fail "1 warm" "$e does not read as recycled"
done
rm -rf "$V.mirror"
child_of "$V" "$G" "$BIN" || fail "1" "G is not in the bin"
child_of "$V" "$S" "$G" || fail "1" "S is not in G"
[ "$(entries_in "$V" "$G")" = "$E1" ] || fail "1" "e1 left G"
[ "$(entries_in "$V" "$S")" = "$E2" ] || fail "1" "e2 left S"
[ -z "$(entries_in "$V" "$BIN")" ] || fail "1" "entries were moved loose into the bin"
for e in "$E1" "$E2"; do
    [ "$("$KEYHOLE" recycled "$V" "$e")" = "recycled=true" ] || fail "1" "$e does not read as recycled"
done
lists_search "$V" exclude "$E1|$E2" && fail "1" "a live search finds a binned entry"
[ "$(search_hits "$V" only)" = "$(printf '%s\n%s' "$E1" "$E2" | sort)" ] \
    || fail "1" "a search inside the bin finds [$(search_hits "$V" only | tr '\n' ' ')]"
service_out="$("$KEYHOLE" service "$V" "https://bilby.example/")" || fail "keyhole" "service failed"
grep -q "$E1" <<<"$service_out" && fail "1" "the AutoFill lookup offers a binned entry"
[ "$("$KEYHOLE" live-count "$V")" = 0 ] || fail "1" "live count after: $("$KEYHOLE" live-count "$V")"

[ "$("$KEYHOLE" restore-group "$V" "$G")" = "parent=$ROOT placement=original" ] \
    || fail "1 restore" "G did not go back where it came from"
rm -rf "$V.mirror"
child_of "$V" "$G" "$ROOT" || fail "1 restore" "G is not in ROOT"
child_of "$V" "$S" "$G" || fail "1 restore" "S is not in G"
[ "$(entries_in "$V" "$S")" = "$E2" ] || fail "1 restore" "e2 left S"
for e in "$E1" "$E2"; do
    [ "$("$KEYHOLE" recycled "$V" "$e")" = "recycled=false" ] || fail "1 restore" "$e still reads as recycled"
done
grep -q "$E1" <<<"$("$KEYHOLE" service "$V" "https://bilby.example/")" \
    || fail "1 restore" "the AutoFill lookup misses the restored entry"
[ "$("$KEYHOLE" live-count "$V")" = 2 ] || fail "1 restore" "live count: $("$KEYHOLE" live-count "$V")"

# ── 2. the bin inside the group: refused, nothing written ────────────────────
read -r V G S E1 E2 BIN < <(fresh two)
"$KEYHOLE" move-group "$V" "$BIN" --to "$G" >/dev/null
expect_refused "2: bin directly inside" "$V" "$G" RecycleBinInsideGroup
has_group "$V" "$BIN" || fail "2" "the bin went"
[ "$(entries_in "$V" "$G")" = "$E1" ] || fail "2" "e1 left G"

read -r V G S E1 E2 BIN < <(fresh two-deep)
"$KEYHOLE" move-group "$V" "$BIN" --to "$S" >/dev/null
expect_refused "2: bin two levels down" "$V" "$G" RecycleBinInsideGroup
has_group "$V" "$BIN" || fail "2 deep" "the bin went"

read -r V G S E1 E2 BIN < <(fresh two-bin)
"$KEYHOLE" recycle "$V" "$E1" >/dev/null
expect_refused "2: the bin itself" "$V" "$BIN" RecycleBinInsideGroup
[ "$(entries_in "$V" "$BIN")" = "$E1" ] || fail "2 bin" "the bin lost e1"

# ── 3. no bin, none kept: entries deleted with the group ─────────────────────
read -r V G S E1 E2 BIN < <(fresh three)
"$KEYHOLE" set-bin "$V" off --delete-bin-contents >/dev/null
[ "$("$KEYHOLE" discard-group "$V" "$G" --plan)" = "entries=2 subgroups=1 fate=deleted" ] \
    || fail "3" "plan: $("$KEYHOLE" discard-group "$V" "$G" --plan)"
"$KEYHOLE" discard-group "$V" "$G" >/dev/null
rm -rf "$V.mirror"
has_group "$V" "$G" && fail "3" "G survived"
lists_entry "$V" "$E1|$E2" && fail "3" "an entry survived"
has_bin "$V" && fail "3" "a bin appeared"

# ── 4. the group already in the bin: entries deleted, the bin stays ──────────
read -r V G S E1 E2 BIN < <(fresh four)
"$KEYHOLE" recycle-group "$V" "$G" >/dev/null
[ "$("$KEYHOLE" discard-group "$V" "$G" --plan)" = "entries=2 subgroups=1 fate=deleted" ] \
    || fail "4" "plan: $("$KEYHOLE" discard-group "$V" "$G" --plan)"
"$KEYHOLE" discard-group "$V" "$G" >/dev/null
rm -rf "$V.mirror"
has_group "$V" "$G" && fail "4" "G survived"
has_group "$V" "$BIN" || fail "4" "the bin went"
lists_entry "$V" "$E1|$E2" && fail "4" "an entry survived"

# ── 5. the root: refused ─────────────────────────────────────────────────────
read -r V G S E1 E2 BIN < <(fresh five)
"$KEYHOLE" set-bin "$V" off --delete-bin-contents >/dev/null
expect_refused "5: root" "$V" "$("$KEYHOLE" root-uuid "$V")" CycleDetected

# ── 6. restore goes back where it came from, or says it can't ───────────────
read -r V G S E1 E2 BIN < <(fresh six)
ROOT="$("$KEYHOLE" root-uuid "$V")"
"$KEYHOLE" create-group "$V" P >/dev/null
P="$(group_named "$V" P)"
"$KEYHOLE" move-group "$V" "$G" --to "$P" >/dev/null
"$KEYHOLE" discard-group "$V" "$G" >/dev/null
rm -rf "$V.mirror"   # the recorded origin must survive the file, as a second device reads it
[ "$("$KEYHOLE" restore-group "$V" "$G")" = "parent=$P placement=original" ] \
    || fail "6" "G did not go back into P"
rm -rf "$V.mirror"
child_of "$V" "$G" "$P" || fail "6" "G is not in P after a fresh read"
child_of "$V" "$S" "$G" || fail "6" "S left G"

"$KEYHOLE" discard-group "$V" "$G" >/dev/null
"$KEYHOLE" discard-group "$V" "$P" >/dev/null
[ "$("$KEYHOLE" restore-group "$V" "$G")" = "parent=$ROOT placement=top-level" ] \
    || fail "6" "with P in the bin, G was not restored to the top level as TopLevelOriginalUnavailable"
rm -rf "$V.mirror"
child_of "$V" "$G" "$ROOT" || fail "6" "G is not at the top level after a fresh read"

"$KEYHOLE" restore-group "$V" "$P" >/dev/null
"$KEYHOLE" move-group "$V" "$G" --to "$P" >/dev/null
"$KEYHOLE" discard-group "$V" "$G" >/dev/null
"$KEYHOLE" delete-group "$V" "$P" >/dev/null
[ "$("$KEYHOLE" restore-group "$V" "$G")" = "parent=$ROOT placement=top-level" ] \
    || fail "6" "with P deleted, G was not restored to the top level as TopLevelOriginalUnavailable"
rm -rf "$V.mirror"
child_of "$V" "$G" "$ROOT" || fail "6" "G is not at the top level after P was deleted"
[ "$(entries_in "$V" "$S")" = "$E2" ] || fail "6" "e2 left S"
[ "$("$KEYHOLE" recycled "$V" "$E2")" = "recycled=false" ] || fail "6" "e2 still reads as recycled"

# ── 7. restore from inside a deleted group ──────────────────────────────────
read -r V G S E1 E2 BIN < <(fresh seven)
ROOT="$("$KEYHOLE" root-uuid "$V")"
"$KEYHOLE" create-group "$V" Elsewhere >/dev/null
ELSEWHERE="$(group_named "$V" Elsewhere)"
"$KEYHOLE" move-group "$V" "$S" --to "$ELSEWHERE" >/dev/null
"$KEYHOLE" move-group "$V" "$S" --to "$G" >/dev/null
"$KEYHOLE" discard-group "$V" "$G" >/dev/null
rm -rf "$V.mirror"
[ "$("$KEYHOLE" restore-group "$V" "$S")" = "parent=$ROOT placement=top-level" ] \
    || fail "7" "S was not restored to the top level as TopLevelOriginalUnavailable"
rm -rf "$V.mirror"
child_of "$V" "$S" "$ROOT" || fail "7" "S is not at the top level after a fresh read"
child_of "$V" "$G" "$BIN" || fail "7" "G left the bin"

echo "PASS: a group delete moves the group into the Recycle Bin whole (its entries reading as recycled everywhere, restorable with its structure) or deletes it permanently in one step, and refuses to take the Recycle Bin, survives a fresh disk read"
