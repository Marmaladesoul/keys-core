#!/usr/bin/env bash
#
# A user's group delete (`discard_group`) is one engine step: the entries
# under the group go to the Recycle Bin (or, with no bin, or for a group
# already inside the bin, are deleted permanently), then the group and its
# subgroups go. Its plan (`discard_group_plan`) says beforehand exactly what
# the delete will do, so a client's confirmation needs no copy of the recycle
# rules. And it refuses, writing nothing, when the Recycle Bin sits inside the
# group: deleting the group would delete the bin and everything in it.
#
# What we assert, each across a fresh disk read (`rm -rf "$V.mirror"`):
#   1. bin elsewhere: G (entry e1) with subgroup S (entry e2). The plan says
#      entries=2 subgroups=1 fate=recycled and writes nothing; the delete says
#      the same; G and S are gone, e1 and e2 are in the bin.
#   2. bin inside the group, directly or two levels down, or the bin itself:
#      plan and delete both refuse with RecycleBinInsideGroup; G, the bin and
#      e1 are untouched.
#   3. no bin, none kept: fate=deleted; e1 is gone with G, and no bin appears.
#   4. group already inside the bin: fate=deleted; e1 is gone with G, the bin
#      stays.
#   5. the root: refused, nothing written.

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

# ── 1. bin elsewhere: entries recycled, groups gone ──────────────────────────
read -r V G S E1 E2 BIN < <(fresh one)
before="$("$KEYHOLE" digest "$V")"
[ "$("$KEYHOLE" discard-group "$V" "$G" --plan)" = "entries=2 subgroups=1 fate=recycled" ] \
    || fail "1" "plan: $("$KEYHOLE" discard-group "$V" "$G" --plan)"
rm -rf "$V.mirror"
[ "$("$KEYHOLE" digest "$V")" = "$before" ] || fail "1" "the plan changed the vault"
[ "$("$KEYHOLE" discard-group "$V" "$G")" = "entries=2 subgroups=1 fate=recycled" ] || fail "1" "delete output"
rm -rf "$V.mirror"
has_group "$V" "$G" && fail "1" "G survived"
has_group "$V" "$S" && fail "1" "S survived"
[ "$(entries_in "$V" "$BIN" | sort)" = "$(printf '%s\n%s' "$E1" "$E2" | sort)" ] \
    || fail "1" "the bin holds [$(entries_in "$V" "$BIN" | tr '\n' ' ')], not e1 and e2"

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

echo "PASS: a group delete recycles or deletes its entries in one step, and refuses to take the Recycle Bin, survives a fresh disk read"
