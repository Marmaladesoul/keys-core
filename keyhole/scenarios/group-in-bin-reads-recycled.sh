#!/usr/bin/env bash
#
# An entry under a group inside the Recycle Bin is recycled, though its own
# flags may say otherwise: KeePass deletes a folder by moving the group into
# the bin whole, and only the group moves. Every read the engine serves must
# treat such an entry as recycled: the `is_recycled` an entry read carries
# (which AutoFill gates a fill on), the `is_recycled` on every entry list row,
# a live search, the AutoFill lookup, and the live count.
#
# What we assert, warm and again across a fresh disk read
# (`rm -rf "$V.mirror"`):
#   1. interop: KeePassXC (`keepassxc-cli rmdir`) recycles Folder, holding an
#      entry and a subfolder with an entry. Opened in keyhole, Folder sits in
#      the bin with its subfolder, and both entries read as recycled.
#   2. sync, bin already shared: A deletes Folder (into the bin both copies
#      hold); B merges A. On B, Folder is in the bin and its entry recycled.
#   3. sync, bin minted by the delete: both copies start with the bin enabled
#      but no bin group (as keepassxc-cli makes a vault). A's delete mints the
#      bin; B merges A. On B, that group is the bin, Folder is in it, and its
#      entry is recycled.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
PW="keyhole-scenario-pw"
export KEYHOLE_PASSWORD="$PW"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }

# A peer's delete is stamped later than the seed: a move stamped in the same
# second as the group's creation ties at KDBX's one-second precision, and the
# merge's same-second tiebreak may keep either side.
LATER=$(( ($(date +%s) + 3600) * 1000 ))

kpxc() { printf '%s\n' "$PW" | keepassxc-cli "$1" -q "${@:2}" >/dev/null; }
seed() { printf '%s\n%s\n' "$PW" "$PW" | keepassxc-cli db-create --set-password "$1" >/dev/null 2>&1; }

group_named() { "$KEYHOLE" list-groups "$1" | awk -v n="$2" '$2 == n && !seen++ {print $1}'; }
entry_named() { "$KEYHOLE" list "$1" | awk -v n="$2" '$2 == n && !seen++ {print $1}'; }
bin_of() {
    local out
    out="$("$KEYHOLE" list-groups "$1")" || fail "keyhole" "list-groups failed"
    awk '/\[bin\]/ {print $1}' <<<"$out"
}
child_of() { # <vault> <group> <parent>
    local out
    out="$("$KEYHOLE" child-groups "$1" --parent "$3")" || fail "keyhole" "child-groups failed"
    grep -q "^$2 " <<<"$out"
}

# expect_binned <case> <vault> <folder> <url> <entry>...: the folder sits in
# the bin and every entry reads as recycled on every read path. Checked warm,
# then again from a fresh read of the file.
expect_binned() {
    local case="$1" v="$2" folder="$3" url="$4" pass bin e out
    shift 4
    for pass in warm cold; do
        [ "$pass" = cold ] && rm -rf "$v.mirror"
        bin="$(bin_of "$v")"
        [ -n "$bin" ] || fail "$case $pass" "no group is the bin"
        child_of "$v" "$folder" "$bin" || fail "$case $pass" "the folder is not in the bin"
        for e in "$@"; do
            [ "$("$KEYHOLE" recycled "$v" "$e")" = "recycled=true" ] \
                || fail "$case $pass" "$e does not read as recycled"
            out="$("$KEYHOLE" search "$v" "$("$KEYHOLE" list "$v" | awk -v u="$e" '$1 == u {print $2}')" --bin exclude)" \
                || fail "keyhole" "search failed"
            grep -q "$e" <<<"$out" && fail "$case $pass" "a live search finds $e"
            out="$("$KEYHOLE" search "$v" "$("$KEYHOLE" list "$v" | awk -v u="$e" '$1 == u {print $2}')" --bin only)" \
                || fail "keyhole" "search failed"
            grep -q "$e" <<<"$out" || fail "$case $pass" "a search inside the bin misses $e"
        done
        out="$("$KEYHOLE" recycled-entries "$v")" || fail "keyhole" "recycled-entries failed"
        [ "$out" = "$(printf '%s\n' "$@" | sort)" ] \
            || fail "$case $pass" "list rows read as recycled: [$out], want exactly [$*]"
        out="$("$KEYHOLE" service "$v" "$url")" || fail "keyhole" "service failed"
        for e in "$@"; do
            grep -q "$e" <<<"$out" && fail "$case $pass" "the AutoFill lookup offers $e"
        done
        [ "$("$KEYHOLE" live-count "$v")" = 1 ] \
            || fail "$case $pass" "live count $("$KEYHOLE" live-count "$v"), want 1 (the root entry)"
    done
    return 0
}

# ── 1. KeePassXC recycled the folder ─────────────────────────────────────────
V="$TMP/kpxc.kdbx"
seed "$V"
kpxc mkdir "$V" Folder
kpxc mkdir "$V" Folder/Sub
kpxc add "$V" Folder/numbattop --url "https://numbat.example/"
kpxc add "$V" Folder/Sub/numbatsub --url "https://numbat.example/login"
kpxc add "$V" liveroot
kpxc rmdir "$V" Folder
FOLDER="$(group_named "$V" Folder)"
SUB="$(group_named "$V" Sub)"
child_of "$V" "$SUB" "$FOLDER" || fail "1" "Sub left Folder"
expect_binned "1" "$V" "$FOLDER" "https://numbat.example/" \
    "$(entry_named "$V" numbattop)" "$(entry_named "$V" numbatsub)"

# ── 2. a peer's delete, bin already shared ───────────────────────────────────
A="$TMP/a2.kdbx"; B="$TMP/b2.kdbx"
"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" create-entry "$A" liveroot >/dev/null
"$KEYHOLE" create-group "$A" Folder >/dev/null
FOLDER="$(group_named "$A" Folder)"
"$KEYHOLE" create-entry "$A" quoll --group "$FOLDER" >/dev/null
E="$(entry_named "$A" quoll)"
"$KEYHOLE" update-entry "$A" "$E" --url "https://quoll.example/" >/dev/null
cp "$A" "$B"
[ "$("$KEYHOLE" --at "$LATER" discard-group "$A" "$FOLDER")" = "entries=1 subgroups=0 fate=recycled" ] \
    || fail "2" "A's delete did not move Folder to the bin"
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
expect_binned "2" "$B" "$FOLDER" "https://quoll.example/" "$E"

# ── 3. a peer's delete minted the bin ────────────────────────────────────────
A="$TMP/a3.kdbx"; B="$TMP/b3.kdbx"
seed "$A"
kpxc mkdir "$A" Folder
kpxc add "$A" Folder/dunnart --url "https://dunnart.example/"
kpxc add "$A" liveroot
[ -z "$(bin_of "$A")" ] || fail "3 setup" "the seed already has a bin"
cp "$A" "$B"
FOLDER="$(group_named "$A" Folder)"
E="$(entry_named "$A" dunnart)"
[ "$("$KEYHOLE" --at "$LATER" discard-group "$A" "$FOLDER")" = "entries=1 subgroups=0 fate=recycled" ] \
    || fail "3" "A's delete did not move Folder to the bin"
A_BIN="$(bin_of "$A")"
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
[ "$(bin_of "$B")" = "$A_BIN" ] || fail "3" "B's bin is [$(bin_of "$B")], not A's [$A_BIN]"
expect_binned "3" "$B" "$FOLDER" "https://dunnart.example/" "$E"

echo "PASS: entries under a group in the Recycle Bin read as recycled on every read path, from KeePassXC's own delete and across a sync, warm and after a fresh disk read"
