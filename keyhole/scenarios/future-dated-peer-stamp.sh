#!/usr/bin/env bash
#
# Scenario: a change made on this device beats what it replaces even when
# what it replaces is dated in the FUTURE.
#
# A replica whose clock runs ahead (or one that lies about its clock) stamps
# its changes far in the future. Every replica adopts that stamp with the
# change it dates. Last-writer-wins compares stamps, so a later change
# stamped with the honest "now" loses to it on every sync: a deleted entry
# comes back, a rename or a move is undone, the bin switches itself back.
#
# What must hold: a local change over a future-dated one is stamped after it,
# so it wins on every replica. Inbound stamps are adopted as they
# are (clamping each to the local clock would leave replicas disagreeing).
#
# Each leg: B makes a future-dated change, A takes it, A changes the same
# thing at the real time, and both sync. A's change must stand on both
# replicas after a close and a fresh read of each file. Leg "third-replica"
# has A take an honestly dated edit from a third copy in between. Leg
# "conflict" pins that a clash the user resolves stays settled; the merge's
# ancestry decides that one, not the stamp. Leg "ceiling" dates B's change at
# the last second a KDBX file can hold, where there is no later stamp to take:
# the vault must still save, reopen and converge, and a delete (which wins a
# tie) must still stand.

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

FAR_MS=32472144000000         # 2999-01-01T00:00:00Z
KDBX_MAX_MS=253402300799000   # 9999-12-31T23:59:59Z

failures=0
fail() { echo "FAIL($1): $2"; failures=$((failures + 1)); }
die() { echo "FAIL(setup $1): $2"; exit 1; }

k() { "$KEYHOLE" "$@" 2>&1; }
digest() { k digest "$1"; }
group_id() { k list-groups "$1" | awk -v n="$2" '$2 == n && !seen++ {print $1}'; }
group_name() { k list-groups "$1" | awk -v u="$2" '$1 == u {print $2}'; }
bin_state() { k inspect "$1" | awk -F: '/recycle bin:/ {gsub(/ /,"",$2); print $2}'; }
has_entry() { k list "$1" | grep "$2" >/dev/null; }
has_child() { k child-groups "$1" --parent "$2" | grep "$3" >/dev/null; }
in_group() { k list "$1" --group "$3" | grep "$2" >/dev/null; }

# A fresh vault pair in A and B, holding the entry $entry in the group $home,
# beside the group $other.
new_pair() {
    A="$TMP/$1-a.kdbx"
    B="$TMP/$1-b.kdbx"
    k create "$A" >/dev/null
    k create-group "$A" Home >/dev/null
    k create-group "$A" Other >/dev/null
    home="$(group_id "$A" Home)"
    other="$(group_id "$A" Other)"
    k create-entry "$A" "E" --username base --group "$home" >/dev/null
    entry="$(k list "$A" | awk '/<base>/ && !seen++ {print $1}')"
    [ -n "$home" ] && [ -n "$other" ] && [ -n "$entry" ] || die "$1" "vault not set up"
    cp "$A" "$B"
}

# A takes B's vault.
a_takes_b() { k ingest-peer "$A" "$B" --owner device-b >/dev/null || die "$1" "A could not take B"; }

# Both sync, twice over so a change that keeps coming back has the chance to,
# then each is closed and read afresh from its file.
sync_and_reopen() {
    for _ in 1 2; do
        k ingest-peer "$B" "$A" --owner device-a >/dev/null || die "$1" "B could not take A"
        a_takes_b "$1"
    done
    rm -rf "$A.mirror" "$B.mirror"
    local da db
    da="$(digest "$A")" || die "$1" "A does not reopen: $da"
    db="$(digest "$B")" || die "$1" "B does not reopen: $db"
    [ "$da" = "$db" ] || fail "$1" "replicas diverged"
}

# ── a delete ──
new_pair delete
k --at "$FAR_MS" update-entry "$B" "$entry" --username far >/dev/null
a_takes_b delete
k list "$A" | grep '<far>' >/dev/null || die delete "A did not take B's edit"
k delete-entry "$A" "$entry" >/dev/null
sync_and_reopen delete
for v in "$A" "$B"; do
    has_entry "$v" "$entry" && fail delete "the deleted entry came back on $(basename "$v")"
done

# ── a delete after a move: the move dates the entry too, not only its place ──
new_pair moved-delete
k --at "$FAR_MS" move-entry "$B" "$entry" --to "$other" >/dev/null
a_takes_b moved-delete
in_group "$A" "$entry" "$other" || die moved-delete "A did not take B's move"
k delete-entry "$A" "$entry" >/dev/null
sync_and_reopen moved-delete
for v in "$A" "$B"; do
    has_entry "$v" "$entry" && fail moved-delete "the deleted entry came back on $(basename "$v")"
done

# ── the same, after a third copy's edit: A takes that edit, and still knows the
# later time the move gave the entry ──
new_pair third-replica
C="$TMP/third-replica-c.kdbx"
cp "$A" "$C"
k --at "$FAR_MS" move-entry "$B" "$entry" --to "$other" >/dev/null
a_takes_b third-replica
in_group "$A" "$entry" "$other" || die third-replica "A did not take B's move"
k update-entry "$C" "$entry" --username third >/dev/null
k ingest-peer "$A" "$C" --owner device-c >/dev/null || die third-replica "A could not take C"
k list "$A" | grep '<third>' >/dev/null || die third-replica "A did not take C's edit"
k delete-entry "$A" "$entry" >/dev/null
sync_and_reopen third-replica
for v in "$A" "$B"; do
    has_entry "$v" "$entry" && fail third-replica "the deleted entry came back on $(basename "$v")"
done

# ── emptying the bin of an entry another device recycled ──
new_pair empty-bin
k --at "$FAR_MS" recycle "$B" "$entry" >/dev/null
a_takes_b empty-bin
[ "$(k recycled "$A" "$entry")" = "recycled=true" ] || die empty-bin "A did not take B's recycle"
k empty-bin "$A" >/dev/null
sync_and_reopen empty-bin
for v in "$A" "$B"; do
    has_entry "$v" "$entry" && fail empty-bin "the purged entry came back on $(basename "$v")"
done

# ── a delete of the whole group ──
new_pair group-delete
k --at "$FAR_MS" update-entry "$B" "$entry" --username far >/dev/null
a_takes_b group-delete
k list "$A" | grep '<far>' >/dev/null || die group-delete "A did not take B's edit"
k delete-group "$A" "$home" >/dev/null
sync_and_reopen group-delete
for v in "$A" "$B"; do
    has_entry "$v" "$entry" && fail group-delete "the deleted entry came back on $(basename "$v")"
    [ -z "$(group_name "$v" "$home")" ] || fail group-delete "the deleted group came back on $(basename "$v")"
done

# ── a group rename ──
new_pair rename
k --at "$FAR_MS" rename-group "$B" "$home" FarName >/dev/null
a_takes_b rename
[ "$(group_name "$A" "$home")" = FarName ] || die rename "A did not take B's rename"
k rename-group "$A" "$home" Mine >/dev/null
sync_and_reopen rename
for v in "$A" "$B"; do
    got="$(group_name "$v" "$home")"
    [ "$got" = Mine ] || fail rename "the group is '$got' on $(basename "$v"), not 'Mine'"
done

# ── a group move ──
new_pair group-move
k --at "$FAR_MS" move-group "$B" "$home" --to "$other" >/dev/null
a_takes_b group-move
has_child "$A" "$other" "$home" || die group-move "A did not take B's move"
root="$(k root-uuid "$A")"
k move-group "$A" "$home" --to "$root" >/dev/null || die group-move "A could not move the group back"
sync_and_reopen group-move
for v in "$A" "$B"; do
    has_child "$v" "$root" "$home" || fail group-move "the group is not back at the top level on $(basename "$v")"
done

# ── a group move, after both made the same one ──
new_pair same-move
k --at "$FAR_MS" move-group "$B" "$home" --to "$other" >/dev/null
k move-group "$A" "$home" --to "$other" >/dev/null
a_takes_b same-move
has_child "$B" "$other" "$home" || die same-move "B's move did not save"
has_child "$A" "$other" "$home" || die same-move "A's move did not save"
root="$(k root-uuid "$A")"
k move-group "$A" "$home" --to "$root" >/dev/null || die same-move "A could not move the group back"
sync_and_reopen same-move
for v in "$A" "$B"; do
    has_child "$v" "$root" "$home" || fail same-move "the group is not back at the top level on $(basename "$v")"
done

# ── an entry move ──
new_pair entry-move
k --at "$FAR_MS" move-entry "$B" "$entry" --to "$other" >/dev/null
a_takes_b entry-move
in_group "$A" "$entry" "$other" || die entry-move "A did not take B's move"
k move-entry "$A" "$entry" --to "$home" >/dev/null
sync_and_reopen entry-move
for v in "$A" "$B"; do
    in_group "$v" "$entry" "$home" || fail entry-move "the entry is not in Home on $(basename "$v")"
done

# ── recycle, then restore ──
new_pair recycle
k --at "$FAR_MS" move-entry "$B" "$entry" --to "$other" >/dev/null
a_takes_b recycle
in_group "$A" "$entry" "$other" || die recycle "A did not take B's move"
k recycle "$A" "$entry" >/dev/null
sync_and_reopen recycle
for v in "$A" "$B"; do
    [ "$(k recycled "$v" "$entry")" = "recycled=true" ] || fail recycle "the entry left the bin on $(basename "$v")"
done
k restore "$B" "$entry" >/dev/null
sync_and_reopen restore
for v in "$A" "$B"; do
    in_group "$v" "$entry" "$other" || fail restore "the entry is not back in Other on $(basename "$v")"
done

# ── the recycle-bin switch ──
new_pair bin
k --at "$FAR_MS" set-bin "$B" off >/dev/null
a_takes_b bin
[ "$(bin_state "$A")" = disabled ] || die bin "A did not take B's switch"
k set-bin "$A" on >/dev/null
sync_and_reopen bin
for v in "$A" "$B"; do
    [ "$(bin_state "$v")" = enabled ] || fail bin "the bin switched itself off again on $(basename "$v")"
done

# ── a clash the user resolves ──
new_pair conflict
k update-entry "$A" "$entry" --username mine >/dev/null
k --at "$FAR_MS" update-entry "$B" "$entry" --username far >/dev/null
a_takes_b conflict
k list-conflicts "$A" | grep "$entry" >/dev/null || die conflict "the clash did not park on A"
k resolve "$A" --entry "$entry" --choose local >/dev/null || die conflict "resolve failed"
sync_and_reopen conflict
for v in "$A" "$B"; do
    k list "$v" | grep '<mine>' >/dev/null || fail conflict "the chosen value is not live on $(basename "$v")"
    k list-conflicts "$v" | grep "$entry" >/dev/null \
        && fail conflict "the settled clash parked again on $(basename "$v")"
done

# ── the last second a file can hold ──
new_pair ceiling
k --at "$KDBX_MAX_MS" update-entry "$B" "$entry" --username far >/dev/null
k --at "$KDBX_MAX_MS" rename-group "$B" "$home" FarName >/dev/null
k --at "$KDBX_MAX_MS" set-bin "$B" off >/dev/null
a_takes_b ceiling
k list "$A" | grep '<far>' >/dev/null || die ceiling "A did not take B's edit"
[ "$(group_name "$A" "$home")" = FarName ] || die ceiling "A did not take B's rename"
[ "$(bin_state "$A")" = disabled ] || die ceiling "A did not take B's switch"
k delete-entry "$A" "$entry" >/dev/null || fail ceiling "the delete did not save"
k rename-group "$A" "$home" Mine >/dev/null || fail ceiling "the rename did not save"
k set-bin "$A" on >/dev/null || fail ceiling "the switch did not save"
sync_and_reopen ceiling
for v in "$A" "$B"; do
    has_entry "$v" "$entry" && fail ceiling "the deleted entry came back on $(basename "$v")"
done

[ "$failures" -eq 0 ] || exit 1
echo "PASS: a local change beats the future-dated stamp it replaces, on every replica"
