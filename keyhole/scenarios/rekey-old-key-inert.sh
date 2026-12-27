#!/usr/bin/env bash
#
# Scenario: "vault re-key rotates the master key so the OLD password is
# inert and the NEW one opens the vault, with contents byte-preserved" —
# the engine half of the revoke / lost-device / share-revoke primitive.
#
# Re-key is the load-bearing data-safety operation behind every "make the
# old key stop working" path, so it gets the harshest honest test keyhole
# can mount: every open is a FRESH process over a wiped mirror, forcing a
# real ingest from disk. The persistent mirror would otherwise answer
# "does it open?" from carried-over state, not the on-disk key — so the
# only truthful "did the KDBX really re-encrypt on disk?" is
# `rm -rf "$VAULT.mirror"` + a fresh keyhole process re-ingesting.
#
# Assertions:
#   1. after re-key, the OLD password no longer opens the vault;
#   2. the NEW password does;
#   3. the content digest is unchanged (entries/groups/fields preserved);
#   4. teeth — a re-key attempt under the WRONG current password fails
#      closed: it does NOT rotate (the on-disk envelope is opened under
#      the current password first), leaving OLD still working and the
#      attempted new password inert;
#   5. a password change killed part-way, at every point before the file is
#      replaced and straight after, on a password-only vault and on one with
#      a keyfile: exactly one of the two passwords opens the file, the vault
#      goes on from there with that one, and an edit that was never saved
#      reaches the file. Asked for again, the change completes. The keyfile
#      is needed throughout.
#
# Self-contained: drives keyhole's own create / create-entry / digest /
# inspect — no keepassxc-cli.

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
OLD="keyhole-old-master-pw"
NEW="keyhole-new-master-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
VAULT="$TMP/scenario.kdbx"

# Honest "does the kdbx open under password $1?" — force a fresh ingest
# from disk by wiping the persistent mirror first.
opens_with() {
    rm -rf "$VAULT.mirror"
    KEYHOLE_PASSWORD="$1" "$KEYHOLE" inspect "$VAULT" >/dev/null 2>&1
}

# Content digest of the on-disk vault as unlocked under password $1 —
# a fresh-ingest read so it reflects disk, not carried-over mirror state.
# The digest covers user-visible content (fields, group tree, icons,
# recycle-bin state) and excludes timestamps/history, so it is the right
# "contents preserved across re-key" oracle (the master-key-changed stamp
# re-key writes is a timestamp and does not perturb it).
digest_with() {
    rm -rf "$VAULT.mirror"
    KEYHOLE_PASSWORD="$1" "$KEYHOLE" digest "$VAULT" 2>/dev/null
}

# --- seed: a vault created + populated under the OLD password --------
# The create alone doesn't establish a mirror; the first mutation
# ingests + saves, recording a signature that matches disk.
KEYHOLE_PASSWORD="$OLD" "$KEYHOLE" create "$VAULT" >/dev/null \
    || { echo "FAIL: could not create seed vault"; exit 1; }
KEYHOLE_PASSWORD="$OLD" "$KEYHOLE" create-group "$VAULT" "Logins" >/dev/null \
    || { echo "FAIL: could not seed group"; exit 1; }
KEYHOLE_PASSWORD="$OLD" "$KEYHOLE" create-entry "$VAULT" "Secret" \
    --username alice --entry-password "Tr0ub4dor&3" >/dev/null \
    || { echo "FAIL: could not seed entry under the old password"; exit 1; }

# Sanity + baseline: the seed vault opens under OLD, not under NEW, and
# we capture its content digest to compare across the re-key.
opens_with "$OLD"  || { echo "FAIL: seed vault doesn't open under its own password"; exit 1; }
opens_with "$NEW"  && { echo "FAIL: seed vault opens under the NEW password before re-key"; exit 1; }
baseline="$(digest_with "$OLD")"
[ -n "$baseline" ] || { echo "FAIL: could not capture baseline digest"; exit 1; }

# --- the operation under test: re-key OLD -> NEW ---------------------
KEYHOLE_PASSWORD="$OLD" KEYHOLE_NEW_PASSWORD="$NEW" "$KEYHOLE" rekey "$VAULT" >/dev/null \
    || { echo "FAIL: rekey verb errored"; exit 1; }

# 1 + 2: the OLD password is now inert; the NEW one opens the vault.
if opens_with "$OLD"; then
    echo "FAIL: OLD password still opens the vault after re-key — old key not inert"
    exit 1
fi
if ! opens_with "$NEW"; then
    echo "FAIL: NEW password does not open the vault after re-key — re-key lost the key"
    exit 1
fi

# 3: contents preserved — same digest, and the entry is still there.
after="$(digest_with "$NEW")"
if [ "$after" != "$baseline" ]; then
    echo "FAIL: content digest changed across re-key (before=$baseline after=$after)"
    exit 1
fi
rm -rf "$VAULT.mirror"
listing="$(KEYHOLE_PASSWORD="$NEW" "$KEYHOLE" list "$VAULT" 2>/dev/null)"
printf '%s\n' "$listing" | grep 'Secret' >/dev/null \
    || { echo "FAIL: the 'Secret' entry did not survive the re-key"; exit 1; }

echo "note: re-key rotated OLD->NEW; old key inert, new key opens, digest preserved ($baseline)"

# --- teeth: a WRONG current password must NOT re-key (fail closed) ---
# The engine opens the on-disk envelope under the supplied current
# password FIRST, so a wrong one can never rotate the vault. Attempt a
# re-key with a bogus current password toward an attacker-chosen new one.
WRONG="keyhole-wrong-current-DELIBERATELY-WRONG"
ATTACKER="keyhole-attacker-new-pw"
set +e
out="$(KEYHOLE_PASSWORD="$WRONG" KEYHOLE_NEW_PASSWORD="$ATTACKER" "$KEYHOLE" rekey "$VAULT" 2>&1)"
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
    echo "FAIL: re-key under the WRONG current password reported SUCCESS — it must fail closed"
    echo "$out" | sed 's/^/    /'
    exit 1
fi

# After the refused attempt the key must be untouched: NEW still opens
# (the legitimate re-key above), the attacker's chosen password does not.
if ! opens_with "$NEW"; then
    echo "FAIL: a refused wrong-current-password re-key broke access under the NEW password"
    exit 1
fi
if opens_with "$ATTACKER"; then
    echo "FAIL: the vault was re-keyed to the attacker's password despite a wrong current password"
    exit 1
fi

# --- 5: a password change killed part-way ----------------------------
fail() { echo "FAIL: $CASE: $*"; exit 1; }
# The keyfile the vault needs: "" for none.
KEYFILE=""
kh() {
    local password="$1"
    shift
    if [ -n "$KEYFILE" ]; then set -- --keyfile "$KEYFILE" "$@"; fi
    KEYHOLE_PASSWORD="$password" KEYHOLE_NEW_PASSWORD="$NEW" "$KEYHOLE" "$@"
}
# $1 dies as told by the rest, changing the password with an edit unsaved.
change_password() {
    local vault="$1"
    shift
    if [ -n "$KEYFILE" ]; then set -- --new-keyfile "$KEYFILE" "$@"; fi
    kh "$OLD" rekey "$vault" --edit "Unsaved" "$@"
}
# What a client asks of each password it holds: does it open this vault's file?
file_opens_with() { [ "$(kh "$1" verify-identity "$2" --expect "$ROOT" 2>/dev/null)" = match ]; }

# After a death: which password opens $1, and does the vault go on from there?
# Leaves the answer in OPENS.
goes_on_from() {
    local vault="$1" listing title
    if file_opens_with "$OLD" "$vault"; then
        file_opens_with "$NEW" "$vault" && fail "both passwords open the file"
        OPENS="$OLD"
    else
        file_opens_with "$NEW" "$vault" || fail "neither password opens the file"
        OPENS="$NEW"
    fi
    listing="$(kh "$OPENS" list "$vault" 2>&1)" || fail "the local copy didn't open: $listing"
    grep -F Unsaved <<<"$listing" >/dev/null || fail "the unsaved edit is gone: $listing"
    kh "$OPENS" flush "$vault" >/dev/null || fail "the unsaved edit couldn't be saved"
    rm -rf "$vault.mirror"
    listing="$(kh "$OPENS" list "$vault" 2>&1)" || fail "the file didn't open afresh: $listing"
    for title in Original Unsaved; do
        grep -F "$title" <<<"$listing" >/dev/null || fail "the file lacks $title: $listing"
    done
}

# Die at every point of a change on the vault at $1, each from the same start.
die_everywhere() {
    local start="$1" shape="$CASE" point=1 vault
    ROOT="$(kh "$OLD" root-uuid "$start")" || fail "root-uuid"
    while :; do
        CASE="$shape, killed at key request $point"
        vault="$TMP/killed-$point.kdbx"
        cp -p "$start" "$vault"
        cp -R "$start.mirror" "$vault.mirror"
        change_password "$vault" --die-at "$point" >/dev/null 2>&1 && break
        goes_on_from "$vault"
        [ "$OPENS" = "$OLD" ] || fail "the file changed before it was written"
        point=$((point + 1))
    done
    [ "$point" -ge 2 ] || fail "it was never killed"
    file_opens_with "$NEW" "$vault" || fail "a change left to finish didn't"

    CASE="$shape, killed once the file was written"
    vault="$TMP/killed-written.kdbx"
    cp -p "$start" "$vault"
    cp -R "$start.mirror" "$vault.mirror"
    change_password "$vault" --die-once-written >/dev/null 2>&1 && fail "it finished"
    goes_on_from "$vault"
    [ "$OPENS" = "$NEW" ] || fail "the file wasn't written"

    CASE="$shape, killed and asked for again"
    vault="$TMP/again.kdbx"
    cp -p "$start" "$vault"
    cp -R "$start.mirror" "$vault.mirror"
    change_password "$vault" --die-at 1 >/dev/null 2>&1 && fail "it finished"
    change_password "$vault" >/dev/null || fail "the second try was refused"
    goes_on_from "$vault"
    [ "$OPENS" = "$NEW" ] || fail "the second try didn't take"
    POINTS=$((point - 1))
    CASE="$shape"
}

for shape in password-only keyfile; do
    CASE="$shape"
    START="$TMP/$shape.kdbx"
    if [ "$shape" = keyfile ]; then KEYFILE="$TMP/vault.keyx"; fi
    kh "$OLD" create "$START" >/dev/null || fail "create"
    kh "$OLD" create-entry "$START" Original >/dev/null || fail "seed"
    rm -rf "$TMP"/killed-* "$TMP"/again*
    die_everywhere "$START"
done
# The keyfile is still needed, with the password that opens the file.
kept="$KEYFILE" KEYFILE=""
file_opens_with "$NEW" "$TMP/again.kdbx" && fail "the keyfile is no longer needed"
KEYFILE="$kept"
echo "note: a change killed at $POINTS points before its write, and after it, left one password"

echo "PASS: re-key makes the old key inert and the new key open (contents preserved); a wrong current password fails closed without rotating; a change cut short anywhere leaves one password and the unsaved edit"
