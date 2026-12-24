#!/usr/bin/env bash
#
# Scenario: the disaster-recovery backup file, written by a device that holds
# only the backup public key and opened with nothing but the recovery code.
#
# - A new account's devices hold the backup public key, signed by the
#   recovery key; an account made without one gets it by typing its code once
#   (a wrong code is refused before anything is signed).
# - A device writes a backup from every vault it holds, after a fresh read
#   of the account's fleet document: exactly the user's own vaults go in,
#   local and synced, each with its keyfile and password, and a vault shared
#   in by a Person is left out entirely. Beside them goes the account
#   section: the fleet document, its key and its write ticket.
# - It opens on a fresh store from the recovery code alone, in a fresh
#   process: each vault, keyfile and password comes back byte for byte, and
#   each restored vault opens with its restored keyfile and password and
#   holds what it held. A large vault spans several chunks.
# - A synced vault the account's index doesn't have is refused, writing
#   nothing.
# - Another account's code, or a mistyped one, is refused before anything is
#   decrypted.
# - A file signed by a writer the recovery key's chain doesn't vouch for is
#   refused, even though it is sealed to the right key.
# - The file is sealed with suite 2, HPKE base mode with the X-Wing KEM
#   (X25519 + ML-KEM-768), its 1,120-byte encapsulation in the header. A
#   suite-1 (X25519-only) file is refused, whether its header says suite 1
#   or the format version that only ever carried it; no reader of it is
#   kept.
# - A dropped last chunk, a flipped byte in a chunk or in the header, and a
#   format version this build doesn't know are each refused, whole.
# - A writer chain of the most account replacements a record holds, each
#   signed by the identity key it replaces and naming the most survivors one
#   can (what a lost device can pad a chain with), still writes and opens:
#   the longest record the format has, carried under its 4-byte length. One
#   link more is refused. The code vouches for none of those links, so the
#   file says so and ranks at the binding's generation.
# - A lost device's file, dated far ahead, ranks below every file written
#   after the code set the backup key up again: the generation the code
#   signs, not the date a writer claims, decides which to restore.
#
# Throwaway accounts and vaults only, under $WORK.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

PW="keyhole-backup-master"
DEV="$WORK/device"
run account-fleet-create "$DEV" --name MacBook
expect "backup-key: set"
CODE="$DEV/recovery-code"
# The fleet's first vault, 'Family', is synced; the rest are local, but for
# 'mums', which a Person shares in.

# ── vaults to back up ────────────────────────────────────────────────────────
VAULTS="$WORK/vaults"
mkdir -p "$VAULTS"
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create "$VAULTS/personal.kdbx" --keyfile "$VAULTS/personal.keyfile" >/dev/null
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create-entry "$VAULTS/personal.kdbx" "Bank" \
    --username alice --entry-password "Tr0ub4dor&3" --keyfile "$VAULTS/personal.keyfile" >/dev/null
KEYHOLE_PASSWORD="$PW-family" "$KEYHOLE" create "$VAULTS/family.kdbx" --keyfile "$VAULTS/family.keyfile" >/dev/null
KEYHOLE_PASSWORD="$PW-family" "$KEYHOLE" create-entry "$VAULTS/family.kdbx" "Streaming" \
    --username bob --entry-password "correct horse" --keyfile "$VAULTS/family.keyfile" >/dev/null
KEYHOLE_PASSWORD="$PW-mums" "$KEYHOLE" create "$VAULTS/mums.kdbx" --keyfile "$VAULTS/mums.keyfile" >/dev/null
printf '%s' "$PW" >"$VAULTS/personal.password"
printf '%s' "$PW-family" >"$VAULTS/family.password"
printf '%s' "$PW-mums" >"$VAULTS/mums.password"
printf '%s' "$PW-large" >"$VAULTS/large.password"
# A large vault's worth of bytes, so the file spans more than one chunk. The
# backup's contents are opaque to the format; it carries them as they are.
head -c $((3 * 1024 * 1024 / 2)) /dev/urandom >"$VAULTS/large.kdbx"
head -c 64 /dev/urandom >"$VAULTS/large.keyfile"

digest_of() { # <vault> <keyfile> <password-file>
    rm -rf "$1.mirror"
    KEYHOLE_PASSWORD="$(cat "$3")" "$KEYHOLE" digest "$1" --keyfile "$2" 2>/dev/null
}
PERSONAL_DIGEST="$(digest_of "$VAULTS/personal.kdbx" "$VAULTS/personal.keyfile" "$VAULTS/personal.password")"
FAMILY_DIGEST="$(digest_of "$VAULTS/family.kdbx" "$VAULTS/family.keyfile" "$VAULTS/family.password")"
[ -n "$PERSONAL_DIGEST" ] && [ -n "$FAMILY_DIGEST" ] || { echo "FAIL(setup): no digests"; exit 1; }
rm -rf "$VAULTS"/*.mirror
cp -R "$VAULTS" "$WORK/originals"

# vault_arg <name> [file-stem]: name=kdbx:keyfile:password-file.
vault_arg() {
    local stem="${2:-$1}"
    echo "$1=$VAULTS/$stem.kdbx:$VAULTS/$stem.keyfile:$VAULTS/$stem.password"
}
ORIGINAL="$WORK/originals"
original() { # <name> [file-stem], as vault_arg but from the untouched copies
    local stem="${2:-$1}"
    echo "$1=$ORIGINAL/$stem.kdbx:$ORIGINAL/$stem.keyfile:$ORIGINAL/$stem.password"
}
VAULT_ARGS=(
    --vault "$(vault_arg personal)"
    --synced "$(vault_arg Family family)"
    --vault "$(vault_arg large)"
    --shared-in "$(vault_arg mums)"
)

# ── write ────────────────────────────────────────────────────────────────────
BACKUP="$WORK/Keys backup – MacBook.keysbackup"
run backup-write "$DEV" "$BACKUP" --device-name MacBook "${VAULT_ARGS[@]}"
expect "backup: written"
CHUNKS="$(field "backup chunks")"
HEADER="$(field "backup header-bytes")"
CHUNK="$(field "backup chunk-bytes")"
# Magic, versions, the code check, the X-Wing encapsulation (1,120 bytes)
# and the chunk size.
expect "backup header-bytes 1168"
[ "$CHUNKS" -ge 2 ] || { echo "FAIL: a 1.5 MiB vault should span chunks, got $CHUNKS"; exit 1; }

# Nothing a device stores opens it: the account and device keys don't name
# the recovery code, and the file carries no public key to aim at.
grep -q "$(head -c 8 "$CODE")" "$BACKUP" && { echo "FAIL: the code is in the file"; exit 1; }

# ── total loss: vaults, keyfiles and mirrors gone; restore in a fresh process
rm -rf "$VAULTS"
RESTORED="$WORK/restored"
run backup-restore "$BACKUP" "$CODE" "$RESTORED"
expect "backup: opened"
expect "backup writer-device MacBook"
expect "backup generation 0"
expect "backup vouched-by-code yes"
expect "vault personal restored local keyfile=yes password=yes"
expect "vault Family restored synced epoch=1 keyfile=yes password=yes"
expect "vault large restored local keyfile=yes password=yes"
refute_re "mums"
# Exactly the own vaults, each with its keyfile and password, and the
# account section: nothing of the shared-in vault.
EXPECTED_FILES="Family.kdbx Family.keyfile Family.password account.fleet-doc account.fleet-key large.kdbx large.keyfile large.password personal.kdbx personal.keyfile personal.password"
[ "$(ls "$RESTORED" | sort | tr '\n' ' ' | sed 's/ $//')" = "$EXPECTED_FILES" ] \
    || { echo "FAIL: the restore holds other than the own vaults:"; ls "$RESTORED"; exit 1; }
for pair in personal:personal Family:family large:large; do
    name="${pair%%:*}" stem="${pair#*:}"
    for ext in kdbx keyfile password; do
        cmp -s "$RESTORED/$name.$ext" "$ORIGINAL/$stem.$ext" \
            || { echo "FAIL: $name.$ext didn't come back byte for byte"; exit 1; }
    done
done
# The restored vaults open with the restored keyfiles and passwords, and
# hold what they held.
[ "$(digest_of "$RESTORED/personal.kdbx" "$RESTORED/personal.keyfile" "$RESTORED/personal.password")" = "$PERSONAL_DIGEST" ] \
    || { echo "FAIL: restored 'personal' doesn't open to its contents"; exit 1; }
[ "$(digest_of "$RESTORED/Family.kdbx" "$RESTORED/Family.keyfile" "$RESTORED/Family.password")" = "$FAMILY_DIGEST" ] \
    || { echo "FAIL: restored 'Family' doesn't open to its contents"; exit 1; }
# The account section: the fleet document, its key, and a write ticket for it.
expect "backup account fleet-epoch 0"
expect "backup account ticket-for-fleet-doc yes"
cmp -s "$RESTORED/account.fleet-key" "$DEV/fleet.key" \
    || { echo "FAIL: the backup's fleet key isn't the account's"; exit 1; }
[ "$(cat "$RESTORED/account.fleet-doc")" = "$(tr -d '[:space:]' <"$DEV/fleet.doc")" ] \
    || { echo "FAIL: the backup's fleet document isn't the account's"; exit 1; }

# A synced vault the account doesn't index is refused, writing nothing.
run backup-write "$DEV" "$WORK/unindexed.keysbackup" --synced "$(original mine personal)"
expect "refused: backup vault-not-indexed"
[ ! -e "$WORK/unindexed.keysbackup" ] || { echo "FAIL: a refused backup was written"; exit 1; }

# Restoring refuses to write over what is already there.
run backup-restore "$BACKUP" "$CODE" "$RESTORED"
expect "refused: restore-target-exists"

# ── the wrong code ───────────────────────────────────────────────────────────
run account-fleet-create "$WORK/other" --name Other
run backup-restore "$BACKUP" "$WORK/other/recovery-code" "$WORK/r-other"
expect "refused: backup wrong-code"
[ ! -e "$WORK/r-other" ] || { echo "FAIL: a refused restore wrote something"; exit 1; }
# A mistyped code names its group, as everywhere else.
PLAIN="$(tr -d '-' <"$CODE")"
[ "${PLAIN:5:1}" = "X" ] && SWAP=Y || SWAP=X
printf '%s' "${PLAIN:0:5}${SWAP}${PLAIN:6}" >"$WORK/typo"
run backup-restore "$BACKUP" "$WORK/typo" "$WORK/r-typo"
expect "refused: recovery-code typo group=2"

# ── a writer the recovery key doesn't vouch for ──────────────────────────────
# Sealed to the right backup key (so the code opens it), but signed by an
# account identity key that no recovery-signed link leads to.
FORGED="$WORK/forged.keysbackup"
run backup-forge-writer "$DEV" "$FORGED" --device-name MacBook --vault "$(original personal)"
expect "backup: written"
run backup-restore "$FORGED" "$CODE" "$WORK/r-forged"
expect "refused: backup writer-not-vouched"
[ ! -e "$WORK/r-forged" ] || { echo "FAIL: a forged backup wrote something"; exit 1; }

# A chain that walks the code's one link twice (the code's link, a link
# back signed by the new identity key, the code's link again) would count
# it twice; a chain may not pass an identity key twice, so it's refused.
run backup-replay-chain "$DEV" "$CODE" "$WORK/replayed" --device-name MacBook \
    --vault "$(original personal)"
expect "backup: written"
run backup-restore "$WORK/replayed" "$CODE" "$WORK/r-replayed"
expect "refused: backup writer-not-vouched"
[ ! -e "$WORK/r-replayed" ] || { echo "FAIL: a replayed chain wrote something"; exit 1; }

# The same count twice without repeating an identity key: the code replaces
# the keys, they replace themselves without it, the backup key is set up
# again (one past both), and the new record's chain links back to the first
# identity key and walks the code's first link again. Each of the code's
# links signs the generation it raises, so that link reads as raising the
# first generation, not one past the new binding's: refused.
run backup-replay-chain "$DEV" "$CODE" "$WORK/replayed-again" --device-name MacBook \
    --vault "$(original personal)" --after-set-up-again
expect "backup: written"
run backup-restore "$WORK/replayed-again" "$CODE" "$WORK/r-replayed-again"
expect "refused: backup writer-not-vouched"
[ ! -e "$WORK/r-replayed-again" ] || { echo "FAIL: a replayed set-up-again chain wrote something"; exit 1; }

# ── damage ───────────────────────────────────────────────────────────────────
SIZE="$(wc -c <"$BACKUP" | tr -d ' ')"
damaged() { # <label> <file>: restoring <file> is refused as damaged, writing nothing.
    run backup-restore "$2" "$CODE" "$WORK/r-$1"
    expect "refused: backup damaged"
    [ ! -e "$WORK/r-$1" ] || { echo "FAIL($1): a damaged backup wrote something"; exit 1; }
}

# The last chunk dropped: what is left ends on a chunk not sealed as the last.
cp "$BACKUP" "$WORK/truncated"
truncate_to "$WORK/truncated" $((HEADER + CHUNK))
damaged truncated "$WORK/truncated"
# Cut part way into the last chunk.
cp "$BACKUP" "$WORK/cut"
truncate_to "$WORK/cut" $((SIZE - 7))
damaged cut "$WORK/cut"
# A flipped byte in the first chunk, and in the last.
cp "$BACKUP" "$WORK/flip-first"
flip "$WORK/flip-first" $((HEADER + 100))
damaged flip-first "$WORK/flip-first"
cp "$BACKUP" "$WORK/flip-last"
flip "$WORK/flip-last" $((SIZE - 20))
damaged flip-last "$WORK/flip-last"
# The first chunk again in place of the second: a replay.
head -c $((HEADER + CHUNK)) "$BACKUP" >"$WORK/replayed"
head -c $((HEADER + CHUNK)) "$BACKUP" | tail -c "$CHUNK" >>"$WORK/replayed"
tail -c +$((HEADER + 2 * CHUNK + 1)) "$BACKUP" >>"$WORK/replayed"
damaged replayed "$WORK/replayed"
# A flipped byte in the encapsulated key (the header's last 1,124 bytes are
# the X-Wing encapsulation and the chunk size), which every chunk binds.
cp "$BACKUP" "$WORK/flip-enc"
flip "$WORK/flip-enc" $((HEADER - 10))
damaged flip-enc "$WORK/flip-enc"

# A header field outside what this build writes is refused by name.
cp "$BACKUP" "$WORK/newer"
flip "$WORK/newer" 9    # the format version's low byte
run backup-restore "$WORK/newer" "$CODE" "$WORK/r-newer"
expect "refused: backup newer-format"
cp "$BACKUP" "$WORK/suite"
flip "$WORK/suite" 11   # the suite id's low byte
run backup-restore "$WORK/suite" "$CODE" "$WORK/r-suite"
expect "refused: backup unknown-suite"
# A suite-1 file: X25519 alone, deleted with no reader kept. Its header
# names suite 1, or the format version before this one, which carried
# nothing else.
poke() { # <file> <offset> <byte>: set the byte at <offset>, in place.
    printf "$(printf '\\%03o' "$3")" | dd of="$1" bs=1 seek="$2" count=1 conv=notrunc 2>/dev/null
}
cp "$BACKUP" "$WORK/suite-1"
poke "$WORK/suite-1" 10 0
poke "$WORK/suite-1" 11 1
run backup-restore "$WORK/suite-1" "$CODE" "$WORK/r-suite-1"
expect "refused: backup unknown-suite"
cp "$BACKUP" "$WORK/format-1"
poke "$WORK/format-1" 8 0
poke "$WORK/format-1" 9 1
run backup-restore "$WORK/format-1" "$CODE" "$WORK/r-format-1"
expect "refused: backup unknown-suite"
[ ! -e "$WORK/r-suite-1" ] && [ ! -e "$WORK/r-format-1" ] \
    || { echo "FAIL: a suite-1 file wrote something"; exit 1; }
cp "$BACKUP" "$WORK/magic"
flip "$WORK/magic" 0
run backup-restore "$WORK/magic" "$CODE" "$WORK/r-magic"
expect "refused: backup not-a-backup"

# The untouched file still opens after all that.
run backup-restore "$BACKUP" "$CODE" "$WORK/r-again"
expect "backup: opened"

# ── the recovery key's signature on the backup key ──────────────────────────
# The stored backup key is its record: a version byte, the binding (suite,
# generation, the X-Wing public key, the composite identity key, and the
# recovery key's SLH-DSA-SHA2-128s signature, 7,856 bytes) and a chain of no
# links.
SIG_AT=$((1 + 2 + 4 + 1216 + 1984))
[ "$(wc -c <"$DEV/backup.key" | tr -d ' ')" -eq $((SIG_AT + 7856 + 2)) ] \
    || { echo "FAIL: the stored backup key isn't one SLH-DSA-signed binding"; exit 1; }
# A damaged signature, anywhere in it, vouches for nothing: no backup is
# written with it.
for at in 0 3900 7855; do
    BENT="$WORK/bent-$at"
    cp -R "$DEV" "$BENT"
    flip "$BENT/backup.key" $((SIG_AT + at))
    run backup-write "$BENT" "$WORK/bent-$at.keysbackup" --vault "$(original personal)"
    expect "refused: backup backup-key-not-vouched"
    [ ! -e "$WORK/bent-$at.keysbackup" ] || { echo "FAIL: a backup was written under a damaged signature"; exit 1; }
done
# One the length of an Ed25519 signature is no binding at all.
SHORT="$WORK/short-sig"
cp -R "$DEV" "$SHORT"
{ head -c $((SIG_AT + 64)) "$DEV/backup.key"; printf '\000\000'; } >"$SHORT/backup.key"
run backup-write "$SHORT" "$WORK/short.keysbackup" --vault "$(original personal)"
expect "refused: backup backup-key-damaged"
echo "ok: the backup key is bound by an SLH-DSA signature, and a damaged one vouches for nothing"

# ── an account made before backups: the code typed once sets the key up ─────
OLD="$WORK/old-device"
run account-fleet-create "$OLD" --name Old --without-backup-key
refute_re "backup-key"
run backup-write "$OLD" "$WORK/none.keysbackup" --vault "$(original personal)"
expect "refused: backup-key not-set-up"
run backup-setup "$OLD" "$WORK/other/recovery-code"
expect "refused: recovery-code not-this-account"
[ ! -e "$OLD/backup.key" ] || { echo "FAIL: a wrong code set a backup key up"; exit 1; }
run backup-setup "$OLD" "$OLD/recovery-code"
expect "backup-key: set"
run backup-write "$OLD" "$WORK/old.keysbackup" --vault "$(original personal)"
expect "backup: written"
run backup-restore "$WORK/old.keysbackup" "$OLD/recovery-code" "$WORK/r-old"
expect "backup vouched-by-code yes"
expect "vault personal restored local keyfile=yes password=yes"

# ── a lost device: the code sets the backup key up again ────────────────────
# The lost device keeps the account's keys and the old backup key, and dates
# its file far ahead. Typed again over the record the device holds, the code
# puts the backup key a generation past every file under the old one.
LOST="$WORK/lost-device"
cp -R "$DEV" "$LOST"
run backup-write "$LOST" "$WORK/lost.keysbackup" --device-name MacBook --written-at 4102444800 \
    --vault "$(original personal)"
expect "backup: written"
run backup-setup "$DEV" "$CODE"
expect "backup-key: set"
run backup-write "$DEV" "$WORK/after.keysbackup" --device-name MacBook \
    --synced "$(original Family family)"
expect "backup: written"
run backup-restore "$WORK/after.keysbackup" "$CODE" "$WORK/r-after"
expect "backup generation 1"
run backup-restore "$WORK/lost.keysbackup" "$CODE" "$WORK/r-lost"
expect "backup generation 0"
run backup-choose "$CODE" "$WORK/lost.keysbackup" "$WORK/after.keysbackup" "$FORGED"
expect "refused: backup $FORGED writer-not-vouched"
expect "backup choose preferred $WORK/after.keysbackup"
# Of one writer's files at one generation, the latest.
run backup-choose "$CODE" "$WORK/lost.keysbackup" "$BACKUP"
expect "backup choose preferred $WORK/lost.keysbackup"

# ── a maximal writer chain ───────────────────────────────────────────────────
# A lost device holding the account's keys can replace them itself, as often
# as the record allows, each link signed by the identity key it replaces.
# The longest such record still writes and opens; the code vouches for none
# of its links, so the file says so and gains no generation. It is as long
# as the format's longest but for each link's authorisation: the old identity
# key's composite signature (3,373 bytes) where the longest record has the
# recovery key's 4-byte generation and SLH-DSA signature (7,856), which a lost
# device can't make.
run backup-pad-chain "$DEV" "$WORK/padded.keysbackup" --links 14 --device-name MacBook \
    --vault "$(original personal)"
expect "backup chain-links 14"
[ "$(field "backup record-bytes")" -eq $(( $(field "backup record-max-bytes") - 14 * (4 + 7856 - 3373) )) ] \
    || { echo "FAIL: the padded record isn't the longest a lost device can make"; exit 1; }
expect "backup: written"
run backup-restore "$WORK/padded.keysbackup" "$CODE" "$WORK/r-padded"
expect "backup: opened"
expect "backup generation 1"
expect "backup vouched-by-code no"
expect "backup account none"
expect "vault personal restored local keyfile=yes password=yes"
run backup-pad-chain "$DEV" "$WORK/overlong.keysbackup" --links 15 --device-name MacBook \
    --vault "$(original personal)"
expect "refused: backup-key chain-too-long"
[ ! -e "$WORK/overlong.keysbackup" ] || { echo "FAIL: an overlong chain was written"; exit 1; }

echo "PASS: a backup holds exactly the user's own vaults, each with its keyfile and password, none shared in, and the account section, and opens from the recovery code alone to give them all back; wrong codes, unvouched writers, truncation, reordering, tampering and unknown versions are refused whole; the code's generation, not a writer's date, picks which to restore; it is sealed with X-Wing, a suite-1 file is refused, and the longest writer chain a record holds writes and opens"
