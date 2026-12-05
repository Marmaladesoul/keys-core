#!/usr/bin/env bash
#
# Scenario: the disaster-recovery backup file, written by a device that holds
# only the backup public key and opened with nothing but the recovery code.
#
# - A new account's devices hold the backup public key, signed by the
#   recovery key; an account made without one gets it by typing its code once
#   (a wrong code is refused before anything is signed).
# - A backup written from vaults and their keyfiles opens on a fresh store
#   from the recovery code alone, in a fresh process: each vault and keyfile
#   comes back byte for byte, and the restored vault opens with its keyfile
#   and holds what it held. A large vault spans several chunks.
# - Another account's code, or a mistyped one, is refused before anything is
#   decrypted.
# - A file signed by a writer the recovery key's chain doesn't vouch for is
#   refused, even though it is sealed to the right key.
# - A dropped last chunk, a flipped byte in a chunk or in the header, and a
#   format version this build doesn't know are each refused, whole.
# - A lost device's file, dated far ahead, ranks below every file written
#   after the code set the backup key up again: the generation the code
#   signs, not the date a writer claims, decides which to restore.
#
# Throwaway accounts and vaults only, under $WORK.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

PW="keyhole-backup-master"
DEV="$WORK/device"
run account-create "$DEV"
expect "backup-key: set"
CODE="$DEV/recovery-code"

# ── vaults to back up ────────────────────────────────────────────────────────
VAULTS="$WORK/vaults"
mkdir -p "$VAULTS"
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create "$VAULTS/personal.kdbx" --keyfile "$VAULTS/personal.keyfile" >/dev/null
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create-entry "$VAULTS/personal.kdbx" "Bank" \
    --username alice --entry-password "Tr0ub4dor&3" --keyfile "$VAULTS/personal.keyfile" >/dev/null
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create "$VAULTS/family.kdbx" --keyfile "$VAULTS/family.keyfile" >/dev/null
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create-entry "$VAULTS/family.kdbx" "Streaming" \
    --username bob --entry-password "correct horse" --keyfile "$VAULTS/family.keyfile" >/dev/null
# A large vault's worth of bytes, so the file spans more than one chunk. The
# backup's contents are opaque to the format; it carries them as they are.
head -c $((3 * 1024 * 1024 / 2)) /dev/urandom >"$VAULTS/large.kdbx"
head -c 64 /dev/urandom >"$VAULTS/large.keyfile"

digest_of() { # <vault> <keyfile>
    rm -rf "$1.mirror"
    KEYHOLE_PASSWORD="$PW" "$KEYHOLE" digest "$1" --keyfile "$2" 2>/dev/null
}
PERSONAL_DIGEST="$(digest_of "$VAULTS/personal.kdbx" "$VAULTS/personal.keyfile")"
FAMILY_DIGEST="$(digest_of "$VAULTS/family.kdbx" "$VAULTS/family.keyfile")"
[ -n "$PERSONAL_DIGEST" ] && [ -n "$FAMILY_DIGEST" ] || { echo "FAIL(setup): no digests"; exit 1; }
rm -rf "$VAULTS"/*.mirror
cp -R "$VAULTS" "$WORK/originals"

VAULT_ARGS=(
    --vault "personal=$VAULTS/personal.kdbx:$VAULTS/personal.keyfile"
    --vault "family=$VAULTS/family.kdbx:$VAULTS/family.keyfile"
    --vault "large=$VAULTS/large.kdbx:$VAULTS/large.keyfile"
)

# ── write ────────────────────────────────────────────────────────────────────
BACKUP="$WORK/Keys backup – MacBook.keysbackup"
run backup-write "$DEV" "$BACKUP" --device-name MacBook "${VAULT_ARGS[@]}"
expect "backup: written vaults=3"
CHUNKS="$(field "backup chunks")"
HEADER="$(field "backup header-bytes")"
CHUNK="$(field "backup chunk-bytes")"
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
expect "vault personal restored"
expect "vault family restored"
expect "vault large restored"
for name in personal family large; do
    cmp -s "$RESTORED/$name.kdbx" "$WORK/originals/$name.kdbx" \
        || { echo "FAIL: $name.kdbx didn't come back byte for byte"; exit 1; }
    cmp -s "$RESTORED/$name.keyfile" "$WORK/originals/$name.keyfile" \
        || { echo "FAIL: $name.keyfile didn't come back byte for byte"; exit 1; }
done
# The restored vaults open with the restored keyfiles and hold what they held.
[ "$(digest_of "$RESTORED/personal.kdbx" "$RESTORED/personal.keyfile")" = "$PERSONAL_DIGEST" ] \
    || { echo "FAIL: restored 'personal' doesn't open to its contents"; exit 1; }
[ "$(digest_of "$RESTORED/family.kdbx" "$RESTORED/family.keyfile")" = "$FAMILY_DIGEST" ] \
    || { echo "FAIL: restored 'family' doesn't open to its contents"; exit 1; }

# Restoring refuses to write over what is already there.
run backup-restore "$BACKUP" "$CODE" "$RESTORED"
expect "refused: restore-target-exists"

# ── the wrong code ───────────────────────────────────────────────────────────
run account-create "$WORK/other"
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
run backup-forge-writer "$DEV" "$FORGED" --device-name MacBook \
    --vault "personal=$WORK/originals/personal.kdbx:$WORK/originals/personal.keyfile"
expect "backup: written vaults=1"
run backup-restore "$FORGED" "$CODE" "$WORK/r-forged"
expect "refused: backup writer-not-vouched"
[ ! -e "$WORK/r-forged" ] || { echo "FAIL: a forged backup wrote something"; exit 1; }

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
# A flipped byte in the encapsulated key (the header's last 36 bytes are the
# key and the chunk size), which every chunk binds.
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
cp "$BACKUP" "$WORK/magic"
flip "$WORK/magic" 0
run backup-restore "$WORK/magic" "$CODE" "$WORK/r-magic"
expect "refused: backup not-a-backup"

# The untouched file still opens after all that.
run backup-restore "$BACKUP" "$CODE" "$WORK/r-again"
expect "backup: opened"

# ── an account made before backups: the code typed once sets the key up ─────
OLD="$WORK/old-device"
run account-create "$OLD" --without-backup-key
refute_re "backup-key"
run backup-write "$OLD" "$WORK/none.keysbackup" \
    --vault "personal=$WORK/originals/personal.kdbx:$WORK/originals/personal.keyfile"
expect "refused: backup-key not-set-up"
run backup-setup "$OLD" "$WORK/other/recovery-code"
expect "refused: recovery-code not-this-account"
[ ! -e "$OLD/backup.key" ] || { echo "FAIL: a wrong code set a backup key up"; exit 1; }
run backup-setup "$OLD" "$OLD/recovery-code"
expect "backup-key: set"
run backup-write "$OLD" "$WORK/old.keysbackup" \
    --vault "personal=$WORK/originals/personal.kdbx:$WORK/originals/personal.keyfile"
expect "backup: written vaults=1"
run backup-restore "$WORK/old.keysbackup" "$OLD/recovery-code" "$WORK/r-old"
expect "backup vouched-by-code yes"
expect "vault personal restored"

# ── a lost device: the code sets the backup key up again ────────────────────
# The lost device keeps the account's keys and the old backup key, and dates
# its file far ahead. Typed again over the record the device holds, the code
# puts the backup key a generation past every file under the old one.
LOST="$WORK/lost-device"
cp -R "$DEV" "$LOST"
run backup-write "$LOST" "$WORK/lost.keysbackup" --device-name MacBook --written-at 4102444800 \
    --vault "personal=$WORK/originals/personal.kdbx:$WORK/originals/personal.keyfile"
expect "backup: written vaults=1"
run backup-setup "$DEV" "$CODE"
expect "backup-key: set"
run backup-write "$DEV" "$WORK/after.keysbackup" --device-name MacBook \
    --vault "family=$WORK/originals/family.kdbx:$WORK/originals/family.keyfile"
expect "backup: written vaults=1"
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

echo "PASS: a backup opens from the recovery code alone and gives back every vault and keyfile; wrong codes, unvouched writers, truncation, reordering, tampering and unknown versions are refused whole; the code's generation, not a writer's date, picks which to restore"
