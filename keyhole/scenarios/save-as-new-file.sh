#!/usr/bin/env bash
#
# Scenario: SAVE AS A NEW FILE — a vault whose .kdbx is gone lives on in its
# mirror, and `save-as` writes it to a new file. Every other save takes its
# crypto envelope from the file it is about to replace, so none can write one
# that doesn't exist: this one mints the envelope.
#
# Assertions:
#   1. FILE GONE → an ordinary verb can't open the vault, and `save-as` still
#      writes it: a fresh process re-ingesting only the new file sees the
#      entry, and the same content digest (passwords included).
#   2. SAME VAULT → the new file carries the same root-group UUID, and opens
#      under the password given and no other.
#   3. SAME KDF SETTINGS → non-default settings survive, so peers holding the
#      old ones still accept the new file: the original merges into it and it
#      merges into the original, with no approval.
#   4. AN OWED EDIT TRAVELS → an edit the mirror never got to its file is in
#      the new one, and the mirror owes nothing afterwards: once the new file
#      is put at the vault's path, opening it needs no reconcile. Saved as
#      a copy instead (`--copy`), the edit is in the copy and still owed: it
#      lands on the vault's own file once that is back.
#   5. NEVER OVER A FILE → a path holding a file is refused and its bytes
#      are untouched, whether that is another vault, this vault, or not a
#      vault at all; nothing is left beside it.
#   6. KEYFILE KEPT → a keyfile vault saved with its keyfile needs both
#      factors to open; the password alone doesn't do.
#   7. KDBX3 → a KDBX3 vault becomes KDBX4 with its AES-KDF rounds kept.
#
# Self-contained: keyhole's own verbs and the vendored KDBX3 fixture;
# throwaway vaults only.

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
HERE="$(cd "$(dirname "$0")" && pwd)"
KDBX3_FIXTURE="$HERE/fixtures/kdbx3-minimal.kdbx"
# The fixture's password — a public test credential.
KDBX3_PASSWORD='tëst pässwörd 🔑/\'
export KEYHOLE_PASSWORD="keyhole-save-as-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

VAULT="$TMP/vault.kdbx"
NEW="$TMP/new.kdbx"
ORIGINAL="$TMP/original.kdbx"

fail() { echo "FAIL: $*"; exit 1; }
field() { tr '\t' '\n' <"$1" | sed -n "s/^$2=//p"; }

# --- seed: an entry with a password, at KDF settings that aren't a fresh
#     vault's default ------------------------------------------------------
"$KEYHOLE" create "$VAULT" >/dev/null || fail "create"
"$KEYHOLE" create-entry "$VAULT" "Alpha Login" --username alpha --entry-password alpha-secret >/dev/null \
    || fail "seed"
"$KEYHOLE" set-kdf "$VAULT" --argon2-memory-mib 32 --argon2-iterations 3 >/dev/null || fail "set-kdf"
rm -rf "$VAULT.mirror"
"$KEYHOLE" list "$VAULT" >"$TMP/seed.out" || fail "warm the mirror"
grep -q "Alpha Login" "$TMP/seed.out" || fail "no seeded entry"
root="$("$KEYHOLE" root-uuid "$VAULT")" || fail "root-uuid"
digest="$("$KEYHOLE" digest "$VAULT")" || fail "digest"
"$KEYHOLE" kdf "$VAULT" >"$TMP/kdf.before" || fail "kdf"
cp "$VAULT" "$ORIGINAL"

# --- 1: the file is gone; save-as writes it from the mirror -------------
rm "$VAULT"
"$KEYHOLE" list "$VAULT" >/dev/null 2>&1 && fail "a vault with no file opened"
"$KEYHOLE" save-as "$VAULT" "$NEW" >"$TMP/as.out" 2>&1 || { cat "$TMP/as.out"; fail "save-as with the file gone"; }
[ -d "$NEW.mirror" ] && fail "save-as made a mirror for the new path — the re-ingest below would prove nothing"
"$KEYHOLE" list "$NEW" >"$TMP/new.out" || fail "the new file doesn't open"
grep -q "Alpha Login" "$TMP/new.out" || fail "the entry is missing from the new file"
[ "$("$KEYHOLE" digest "$NEW")" = "$digest" ] || fail "the new file's content digest differs"
echo "note: a vault with no file was written to a new one, contents intact"

# --- 2: same vault, only under this password ----------------------------
"$KEYHOLE" verify-identity "$NEW" --expect "$root" >/dev/null || fail "the new file is a different vault"
KEYHOLE_PASSWORD="not-the-password" "$KEYHOLE" verify-identity "$NEW" --expect "$root" >/dev/null 2>&1 \
    && fail "the new file opened under another password"
echo "note: the new file is the same vault, under the password given"

# --- 3: same KDF settings, so both directions merge unapproved ----------
"$KEYHOLE" kdf "$NEW" >"$TMP/kdf.after" || fail "kdf of the new file"
cmp -s "$TMP/kdf.before" "$TMP/kdf.after" \
    || { diff "$TMP/kdf.before" "$TMP/kdf.after"; fail "the new file's KDF settings differ"; }
"$KEYHOLE" ingest-peer "$NEW" "$ORIGINAL" >/dev/null || fail "the original no longer merges into the new file"
"$KEYHOLE" ingest-peer "$ORIGINAL" "$NEW" >/dev/null || fail "the new file doesn't merge into the original"
echo "note: KDF settings kept; the original and the new file still merge"

# --- 4: an owed edit travels, and is no longer owed ---------------------
cp "$ORIGINAL" "$VAULT"
"$KEYHOLE" list "$VAULT" >/dev/null || fail "put the file back"
# The file becomes another vault's under an open engine, so this edit's save
# is refused and the edit stays owed in the mirror.
"$KEYHOLE" create "$TMP/stranger.kdbx" >/dev/null || fail "create the stranger"
cp "$TMP/stranger.kdbx" "$VAULT"
KEYHOLE_SKIP_OPEN_SYNC=1 "$KEYHOLE" create-entry "$VAULT" "Owed Login" >/dev/null 2>&1 \
    && fail "the owed edit reached a file"
rm "$VAULT"
COPY="$TMP/copy.kdbx"
"$KEYHOLE" save-as --copy "$VAULT" "$COPY" >/dev/null || fail "save-as --copy with an edit owed"
"$KEYHOLE" list "$COPY" >"$TMP/copy.out" || fail "the copy doesn't open"
grep -q "Owed Login" "$TMP/copy.out" || fail "the owed edit isn't in the copy"
# The same mirror twice over: one whose file comes back, one that moves on.
BACK="$TMP/back.kdbx"
cp -R "$VAULT.mirror" "$BACK.mirror"
cp "$ORIGINAL" "$BACK"
state="$(KEYHOLE_SKIP_OPEN_SYNC=1 "$KEYHOLE" persistence-state "$BACK" 2>/dev/null)" || fail "open after the copy"
[[ "$state" == *"dirty=true"* ]] || fail "writing a copy settled the edit owed to the vault's own file (got: $state)"
"$KEYHOLE" list "$BACK" >/dev/null 2>&1 || fail "the vault's own file came back and won't open"
rm -rf "$BACK.mirror"
"$KEYHOLE" list "$BACK" >"$TMP/back.out" || fail "re-ingest the vault's own file"
grep -q "Owed Login" "$TMP/back.out" || fail "the owed edit never reached the vault's own file"
echo "note: a copy holds the owed edit and leaves it owed to the vault's own file"

OWED="$TMP/owed.kdbx"
"$KEYHOLE" save-as "$VAULT" "$OWED" >/dev/null || fail "save-as with an edit owed"
"$KEYHOLE" list "$OWED" >"$TMP/owed.out" || fail "the new file doesn't open"
grep -q "Owed Login" "$TMP/owed.out" || fail "the owed edit isn't in the new file"
mv "$OWED" "$VAULT"
state="$("$KEYHOLE" persistence-state "$VAULT" 2>"$TMP/settled.err")" || fail "open at the new file"
[[ "$state" == *"dirty=false"* ]] || fail "the mirror still owes a write (got: $state)"
grep -q "reconciled" "$TMP/settled.err" && fail "the mirror doesn't correspond to the file it just wrote"
echo "note: an owed edit is in the new file, and the mirror corresponds to it"

# --- 5: never over a file -----------------------------------------------
printf 'not a vault' >"$TMP/notes.txt"
for target in "$TMP/stranger.kdbx" "$ORIGINAL" "$TMP/notes.txt"; do
    cp "$target" "$TMP/before"
    ls -A "$TMP" | grep -v '^refused.out$' >"$TMP.ls-before"
    "$KEYHOLE" save-as "$VAULT" "$target" >"$TMP/refused.out" 2>&1 && fail "save-as replaced $target"
    cmp -s "$TMP/before" "$target" || fail "the refused save-as changed $target"
    ls -A "$TMP" | grep -v '^refused.out$' >"$TMP.ls-after"
    cmp -s "$TMP.ls-before" "$TMP.ls-after" || fail "the refused save-as left a file beside $target"
    rm -f "$TMP.ls-before" "$TMP.ls-after"
done
echo "note: a path holding a file is refused, its bytes untouched"

# --- 6: keyfile kept ----------------------------------------------------
KEYED="$TMP/keyed.kdbx"; KEYED_NEW="$TMP/keyed-new.kdbx"; KEYFILE="$TMP/vault.keyx"
"$KEYHOLE" --keyfile "$KEYFILE" create "$KEYED" >/dev/null || fail "create a keyfile vault"
"$KEYHOLE" --keyfile "$KEYFILE" create-entry "$KEYED" "Keyed Login" >/dev/null || fail "seed the keyfile vault"
rm "$KEYED"
"$KEYHOLE" --keyfile "$KEYFILE" save-as "$KEYED" "$KEYED_NEW" >/dev/null || fail "save-as a keyfile vault"
"$KEYHOLE" list "$KEYED_NEW" >/dev/null 2>&1 && fail "the keyfile vault's new file opened without its keyfile"
rm -rf "$KEYED_NEW.mirror"
"$KEYHOLE" --keyfile "$KEYFILE" list "$KEYED_NEW" >"$TMP/keyed.out" \
    || fail "the keyfile vault's new file doesn't open under both factors"
grep -q "Keyed Login" "$TMP/keyed.out" || fail "the entry is missing from the keyfile vault's new file"
echo "note: a keyfile vault's new file still needs its keyfile"

# --- 7: KDBX3 becomes KDBX4 at the same AES-KDF rounds ------------------
export KEYHOLE_PASSWORD="$KDBX3_PASSWORD"
OLD3="$TMP/three.kdbx"; NEW4="$TMP/four.kdbx"
cp "$KDBX3_FIXTURE" "$OLD3"
"$KEYHOLE" list "$OLD3" >"$TMP/three.out" || fail "open the KDBX3 vault"
"$KEYHOLE" kdf "$OLD3" >"$TMP/kdf3"
digest3="$("$KEYHOLE" digest "$OLD3")" || fail "digest the KDBX3 vault"
rm "$OLD3"
"$KEYHOLE" save-as "$OLD3" "$NEW4" >/dev/null || fail "save-as a KDBX3 vault"
"$KEYHOLE" envelope "$NEW4" >"$TMP/envelope4" || fail "envelope"
[ "$(field "$TMP/envelope4" kdbx)" = "4" ] || fail "the new file isn't KDBX4: $(cat "$TMP/envelope4")"
"$KEYHOLE" kdf "$NEW4" >"$TMP/kdf4"
cmp -s "$TMP/kdf3" "$TMP/kdf4" || { diff "$TMP/kdf3" "$TMP/kdf4"; fail "the AES-KDF rounds changed"; }
[ "$("$KEYHOLE" digest "$NEW4")" = "$digest3" ] || fail "the KDBX3 vault's contents changed"
echo "note: a KDBX3 vault was written as KDBX4 with its KDF settings kept"

echo "PASS: a vault with no file is written to a new one — same identity, contents, key factors and KDF settings — and never over a file already there"
