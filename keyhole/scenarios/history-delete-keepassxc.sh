#!/usr/bin/env bash
#
# Scenario: deleting an old version of an entry changes no merge, when
# KeePassXC has the vault too. The deletion's record lives in the entry's
# custom data, which KeePassXC has to keep, and KeePassXC writes none itself.
#
# In each part, A's doc.txt was removed and the old version holding it then
# deleted, while B still has it live (see
# history-delete-attachment-stays-removed.sh for the plain case).
#
#   1. KeePassXC edits A. The record survives, so doc.txt stays gone.
#   2. KeePassXC is what removed doc.txt. It stays gone.
#   3. KeePassXC adds the same file back under the same name, on either
#      copy. It stays, whichever way the merge goes.
#   4. KeePassXC merges B into A itself, which brings the deleted version
#      back into A's history. doc.txt still isn't live, and the next merge
#      deletes the version again.
#   5. As 1, in a KDBX3 vault.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
KEYHOLE="${CARGO_TARGET_DIR:-$HERE/../../target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
source "$HERE/history-common.inc"

command -v keepassxc-cli >/dev/null || { echo "FAIL: keepassxc-cli not found"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf 'scan' >"$TMP/scan"

fail() { echo "FAIL($part): $1"; exit 1; }

# xc <command> <args...>: KeePassXC changes a vault, or reads from it.
xc() { printf '%s\n' "$KEYHOLE_PASSWORD" | keepassxc-cli "$1" -q "${@:2}"; }
# Have the next keyhole command read the file KeePassXC wrote.
reread() { rm -rf "$1.mirror"; }

has_doc() { "$KEYHOLE" cat-attachment "$1" "$uuid" doc.txt >"$TMP/doc" 2>/dev/null && cmp -s "$TMP/doc" "$TMP/scan"; }
has_record() { "$KEYHOLE" dump-xml "$1" | grep "keys.history_tombstones.v1" >/dev/null; }
merge_into() { "$KEYHOLE" ingest-peer "$1" "$2" --owner "$3" >/dev/null; }
exchange() { merge_into "$A" "$B" device-b; merge_into "$B" "$A" device-a; }
kdbx_major() { od -An -tx1 -j10 -N2 "$1" | tr -d ' \n'; }

# converged_with, converged_without: both files, read afresh, are alike, and
# hold doc.txt live or don't.
converged() {
  reread "$A"; reread "$B"
  [ "$("$KEYHOLE" digest "$A")" = "$("$KEYHOLE" digest "$B")" ] || fail "the copies differ"
}
converged_with() { converged; has_doc "$A" || fail "the file added back is gone"; }
converged_without() { converged; if has_doc "$A"; then fail "the removed file is back"; fi; }

# seed <part> [<file>]: A and B, both with doc.txt, in a new vault or in a
# copy of <file>.
seed() {
  part="$1"; A="$TMP/$part-a.kdbx"; B="$TMP/$part-b.kdbx"
  if [ $# -gt 1 ]; then cp "$2" "$A"; else "$KEYHOLE" create "$A" >/dev/null; fi
  "$KEYHOLE" --at 1000000 create-entry "$A" "Carrier" --username c >/dev/null
  uuid="$("$KEYHOLE" list "$A" | awk '/Carrier/ && !seen++ {print $1}')"
  "$KEYHOLE" --at 2000000 set-attachment "$A" "$uuid" doc.txt --text "scan" >/dev/null
  cp "$A" "$B"
}
# delete_version: delete A's old version that holds doc.txt.
delete_version() {
  "$KEYHOLE" --at 4000000 delete-history "$A" "$uuid" "$(version_at "$A" "$uuid" 1)" >/dev/null
  has_record "$A" || fail "(setup) the deletion left no record"
}
seed_removed() {
  seed "$@"
  "$KEYHOLE" --at 3000000 remove-attachment "$A" "$uuid" doc.txt >/dev/null
  delete_version
}

# --- 1 ---------------------------------------------------------------
seed_removed edited
xc edit --notes "from KeePassXC" "$A" Carrier
reread "$A"
has_record "$A" || fail "KeePassXC dropped the deletion's record"
exchange
converged_without
[ "$(xc show -a Notes "$B" Carrier)" = "from KeePassXC" ] || fail "KeePassXC's edit was lost"

# --- 2 ---------------------------------------------------------------
seed removed-by-keepassxc
xc attachment-rm "$A" Carrier doc.txt
reread "$A"
delete_version
exchange
converged_without

# --- 3 ---------------------------------------------------------------
seed_removed added-back
xc attachment-import "$A" Carrier doc.txt "$TMP/scan"
reread "$A"
exchange
converged_with

seed_removed added-back-elsewhere
merge_into "$B" "$A" device-a
if has_doc "$B"; then fail "B kept the removed file"; fi
xc attachment-import "$B" Carrier doc.txt "$TMP/scan"
reread "$B"
exchange
converged_with

# --- 4 ---------------------------------------------------------------
seed_removed merged-by-keepassxc
cp "$B" "$TMP/stale.kdbx"
xc merge -s "$A" "$TMP/stale.kdbx" >/dev/null
reread "$A"
if has_doc "$A"; then fail "KeePassXC's merge made the removed file live"; fi
exchange
converged_without
if "$KEYHOLE" dump-xml "$A" | grep "doc.txt" >/dev/null; then
  fail "an old version still holds the file"
fi

# --- 5 ---------------------------------------------------------------
# The fixture's password is public, a test credential.
KEYHOLE_PASSWORD='tëst pässwörd 🔑/\'
seed_removed kdbx3 "$HERE/fixtures/kdbx3-minimal.kdbx"
[ "$(kdbx_major "$A")" = "0300" ] || fail "(setup) the vault isn't KDBX3"
xc edit --notes "from KeePassXC" "$A" Carrier
reread "$A"
exchange
converged_without

echo "PASS: deleting an old version changes no merge with KeePassXC in the mix"
