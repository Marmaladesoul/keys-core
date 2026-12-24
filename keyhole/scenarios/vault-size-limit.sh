#!/usr/bin/env bash
#
# Scenario: VAULT SIZE LIMIT — a vault file holds at most keepass-core's
# DEFAULT_LIMIT_BYTES (256 MiB) of attachments and XML together: its reader
# refuses a larger one, so it writes none. The engine says so with a typed
# error, and nothing is lost on the way over or back.
#
#   1. ADD: an attachment that would take the vault over is refused with
#      VaultTooLarge, and neither the file nor the mirror changes.
#   2. MERGE: two copies, each within the limit, merge past it. The merge is
#      kept in the mirror, still owed, and every save is refused with
#      VaultTooLarge, leaving the file byte-for-byte as it was.
#   3. BACK: taking the attachment off its entry frees nothing, as the old
#      versions still hold it. largest-attachments names them; the save is
#      refused until the last one is deleted, then lands, and everything
#      else survives `rm -rf` of the mirror and a fresh re-read, the edit
#      made while over the limit included.
#
# The one scenario at the real limit, so its attachments are large. They are
# one repeated byte, which compresses to almost nothing on disk.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/a.kdbx"
B="$TMP/b.kdbx"

# One fits in a vault; two don't.
ATTACHMENT_BYTES=$((140 * 1024 * 1024))

fail() { echo "FAIL($1): $2"; exit 1; }

# fill <file> <char>: ATTACHMENT_BYTES of <char>.
fill() { head -c "$ATTACHMENT_BYTES" /dev/zero | tr '\0' "$2" >"$1"; }

# uuid_of <vault> <title>
uuid_of() { "$KEYHOLE" list "$1" | awk -v t="$2" '$0 ~ t && !seen++ {print $1}'; }

# refused <label> <vault> <cmd...>: must fail with VaultTooLarge and leave the
# vault file byte-for-byte as it was.
refused() {
  local label="$1" vault="$2" before
  shift 2
  before="$(shasum -a 256 "$vault")"
  if "$@" >"$TMP/refused.out" 2>&1; then
    fail "$label" "expected VaultTooLarge, but it succeeded: $(cat "$TMP/refused.out")"
  fi
  grep "VaultTooLarge" "$TMP/refused.out" >/dev/null \
    || fail "$label" "failed, but not with VaultTooLarge: $(cat "$TMP/refused.out")"
  [ "$(shasum -a 256 "$vault")" = "$before" ] || fail "$label" "the vault file changed"
}

# owes <vault> <true|false>: whether the mirror owes the file a write.
owes() { "$KEYHOLE" persistence-state "$1" | grep "dirty=$2" >/dev/null; }

fill "$TMP/one.bin" 1
fill "$TMP/two.bin" 2

"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" create-entry "$A" "First" --username f >/dev/null
"$KEYHOLE" create-entry "$A" "Second" --username s >/dev/null
first="$(uuid_of "$A" First)"
second="$(uuid_of "$A" Second)"
cp "$A" "$B"
sleep 1.1

# --- 1. ADD ----------------------------------------------------------
"$KEYHOLE" set-attachment "$A" "$first" one.bin --file "$TMP/one.bin" >/dev/null
refused add "$A" "$KEYHOLE" set-attachment "$A" "$second" two.bin --file "$TMP/two.bin"
owes "$A" false || fail add "a refused attachment left the mirror owing a write"

# --- 2. MERGE --------------------------------------------------------
"$KEYHOLE" set-attachment "$B" "$second" two.bin --file "$TMP/two.bin" >/dev/null
refused merge "$A" "$KEYHOLE" ingest-peer "$A" "$B" --owner device-b
# The attachments' own size: refused before the file, XML and all, was built.
grep " $((2 * ATTACHMENT_BYTES)) bytes, over" "$TMP/refused.out" >/dev/null \
  || fail merge "refused only once the file was built: $(cat "$TMP/refused.out")"
owes "$A" true || fail merge "the merge isn't owed to the file"
refused "save again" "$A" "$KEYHOLE" flush "$A"
# A read ends by writing what the file is owed, so it prints the attachment
# and is then refused like any other save.
if "$KEYHOLE" cat-attachment "$A" "$second" two.bin >"$TMP/merged.bin" 2>"$TMP/read.err"; then
  fail merge "a read's closing save went through"
fi
grep "VaultTooLarge" "$TMP/read.err" >/dev/null \
  || fail merge "the read failed, but not with VaultTooLarge: $(cat "$TMP/read.err")"
cmp "$TMP/merged.bin" "$TMP/two.bin" \
  || fail merge "the mirror lost the attachment that was merged in"

# --- 3. BACK ---------------------------------------------------------
refused edit "$A" "$KEYHOLE" update-entry "$A" "$second" --username edited
refused "remove alone" "$A" "$KEYHOLE" remove-attachment "$A" "$second" two.bin

"$KEYHOLE" largest-attachments "$A" >"$TMP/largest"
grep "^$ATTACHMENT_BYTES  $first  one.bin  live\$" "$TMP/largest" >/dev/null \
  || fail back "the list lacks the attachment still on its entry: $(cat "$TMP/largest")"
grep "^$ATTACHMENT_BYTES  $second  two.bin  history\$" "$TMP/largest" >/dev/null \
  || fail back "the list lacks the attachment only old versions hold: $(cat "$TMP/largest")"
# Only two.bin is in old versions: from before the edit, and before the removal.
versions="$(awk '$1 == "version" {print $2}' "$TMP/largest")"
[ "$(wc -l <<<"$versions" | tr -d ' ')" = 2 ] || fail back "expected 2 versions, got: $versions"

refused "one version left" "$A" "$KEYHOLE" delete-history "$A" "$second" "$(sed -n 1p <<<"$versions")"
"$KEYHOLE" delete-history "$A" "$second" "$(sed -n 2p <<<"$versions")" >/dev/null \
  || fail back "the save was still refused with no version holding the attachment"

rm -rf "$A.mirror"
"$KEYHOLE" cat-attachment "$A" "$first" one.bin | cmp - "$TMP/one.bin" \
  || fail back "the attachment that stayed didn't survive a fresh read"
"$KEYHOLE" list "$A" | grep "$second" | grep edited >/dev/null \
  || fail back "the edit made while over the limit was lost"
[ "$("$KEYHOLE" inspect "$A" | awk '/blob pool:/ {print $3}')" = 1 ] \
  || fail back "the freed attachment is still in the file"

echo "PASS: vault size limit"
