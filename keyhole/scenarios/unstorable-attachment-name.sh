#!/usr/bin/env bash
#
# UNSTORABLE ATTACHMENT NAMES — a name holding a character a KDBX (XML 1.0)
# file can't store verbatim (most C0 controls, a carriage return, U+FFFE,
# U+FFFF) is refused when an attachment is ADDED or REPLACED, rather than
# accepted and silently stripped on save. Stripping would be a quiet data
# hazard: two names differing only by such a character would collapse onto a
# single stored name, so one file's bytes would land under the other's name.
#
# Pins, across the three add/replace paths that all funnel through
# apply_attachment_put (set-attachment, create-with-attachments --put,
# save-with-attachments --put):
#   1. set-attachment of an unstorable name is refused; the clean attachment
#      already on the entry is untouched and the bad name is NOT stored.
#   2. create-entry-with-attachments with an unstorable --put is refused
#      all-or-none: no entry is created.
#   3. save-entry-with-attachments with an unstorable --put is refused; the
#      entry's existing attachment is unchanged.
#   4. removal and clean add/replace are unaffected — the guard sits only on
#      the add/replace path, so an entry can still be edited normally.
#
# (The complementary invariant — an entry that ALREADY holds such a name still
# saves and can still have it removed — can't be reached here, since no verb
# will store the bad name; it is pinned by a keys-engine unit test that seeds
# the row directly.)

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

reopen() { rm -rf "$1.mirror"; }  # force the next read to re-ingest from the KDBX

# Differs from a storable sibling only by a single U+0001 a KDBX can't hold —
# exactly the pair that would collapse onto one name if cleaned not refused.
BAD="$(printf 'bad\x01.txt')"

# --- 1. set-attachment: unstorable name refused, clean one untouched -------
V="$TMP/set.kdbx"
"$KEYHOLE" create "$V" >/dev/null
out="$("$KEYHOLE" --at 1000000 create-entry-with-attachments "$V" "E" \
    --entry-password pw --put clean.txt=keep)"
uuid="$(echo "$out" | awk '{print $1}')"
if "$KEYHOLE" --at 2000000 set-attachment "$V" "$uuid" "$BAD" --text nope >"$TMP/out" 2>&1; then
    echo "FAIL: set-attachment of an unstorable name was not refused"; exit 1
fi
grep -q "UnstorableAttachmentName" "$TMP/out" \
    || { echo "FAIL: the refusal wasn't UnstorableAttachmentName:"; cat "$TMP/out"; exit 1; }
# Check the live mirror BEFORE the reopen: a regression that wrote the mirror
# and only then errored would slip past a KDBX-only (post-reopen) check.
if "$KEYHOLE" cat-attachment "$V" "$uuid" "$BAD" >/dev/null 2>&1; then
    echo "FAIL: the unstorable name reached the mirror despite the refusal"; exit 1
fi
reopen "$V"
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" clean.txt)" = "keep" ] \
    || { echo "FAIL: a refused set-attachment disturbed the clean attachment"; exit 1; }
if "$KEYHOLE" cat-attachment "$V" "$uuid" "$BAD" >/dev/null 2>&1; then
    echo "FAIL: the unstorable name was stored despite the refusal"; exit 1
fi

# --- 2. create-entry-with-attachments: unstorable --put refused all-or-none -
V="$TMP/create.kdbx"
"$KEYHOLE" create "$V" >/dev/null
if "$KEYHOLE" --at 1000000 create-entry-with-attachments "$V" "Carrier" \
    --entry-password pw --put "$BAD=x" >"$TMP/out" 2>&1; then
    echo "FAIL: create-with-attachments with an unstorable name was not refused"; exit 1
fi
grep -q "UnstorableAttachmentName" "$TMP/out" \
    || { echo "FAIL: the create refusal wasn't UnstorableAttachmentName:"; cat "$TMP/out"; exit 1; }
[ "$("$KEYHOLE" list "$V" | grep -c "Carrier" || true)" -eq 0 ] \
    || { echo "FAIL: a refused create-with-attachments left an entry in the mirror"; exit 1; }
reopen "$V"
[ "$("$KEYHOLE" list "$V" | grep -c "Carrier" || true)" -eq 0 ] \
    || { echo "FAIL: a refused create-with-attachments left an entry behind"; exit 1; }

# --- 3. save-entry-with-attachments: unstorable --put refused, entry intact -
V="$TMP/save.kdbx"
"$KEYHOLE" create "$V" >/dev/null
out="$("$KEYHOLE" --at 1000000 create-entry-with-attachments "$V" "E" \
    --entry-password pw --put ok.txt=ok)"
uuid="$(echo "$out" | awk '{print $1}')"
if "$KEYHOLE" --at 2000000 save-entry-with-attachments "$V" "$uuid" \
    --notes "should-not-land" --put "$BAD=y" >"$TMP/out" 2>&1; then
    echo "FAIL: save-with-attachments with an unstorable name was not refused"; exit 1
fi
grep -q "UnstorableAttachmentName" "$TMP/out" \
    || { echo "FAIL: the save refusal wasn't UnstorableAttachmentName:"; cat "$TMP/out"; exit 1; }
# The whole atomic save is refused, so in the live mirror neither the bad
# attachment nor the --notes edit may have landed.
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" ok.txt)" = "ok" ] \
    || { echo "FAIL: a refused save disturbed the existing attachment in the mirror"; exit 1; }
if "$KEYHOLE" cat-attachment "$V" "$uuid" "$BAD" >/dev/null 2>&1; then
    echo "FAIL: the refused save's unstorable attachment reached the mirror"; exit 1
fi
reopen "$V"
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" ok.txt)" = "ok" ] \
    || { echo "FAIL: a refused save disturbed the existing attachment"; exit 1; }
if "$KEYHOLE" dump-xml "$V" | grep "should-not-land" >/dev/null; then
    echo "FAIL: a refused save's --notes edit landed on the KDBX anyway"; exit 1
fi

# --- 4. removal and clean add/replace still work ---------------------------
"$KEYHOLE" --at 3000000 set-attachment "$V" "$uuid" extra.txt --text bee >/dev/null \
    || { echo "FAIL: a clean add after a refusal didn't work"; exit 1; }
"$KEYHOLE" --at 4000000 remove-attachment "$V" "$uuid" ok.txt >/dev/null \
    || { echo "FAIL: removing a clean attachment didn't work"; exit 1; }
reopen "$V"
[ "$("$KEYHOLE" cat-attachment "$V" "$uuid" extra.txt)" = "bee" ] \
    || { echo "FAIL: the clean add didn't persist"; exit 1; }
if "$KEYHOLE" cat-attachment "$V" "$uuid" ok.txt >/dev/null 2>&1; then
    echo "FAIL: the removal didn't persist"; exit 1
fi

echo "PASS: unstorable attachment names are refused on every add/replace path (set, atomic create, atomic save), all-or-none; removal and clean edits unaffected"
