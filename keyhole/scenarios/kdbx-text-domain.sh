#!/usr/bin/env bash
#
# Text a KDBX file can't hold must not split the mirror from the file.
#
# XML 1.0 has no form for most C0 control characters, so keepass-core leaves
# them out of a saved file's plain text (as KeePass and KeePassXC do) and drops
# them when it reads one. A client can still hand the engine such a character
# (a pasted vertical tab in a title), and the mirror keeps it. The projection
# the engine merges and saves from drops it too, so the mirror compares with a
# peer's decoded copy like for like.
#
#   peer  — a title holding a vertical tab, synced with a peer whose copy came
#           from the file: no conflict is parked and no history recorded, and
#           the two replicas converge.
#   file  — reread from disk, the title has lost the character and equals a
#           plain title; the password keeps its own (protected values are
#           base64 in the file, so any character survives).
#   cr    — a bare carriage return in notes reads back as a line feed (XML
#           1.0 end-of-line normalisation), and the mirror's projection
#           agrees, so the reread matches the warm digest.
#   name  — a custom field name holding such a character is refused when
#           written (the codec refuses to save one rather than clean it, as
#           cleaning could turn it into another name), and nothing changes.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }
VT="$(printf '\v')"
CR="$(printf '\r')"
# Digest after an honest disk read.
cold_digest() {
    rm -rf "$1.mirror"
    "$KEYHOLE" digest "$1"
}
# A one-entry vault with fixed ids, so digests compare across vaults.
seeded() {
    "$KEYHOLE" --uuid-seed 7 --at 1000000 create "$1" >/dev/null
    "$KEYHOLE" --uuid-seed 8 --at 1000000 create-entry "$1" "$2" --entry-password "$3" >/dev/null
}

# ── peer: no conflict over a character the file can't hold ──
V="$TMP/v.kdbx"
"$KEYHOLE" create "$V" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$V" "A${VT}B" --username u0 --entry-password p0 >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$V" "Other" --username o0 >/dev/null
listed="$("$KEYHOLE" list "$V")"
a="$(awk '!/Other/ && NF > 2 {print $1; exit}' <<<"$listed")"
o="$(awk '/Other/ {print $1}' <<<"$listed")"
cp "$V" "$TMP/p.kdbx"
"$KEYHOLE" --at 2000000 update-entry "$TMP/p.kdbx" "$o" --username o1 >/dev/null
"$KEYHOLE" --at 3000000 ingest-peer "$V" "$TMP/p.kdbx" >/dev/null
conflicts="$("$KEYHOLE" list-conflicts "$V")"
grep -q "no held conflicts" <<<"$conflicts" || fail peer "a conflict was parked: $conflicts"
history="$("$KEYHOLE" history "$V" "$a")"
grep -q "no history" <<<"$history" || fail peer "history was recorded: $history"
[ "$("$KEYHOLE" digest "$V")" = "$("$KEYHOLE" digest "$TMP/p.kdbx")" ] \
    || fail peer "the replicas didn't converge"

# ── file: the title loses the character, the password keeps it ──
seeded "$TMP/ctl.kdbx" "A${VT}B" "p${VT}w"
seeded "$TMP/plain-title.kdbx" "AB" "p${VT}w"
seeded "$TMP/plain-pw.kdbx" "AB" "pw"
ctl="$(cold_digest "$TMP/ctl.kdbx")"
[ "$ctl" = "$(cold_digest "$TMP/plain-title.kdbx")" ] \
    || fail file "the saved title kept a character a KDBX file can't hold"
[ "$ctl" != "$(cold_digest "$TMP/plain-pw.kdbx")" ] \
    || fail file "the password lost its control character"
listed="$("$KEYHOLE" list "$TMP/ctl.kdbx")"
grep -qE "  AB( |$)" <<<"$listed" || fail file "reread title: $listed"

# ── cr: a bare carriage return reads back as a line feed ──
seeded "$TMP/cr.kdbx" "N" "pw"
seeded "$TMP/lf.kdbx" "N" "pw"
listed="$("$KEYHOLE" list "$TMP/cr.kdbx")"
n="$(grep -oE '^[0-9a-f-]{36}' <<<"$listed")"
"$KEYHOLE" --at 2000000 update-entry "$TMP/cr.kdbx" "$n" --notes "l1${CR}l2" >/dev/null
"$KEYHOLE" --at 2000000 update-entry "$TMP/lf.kdbx" "$n" --notes "l1
l2" >/dev/null
warm="$("$KEYHOLE" digest "$TMP/cr.kdbx")"
[ "$warm" = "$(cold_digest "$TMP/cr.kdbx")" ] \
    || fail cr "the reread notes differ from the mirror's"
[ "$warm" = "$("$KEYHOLE" digest "$TMP/lf.kdbx")" ] \
    || fail cr "the mirror kept the carriage return"
[ "$warm" = "$(cold_digest "$TMP/lf.kdbx")" ] \
    || fail cr "the carriage return didn't read back as a line feed"

# ── name: a field name the file can't hold is refused when written ──
before="$(cold_digest "$TMP/cr.kdbx")"
for name in "A${VT}B" "Pin${CR}"; do
    # The engine refuses the write by name; without it the write lands and
    # only the save fails, in the codec.
    if out="$("$KEYHOLE" set-field "$TMP/cr.kdbx" "$n" "$name" "v" 2>&1)"; then
        fail name "set-field took the name $(printf '%q' "$name")"
    fi
    grep -q "ReservedFieldName" <<<"$out" \
        || fail name "not refused as a field name: $out"
done
[ "$(cold_digest "$TMP/cr.kdbx")" = "$before" ] || fail name "a refused name changed the vault"
"$KEYHOLE" set-field "$TMP/cr.kdbx" "$n" "Pin" "v" >/dev/null \
    || fail name "a plain name was refused"

echo "PASS kdbx-text-domain"
