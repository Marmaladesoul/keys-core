#!/usr/bin/env bash
#
# Scenario: "a password or keyfile changed in another app is taken only from
# someone who has both, and the vault ends on the one they chose."
#
# keepassxc-cli is the other app. For a password-only vault, a keyfile vault
# and a KDBX3 one:
#
#  - a plain edit there (which picks a new KDF salt) is taken with no question;
#  - a password or keyfile change there is refused with what the file opens
#    under alone, and with a wrong previous password;
#  - given both, the vault keeps the one asked for: what it had, unless told
#    otherwise. Both apps' entries survive, and the other set no longer opens
#    the file;
#  - an old copy put back afterwards is refused.
#
# Every "opens with" answer comes from keepassxc-cli, which has no mirror to
# remember anything in.

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
HERE="$(cd "$(dirname "$0")" && pwd)"
A="keyhole-first-master-pw"
B="keyhole-second-master-pw"
WRONG="keyhole-never-the-pw"
# The KDBX3 fixture's published password (its .json sidecar).
KDBX3_PW='tëst pässwörd 🔑/\'
REFUSAL_TOKEN="OtherKeyFactors"

fail() { echo "FAIL: $1"; exit 1; }

XC="$(command -v keepassxc-cli 2>/dev/null || true)"
if [ -z "$XC" ] && [ -x "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli" ]; then
    XC="/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli"
fi
[ -n "$XC" ] || fail "keepassxc-cli not found: this scenario needs another app to change the vault"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# The keyfile the vault's file opens with, and the one it had: "" for none.
KEYFILE=""
PREVIOUS_KEYFILE=""
kh() {
    local password="$1"
    shift
    if [ -n "$KEYFILE" ]; then set -- --keyfile "$KEYFILE" "$@"; fi
    KEYHOLE_PASSWORD="$password" "$KEYHOLE" "$@" 2>&1
}
# $1: password; $2: subcommand; the rest: its arguments.
xc() {
    local password="$1" verb="$2"
    shift 2
    if [ -n "$KEYFILE" ]; then set -- --key-file "$KEYFILE" "$@"; fi
    printf '%s\n' "$password" | "$XC" "$verb" -q "$@" 2>&1
}
xc_opens() { xc "$1" ls "$V" >/dev/null; }
xc_change_password() {
    local from="$1" to="$2" out
    out="$(printf '%s\n%s\n%s\n' "$from" "$to" "$to" |
        "$XC" db-edit --set-password ${KEYFILE:+--key-file "$KEYFILE"} "$V" 2>&1)" ||
        fail "keepassxc-cli couldn't change the password: $out"
}
# $1: password the file opens with; $2: the one the vault had; then options.
take_change() {
    local password="$1"
    export KEYHOLE_PREVIOUS_PASSWORD="$2"
    shift 2
    if [ -n "$PREVIOUS_KEYFILE" ]; then set -- --previous-keyfile "$PREVIOUS_KEYFILE" "$@"; fi
    kh "$password" sync-after-key-change "$V" "$@"
}
refused() { # $1: what was tried; $2: exit status; $3: output
    [ "$2" -ne 0 ] || fail "$1 was accepted"
    grep "$REFUSAL_TOKEN" >/dev/null <<<"$3" || fail "$1 failed, but not as a change of key: $3"
}
has_titles() { # $1: password; the rest: titles
    local password="$1" listing title
    shift
    listing="$(xc "$password" ls -R "$V")" || fail "keepassxc-cli can't list the vault: $listing"
    for title in "$@"; do
        grep "$title" >/dev/null <<<"$listing" || fail "'$title' is missing from: $listing"
    done
}

# $1: a name for the vault; $2: its password now. $V exists.
changed_elsewhere_and_back() {
    local name="$1" was="$2" out status
    kh "$was" create-entry "$V" "FromKeys" --username alice >/dev/null || fail "$name: couldn't seed it"
    cp "$V" "$TMP/$name-old.kdbx"

    xc "$was" add "$V" "FromTheOtherApp" >/dev/null || fail "$name: keepassxc-cli couldn't add an entry"
    out="$(kh "$was" list "$V")" || fail "$name: another app's edit was refused: $out"
    grep "FromTheOtherApp" >/dev/null <<<"$out" || fail "$name: another app's edit wasn't merged"

    # Declined: the vault keeps the password it had.
    xc_change_password "$was" "$B"
    out="$(kh "$B" inspect "$V")"; status=$?
    refused "$name: the file's new password by itself" "$status" "$out"
    out="$(take_change "$B" "$WRONG")"; status=$?
    refused "$name: a wrong previous password" "$status" "$out"
    xc_opens "$B" || fail "$name: a refusal changed the file"
    out="$(take_change "$B" "$was")" || fail "$name: both passwords weren't enough: $out"
    xc_opens "$was" || fail "$name: the vault didn't keep its password"
    if xc_opens "$B"; then fail "$name: the declined password still opens the file"; fi
    has_titles "$was" FromKeys FromTheOtherApp

    # Taken, on request.
    xc_change_password "$was" "$B"
    out="$(take_change "$B" "$was" --keep file)" || fail "$name: the change wasn't taken: $out"
    xc_opens "$B" || fail "$name: the vault didn't move to the new password"
    if xc_opens "$was"; then fail "$name: the old password still opens the file"; fi
    out="$(kh "$B" create-entry "$V" "AfterTheChange")" || fail "$name: couldn't save after it: $out"
    has_titles "$B" FromKeys FromTheOtherApp AfterTheChange

    # The old copy put back is refused, and taking it leaves the vault on B.
    cp "$TMP/$name-old.kdbx" "$V"
    touch -t 203001010000 "$V"
    out="$(kh "$was" inspect "$V")"; status=$?
    refused "$name: the old copy with its old password" "$status" "$out"
    out="$(take_change "$was" "$B")" || fail "$name: the old copy with both passwords: $out"
    if xc_opens "$was"; then fail "$name: the old copy brought its password back"; fi
    has_titles "$B" FromKeys FromTheOtherApp AfterTheChange
    echo "note: $name vault: edit taken, change refused alone, declined, then taken; old copy refused"
}

# --- a password-only vault --------------------------------------------------
V="$TMP/password.kdbx"
kh "$A" create "$V" >/dev/null || fail "couldn't create the password vault"
changed_elsewhere_and_back password "$A"

# --- a keyfile added by the other app: the same password, another key -------
KEYFILE="$TMP/vault.keyx"
kh "$A" create "$TMP/only-for-its-keyfile.kdbx" >/dev/null || fail "couldn't make a keyfile"
printf '%s\n' "$B" | "$XC" db-edit --set-key-file "$KEYFILE" "$V" >/dev/null 2>&1 ||
    fail "keepassxc-cli couldn't add the keyfile"
out="$(kh "$B" inspect "$V")"; status=$?
refused "a keyfile added elsewhere" "$status" "$out"
out="$(take_change "$B" "$B" --keep file)" || fail "the added keyfile wasn't taken: $out"
kh "$B" inspect "$V" >/dev/null || fail "the vault doesn't open with its new keyfile"
echo "note: a keyfile added elsewhere is refused, then taken"

# --- a keyfile vault, the password changed under it -------------------------
PREVIOUS_KEYFILE="$KEYFILE"
V="$TMP/keyfile.kdbx"
kh "$A" create "$V" >/dev/null || fail "couldn't create the keyfile vault"
changed_elsewhere_and_back keyfile "$A"

# --- a KDBX3 vault ----------------------------------------------------------
KEYFILE=""
PREVIOUS_KEYFILE=""
V="$TMP/kdbx3.kdbx"
cp "$HERE/fixtures/kdbx3-minimal.kdbx" "$V"
changed_elsewhere_and_back kdbx3 "$KDBX3_PW"

echo "PASS: another app's edits are taken freely, its key changes only with both keys, and the vault ends on the one chosen"
