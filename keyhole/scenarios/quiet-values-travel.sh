#!/usr/bin/env bash
#
# Scenario: WHAT HAS NO CONFLICT SCREEN REACHES EVERY DEVICE. An entry's
# expiry, built-in icon, colours, URL override, auto-type settings and other
# apps' custom data aren't part of the field merge. Each carries a record of
# when it changed, the later change stands, and clearing one is a change.
#
#   * one device: an expiry and an icon set, changed and cleared on one device
#     reach the other, whichever pulls first.
#   * unseen: a date is cleared on one device, and the other, which hasn't seen
#     that, edits the username later. Both end without the date and with the
#     username, whichever pulls first.
#   * apart: two devices change the same two values apart. The later change of
#     each stands on both.
#   * another app: another client sets every such value in one device's file,
#     then takes them all off. The other device gets both.
#   * clash: the username clashes too. Whichever is chosen, the date cleared
#     last stays cleared.
#   * three devices: changes made apart on three, pulled in every order round
#     the ring, end the same on all.
#   * sharing: two devices share a file, and one writes a value it pulled before
#     it was changed again. The later change stands, though it puts back what
#     was there at first.
#   * restored: an old version brought back takes its expiry and icon with it.
#   * written once: a change by another app has the file written once more, with
#     its record, and no more. So it is when that app saves again from the copy
#     it had loaded, and when two devices share the file.
#
# Every check deletes the mirrors first, so it reads the vault files alone. The
# digests must agree there too, and must see a difference before a pull.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
FIXTURES="$(cd "$(dirname "$0")" && pwd)/fixtures"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
command -v python3 >/dev/null || { echo "FAIL: python3 is needed to read the XML"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

MAY_2031=1935705600000
JUNE_2032=1970352000000

bad=0
wrong() { echo "WRONG($1): $2"; bad=1; }

# copies <name>...: copies of one vault with one entry, Card. Sets uuid.
copies() {
  local first="$TMP/$1.kdbx" name
  rm -rf "$TMP"/*.kdbx "$TMP"/*.mirror
  "$KEYHOLE" create "$first" >/dev/null
  "$KEYHOLE" --at 1000000 create-entry "$first" Card --username old >/dev/null
  uuid="$("$KEYHOLE" list "$first" | awk '/Card/ && !seen++ {print $1}')"
  for name in "${@:2}"; do cp "$first" "$TMP/$name.kdbx"; done
}
# edit <copy> <seconds> <save-entry flags>...
edit() { "$KEYHOLE" --at "${2}000" save-entry "$TMP/$1.kdbx" "$uuid" "${@:3}" >/dev/null; }
# pull <copy> <from>...
pull() {
  local from
  for from in "${@:2}"; do
    "$KEYHOLE" ingest-peer "$TMP/$1.kdbx" "$TMP/$from.kdbx" --owner "$from" >/dev/null
  done
}
# pull_both <first to pull>: a and b pull each other, twice round.
pull_both() {
  local other=a
  [ "$1" = a ] && other=b
  pull "$1" "$other"; pull "$other" "$1"; pull "$1" "$other"
}
digest() { "$KEYHOLE" digest "$TMP/$1.kdbx"; }

# all_have <label> <expiry> <icon> <username> <copy>...: so says every file.
all_have() {
  local label="$1" want="$2 $3 $4" name got first="$5"
  for name in "${@:5}"; do
    rm -rf "$TMP/$name.kdbx.mirror"
    got="$("$KEYHOLE" dump-xml "$TMP/$name.kdbx" | python3 -c '
import sys, xml.etree.ElementTree as ET
e = next(e for e in ET.parse(sys.stdin).getroot().iter("Entry")
         if any(s.findtext("Value") == "Card" for s in e.findall("String")))
print(e.findtext("IconID"), next(s.findtext("Value") for s in e.findall("String") if s.findtext("Key") == "UserName"))
')"
    got="$("$KEYHOLE" times "$TMP/$name.kdbx" "$uuid" | sed -n 's/^expires_at=//p') $got"
    [ "$got" = "$want" ] || wrong "$label" "$name has '$got', not '$want'"
    [ "$(digest "$name")" = "$(digest "$first")" ] || wrong "$label" "the digests of $first and $name differ"
  done
}

for first in a b; do
  copies a b
  edit b 2000 --expires-at "$MAY_2031" --icon 7
  [ "$(digest a)" != "$(digest b)" ] || wrong "one device" "the digest can't see the change"
  pull_both "$first"
  all_have "set, $first pulls first" "$MAY_2031" 7 old a b
  edit b 3000 --expires-at "$JUNE_2032" --icon 9
  pull_both "$first"
  all_have "changed, $first pulls first" "$JUNE_2032" 9 old a b
  edit b 4000 --no-expiry --icon 0
  pull_both "$first"
  all_have "cleared, $first pulls first" never 0 old a b

  copies a b
  edit a 2000 --expires-at "$MAY_2031"
  pull_both b
  edit b 3000 --no-expiry
  edit a 4000 --username new
  pull_both "$first"
  all_have "unseen, $first pulls first" never 0 new a b

  copies a b
  edit a 2000 --expires-at "$MAY_2031"
  edit b 3000 --icon 7
  edit b 4000 --expires-at "$JUNE_2032"
  edit a 5000 --icon 9
  pull_both "$first"
  all_have "apart, $first pulls first" "$JUNE_2032" 9 old a b
done

for choice in local remote; do
  copies a b
  edit a 2000 --expires-at "$MAY_2031" --icon 7
  pull_both b
  edit b 3000 --username on-b --no-expiry
  edit a 4000 --username on-a
  pull a b
  "$KEYHOLE" list-conflicts "$TMP/a.kdbx" | grep "$uuid" >/dev/null || wrong clash "nothing clashed"
  "$KEYHOLE" --at 5000000 resolve "$TMP/a.kdbx" --entry "$uuid" --choose "$choice" >/dev/null
  pull_both b
  chosen=on-a
  [ "$choice" = local ] || chosen=on-b
  all_have "clash, $choice chosen" never 7 "$chosen" a b
done

for ring in "a b c" "c b a" "b a c"; do
  read -r one two three <<<"$ring"
  copies a b c
  edit a 2000 --expires-at "$MAY_2031" --icon 3
  pull b a
  edit b 3000 --no-expiry
  edit c 4000 --icon 5
  edit a 5000 --username new
  for _ in 1 2; do
    pull "$one" "$two"; pull "$two" "$three"; pull "$three" "$one"
  done
  all_have "three devices, $ring" never 5 new a b c
done

for last in 9 0; do
  copies a b c d
  edit a 2000 --notes "of a"
  cp "$TMP/a.kdbx" "$TMP/b.kdbx"
  "$KEYHOLE" list "$TMP/b.kdbx" >/dev/null
  edit b 2100 --username of-b
  edit c 1850 --icon 7
  pull b c
  pull d c
  edit d 1900 --icon "$last"
  pull a d
  # B's file reaches A, over A's.
  cp "$TMP/b.kdbx" "$TMP/a.kdbx"
  "$KEYHOLE" list "$TMP/a.kdbx" >/dev/null
  cp "$TMP/a.kdbx" "$TMP/b.kdbx"
  pull c a; pull d a
  all_have "sharing, then $last" never "$last" of-b a b c d
done

copies a b
edit a 2000 --expires-at "$MAY_2031" --icon 7
edit a 3000 --no-expiry --icon 0
pull_both a
last="$("$KEYHOLE" history "$TMP/a.kdbx" "$uuid" --ids | awk '$1 ~ /^[0-9]+$/ && NF == 2 && $2 != "snapshot(s)" {id = $2} END {print id}')"
"$KEYHOLE" --at 4000000 restore-history "$TMP/a.kdbx" "$uuid" "$last" >/dev/null
pull_both b
all_have restored "$MAY_2031" 7 old a b

# settings <copy>: every setting of the live entry in the file, a line each, but
# for how it is used, where it was, and when it was changed.
settings() {
  rm -rf "$TMP/$1.kdbx.mirror"
  "$KEYHOLE" dump-xml "$TMP/$1.kdbx" | python3 -c '
import sys, xml.etree.ElementTree as ET
SKIP = {"String", "History", "UUID", "LastModificationTime", "UsageCount",
        "LastAccessTime", "LocationChanged", "PreviousParentGroup"}
def walk(el, path):
    for c in el:
        if c.tag in SKIP:
            continue
        if c.tag == "Item":
            if not c.findtext("Key").startswith("keys."):
                print(path, c.findtext("Key"), "=", c.findtext("Value"))
        elif len(c) == 0:
            if c.tag != "ExpiryTime" or el.findtext("Expires") == "True":
                print(f"{path}/{c.tag}", c.text or "")
        else:
            walk(c, f"{path}/{c.tag}")
for e in ET.parse(sys.stdin).getroot().iter("Entry"):
    if any(s.findtext("Value") == "Card" for s in e.findall("String")):
        walk(e, "")
        break
' | sort
}
rm -rf "$TMP"/*.kdbx "$TMP"/*.mirror
for name in a b; do
  cp "$FIXTURES/other-app-before.kdbx" "$TMP/$name.kdbx"
  "$KEYHOLE" list "$TMP/$name.kdbx" >/dev/null
done
for state in after cleared; do
  cp "$FIXTURES/other-app-$state.kdbx" "$TMP/fixture.kdbx"
  settings fixture > "$TMP/want"
  cp "$FIXTURES/other-app-$state.kdbx" "$TMP/a.kdbx"
  # A opens its file, and writes it again with what it found there.
  "$KEYHOLE" flush "$TMP/a.kdbx" >/dev/null
  pull b a
  cp -R "$TMP/a.kdbx.mirror" "$TMP/kept-a"; cp -R "$TMP/b.kdbx.mirror" "$TMP/kept-b"
  for name in a b; do
    settings "$name" > "$TMP/got"
    diff "$TMP/want" "$TMP/got" > "$TMP/diff" || wrong "another app, $state" "$name differs (< the app's, > now):
$(grep '^[<>]' "$TMP/diff")"
  done
  # The next app's change has to meet the mirror as it was.
  rm -rf "$TMP/a.kdbx.mirror" "$TMP/b.kdbx.mirror"
  mv "$TMP/kept-a" "$TMP/a.kdbx.mirror"; mv "$TMP/kept-b" "$TMP/b.kdbx.mirror"
done

# reads <copy>: the device opens its file. Sets wrote to whether it wrote it.
reads() {
  local before
  before="$(cksum <"$TMP/$1.kdbx")"
  "$KEYHOLE" list "$TMP/$1.kdbx" >/dev/null 2>&1
  wrote=no
  [ "$before" = "$(cksum <"$TMP/$1.kdbx")" ] || wrote=yes
}
# writes_once <label> <copy>: it writes its file at the first opening alone.
writes_once() {
  reads "$2"
  [ "$wrote" = yes ] || wrong "$1" "$2 never wrote the record out"
  for _ in 1 2 3; do
    reads "$2"
    [ "$wrote" = no ] || wrong "$1" "$2 goes on writing its file"
  done
}
# hand_over <from> <to>: a shared file, as the other device then finds it.
hand_over() { cp "$TMP/$1.kdbx" "$TMP/next" && mv "$TMP/next" "$TMP/$2.kdbx"; }

rm -rf "$TMP"/*.kdbx "$TMP"/*.mirror
cp "$FIXTURES/other-app-before.kdbx" "$TMP/a.kdbx"
reads a
cp "$FIXTURES/other-app-after.kdbx" "$TMP/a.kdbx"
writes_once "written once" a
# The app hadn't loaded that write, and saves its next edit over it. The record
# goes back in the file, once.
cp "$FIXTURES/other-app-cleared.kdbx" "$TMP/a.kdbx"
writes_once "written once, saved over" a
# And again with nothing changed.
cp "$FIXTURES/other-app-cleared.kdbx" "$TMP/a.kdbx"
writes_once "written once, saved over again" a

# Two devices share the file, and each has it open when the app saves.
rm -rf "$TMP"/*.kdbx "$TMP"/*.mirror
for name in a b; do
  cp "$FIXTURES/other-app-before.kdbx" "$TMP/$name.kdbx"
  reads "$name"
done
for state in after cleared; do
  # One takes the change in and writes; or both do, before either's write
  # reaches the other, and the later write is the one that stands.
  for both in no yes; do
    rm -rf "$TMP/kept"; mkdir "$TMP/kept"
    cp -R "$TMP/a.kdbx.mirror" "$TMP/b.kdbx.mirror" "$TMP/kept"
    for name in a b; do cp "$FIXTURES/other-app-$state.kdbx" "$TMP/$name.kdbx"; done
    reads a
    [ "$both" = no ] || reads b
    from=a to=b
    for exchange in 1 2 3 4 5 6; do
      hand_over "$from" "$to"
      reads "$to"
      [ "$exchange" -le 2 ] || [ "$wrote" = no ] \
        || wrong "shared file, $state, both read $both" "still written in exchange $exchange"
      name="$from" from="$to" to="$name"
    done
    [ "$(digest a)" = "$(digest b)" ] || wrong "shared file, $state" "the digests differ"
    now="$(digest a)"
    [ "$both" = yes ] || first="$now"
    [ "$first" = "$now" ] || wrong "shared file, $state" "it matters who read the change first"
    if [ "$both" = no ]; then
      rm -rf "$TMP/a.kdbx.mirror" "$TMP/b.kdbx.mirror"
      mv "$TMP/kept/a.kdbx.mirror" "$TMP/kept/b.kdbx.mirror" "$TMP"
    fi
  done
done

[ "$bad" = 0 ] || { echo "FAIL: a value with no conflict screen didn't reach every device"; exit 1; }
echo "PASS: a value with no conflict screen reaches every device, set or cleared"
