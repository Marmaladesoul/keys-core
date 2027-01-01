#!/usr/bin/env bash
#
# Scenario: the master password of a synced vault changes on one device, and
# every device that has the vault ends on it, with nothing lost and no file
# that opens with neither password. The device that changes it is killed after
# setting the new password aside, after the account heard of it and after its
# file changed, another is killed following, two devices change it at once, a
# removal overtakes a change, and a device that has changed over follows the
# account to a new fleet document that only has the password before. One
# changed by another app stays on that device, started again too, until the
# user passes it on. Last, a re-key brings a new password.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

FOLLOW="--follow-password"
# What each device's vault file opens with now.
OLD="$KEYHOLE_PASSWORD"
PW_a="$OLD" PW_b="$OLD" PW_c="$OLD"
export CHOSEN=""

password_of() { local var="PW_$1"; echo "${!var}"; }

# now_opens <name> <password> <not>: the device's file opens with the first
# password and not the second, which its later runs are given.
now_opens() {
    opens_with "$1" "$2" || { echo "FAIL: $1's file doesn't open with '$2'"; dump; exit 1; }
    if opens_with "$1" "$3"; then
        echo "FAIL: $1's file still opens with '$3'"; dump; exit 1
    fi
    eval "PW_$1=\$2"
}

# run <name> [flags...]: that device's run, given its present password.
run() {
    local who="$1" dir="$WORK/device-$1"; shift
    as "$who"
    KEYHOLE_PASSWORD="$(password_of "$who")" serve "$who" "$dir" "$WORK/$who.kdbx" "$@"
}

edit() {
    as "$1"
    KEYHOLE_PASSWORD="$(password_of "$1")" \
        "$KEYHOLE" create-entry "$WORK/$1.kdbx" "$2" $(keyfile) >/dev/null
}

# holds <title> <name>...: the entry is in each device's file.
holds() {
    local title="$1" who; shift
    for who in "$@"; do
        as "$who"
        KEYHOLE_PASSWORD="$(password_of "$who")" on_disk "$WORK/$who.kdbx" "$title"
    done
}

# change_alone <name> <password>: it changes the password with no other
# device running, and sees it through.
change_alone() {
    export CHOSEN="$2"
    run "$1" "$FOLLOW" --change-password CHOSEN
    await "$1" "^serve: password change finished$"
    stop "$1"
    now_opens "$1" "$2" "$(password_of "$1")"
}

# arrives <title> <password> <name>...: the entry reaches each device's
# file, which opens with that password by now, while it runs.
arrives() {
    local title="$1" password="$2" who; shift 2
    for who in "$@"; do
        as "$who"
        KEYHOLE_PASSWORD="$password" await_in_file "$WORK/$who.kdbx" "$title"
    done
}

# settled <name>...: each has published its file and merged the others'.
settled() {
    local who
    for who in "$@"; do await_status "$who" "$SETTLED"; done
}

# killed <name> <step>: its run ended there and then (--stop-changing).
killed() {
    await "$1" "^serve: killed after $2$"
    wait "$(cat "$WORK/$1.pid")"
    rm -f "$WORK/$1.pid"
}

stop_each() { local who; for who in "$@"; do stop "$who"; done; }

id_of() { "$KEYHOLE" device-id "$WORK/device-$1"; }

three_members

echo "--- killed at each step, with an edit made elsewhere"
FIRST="first-new-password"
edit b "Made on B while A changed the password"
export CHOSEN="$FIRST"
run a --change-password CHOSEN --stop-changing aside
killed a Aside
now_opens a "$OLD" "$FIRST"
run a "$FOLLOW"
await a "^serve: a password change never reached the account$"
stop a
run a --change-password CHOSEN --stop-changing record
killed a Record
now_opens a "$OLD" "$FIRST"
run a "$FOLLOW" --stop-changing file
await a "^serve: finishing a password change cut short$"
killed a File
now_opens a "$FIRST" "$OLD"
echo "ok: A's file opens with one password or the other wherever it stops"

run a "$FOLLOW"
run b "$FOLLOW" --stop-changing aside
await a "^serve: password change finished$"
killed b Aside
run b "$FOLLOW" --stop-changing record
await b "^serve: password changed by .*$(id_of a)"
killed b Record
never b "another app"
now_opens b "$OLD" "$FIRST"
run b "$FOLLOW"
run c "$FOLLOW"
await b "^serve: finishing a password change cut short$"
await c "^serve: password changed by .*$(id_of a)"
for who in b c; do await "$who" "^serve: password change finished$"; done
arrives "Made on B while A changed the password" "$FIRST" a b c
settled a b c
stop_each a b c
for who in b c; do now_opens "$who" "$FIRST" "$OLD"; done
holds "Made on B while A changed the password" a b c
echo "ok: all three end on the new password, with the edit made on B"

echo "--- a new fleet document with only the password before"
room_d="$WORK/room-d"
mkdir -m 700 "$room_d"
KEYFILE="$WORK/old.keyfile"
"$KEYHOLE" create "$WORK/d.kdbx" $(keyfile) >/dev/null
run a --add-device "$room_d"
run b
run c
cp "$WORK/old.keyfile" "$WORK/d.keyfile"
as d; serve d "$WORK/device-d" "$WORK/d.kdbx" --join-account "$room_d" --name Device-D --create "$WORK/ticket-d"
for who in a b c d; do await "$who" "^account: open devices=4 roster=4 problems=\[\]$"; done
settled a b c
stop_each d a b c
SECOND="second-new-password"
change_alone a "$SECOND"
run a "$FOLLOW"
run b "$FOLLOW"
await b "^serve: password change finished$"
settled a b
stop_each a b
now_opens b "$SECOND" "$FIRST"
run c --remove-device "$WORK/device-d"
await c "^serve: removed device epoch="
stop c
run b "$FOLLOW"
run c "$FOLLOW"
await b "^account: open devices=3 roster=3 problems=\[\]$"
await c "^serve: password change finished$"
settled b c
never b "^serve: password changed by"
run a "$FOLLOW"
await a "^account: open devices=3 roster=3 problems=\[\]$"
settled a
never a "^serve: password changed by"
stop_each a b c
now_opens b "$SECOND" "$FIRST"
now_opens a "$SECOND" "$FIRST"
now_opens c "$SECOND" "$FIRST"
echo "ok: B and A keep the new password, and C gets it from them"

echo "--- two changes at once"
edit a "Made on A before both changed it"
edit b "Made on B before both changed it"
change_alone a "chosen-on-a"
change_alone b "chosen-on-b"
for who in a b c; do run "$who" "$FOLLOW"; done
await_any "^serve: password changed by" a b
await c "^serve: password change finished$"
for who in a b; do
    grep -q "^serve: password changed by" "$WORK/$who.out" || continue
    await "$who" "^serve: password change finished$"
done
# The device whose change lost is the one told of another.
WON="chosen-on-a" LOST="chosen-on-b"
if grep -q "^serve: password changed by" "$WORK/a.out"; then
    WON="chosen-on-b" LOST="chosen-on-a"
fi
for title in "Made on A before both changed it" "Made on B before both changed it"; do
    arrives "$title" "$WON" a b c
done
settled a b c
stop_each a b c
for who in a b c; do now_opens "$who" "$WON" "$LOST"; done
holds "Made on A before both changed it" a b c
holds "Made on B before both changed it" a b c
echo "ok: one of the two wins on all three, and both edits are kept"

echo "--- changed by another app"
OUTSIDE="changed-outside"
as a
KEYHOLE_PASSWORD="$WON" KEYHOLE_NEW_PASSWORD="$OUTSIDE" \
    "$KEYHOLE" rekey "$VA" $(keyfile) --new-keyfile "$KEYFILE" >/dev/null
now_opens a "$OUTSIDE" "$WON"
edit a "Made on A after another app"
run b "$FOLLOW"
run a "$FOLLOW"
await a "^serve: another app changed the file's password$"
await_status a "publish=PasswordDiffers"
edit c "Made on C meanwhile"
run c "$FOLLOW"
await b "^activity: Merged( |$)"
settled b c
never a "^activity: Published( |$)"
for who in b c; do never "$who" "(password differs|MergeFailed)"; done
stop a
# Started again with the question still open.
run a "$FOLLOW"
await a "^serve: another app changed the file's password$"
await_status a "publish=PasswordDiffers"
never a "^activity: Published( |$)"
stop a
run a "$FOLLOW" --pass-on-password
await a "^serve: passed the file's password on$"
for who in b c; do await "$who" "^serve: password change finished$"; done
arrives "Made on A after another app" "$OUTSIDE" a b c
arrives "Made on C meanwhile" "$OUTSIDE" a b c
settled a b c
stop_each a b c
for who in b c; do now_opens "$who" "$OUTSIDE" "$WON"; done
holds "Made on A after another app" a b c
holds "Made on C meanwhile" a b c
echo "ok: nothing goes out under it until the user passes it on"

echo "--- a change overtaken by a removal"
OVERTAKEN="overtaken-password"
export CHOSEN="$OVERTAKEN"
run a --change-password CHOSEN --stop-changing file
killed a File
now_opens a "$OVERTAKEN" "$OUTSIDE"
run b --remove-device "$C" --rekey
await b "^serve: removed device epoch="
await b "^serve: took up re-key doc "
run a "$FOLLOW"
# A may first finish its change on the old document. It is told either way.
await a "^serve: (the new password was overtaken by the re-key|password change finished)$"
await a "^serve: the re-key's password is from $(id_of b)$"
await a "^serve: took up re-key doc "
settled a b
stop_each a b
for who in a b; do now_opens "$who" "$OUTSIDE" "$OVERTAKEN"; done
echo "ok: one password, and A is told its change is lost"

echo "--- a re-key with a new password"
LAST="changed-by-a-rekey"
edit b "Made on B before the re-key"
export CHOSEN="$LAST"
run a --rekey-vault --rekey-password CHOSEN
await a "^serve: re-keyed the vault members="
await a "^serve: took up re-key doc "
run b
await b "^serve: the re-key's password is from $(id_of a)$"
await b "^serve: took up re-key doc "
arrives "Made on B before the re-key" "$LAST" a b
settled a b
stop_each a b
never a "overtaken"
for who in a b; do now_opens "$who" "$LAST" "$OUTSIDE"; done
holds "Made on B before the re-key" a b
echo "ok: a re-key takes the new password along"

echo "PASS: $(basename "$0" .sh)"
