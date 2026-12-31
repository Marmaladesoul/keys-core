# Sourced after sync-common.inc: A, B and C sync one throwaway keyfile vault,
# as members of it in one account. C is then lost, and A runs Lost or Stolen
# with the recovery code (without it, given WITHOUT_CODE), keeping B, without
# re-keying the vault, as a device does that can't open it then. A scenario
# that defines leave_out has that run instead, to have C out of the account and
# the vault left out its own way. The vault is left out of the account: A and B
# each keep their copy, and nothing is published. Every run is stopped.

EDITED="Edited on both"
A_DELETES="Deleted on A"
B_DELETES="Deleted on B"

three_members

# on <name> <verb> [args...]: one of keyhole's own verbs on that device's copy.
on() {
    local who="$1" verb="$2"; shift 2
    as "$who"; "$KEYHOLE" "$verb" "$WORK/$who.kdbx" "$@" $(keyfile)
}
start() {
    local who="$1"; shift
    as "$who"; serve "$who" "$WORK/device-$who" "$WORK/$who.kdbx" "$@"
}
# id_of <title>: the entry's id, the same on every device.
id_of() { on a list | awk -v title="$1" 'index($0, title) && !seen++ { print $1 }'; }
# lacks <name> <title>: that device's file has no entry titled so, read by a
# fresh process with the mirror gone.
lacks() {
    local listed vault="${WORK:?}/${1:?}.kdbx"
    rm -rf "${vault:?}.mirror"
    listed="$(on "$1" list)"
    if grep -qF -- "$2" <<<"$listed"; then
        echo "FAIL: '$2' is on $1:"; echo "$listed"; exit 1
    fi
}
# code_of <name>: sets $code to the code that device shows on its own screen.
code_of() {
    start "$1" --device-code
    await "$1" "^serve: device code [0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$"
    stop "$1"
    code="$(sed -n 's/^serve: device code //p' "$WORK/$1.out")"
}

for title in "$EDITED" "$A_DELETES" "$B_DELETES"; do
    on a create-entry "$title" --username before >/dev/null
done
edited="$(id_of "$EDITED")" a_deletes="$(id_of "$A_DELETES")" b_deletes="$(id_of "$B_DELETES")"
for who in a b c; do start "$who"; done
for who in b c; do await "$who" "^activity: Merged( |$)"; await "$who" "^serve: saved$"; done
for who in a b c; do await "$who" "^serve: took part$"; await_status "$who" "$SETTLED"; done
for who in a b c; do stop "$who"; done

if declare -F leave_out >/dev/null; then
    leave_out
else
    start b
    with_code=true code_given=(--recovery-code "$A/recovery-code")
    if [ -n "${WITHOUT_CODE:-}" ]; then with_code=false code_given=(); fi
    start a --lost-or-stolen --keep "$B" ${code_given[@]+"${code_given[@]}"}
    await a "^serve: would leave out $(cat "$A/sync.fleet-vault") held-by=2$"
    await a "^serve: lost or stolen epoch=1 with-code=$with_code$"
    await b "^serve: named move epoch=1 doc="
    for who in a b; do
        await "$who" "publish=NotIndexed"
        await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
    done
    stop a
    stop b
    echo "ok: C is out of the account, and so is the vault, which A and B still hold"
fi

# edit_apart: A and B each change the same entry, delete one the other leaves
# alone, and add one.
edit_apart() {
    on a update-entry "$edited" --username "on a" >/dev/null
    on b update-entry "$edited" --url "https://b.example" >/dev/null
    on a delete-entry "$a_deletes" >/dev/null
    on b delete-entry "$b_deletes" >/dev/null
    for who in a b; do on "$who" create-entry "Made on $who" >/dev/null; done
}
# hold_both_sides: A and B are on one document, and each file has what
# edit_apart changed on both, read by fresh processes with the mirrors gone.
hold_both_sides() {
    local who found listed
    [ "$(cat "$A/sync.doc")" = "$(cat "$B/sync.doc")" ] \
        || { echo "FAIL: A and B are on two documents"; exit 1; }
    for who in a b; do
        as "$who"
        for made in "Made on a" "Made on b"; do on_disk "$WORK/$who.kdbx" "$made"; done
        for gone in "$A_DELETES" "$B_DELETES"; do lacks "$who" "$gone"; done
        listed="$(on "$who" list)"
        grep -F -- "$EDITED" <<<"$listed" | grep -F -- "on a" >/dev/null \
            || { echo "FAIL: $who lost the username changed on a:"; echo "$listed"; exit 1; }
        found="$(on "$who" search "b.example")"
        grep -qF -- "$EDITED" <<<"$found" \
            || { echo "FAIL: $who lost the address changed on b:"; echo "$found"; exit 1; }
    done
}
# never_reached_c: C's file has nothing changed since it was lost.
never_reached_c() {
    local title
    for title in "Made on a" "Made on b"; do lacks c "$title"; done
}
