#!/usr/bin/env bash
#
# Scenario: TWO PROCESSES SAVE ONE VAULT AT ONCE. An app and its AutoFill
# extension share a mirror and a vault file, and each saves for itself. Their
# saves can cross: each projects the mirror, and the later rename can carry
# the older projection. Whichever way it falls, a process that answered that
# it saved must be right once both are done.
#
# An edit made while another process is writing the mirror can be refused
# ("database is locked"). That is an edit never accepted, before any save, so
# the scenario makes it again. A save refused for it is a failure.
#
# Each round, several processes each make an edit and lock, all together.
# Then the mirror is deleted and the file must hold every accepted edit.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -uo pipefail
. "$(dirname "$0")/save-owed-common.inc"

ROUNDS=6
WRITERS=3

# Make edit $1 and lock, from an engine of its own, into $2.
edit_and_lock() {
    local out="$2"
    : >"$out.retries"
    while ! engine_already_open lock "$A" --edit "$1" >"$out" 2>&1; do
        grep -E "create_entry: .*database is locked" "$out" >/dev/null || return 1
        echo "$1" >>"$out.retries"
    done
}

A="$TMP/a.kdbx"
new_vault "$A"
expected=("Original")
retries=0
for round in $(seq "$ROUNDS"); do
    CASE="round $round"
    pids=()
    for writer in $(seq "$WRITERS"); do
        edit_and_lock "Edit $round-$writer" "$TMP/out-$writer" &
        pids+=($!)
    done
    for i in "${!pids[@]}"; do
        writer=$((i + 1))
        wait "${pids[$i]}" || fail "$CASE, writer $writer: $(cat "$TMP/out-$writer")"
        expected+=("Edit $round-$writer")
        retries=$((retries + $(wc -l <"$TMP/out-$writer.retries")))
    done
    file_holds "$A" "${expected[@]}"
done

rm -rf "$A.mirror"
file_holds "$A" "${expected[@]}"
echo "PASS: save-owed-two-processes (${#expected[@]} entries kept; $retries edits refused and made again)"
