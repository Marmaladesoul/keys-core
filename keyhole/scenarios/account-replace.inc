# Shared by the scenarios that replace the account's keys by hand, one
# keyhole process per device. Sourced after account-common.inc, not run. The
# room each works in is $ROOM, made by account-removal-setup.

KEYFILE="$WORK/shared.key"
head -c 100 /dev/urandom >"$KEYFILE"

# A local vault every device backs up beside the fixture's synced ones; its
# bytes are opaque to the backup.
NOTES="$WORK/notes"
printf 'a kdbx' >"$NOTES.kdbx"
head -c 32 /dev/urandom >"$NOTES.keyfile"
printf 'notes password' >"$NOTES.password"

# backed_up <label> <who> <generation> <vouched> [backup-write flags...]:
# <who>'s device writes a backup in a fresh process, with `notes` and its
# `shared` (the keyfile it holds), and the code in the file $CODE (the
# setup's, unless set) opens it at <generation>.
backed_up() {
    local label="$1" who="$2" generation="$3" vouched="$4" file
    shift 4
    file="$WORK/$label-$who.keysbackup"
    run backup-write "$ROOM/$who" "$file" --device-name "$who" "$@" \
        --vault "notes=$NOTES.kdbx:$NOTES.keyfile:$NOTES.password" \
        --synced "shared=$NOTES.kdbx:$ROOM/$who/vault-shared.keyfile:$NOTES.password"
    expect "backup: written"
    run backup-restore "$file" "${CODE:-$ROOM/recovery-code}" "$WORK/$label-restored-$who"
    expect "backup: opened"
    expect "backup generation $generation"
    expect "backup vouched-by-code $vouched"
    cmp -s "$WORK/$label-restored-$who/shared.keyfile" "$ROOM/$who/vault-shared.keyfile" \
        || { echo "FAIL: $who's backup holds another keyfile for shared than it does"; exit 1; }
}

# replace_keys <label> <runner> <watcher or -> "<runner's flags>"
# <follower[:flags]>...: <runner> runs Lost or Stolen, keeping the followers,
# while each follows and the watcher, removed, watches, a process each, in the
# room $ROOM. Flags are words without spaces. Nobody running it has a copy of
# `bobs`, so it is left out of the new document. Output in
# $WORK/<label>-<who>.out.
replace_keys() {
    local label="$1" runner="$2" watcher="$3" runs="$4"
    shift 4
    local rendezvous="$WORK/$label-rendezvous" pids=() names=() awaits=() keeps=() spec who flags
    mkdir -m 700 "$rendezvous"
    for spec in "$@"; do
        who="${spec%%:*}"
        flags=""
        [ "$spec" = "$who" ] || flags="${spec#*:}"
        # shellcheck disable=SC2086
        "$KEYHOLE" account-follow "$ROOM/$who" --rendezvous "$rendezvous" --serving "$runner" \
            --written-off bobs $flags >"$WORK/$label-$who.out" 2>&1 &
        pids+=($!)
        names+=("$who")
        awaits+=(--await "$who")
        keeps+=(--keep "$who")
    done
    if [ "$watcher" != - ]; then
        "$KEYHOLE" account-removed-watch "$ROOM/$watcher" --rendezvous "$rendezvous" \
            --serving "$runner" >"$WORK/$label-$watcher.out" 2>&1 &
        pids+=($!)
        names+=("$watcher")
        awaits+=(--await "$watcher")
    fi
    local failed=""
    # shellcheck disable=SC2086
    "$KEYHOLE" account-lost-or-stolen "$ROOM/$runner" $runs \
        "${keeps[@]}" --rendezvous "$rendezvous" "${awaits[@]}" \
        >"$WORK/$label-$runner.out" 2>&1 || failed="$runner"
    local i
    for i in "${!pids[@]}"; do
        wait "${pids[$i]}" || failed="$failed ${names[$i]}"
    done
    if [ -n "$failed" ]; then
        echo "FAIL: $label exited non-zero: $failed"
        for who in "$runner" "${names[@]}"; do echo "--- $who"; cat "$WORK/$label-$who.out"; done
        exit 1
    fi
}

out() { OUT="$(cat "$WORK/$1-$2.out")"; }

expect_line_re() {
    grep -qE -- "$1" <<<"$OUT" || { echo "FAIL: no line matching '$1' in:"; echo "$OUT"; exit 1; }
}
