#!/usr/bin/env bash
#
# Scenario: what a node has said it did is on disk when it says so.
#
# A node that has given back a new document's id, or said a write is done,
# has told its caller, who may record the id or tell another device. The
# process can die at any moment after that. So `durable-write` is killed
# (SIGKILL, nothing shut down) the moment it prints the line, and a node on
# the same stores, as at a relaunch, must still hold what it said:
#  - after `created`: the document;
#  - after `wrote`: the document, the entry and the entry's content. A peer
#    that heard of the entry can only get its content from this node;
#  - after `replaced` (a new author for the node): the node starts, with
#    the new author and no other, so none it replaced can sign again.
# Each is tried a few times, each in stores of its own.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
[ -x "$KEYHOLE" ] || { echo "FAIL: no keyhole at $KEYHOLE"; exit 1; }

TMP="$(mktemp -d)"
writer=""
cleanup() {
    [ -z "$writer" ] || kill -9 "$writer" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

TRIES=3
# About a full account's records.
BULK_WRITES=300
# How long the writer has to print its line.
LINE_WAIT_TENTHS=300

# kill_after <dir> <created|wrote|replaced> [durable-write options...]: runs
# the writer until it prints that line, kills it there, and leaves the line
# in $LINE.
kill_after() {
    local dir="$1" stop="$2" out="$1.out" waited=0
    shift 2
    "$KEYHOLE" durable-write "$dir" --stop-after "$stop" "$@" >"$out" 2>&1 &
    writer=$!
    LINE=""
    until LINE="$(sed -n "s/^write: $stop //p" "$out")" && [ -n "$LINE" ]; do
        kill -0 "$writer" 2>/dev/null || { echo "FAIL: the writer exited:"; cat "$out"; exit 1; }
        [ "$waited" -lt "$LINE_WAIT_TENTHS" ] || { echo "FAIL: no '$stop' line:"; cat "$out"; exit 1; }
        sleep 0.1
        waited=$((waited + 1))
    done
    kill -9 "$writer"
    wait "$writer" 2>/dev/null || true
    writer=""
}

# field <name>: the value of <name>=... in $LINE.
field() { sed -nE "s/.*(^| )$1=([^ ]+).*/\2/p" <<<"$LINE"; }

for try in $(seq 1 "$TRIES"); do
    dir="$TMP/created-$try"
    kill_after "$dir" created
    doc="$(field doc)"
    out="$("$KEYHOLE" durable-check "$dir" --doc "$doc")"
    grep -qx "check: doc open" <<<"$out" ||
        { echo "FAIL: try $try, killed once it said it created $doc:"; echo "$out"; exit 1; }
    echo "ok: created, try $try"

    dir="$TMP/wrote-$try"
    kill_after "$dir" wrote
    doc="$(field doc)"
    hash="$(field hash)"
    out="$("$KEYHOLE" durable-check "$dir" --doc "$doc" --hash "$hash")"
    grep -qx "check: whole" <<<"$out" ||
        { echo "FAIL: try $try, killed once it said it wrote $hash:"; echo "$out"; exit 1; }
    echo "ok: wrote, try $try"

    dir="$TMP/replaced-$try"
    kill_after "$dir" replaced
    author="$(field author)"
    out="$("$KEYHOLE" durable-check "$dir" 2>&1)" ||
        { echo "FAIL: try $try, killed once it said it replaced its author, it can't start:"; echo "$out"; exit 1; }
    grep -qx "check: author=$author authors=1" <<<"$out" ||
        { echo "FAIL: try $try, killed once it said its author is $author:"; echo "$out"; exit 1; }
    echo "ok: replaced, try $try"
done

# What committing costs a bulk publish: timed, not checked, as disks differ.
dir="$TMP/bulk"
kill_after "$dir" wrote --writes "$BULK_WRITES"
echo "time: $BULK_WRITES writes took $(field took_ms) ms"
out="$("$KEYHOLE" durable-check "$dir" --doc "$(field doc)" --hash "$(field hash)")"
grep -qx "check: whole" <<<"$out" ||
    { echo "FAIL: killed once it said it wrote $BULK_WRITES entries:"; echo "$out"; exit 1; }
echo "ok: bulk"
echo "PASS"
