# Shared by the save-owed and lock scenarios. Sourced, not run.

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'chmod -R u+rwx "$TMP" 2>/dev/null; rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*"; exit 1; }

# A vault at $1 holding one entry, "Original".
new_vault() {
    "$KEYHOLE" create "$1" >/dev/null || fail "create $1"
    "$KEYHOLE" create-entry "$1" "Original" >/dev/null || fail "seed $1"
}

# What another writer holds: a copy of $1 with an entry titled $3, at $2.
another_writer() {
    cp "$1" "$2"
    "$KEYHOLE" create-entry "$2" "$3" >/dev/null || fail "another writer's edit"
    rm -rf "$2.mirror"
}

# Run a verb over the mirror as it stands: a client whose engine was open
# before the file changed. Everything the verb does is then the call's own.
engine_already_open() { KEYHOLE_SKIP_OPEN_SYNC=1 "$KEYHOLE" "$@"; }

# Fail unless a fresh read of the vault file $1 lists every other argument.
file_holds() {
    local vault="$1" probe="$TMP/probe.kdbx" listing title
    shift
    cp "$vault" "$probe"
    rm -rf "$probe.mirror"
    listing="$("$KEYHOLE" list "$probe")" || fail "$vault doesn't open afresh"
    for title in "$@"; do
        grep -F -- "$title" <<<"$listing" >/dev/null \
            || fail "$CASE: the file lacks '$title': $listing"
    done
}

# Fail unless $1, a verb's output, has the line $2.
expect_line() {
    grep -xF -- "$2" <<<"$1" >/dev/null || fail "$CASE: expected '$2', got: $1"
}

# Run a verb that must be refused as $1, leaving a write owed.
expect_refused() {
    local refusal="$1" out
    shift
    if out="$(engine_already_open "$@" 2>"$TMP/refused.err")"; then
        fail "$CASE: expected a refusal, got: $out"
    fi
    expect_line "$out" "refused=$refusal dirty=true"
}
