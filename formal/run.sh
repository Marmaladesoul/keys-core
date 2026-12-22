#!/bin/sh
# Runs every ProVerif model of every suite and checks each query's result
# against the suite's expected.txt. A suite is a directory of models
# (SUITES below), each loaded with its primitives, a transport, a binding
# and its protocol.
#
# Exits non-zero unless every query of every run prints exactly the result
# the manifest declares for it: a query expected to be true that isn't, an
# attack witness expected to be false that isn't, a query ProVerif can't
# decide, a missing or extra query, or a ProVerif error all fail the script.
# So does a manifest that is missing, empty, repeats a run, lists a run
# with no expected results, or leaves out a model under any of its suite's
# transports with the protocol's own binding. The log of every run that
# fails is printed.
#
# Usage: formal/run.sh            (ProVerif from $PROVERIF, else `proverif` on PATH)
#        JOBS=4 formal/run.sh     (runs in parallel; default is the CPU count)

set -u

PROVERIF="${PROVERIF:-proverif}"
if ! command -v "$PROVERIF" >/dev/null 2>&1; then
    echo "run.sh: ProVerif not found (set PROVERIF or put proverif on PATH)" >&2
    exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"
# keys-pairing's exchange, a vault's secrets sealed between devices,
# removing a device, the disaster-recovery backup, and sharing a vault with
# another account.
SUITES="pairing vault-secrets removal backup sharing"
# Every model must be listed with each of these. Other bindings (the
# weakened ones) are run only where a manifest lists them.
BINDINGS="current"

# The transports every model of a suite must be listed with.
transports_of() {
    case "$1" in
        pairing) echo "claimed authenticated" ;;
        vault-secrets) echo "fleet" ;;
        removal) echo "fleet" ;;
        backup) echo "cloud" ;;
        sharing) echo "docs" ;;
    esac
}

# The worlds of a suite, as its protocol.pvl names them: every model's
# process must run exactly one, written `<World> |`.
worlds_of() {
    case "$1" in
        pairing) echo "KemBroken|KemIntact" ;;
        vault-secrets)
            echo "ClassicalIntact|ClassicalBrokenAfterUse|ClassicalBroken|SignaturesBroken" ;;
        removal) echo "ClassicalIntact|ClassicalBrokenAfterUse|ClassicalBroken" ;;
        backup) echo "ClassicalIntact|ClassicalBrokenAfterUse|ClassicalBroken" ;;
        sharing) echo "ClassicalIntact|ClassicalBrokenAfterUse|ClassicalBroken" ;;
    esac
}

# The file a run's verdict is written to. Suite, model, transport and
# binding identify a run; a manifest may not list the same run twice.
verdict_file() {
    echo "$out/$1.$2.$3.$4.verdict"
}

# One manifest line: run the model, write "ok" or the reason to its verdict
# file.
run_one() {
    suite=$1 model=$2 transport=$3 binding=$4 options=$5
    shift 5
    expected="$*"
    name="$suite.$model.$transport.$binding"
    verdict=$(verdict_file "$suite" "$model" "$transport" "$binding")

    set --
    case "$options" in
        -) ;;
        precise) set -- -set preciseActions true ;;
        *) echo "unknown option '$options'" > "$verdict"; return ;;
    esac

    # The libraries are named by relative path, so run from the suite's
    # directory.
    if ! (cd "$here/$suite" && "$PROVERIF" "$@" \
            -lib primitives.pvl \
            -lib "transport-$transport.pvl" \
            -lib "binding-$binding.pvl" \
            -lib protocol.pvl \
            "$model.pv") > "$out/$name.log" 2>&1; then
        echo "ProVerif failed: $(grep -m1 'Error' "$out/$name.log")" > "$verdict"
        return
    fi

    # ProVerif prints one "RESULT ... is true." / "is false." / "cannot be
    # proved." line per query, in file order. Lines starting "RESULT (" are
    # commentary on the line before.
    actual=$(grep '^RESULT' "$out/$name.log" | grep -v '^RESULT (' | sed \
        -e 's/.* is true\.$/true/' \
        -e 's/.* is false\.$/false/' \
        -e 's/.* cannot be proved\.$/unproved/' | tr '\n' ' ' | sed 's/ $//')

    if [ "$actual" = "$expected" ]; then
        echo ok > "$verdict"
    else
        echo "expected [$expected] got [$actual]" > "$verdict"
    fi
}

# xargs re-enters this script once per manifest line.
if [ "${1:-}" = --run-one ]; then
    shift
    out=$KEYS_FORMAL_OUT
    run_one "$@"
    exit 0
fi

fail() {
    echo "run.sh: $*" >&2
    exit 1
}

out=$(mktemp -d "${TMPDIR:-/tmp}/keys-formal.XXXXXX") || fail "can't make a scratch directory"
trap 'rm -rf "$out"' EXIT

# ─── every manifest must be sound before anything runs ─────────────────────

# One line per run, its suite first, across every suite.
runs="$out/runs"
: > "$runs"
for suite in $SUITES; do
    manifest="$here/$suite/expected.txt"
    [ -r "$manifest" ] || fail "can't read $suite/expected.txt"
    suite_runs="$out/$suite.runs"
    grep -v -e '^#' -e '^[[:space:]]*$' "$manifest" | sed 's/[[:space:]]*$//' > "$suite_runs"
    [ -s "$suite_runs" ] || fail "$suite/expected.txt lists no runs"

    while read -r model transport binding options expected; do
        [ -n "${options:-}" ] || fail "$suite/expected.txt: the line for '$model' is incomplete"
        [ -n "$expected" ] || fail "$suite/expected.txt lists no expected results for $model $transport $binding"
        for result in $expected; do
            case "$result" in
                true|false) ;;
                *) fail "$suite/expected.txt expects '$result' of $model $transport $binding; only true and false can be expected" ;;
            esac
        done
        [ -f "$here/$suite/$model.pv" ] || fail "$suite/expected.txt names $model, but there is no $suite/$model.pv"
    done < "$suite_runs"

    repeated=$(awk '{ print $1, $2, $3 }' "$suite_runs" | sort | uniq -d)
    [ -z "$repeated" ] || fail "$suite/expected.txt lists a run more than once: $repeated"

    transports=$(transports_of "$suite")
    [ -n "$transports" ] || fail "$suite has no transports in run.sh"
    for file in "$here/$suite"/*.pv; do
        model=$(basename "$file" .pv)
        for transport in $transports; do
            for binding in $BINDINGS; do
                awk -v m="$model" -v t="$transport" -v b="$binding" \
                    '$1 == m && $2 == t && $3 == b { found = 1 } END { exit !found }' "$suite_runs" ||
                    fail "$suite/$model.pv has no manifest line for the $transport transport with the $binding binding"
            done
        done
        # A model must say which world its results are under, and only
        # one. A pairing model whose process publishes neither KEM world
        # stalls every run before ISK′, and its true queries hold
        # vacuously; a sealing model that names no world would pass as
        # though it had been asked under a break it never ran.
        named=$(worlds_of "$suite")
        worlds=$(grep -oE "\\b($named) \\|" "$file" | sort -u | wc -l | tr -d ' ')
        [ "$worlds" = 1 ] ||
            fail "$suite/$model.pv must run exactly one of: $(echo "$named" | tr '|' ' ')"
    done

    sed "s|^|$suite |" "$suite_runs" >> "$runs"
done

# ─── run ────────────────────────────────────────────────────────────────────

KEYS_FORMAL_OUT="$out" PROVERIF="$PROVERIF" \
    xargs -P "$JOBS" -L 1 "$here/run.sh" --run-one < "$runs" ||
    fail "the job pool failed"

failures=0
while read -r suite model transport binding options expected; do
    verdict=$(cat "$(verdict_file "$suite" "$model" "$transport" "$binding")" 2>/dev/null ||
        echo "no verdict (the run did not finish)")
    count=$(echo "$expected" | wc -w | tr -d ' ')
    run="$suite/$model"
    if [ "$verdict" = ok ]; then
        printf 'ok    %-32s %-14s %-8s %2s queries as expected\n' "$run" "$transport" "$binding" "$count"
    else
        printf 'FAIL  %-32s %-14s %-8s %s\n' "$run" "$transport" "$binding" "$verdict"
        failures=$((failures + 1))
        # The scratch directory goes when the script exits, so show the
        # log now: it holds the trace ProVerif found, or its error.
        {
            echo "──── log of $run $transport $binding ────"
            cat "$out/$suite.$model.$transport.$binding.log" 2>/dev/null || echo "(no log)"
            echo "──── end of log ────"
        } >&2
    fi
done < "$runs"

if [ "$failures" -gt 0 ]; then
    echo "$failures run(s) did not match their suite's expected.txt" >&2
    exit 1
fi
echo "every query matched its suite's expected.txt"
