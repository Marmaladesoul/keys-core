#!/usr/bin/env bash
#
# Run every keyhole scenario and report. Non-zero exit if any fail — this
# is the entry point CI gates on. Each scenario is self-cleaning and uses
# its own throwaway vaults and OS-assigned ports, so they run in parallel:
# KEYHOLE_JOBS at a time, by default one per CPUS_PER_DEFAULT_JOB CPUs
# (KEYHOLE_JOBS=1 runs them one at a time). Each scenario's output goes to
# its own log; a line reports each one as it finishes, and the whole log of
# every failure is printed once all have run.
#
# Builds keyhole first: a stale binary lies.
#
# CI splits the scenarios across machines, each running one part:
#  - KEYHOLE_BUILD_ONLY=1 builds keyhole and runs nothing;
#  - KEYHOLE_PREBUILT=1 doesn't build, and fails unless keyhole is already
#    at $CARGO_TARGET_DIR/debug/keyhole (built once and handed on);
#  - KEYHOLE_PART=<i>/<n> runs part i of n. The parts are balanced by each
#    scenario's time in PART_TIMES, longest first onto the part with least
#    so far; one not listed there counts DEFAULT_PART_SECONDS. Every
#    scenario is in exactly one part;
#  - KEYHOLE_VERDICTS=<file> writes "<scenario> PASS|FAIL" for each scenario
#    run, so a later step can check that the parts ran every scenario
#    (scripts/check-keyhole-parts.sh).
#
# fuzz-replay-determinism.sh is a full CI gate: the cross-run replay
# residual (the per-device op count drawn in a $(seq …) subshell) is fixed,
# and it sweeps seeds 42/43/777 × 6 rounds proving byte-for-byte replay
# (keyhole DESIGN.md → Findings → "Fuzzer cross-run replay residual" FIXED).
# Both convergence fuzzers are full CI gates too: fuzz-convergence since
# Findings #4 + #5 (timestamp flooring + dissolved-conflict badge
# clearing), fuzz-attachments since Finding #8 (LCA generation
# disambiguation) — each soaked green at re-gate time. Timing varies
# run-to-run (wall-clock writes land on different whole-second
# boundaries), so a red there is a real convergence bug: the failure
# preserves both vaults + mirrors for post-mortem.

set -uo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"

# Most of a scenario's time is spent waiting on its own processes, but some
# derive keys or fuzz; leaving half the CPUs free keeps those from starving.
CPUS_PER_DEFAULT_JOB=2

if [ -n "${KEYHOLE_JOBS:-}" ]; then
    case "$KEYHOLE_JOBS" in
        *[!0-9]*) echo "KEYHOLE_JOBS must be a positive whole number, not '$KEYHOLE_JOBS'"; exit 2 ;;
    esac
    JOBS=$((10#$KEYHOLE_JOBS))
    [ "$JOBS" -ge 1 ] || { echo "KEYHOLE_JOBS must be a positive whole number, not '$KEYHOLE_JOBS'"; exit 2; }
else
    cpus="$(getconf _NPROCESSORS_ONLN)" ||
        { echo "can't count the CPUs: set KEYHOLE_JOBS"; exit 2; }
    JOBS=$((cpus / CPUS_PER_DEFAULT_JOB))
    [ "$JOBS" -ge 1 ] || JOBS=1
fi

# The scenarios find keyhole at $CARGO_TARGET_DIR/debug/keyhole, else under
# the workspace's target/. Pin CARGO_TARGET_DIR to the absolute directory
# cargo itself builds into, so a relative value or a target-dir set in cargo
# config can't send them to a different (missing or stale) binary.
CARGO_TARGET_DIR="$(cd "$ROOT" && cargo metadata --no-deps --format-version 1 |
    sed -nE 's/.*"target_directory":"([^"]*)".*/\1/p')"
[ -n "$CARGO_TARGET_DIR" ] || { echo "can't find cargo's target directory"; exit 2; }
export CARGO_TARGET_DIR

# A pipe into a reader that stops early (`grep -q`, `head`, an awk rule
# that exits) fails under pipefail whenever the producer is still writing
# and dies of SIGPIPE: a flake under load, and a silent exit under set -e.
# Read the pipe to its end instead; see DESIGN.md → Scenario-author rule
# (pipes).
EARLY_EXIT_READER='(^|[^|])\|[[:space:]]*(grep[[:space:]]+(-[[:alpha:]]+[[:space:]]+)*-[[:alpha:]]*q|head([[:space:]]|$)|awk[^|]*[;{][[:space:]]*exit[[:space:]]*\})'
if grep -nE "$EARLY_EXIT_READER" "$DIR"/*.sh "$DIR"/*.inc; then
    echo "a scenario pipes into a reader that stops early (above): read the pipe to its end"
    echo "('| grep … >/dev/null', '| sed -n 1p', awk '<pattern> && !seen++ {…}')"
    exit 2
fi

if [ -n "${KEYHOLE_PREBUILT:-}" ]; then
    [ -x "$CARGO_TARGET_DIR/debug/keyhole" ] ||
        { echo "KEYHOLE_PREBUILT is set, but there is no keyhole at $CARGO_TARGET_DIR/debug/keyhole"; exit 2; }
else
    echo "building keyhole…"
    ( cd "$ROOT" && cargo build ) || { echo "BUILD FAILED"; exit 2; }
fi
[ -z "${KEYHOLE_BUILD_ONLY:-}" ] || { echo "KEYHOLE_BUILD_ONLY: built keyhole, ran no scenarios"; exit 0; }

# Every *.sh here but this one is a scenario (scripts/check-keyhole-parts.sh
# counts them the same way).
scenarios=()
for s in "$DIR"/*.sh; do
    [ "$(basename "$s")" = "run-all.sh" ] && continue
    scenarios+=("$s")
done

# Each scenario's time on a CI machine, one at a time, in seconds: "<name>
# <seconds>" a line. Refresh it from a run's log when the times move
# (grep the "PASS <name> (<n>s)" lines).
PART_TIMES="$DIR/part-times.txt"
# What a scenario not yet in PART_TIMES counts for: about a slow one's time,
# so a new scenario doesn't pile onto one part unnoticed.
DEFAULT_PART_SECONDS=120

if [ -n "${KEYHOLE_PART:-}" ]; then
    case "$KEYHOLE_PART" in
        [1-9]*/[1-9]*) ;;
        *) echo "KEYHOLE_PART must be <part>/<parts>, as 2/6, not '$KEYHOLE_PART'"; exit 2 ;;
    esac
    part="${KEYHOLE_PART%%/*}"
    parts="${KEYHOLE_PART#*/}"
    case "$part$parts" in
        *[!0-9]*) echo "KEYHOLE_PART must be <part>/<parts>, as 2/6, not '$KEYHOLE_PART'"; exit 2 ;;
    esac
    [ "$part" -le "$parts" ] || { echo "KEYHOLE_PART: part $part of only $parts"; exit 2; }
    [ -r "$PART_TIMES" ] || { echo "can't read $PART_TIMES"; exit 2; }
    # Longest first (then by name, so every part reads the same plan), each
    # onto the part with the least time so far (the lowest-numbered on a
    # tie); this part's are kept.
    chosen="$(for s in "${scenarios[@]}"; do basename "$s"; done |
        awk -v times="$PART_TIMES" -v fallback="$DEFAULT_PART_SECONDS" '
            BEGIN { while ((getline line < times) > 0) { split(line, f, " "); t[f[1]] = f[2] } }
            { print (($0 in t) ? t[$0] : fallback), $0 }' |
        sort -k1,1nr -k2,2 |
        awk -v parts="$parts" -v part="$part" '
            {
                best = 1
                for (p = 2; p <= parts; p++) if (load[p] < load[best]) best = p
                load[best] += $1
                if (best == part) print $2
            }')" || { echo "couldn't work out the parts (above)"; exit 2; }
    picked=()
    for s in "${scenarios[@]}"; do
        grep -qxF "$(basename "$s")" <<<"$chosen" && picked+=("$s")
    done
    [ "${#picked[@]}" -gt 0 ] || { echo "part $part of $parts has no scenarios: fewer parts, then"; exit 2; }
    scenarios=("${picked[@]}")
    printf 'part %s of %s\n' "$part" "$parts"
fi

LOGS="$(mktemp -d "${TMPDIR:-/tmp}/keyhole-scenarios.XXXXXX")"
export LOGS

# Runs one scenario, its output to $LOGS/<name>.log and its verdict to
# $LOGS/<name>.verdict, then reports it in one line.
run_one() {
    local script="$1" name started verdict
    name="$(basename "$script")"
    started=$SECONDS
    if bash "$script" </dev/null >"$LOGS/$name.log" 2>&1; then
        verdict=PASS
    else
        verdict=FAIL
    fi
    echo "$verdict" >"$LOGS/$name.verdict"
    printf '%s %s (%ds)\n' "$verdict" "$name" "$((SECONDS - started))"
}
export -f run_one

printf 'running %d scenarios, %d at a time\n' "${#scenarios[@]}" "$JOBS"
printf '%s\0' "${scenarios[@]}" | xargs -0 -n 1 -P "$JOBS" bash -c 'run_one "$1"' run_one

pass=0
fail=0
failed_names=()
for s in "${scenarios[@]}"; do
    name="$(basename "$s")"
    # A scenario that left no verdict (its runner was killed) failed too.
    if [ "$(cat "$LOGS/$name.verdict" 2>/dev/null)" = "PASS" ]; then
        pass=$((pass + 1))
        [ -z "${KEYHOLE_VERDICTS:-}" ] || echo "$name PASS" >>"$KEYHOLE_VERDICTS"
    else
        [ -z "${KEYHOLE_VERDICTS:-}" ] || echo "$name FAIL" >>"$KEYHOLE_VERDICTS"
        fail=$((fail + 1))
        failed_names+=("$name")
        printf '\n── %s (FAILED) ─────────────────────────\n' "$name"
        cat "$LOGS/$name.log" 2>/dev/null
    fi
done

# Passing scenarios' logs aren't printed, but their warnings still matter:
# some scenarios warn about a known condition they tolerate.
for s in "${scenarios[@]}"; do
    name="$(basename "$s")"
    grep -E '^warn:' "$LOGS/$name.log" 2>/dev/null | sed "s/^/$name: /"
done

printf '\n=========================================\n'
printf 'scenarios: %d passed, %d failed\n' "$pass" "$fail"
if [ "$fail" -ne 0 ]; then
    printf 'FAILED: %s\n' "${failed_names[*]}"
    printf 'every log is in %s\n' "$LOGS"
    exit 1
fi
rm -rf "$LOGS"
if [ -n "${KEYHOLE_PART:-}" ]; then
    echo "PART $KEYHOLE_PART GREEN (the other parts not run here)"
else
    echo "ALL GREEN"
fi
