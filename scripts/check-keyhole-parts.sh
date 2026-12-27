#!/usr/bin/env bash
#
# check-keyhole-parts.sh <dir>: checks that the keyhole scenarios CI split
# across machines all ran and passed. <dir> holds each part's verdicts
# (keyhole/scenarios/run-all.sh's KEYHOLE_VERDICTS files, any names): every
# scenario must be there exactly once, as PASS, and nothing else may be. So
# a scenario no part was given, or one a part never got to, fails the run
# rather than going unrun.

set -euo pipefail

[ $# -eq 1 ] && [ -d "$1" ] || { echo "usage: $0 <directory of verdict files>"; exit 2; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCENARIOS="$ROOT/keyhole/scenarios"

# Every *.sh there but run-all.sh is a scenario, as run-all.sh counts them.
want="$(for s in "$SCENARIOS"/*.sh; do
    name="$(basename "$s")"
    [ "$name" = "run-all.sh" ] || echo "$name"
done | sort)"

verdicts="$(find "$1" -type f -exec cat {} + | sort)"
ran="$(awk '{ print $1 }' <<<"$verdicts")"

# report <heading> <names>: one indented line a name.
report() {
    echo "$1"
    while IFS= read -r name; do echo "  $name"; done <<<"$2"
    status=1
}

status=0
missing="$(comm -23 <(echo "$want") <(echo "$ran" | sort -u))"
extra="$(comm -13 <(echo "$want") <(echo "$ran" | sort -u))"
twice="$(sort <<<"$ran" | uniq -d)"
failed="$(awk '$2 != "PASS" { print $1 }' <<<"$verdicts")"
[ -z "$missing" ] || report "no part ran these scenarios:" "$missing"
[ -z "$extra" ] || report "a part ran these, which aren't scenarios here:" "$extra"
[ -z "$twice" ] || report "more than one part ran these:" "$twice"
[ -z "$failed" ] || report "these didn't pass:" "$failed"
[ "$status" -ne 0 ] || echo "all $(echo "$want" | wc -l | tr -d ' ') scenarios ran once each and passed"
exit "$status"
