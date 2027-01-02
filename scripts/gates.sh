#!/usr/bin/env bash
#
# The gates a pull request must pass, in CI's order. CI runs every gate by
# calling this script (one step per gate), so the commands live here and
# nowhere else: a branch that passes `scripts/gates.sh` locally passes CI.
#
# Usage:
#   scripts/gates.sh                     every gate, in CI's order
#   scripts/gates.sh GATE...             just the named gates, in the order given
#   scripts/gates.sh --quick             a fast subset; NOT CI-equivalent
#   scripts/gates.sh --list              the gate names, in order
#   scripts/gates.sh --msrv              the workspace's rust-version (CI's MSRV toolchain)
#   scripts/gates.sh --tool-version TOOL the version of TOOL that CI installs
#
# Stops at the first failing gate and names it. Build output goes to
# CARGO_TARGET_DIR when that is set, as with any cargo command.
#
# Local prerequisites, each checked by the gate that needs it: rustup with an
# up-to-date stable toolchain (CI uses the latest stable, and a new release
# can bring new clippy lints), the MSRV toolchain and the aarch64-apple-ios
# and aarch64-linux-android targets; cargo-ndk and an Android NDK
# (ANDROID_NDK_HOME); keepassxc-cli; jq; ProVerif (on PATH or via $PROVERIF); gitleaks; and
# cargo-audit, cargo-deny and cargo-vet at the versions `--tool-version`
# prints. The ios gate needs macOS. The vault tests read the keepass-core
# fixture corpus from KEYS_TEST_FIXTURES_DIR, else from a sibling
# keepass-core checkout; a missing corpus fails the test gate rather than
# letting the tests that need it skip.
#
# Not checked here, so match CI by hand: gitleaks and ProVerif at the
# versions secret-scan.yml and formal.yml pin (only their presence is
# checked), and a keepass-core checkout carrying the fixtures commit ci.yml
# pins.
#
# Adding a gate: write a gate_<name> function (dashes become underscores),
# add the name to GATES, and add a step that runs it to a workflow. The
# workflow-sync gate fails while the two lists disagree.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# CI's warning gate, for every compile and every rustdoc run. Set here,
# overriding the environment, so no caller can run a gate without it.
export RUSTFLAGS="-D warnings"
export RUSTDOCFLAGS="-D warnings"
# As in CI, where the cache action sets it: no incremental state, which would
# roughly double the target directory for no benefit to a one-off gate run.
export CARGO_INCREMENTAL=0

# The fuzz targets compile only under this cfg (cargo-fuzz sets it).
FUZZ_RUSTFLAGS="--cfg fuzzing $RUSTFLAGS"

FUZZ_MANIFEST="fuzz/Cargo.toml"
FUZZ_LOCKFILE="fuzz/Cargo.lock"

# For the keepass-pin gate: the one git source the workspaces may build from,
# the branch whose history its pinned revision must be on, and crates.io's
# source id as cargo metadata reports it.
KEEPASS_CORE_URL="https://github.com/Marmaladesoul/keepass-core"
CRATES_IO_SOURCE="registry+https://github.com/rust-lang/crates.io-index"
KEEPASS_CORE_BRANCH="main"

# iroh-docs is pinned (root Cargo.toml [patch]) to a commit of our fork, which
# carries four unreleased fixes: #117 and #118 from upstream's main, and the
# open pull requests #111 and #114. So it too comes from git until a release
# carries them. The pin gate verifies the locked rev is on this branch's
# history. Remove this and the iroh-docs arm of the pin gate once iroh-docs
# publishes a release that carries all four.
IROH_DOCS_URL="https://github.com/Marmaladesoul/iroh-docs"
IROH_DOCS_BRANCH="carried-fixes"
# The exact commit Cargo.toml's [patch] pins. The gate accepts only this rev,
# so the exception can't silently widen to another git commit; bump it here
# together with the [patch] when the pin moves.
IROH_DOCS_REV="508350902fdaed34556d991e85ff27967f6ebecb"

# The sibling keepass-core checkout the vault tests fall back to when
# KEYS_TEST_FIXTURES_DIR is unset (see crates/keys-ffi/tests/common/mod.rs).
SIBLING_FIXTURES_DIR="$ROOT/../KeepassCore/tests/fixtures"

# Advisories cargo audit ignores. deny.toml carries the same list, with the
# rationale and drop trigger for each:
#   RUSTSEC-2026-0459  SQLite < 3.54 -wal page-size read (no patched SQLCipher build yet)
AUDIT_IGNORES="RUSTSEC-2026-0459"

# Patterns that must never appear in this public repo: secret-scan's
# PII / private-marker denylist. Tune as the project evolves.
PII_PATTERNS='brownboot\.com|ncdlife\.org|myoikos\.life|/Users/[A-Za-z]|/home/[A-Za-z]|_project-management|_localdocs|(^|[^A-Za-z])bogsy([^A-Za-z]|$)|marmalademail'
# The files whose job is to list those patterns.
PII_EXEMPT_FILES=("scripts/gates.sh" ".gitignore" "CLAUDE.md")

# The workflows whose steps gate a pull request. The workflow-sync gate
# checks that they run every gate here, and nothing besides.
GATING_WORKFLOWS=(".github/workflows/ci.yml" ".github/workflows/formal.yml" ".github/workflows/secret-scan.yml")

# Every gate, in the order CI runs them: the "fmt, clippy, test, doc" job and
# the keyhole parts, then the iOS, Android, MSRV, audit, deny and vet jobs of
# ci.yml, then formal.yml and secret-scan.yml.
GATES=(
    workflow-sync
    fmt
    clippy
    test
    test-pairing-release
    fuzz-fmt
    fuzz-check
    clippy-ffi-default
    doc
    keyhole
    ios
    android
    msrv
    audit
    audit-fuzz
    deny
    deny-fuzz
    keepass-pin
    vet
    vet-fuzz
    formal
    gitleaks
    pii-markers
)

# --quick runs these: the compile-and-lint gates plus the fast static checks.
# It skips the keyhole scenarios, the release-profile tests, the iOS, Android
# and MSRV builds, the supply-chain checks, the formal models and the history
# scan, so a quick pass says nothing about those.
QUICK_GATES=(
    workflow-sync
    fmt
    clippy
    test
    fuzz-fmt
    fuzz-check
    clippy-ffi-default
    doc
    pii-markers
)

# The versions of the cargo tools CI installs, and the local copies must match.
tool_version() {
    case "$1" in
        cargo-audit) echo "0.23.0" ;;
        cargo-deny) echo "0.22.0" ;;
        cargo-vet) echo "0.10.3" ;;
        cargo-ndk) echo "4.1.2" ;;
        *) die "no pinned version for '$1'" ;;
    esac
}

msrv() {
    sed -nE 's/^rust-version = "([^"]+)"$/\1/p' Cargo.toml
}

die() {
    echo "gates.sh: $*" >&2
    exit 2
}

require_command() {
    local cmd="$1" hint="$2"
    command -v "$cmd" >/dev/null 2>&1 || die "'$cmd' not found: $hint"
}

# A cargo subcommand at exactly the version CI pins.
require_cargo_tool() {
    local tool="$1" subcommand="${1#cargo-}" want have
    want="$(tool_version "$tool")"
    have="$(cargo "$subcommand" --version 2>/dev/null | awk '{print $NF}')" ||
        have=""
    [ "$have" = "$want" ] ||
        die "$tool ${have:-not installed}, CI uses $want: cargo install $tool --version $want --locked"
}

# --- the gates ---------------------------------------------------------------

# Every gate here is run by a gating workflow, every gate a workflow runs is
# here, and the gating workflows run no cargo, keyhole, ProVerif or gitleaks
# command except through this script.
gate_workflow_sync() {
    local expected called stray
    expected="$(printf '%s\n' "${GATES[@]}" | sort -u)"
    called="$(grep -hvE '^[[:space:]]*#' "${GATING_WORKFLOWS[@]}" |
        grep -oE 'scripts/gates\.sh( +[a-z][a-z0-9-]*)+' | tr -s ' ' '\n' |
        grep -v '^scripts/gates\.sh$' | sort -u)"
    if [ "$expected" != "$called" ]; then
        echo "The gate list here and the gating workflows disagree:"
        diff <(echo "$expected") <(echo "$called") |
            sed -nE 's/^< (.*)/  not run by any workflow: \1/p; s/^> (.*)/  run by a workflow but not a gate here: \1/p'
        return 1
    fi
    # The keyhole build alone also calls the keyhole gate, so check that the
    # parts' results are checked too: without that the scenarios could go
    # unrun.
    grep -vE '^[[:space:]]*#' .github/workflows/ci.yml |
        grep -E 'run: +scripts/check-keyhole-parts\.sh' >/dev/null || {
        echo "ci.yml no longer checks that the keyhole parts ran every scenario (scripts/check-keyhole-parts.sh)"
        return 1
    }
    stray="$(grep -nE '(cargo +(\+[^ ]+ +)?(fmt|clippy|test|nextest|check|build|doc|audit|deny|vet)|run-all\.sh|formal/run\.sh|gitleaks +detect|git +grep)' \
        "${GATING_WORKFLOWS[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(#|- name:|name:)' || true)"
    if [ -n "$stray" ]; then
        echo "A gating workflow runs a gate command directly; run it through scripts/gates.sh:"
        echo "$stray"
        return 1
    fi
}

gate_fmt() {
    cargo fmt --all -- --check
}

gate_clippy() {
    cargo clippy --workspace --all-targets --all-features -- -D warnings
}

gate_test() {
    if [ -z "${KEYS_TEST_FIXTURES_DIR:-}" ]; then
        export KEYS_TEST_FIXTURES_DIR="$SIBLING_FIXTURES_DIR"
    fi
    [ -d "$KEYS_TEST_FIXTURES_DIR" ] ||
        die "no KDBX fixture corpus at $KEYS_TEST_FIXTURES_DIR: set KEYS_TEST_FIXTURES_DIR to a keepass-core checkout's tests/fixtures"
    # Absolute: each test binary runs from its own crate's directory.
    KEYS_TEST_FIXTURES_DIR="$(cd "$KEYS_TEST_FIXTURES_DIR" && pwd)"
    cargo test --workspace --all-features --no-fail-fast
}

# keys-pairing's freed-memory checks depend on what the optimiser does with
# a secret, so they run optimised (the release profile) and unoptimised. The
# dev profile builds keys-pairing at opt-level 1 (see Cargo.toml), so the
# unoptimised run sets that package back to 0. Only keys-pairing's own units
# change, so the rest of the dev build is reused rather than rebuilt.
UNOPTIMISED_PAIRING=(--config 'profile.dev.package.keys-pairing.opt-level=0')
gate_test_pairing_release() {
    require_command jq "install jq (it reads cargo's build messages)"
    cargo test -p keys-pairing --release
    local built
    built="$(cargo test -p keys-pairing "${UNOPTIMISED_PAIRING[@]}" --no-run --message-format=json |
        jq -r 'select(.reason == "compiler-artifact" and .target.name == "keys_pairing")
            | .profile.opt_level' | sort -u)"
    echo "keys-pairing's unoptimised run is built at opt-level: ${built//$'\n'/, }"
    [[ "$built" == "0" ]] || die "keys-pairing's unoptimised run was not built at opt-level 0"
    cargo test -p keys-pairing "${UNOPTIMISED_PAIRING[@]}"
}

# The fuzz targets are their own workspace and otherwise compile only in the
# nightly fuzz workflow, so a change that breaks them would go unnoticed.
gate_fuzz_fmt() {
    cargo fmt --manifest-path "$FUZZ_MANIFEST" --all -- --check
}

gate_fuzz_check() {
    RUSTFLAGS="$FUZZ_RUSTFLAGS" cargo check --manifest-path "$FUZZ_MANIFEST" --locked
}

# The clippy gate builds keys-ffi with its test scaffolding (--all-features);
# clients build it without, so check that shape too.
gate_clippy_ffi_default() {
    cargo clippy -p keys-ffi --all-targets -- -D warnings
}

gate_doc() {
    cargo doc --workspace --no-deps --all-features
}

gate_keyhole() {
    # (Building alone needs no KeePassXC: see run-all.sh for how CI splits
    # the scenarios across machines.)
    [ -n "${KEYHOLE_BUILD_ONLY:-}" ] ||
        require_command keepassxc-cli "install KeePassXC (the scenarios seed real-world KDBX files with it)"
    ./keyhole/scenarios/run-all.sh
}

# Code cfg-gated per Apple platform can break the iOS staticlib while every
# host build stays green, and a dependency can type-check yet fail to compile
# for the device. Build the staticlib the iOS app links (staticlib only: the
# crate's cdylib doesn't link for iOS).
gate_ios() {
    [ "$(uname -s)" = "Darwin" ] || die "the ios gate needs macOS (the iOS SDK)"
    cargo rustc --target aarch64-apple-ios -p keys-ffi --lib --crate-type staticlib
}

# The same for Android: the shared library the Android app loads, built with
# the NDK's toolchain for its arm64 ABI, at the app's minimum API level.
ANDROID_ABI="arm64-v8a"
ANDROID_MIN_SDK=30
gate_android() {
    require_cargo_tool cargo-ndk
    [ -n "${ANDROID_NDK_HOME:-}" ] || die "set ANDROID_NDK_HOME to an Android NDK"
    cargo ndk -t "$ANDROID_ABI" -P "$ANDROID_MIN_SDK" rustc -p keys-ffi --lib --crate-type cdylib
}

# The workspace's rust-version is a promise; this keeps it true.
gate_msrv() {
    local version
    version="$(msrv)"
    [ -n "$version" ] || die "no rust-version in Cargo.toml"
    cargo "+$version" check --workspace --all-features --all-targets --locked
}

gate_audit() {
    require_cargo_tool cargo-audit
    local args=() id
    for id in $AUDIT_IGNORES; do args+=(--ignore "$id"); done
    cargo audit "${args[@]}"
}

gate_audit_fuzz() {
    require_cargo_tool cargo-audit
    cargo audit --file "$FUZZ_LOCKFILE"
}

# Licence, source and banned-crate allowlists, and duplicate versions:
# config in deny.toml, which the fuzz workspace shares.
gate_deny() {
    require_cargo_tool cargo-deny
    cargo deny --log-level warn --all-features check
}

gate_deny_fuzz() {
    require_cargo_tool cargo-deny
    cargo deny --log-level warn --manifest-path "$FUZZ_MANIFEST" --all-features --locked check
}

# keepass-core and keepass-merge are git dependencies, pinned by rev in the
# workspace manifest. GitHub serves any commit in a repository's fork network
# through that repository's URL, so a locked commit that fetches fine may exist
# only in someone's fork. Asks cargo what each workspace resolves (not a read of
# the lockfile's text, which cargo parses as TOML) and checks: no committed
# cargo config, which could replace a source; every package comes from
# crates.io or this repo, except keepass-core and keepass-merge; those two come
# from keepass-core's URL, locked at exactly the manifest's full rev; and that
# rev is on keepass-core's own main. Needs the network.
# git can finish a fetch by writing a commit-graph in a detached background
# process (auto gc / maintenance). That process can still hold
# <repo>/objects/info/commit-graphs when this gate's EXIT trap removes $tmp, so
# `rm -rf` fails with "Directory not empty". Make a bare repo that never
# auto-gcs, auto-maintains, writes a commit-graph on fetch, or detaches a gc,
# so no background git outlives the fetch into the clean-up.
init_quiet_bare() {
    git init -q --bare "$1"
    git --git-dir="$1" config gc.auto 0
    git --git-dir="$1" config gc.autoDetach false
    git --git-dir="$1" config maintenance.auto false
    git --git-dir="$1" config fetch.writeCommitGraph false
}

gate_keepass_pin() {
    require_command jq "install jq (it reads cargo metadata's JSON)"
    local config tmp manifest metadata locked sources rev status
    # By path component and ignoring case: a .cargo symlink, or .CARGO on a
    # case-insensitive filesystem, loads as config too.
    config="$(git ls-files | grep -iE '(^|/)\.cargo(/|$)' || true)"
    if [ -n "$config" ]; then
        echo "A committed cargo config can replace a dependency's source unseen by this gate; keep .cargo/ untracked:"
        echo "$config"
        return 1
    fi

    tmp="$(mktemp -d)"
    # Expanded now: the trap runs after this function's locals are gone.
    trap "rm -rf -- '$tmp'" EXIT
    # cargo runs from the empty temp dir, so a developer's own (gitignored)
    # .cargo/config.toml here, such as a paths override, can't change what is
    # checked: the gate sees what CI and the release build resolve.
    locked=""
    for manifest in Cargo.toml "$FUZZ_MANIFEST"; do
        metadata="$(cd "$tmp" && cargo metadata --locked --format-version 1 --manifest-path "$ROOT/$manifest")"
        locked+="$(jq -r --arg registry "$CRATES_IO_SOURCE" '.packages[]
            | select(.source != $registry)
            | select(.source != null or (.name | startswith("keepass-")))
            | "\(.name) \(.source)"' <<<"$metadata")"$'\n'
    done
    locked="$(sort -u <<<"$locked" | sed '/^$/d')"

    # iroh-docs is the one other git crate allowed, pinned to a commit of our
    # fork for four unreleased fixes. Check and strip its row, then the
    # rest must be exactly keepass-core/-merge.
    local iroh_rows iroh_sources iroh_rev
    iroh_rows="$(grep '^iroh-docs ' <<<"$locked" || true)"
    locked="$(grep -v '^iroh-docs ' <<<"$locked" || true)"
    if [ -n "$iroh_rows" ]; then
        iroh_sources="$(cut -d' ' -f2 <<<"$iroh_rows" | sort -u)"
        iroh_rev="${iroh_sources##*#}"
        if ! [[ "$iroh_rev" =~ ^[0-9a-f]{40}$ ]] ||
            [ "$iroh_rev" != "$IROH_DOCS_REV" ] ||
            [ "$iroh_sources" != "git+$IROH_DOCS_URL?rev=$iroh_rev#$iroh_rev" ]; then
            echo "iroh-docs may come from git only as $IROH_DOCS_URL at the pinned rev $IROH_DOCS_REV (Cargo.toml's [patch]). cargo resolves:"
            echo "$iroh_rows"
            return 1
        fi
    fi

    sources="$(cut -d' ' -f2 <<<"$locked" | sort -u)"
    rev="${sources##*#}"
    if [ "$(cut -d' ' -f1 <<<"$locked")" != "$(printf 'keepass-core\nkeepass-merge')" ] ||
        ! [[ "$rev" =~ ^[0-9a-f]{40}$ ]] ||
        [ "$sources" != "git+$KEEPASS_CORE_URL?rev=$rev#$rev" ]; then
        echo "Only keepass-core, keepass-merge and iroh-docs may come from outside crates.io and this repo. keepass-core/-merge from $KEEPASS_CORE_URL, locked at the full rev Cargo.toml pins. cargo resolves:"
        echo "$locked"
        return 1
    fi

    # Fetch main's commits only (no trees or blobs): enough to test ancestry.
    # No lazy fetch, so a commit not on main stays missing rather than being
    # fetched on demand from the fork network.
    export GIT_NO_LAZY_FETCH=1
    init_quiet_bare "$tmp/keepass-core.git"
    git --git-dir="$tmp/keepass-core.git" fetch -q --filter=tree:0 "$KEEPASS_CORE_URL" \
        "+refs/heads/$KEEPASS_CORE_BRANCH:refs/heads/$KEEPASS_CORE_BRANCH"
    status=0
    git --git-dir="$tmp/keepass-core.git" merge-base --is-ancestor "$rev" "$KEEPASS_CORE_BRANCH" || status=$?
    if [ "$status" -ne 0 ]; then
        echo "keepass-core rev $rev is not on $KEEPASS_CORE_URL's $KEEPASS_CORE_BRANCH (exit $status). Pin a commit from its $KEEPASS_CORE_BRANCH; if that branch was rewritten, move the pin to a current commit."
        return 1
    fi

    if [ -n "$iroh_rows" ]; then
        init_quiet_bare "$tmp/iroh-docs.git"
        git --git-dir="$tmp/iroh-docs.git" fetch -q --filter=tree:0 "$IROH_DOCS_URL" \
            "+refs/heads/$IROH_DOCS_BRANCH:refs/heads/$IROH_DOCS_BRANCH"
        status=0
        git --git-dir="$tmp/iroh-docs.git" merge-base --is-ancestor "$iroh_rev" "$IROH_DOCS_BRANCH" || status=$?
        if [ "$status" -ne 0 ]; then
            echo "iroh-docs rev $iroh_rev is not on $IROH_DOCS_URL's $IROH_DOCS_BRANCH (exit $status). Pin a commit from its $IROH_DOCS_BRANCH."
            return 1
        fi
        echo "iroh-docs is locked at $iroh_rev, on iroh-docs' $IROH_DOCS_BRANCH."
    fi
    echo "keepass-core and keepass-merge are locked at $rev, on keepass-core's $KEEPASS_CORE_BRANCH."
}

# --locked: use the imports recorded in supply-chain/imports.lock, so a
# change in someone else's published audits can't pass or fail a build
# without a commit here.
gate_vet() {
    require_cargo_tool cargo-vet
    cargo vet --locked
}

gate_vet_fuzz() {
    require_cargo_tool cargo-vet
    cargo vet --locked --manifest-path "$FUZZ_MANIFEST"
}

# formal.yml runs the models only when they, keys-pairing or keys-account's
# fleet records change (and weekly). Running them on every pass is the
# superset, so a green pass here holds whichever paths a branch touches.
gate_formal() {
    ./formal/run.sh
}

# Scans the commits CI sees: the checked-out commit, the branches on origin
# and the tags. (Not --all, which locally would also scan other branches and
# stashes that never reach CI.)
gate_gitleaks() {
    require_command gitleaks "install gitleaks (the version secret-scan.yml pins)"
    gitleaks detect --no-banner --redact --log-opts="HEAD --remotes=origin --tags"
}

gate_pii_markers() {
    local exempt=() file
    for file in "${PII_EXEMPT_FILES[@]}"; do exempt+=(":!$file"); done
    local status=0
    git grep -nIE "$PII_PATTERNS" -- . "${exempt[@]}" || status=$?
    case "$status" in
        0) echo "A banned PII / private-marker pattern is above; it must not be committed to this public repo."
           return 1 ;;
        1) ;; # no match
        *) echo "git grep failed (exit $status)"
           return 1 ;;
    esac
}

# --- the runner --------------------------------------------------------------

is_gate() {
    local name="$1" gate
    for gate in "${GATES[@]}"; do [ "$gate" = "$name" ] && return 0; done
    return 1
}

run_gates() {
    local gate started status passed=()
    for gate in "$@"; do
        is_gate "$gate" || die "no gate named '$gate' (scripts/gates.sh --list)"
    done
    for gate in "$@"; do
        printf '\n── gate: %s ──\n' "$gate"
        started=$SECONDS
        # Each gate runs in its own subshell under errexit. (Not `( … ) ||`,
        # which would switch errexit off inside the gate.)
        set +e
        ( set -e; "gate_${gate//-/_}" )
        status=$?
        set -e
        if [ "$status" -ne 0 ]; then
            printf '\nFAILED gate: %s (exit %d). Re-run it alone: scripts/gates.sh %s\n' "$gate" "$status" "$gate"
            if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
                echo "::error::gate '$gate' failed"
            fi
            exit 1
        fi
        printf '── passed: %s (%ds) ──\n' "$gate" "$((SECONDS - started))"
        passed+=("$gate")
    done
    printf '\nAll %d gates passed: %s\n' "${#passed[@]}" "${passed[*]}"
}

case "${1:-}" in
    "")
        run_gates "${GATES[@]}"
        echo "CI-equivalent: every gate ran."
        ;;
    --quick)
        run_gates "${QUICK_GATES[@]}"
        echo "QUICK PASS ONLY, NOT CI-equivalent: run scripts/gates.sh with no arguments before pushing."
        ;;
    --list)
        printf '%s\n' "${GATES[@]}"
        ;;
    --msrv)
        msrv
        ;;
    --tool-version)
        [ $# -eq 2 ] || die "usage: scripts/gates.sh --tool-version TOOL"
        tool_version "$2"
        ;;
    -*)
        die "unknown option '$1' (see the header of scripts/gates.sh)"
        ;;
    *)
        run_gates "$@"
        ;;
esac
