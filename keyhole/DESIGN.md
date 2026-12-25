# keyhole — headless test-driver for Keys

> Peek at the brain through the keyhole, without opening the door (the UI).

## What it is

A small Rust CLI that drives the **exact `keys-ffi` surface the GUI apps
drive** — minus the UI. It is the automated-testing client that proves
app-level behaviour one rung below the real Mac/iOS/Windows clients.

It is **not** a general-purpose KDBX client, and must never become one.
It opens *test* vaults, with *test* passwords, and is never shipped. Hold
that line: the moment someone wants it for real vaults it inherits a
security-review and support burden it should not have.

## Why it exists

Three payoffs, roughly in order of value:

1. **Differential / fuzz testing of sync.** Two `keyhole` processes on one
   machine, fed random concurrent edits, asserting they converge. This is
   the thing you *cannot* do through the GUI, and it's exactly where
   CRDT/merge bugs hide. (Replaces the manual 2-Mac soak ritual with
   something scriptable and property-based.)
2. **A baseline the GUI must match.** When the Mac app shipped a
   "delete didn't save" bug, a `keyhole` test would have caught it —
   *provided the save policy lives below the FFI line* (see below). The
   CLI becomes the obvious reference for "what the app should do".
3. **Headless CI.** No GUI test host (KeysTests hangs under `xcodebuild`
   on a GUI host); `keyhole` runs clean in a terminal.

## The seam

```
        Mac app (SwiftUI)   iOS app   Windows app (WinUI)   keyhole
                 \              |            /                 /
                  \             |           /                 /
                   ───────────  keys-ffi  ───────────────────
                   (uniffi facade — THE seam every client drives)
                                  |
                              keys-engine        (universal policy)
                                  |
                       keepass-core / keepass-merge
```

`keyhole` depends on `keys-ffi` directly (it exposes an `rlib` crate-type
alongside its staticlib/cdylib). So when `keyhole` calls
`engine.recycle_entry(...)`, it runs the **identical code** the Swift view
model runs through uniffi. No reimplementation, no second source of truth.

**Rule of thumb:** anything `keyhole` can reach through `keys-ffi` is
universal, shared, and testable here. Anything still living *above* the
FFI line (in Swift/Kotlin view models) is invisible to `keyhole` — and is
a migration candidate.

## Ports / adapters

`Engine::open` injects three platform *ports*; a fourth, the clock, is
injected via `Engine::open_with_clock` (the no-clock `open` defaults to
`SystemClock`):

| Port                  | Mac/iOS adapter            | keyhole adapter (`src/adapters.rs`) |
| --------------------- | -------------------------- | ----------------------------------- |
| `VaultDbKeyProvider`  | Keychain-stored mirror key | fixed 32-byte key                   |
| `VaultFieldProtector` | Secure Enclave session key | fixed 32-byte key                   |
| `VaultFileWatcher`    | NSFilePresenter            | `None` (keyhole drives state)       |
| `Clock` (engine)      | `SystemClock`              | `SystemClock`, or `FixedClock` via `--at` |

keyhole is just *another platform*. Its adapters are deliberately boring
and deterministic — that's a **fuzzing feature** (controllable clock /
file-events / inputs), not a shortcut. They protect only keyhole's
local mirror; they are unrelated to the KDBX master password,
which flows through `ingest_from_kdbx` / `save_to_kdbx`.

### The controllable clock (`--at <epoch-ms>`)

Every engine mutation stamps its timestamps (`modified_at`,
`location_changed_at`, tombstone `deleted_at`, created/accessed) from an
injected `keepass_core::model::Clock`, resolved once per mutation in
`Engine::now_ms` and threaded as an explicit `now: i64` into the
`mutations` layer. (Peer stamps adopted during `ingest_peer` come
verbatim from the peer — the clock is for *local* writes only.)

`keyhole --at <epoch-ms>` opens the engine with a `FixedClock` pinned to
that instant, so the timestamps that drive sync LWW are an **input**,
not a wall-clock race. This is what lets a scenario:

- **pin an exact LWW winner** — give the winning edit a strictly larger
  pinned second (KDBX floors to whole seconds), and it wins both ingest
  directions deterministically (`clock-lww.sh`, `group-rename-lww.sh`,
  `group-move-lww.sh`, `move-lww.sh` — all sleep-free);
- **force a same-second tie** — give both edits the *same* `--at`, and
  the deterministic replica-symmetric tiebreak must still converge
  (`clock-lww.sh`).

Note the lever: `--at` controls per-record LWW stamps. It does **not**
control the KDBX file's mtime (the kdbx-state signature the warm-mirror
skip uses) — scenarios that `sleep` to advance *file* mtime are a
different concern and keep their sleeps. Remaining `sleep`s in the
scenario set are either file-signature waits or not-yet-retrofitted
LWW cases; converting the rest is a mechanical follow-up.

### Deterministic entity ids (`--uuid-seed <n>`)

The third non-determinism source (after the seeded op stream and the
`--at` clock) is entity ids. `Engine::open_with_clock` also injects a
`keys_engine::uuid_source::UuidSource`: production uses `RandomUuids`
(`Uuid::new_v4`); tests/fuzz use `SeededUuids`
(`Uuid::from_u64_pair(seed, counter)`). Surfaced via keys-ffi
`Engine::open_deterministic(clock_ms, uuid_seed)` and `keyhole
--uuid-seed`. The fuzzer passes a DISTINCT per-command seed (the global
op counter `n`; seed-time creates use a high range) so every entity id
is unique AND reproducible across runs — `FUZZ_SEED=777` went from
intermittent to 3/3 consistent.

**Create-time ids are pinned too (task #29).** The root group + default
recycle bin used to be minted by `Vault::create_empty` *outside* the
engine's `UuidSource`, so they stayed random per vault. keepass-core now
has its own `model::UuidSource` (mirroring the engine's) and a
`Kdbx::create_empty_v4_deterministic(clock, uuids)` entry point; keys-ffi
surfaces it as `Vault::create_empty_deterministic(uuid_seed, clock_ms)`,
and `keyhole --uuid-seed --at create` uses it — root = `from_u64_pair(seed,
0)`, eager bin = `from_u64_pair(seed, 1)`. The fuzzer seeds `create` from
an 8e9 band (clear of the per-op `mix()` 0–4e9 band and the 9e9+ seed-time
band), so create replays. Proven by `scenarios/deterministic-vault-uuids.sh`.

**Subshell `$RANDOM` is a replay trap (fixed in two places).** While wiring
the above into the fuzzer, a double-run harness exposed that `$RANDOM` read
*inside* a `$(...)` command substitution is NOT reproducible across runs —
bash reseeds a subshell's `$RANDOM` with run-varying entropy, silently
desyncing the whole op stream. Two instances, both now fixed: (1) the
target-pickers (`random_entry`/`random_group`/…) selected with `awk -v
r=$RANDOM` inside `$(...)` — now select via a deterministic `pick_idx(n,
salt, SEED)` against a UUID-sorted list (`resolve_all` likewise chooses its
side by a cksum of `(uuid, $AT)`); and (2) the per-device op **count** was
drawn as `$(seq 1 $((RANDOM % 3 + 1)))`, evaluating `$RANDOM` in the `seq`
subshell — the cross-run replay residual (task #33), now drawn in the main
shell first. With both fixed the fuzzer replays byte-for-byte:
`scenarios/fuzz-replay-determinism.sh` is a full multi-round, multi-seed gate
(seeds 42/43/777 × 6 rounds) and is **part of `run-all.sh`**; create-uuid
determinism is separately gated by `deterministic-vault-uuids.sh`. General
trap write-up: `reference_bash_subshell_random`.

## The persistent mirror

The SQLCipher mirror lives at **`<vault>.mirror/`**, keyed to the vault
path, and **outlives the process** — exactly like a real client's local
store. That is what lets sync state (held conflicts, owner-tagged peer
rows) parked by one invocation be read and resolved by a later one; an
ephemeral mirror would make the whole conflict harness impossible, and
path-keying means two copies of a vault are two independent "devices"
for free.

Open follows the real unlock flow, driven by the engine's recorded
`(mtime_ms, byte_count)` KDBX-state signature:

- no signature → fresh mirror → `ingest_from_kdbx`;
- signature matches disk → mirror is current → skip ingest (mirror
  state, including held conflicts, carries over);
- signature differs → the KDBX changed underneath → 
  `reconcile_with_disk_park_conflicts` (the disk-watcher path: merge,
  park divergences, never block).

**Scenario-author rule:** a fresh process is no longer automatically a
fresh disk read. The honest "did it save to the KDBX?" assertion is now
`rm -rf "$VAULT.mirror"` first, forcing a re-ingest — a warm mirror
happily carries unsaved state across processes (that's its job). The
mirror cleans up with the scenario's temp dir; keyhole never deletes it
itself.

**Scenario-author rule (pipes):** never pipe into a reader that stops early: `grep -q`, `head`, or an awk rule that `exit`s. Scenarios run under `set -o pipefail` (most under `set -e` too). The reader exits at its first match, and a producer still writing (keyhole, `sed`, a `printf` of more than a pipe buffer) then dies of SIGPIPE (exit 141). `pipefail` reports that as the pipeline failing although the reader found its line, and under `set -e` a `$(…)` assignment ends the scenario silently, with an empty log. How often depends on scheduling, so it shows up as a flake under load. Read the pipe to its end instead: `| grep PATTERN >/dev/null`, `| sed -n 1p`, `| awk 'PATTERN && !seen++ {print $1}'`; or search a here-string or file (`grep -q PATTERN <<<"$out"`), where nothing upstream can be cut off. `run-all.sh` refuses to run while any scenario breaks this.

### The persistence watermark (`persistence-state` / `flush`)

Since engine migration 0012 the mirror also carries the engine-owned
answer to "does the KDBX still owe a write?": a monotonic
`mutation_seq` (trigger-bumped inside every content-mutating
transaction) against a `persisted_seq` recorded at each mirror↔disk
correspondence point (save, ingest, rebuild). `keyhole
persistence-state <vault>` prints the pair plus `dirty=`; `keyhole
flush <vault>` saves iff dirty (`flushed`/`clean`) — the
save-orchestrator primitive clients call on lifecycle edges instead of
deciding per call site whether a save is due. Because the watermark
persists in the mirror, a mutation left unsaved by a dead process reads
back dirty on the next open — the crash-recovery flush signal.
`scenarios/dirty-watermark.sh` pins the contract.

**keyhole's save orchestrator is `Session::finish`.** Mutating verbs no
longer carry a per-verb `save()` tail — they only mutate the mirror;
every session-opening dispatch arm closes its session with `finish()`
(save-iff-dirty, quiet), read verbs included — leftover dirt from a
crashed (or `--no-save`) predecessor flushes on the next session, the
reference crash-recovery behaviour. The per-call-site "did this verb
remember to save?" decision is gone: the engine answers it. Two
exemptions: `persistence-state` (the observer — it must read the
watermark without collapsing it) and `recycle --no-save` (the
negative-control lever the persistence scenarios rely on).

**The open gate is one verb: `sync_with_disk`.** `Session::open` no
longer hand-rolls signature-compare / ingest / reconcile / write-back
— it calls `Engine::sync_with_disk`, which owns the whole gate below
the seam and returns what happened (`FreshIngest` / `UpToDate` /
`NoChange` / `Applied { wrote_back }`); keyhole only narrates the
outcome on stderr. Loop-safety lives in the engine now: a merge that
advanced past disk is written back internally; a digest-equal adoption
settles the watermark *without* a write (uniform teardown is safe
precisely because of that settle — flushing identical bytes would
churn the file's mtime, the reconcile ping-pong seed); an
adoption-free reconcile writes nothing and leaves any locally-owed
write visible in the watermark. `needs_write_back` no longer crosses
the seam.

## The migration workflow (how keyhole grows)

keyhole is fleshed out **one bug or feature at a time**, never up front.
When something lands, classify it:

1. **Pure UI / presentation** (layout, animation, a label) → fix in the
   GUI. keyhole is irrelevant. Done.
2. **Platform mechanism** (file watching, biometrics, background
   scheduling, key storage) → fix at the platform edge. keyhole uses its
   own trivial adapter. No core change.
3. **Universal *policy* currently living in the app** (e.g. "save after a
   mutation", recycle-bin semantics, conflict handling) → **migrate it
   down.** This is the only case that touches keyhole, and the order is:
   1. Write a failing `keyhole` test that reproduces it against `keys-ffi`.
   2. Move the smallest slice of policy down into `keys-engine` / surface
      it on `keys-ffi`.
   3. Make the `keyhole` test green.
   4. Re-point the GUI at the new core call; delete the GUI's copy.
   5. Ship.

keyhole drives the migration and proves it *before* the GUI changes.

**Smell test:** if keyhole ever finds itself reimplementing *policy*
(rather than stubbing a *mechanism*), that's the alarm that some universal
logic leaked too high and wants pushing down. keyhole is thus a continuous
audit of the layering.

## This is incremental, not a big-bang refactor

The FFI seam already exists. Migrating policy is *relocating small
decisions across a boundary that's already there*, one bug at a time — a
strangler-fig, not a rewrite. Until a given area gives you a reason to
touch it, it stays exactly where it is and keeps working. keyhole's
coverage grows monotonically with the migration and never runs ahead of
it. The only cost: a *migrated* bug touches three places (core → keyhole →
GUI) instead of one — short-term effort bought for compounding payoff.

## Where policy should land

- Default target is **`keys-engine` (Rust)** — universal, inherited free
  by all four eventual platforms *and* fuzzed once.
- A **Swift-shared layer** (Mac+iOS only) is a reluctant exception, for
  logic that is *intrinsically* Apple-framework-bound. Let it **emerge**
  from observed Mac/iOS duplication; don't pre-build it, or it becomes the
  cosy place universal logic hides in a form Android/Windows can't use.
  (If one is ever built, it needs its own Swift harness — `keyhole` the
  Rust binary can't reach into it.)

## Status & backlog

- **Done:** crate scaffold; deterministic adapters; `open → ingest →
  read` end-to-end. The **persistent per-vault mirror** (see section
  above) and the **conflict / sync-merge harness**: verbs `ingest-peer`,
  `list-conflicts`, `show-conflict`, `resolve` (all-one-side), plus
  `update-entry` as the divergence-maker — the non-transport half of the
  manual 2-Mac soak, headless. Commands: `create`, `create-entry`,
  `update-entry`, `inspect`, `list`, `recycle` (`--no-save`),
  `ensure-bin`, `ingest-peer`, `list-conflicts`, `show-conflict`,
  `resolve`. `run-all.sh` aggregator, wired into keys-core's CI as a
  step after the workspace tests. Scenarios green:
  [recycle-persists.sh](scenarios/recycle-persists.sh),
  [recycle-self-contained.sh](scenarios/recycle-self-contained.sh),
  [default-recycle-bin.sh](scenarios/default-recycle-bin.sh),
  [ensure-bin-on-add.sh](scenarios/ensure-bin-on-add.sh),
  [offline-divergence.sh](scenarios/offline-divergence.sh). First real
  keyhole-first fix shipped (recycle data-loss — see Findings;
  keys-core#137). Being the first *Rust* consumer of the conflict FFI
  also forced `KdbxStateSignatureFfi` / `ParkConflictsResultFfi` /
  `ParkedConflictsSummaryFfi` onto keys-ffi's `pub use` surface (uniffi
  exported them to Swift, but no Rust re-export existed) — the
  consumer-drives-the-shape loop working as designed.
- **Done (2026-06-12, the fuzz-harness push):** the **content-digest
  convergence oracle** — `keepass_merge::vault_content_digest` (group
  tree + per-entry location/content-hash/icon + bin meta; history,
  timestamps, tombstones excluded) surfaced as
  `Engine::content_digest` → keys-ffi → the `digest` verb, pinned by
  `scenarios/digest-oracle.sh` (deterministic, mirror-independent,
  change-sensitive). New verbs: `create-group`, `list-groups`,
  `move-entry`, `restore`, `delete-entry`. The restore data-loss bug
  this surfaced is Finding #3 (fixed, incl. the
  `<PreviousParentGroup>` round-trip gap). And the **two-process
  convergence fuzzer** `scenarios/fuzz-convergence.sh` — seeded random
  concurrent create/edit/delete + park/resolve/sync, digest-asserted
  every round; op mix deliberately scoped to the supported 5b surface
  (location ops join when 5d lands). On its first day it correctly
  rediscovered the deferred 5d gap twice and then found Finding #4
  (open) — the manual-soak-replacement loop working end to end.
- **Done (2026-06-12, the convergence-fix push):** Finding #4 fixed
  (timestamp flooring — sync decisions are pure functions of synced
  bytes) and Finding #5 found-and-fixed by its validation soak
  (dissolved held conflicts now clear their badge at resolver-open);
  30/30 fuzz soak green; **`fuzz-convergence.sh` is now a CI gate** in
  `run-all.sh`.
- **Done (2026-06-12, resolver-surface push):** per-field `resolve`
  (`--choose local --field Notes=remote`, typo'd field names rejected),
  pinned by [per-field-resolve.sh](scenarios/per-field-resolve.sh)
  (mixed outcome survives reopen + converges across replicas), and
  [delete-vs-edit.sh](scenarios/delete-vs-edit.sh) pinning the 5b rules
  at disk precision: post-delete edit wins and resurrects (tombstone
  scrubbed); same-second tie → delete wins on both sides identically.
- **Done (2026-06-12, attachment foundation):** `set-attachment` pushed
  down through keys-engine (`set_attachment` mutation: content-
  addressed pool insert + link upsert + history snapshot) and keys-ffi
  — no attachment-*add* surface existed below the GUI at all.
  keyhole verbs `set-attachment` / `cat-attachment`;
  [attachment-roundtrip.sh](scenarios/attachment-roundtrip.sh) pins the
  single-replica storage contract (round-trip, replace-by-name,
  digest visibility).
- **Done (2026-06-12, 5c one-sided attachment propagation):**
  `keepass_merge::classify` is attachment-aware — LCA-backed one-sided
  attachment changes feed the verdict and ride
  `Classification::AutoMerged` as explicit `AttachmentChange`
  Take/Drop instructions (bytes included: a merged entry can't
  reference two binary pools), completing the abandoned "slice B3"
  wiring. keys-engine applies them in the `ingest_peer` AutoMerged arm
  (content-addressed upsert / link delete). Verbs `remove-attachment`
  added; [attachment-cross-peer.sh](scenarios/attachment-cross-peer.sh)
  pins add/replace/remove propagation + digest convergence +
  persistence; the fuzz op mix gains device-scoped attachment
  set/remove. Both-sided same-name attachment divergence stays on the
  conservative no-auto-pick path (no silent pick, no park) until
  conflict rows store attachments — the remaining 5c slice, along
  with blob-pool GC.
- **[FIXED] projection silently stripped history attachments — found
  while landing 5c (keyhole finding #6).** The mirror's history
  snapshots store attachments content-addressed (`sha256_hex`), but
  `projection::snapshot_to_entry` never consumed them: every Keys
  save emitted history records with NO attachments. Two consequences:
  (a) round-trip data loss — history attachments other clients wrote
  were stripped on save; (b) **every attachment replace/remove failed
  to propagate cross-peer**, because LCA discovery content-hashes
  history snapshots, and a peer's pre-edit snapshot (attachment
  stripped) could never match our attachment-bearing current. Fix:
  projection resolves snapshot shas through the shared binary pool
  (dedup'd with live attachments); unresolvable refs (pre-widening
  rows, GC'd blobs) skip, matching `history_attachment_bytes`'s
  posture.
- **[FIXED] resolving a parked conflict DROPPED attachments added since
  the fork — found by the widened fuzz mix (keyhole finding #7).**
  Sequence: A sets an attachment on entry X; B (or A) also field-edits
  X both-sided so X parks; A resolves choosing remote. The conflict
  context's "remote" was reconstructed from `conflict_*` rows, which
  carried NO attachments — so the apply replaced X wholesale and A's own
  attachment links were wiped (bytes survived unreferenced in the pool,
  and in the pre-resolve history snapshot, but the live entry lost
  them; the peer that already adopted the attachment kept it →
  replicas diverged). **Fix:** conflict rows store the peer's attachment
  state — migration 0009 adds `conflict_entry_attachment` (names linked
  by sha into the shared content-addressed `attachment_blob` pool;
  bytes upserted at park time), `reconstruct_peer_entry` returns the
  attachments alongside the entry, and `held_conflict_payload` binds
  them into the synthetic "theirs" vault's binary pool — so the
  local-vs-theirs merge sees the peer's true attachment set and
  `apply_merge`'s existing attachment machinery does the rest (a
  genuine divergence now surfaces as a resolver delta instead of a
  silent wipe). The pre-push security review caught a second door to
  the same loss: `clear_vault_tables` (any full re-ingest, e.g.
  resolving a *different* entry) wiped `attachment_blob` wholesale and
  rebuilt it from the vault — a parked peer attachment with DIVERGENT
  bytes exists only in the pool, so its row dangled and "theirs" went
  attachment-less again; the wipe now preserves blobs referenced by
  `conflict_entry_attachment`. NOTE for blob-pool GC (5c remainder):
  `conflict_entry_attachment` is a reference root. Pinned by
  [resolve-keeps-attachments.sh](scenarios/resolve-keeps-attachments.sh)
  (both resolution sides, across reopen + cross-replica convergence)
  and keys-engine `parked_resolution_preserves_attachments` +
  `held_divergent_attachment_survives_resolving_another_entry`.
- **[FIXED] LCA generation-aliasing silently diverged replicas under
  attachment churn — found by `fuzz-attachments.sh` on its first soak
  (keyhole finding #8).** `find_common_ancestor` matched by content
  hash alone, walking local candidates newest-mtime-first; when an
  edit returns an entry to a content-state identical to an OLDER
  shared snapshot (removing an attachment ⇒ back to the pre-add state;
  restoring any old field value), the matcher aliased to that ancient
  generation — the dominant live shape being same-second bursts, where
  the stable mtime sort left history OLDEST-first inside the tie.
  Against the wrong ancestor a one-sided change reads as both-sided
  (swallowed by classify's no-park attachment posture → silent
  divergence: `branch=in-sync` while the replicas disagreed) or a
  stale peer copy reads as a fresh one-sided add (silent revert).
  **Fix (keepass-merge): min-rank pair selection** — the ancestor is
  the content-matching pair maximising `min(local generation rank,
  remote generation rank)` (oldest snapshot = 0, current = highest):
  the version sitting latest in BOTH lineages, which is what "fork
  point" means. Two candidate fixes were empirically eliminated first,
  worth remembering: a *(floored mtime, hash) compound match gate*
  made the fuzzer WORSE (7/30 vs 19/30 baseline) because **the same
  logical generation does not carry the same mtime on both replicas**
  — classify's auto-merge builds the advanced entry from a clone of
  the LOCAL side, so adopted changes keep the adopter's mtime
  (observed live via `KEYS_DEBUG_LCA=1`: identical hashes one second
  apart); and *generation-ordered walking alone* can't help when the
  aliasing candidate IS the local current (always walked first).
  Soak: 30/30 seeds green (was ~1-in-7 red). The env-gated
  `KEYS_DEBUG_LCA=1` candidate dump in `find_common_ancestor` stays,
  kin to `KEYS_DEBUG_ADOPTION` (uuid + ranks + floored mtimes + 4-byte
  hash prefixes + attachment counts only — no names, no values).
  Pinned by keepass-merge `lca_same_second_tie_prefers_newest_generation`
  + `lca_replace_back_to_old_value_does_not_alias` and keyhole
  [attachment-remove-no-resurrect.sh](scenarios/attachment-remove-no-resurrect.sh)
  (the deterministic cross-second remove case — NB it passed even
  pre-fix; the fuzzer remains the authoritative gate. The engine writes
  no tombstone for a removed attachment, so the ancestor alone decides). `fuzz-attachments.sh` is re-gated into
  `run-all.sh`, and `fuzz-convergence.sh`'s mix now carries attachment
  ops (the 5b+5c surface, device-prefixed names until both-sided
  park/resolve lands).
- **Done (2026-06-13):** `set-bin <vault> on|off [--delete-bin-contents]`
  — the behaviour behind Keys-Mac's Vault Info recycle-bin toggle
  (agreed design from the KeysCore #136 review: respect the per-vault
  setting; bin off = permanent delete).
  [set-bin-toggle.sh](scenarios/set-bin-toggle.sh) pins: disable keeps
  the old group as an ordinary group and makes recycling a permanent
  tombstoned delete; enable auto-creates/designates a bin (no group
  picker); disable + delete removes the bin and contents. The GUI
  toggle is now "call the proven path".
- **Done (2026-06-13, Finding #7 fix):** conflict rows store the
  peer's attachment state (migration 0009) and the resolver's rebuilt
  "theirs" carries it — resolving a parked conflict no longer drops
  attachments added since the fork. See Findings.
- **Done (2026-06-13, Finding #8 fix):** `find_common_ancestor` is
  generation-aware (min-rank pair selection, keepass-merge); both
  fuzzers are CI gates and the main fuzz mix carries attachment ops.
  See Findings. The same CI run also surfaced a latent
  scenario-harness race: keyhole prints a summary line after its
  greppable output, so a reader that closes the pipe early
  (`grep -q`, `head -1`, `awk '…; exit'`) makes keyhole's next
  `println!` hit EPIPE — and because Rust sets `SIGPIPE` to `SIG_IGN`,
  that surfaces as a panic, which `pipefail` then turns into a
  false-FAIL. Patched twice: first the `grep -q` sites went full-read
  (`grep X >/dev/null`), then — when an `awk '…; exit'` capture flaked
  `move-propagates.sh` on #152's CI — the durable fix landed in keyhole
  itself: `restore_default_sigpipe` resets `SIGPIPE` to `SIG_DFL` at
  the top of `main`, so keyhole dies quietly like a normal unix tool on
  a closed stdout instead of panicking. That kills the whole class
  regardless of how a scenario reads keyhole's output.
- **Done (2026-06-13, both-sided attachment park/resolve — the 5c
  conflict slice):** `keepass_merge::classify` treats both-sided
  same-name attachment divergence (and the no-LCA conservative
  posture) as a genuine Conflict — it parks with
  `attachment_deltas` surfaced instead of silently coexisting
  un-badged forever. No keys-engine change needed: Finding #7's
  plumbing (conflict rows store attachments; rebuilt "theirs"
  carries them; per-attachment resolve) carries the whole flow.
  Pinned by
  [attachment-both-sided-park.sh](scenarios/attachment-both-sided-park.sh)
  (park → hold-open keeps local → resolver delta → choose-remote
  adopts peer bytes → propagates without re-park → digest converges →
  persists); `fuzz-convergence.sh`'s attachment names went SHARED
  (both-sided clashes park + resolve in the round loop) — 30/30 soak.
- **Done (2026-06-13, blob-pool GC):** the mirror's `attachment_blob`
  pool is swept at save time (`mutations::gc_attachment_blobs` from
  `save::save` — the mirror twin of keepass-core's `gc_binaries_pool`
  for the file). Roots that survive: live links, history-snapshot
  shas, and the parked-conflict blob refs (`conflict_entry_blob_ref`
  since migration 0013; the Finding-#7 obligation — a parked
  conflict's divergent peer bytes exist only in the pool).
  Observability: `Engine::attachment_blob_stats` → keys-ffi
  `AttachmentBlobStats` → `inspect`'s "blob pool" line. Pinned by
  [blob-pool-gc.sh](scenarios/blob-pool-gc.sh) (red pre-GC: deleting
  an entry left its blobs forever) and keys-engine
  `gc_attachment_blobs_reaps_only_unrooted`.
- **Done (2026-06-13, 5d entry-location LWW):** a one-sided entry move
  now propagates, and a both-sided move resolves last-writer-wins by
  floored `<LocationChanged>`. Migration 0010 stores
  `location_changed_at` in the mirror (it was dropped on every save
  and invisible to sync — a pure move is content-identical so classify
  verdicts `InSync`); `move_entry`/recycle/restore stamp it; a
  dedicated `reconcile_entry_location` pass in `ingest_peer` (run after
  the content verdict, orthogonal to it) relocates the local entry
  when the peer's floored stamp is strictly newer, adopting the peer's
  **whole location triple verbatim** — destination, `location_changed`,
  AND `<PreviousParentGroup>`. That last one matters: the digest
  covers `PreviousParentGroup` (keepass-core #223), so computing our
  own prev on adoption diverged the digests even when the group
  agreed — the Finding-#8 "adopt, don't re-derive" lesson, extended to
  every location facet. Loop-safe (verbatim stamp ⇒ peer sees nothing
  newer next pull). Pinned by
  [move-propagates.sh](scenarios/move-propagates.sh) (one-sided) +
  [move-lww.sh](scenarios/move-lww.sh) (both-sided, converges on the
  side that didn't make the winning move); `fuzz-convergence.sh` gains
  a move op among pre-seeded shared groups.
- **Done (2026-06-13, 5d peer-only group adoption):** `ingest_peer`
  now adopts groups the peer holds that the local mirror lacks —
  walked top-down (parent before child) in `adopt_peer_groups`, so an
  entry moved or added into a freshly-created peer group lands there
  instead of falling back to root (and `reconcile_entry_location` no
  longer no-ops for want of the destination). Adopted as ordinary
  groups (`is_recycle_bin = 0`) — bin/`<Meta>` reconciliation is its
  own slice and a second minted bin would break the single-bin
  invariant. Pinned by [group-adopt.sh](scenarios/group-adopt.sh) +
  keys-engine `two_engine_adopts_peer_only_group`;
  `fuzz-convergence.sh` gains a `create-group` op (peer-only groups
  adopted under churn) — 30/30 soak.
- **Done (2026-06-13, 5d group metadata LWW):** `adopt_peer_groups`
  grew into `reconcile_peer_groups` — an *existing* group's name /
  notes / icon now reconcile by LWW on the group's `modified_at`
  (bumped by every `update_group`), with a same-second tiebreak over
  `(floored modified_at, name, notes, icon, custom_icon)` and the
  peer's `modified_at` adopted verbatim. Includes the ROOT group: its
  name is in the digest, so a root rename must propagate too — the
  fuzzer caught it diverging when reconciliation only walked root's
  children (`reconcile_peer_groups` now reconciles `peer.root`'s own
  metadata before descending). New keyhole verb `rename-group`; pinned
  by [group-rename-lww.sh](scenarios/group-rename-lww.sh) (one-sided +
  both-sided LWW) + keys-engine
  `two_engine_group_rename_reconciles_and_converges`;
  `fuzz-convergence.sh` gains a `rename-group` op — 30/30 soak.
- **Done (2026-06-13, 5d group move / re-parent LWW + cycle-break):** a
  group re-parent reconciles by LWW on a DEDICATED group
  `location_changed` (migration 0011, the group twin of 0010 for
  entries) — separate from metadata's `modified_at` so a concurrent
  rename and move don't clobber each other. `reconcile_peer_groups` is
  two-pass (adopt all peer-only groups, then reconcile metadata +
  parent). The move-LWW winner per group is symmetric, so a concurrent
  *mutual* move (A→under B while B→under A) yields the SAME cyclic
  edge set on both replicas; `break_group_cycles` then resolves it
  identically (re-root each cycle's smallest-uuid member). Applying the
  winning edge is unconditional (transient in-tx cycles are fine —
  SQLite has no FK cycle check on `parent_uuid`, projection reads only
  committed state); the earlier skip-on-cycle guard was REMOVED because
  it diverged (the skip's order-dependence left the replicas in
  different acyclic trees). New keyhole verb `move-group`; pinned by
  [group-move-lww.sh](scenarios/group-move-lww.sh),
  [group-move-cycle.sh](scenarios/group-move-cycle.sh), and keys-engine
  `two_engine_group_move_reconciles_and_converges`.
- **Done (2026-06-13, 5d cross-peer group delete — option 2, content
  saves the group):** `ingest_peer` consumes peer group tombstones via
  `materialize_group_tombstones`, run after the entry passes + tombstone
  union: liveness is **derived from the merged tree**, not transient
  ingest-time emptiness — a tombstoned group with no live descendant is
  deleted (children-first, FK-safe), one that still holds content is
  **resurrected** (kept, tombstone scrubbed so no live group carries its
  own tombstone). the maintainer's call: **content saves a deleted group** — if
  one device deletes a group while another fills it, the group survives
  with the content; a group empty everywhere stays deleted. Non-sticky
  (a resurrected group becomes ordinary; a later emptying does NOT
  re-delete — sticky would need a Keys-private marker, deferred). This
  REPLACED an earlier empty-only/edit-wins consume that diverged ~5–13%
  (keep/delete decided from per-pass transient emptiness, which differs
  across sync directions). New keyhole verb `delete-group`; pinned by
  [group-delete.sh](scenarios/group-delete.sh) (empty + cascade) +
  [group-delete-keeps-content.sh](scenarios/group-delete-keeps-content.sh)
  + keys-engine `two_engine_group_delete_content_saves_group`.
  **`fuzz-convergence.sh` now drives the entire CRUD + group-structure
  surface** (create/rename/move/delete groups, all entry CRUD,
  attachments, conflicts) — 60/60 soak. 5d's core reconciliation is
  complete.
- **Done (2026-06-14, 5c custom-icon pool union):** `ingest_peer` now unions
  the peer's `meta_custom_icon` pool (grow-only, content-addressed) so an
  adopted icon ref isn't left dangling — the last 5c sliver. New verbs
  `add-custom-icon` / `custom-icon-bytes`; proven by
  `custom-icon-cross-peer.sh` + engine `two_engine_custom_icon_pool_unions`.
  See Findings.
- **Done (2026-06-15, vault-meta convergence):** `ingest_peer` now LWW-
  reconciles the scalar `Meta` facets (recycle-bin config, db name/desc,
  history caps) via the shared `keepass_merge::merge_meta_scalars` — a
  recycle-bin toggle was a proven permanent digest split. keepass-core #229 +
  KeysCore #167; proven by `meta-recycle-bin-converges.sh` + engine
  `two_engine_recycle_bin_meta_converges`. See Findings.
- **Done (2026-06-15, adversarial save-fidelity gate + format/field breadth):**
  the engine projects the mirror → vault → KDBX on every save, so a lossy
  projection silently drops data (Finding #6 class). A self-round-trip can pass
  vacuously, so the gate verifies the engine-saved file with an INDEPENDENT
  reader (`keepassxc-cli`) that shares none of our assumptions; checks are
  teeth-verified (a sabotaged copy goes red) and **fail loudly** if the cli is
  absent (a skipped gate is no gate — CI installs it). `keyhole set-field`
  added so a custom field is authorable. Two scenarios:
  `save-fidelity-adversarial.sh` (KDBX4: fields/history/attachment/custom-icon/
  custom-field) and `save-fidelity-kdbx3.sh` (opens a vendored KDBX3 fixture,
  builds it rich, asserts the engine keeps it KDBX3 — no silent v3→v4 upgrade —
  with every facet intact). Both came back clean. Remaining breadth: unknown-XML
  and a full round-trip fidelity fuzzer.
- **Done (2026-06-16, tags coverage):** a keys-ffi-seam audit found tags were
  the last sync-relevant facet keyhole couldn't author (`create-entry`/
  `update-entry` hardcode an empty tag set) — the same coverage hole class as
  custom-fields and recycle-bin/meta. New verbs `set-tags` / `tags`; tags
  converge by 3-way SET semantics (union of adds, removal-vs-LCA wins), proven
  by `tags-cross-peer.sh` and now fuzzed (op 11 in `fuzz-convergence.sh`,
  200/200 soak + replay-deterministic). Tags already converged — this closed
  the test gap, not a bug.
- **Done (2026-06-17, part 2 of the history-deletion fix):** an `ingest_peer`
  pass unions + prunes history tombstones for shared entries even when classify
  says InSync (see Findings → "History-snapshot deletion didn't propagate"),
  via the new `keepass_merge::reconcile_history_tombstones`. That flipped
  `history-delete-propagates.sh` from forcing-function to a `run-all.sh` gate;
  `fuzz-convergence.sh`'s mix gained a deterministic `delete-history` op.
- **Done (2026-06-24, quota-trim tombstones):** the Engine's edit-path history
  trim (`mutations::prune_history`) and the `restore_entry_from_history` trim now
  tombstone every snapshot they evict for `Meta::HistoryMaxItems` /
  `HistoryMaxSize` (reason `quota_trim`, via the shared
  `keepass_merge::add_history_tombstone`), closing the drift with the FFI
  `Vault::trim_entry_history` path — a quota-trimmed snapshot no longer lives on
  an un-trimmed peer. New `set-history-max` verb;
  [history-quota-trim-propagates.sh](scenarios/history-quota-trim-propagates.sh)
  + engine `two_engine_history_quota_trim_propagates`. See Findings.
  **Superseded 2026-12-18:** the edit and restore trims no longer tombstone;
  only a merge with another copy's vault, at the merged cap, does (see the
  2026-12-18 entry).
- **Done (2026-06-24, empty-bin verb):** `empty-bin` permanently purges the
  recycle bin's contents — hard-deletes every entry and subgroup sitting in the
  bin, while KEEPING the bin group itself (emptying is not disabling). Verb-only:
  it composes the existing permanent-delete path (each removed entry/group leaves
  a `<DeletedObjects>` tombstone), so the purge propagates cross-peer with no new
  merge or tombstone policy. The `empty_recycle_bin` helper was pushed DOWN into
  `keys-engine` (a mirror twin of `delete_group`, reusing a shared
  `delete_direct_child_entries` so the two bulk-delete paths tombstone
  identically) and surfaced on keys-ffi (`Engine::empty_recycle_bin`) — so a GUI
  calls the proven path rather than looping `delete_entry` above the FFI line.
  New verb `empty-bin`; proven by
  [empty-bin-propagates.sh](scenarios/empty-bin-propagates.sh) (loose entries +
  a subgroup cascade are purged, the purge propagates to the peer without
  resurrecting, and the bin group survives — across a fresh disk read) + engine
  `empty_recycle_bin_purges_contents_keeps_bin_and_tombstones` /
  `two_engine_empty_recycle_bin_propagates`. No behaviour gap surfaced: the
  permanent-delete path already tombstones and propagates, so this closed a
  convenience/coverage gap, not a bug.
- **Done (2026-06-24, vault re-key engine half):** `rekey` rotates a vault's
  master key material and re-encrypts the KDBX so the OLD password is inert and
  only the NEW one opens it, contents byte-preserved — the engine half of the
  revoke / lost-device / share-revoke primitive. The re-encrypt primitive itself
  already lived at the keepass-core seam (`Kdbx::<Unlocked>::rekey(&CompositeKey)`
  — fresh master seed + encryption IV + KDF salt/transform-seed, transformed key
  re-derived against the new key), so nothing was pushed down there. What was
  missing was reachability through the *mirror* seam the GUI client drives: the
  pre-existing `keys-ffi` `Vault::rekey` sits on the create-only raw-KDBX object,
  not the SQLCipher-mirror `Engine`. So the rotation was surfaced as
  `Engine::rekey_to_kdbx` — the project→replace_vault→serialise save path with a
  `Kdbx::rekey` step injected right after `replace_vault` (one shared `save_inner`
  body; a plain save is just the no-rekey case) — and exposed on keys-ffi as the
  async `Engine::rekey_to_kdbx(kdbx_path, current_password, new_password,
  temp_dir)`. **Key-material-agnostic seam:** the engine primitive takes a
  `CompositeKey`, not a password, so the same path serves a password-only
  rotation now and a password-plus-keyfile rotation once mandated keyfiles land,
  with no engine change. **Fail-closed invariant (the load-bearing one):** the
  on-disk envelope is opened under the *current* password first, so a wrong
  current password can never rotate the vault — the same open-then-reuse guard
  that protects `save_to_kdbx` (cf. the wrong-password-no-rekey scenarios).
  Proven by [rekey-old-key-inert.sh](scenarios/rekey-old-key-inert.sh) (old key
  inert / new key opens / content digest preserved, all across a mirror-nuked
  fresh ingest from disk; plus teeth — a wrong current password fails closed
  without rotating) + engine `rekey_to_kdbx` integration tests. Deliberately left
  for the distribution leg (PR-4/5-gated): redistributing the re-keyed vault /
  new key material to peers, and "old namespace inert" at the fleet/identity
  level (this chip makes the re-keyed *file* inert under the old key, nothing
  more). No behaviour gap surfaced — the primitive was sound; this closed a
  reachability gap (the mirror seam couldn't drive it).
- **Done (2026-06-24, post-resolution history fold):** resolving a held
  conflict converged the live value but could leave the entry's `<History>`
  permanently divergent across replicas. A resolution snapshots the rejected
  value (an old, scrubbed-but-recoverable secret) into the resolver's history
  alone and matches the live values, so the next pull classifies InSync (or
  AutoMerges then InSync on the bounce-back) and the non-additive history
  reconcile leaves that loser snapshot — plus each side's pre-conflict unique
  snapshots — stranded on one device. `ingest_peer` now gates a **lossless
  history fold** on a conflict resolution being in play for the entry (a
  `keys.conflict_resolutions.v1` record on either side): it set-unions both
  sides' histories honouring tombstones, via the new
  `keepass_merge::fold_entry_history`, basing on whichever side the verdict arm
  persisted — the peer's when its resolved value was adopted, else local's (the
  same base-selection trap the adopt-arm tombstone reconcile already navigates).
  Non-resolved entries keep the non-additive tombstone-only reconcile, so
  legitimate history-*depth* differences (quota trim, one-sided scrub) are
  untouched. *(Superseded by the "history is a lossless union once the live
  entries merge" Finding below: the fold now runs whenever local's live entry
  incorporates the peer's, resolution or not; only a held conflict stays
  tombstone-only.)* Proven by
  [conflict-resolution-history-fold.sh](scenarios/conflict-resolution-history-fold.sh)
  (keep-mine **and** keep-theirs, each replica growing a snapshot the other
  never sees; the converged set + the retained loser asserted across a fresh
  disk read) — red before, green after, the existing history-delete /
  history-quota-trim / adopt-arm scenarios staying green. keys-core #15 +
  keepass-core #237.
- **Done (2026-06-27, vault local-data purge):** removing a vault from a
  device must destroy its on-disk `SQLCipher` mirror sidecar (the vault's
  full contents, encrypted) **and** the mirror's DB key — otherwise the
  removed vault's data stays recoverable on-device indefinitely. Made it
  an engine-owned seam op instead of each client garbage-collecting
  ad-hoc. The `VaultDbKeyProvider` port (already the platform-keystore
  seam, via `acquire_db_key`) gains `delete_db_key`, and a new keys-ffi
  `purge_vault_local_data(db_path, key_provider)` orchestrates the
  teardown: the engine destroys the DB key first (via
  `key_provider.delete_db_key()`, so an interrupted purge leaves inert
  ciphertext rather than a live key beside a deleted file), then unlinks
  the sidecar files whose layout it owns (the DB file + its
  `-wal`/`-shm`/`-journal` siblings, **never** the containing directory —
  a shared container holds other vaults' sidecars). **Engine owns the
  *sequence*; the platform
  owns the *mechanism*** — the `VaultFieldProtector` inversion-of-control
  pattern applied to teardown. Path-based (an associated
  `Engine::purge_local_data`, not a live-engine method): teardown runs
  once the vault is closed, so a consumer reaches it with no open handle,
  and `db_path` is the same path it passed to `Engine::open`. Resilient
  (every step attempted even if an earlier one fails, absent files
  tolerated, the first error surfaced) and idempotent, so a
  partially-failed purge re-runs to convergence. Only the **local
  mirror** is destroyed — the canonical KDBX is never touched (removing a
  vault from a device is not deleting the vault), so a fresh process
  re-ingests it cleanly. Hardened invariants (from the security review):
  the engine-trait `delete_db_key` default **fails closed** — a
  `KeyProvider` that doesn't override it makes `purge_local_data` return
  `KeyUnavailable` rather than unlink the ciphertext and report success
  with the key still live (the FFI `with_foreign` trait additionally keeps
  `delete_db_key` *required*, so every platform implementor wires the
  keystore delete). `purge_local_data` returns the **count of sidecars
  unlinked**: a zero count is the "nothing was here" signal a consumer
  must surface (a mis-targeted / stale `db_path`), since the seam can't
  own a client's mirror-filename convention or cross-check path↔provider —
  the consumer derives both from one vault identity at a single call site.
  The contract, stated on the trait: purge is **crypto-shredding** (unlink,
  not byte-scrub — overwrite-before-unlink is unreliable on flash/CoW and
  `secure_delete` only touches in-DB free pages, so confidentiality rests
  on the key's destruction); the key item MUST be non-synchronizable +
  backup-excluded and MUST NOT be re-minted by the next `acquire_db_key`
  (open never provisions — the vault-add path does); and the caller MUST
  quiesce the path (de-register so nothing — including an auxiliary
  consumer sharing the container — re-opens it via the CREATE-and-ingest
  open path). New keyhole verb `purge`; pinned by
  [purge-destroys-local-data.sh](scenarios/purge-destroys-local-data.sh)
  (sidecar + every WAL/SHM sibling gone, `deleteDbKey` invoked, a non-zero
  sidecars-removed count, KDBX untouched, digest preserved across the
  re-ingest) + engine
  `purge_destroys_sidecar_files_and_invokes_key_deletion` /
  `purge_removes_files_then_surfaces_key_deletion_failure` /
  `purge_with_unimplemented_delete_shreds_files_then_fails_closed` /
  `purge_deletes_key_before_unlinking_files` /
  `purge_only_removes_its_own_files_not_the_directory` /
  `purge_is_absent_tolerant_and_idempotent` and keys-ffi
  `purge_vault_local_data_destroys_sidecar_and_deletes_key`. No engine
  behaviour gap surfaced — this closed an ownership/drift gap (clients had
  each reimplemented the teardown sequence the engine is best placed to
  own).
- **Done (2026-06-27, vault-identity verification — the relink guard):** a
  consumer that re-anchors a vault to a user-picked KDBX (a path-based
  "Locate…" recovery flow) needs to REJECT a file that is a *different* vault
  before re-pointing this vault's stable identity (and local store) at it —
  otherwise the next unlock ingests the wrong file's contents. A vault's
  identity is its **root-group UUID** (minted once at create, preserved
  verbatim across every save / sync **and re-key** — re-key rotates the
  credential but leaves the inner XML, so identity is unchanged), so "same
  vault?" == "same root-group UUID?". The capability splits into an EXPECTED
  side and a PICKED side. The expected side already existed below the FFI
  line — the open engine's `group_tree()` root (read from the SQLCipher
  sidecar with only the mirror key, no master password). The missing half was
  the PICKED side: no seam primitive read a *foreign* KDBX's identity. Added
  keys-ffi `verify_vault_identity(path, password, keyfile, expected_root_uuid)
  -> Result<VaultIdentityVerdict, VaultError>` — a pure raw-KDBX read (decrypt
  + compare the root-group UUID), no `Engine` / mirror involved, hence it lives
  beside `Vault` (the raw-KDBX handle), not on the mirror seam. **The verdict
  is the seam primitive (centralised here so every client inherits the policy
  — and the re-key nuance — rather than re-deriving and fumbling it):**
  - `Match` — decrypts and the root-group UUID equals the expected one;
    proceed.
  - `Mismatch` — decrypts but a *different* (or nil/absent) root-group UUID;
    the definitive reject. (A nil/all-zeros root is never an identity — two
    files with absent `<UUID>` elements must not compare equal — so it can
    never `Match`.)
  - `Undecryptable` — the supplied credential was refused (the engine's
    `is_key_refusal`). **Ambiguous, NOT "different vault":** a wrong file,
    damage to the part of the file that proves the key, *or the genuine vault
    re-keyed since the consumer cached its credential* (identity preserved,
    credential rotated). A consumer must therefore **re-derive /
    re-prompt** for the current credential and retry rather than hard-reject —
    else a re-keyed vault recovered on a device holding the stale credential is
    falsely rejected.
  - `Unreadable` — a KDBX4 file damaged past its keyed header HMAC
    (truncated, a corrupt payload block, malformed contents); header damage
    detected without the key (a field that doesn't parse, an unsupported
    version, KDF parameters that don't decode, a KDBX4 header failing its
    unkeyed SHA-256 hash), under any credential; or a KDBX3 header field that
    parses but holds the wrong value (compression flags, inner random stream
    id), which the unauthenticated KDBX3 header shows only once the key is
    proven, so `Unreadable` under the right key and `Undecryptable` under a
    wrong one. A KDBX3 file's payload damage is `Undecryptable`: KDBX3 proves
    the key only by decrypting the payload. Re-prompting won't help; reject and ask for another copy. Added
    later: see Findings, "a damaged file was reported as a refused key".
    (Missing / non-KDBX files surface as `Err(Io)` /
    `Err(Format)`.) keyhole is the first consumer, driving the shape with two
    verbs: `root-uuid` (the expected side, from the engine) and
    `verify-identity <picked> --expect <uuid>` (the picked side — a pure read
    that creates no mirror, printing the verdict to stdout AND exiting 0 only
    on `match`, so a consumer keying off the exit code can't read a reject as
    success). Pinned by
  [vault-identity-verify.sh](scenarios/vault-identity-verify.sh) (same vault →
  match, even **relocated** to a new path — the whole point of recovery; a
  different vault that decrypts under the same password → mismatch; a
  wrong-password file → undecryptable; **a re-keyed genuine vault is
  `undecryptable` under the stale credential — re-derive, not reject — and
  `match` under the new, proving identity survives re-key**; a keyfile vault
  matches WITH its keyfile and is undecryptable WITHOUT it; symmetry teeth) +
  [vault-identity-unreadable.sh](scenarios/vault-identity-unreadable.sh)
  (a KDBX4 corrupt or truncated payload under the right password → unreadable; a
  wrong password → undecryptable, damaged or not) +
  keys-ffi `tests/verify_vault_identity.rs` and the `classify` unit tests
  (nil / malformed expected). No behaviour gap surfaced — the identity was
  always present in the root-group UUID; this closed a *reachability* gap (the
  seam couldn't read a picked file's identity below the GUI line) and pins the
  verdict contract a relink guard inherits.
- **Done (2026-06-29, sidecar self-heal):** a vault's local `SQLCipher`
  sidecar is a *disposable derived cache* of the canonical KDBX, so when it
  can't be opened because its cached key material is missing/invalid, the
  seam discards it and re-ingests from the KDBX rather than letting a dead
  cache block a *correct* unlock. Two recovery shapes, split by where the
  failure surfaces: (1) the `SQLCipher` *mirror key* no longer decrypts the
  sidecar — `Engine::open` returns `WrongKey`, the sole recoverable signal
  *at open* (open takes no master password and no KDBX path, so a wrong
  password can never reach it). Handled automatically by the new keys-ffi
  `open_vault_self_healing`. (2) the field-protection *session key* was
  rotated out — protected reads fail AES-GCM *after* a successful open (not
  observable at open), driven explicitly via `rebuild_vault_local_data`.
  The classifier `EngineError::is_recoverable_sidecar_failure` is the one
  source of truth — engine-side, **before** the FFI flatten folds the
  recoverable read-side unwrap errors and genuine corruption into one
  opaque variant. It covers `WrongKey` + the projection/reveal `Unwrap` /
  `SessionKey` family, and deliberately EXCLUDES: the *write-side*
  `Wrap` / `Ingest` seal failures **and the top-level `SessionKey`** (all
  minted only on the mutation path — a rebuild would silently drop an
  in-flight write); `KeyProvider` / `KeyUnavailable` (couldn't acquire a
  key at all — re-open is futile and `acquire_db_key` never provisions on a
  miss, so it would brick); and the KDBX-layer wrong-password / parse
  errors (which surface a rung below, at ingest/reconcile). **Safe by
  construction:** the rebuild re-ingests from the KDBX, which must unlock
  under the master password — a wrong password fails closed, so this is
  never an auth bypass; it only stops a stale cache from blocking a correct
  unlock. **At-most-once:** a single build + swap, no retry; a failed
  rebuild surfaces the real error rather than looping. The new mirror is
  built beside the old one and replaces it only once complete, so a rebuild
  that fails part-way (a full disk) leaves the old mirror and what only it
  holds ([rebuild-keeps-old-mirror.sh](scenarios/rebuild-keeps-old-mirror.sh)).
  Unlike `purge_local_data` (which destroys the key first) it **keeps** the
  keystore DB key: deleting the key here would turn a recoverable stale-sidecar into
  a permanent key-unavailable brick. keyhole forces the broken state with
  env-overridable adapter keys (seed under one mirror/session key, reopen
  under another) and drives both arms — the open-time heal through every
  `Session::open`, the session-key arm through a new `rebuild` verb. Pinned
  by [sidecar-self-heal.sh](scenarios/sidecar-self-heal.sh) (auto-heal on a
  stale mirror key; one-shot; wrong password fails closed; a corrupt KDBX
  surfaces the real error without looping) +
  [sidecar-self-heal-session-key.sh](scenarios/sidecar-self-heal-session-key.sh)
  (a rotated session key breaks protected reads, the rebuild re-seals from
  the KDBX) + engine `a_rebuild_keeps_the_db_key_and_drops_the_old_wal` /
  `rebuild_local_data_recovers_a_stale_keyed_sidecar` + the
  `is_recoverable_sidecar_failure` truth-table unit tests + keys-ffi
  `open_vault_self_healing_*` / `rebuild_vault_local_data_*`. No behaviour
  gap surfaced below the seam — this added a recovery the seam was best
  placed to own: a consumer otherwise can't tell a stale cache from a wrong
  password, and would hard-fail a correct unlock against a dead sidecar.
- **Done (2026-07-02, recycle-bin-excluded "live" entry count):** the
  engine now owns `entry_count_excluding_recycle_bin` — the "live" entry
  count a client shows on a vault tile / an "All Items" collection,
  computed with one query and NO entry hydration (`reads.rs`, surfaced on
  `Engine` in `engine/queries.rs` and on keys-ffi's `Engine`). Previously
  a consumer wanting this had to either count a fully-hydrated entry list
  (a per-entry `entry` fetch + per-custom-field call, just to take a
  length) or re-derive the bin-subtree exclusion itself over
  `group_tree()`. The exclusion is by bin-subtree **membership** (a
  recursive CTE from the `is_recycle_bin` group down), gated on the bin
  being *enabled* — matching the read path the entry list uses, so a tile
  count and the list it summarises never disagree. Membership, not the
  per-entry `is_recycled` flag, is load-bearing: recycling a *group*
  re-parents it under the bin but leaves its descendant entries'
  `is_recycled = 0` in the live mirror until the next ingest re-derives it
  from ancestry, so a `WHERE is_recycled = 0` count over-counts the buried
  entries in exactly the warm-mirror state a client reads right after the
  mutation. New verb `live-count` (+ a `live entries:` line on `inspect`);
  pinned by [live-entry-count.sh](scenarios/live-entry-count.sh) — the
  discriminating buried-in-a-recycled-group case is asserted **warm**
  (a cold re-ingest normalises the flag, so it can't catch the
  regression), with teeth verified by swapping in the flag count and
  watching step 2 go red — plus engine
  `live_count_excludes_a_directly_recycled_entry` /
  `live_count_excludes_an_entry_buried_in_a_recycled_group` /
  `live_count_equals_total_when_bin_disabled`. No behaviour gap below the
  seam — this closed an ownership/efficiency gap (each client was best
  served by the engine owning the count rather than hydrating or
  re-deriving it). GUI hand-off: Keys-Mac's `DatabaseManager.fastEntryCount`
  becomes a thin call to `Engine.entryCountExcludingRecycleBin()`.
- **Done (2026-07-04, search recycle-bin filter):** `Engine::search` takes an
  explicit `RecycleBinFilter` (`ExcludeRecycled` / `RecycledOnly` /
  `IncludeRecycled`) — bin inclusion is the CALLER's choice on the seam, never
  an implicit policy (a "Deleted items" view must be able to search *inside*
  the bin), and never a client-side post-filter (each consumer was re-deriving
  bin policy over the engine's results). Exclusion is by bin-subtree
  **membership** (the shared `BIN_SUBTREE_CTE`, now factored out of
  `entry_count_excluding_recycle_bin`), not the per-entry `is_recycled` flag —
  the same warm-mirror rationale as the live count: a group recycle re-parents
  without cascading the flag, so a flag filter leaks buried entries into live
  results until the next ingest. With the bin disabled every surviving entry
  is live (`RecycledOnly` → nothing, the others → no filtering). Surfaced on
  keys-ffi (`Engine::search(query, scope, bin, page)`); new keyhole verb
  `search --bin exclude|only|include`; pinned by
  [search-bin-filter.sh](scenarios/search-bin-filter.sh) (all three filters
  warm, exclusion across a mirror-nuked reopen, the buried-under-a-recycled-
  group case warm — teeth verified by swapping in the flag filter and watching
  it go red — and the bin-disabled degradation) + engine
  `search_exclude_recycled_omits_recycled_entries` /
  `search_recycled_only_finds_only_bin_contents` /
  `search_include_recycled_spans_live_and_bin` /
  `search_bin_filter_is_by_subtree_membership_not_flag` /
  `search_with_bin_disabled_treats_every_entry_as_live`. In passing:
  `search_by_service_excludes_recycled_entries` was pinning its exclusion
  **vacuously** — the `Vault::empty`-based fixture has the bin disabled, so
  its "recycled" entry was permanently deleted and no `is_recycled` row ever
  existed; it now enables the bin first so the exclusion is genuinely
  exercised. NB `search_by_service` itself still filters by the `is_recycled`
  flag, so the AutoFill path inherits the warm-mirror leak for
  buried-in-a-recycled-group entries — a candidate follow-up, left untouched
  there; closed by the next entry.
- **Done (2026-07-04, service-lookup recycle-bin membership):**
  `search_by_service` — the AutoFill-style tiered host lookup — now excludes
  bin members by subtree **membership** (the shared `BIN_SUBTREE_CTE`), gated
  on the bin being enabled, closing the warm-mirror leak the previous entry
  flagged: a group recycle re-parents without cascading the per-entry flag,
  so the flag filter kept serving buried entries to the lookup until the next
  ingest re-derived it. Higher stakes than `search` — this is the lookup a
  credential-fill UI drives, so the leak *offers up* a deleted credential
  rather than mis-rendering a list. With the bin disabled every surviving
  entry is live (nothing filtered), matching `search`'s `ExcludeRecycled`.
  New keyhole verb `service <vault> <identifier>` — the first headless
  consumer of the lookup; pinned by
  [service-lookup-bin-filter.sh](scenarios/service-lookup-bin-filter.sh)
  (direct recycle warm + across a mirror-nuked reopen, the
  buried-under-a-recycled-group case warm — the flag regression turns it
  red — and the bin-disabled degradation) + engine
  `search_by_service_bin_filter_is_by_subtree_membership_not_flag` /
  `search_by_service_with_bin_disabled_treats_every_entry_as_live`.
- **Done (2026-07-05, reconcile write-back convergence guard):** the
  disk-watcher reconcile path (`reconcile_with_disk_park_conflicts`) now tells
  its caller whether the merged local state carries content the ingested file
  lacks. `ParkConflictsResult::Applied` gains `needs_write_back: bool`, computed
  as `keepass_merge::vault_content_digest(remote) != Engine::content_digest()`
  — the same content-digest oracle the fuzz harness converges on — surfaced on
  keys-ffi's `ParkConflictsResultFfi::Applied`. The contract: a client saves the
  advanced projection back to disk **only** on `needs_write_back == true`. A
  digest-equal ingest (a one-way external edit, now adopted) writes nothing:
  rewriting a file that already holds everything local does is pure byte-churn —
  it bumps the mtime for every other watcher, and between two rewrite-on-ingest
  clients sharing a vault over a file-sync transport (syncthing/rsync) it
  ping-pongs without terminating. `true` covers the genuine two-sided merge and
  the parked-conflict held-local value (which the park model deliberately
  projects over the file until resolved). Computed only on the `Applied` arm, so
  the common `NoChange` path never pays for a projection. keyhole is the first
  consumer: its open-path reference-client policy saves iff the flag is set, and
  prints the verdict (`write-back: needed|not needed`). Pinned by
  [reconcile-write-back-guard.sh](scenarios/reconcile-write-back-guard.sh) —
  arm (a): a one-way disk edit is adopted and the on-disk bytes are left
  byte-identical (`cmp`), so a stray save turns it red; arm (b): a two-sided
  divergence (a saved local add an external overwrite clobbered off disk) is
  written back exactly once, a second open does NOT re-save (loop terminates),
  and all three entries converge across a mirror-nuke re-ingest — plus engine
  `park_one_sided_disk_edit_needs_no_write_back` /
  `park_two_sided_merge_needs_write_back`. Teeth-verified: forcing the
  discriminator true reddens arm (a).
- **Next (the headline):** the rest of the history-surgery cluster
  (`restore_entry_from_history`, `clear_entry_custom_icon`,
  `save_entry`-atomic-snapshot — `attach_file` dropped as redundant with the
  covered `set-attachment`). Then: previous-parent merge rules; vault-level
  `<Meta><CustomData>` peer-path convergence; the save-fidelity breadth pass
  (unknown-XML + fidelity fuzzer).
- **Done (2026-11-27, pairing):** the first keyhole verbs that need no vault. `pair-keygen` generates an account key set (identity, recovery, encryption) and a device key set (signing, relay, vault) through `keys-ffi` and prints the public halves. `pair-sim` stands up both sheets of a code pairing in one process (`PairingDisplaySheet`, which shows the six-digit code, and `PairingTypeSheet`, which takes it as typed), carries their messages, and plays the person; flags script what goes wrong (`--typos`, `--expire-before-typing`, `--expire-then-poll`, `--reroll-then-type-stale`, `--impostor-guesses`, `--relay`, `--tamper share|share-point|reply|confirm|key-set|display-key-set|share-trailing|reply-trailing|hello-key|share-ciphertext|hello-key-invalid|hello-key-small-order`, `--stall`, `--slow-legs`, `--kind person --pin right|wrong --type-pin right|wrong`), `--attack refuse-after-reply|stranger|replay-reply|reuse-burnt-code|out-of-order|drop-confirm|unusable-hello|drop-key-set` runs an active attack on the exchange, and `--payload` sends a payload both ways down the verified session (after showing the session a stranger's forged frame and a stray exchange message, which it must turn away untouched). The displayed code comes from `PairingDisplaySheet::shown_code`, never from the status, and is never printed. Expiry and timeouts run on the seam's `PairingTestClock`, so nothing sleeps; that clock is behind keys-ffi's `pairing-test-clock` feature, which keyhole turns on and client builds leave off. The engine is the new `keys-pairing` crate (CPace on ristretto255 with SHA-512, pinned to `draft-irtf-cfrg-cpace-21` and checked against its test vectors). Scenarios: [pairing-keygen.sh](scenarios/pairing-keygen.sh), [pairing-device-verifies.sh](scenarios/pairing-device-verifies.sh), [pairing-wrong-code-burns.sh](scenarios/pairing-wrong-code-burns.sh), [pairing-dead-end.sh](scenarios/pairing-dead-end.sh), [pairing-code-expiry.sh](scenarios/pairing-code-expiry.sh), [pairing-transcript-binding.sh](scenarios/pairing-transcript-binding.sh), [pairing-adversarial.sh](scenarios/pairing-adversarial.sh). The message parsers, the session's frame parser and a Person pairing's key-set parser also have libFuzzer targets, and one more drives both sheets, a stranger and both clocks through arbitrary operation sequences against the run-budget invariants (`fuzz/`, run nightly, on a scripted random stream so a crash replays from its input). Discovery, the transport and the request that opens a pairing came next (the entry below); `pair-sim` stays both ends of the wire, on a clock it controls.
- **Done (2026-11-28, pairing discovery and transport):** `pair-net` runs a pairing over the real transport. Every party is a node of its own in the one process, bound to the loopback interface (no relay, no network beyond the machine; `bind_local_node_for_testing`, behind keys-ffi's `pairing-test-transport` feature, which client builds leave off), and keyhole plays the people. `--flow device-nearby` has the new device open its sheet and advertise, and the device in the account approach the address it discovered; `--flow device-link` uses the new device's `keys://pair/device/…` address link instead; `--flow device-flipped` has the new device show the code; `--flow person` issues an invite, has the invited device knock on the issuer (which has no sheet open), and then verifies from the issuing device or a sibling (`--verify-from issuer|sibling`). `--typos` and `--payload` work as in `pair-sim` (`--payload` for a Person pairing only: a device pairing's frames need an account and a fleet document, and are `account-pair-*`'s). `--attack` scripts interference: `knock-unknown`, `knock-second-opener`, `knock-interceptor-first`, `knock-expired`, `knock-cancelled`, `knock-relaunch` (the issuer restarts as the same device; a knock that arrives before its client has reopened the invite book goes unanswered, and is answered once it has), `forged-invite` (an invite claiming the inviter's identity but naming another device, whose owner types the right code), `no-sheet`, `wrong-kind`, `stranger-first` (a stranger approaches the new device before the real one), `sheet-closed-mid-run`, `oversize` and `second-caller` (a second endpoint calls a displaying sheet mid-run, is told it is busy and hangs up, and the first run still verifies). `pair-link` parses a link through the seam and prints its fields or why it was refused; `pair-name` prints what a name from an unverified source is shown as. The loops that carry a run in `pairing_net.rs` (`display_run`, `type_run`) are the client's contract in code: hand each message to the sheet with the endpoint id the stream reports, send what the sheet answers, stop when it says the run is over, `finish` the stream after a run's or a session's last message so that it is delivered before anything closes, and when a stream dies tell the sheet (`abandon_run` on the typing side; `abandon_run_of` with the stream's endpoint on the displaying side, which can hold several links and must not let one caller's failure end another's run). A client opens its node's invite book once after binding (`pairing_open_invite_book`, with the invites it stored and the listener that hears of openings); no knock is answered before that. The engine side is `keys-pairing`'s `address`, `link`, `invite`, `greeting` and `advert` modules (formats and the invite book's policy, no I/O) and `keys-iroh-sync`'s `pairing` module (the connections). Scenarios: [pairing-net-device.sh](scenarios/pairing-net-device.sh), [pairing-net-invite-knock.sh](scenarios/pairing-net-invite-knock.sh), [pairing-net-sheet-closed.sh](scenarios/pairing-net-sheet-closed.sh), [pairing-links.sh](scenarios/pairing-links.sh). Four more libFuzzer targets cover the link parser, the greeting and its answers, the advertisement record, and the invite book against a model of its rules. What `pair-net` can't reach: the platform's own advertising and browsing (it hands the advertised record straight to the other party), relays, and anything about time on the sheets, which `pair-sim` covers on its test clock.
- **Done (2026-12-01, device claims):** a device's advertisement and its `keys://pair/device/…` link now say, beside its address, whether it already belongs to an account and what kind of device it is (`keys-pairing`'s `DeviceClaims` and `DeviceKind`), so the device a person acts on knows before any code is exchanged whether it will make an account, join one, or bring the other into its own, and can draw a nearby device as what it is. Both are claims, like a name: they choose what to show and which way a pairing goes, never whom to trust. The advertisement gains `setup` and `kind` entries under the same version (older readers skip them); device links move to version 2 (flags byte, kind byte), version 1 device links still read as stating neither, and invite links stay at version 1. A kind a build doesn't know reads as other. `pairing_advertised_device` reads the claims and endpoint from a TXT record before its address is resolved, so a client can also leave out its own advertisement. `account-pair-*` has the new device advertise itself as not set up and the trusted side read that before dialling; `pair-net` prints the claims it discovers and parses; `pair-link` prints `set-up:` and `kind:`. Scenarios: [pairing-links.sh](scenarios/pairing-links.sh) (a version 1 link, an unknown kind, a reserved flag, a missing kind, a later version), [pairing-net-device.sh](scenarios/pairing-net-device.sh), [account-add-device.sh](scenarios/account-add-device.sh); the link and advertisement fuzz targets check that stated claims round-trip.
- **Done (2026-12-02, the Add Device sheet on both devices):** `sync-serve --sheet <rendezvous>` opens the Add Device sheet a client shows on both devices, on a device in the account or a fresh one (`--fresh <name>`). The device the person acts on (`--dials`) reads the other's advertisement, dials it and types the code it shows; the other advertises, saying whether it is set up, and waits. Which side hands over follows from the claims once the code has verified: the device in the account does; if neither is, the dialler makes the account only after the code has verified, while the other waits for the opening. Two set-up devices, or one whose advertisement doesn't say, are refused before any code. The pairing helpers now split meeting (`find`, `dial`, `await_dial`) from the session's roles (`hand_over`, `receive_bundle`), so which device dials no longer decides which joins; the side that typed the code speaks first, with the opening when it hands over and with its keys when it joins. A dialled side's listener is held with the verified pairing until both devices are done, since closing it closes its links. Scenario: [sync-lifecycle-sheet.sh](scenarios/sync-lifecycle-sheet.sh) (two fresh devices; a fresh dialler and a set-up device showing the code; both refusals).
  - **Settled while building it against these flows.** Three things about the transport differ from, or go beyond, the design notes. *A run is a stream, not a connection:* the notes asked for a new connection per run, but in a device pairing the side that shows the code is the one that dials (it discovered the new device), and the side that types can't dial back to an endpoint it has only just met; so the typing side opens a new stream for each run on the connection it has, and the transport ends the previous run's stream, which also means a late message from one run can't arrive in the next. *A call is answered before anything is typed:* a typing sheet spends a run the moment a code is submitted, so a device that isn't showing a code must be able to say so first; every connection therefore opens with a greeting that is accepted or refused, and a refusal costs nothing (`pairing-net-sheet-closed.sh`). *An opener is recorded even if its answer is lost:* the invite listener is told of a first knock whether or not the answer reached the knocker, because the book has recorded it either way and a repeated knock isn't a first one.
  - **What the transport guarantees a client.** Every write to a peer is bounded in time, so a peer that accepts nothing (a zero receive window) can't hold a connection place or an approach place for longer than that bound. A link closes itself, frees its place and says so (`closed`) when its connection ends. Closing a stream, link or listener discards what hasn't been delivered, so the last message of a run or session goes out through `finish`. No knock is answered until the client has opened the invite book, so a knock during start-up gets no answer and is retried, never told a live invite is gone. The invite listener runs on a thread of its own, so a client callback that fails can't stop the node's connection handling. `abandon_run_of` ends only a run in flight with the given endpoint. The name sanitiser strips every format and invisible character except the two joiners, and returns nothing for a name with nothing visible in it. A restored invite can't expire later than one issued now could. A relay named in a link must be a public host name: not an address, not one label, and not under `localhost`, `local`, `home.arpa` or `internal`.
- **Done (2026-11-28, account identity at rest):** the `account-*` verbs, the first that drive the new `keys-account` crate through `keys-ffi`. A directory stands in for one device's secure storage, one file (mode 0600) per stored form the seam hands back, as a client keeps each in a secure-storage item of its own, and a later keyhole process reads them back. `account-create <dir>` makes an account and this device's keys and stores them per protection class (`account.keys` and `device-vault.keys` behind the app's unlock, `device-sync.keys` readable after first unlock), with this device's enrolment and the recovery code (in `recovery-code`, never printed); `account-device-keygen` makes a device's keys only, as a new device before pairing; `account-show [--locked]` reads them back, a locked device reading only its id and relay key; `account-recovery <code-file> [--dir]` checks a typed recovery code against the stored account, or for its form alone; `account-enrol` has the stored account sign another device's enrolment; `account-open-enrolment` checks one against an account identity key. A refusal is a `refused: <what> <reason>` line. The engine side: `keys-pairing`'s key sets gained stored forms (one per protection class, versioned and kind-tagged, so one kept in the wrong place reads as the wrong kind and never as keys) and one registry of everything the account identity key signs (`SignedStatement`); `keys-account` holds the recovery code (28 characters of Crockford base32 in seven groups of four, the last two Reed-Solomon checks over GF(32) that put a single typo in its group and catch any two) and the device enrolment (the account's signature over a device's three public keys, its endpoint id and its author id; it can only be held once checked). The enrolment is a contract on what a client passes in: the device's signing key, endpoint id and author id must be three different usable Ed25519 keys, none of them the account's identity key, and its relay and vault keys two different usable X25519 keys, where usable means canonically encoded and in the prime-order subgroup. So a client enrols with the transport's real endpoint and author public keys, never placeholders, and the account refuses to sign anything else. Scenarios: [account-identity-at-rest.sh](scenarios/account-identity-at-rest.sh), [account-recovery-code.sh](scenarios/account-recovery-code.sh), [account-enrolment.sh](scenarios/account-enrolment.sh). Three libFuzzer targets cover the recovery-code reader (what reads back is that secret's code; a single typo is put in its group), the stored-form readers (only canonical forms read, each as one kind) and the enrolment reader (only the genuine enrolment opens). What it doesn't reach yet: anything in a document. The roster, the fleet doc and pairing a device in are later slices.
- **Done (2026-11-28, authenticated authorship):** `account-heads --case <honest|stranger|forged|moved|replayed|oversize|bulky|unserved>`, the first verb that puts account statements in a real document. Three devices are nodes of their own on the loopback interface: Alice and Bob are enrolled in one account with their nodes' real endpoint and author ids; Mallory is a device of another account. Alice publishes her copy of a vault under the copy key and a head record naming it under the head key, both under her author; the head is a statement signed by her device signing key (`keys-account`'s `statement` and `vault_head`), over its kind, signer, a sequence, the head's content hash and size, and the document id and entry key it belongs in. Bob joins with nothing downloaded by default and reads as a client must (`Device::read` in `account_doc.rs` is that contract in code): for every other author's entry, ask the roster whether to fetch it as a head (only a head-key entry from an author an enrolment binds, small enough to be a head); fetch those with the transport's checked fetch; check each (signed by the very device its author is bound to, for this document, newer than the last accepted from that device, naming a copy within the cap); and only then fetch the copy by the head's hash with its size as the cap, recording the head's sequence as accepted only once the copy has arrived (so a copy that didn't arrive leaves its head to be read again). One entry's failure is that entry's: the reader reports it and reads the rest, so one author's entries can't hide another's. The copy's owner is the device that signed its head. Each case adds one thing that must not work: a stranger's head and copy are never fetched; a head under Alice's author that a thief's own key signed (a thief holding her store) is fetched and refused, the thief's copy never fetched, and Alice, checking the head under her author and finding it isn't one she signed, writes hers again; Alice's genuine head for another document is refused; an older head put back after a newer one was accepted is refused; a head naming a copy over the cap is refused before the copy is fetched; an entry under the head key longer than a head is ignored from its recorded size alone, unfetched; a head naming a copy no entry offers yet fails at the copy fetch, Bob still reads Alice's entry after it, and once she offers the copy he accepts the same head again (both reader rules are mutation-checked: recording the sequence before the copy arrives, or stopping at the failure, turns the case red). Every fetch Bob makes is printed, so the scenario shows what the reader never asked for; that the document engine fetches nothing on its own under the nothing-by-default policy is pinned by `keys-iroh-sync`'s unit tests (`BlobStatus::NotFound` after the run). The transport gained `fetch_checked_blob`: content the doc's download policy excludes, requested at once from the doc's peers, only for a hash an entry names with a recorded size within a cap that always applies; `fetch_blob` still honours the policy. The roster refuses two enrolments sharing a device, endpoint or author id, so an author names at most one device (the same enrolment given twice counts once; which of two enrolments of one device is current is the caller's to settle). Scenario: [account-heads.sh](scenarios/account-heads.sh). A libFuzzer target covers the head checks (only the genuine head, under its device's author and newer than what was accepted, is accepted; only a bound author's head-sized head-key entry is fetched). What it doesn't reach yet: a reader keeping its accepted sequences across a restart (the engine's, with the sync lifecycle), the fleet and friendship docs' statements (later slices), and a writer that re-publishes on its own when its head is overwritten (the contract above, played by the scenario).
- **Done (2026-11-28, sealed fleet doc):** `account-fleet --case <honest|stranger|thief|removed|replayed|renamed>` puts the account's fleet document on real document sync. Alice and Bob are nodes of their own on the loopback interface; Alice creates the account, its fleet key and the fleet document, and writes her enrolment, what she says about herself (platform, when paired, when last seen), her name, a vault's epoch and look, and a setting; Bob, enrolled by the account and handed the account and fleet keys directly (pairing him in is a later slice), writes his enrolment, name, what he says about himself and what he holds of the vault. A reader joins with nothing downloaded by default, fetches every entry small enough to be a record from any author (the roster that says which authors count is itself in the document), and reads them together with the entries it kept from its last read (`Member::read` in `account_fleet.rs` is that contract in code). Each case adds one thing that must not work: Mallory, holding the write ticket but another account's fleet key, writes records that never open; a thief with Alice's store and the fleet key but not her device key writes a name for her under her author over her own, which Bob refuses and keeps her real name for; the account removes Bob, after which nothing he writes counts, his enrolment written back included, and he leaves the roster; the vault moves to epoch 2 and a thief puts the epoch-1 record back under Alice's author, which changes nothing for Bob, who kept epoch 2, while a reader that forgot what it kept sees epoch 1 (the limitation, in `KNOWN-SECURITY-LIMITATIONS.md` §5); Bob renames Alice and both readers settle on the same name. No document id or entry key is printed. The engine side: `keys-pairing`'s `FleetKey` (32 random bytes, stored readable after first unlock; entry keys are its HMAC of the record's slot; each value is sealed under AES-256-GCM with a fresh per-value key derived from a random salt, bound to the document id and entry key) and two new labels the account signs (a device tombstone and a vault epoch); `keys-account`'s `fleet` module (`record` has the records and their one byte form; `read_fleet` has the rules: a tombstone outranks every enrolment of its device, enrolments that clash are both refused (so a device's keys are enrolled once), per signer and slot the newest statement counts while a copy of the account's own records is kept once per slot whoever copied it, a vault's epoch only goes up and the entry carrying it is always kept, names, vault looks and settings go to the latest sequence with ties to the higher signer, and what a device says about itself counts only from that device); and `keys-ffi`'s `fleet.rs`. Scenario: [account-fleet.sh](scenarios/account-fleet.sh). A libFuzzer target adds one entry to a genuine fleet (two current devices and a removed one) under any author: raw or sealed bytes at a genuine slot's key or its own, its bytes as a record of any kind signed by a removed device or a key that is no device's, or a copy of the account's own records; the view and the number of entries kept mustn't move, and what is kept must read back as the same view. It also checks every record parser gives back the bytes it parsed, and the stored-form target now covers the fleet key's form. What it doesn't reach yet: Add Device writing the new device's enrolment over pairing, the sync lifecycle keeping `kept` across restarts and writing the last-seen time on its hourly schedule (`fleet_last_seen_due`), a vault's member devices (with the vault documents), and replacing the document under a new fleet key when a device is removed.
- **Done (2026-11-29, TOTP parameters):** the `totp <vault> <entry> <field>` verb prints an entry field's TOTP code by composing the same `keys-ffi` calls a client makes: an `otpauth://` value through `totp_parse_uri`, a `TOTP Seed` field (with its `TOTP Settings` companion) through the new `totp_parse_keepassxc`, then `totp_generate_code`, which now returns a `Result`. **Invariant:** the code length is bounded to 6..=10 on every entry point — both parsers, `TotpParams::new` and the generator (a hand-built `TotpParams` record can carry any `u32`) — and an unusable length comes back as an error or `None`, never a trap. Pinned by `scenarios/totp-digits-bounded.sh`: 5, 11, 32 and `u32::MAX` written to the vault on both paths and read back from the file by a fresh process are refused as errors; 8 and 10 digits give the RFC 4226/6238 codes.
- **Done (2026-12-22, KeePass 2's own login-code fields):** `totp` also reads KeePass 2's `TimeOtp-Secret`, `-Hex`, `-Base32` and `-Base64` fields, with `TimeOtp-Length`, `-Period` and `-Algorithm`, through the new `totp_parse_keepass`, which takes the entry's `TimeOtp-` fields by name and picks the secret itself (of several, the first KeePass would take that isn't empty); `has-totp` prints the flag an entry read carries, and `history --fields` an old version's custom fields as the listing gives them. **Invariants:** the four TOTP names set `has_totp`; the same four under `HmacOtp-` don't, as no TOTP code comes of them; a history listing withholds all eight. A setting that can't be followed (an unknown algorithm, a zero or unreadable period, a length out of range) is refused; KeePass goes on with its default for an unreadable length or period, so this is the stricter of the two. `has_totp` is stored, so an entry already in a mirror gets the right flag from the next edit to its content, or when a file or a merge next writes it to the mirror. Pinned by `scenarios/keepass2-otp-fields.sh`.
- **Done (2026-12-23, what a conflict's payload withholds):** `show-conflict --fields` lists each side's custom fields as the payload gives them. **Invariant:** the payload withholds a login-code secret by name, protected or not, and a field either side protects, now or in an old version, from both sides, by the rule an old version's listing follows. **Consumer contract:** a withheld field is always marked `is_protected`, even where that side's file doesn't protect it, so its empty value must never be shown or written as the field's own; read it with the per-side conflict reveal. Pinned by `scenarios/conflict-withholds-login-codes.sh`.
- **Done (2026-11-29, People index):** `account-people --case <honest|cancelled|inbound|forged|removed|race>` puts the account's People in its fleet document, over real document sync and real pairing. Alice's account has two devices, a Mac and a phone, each a node of its own on the loopback interface; Bob (another account) and Mallory are nodes too. A Person is a random id. The Mac issues an invite to Bob through its node's invite book and records it (the invite's fields, not its link text, so the record fits the payload cap) with the account's name for him; the phone reads him as invited. The Mac relaunches with its stores and a fresh process's memory: its node answers no knock until the client has read the fleet and opened the invite book with `PeopleIndex::invites_to_restore`. Bob knocks; the Mac records the opener, and the phone reads him as awaiting verification, with the opener to dial. The Mac then loses every store, rejoins the fleet from a ticket the phone shares, and gets the invite back from the account's data alone, opener included: Bob's knock is answered, Mallory's isn't. The phone, which never issued the invite, verifies Bob and pins his account keys from the verified `PairingSession` (the seam builds a pin only from one); the Mac reads him as connected, retires the invite from its book (`invites_to_retire`), so the next knock finds nothing outstanding, and its next launch restores nothing. The state is never stored: it follows from the records (a pin is connected and outranks a retirement; a retirement is final; issued invites are invited, or awaiting once one was opened; received invites are "they invited"). Each other case adds one thing: the phone cancels before Bob opens the invite, and the Mac writing its invite again brings nobody back; Bob invites Alice, her phone records the invite and the knock's answer and pins Bob from the session his device called it on, and her Mac reads each step; a name under the Mac's author signed by a key that is no device's, a pin signed by another account, and the phone's record of the Mac's invite as its own (an issued invite must name its signer's enrolled endpoint) are each refused; the account removes the Mac, and its invites go with it; the phone cancels while the Mac verifies and pins, and the pin stands on both. The engine side: two labels the account signs (a Person's pin and retirement), five fleet kinds (pin, retirement, name, issued invite, received invite) and `keys-account`'s `fleet::people`, with `read_fleet`'s `PeopleIndex` (People, plus the issued invites whose Person is settled, for their issuers to retire); records made moot (a retired Person's name and invites, a connected Person's invites) are left out of what a reader keeps. `keys-ffi`'s `people.rs` carries it. Scenario: [account-people.sh](scenarios/account-people.sh). The fleet fuzz target's genuine fixture now has People (connected with a spent invite, awaiting, inviting, retired), and the view's People and spent invites mustn't move. What it doesn't reach yet: the friendship document and pairwise key (the Person's doc ticket), an avatar, removing a verified Person, and expiring invites from the index (a client reads `expires_at` and retires them). A device may hold several invites for one Person: each invite is a slot of its own. A pin is made only once both sides have the pairing (on the displaying side, once the typing side has sent on the session), which the inbound case proves by trying first.
- **Done (2026-11-29, Add Device):** a new device paired into the account end to end, one keyhole process per device. `account-fleet-create <dir> --name N` makes an account on a fresh device with its fleet key and document and writes the device's first records (its enrolment, what it says about itself, its name, the account's first vault). `account-pair-new <dir> --rendezvous R --name N [--flipped]` creates the new device, leaves its local-network advertisement in R and waits; `account-pair-trusted <dir> --rendezvous R [--flipped]` finds it there, and the two pair over the loopback interface with the person played through R (the side that shows the code leaves it there owner-only; neither prints it). Over the verified session the new device sends its keys and author id, the trusted device enrols them under the endpoint id the session ran with (never one from the frame) and sends the bundle (the account's stored form, the fleet key's, the enrolment and the fleet document's write ticket), and writes the enrolment into the fleet document; the new device checks the enrolment is its own (its keys, endpoint and author, signed by the bundle's account), stores the account and fleet keys, joins with nothing downloaded by default and writes the same enrolment as its first record, then its platform and name. Each reads until it sees both devices named, and stays up until the other has read. `account-fleet-read <dir> [--forget-kept]` reopens a device from its directory in a fresh process (its node identity and document store, the kept entries and last sequence persisted there) and reads the fleet again. The engine side: `keys-pairing`'s session frames are typed (a kind byte sealed with the payload, scoped to the pairing kind; opening a frame as the wrong kind spoils the session, so two trusted devices or two new devices that complete an exchange get nowhere), and `keys-account`'s `add_device` holds the device-keys and bundle formats and the order of the frames; `keys-ffi` exposes a device pairing's frames only through the Add Device methods, and a Person pairing's through `seal`/`open` with a friendship or profile kind. `pair-sim` and `pair-net` drive the same typed frames (`pairing_frames.rs`; `pair-net`'s device flows now leave the payload to `account-pair-*`). Scenario: [account-add-device.sh](scenarios/account-add-device.sh), both directions, with both devices' views asserted after a close and reopen, with and without what their last read kept. A libFuzzer target covers both payloads (device keys open exactly when they are the format and name the session's peer, and an enrollable device's bundle opens on it; whatever bundle opens carries the account that signed this device's enrolment, byte for byte), and the session target now picks the kind it opens a fuzzed frame as. What it doesn't reach: the client's secure storage and its first-unlock classes (a directory stands in), the platform's advertising and browsing, and relays.
- **Done (2026-11-30, the sync lifecycle over two processes):** `sync-serve <dir> --vault V --peers P --stop-file S [--create T | --join T] [--lock-file L]` runs one device of an account (a directory `account-fleet-create` / `account-pair-*` left) syncing one vault through `keys-ffi`'s `SyncService`, the same object a client drives, over the iroh transport on loopback (nodes find each other through files in P; the loopback constructor is Rust-only, not in the foreign bindings). The node reuses the device's identity and document store, so it is the endpoint and author its enrolment names. (Since the account entry below, the run names the account to the service and the service reads the roster from the fleet document itself.) The first run creates the vault's document and leaves a ticket in T, or joins the one T holds; the document id is kept in the device directory (`sync.doc`) as a client's registry would. While L exists the vault is locked (no engine attached, the mirror closed); the run ends once S exists. Each tick it saves what the engine owes its file (the client's save path a merge relies on) and prints `serve:` (including `serve: held N`, the entries holding a conflict), `activity:`, `status:` and `node:` lines on change. Edits happen between runs with keyhole's own verbs, so every change crosses a close and reopen, and every merge is proven by a fresh process with the mirror removed. Scenarios: [sync-lifecycle-two-devices.sh](scenarios/sync-lifecycle-two-devices.sh) (create and join; an edit on each side reaches the other's file; a reopen with nothing new merges and saves nothing), [sync-lifecycle-locked.sh](scenarios/sync-lifecycle-locked.sh) (a locked vault holds a peer's copy pending, and merges and saves it on unlock), [sync-lifecycle-conflict.sh](scenarios/sync-lifecycle-conflict.sh) (the same field edited on both sides holds a conflict on each, saves nothing, keeps each file's own edit, and the held copy is offered again after the next unlock). Shared harness: `sync-common.inc`. What it doesn't reach: relays, and a platform's file presenter and keychain (files and environment stand in). KDF adoption across processes arrived with the engine guards below.
- **Done (2026-11-30, account and Add Device on the sync service's node):** `sync-serve` now names the device's account to the service (`SyncService::set_account`) instead of handing it a roster, and the service holds the fleet document: it opens it whenever the node runs, reads it whenever it may have changed (every writer's entries, capped, each fetched under the record cap), keeps what each read says to keep in its own state file, and takes the roster from each read, so a device added or removed elsewhere changes whose copies merge with nothing from the client. A run can also make the account itself: `--new-account N` on a fresh directory makes the account, the fleet document (`create_fleet`) and the device's first records (`write_fleet`); `--join-account R --name N` pairs a fresh device in from rendezvous R on the service's own node before it is enrolled (`account_node`, the pairing half of the node only), joins the fleet with the bundle's ticket (`join_fleet`) and writes its records; `--add-device R` (with `--flipped`) adds a device from R, sending a ticket from `share_fleet`. The pairing handshake is the one `account-pair-*` run (shared, generic over the node it runs on), with the same output lines. A device counts as enrolled once its enrolment is stored, as a client's keys are read only then, and naming the account returns only once the keys have been read again, so a fleet write may follow at once. Each run prints `account: <phase> devices=N roster=N problems=[…]` and `serve: roster N` on change. Scenario: [sync-lifecycle-account.sh](scenarios/sync-lifecycle-account.sh) (A makes the account and adds B, B pairs on the node it syncs from, each roster grows to both, the vault syncs; both restart on the stored account and an edit on A reaches B's file). Activity lines now end with `copy=<hash prefix>` where the core names a copy, so a scenario can wait for a particular copy to merge: on the restart B publishes its own copy and then its merged one, and A can report the first as not served for a moment during that swap, so the restart leg waits for A to merge B's last copy and checks that each run ends settled with no problem, rather than that none ever showed. The older scenarios run on directories `account-*` made, which name their account the same way.
- **Done (2026-11-30, engine guards):** two policies, each proven where it lives. *The last-copy guard:* `account-last-copy --case <honest|none-up-to-date|waiting|other-document|removed|rekeyed|released|back-on>` asks keys-ffi's `FleetCopies::last_copy` (on every fleet read, as `copies`) where a vault's other copies are before a device switches its sync off. Alice, Bob, Carol and Dave are nodes of their own on the loopback interface; every one is a member of the vault; Bob says he has Alice's present copy, Carol an earlier one, Dave the copy without the keyfile, and Bob and Dave say when they were last seen. Alice prints the report (`copy device=… state=up-to-date|behind|still-setting-up last-seen=…`, then `up-to-date-elsewhere=yes|no`, or `only here`), relaunches her node from its stores with nothing kept from her last read, and must print the same. Each case changes one thing: nobody up to date; a member holding nothing yet (and non-members claiming to hold it) is no copy; a holding of another document at the epoch's number is no copy; a removed device's word is refused and it is no copy; after a re-key nothing counts until a device says it holds the new epoch; a device that lets the vault go (a released holding, naming nothing) is no copy, and shows as `released device=…`; one that lets it go, relaunches from its stores and is switched on again counts once more from its fresh holding. Scenario: [account-last-copy.sh](scenarios/account-last-copy.sh). *KDF adoption without asking:* `sync-serve` now adopts, from its save point (the client's file-write funnel), each pending KDF change the core marks `adopt_without_asking`, printing `serve: adopted kdf unasked (…)` or `serve: unasked kdf adoption failed (…)`, and its status line counts `unasked=`. Scenario: [sync-lifecycle-kdf-unasked.sh](scenarios/sync-lifecycle-kdf-unasked.sh): one more Argon2 pass within the 64 MiB a memory-constrained process can open is adopted unasked and B's file carries it after a fresh read; one pass fewer, and 128 MiB, wait for the user with B's file unchanged; a stronger copy under another password is tried once, fails `WrongKeyForCopy`, and then waits for the user. That a failed unasked adoption isn't tried again while the copy waits, and that the user can still adopt it, is `keys-sync`'s `an_unasked_adoption_whose_copy_fails_to_open_waits_for_the_user`.
- **Done (2026-12-01, a document established on the client's word):** `sync-serve --establish` (with a stored document, so not with `--create` or `--join`) calls `SyncService::establish` with the vault's document after naming it and prints `serve: established`. Establishing sets the bit that creating a document sets (S2): the device may publish before any peer's copy has merged. It's for a document the client hands in that no device has proved, as at a client's switch to the core with a document it learned elsewhere, or after an unreadable state file was set aside; pressed on one device per vault, the others prove it by merging that copy. It names the document the user was shown, and is refused unless the client's list syncs the vault on that document and the core holds it there (so a word given about one document never lands on another the vault has moved to, nor on a vault being removed), refused while the state file can't be read, and lasts until the vault is removed or moves to another document. Scenario: [sync-lifecycle-establish.sh](scenarios/sync-lifecycle-establish.sh) (A creates with its vault locked so nothing is published, B joins, A loses its state: an edit on A stays on A for as long as both run; A restarts with `--establish`, publishes, and B merges, saves and publishes in turn; a later run with no flag keeps syncing). Without the flag, the third leg fails. The relaunch with no peer copy to prove the document instead, and the refusals, are `keys-sync`'s `s2_a_handed_in_doc_publishes_once_established`.
- **Done (2026-12-02, letting a vault go, and standing from the account's index):** `sync-serve --index-vault` signs the vault's document into the account's index as its first epoch (`VaultEpoch` through the fleet) and prints `serve: vault indexed`; every run prints a `fleet: indexed epoch=N released=K` line (or `unindexed` / `no document`) whenever what its fleet read says of the vault changes. `sync-serve --release` waits until the vault is running and indexed, then calls `SyncService::release_and_remove`: the core seals this device's released holding afresh, writes it to the fleet document, and then asks each other current device whether its blob store holds that entry whole (`Transport::held_by`, an `observe` request over the blobs protocol answered by the peer's own store), and removes the vault only once one says it does. On success the run keeps its copy aside (the vault file moves to `<vault>.switched-off`; its mirror and the ids it kept go) and prints `serve: copy kept aside`, or, where the read since leaves no other device with a copy, leaves it in place and prints `serve: copy kept, no other device has one` ([sync-lifecycle-release-both.sh](scenarios/sync-lifecycle-release-both.sh)): a client never deletes the copy of a vault let go, by the user here or by another device, until the user discards it. A refusal prints `serve: release refused (…)` and moves nothing. Scenario: [sync-lifecycle-release.sh](scenarios/sync-lifecycle-release.sh) (A makes the account and indexes the vault, B joins; with B down A's release goes unheard, refuses as `ReleaseUnseen` after the core's deadline and keeps its copy; with B up B fetches the release and says so when asked, the vault goes and then the copy is kept aside; B, fresh with its mirror gone, still reads the release, and A, fresh, has no document to resume). The same change gives a document *standing* from the account: a device may publish to a document an account-signed epoch names, before any peer's copy has merged, as if it had created it; standing is worked out afresh from each complete fleet read, so a document an epoch moved on from loses it. Scenario: [sync-lifecycle-standing.sh](scenarios/sync-lifecycle-standing.sh) (A creates with its vault locked, B joins, A loses its state and restarts with `--index-vault` instead of `--establish`, and publishes; B merges and publishes; then B loses its state and publishes from its next read, no flag). `--index-vault` writes the epoch once the service's first fleet read is in. `establish` stays for a document the index doesn't name. Per-peer merged copies (`merged_copies`) and this device's own published copy (`own_copy`) are in vault status for the client's holding writer. Engine-side proofs: `keys-sync`'s `tests/release.rs`.
- **Done (2026-12-23, a vault let go as soon as it is indexed):** a device's fleet read can be from before its own latest fleet write, so a release asked just after indexing a vault answered `NotInFleet`, whose documented advice is `remove`: the vault would have gone without the account being told. A release now needs a read from after this device's latest fleet write, and answers `FleetUnread` (ask again) until there is one. A vault the account has moved to another document (a re-key) answers `MovedOn`, by the same check as sharing, not `NotInFleet`: the account still indexes it. `--index-vault --release` in one run asks for the release without waiting for the fleet read. Scenario: [sync-lifecycle-release-just-indexed.sh](scenarios/sync-lifecycle-release-just-indexed.sh).
- **Done (2026-12-03, the account's vault index through the sync service):** `sync-serve --index-vault` now calls `SyncService::index_vault` with the account's keys and this device's vault key, asking again on `FleetUnread` (the core takes the vault's keyfile from the run's key factors, `--keyfile`, and refuses a vault without one), and keeps the id it returns in `sync.fleet-vault` (what a client's registry keeps beside the vault), which every later run names in its list (`SyncVaultWanted::fleet_vault_id`). At each unlock, a run calls `SyncService::take_part` once the fleet indexes its document, keeps each id it returns and prints `serve: took part` only when the core returned the vault, else `serve: taking part left the vault out (…)` with why; a vault the core lists as `later`, or an error it asks to be asked again on (`FleetUnread`, `MoveInFlight`, `NodeUnavailable`), is asked for again on the next pass, and a run takes its part again after naming a move. The `fleet:` line now counts the vault's ready members (`fleet: indexed epoch=N ready=R released=M`). `scenarios/sync-lifecycle-vault-index.sh` proves it across processes: two devices sync a keyfile vault, A indexes it, B takes its part, both read two ready members and keep the same id; fresh processes with mirrors gone read the same, and indexing again keeps the id; then removing B with nothing re-keyed is refused `VaultsNotRekeyed` naming the vault by that id, and neither device moves. `sync-lifecycle-standing.sh` and `sync-lifecycle-release.sh` run on keyfile vaults now, and the standing one shows B, its sync state gone, publishing from standing for the id it kept (standing is bound to the id the list names).
- **Done (2026-12-04, naming before membership):** `sync-serve` now indexes and takes part in two steps, as a client does: `index_vault` and `take_part` write nothing for a vault the list names by no id and give the id to name (`SyncIndexOutcome::ToName`, `SyncTakenPart::to_name`); the run keeps and names it, and the next call writes under it. A vault named by its id is the only kind that stops publishing to a document a re-key moves it off, so no device becomes a member of one it doesn't name. Once a re-key has moved the vault, the run asks for a ticket to the old document before taking the re-key up, as a client pairing another device would, and `sync-lifecycle-rekey.sh` asserts no ticket is given (`SyncVerbError::MovedOn`, or `FleetUnread` should a read that missed entries land mid take-up): a device paired from that ticket would publish where a device the re-key left out still reads. `share_ticket` refuses `MovedOn` for any document a re-key provably moved a vault off, whether or not the list names the vault by its id, and `FleetUnread` while the vault holds its edits as `AwaitingFleetRead`.
- **Done (2026-12-04, switching a vault on for another device):** `sync-serve --switch-on <device dir>` switches the vault on for the device whose directory that is, once this run has taken its part: it calls `SyncService::switch_on` with the device's id as read from its own directory (what a client's pairing record holds) and prints `serve: switched on Sealed|AlreadySealed`, or `serve: switch on refused (…)`. `sync-serve --switched-on`, on a device with a copy of its own and no document yet, takes the vault up as a client does: it waits for `switched_on` to list one (`serve: switched on here N`), keeps and names that id with no document, opens the keyfile sealed to it (`switched_on_keyfile`), changes its copy to that keyfile when it differs and keeps it at `--keyfile` (`serve: vault changed to the switch-on's keyfile`), joins with `take_up_switch_on`, keeps the document in `sync.doc` (`serve: took up switch-on doc …`) and takes its part. Scenario: [sync-lifecycle-switch-on.sh](scenarios/sync-lifecycle-switch-on.sh) (A indexes a keyfile vault; B has its own copy of the same vault under another keyfile with an entry A lacks; A switches it on for B, B takes it up, both read two ready members and the copies combine; fresh processes with mirrors gone find both entries in both files and B's file no longer opens with its old keyfile; switching B on again writes nothing; once B lets the vault go, switching it on for B again brings back the seal that stands, and B takes a first copy: see the remote switch entry below). A device that takes a switch-on up publishes nothing to the document until a copy from there has merged, though the account's index gives the document standing, and that wait outlasts a relaunch: that is `keys-sync`'s `a_vault_taken_up_from_a_switch_on_publishes_only_once_a_copy_from_there_merges` (the other device's copy withheld). The refusals on both sides are `keys-account`'s and `keys-sync`'s switch tests.
- **Done (2026-12-04, a first copy for a device with none):** `take_first_copy` (in the core, `SyncService::first_copy`) keeps a first copy of a vault for a device that syncs its document with no copy of its own: the copies a round found due while no engine was attached (each named by a signed head the round accepted, with the document offering its copy) are tried newest head first; the first that matches the size and hash its head signs and opens with the key provider's password and keyfile is written durably at the path the client gives, never over a file already there. One call tries at most as many copies as a round fetches, copies from devices an earlier call skipped coming last (by device, so publishing again doesn't win back a turn) and a new pass starting once every device offering one has been skipped; one call runs at a time per vault (`InFlight`). Every skip is counted (unreachable, mismatched, refusing the key, past the KDF ceiling, unreadable, left untried), on success and in the refusal when none is taken (`SyncFirstCopyRefused::NoneTaken`), and asked before a round found any copy due it says `NoneOffered`. Nothing else changes: the round after the engine attaches merges the copy's own head, which proves the document. `sync-serve --switched-on` with no file at `--vault` keeps the keyfile sealed to it (`serve: kept the switch-on's keyfile`), and the run takes a first copy before it opens the vault, asked again each time the count of copies waiting changes (`serve: first copy taken …` or `serve: first copy refused …`). Scenario: [sync-lifecycle-first-copy.sh](scenarios/sync-lifecycle-first-copy.sh) (C publishes a newer copy under another password; B with the password typed wrong takes nothing and the refusal counts both copies refusing the key; with the right password it skips C's and keeps A's, merges it unchanged, publishes and takes its part; fresh, B's file holds A's entry and not C's). Engine-side proofs: `keys-sync`'s `a_device_switched_on_with_no_copy_takes_the_newest_copy_that_opens` (each skip reason, key factors that can't be used, a locked key, the newest that opens, nothing to take once an engine is attached, and the merge that lets it publish), `a_first_copy_tries_a_bounded_number_of_copies_one_call_at_a_time_moving_on` (the cap, one call at a time, the untried device first next call, and a new pass after a mistyped password refused every copy), `a_first_copy_is_refused_until_a_copy_is_offered`, `keys-ffi`'s opener tests (key refused, key factors unusable, unreadable, a KDF past the ceiling not derived, never kept over anything at the path, a dangling symlink included) and `keys-engine`'s no-overwrite write.
- **Done (2026-12-04, a document a client never recorded):** `SyncService::doc_of` names the document the core keeps a vault on, from its own record (none while it lets the vault go), and `create_doc` and `join` (and so the re-key and switch-on take-ups, which join) now return only once that record is on disk. A client killed between such a verb and recording what it returned asks `doc_of` at launch, before its first list, and records the answer where it differs. Asked first, it never lists a stale document, which would move the vault back to it. It's a verb rather than a status field because a document's full id is enough to ask a peer for the document, and statuses get logged. `sync-serve --unrecorded` acts as that client: the verb runs, the run keeps nothing and ends; every run asks `doc_of` before its first list and keeps a document that differs (`serve: doc recovered <doc>`). Scenarios: [sync-lifecycle-unrecorded-doc.sh](scenarios/sync-lifecycle-unrecorded-doc.sh) (a join and a re-key take-up each go unrecorded; the next runs keep the right documents, the re-key without being taken up again, and across fresh processes an edit on one device reaches the other on the new document) and [sync-lifecycle-switch-on.sh](scenarios/sync-lifecycle-switch-on.sh) (the switch-on take-up goes unrecorded and recovers). Engine-side proofs: `keys-sync`'s `tests/lifecycle.rs` (the record on disk as `join` returns, found across a relaunch before any list, and none while a removal is pending) and `tests/switch.rs` (`doc_of` names the document a switch-on or re-key take-up put the vault on).
- **Done (2026-12-02, Remove Device run by the sync service):** `sync-serve --remove-device <dir>` waits until the service's fleet read lists the device whose directory that is, then calls `SyncService::remove_device` with the account's keys and this device's vault key: the service makes the new fleet document under a new key, writes it whole, carries this device's word over, and writes the old document's sealed keys, successor and tombstone, printing `serve: removed device epoch=N`. Every run takes up a move the service reports in the account's status (`moved`), as a client does: it names the new fleet key and document (`set_account`, which returns once the move is on disk), then stores them in place of the old, printing `serve: named move epoch=N doc=…`; a move that replaces the account's keys (Lost or Stolen) isn't taken up here. Each run also prints `serve: fleet epoch N` when its read's epoch changes. `sync-serve --forget-account` calls `SyncService::forget_account` once the node runs (the service deletes the fleet documents and gives the node a new author and identity), deletes the account's keys and the device's, prints `serve: account forgotten` and ends. The run's identity store now replaces the node secret atomically rather than only creating it, since forgetting stores a new one, and `--add-device` on a stored account waits until the service has the fleet document open before asking for its ticket, as a client offers Add Device only then (it was refused `DocMissing` while the document was still opening). Scenario: [sync-lifecycle-remove-device.sh](scenarios/sync-lifecycle-remove-device.sh) (A makes the account and adds B, then C, all syncing one vault; A removes C, B follows on its own read of the old document, both name the same move and read the new document at epoch 1 with two devices, and C is sealed nothing to follow; both restart on the stored account at epoch 1 and an edit on A reaches B's file; C forgets the account under a new node identity with its account files gone). The vault isn't in the account's index, so nothing is re-keyed or written off here: the engine-side proofs of the removal's paths (a removal cut short and finished on the same document, a refused plan writing nothing, a move named wrongly, the old document served until every device has followed, forgetting) are `keys-sync`'s `tests/succession.rs`.
- **Done (2026-12-03, Lost or Stolen run by the sync service):** `sync-serve --lost-or-stolen [--keep <dir>]… [--recovery-code <file>]` waits until the service's fleet read lists this device and every device kept, makes the new account keys and keeps them (`account.keys.new`, reused if a run asked again finds it), then calls `SyncService::lost_or_stolen` with the account's keys, the new ones, the recovery code if given (a throwaway account's own file), the enrolment it stored at pairing and its vault key, printing `serve: lost or stolen epoch=N with-code=true|false`. Taking up a move that replaces the account's keys names it with the new identity, then waits until the new document's read holds this device's enrolment signed by the new identity key and, unless this device kept them, the new account keys sealed to it (`FleetSuccession::take_up_account_keys`); only then does it store the enrolment (`FleetSuccession::enrolment`, new: the device's own enrolment as the read holds it), the account keys and the move, printing `serve: took up the account keys epoch=N from=kept|sealed`. So a run stopped before then still names the old document and finds its successor again. keyhole keeps these in separate files, so a run stopped between those writes leaves a device that can't name its account; a client keeps them in one record. Scenario: [sync-lifecycle-lost-or-stolen.sh](scenarios/sync-lifecycle-lost-or-stolen.sh) (A makes the account and adds B, then C; a mistyped recovery code is refused before anything is written; A runs Lost or Stolen with the recovery code keeping B, B follows, both name the same move and take up the same new account keys and their re-signed enrolments, and C is sealed nothing; both restart on the new identity at epoch 1 and an edit on A reaches B's file; then B runs it again without the code keeping A, under the keys and enrolment it took up, A follows and takes the newer keys up, and both restart at epoch 2). The engine side (a replacement with and without the recovery key followed to the new identity; one cut short finished on the same new document only when asked again for the very same replacement, while a removal, other new keys, other survivors or the other authority are refused; one asked under another device's enrolment, or under account keys the device has already moved on from, refused before anything is made) is `keys-sync`'s `tests/succession.rs`. A move cut short is held in memory only: after a restart it is planned afresh (`KNOWN-SECURITY-LIMITATIONS.md` §5).
- **Done (2026-12-04, Lost or Stolen re-keys a vault):** `sync-serve --lost-or-stolen … --rekey` re-keys the vault the account indexes, by its id kept here, under a newly minted keyfile, for this device and those kept (`--rekey` now goes with either move). [sync-lifecycle-lost-or-stolen-rekey.sh](scenarios/sync-lifecycle-lost-or-stolen-rekey.sh) runs the removal re-key scenario's steps with Lost or Stolen as the move: the kept device takes the re-key up under the new identity before or after it takes up the new account keys, both end on the same new keyfile and document, their files open with the new keyfile only, and the removed device gets nothing new. The engine side: `keys-sync`'s `lost_or_stolen_rekeys_a_vault_the_runner_and_a_survivor_take_up`, and `lost_or_stolen_is_run_from_a_survivor_that_holds_a_vault_the_runner_doesnt` (from a device that doesn't sync a vault a survivor holds, re-keying it is refused `NotHeldByRemover`, writing it off `AnotherDeviceMayHold`, and leaving it out `VaultsNotRekeyed`; the survivor that holds it runs it instead).
- **Done (2026-12-04, a vault the account doesn't index publishes nothing):** a move can write a vault off while a remaining device still syncs it (the old identity key can force that by tombstoning the survivors or signing the vault an epoch of `u64::MAX`), and that device used to go on publishing to the old document, where the removed device reads. Now, where the client's list names a vault by an id in the account, the latest read, complete, doesn't index that id at all, and it isn't the id this device handed out to index the vault under, the vault publishes nothing (`PublishStatus::NotIndexed`, `SyncPublishStatus::NotIndexed` on the FFI) and shares no ticket (`NotInFleet`); it still merges what reaches it. The status is derived from each read, the list and the id handed out (below), never stored itself, so a read that indexes the id again lifts it; a read that missed anything still holds the vault as awaiting a read. Nor can the vault be indexed again under that id (it would sign a first epoch on the old document): `index_vault` writes a first epoch only under an id the account indexes, or one this device handed out (`ToName`) for the vault on its document, which the core's state file keeps until a read shows it indexed, the vault's document changes or the account is forgotten; any other id is refused `NotHandedOut` (`SyncIndexRefused::NotHandedOut`), even on a document the account indexes as another vault, so the refusal never names an id to rename a written-off vault to; and the plan finishes a vault the index holds where it is indexed, whatever other vault the identity key signs onto its document, naming another vault's id only to one named by a handed-out id. Where another device indexed the document first, taking part gives a vault named by its handed-out id the index's id to name. A vault named by the id handed out publishes as it did unnamed until it's indexed (waiting, as any named vault does, while the account is unread or moving), so being refused the index doesn't itself stop it. The client tells the user, and once they confirm, re-adds the vault as a new one and stops syncing this one; it never clears the vault's id to keep it syncing (a vault named by no id is outside the account's checks). `sync-serve --exhaust-vault-epoch` signs the indexed vault the epoch `u64::MAX` on a document nobody syncs, with the account identity key alone; `sync-serve --remove-device <dir> --write-off` writes the vault off rather than re-keying it; an index refusal now prints `serve: indexing refused (…)` and the run goes on, as a client keeps the vault as it is. Scenarios: [sync-lifecycle-written-off.sh](scenarios/sync-lifecycle-written-off.sh) (A, B and C sync one indexed vault; C signs it the highest epoch and A and B see it moved on; with C offline A removes C writing it off, and A and B name the move and report the vault not indexed, still on the old document; A asking to index it again is refused `NotHandedOut` and it stays not indexed; across fresh processes B saves an edit and meets C there, publishes nothing, and C's file never gets B's edit; red without the status: A and B report `publish=Current` after naming the move). Tests: `keys-sync`'s `a_written_off_vault_publishes_nothing_more_to_its_document`, `a_vault_named_by_an_id_the_account_doesnt_index_publishes_nothing`, `an_id_handed_out_is_kept_until_the_vault_is_indexed_under_it` and `indexing_is_refused_where_it_would_mislead`; the state file's round-trip and canonical-form tests cover the id kept.
- **Done (2026-12-22, a vault without a keyfile isn't synced):** the core used to require a keyfile only to index a vault, so one that opens with its password alone could still be given a document and published. Now each publish first asks the key provider for the vault's keyfile key: with none, nothing is published (`PublishStatus::KeyfileRequired`, `SyncPublishStatus::KeyfileRequired` on the FFI), and while the provider can't say, the publish stays owed. Create, join and share refuse a vault known to have none (`KeyfileRequired`), and share gives no ticket while the provider can't say. Merging goes on, and nothing new is stored. The answer is the client's word: the core can't tell from the file's bytes. Every sync scenario's vault now takes a keyfile. Scenario: [sync-lifecycle-keyfile-required.sh](scenarios/sync-lifecycle-keyfile-required.sh) (a password-only vault is refused a document; a synced vault that loses its keyfile publishes nothing, across fresh processes, and its edit reaches B once the keyfile is back). Tests: `keys-sync`'s `a_vault_without_a_keyfile_gets_no_document_and_no_ticket`, `a_vault_that_lost_its_keyfile_publishes_nothing_until_it_has_one` and `a_publish_waits_until_the_keyfile_can_be_told`.
- **Done (2026-12-04, a re-key past an epoch nobody took up):** the account identity key alone can sign a vault an epoch with no holder's proof, moving it onto a document nobody syncs; every member then sees the vault moved on and publishes nothing, and a later re-key used to be refused (the device running it didn't sync the vault on the document the account now indexes it at), while writing the vault off would leave the members syncing a document a removed device can read. A move now proves each re-key with the write secret (since the post-quantum sealing, an HMAC under the keyfile key) of the document this device syncs the vault on: the indexed one, or one below the vault's epoch (removing a device, one its holding names below that epoch; under Lost or Stolen, on its word, since the old identity key can tombstone its holding out of the read), where no remaining device may hold the vault at that epoch (removing a device, by every record; under Lost or Stolen, by what the remaining devices signed), at an epoch above everything the read shows (`keys-account`'s `check_proven_from`). The sync service picks the document from its own sync state, never from the read alone: the indexed one where it syncs the vault there, else the one its holding names where it syncs it there, else the only one it syncs it on. A remaining device that may hold the vault at that epoch would be stranded by a move from below, so the move is refused (`NotHeldByRemover`) until this device takes that epoch up; removing a device, a source document its holding doesn't name proves nothing (`MoveUnproven`). Only the current epoch is checked, so a remaining device on an epoch between the source and the current one is stranded (it pairs the vault again). Under Lost or Stolen a vault a survivor says it holds at any epoch can't be written off, and the same now holds for Remove Device (a remaining device's holding at any epoch blocks a write-off), though the old identity key can still force a write-off by tombstoning the survivors or signing the vault an epoch of `u64::MAX` (`VaultEpochExhausted`); a survivor still syncing a vault written off that way now publishes nothing to it (`NotIndexed`, below). Only remaining devices' own records count as stranding under Lost or Stolen, so a tombstoned survivor at the vault's epoch is stranded by a move from below and pairs the vault again. `sync-serve --move-vault-unproven` signs the indexed vault its next epoch on a fixed document id nobody syncs, with the account identity key alone; [sync-lifecycle-rekey-again.sh](scenarios/sync-lifecycle-rekey-again.sh) runs the removal re-key scenario with that first (`UNPROVEN=1`): A and B see the vault moved on, A removes C re-keying it again from the old document, and both take up epoch 3 across fresh processes. The driver now also asks for a re-key again after naming a move, as a client asks again when the fleet changes: a read of the old document may have refused one the new document indexes. The formal model's `RekeyWorld` gives the attacker documents of its own to move the vault to and prove moves from; a member on the old document still takes up only its holder's move. Readers still count an unproven epoch as the vault's current one (only take-up checks the proof), so the identity key alone can stop members publishing until a removal re-keys the vault: readers counting only proven epochs is a possible follow-up. Tests: `keys-account`'s `a_removal_rekeys_from_below_an_epoch_no_remaining_device_may_hold`, `lost_or_stolen_rekeys_from_below_an_epoch_only_the_old_key_signed` and `a_removal_doesnt_write_off_a_vault_held_below_its_epoch`; `keys-sync`'s `a_removal_rekeys_a_vault_the_old_key_moved_where_nobody_syncs_it`, `lost_or_stolen_rekeys_a_vault_the_old_key_moved_where_nobody_syncs_it`, `a_removal_proves_from_the_document_the_remover_holds_a_vault_on`, `lost_or_stolen_by_a_tombstoned_device_proves_from_the_document_it_syncs` and `a_removal_refuses_a_vault_synced_on_two_documents_it_cant_choose_between`.
- **Done (2026-12-04, switching a vault on or off from another device):** a switch intent in the fleet document says whether a device should sync a vault (`keys-account`'s `SwitchIntent`, any current device may write it, the latest wins), and every switch writes one: `switch_on` (beside the seal, or alone where one stands), `write_switch` (on or off, for any current device), and `release_and_remove` (this device's switch-off of itself, before its release). An intent never seals: on, it brings back a seal already standing, so a device that let a vault go is switched on again from any device (`SwitchRefused::MemberReleased` is gone); off, the device lists it (`switched_off`) and lets it go with `release_switched_off`, given its present copy's head (`copy_head` over the file's bytes), once another member not switched off itself (the intent's writer among them, so a lone custodian can switch off the one other holder) says it holds that copy, and only such a member may hear the release; taking part switches a device on again over its own switch-off (after a failed release), and a removal drops every intent a removed device wrote; the client keeps the copy out of sync but recoverable as a file until the user discards it (a desktop's Trash, or a mobile client's in-app list of vaults removed from sync; its keyfile handled as for any removed vault), and writes a device's switch-on of itself when the user adds a vault back there, as taking part leaves a switch-off another device wrote standing. The writer refuses a switch-off for itself (`ThisDevice`: it lets the vault go with `release_and_remove`) and one that would leave no member holding the vault (`WouldLeaveNoHolder`), counting switch-offs already written; `write_switch` waits out a move (`MoveInFlight`), and refuses switching this device on while it lets the vault go (`ReleaseInFlight`). `sync-serve --switch-off <device dir>` writes the intent with `write_switch` (`serve: switch-off written`, or `serve: switch-off refused (…)`), and every run that has taken its part acts on a switch-off for it as a client does: each new refusal prints `serve: switch-off waits (…)`, and once it's let go the copy moves to `<vault>.switched-off` (`serve: switched off here (…)`, `serve: copy kept aside`) and the run ends. `--switched-on --add-back` first writes the device's own switch-on over a switch-off standing for it (`serve: added back`), as a client does when the user adds a vault back. Scenarios: [sync-lifecycle-switch-intent.sh](scenarios/sync-lifecycle-switch-intent.sh) (A switches B off, and B, holding a newer copy, waits; B switching A off is refused `WouldLeaveNoHolder`; once A unlocks and vouches, B acts on A's word alone, A being the one other holder, and lets the vault go, its copy kept aside; B adds the vault back from the copy kept aside, with its own switch-on over A's switch-off, and keeps it though A vouches for its copy; fresh, A reads B switched on and both holding) and [sync-lifecycle-switch-on.sh](scenarios/sync-lifecycle-switch-on.sh) (B lets the vault go, its copy kept aside; A switches it on again with nothing sealed afresh; B takes it up with a first copy and both entries). Tests: `keys-account`'s `the_latest_switch_intent_decides_whether_a_vault_is_switched_on`, `a_switch_intent_is_refused_where_it_would_mislead_or_strand_the_vault`, `a_switch_off_counts_its_writer_but_not_a_device_switched_off_itself` and `a_switch_off_leaves_a_holder_only_counting_devices_not_switched_off` and `taking_part_switches_a_device_on_over_its_own_switch_off_only`, with the read and carry tests for the record; `keys-sync`'s `switching_on_and_taking_up_are_refused_where_they_would_mislead` for the new refusals.
- **Done (2026-12-03, a move's read gate):** the sync service runs or finishes a move only from a read that fetched and listed in full every entry of the devices it waits for, chosen from inputs neither a missed entry nor the old account identity key can change. Lost or Stolen waits for the survivors the user chose and this device, nothing else, so whoever has the lost device can't hold it off with an unserved entry under an author of its own, a flood past a listing's cap, or a device it enrols; a survivor the read holds no enrolment for is refused `SurvivorNotEnrolled`. When that read missed anything, the planner treats every indexed vault as one the removed devices may hold (`ReadCompleteness::MissedEntries`, `FleetReadCompleteness` on the by-hand FFI path): each is re-keyed by this device or written off by name, and one another survivor may hold can't be written off (`AnotherDeviceMayHold`), so it waits until this device holds it. Remove Device waits for every entry but the one removed device's own, since those sit in slots it could already have overwritten; any other writer, an unbound one or a flood included, still holds it off (Lost or Stolen is the answer). A follower of a recovery-signed replacement waits for nothing, since only another recovery-signed replacement outranks it; a follower of any other successor waits for every entry, or the old identity key could tombstone (or clash out) the honest device that ran Lost or Stolen and draw the follower past its unfetched replacement to a successor of its own. Each read notes which writers' entries it couldn't fetch (`fleet::Missed`) and which listings were past their cap (`fleet::Overflowed`), held with the read and never stored; an unattributable failure (a listing that failed) counts as missing anything. So a lone survivor can remove a device that was the only one serving what it last wrote. `sync-serve --never-fetch-from <dir>` (loopback test hooks only) makes the node fail every fetch of what that device wrote, standing in for it being gone. Scenario: [sync-lifecycle-lone-survivor.sh](scenarios/sync-lifecycle-lone-survivor.sh) (A and B in one account; B signs the vault into the index; A, never fetching from B, reads the fleet `Incomplete`; with B gone, A removes it, names the move and reads the new document at epoch 1 alone, where the vault, whose epoch only B's unfetched write held, isn't indexed). Red without the gate: the removal is refused `FleetUnread`. The engine side is `keys-sync`'s `tests/succession.rs`: a lone survivor removing a device whose write it never fetched; Lost or Stolen running past the unfetched writes of the one device and of every device it removes, past an unbound writer's unserved entry and flood, and past a device the old identity key enrolled; Lost or Stolen from a read missing entries refused `VaultsNotRekeyed` until the indexed vault is written off; Lost or Stolen keeping a survivor whose enrolment it never read refused; Lost or Stolen waiting on a chosen survivor's unfetched write until it's served; Lost or Stolen keeping a survivor the old identity key tombstoned running past a flood; a removal running past the removed device's flood of its own, and held off by a remaining device's flood, an unbound writer's unserved entry and a device whose enrolment it never read; a follower waiting on a removed device's unfetched write after a plain removal, following a recovery-signed replacement past it and past a device enrolled after it, and not drawn past an unfetched replacement by an old-key successor. `keys-account`'s `lost_or_stolen_tests.rs` covers the planner flag.
- **Done (2026-12-03, a reader keeps the first enrolment it accepted):** `read_fleet` (and the FFI's) takes the entries kept from the last read apart from those fetched now, and an enrolment it kept pins its ids: a later enrolment clashing with it is refused and the kept one still counts (of several kept, a current device's beats a removed device's, which is kept to keep its ids spent; superseded 2026-12-23, below: a removed device's enrolment no longer takes part in clashes), where before both dropped out and, once the honest copies were overwritten, the other one alone was read. Since self-signed enrolments, the old account identity key can't name a current device's id with other keys at all, but it can still enrol a device of its own on a current device's endpoint or author id, which clashes; the pin keeps the current device in the read of any device that read its enrolment first, and a device that kept nothing reads the clash as before (a denial: the current device drops out or the squatter reads in its place, with no keys sealed to the squatter under the current device's id). keyhole's own fleet reads (`account_net`, `account_pair`) pass what they kept apart too. Tests: `keys-account`'s `a_reader_keeps_the_enrolment_it_read_first_over_a_squatter`, `a_removal_keeps_a_remaining_devices_enrolment_over_a_squatter`, `a_tombstoned_throwaway_on_a_current_devices_ids_doesnt_unpin_it` and `lost_or_stolen_seals_to_the_survivors_enrolment_read_first_not_a_squatter`; `keys-sync`'s `lost_or_stolen_keeps_a_survivor_the_old_identity_key_squatted_the_endpoint_of`; each red without the pin.
- **Done (2026-12-23, a removed device's enrolment takes no part in clashes):** before, of enrolments sharing an id, a removed device's was kept to keep its ids spent, and once a reader pinned it, it beat a current device's that the reader hadn't pinned first; with devices named by key id, a beaten device's key no longer checked what it had wrapped, so a reader that learnt of a tombstoned throwaway on a current device's ids first dropped that device's vault epochs and Lost or Stolen there failed. Now only current devices' enrolments clash, and a read settles its clashes in one read (reading back what it kept gives the same view). A removal carries every enrolment to the new document, a removed one on a current device's ids included. What looks a device up by endpoint or author goes through the roster, which holds current devices only, and attribution checks the signer's device id, so a device enrolled on a removed one's ids is never given what the removed one wrote. Tests: `keys-account`'s `a_removed_devices_enrolment_doesnt_knock_out_a_current_one`, `lost_or_stolen_completes_past_a_tombstoned_throwaway_on_a_survivors_ids` (a fresh reader and one that pinned the survivor first) and `one_beaten_elsewhere_settles_its_other_clash_in_the_same_read`, `a_device_on_a_removed_devices_ids_isnt_given_what_it_wrote` and `a_removal_carries_a_removed_enrolment_on_a_current_devices_ids_harmlessly`.
- **Done (2026-12-03, forgeable vault records don't hold Lost or Stolen):** under Lost or Stolen, `check_vaults` counts only what the remaining devices signed themselves as a sign one of them holds a vault (a seal a remaining device made, its own holding), and only what they wrote as naming a vault the index doesn't have. The old identity key's carried members, the removed devices' seals and seals above the vault's epoch are left out, so whoever has the lost device can't make up a vault that names this device a holder and so can't be written off, or names to write off one by one. Remove Device counts every record as before. Tests: `keys-account`'s `lost_or_stolen_writes_off_a_vault_only_forgeable_records_say_remains_held` and `lost_or_stolen_lets_a_vault_only_removed_devices_name_drop_out_of_the_index`.
- **Done (2026-11-30, Remove Device):** the one removal procedure over real document sync, one keyhole process per device. `account-removal-setup <room> --shared-keyfile K` makes, by fiat in one process, an account of four devices (Alice, Bob, Carol and Dave, each a directory of its own) with a fleet document and three vaults: `shared` (all four members, its keyfile any keyfile), `mine` (Alice and Bob) and `bobs` (Bob alone). `account-remove <dir> --device D --rendezvous R [--await N]… [--leak]` removes D: it re-keys every vault D may hold (a new document and keyfile, sealed to the vault's remaining members and carried members), creates a new fleet document under a new fleet key, writes the account's records, the account's carried members of each vault it doesn't re-key, and its own word into it, then into the old document each remaining device's key and ticket for the new document (its own included), the account's successor record (which names the document it leaves) and, last, D's tombstone, so a removal stopped part way is written again with the same new document; it serves both until each awaited device says it is done. `account-follow <dir> --rendezvous R --serving S [--locked]` reads the old document until it names a successor it can open, joins the new document, says its own word there again, seals itself the vaults it holds that weren't re-keyed (so it stays a member) and opens the re-keyed vaults' tickets and keyfile keys; locked, it follows with its relay key alone and leaves the vault-key steps to `account-removal-unlock <dir>`. `account-removed-watch <dir> --rendezvous R --serving S [--leaked]` is the removed device: it reads that it was removed, says so and stops, and its one write after is refused; `--leaked` hands it the new document's key and ticket anyway (as a removed device holding a copy of a remaining device's store would have them), and it opens nothing there, writes there and copies the old document's entries into the new one verbatim. `account-removal-read <dir> [--forget-kept]` reopens a device from its directory in a fresh process and prints its accepted fleet epoch, its view, and whether each vault it holds is current. The engine side: `keys-pairing`'s successor label (the account signs the new fleet epoch and an HMAC, under the new key, of the new document's id; the id alone is enough to read an iroh document, so the record names it without showing it) and the successor secrets (HPKE in auth mode from the sealer's vault key to the member's relay key, bound to the old document, the epoch, the check, the sealer and the member); `keys-account`'s `fleet::successor` and `fleet::removal` (the plan: what goes into which document; refuses to remove itself, a device that isn't current, or a device of a vault it doesn't hold, naming the vaults); `read_fleet` reports the document's epoch and its successor, a removal runs only on a read at the epoch the device accepted; and a follower takes a successor only in the document it leaves, above the epoch it accepted, from a current sealer, naming the key and the ticket's document; `keys-ffi`'s `removal.rs` (`FleetSuccession`, `FleetRemovalPlan`). Carried members (`fleet::carried`, a fleet kind of the account's): for each vault a removal doesn't re-key, the devices that may hold it, so a device that followed locked, and isn't yet a member in the new document, still has the vault re-keyed when it is removed later; a record counts for the vault, epoch and document it names (or a higher epoch), is moot below the vault's epoch, and the next removal writes its own rather than copying them. Scenario: [account-remove-device.sh](scenarios/account-remove-device.sh), honest (Dave, who holds `shared` alone, removes Carol and carries `mine`'s members over), then locked-and-leaked, then Bob locked and removed by Alice before he unlocks (she re-keys `mine` as well as `shared` on the carried members alone), each device's view asserted after a close and reopen with and without what its last read kept, and the shared KDBX re-encrypted under the new keyfile: with the mirror wiped the removed device's keyfile no longer opens it and the key Bob opened does. libFuzzer targets cover the successor and its secrets (a successor names the next document only with the genuine check; secrets open only from the genuine sealer in the genuine old document, as the genuine bytes) and carried members (read only as the genuine bytes, counting only for their vault and document), and the fleet target's genuine fixture now carries a successor, its secrets and carried members. ProVerif's new `removal` suite (`formal/`) proves a removed device learns nothing later. Writing off: `account-remove --write-off V` writes off a vault only the removed device held (it leaves the account), and `account-follow --written-off V` expects it gone; the scenario writes off `bobs` (Bob's alone) when removing Bob, and is refused writing it off while removing Dave, as Bob, locked, may still hold it. Driven by the plan's unit tests only, not here: a removal stopped before its tombstone and planned again, a read naming a vault without its epoch record (refused, or that vault written off by id), and a survivor that let a vault go not holding its write-off up. Two removals at once: `account-remove --race-with D` has two removers plan behind a barrier and then each read the old document until told what the other removed (see Findings). What it doesn't reach: converging two removals made at once, the client's choice of which members a re-keyed vault is sealed to (the scenario seals to every remaining member), and the sync lifecycle following on its own (the verbs play the client's contract).
- **Done (2026-12-01, Lost or Stolen):** Remove Device plus replacing the account's identity and encryption keys under the recovery code, for a device that may be in someone else's hands with the account identity key on it. `account-removal-setup` now also leaves the account's recovery code in the room (the user's, on no device), and `--thief D --thief-tombstones N…` has D, once the setup is done, tombstone those devices with the old identity key, every device reading that. `account-lost-or-stolen <dir> [--recovery-code F] --keep N… --rendezvous R [--await N]…` (without the code, the old identity key signs the replacement, which outranks a plain successor but reinstates nobody, and the recovery code's outranks it) keeps the devices named (and itself) and removes every other: it re-keys every vault a removed device may hold and every vault it holds itself, writes the new fleet document (the new identity's successor, every enrolment re-signed, the account's records signed again, tombstones of every device not kept, the re-keyed vaults, the new account keys sealed to each kept device's vault key) and its own word there, then into the old document each kept device's key and ticket, the replacement the recovery key signed, and the old identity key's tombstones, last, and only then stores the new account keys (a client keeps them before writing anything; keyhole keeps one account file and doesn't resume a run stopped part way); it then serves both documents as `account-remove` does. `account-follow` follows a replacement to the new document read as the new identity's (`follows new account keys`) and takes the new account keys up (`took up the account keys`), or, locked, leaves that to `account-removal-unlock`; a device the old identity key tombstoned that the replacement names follows anyway and says its word afresh. The engine side: `keys-pairing`'s recovery statement (`AccountReplaced`) and `AccountKeys::replaced`; `keys-account`'s `fleet::replacement` (the replacement, carrying the remover's whole enrolment so an enrolment the old identity key signs to clash with it can't knock the remover out of the read, and the sealed account keys) and `fleet::lost_or_stolen` (the plan); `read_fleet` takes the account's recovery public key beside its identity, and a recovery-signed replacement outranks any successor the old identity key signed; `keys-ffi`'s `FleetSuccession::plan_lost_or_stolen`, `vaults_to_rekey_when_lost` and `take_up_account_keys`, and `FleetReadResult::replacement`. Scenario: [account-lost-or-stolen.sh](scenarios/account-lost-or-stolen.sh), honest (Alice keeps Bob, unlocked, and Dave, locked, who takes the keys up on unlock; Carol is removed and can't follow; every kept device ends holding Alice's new account keys, across a close and reopen with and without what it kept), then thief first (Carol tombstones Alice and Bob with the old identity key; without the code Alice is refused, as a removed device; with it she keeps Bob, and both are current again in the new document), then without the code (Alice keeps Bob and Dave under the old identity key's replacement, which they follow and take up the keys from). ProVerif's removal suite gains Lost or Stolen's world: the attacker holds the old identity key from the start, and remaining devices still follow only the replacement's document, key and identity, and take up only its account keys; under the old-key authority (no recovery code) they don't: the thief races it (`formal/`'s `oldkey` binding). Driven by the plan's unit tests only, not here: a replacement stopped part way and planned again, a second replacement refused, a survivor whose enrolment clashes, the old identity key raising the document's epoch, clashing with the remover, or putting a vault at the highest epoch, a replacement copying parts of another, a removal told a replacement raced it, an old-key replacement a thief races and the recovery code outranking it, a device tombstoned after an old-key replacement left behind, and the refusals. What it doesn't reach: a device that already followed a successor the old identity key signed (it pairs again; `KNOWN-SECURITY-LIMITATIONS.md` §5), re-verifying People after their pins are signed again under the new identity, and the client's choice of which devices remain (the scenario plays it).
- **Done (2026-12-03, self-signed enrolments):** an enrolment counts only with the device's own signature over its keys, endpoint and author (its enrolment request, `keys-account`'s `EnrolmentRequest`, under a device label of its own), beside the account's, which covers the device's signature too: format version 2, 289 bytes. So the account identity key alone, a lost device's copy of it included, can enrol devices of its own but can't name an existing device's id with other keys: such an enrolment is refused (`NotSignedByDevice`) and doesn't clash with the real one. The request leaves the account out, so Lost or Stolen's new identity signs the same request again and kept devices need nothing new. Pairing payload version 2: the device-keys frame carries the request's signature over the endpoint the session ran with, so the trusted device refuses keys swapped in the frame, a request over another endpoint or another device's signature. The seam: `enrol_device` and `send_device_keys` take the private key set (`PairingDeviceKeys`, now also read back from its two stored forms), since the device signs. keyhole drives the new path everywhere it enrols or pairs (no verb changed shape: `account-enrol` reads the device's two stored forms); [account-enrolment.sh](scenarios/account-enrolment.sh) pins the new format, every field under the account's signature, and the refusal of a version-1 enrolment, which is why the change needs every device enrolled before it to forget the account and pair again. The forgery itself can't be made through the seam (nothing there signs an enrolment over a request its device didn't make), so the refusals are proven one rung down: `keys-account` unit tests (every substitution of a device's keys or ids, a request signed by another key, the same request signed by a successor identity) and a fleet read keeping the real enrolment past a forged one. ProVerif's removal suite seals to keys read from an enrolment of the chosen id, with a `noself` weakening that shows the attack.
- **Done (2026-12-06, the disaster-recovery backup format):** an account's backup key is a key pair derived from its recovery code (X25519 at first, X-Wing since backup suite 2, below); devices hold only the public half, as a record the recovery key signed (suite, generation, the key and the identity key of the moment) plus the account-key replacements since, kept beside the account's keys and carried in the pairing bundle. A backup is one file: a clear header (magic, versions, a salted check of the code, HPKE's encapsulated key, the chunk size), then the payload sealed by HPKE base mode and 1 MiB STREAM chunks, signed by the writer's account identity key and carrying the writer's record, so the code alone opens it and refuses one whose writer the code's chain doesn't reach. A file's generation (the binding's, plus recovery-signed replacements) is raised only by the code; `choose_backup` takes the latest file of the highest generation from one writer, or reports a disagreement between writers. `account-create [--without-backup-key]` makes the key with the account; `backup-setup` sets it up from the typed code (again, over the one held, a generation on); `backup-write [--written-at]` seals throwaway vaults and keyfiles; `backup-restore` opens one with the code alone into a fresh directory, checking every vault before writing any; `backup-choose` says which of several to restore; `backup-forge-writer` seals a file signed by keys the record doesn't vouch for, through keys-account's `adversarial` feature (debug builds only). Scenario: [keysbackup.sh](scenarios/keysbackup.sh) (round trip with a multi-chunk vault in a fresh process, byte for byte and opening to the same digest; another account's code and a mistyped one; a forged writer; a dropped, cut, flipped or replayed chunk; header fields this build doesn't write; an account made before backups setting its key up; a lost device's file dated far ahead losing to one written after the code set the key up again). Tests: `keys-pairing`'s backup known answers, binding and chunk tests; `keys-account`'s `backup::tests` (round trips, damage, unvouched writers, chains through replacements, setting up again, `choose`, record limits) and the bundle's backup key test; fuzz target `account_backup`. Not yet: rewrite triggers, client folders, restore as Lost or Stolen.
- **Done (2026-12-06, the backup's write side):** `write_backup` on keys-ffi is the call a client makes on each trigger. It takes every vault the device holds, each marked local, synced at an epoch, or shared in, with its KDBX, keyfile and password, and seals the user's own: shared-in vaults are dropped, a synced vault must be in the account's vault index at no later epoch and carry its keyfile, a vault given as local must not be indexed, and no vault carries an empty keyfile. The file also carries an account section (the fleet document, its epoch, the fleet key, a write ticket for that document, and a typed People slot that's empty for now), which `write_backup` builds from the device's fleet read and refuses if the ticket names another document or the read is stale or has moved on. `carry_backup_key` on a Lost or Stolen plan (the remover) and on a fleet succession (a device following) carries the record past the replacement, so backups go on after one: a replacement that outranks one the record already carried (an old-key twin, or the code's) takes its place, an old-key one never drops a recovery-signed link, and the generation never falls. `backup-write` takes `--vault`, `--synced` and `--shared-in` as `name=kdbx:keyfile:password-file`, and `backup-restore` writes each vault's KDBX, keyfile and password and the account section's fleet key and document. Scenarios: [keysbackup.sh](scenarios/keysbackup.sh) (exactly the own vaults restored, byte for byte, opening with the restored passwords, the account section matching the device's, an unindexed synced vault refused) and [account-lost-or-stolen.sh](scenarios/account-lost-or-stolen.sh) (every device that follows, and the remover, writes in a fresh process after the replacement, at the code's generation or, without the code, the same one). Not yet: restore as "Start again", rewrite triggers, client folders.
- **Done (2026-12-06, the public network):** `sync-serve --public-network` binds a client's node (the exported `SyncService::new`, the transport's default relays and address lookup) instead of the loopback test node, so one scenario's devices can be keyhole processes on different machines. Pairing then dials the other device's link, which the advertising side leaves in the rendezvous beside its advertisement (`link`, what its QR code and Copy Link carry), rather than resolving the advertisement to loopback; whatever carries the rendezvous's files between the machines plays the person reading the code. A flag naming another device (`--switch-on`, `--switch-off`, `--remove-device`, `--keep`) takes a file holding that device's id, as the new `keyhole device-id <dir>` prints it, as well as its directory, so no device's keys need to leave its machine. `--never-fetch-from` stays loopback-only (it is a binder test hook). Pinned by [sync-public-network.sh](scenarios/sync-public-network.sh) (the command line and `device-id` always; with `KEYHOLE_PUBLIC_NETWORK=1`, Add Device and a synced entry over the real relays, left out of CI) and by [sync-lifecycle-switch-intent.sh](scenarios/sync-lifecycle-switch-intent.sh), which now names the switched-off device by an id file.
- **Done (2026-12-08, pairing protocol version 2):** the exchange folds an X-Wing key exchange into CPace (the typing side's encapsulation key in the Hello, the displaying side's ciphertext in the Share, both as CPace's associated data, the shared secret hashed into every derived key). `pair-sim --tamper` gains `hello-key` (a bit of the encapsulation key's ML-KEM seed ρ, still a usable key) and `share-ciphertext`, each of which fails the run at the displaying side's check of the typer's tag and burns the code (`pairing-transcript-binding.sh`), and `hello-key-invalid` (an ML-KEM coefficient above the modulus) and `hello-key-small-order` (an X25519 half of all zeros), each refused as an unusable Hello before any run, with the code kept (`pairing-adversarial.sh`). `--attack unusable-hello` now sends a well-formed version-1 Hello, which no sheet runs. The exchange's lengths are now Hello 1,235 bytes and Share 1,169.
- **Done (2026-12-09, backup suite 2):** the backup key is an X-Wing key (X25519 plus ML-KEM-768), its 32-byte seed derived from the recovery code, so a backup harvested today stays sealed against a later quantum computer. Suite 1 (X25519 alone) is deleted and refused, file and record alike, with no migration: a file of format 1 or suite 1 is `unknown-suite`, and an account set up before has to set its backup key up again. The payload key now comes from HPKE's export interface, through the `keys_pairing::hybrid` seam (`seal_export`/`open_export`), so the backup no longer calls the HPKE crate directly. The writer's record travels under a 4-byte length in the payload and the pairing bundle (bundle version 5), sized for the larger signatures still to come; at today's sizes the longest chain allowed (14 replacements) just fits 2 bytes. `backup-pad-chain --links N` seals a file whose writer's record carries N account-key replacements, each removing a device and keeping the most survivors, through keys-account's `adversarial` feature (debug builds only). Scenario: [keysbackup.sh](scenarios/keysbackup.sh) gains a suite-1 file (by its format or its suite field) refused, and a maximal writer chain that writes and restores while one link more is refused. Tests: `keys-pairing`'s X-Wing backup known answers (seed computed independently) and export key-schedule check; `keys-account`'s maximal-chain round trip and the bundle carrying a maximal record. Model: `formal/backup/` (ProVerif) proves the backup's secrecy and authenticity, and its secrecy against an attacker who breaks the classical primitives after the backup was made; the writer chain, ranking and device binding check under a full classical break wait for post-quantum signatures.
- **Done (2026-12-19, the recovery key is SLH-DSA):** the recovery key is SLH-DSA-SHA2-128s, derived from the same 16-byte recovery secret and code (HKDF-SHA256 to FIPS 205's three seeds, then its internal key generation), so the backup-key binding and the code's account replacements rest on a hash-based signature the classical break doesn't reach. Signing is hedged, so a backup record's chain recognises a replacement it already holds by its signed content, not its bytes. A chain may not pass the same identity key twice, which would let the code's one link be counted twice. Stored key forms, backup payload and record, pairing bundle, pairing protocol (3) and People record fields all move on a version; the older forms are refused, not read. `account-recovery --print-key` prints the key a typed code derives, for a known-answer check, and `backup-write` refuses a stored backup key that doesn't read (`refused: backup backup-key-damaged`) instead of failing. `backup-replay-chain` seals a file whose record walks the code's one link twice, through keys-account's `adversarial` feature. Scenarios: [account-recovery-code.sh](scenarios/account-recovery-code.sh) pins the code-to-key vector and refutes the old Ed25519 key; [keysbackup.sh](scenarios/keysbackup.sh) refuses a binding with a damaged SLH-DSA signature, one of Ed25519's length, and a replayed chain; [pairing-adversarial.sh](scenarios/pairing-adversarial.sh) refuses a well-formed version-2 Hello. Model: `formal/backup/` gives the recovery key its own hash-based signature and asks that no file reaches a generation the code didn't raise, which holds under a full classical break (and falls with an Ed25519 recovery key, or without the no-repeat rule). One limit, modelled and tracked: once the backup key is set up again, a holder of the identity keys of several eras (at least two Lost or Stolen runs apart), or a forger of them under the classical break, can chain the new binding back to an earlier identity key and count a code link it already counted; it closes with the composite identity signatures, which also sign into each of the code's links the generation it raises.
- **Done (2026-12-20, the code's links sign their generation):** each account replacement the recovery key signs carries the backup generation it raises the account to, under that signature, and a backup record's chain counts it only above the generation before it, then stands at the link's. Lost or Stolen with the code signs one past the generation of the backup key the device holds (one past a first set-up's for a device with none); a run planned again signs what its first plan did, and a backup key that doesn't vouch for the account's keys is refused (`removal-backup-key-not-vouched`). A device whose backup key is behind catches up as it follows; one whose backup key was set up again apart, so is at or past the link's generation, says `backup-key out-of-step` until the code sets it up again ([account-lost-or-stolen.sh](scenarios/account-lost-or-stolen.sh), both ways). `backup-replay-chain --after-set-up-again` writes a file whose record is set up again over a code link and an identity-signed one, then chains back to the first identity key and walks the code's link again, repeating no identity key: it restored at generation 3 before, and [keysbackup.sh](scenarios/keysbackup.sh) now sees it refused (`writer-not-vouched`). Record 4, backup payload 4, pairing bundle 7.
- **Done (2026-12-18, a copy's own history cap deletes nothing elsewhere):** only a merge with another copy's vault, at the merged cap, writes `quota_trim` tombstones. A copy's own cap never does: the edit and restore trims (`mutations::prune_history`, `restore_entry_from_history`) and the trim in a merge with its own vault file are local. `ingest_peer` reads a history tombstone list that doesn't parse as empty. New `restore-history` verb. Scenarios: [history-low-cap-edit-keeps-peer-history.sh](scenarios/history-low-cap-edit-keeps-peer-history.sh), [history-low-cap-restore-keeps-peer-history.sh](scenarios/history-low-cap-restore-keeps-peer-history.sh), [history-low-cap-own-file-keeps-peer-history.sh](scenarios/history-low-cap-own-file-keeps-peer-history.sh). See Findings.
- **Done (2026-12-19, a restore never weakens protection):** `restore_entry_from_history` protects a restored custom field when the snapshot protects it or the live entry protects it at restore time (the union); values and the field set restore as before. `save-entry` gained `--set-plain NAME=VALUE`, the editor's unprotect. Scenario: [restore-keeps-protection.sh](scenarios/restore-keeps-protection.sh). See Findings.
- **Done (2026-12-20, a verified session's frames, join after join):** [pairing-session-loop.sh](scenarios/pairing-session-loop.sh) runs Add Device as a client runs it (the device in the account shows the code; a fresh device dials it, types it, speaks first with its keys and takes the bundle back) join after join, each a fresh pair of keyhole processes, and reads from the account side's transport log how long it waited for the new device's keys. A join has gone through once the bundle has crossed and both runs have stopped cleanly; one where the code verified and the keys never came is a stall. Either failing fails it, and prints the failed join's pairing-stream and path lines. Over loopback it runs `KEYHOLE_PAIRING_JOINS` joins (default 2, in CI); with `KEYHOLE_PUBLIC_NETWORK=1` it adds `KEYHOLE_PUBLIC_PAIRING_JOINS` joins (default 10) over the public relays, left out of CI. The pairing transport now writes to the diagnostic log, at `debug`, each Hello and each send, receive and finish on a run's stream (its size, how long it took, how it ended; never its content), and, after one that failed or timed out, every path of the connection with its counts (datagrams each way, lost packets, MTU, lost MTU probes, black holes). So a stall shows on the sending side whether the frame went out and was lost on the path in use, or was never sent. On 2026-12-20, 50 public-network joins between two keyhole processes on one Mac all went through; the device's keys (2,587 bytes) took 0–3 ms. Both sides of Add Device's session now wait the pairing policy's `run_timeout_ms`, as a client does, where they waited keyhole's loopback `WAIT_MS` (10 s): `hand_over` for the new device's keys and the session's finish (a real device makes and stores its keys before it sends them), `receive_bundle` for the bundle and its finish.
- **Done (2026-12-23, a whole-entry save names the state it was read from):** `EntrySave` carries a required `base_revision`, the entry's revision when the caller read the state it is saving (keys-ffi `entry_revision`). `save_entry` refuses a save from any other revision with `EntryChangedSinceRead` and writes nothing, so a save built from a stale read (an editor open while another device's change synced in, or a draft kept across a lock) can't put the old values back as the newest edit. Keeping the caller's version takes a second save from the revision then shown, and the other version stays in the entry's history. The revision is an HMAC over the entry's exact content (not its timestamps or history), keyed with the mirror's fingerprint key, so reads, access-time updates, a sync that brings nothing new and a save that changes nothing leave it where it was; being per-mirror, a mirror rebuilt from the file starts new revisions, and an edit begun before the rebuild is refused. Scenario: [stale-editor-save.sh](scenarios/stale-editor-save.sh) (red before the change: the stale save wrote the old username back over the peer's). `save-entry` gained `--notes`, `--peer-arrives PEER_KDBX` (a peer's change lands between the read and the save) and `--save-anyway`; new verb `entry-revision`.
- **Repo home (2026-06-11):** keyhole lives *inside the keys-core
  workspace* (`keyhole/`), not as its own repo. It evolves in lockstep
  with `keys-ffi` (the #138 export PR existed purely because of the old
  repo boundary), so same-repo means seam + first-consumer change
  atomically and CI gates them together — and the standalone repo's
  cross-repo private checkout (and its `SIBLINGS_TOKEN` PAT) is gone.
- **Possible follow-up (unverified):** `keys-engine::restore_entry` clears
  `is_recycled` but doesn't appear to move the entry out of the bin group
  — worth a look when `restore` is wired.
- **Done (2026-12-21, an old version is named by identity, not position):** `history` returns an `id` for each version, and `delete_history_version`, `restore_history_version`, `reveal_history_field` and `history_attachment_bytes` take it; the calls that took a position are gone. `history --ids` prints them, and `delete-history` / `restore-history` take one. Scenario: [history-version-survives-merge.sh](scenarios/history-version-survives-merge.sh). See Findings.
- **Done (2026-12-22, one vault re-keyed on its own):** `sync-serve --rekey-vault` moves the indexed vault to a new document under a new keyfile through the core's `rekey_vault`, which mints it, for every device the fleet lists but those `--leave-out` names; no device leaves the account. A re-key proves its move from up to eight of the documents the vault last left, so a member that missed some takes the latest up by itself. [sync-lifecycle-rekey-vault.sh](scenarios/sync-lifecycle-rekey-vault.sh): the re-keying device is killed before it takes its own re-key up (run locked) and takes it up at its next launch; a member away for two re-keys, and one killed between changing its copy to the first re-key's keyfile and joining its document (`--unjoined`), each take the second up with the edits they made meanwhile; a member then left out keeps its copy, gets nothing newer and stays in the account. [sync-lifecycle-rekey-vault-twice-at-once.sh](scenarios/sync-lifecycle-rekey-vault-twice-at-once.sh): of two re-keys made apart the account keeps one, and the device that made the other refuses it, publishes nothing and loses none of its copy. **Consumer contract:** after `rekey_vault`, take the re-key up as any member does (don't change the copy to the new keyfile first); a take-up whose join fails is asked again from `rekeyed_keyfile`, since the device may have read of an older re-key whose document the others have left; a refused take-up (`MoveUnproven`) means the user gives that device the vault again.
- **Done (2026-12-22, a vault two accounts write):** the sync core reads a vault's copies from the devices of other accounts that write it, kept apart from the account's own: each account is held to its own list and limited as one (a budget of merges, a turn in each round, one waiting KDF question), its KDF settings always wait for the user, and a head is taken only from the device that signed it. Nothing in a client names another account yet, so `sync-serve --also-reads <device dir>` does it through a hook only test drivers have. `--decline-kdf` and `--ask-kdf-again` answer for the user: after three different settings declined from an account it isn't asked about again, in a later run either, until the user asks to be. Scenario: [sync-lifecycle-two-accounts.sh](scenarios/sync-lifecycle-two-accounts.sh). The bounds against a hostile account's list are `keys-sync`'s own tests.
- **Done (2026-12-23, the document two friends share, kept by the sync service):** `account-friends --case <honest|new-phone|ended|stranger>` makes a friendship between two accounts over a real Person pairing, on the sync services' own nodes, and keeps it. Alice's Mac verifies Bob, pins him, calls `start_friendship` and sends what it returns as the session's `Friendship` frame; Bob pins her, gives the frame to `join_friendship` and answers with the `Profile` frame it returns. Her phone is told nothing: it finds the document from the fleet's link, and every device of both accounts then opens, reads and serves it by itself, locked or not. What an account says there (its device list, its name) is signed by its keys, so a client calls `tend_friendships` at each unlock; `SyncFriendship::owed` says when what the friend has is out of date. Honest: Bob's device relaunches alone and still knows Alice and both her devices from what it kept, and a rename made then reaches hers when they are back. New phone: a lost phone's replacement reads Bob from the link alone and tells him of itself; the Mac then removes the lost one, the friendship goes along with the fleet's move, and Bob hears of one device fewer. Ended: neither of Alice's devices lists Bob, he is told, over a relaunch too, until he ends it himself, and after a move of the fleet document he still can't be befriended as the same Person. Stranger: Mallory, with the document's ticket and not the friendship's key, writes over every record as more writers than one read looks at, and floods the document; both accounts read on, and the reads get to the end of the garbage. New stored state, per friendship in the core's state file: the document it is on, and either the entries last kept of it or when it ended. The core serves an ended friendship's document for 30 days, so the friend's other devices hear of the end, then deletes it. A device stays on the document it first took up, and follows no link that names another or a later epoch (`SyncFriendshipPhase::Elsewhere`), since a device removed from the account could have signed one; removing the Person and verifying them again puts it right. Each Person's removal is written again by a second device, so nobody who holds one device's store can bring them back. What it doesn't reach yet: moving a friendship to a new document when a device is removed (so a removed device, which keeps the key and the account's identity key, can still read it and sign what its account says there; KNOWN-SECURITY-LIMITATIONS.md §5), a picture, and reading a friend's copies of a shared vault. Scenario: [account-friends.sh](scenarios/account-friends.sh); the core's own tests are in `crates/keys-sync/tests/friends.rs`.
- **Done (2026-12-23, a device left out of a move's re-key):** `sync-serve --leave-out` now also applies to `--remove-device` and `--lost-or-stolen` with `--rekey`, and `--write-off-vault <file>` writes off a vault named by its id in the account, which the device running the move need not have. [sync-lifecycle-leave-out.sh](scenarios/sync-lifecycle-leave-out.sh): a remaining device a removal left out follows the account, is refused the re-key (`NotSealedHere`), publishes nothing more to the old document and keeps its copy, its keyfile and its edits; switched on again by its id, it takes the re-key up and both copies hold every edit, those it made while left out included, across fresh processes with the mirrors gone, while the removed device gets nothing written after its removal. [sync-lifecycle-lost-or-stolen-leave-out.sh](scenarios/sync-lifecycle-lost-or-stolen-leave-out.sh) runs the same with Lost or Stolen as the move. [sync-lifecycle-lost-only-copy.sh](scenarios/sync-lifecycle-lost-only-copy.sh): a lost device switched a vault only it has on for the others; a removal can't write that vault off (`AnotherDeviceMayHold`), and Lost or Stolen can, so the device is shut out. **Consumer contract:** a client offers every vault it can't re-key for writing off in Lost or Stolen and lets the core decide, rather than hiding those a removal would refuse; and it asks again for a re-key it was refused once a fleet read shows it was sealed the vault. `fleet: switches` now finds the vault by its id in the account, so a device on an older document still sees them.
- **Done (2026-12-23, entries nobody serves don't hold up a move):** `account-fleet-write-unserved <device dir> --count N` writes entries into the fleet document whose content that device never serves. [sync-lifecycle-lost-or-stolen-unserved.sh](scenarios/sync-lifecycle-lost-or-stolen-unserved.sh): with more of them than a read has slots, by the lost device, whose entries are listed first, Lost or Stolen run at a fresh launch finishes, and the kept device, freshly launched too, follows, both within the usual limits. A read of the fleet takes what its own store holds without asking anyone, has writers take turns, lets a slow fetch go on without holding a slot, and ends once nothing arrives for a few seconds; the rest stays reported as `Incomplete` and is tried again. **Consumer contract:** a move refused with `FleetUnread` is asked again until it runs or is refused for another reason; how long that takes grows with the number of devices that have unserved entries. An entry replaced between a read's listing and its value being taken counts as missed, whether its old value was fetched, by this read or one before, or already held, so the read isn't acted on where every entry is needed. `account-fleet-keep-replacing <device dir> --count N` runs a device that goes on replacing entries as fast as it can write; [sync-lifecycle-lost-or-stolen-replacing.sh](scenarios/sync-lifecycle-lost-or-stolen-replacing.sh) shows that the lost device doing so, beside its unserved entries, holds off neither Lost or Stolen nor the kept device that follows it. **What it leaves:** a value kept from the last read isn't checked this way, and an entry only added since the listing isn't noticed, until the next read; a removal checks for both (below).
- **Done (2026-12-24, a removal acts on the account as it is):** before a removal writes anything, and again just before it writes what the other devices follow, it lists the fleet document again and runs only if that finds exactly what its read was made from. A removal cut short before that and asked for again is held to the same, unless the account already names it. That covers a value kept from an earlier read, an entry only added since, and anything that arrived after the read, which reads being spaced apart can leave unread for seconds. Otherwise it is refused `FleetUnread` and another read is asked for. The removed device's own entries don't count, so it can't put its removal off by writing as itself, and Lost or Stolen never waits for this. [sync-lifecycle-remove-device-overtaken.sh](scenarios/sync-lifecycle-remove-device-overtaken.sh): a device that re-keyed the vault comes back, and one asked to remove a third just then (`--remove-device C --remove-once <file>`) doesn't re-key the vault from where it was. It depends on when reads fall, so without the check it fails only about half the time; the fake-network test (`a_removal_waits_out_a_read_that_newer_records_have_overtaken`) always does. **Consumer contract:** as before, ask again on `FleetUnread`; a removal then refused `NotHeldByRemover` means the vault has moved on, so take the re-key up and ask again. **What it leaves:** records still on their way when the removal runs, which no check on this device can see; a re-key the removed device itself made, since its entries don't count, which can leave another device that took it up refused the removal's; and a vault re-keyed on its own, which plans from the latest read without this check.
- **Done (2026-12-24, saves that fail, for the sync core):** `sync-serve --unsaved-while <file>` saves nothing while that file exists, and a lock then deletes the mirror with what it owes. Scenarios: [sync-lifecycle-merge-killed.sh](scenarios/sync-lifecycle-merge-killed.sh), [sync-lifecycle-unsaved-not-vouched.sh](scenarios/sync-lifecycle-unsaved-not-vouched.sh), [sync-lifecycle-replaced-while-locked.sh](scenarios/sync-lifecycle-replaced-while-locked.sh). See Findings.
- **Done (2026-12-24, one call that merges, saves and closes):** `save-owed` drives `Engine::save_owed` and `lock` drives `Engine::save_owed_and_close`: merge the vault file first if it changed, save if a write is owed, check again until neither is due, and (for `lock`) close the engine in the same step as the last check. Both print `outcome=…` or `refused=<case> dirty=<bool>`. `--edit`, `--edit-during`, `--land-file`/`--land-at`, `--die-at`, `--move-file-to` and `--temp-dir` put things in the call's way. Scenarios: [save-owed-merges.sh](scenarios/save-owed-merges.sh), [lock-saves-first.sh](scenarios/lock-saves-first.sh), [lock-refused.sh](scenarios/lock-refused.sh), [save-owed-killed.sh](scenarios/save-owed-killed.sh), [save-owed-two-processes.sh](scenarios/save-owed-two-processes.sh). See Findings.

- **Done (2026-12-24, one save for an entry's fields and its attachments):** `save-entry-with-attachments` and `create-entry-with-attachments` carry the field edits plus attachment `--put NAME=VALUE` / `--remove NAME` deltas and apply them all-or-none in one transaction under at most one history snapshot — the editor's single "Save" when it also touches files. `base_revision` covers the attachments too, so a file changed under the same name since the read is refused (`EntryChangedSinceRead`); a `remove` of a name the entry doesn't hold (`AttachmentNotFound`), a name repeated in `put` or in both `put` and `remove` (`ConflictingAttachmentEdit`), and a `put` past the file's room are each refused with nothing written. Both return the revision of exactly what they wrote, computed inside the transaction; `save-entry-with-attachments` returns a `SaveOutcome` that also flags `conflicts_unsettled` when a committed save's post-save conflict sweep couldn't finish (an error, or an abandoned settle). The older per-field and per-attachment calls keep working through the same write helpers, and the differential scenario proves the atomic save merges identically to the old fields-then-files sequence. `save-entry-with-attachments` takes `--put`, `--remove`, `--peer-arrives` and `--save-anyway`. Scenarios: [atomic-entry-save.sh](scenarios/atomic-entry-save.sh), [atomic-entry-save-merges-like-today.sh](scenarios/atomic-entry-save-merges-like-today.sh).
- **Done (2026-12-24, a re-key taken up on the user's word):** a device that took up, or made, the one of two re-keys the account didn't keep is refused the other for want of a proof (`MoveUnproven`), and gets nothing newer. `rekey_offer` then says which move it is and which other devices gave this one the new keyfile, and the user vouches for one of them by typing the code that device shows (`device_code`, `sync-serve --device-code`). `--vouch-for <device dir> --vouch-code <code>` takes up what the last run offered: `vouched_rekey_keyfile` and `take_up_vouched_rekey` in place of `rekeyed_keyfile` and `take_up_rekey`. Only the proof is let off. Another device's code is refused (`CodeDiffers`), and so is the right one if the vault has moved since it was offered (`OfferChanged`). [sync-lifecycle-rekey-vouched.sh](scenarios/sync-lifecycle-rekey-vouched.sh): the device publishes only once it has merged a copy from the new document, and then both sides hold each other's edits and deletions. **Consumer contract:** offer it only after `MoveUnproven`; ask the user each time, about a device by name and id, and never show a code but the device's own, the expected one least of all; on `OfferChanged` ask afresh; `AwaitingSwitchOnCopy` follows until another device's copy has merged, so another device on the new document has to be online.

## Findings (surfaced by keyhole)

- **[FIXED — a file left short is reported] A clean mirror was read as proof that the vault file holds everything the mirror does.** It isn't: a file that clashes with the mirror is left as it is, and the mirror owes it no write. The sync core went on telling the account that this device's file held the copies merged into the file before it, and recorded the next merge as held at once. Now such a reconcile reports the file as `MirrorHeld::Short` (again as a tap is set, for one that ran before). The core claims nothing merged until a later file is vouched for, and never publishes the short one, and a merge made meanwhile waits for a save. Tests: `a_file_left_short_no_longer_holds_what_a_peer_brought` (keys-ffi, with a real engine) and `a_file_short_of_the_mirror_is_claimed_to_hold_nothing` (keys-sync).
- **[FIXED — the vault file's side of a conflict is kept until someone chooses] A held conflict with the vault file could settle itself, and lose a version.** Once a save had written the mirror's version over the file's, the conflict held the only copy of the other one. The next time another app wrote the file, its copy of the entry agreed with the mirror's, as the mirror had written it, and the merge took that for the clash being over and dropped the conflict, with the only copy. A conflict with the vault file now goes only when the user resolves it, when the user deletes the entry, when the file's copy has the held version in its history (as when the user chose in the other app), or when the two versions no longer clash given both histories. Scenario: `conflict-file-side-kept.sh`, against files KeePassXC writes.
  - A second clashing version from the file doesn't displace the first. The first is set aside under an owner id of its own (`file:` and a random part), unless either copy has it in its history, and is asked about in turn.
  - Another device's or app's deletion of the entry doesn't take the held version with it: the entry stays, dated after the deletion so that it comes back on every copy. That goes for a merge. `ingest_from_kdbx` replaces the mirror with the file, so an entry the file lacks goes, and the version held of it too: a client that may hold conflicts merges instead (`sync_with_disk`). Once the conflict is resolved it can be deleted like any other.
  - A value put back to what it was before the clash is a choice too, in this app or another. To the merge it looks never changed, so the held version would replace it: it stays, and the held version goes in the entry's history. That goes for the value put back alone: what else the held version changed clashes with nothing, so it lands. Tags are apart: they merge one by one.
  - What the merge doesn't compare (the expiry, built-in icon, auto-type, colours, URL override and custom data) stays as it is when a held version lands, unless the held version is the later one and something of it is taken. What is left out is in the held version, which then goes in the history.
  - Where the versions differ in the icon alone, which no history records, a choice made on another device is known by its resolution record.
  - `clear_parked_conflict_marker` drops peers' versions only.
  - With no history kept, no copy says which version came first, so an unrelated change made by another app can clash too and be asked about. Nothing is dropped.
  - **Limit:** with a history cap so low that the version both came from is trimmed while the conflict is held, a custom field one side deleted and the other changed is settled as present, unasked. The version not taken goes in the history. Likewise, if the history is turned off while the conflict is held, nothing shows that a value was put back, and the held version's replaces it.
  - **Limit:** a value put back is also replaced, unasked, where a device's clock ran behind, so that the changed version sorts before the one both sides started from; where the starting version, the change and the putting back all fall in one second; and where the file still has the other version live and is merged again before the putting back was settled, as after a crash just then. The value put back is then in the entry's history.
  - **Limit:** the held version is in the mirror alone. Rebuilding or deleting the mirror loses it, so have the conflicts resolved first (`save_owed` names them in `held_conflicts`).
- **[FIXED — `save_owed` and `save_owed_and_close` own the whole job] Every client had to write its own "merge if the file changed, save, then close".** The pieces were there (`sync_with_disk`, the saves, the watermark, `close`), and the order, the retries and the meaning of each failure were each client's to get right. `close` says nothing of a write still owed, a save refuses a changed file and leaves what to do next to the caller, and most failures arrive as one `Internal`. **Fix:** `keys_engine::Engine::file_standing` answers one question under the engine's lock (has the file moved on, and does the mirror owe it a write?), and the two calls loop over it: merge, save, ask again. It costs a stat when nothing is due. An older copy of the file put back under a clean mirror is owed a write: the merge that finds it moves the watermark, so a write that failed is still known to be due after the process has gone, and an ingest of the older copy is refused. A conflict parked by the same merge doesn't hide what else the file lacks: the held entries are left out of the comparison, so a file short of them alone is not rewritten, and two devices sharing it don't answer each other for ever. `sync_with_disk` merges the same way, so it writes back what such a file lacks too. What `Ok` covers is every entry and group with its present fields, attachments and place. A file short only of an entry's old versions, expiry, built-in icon or custom data isn't rewritten, and the result names those entries (`entries_held_in_part`), so a client about to delete its mirror can save outright first or tell its user. The built-in icon is among them because the merge has no order between two of them: two devices that chose differently used to write one file in turn for ever.
  - **Proven by** `save-owed-merges.sh` (a file landing at every session-key request the call makes, between its merge and its write among them; an older copy put back, its first write refused), `lock-saves-first.sh` (every edit accepted while a lock runs is in the file), `lock-refused.sh` (each cause named, the edit still owed, and landing once the cause is gone), `save-owed-killed.sh` (killed at every one of those requests, and the next call finishes the job), `save-owed-two-processes.sh` and `older-file-under-conflict.sh` (`sync_with_disk` under a conflict, then two devices passing one file back and forth until neither writes it); keys-engine `file_standing_names_what_is_due`, `a_held_conflict_does_not_hide_what_else_the_file_lacks`, `a_held_conflict_alone_owes_the_file_nothing`, `a_file_without_an_old_version_is_named_not_rewritten`, `an_expiry_or_a_built_in_icon_the_file_lacks_is_named_not_written`, `two_devices_with_different_icons_stop_writing_one_file`, `a_debt_that_cannot_be_stored_leaves_the_file_to_be_merged_again` and `settling_a_merge_keeps_another_processes_edit_owed`; and keys-ffi `tests/save_owed.rs` (a file that never stops changing; an engine already closed; an entry whose record of deleted versions is damaged).
  - **Consumer contract:** `Ok` means the file held every entry and group the mirror did, but for the ones it names (conflicts), at the moment of the last check. When another writer replaced the file it says nothing of the vault's own settings or of deleted old versions: one deleted here may still be in that file, and comes back if the mirror is rebuilt from it. Any error means nothing the mirror holds was lost, and the engine is still open unless the error is `AlreadyClosed`. After a refused close, a client whose mirror outlives the lock may call `close`: the next open writes what is owed. One that deletes its mirror loses what is owed by closing, so it says so. `close` waits for a merge under way, key derivation included, so don't call it where waiting shows.
  - **Known limits:** a file another app puts in place between a save's last stat and its rename is still replaced, as with any save. A cloud drive's placeholder is stood in for by a file that can be stat'd and not read. An edit made while another process writes the same mirror can be refused with "database is locked": it was never accepted, and the two-process scenario makes it again.
- **[FIXED — a merge counts only once the vault file holds it] A merge lost before its save was never made again.** The sync core recorded a device's copy as merged when the merge ended. A merge changes only the engine's mirror; the client saves it to the file afterwards. A client that was killed, or whose save failed, and that lost its mirror was left with a file lacking the copy and a record saying it had it, so it didn't read that copy again until a device holding it published another. After a lock and unlock in one run it also went on naming the copy among those it holds, on which another device may let its own go. **Fix:** each merge says how far the mirror had come (`Ingested::owed`), and each file the engine reports says how much of the mirror it holds (`MirrorHeld`). What a merge shows (the copy's sequence, that this device holds it, that a joined document is the vault's) waits in memory until a reported file holds it, and is dropped at the next attach, so a lost merge is made again.
  - **Proven by** `sync-lifecycle-merge-killed.sh` (killed with every save failing, the mirror gone, and the device that wrote the copy gone for good: the next run merges it from its own store of the document; a launch after a save merges nothing) and `sync-lifecycle-unsaved-not-vouched.sh` (another device lets its copy go only once the file here holds it); keys-sync `tests/merged_once_saved.rs` (a merge that lands during a save, a save reported after the detach, an older copy put back across a kill, saves that keep failing); and keys-engine `tests/persistence_tap.rs`.
  - **A file replaced by other contents** (an older backup put in place and read in, or a file that isn't the one last reported when an engine is attached) may lack every copy merged before. The core then claims none of them, marks the vault's record, and merges each device's last accepted copy again; one older than that is still refused. The mark survives a kill. While it stands, the holding written when the vault next takes part repeats no earlier claim. It goes once every such copy is in the file again and that holding is written.
  - **Such a copy's KDF settings are never adopted without asking.** It says nothing new, and the file put in place may carry weaker settings its user has just chosen. The change waits for the user, on this device too; until they answer, and after they decline, the copy stays out and the status says so. A new copy from the device is judged as ever ([sync-lifecycle-kdf-unasked.sh](scenarios/sync-lifecycle-kdf-unasked.sh); keys-sync `tests/merged_once_saved.rs`).
  - **Consumer contract:** save whenever the mirror owes its file, at unlock too: a copy counts for nothing until then. Meanwhile it isn't read again in the same session, and costs no more of the allowance of whoever wrote it.
  - **Known limit:** a lost merge is made again from the document, so not if the device that wrote the copy has since been removed from the account: a removed device's copies are no longer read.
  - **Known limit:** a claim already in the account is taken back only by the next holding this device writes, at its next unlock, since only the client has the key that seals one. Another device may let its copy go on it meanwhile. This device still has that copy in its own store of the document and merges it again at that unlock ([sync-lifecycle-replaced-while-locked.sh](scenarios/sync-lifecycle-replaced-while-locked.sh)). It can't if the copy no longer opens with this device's key (the older contents are from before a password or keyfile change), if the other device was removed from the account or the vault re-keyed before then, or if that store is gone.
  - **Known limit:** a copy lost this way before this build stays lost until a device that has it publishes again: its record already says it was merged.

- **[FIXED] What another app set in the vault file could be wiped by the next save.** The field merge doesn't compare an entry's expiry, built-in icon, custom data or facets (colours, URL override, quality-check flag, auto-type settings, unknown XML). Reading the vault file back in left the expiry, the icon and the custom data behind, so the next save, which rebuilds the file from the mirror, wiped them; a facet cleared within the second of the last edit came back. Now reading the vault's own file takes all of these from it, a cleared one included, when the file's history holds the very version the mirror has: whoever wrote the file edited from it (`ingest::edited_from_ours`). A group's expiry was wiped in the same way, its other settings not: it now follows them, to the group's later edit.
  - **Proven by** [other-app-settings-survive.sh](scenarios/other-app-settings-survive.sh): a file another client gave every such setting keeps them after a save, stays without them once the client takes them off, and keeps them beside a save owed for another entry; a newer expiry not yet saved stands. `crates/keys-engine/tests/own_file_values.rs` guards the class: it sets every field the model has, and a field added to the model fails it until it has a value there.
  - **Known limits:** without that version in the file's history, nothing says who changed which of these, so the mirror's expiry, icon and custom data stand, as before, and the facets follow the later edit. That is so when the entry changed here too before a save, when the other client keeps no history (or trimmed that version), and when two devices share the file and one writes its own version over the other's: each then keeps its own value, and the last to save has it in the file. (A mirror that owes the file nothing isn't proof either: the other device's save may have dropped what this one saved.) A group has no history, so nothing shows whether the file was edited from ours, and the rule is weaker: the later edit of the group has all of its settings, the expiry with them, even if whoever made it had not seen ours, and what it replaces is in no old version. Moving a group counts as an edit of it, whether to another parent (recycling and restoring it too) or to another place among its siblings. Two edits of a group in the same second can't be told apart: a value set beats one cleared, so one cleared in that second comes back, and of two set, every device picks the same one. Whether a group is shown expanded, and which entry it is scrolled to, stay this copy's own. A merge with a peer's copy leaves an entry's expiry, icon and custom data alone, as before, but takes a group's expiry by the same rule as from the file, because it takes the group's edit time: with the time and not the expiry, two devices that also share the file would hold two expiries for one edit, and one just cleared could come back. A device on a version that leaves the expiry behind can still do that to the others. If it shares the file and holds another expiry with the same edit time, each save it makes can be followed by one from each updated device, putting theirs back. It can also drop one just set, if the group is edited there after a merge took the time alone. Updating it doesn't repair what it already holds: a cleared or changed expiry can come back from it once more, and one just set can still be dropped if the group is edited there before it merges a newer copy. An expiry another client set in the file, which the older version has read but not yet saved over, is still wiped by the next save.
- **[FIXED] A group tree nested past the save limit got into the mirror, and then every save of the vault failed.** keepass-core reads and writes groups nested at most `keepass_core::xml::MAX_GROUP_DEPTH` (64) levels deep, the root counting as the first: its decoder refuses a deeper file (it reads groups by recursing) and its encoder refuses to write one. keys-engine checked no depth, so a 64th `create-group --parent` beneath the root, a move of a subtree under a deep enough group, or a merge of two copies each within the limit (one moved a group deep while the other built a chain beneath it) put a tree in the mirror that no save could write. Reproduced red by [group-depth-limit.sh](scenarios/group-depth-limit.sh) (the save failed with keepass-core's encoder error). **Fix (keys-engine):** `create_group` and `move_group` (so also `recycle_group` and `restore_group`, which move through it) refuse with `GroupTooDeep { max }` and write nothing when the deepest group of the subtree would pass the limit, sharing the move's ancestor walk; a peer merge, after breaking move cycles, re-roots each group the merged tree puts one level past the limit, with its subtree, to the top level, carrying on beneath it so a subtree still too tall re-roots again. **Why re-root rather than leave the copy unsettled:** refusing the merge would stall sync with that peer for good over a tree neither side can fix without the other's changes. keepass-merge's move pass skips a move that would nest too deep and keeps the local position, but that depends on which side is local, so in the engine's symmetric merge (both replicas apply the same winning parent for every group) it would leave the two in different trees. Re-rooting is a pure function of the merged parent map, like the cycle breaker it follows, so every replica re-roots the same groups and converges; the re-rooted group keeps its winning `location_changed`, as a cycle-broken one does. (Across three or more replicas, whether a group ends at the top level can depend on the order the merges run in; every order converges and loses nothing.) A re-rooted group that was in a recycled subtree leaves the bin: visible, and nothing lost.
  - **Proven by** [group-depth-limit.sh](scenarios/group-depth-limit.sh): a chain fills levels 2 to 64 and the next `create-group` is refused with the file byte-for-byte unchanged; a two-level subtree is refused under the level-63 group and moves under the level-62 one; both survive `rm -rf` of the mirror and a fresh re-read; and two copies whose merge would put a group at level 65 each merge the other, re-root that group, save, converge by digest, and stay put on a second merge each way. `keys-engine`'s `ingest_peer_reroots_groups_past_the_save_limit` covers a 130-level chain from an in-memory peer copy, which re-roots twice and still saves, and `a_detached_group_loop_is_refused_not_dropped_or_walked` that the depth check doesn't stop a move to the root from repairing a damaged parent loop.
  - **Consumer contract:** `createGroup`, `moveGroup`, `recycleGroup` and `restoreGroup` fail with `EngineError.GroupTooDeep` (its message names the limit, 64 levels with the root as level 1) when the result would nest past the limit; nothing is written. Tell the user the group can't go that deep and offer a shallower place. A group can be recycled only if its subtree fits beneath the bin, so a subtree reaching the limit from the top level can't be recycled until it is made shallower. After a merge, a group may appear at the top level, moved there because the merged tree would otherwise have been too deep to save. A mirror that already went past the limit before this fix still can't save until its tree is made shallower: move the deepest pieces up first (a move whose subtree would still be too deep is refused), or discard the mirror and re-open the vault file, losing edits not yet saved.
- **[FIXED — keepass-core gives repeated names unique ones at decode] Two custom fields or two attachments with one name in an entry collapsed into one.** The mirror keys an entry's custom fields and attachments by name, so an entry whose file repeats a name (KeePass and KeePassXC can't write one, but a list-based tool or a hand-made file can) lost one of the values, or failed a full ingest of the whole vault on the repeated key. **Fix (keepass-core):** the decoder gives each later repeat the first free ` (2)`, ` (3)`, ... name (before the extension, for an attachment), the same for every reader of those bytes; keys-core picked it up with the keepass-core bump.
  - **Proven by** [repeated-field-names.sh](scenarios/repeated-field-names.sh), with keyhole's adversarial `forge-tree --repeat-names-on`: an entry with two protected fields under one name and two attachments under one name opens as `Token` and `Token (2)`, both still protected, and `a.txt` and `a (2).txt`, each with its own value; the same holds after an unrelated edit saves and a fresh process re-reads the file, and on a replica without the entry that merges the copy as a peer.
  - **Consumer contract:** none beyond showing the names as read: a renamed field or attachment saves under its new name.

- **[FIXED] A save dropped every KDBX facet the mirror had no slot for.** A save rebuilds the whole file from the mirror, so anything without a column was lost on any save: entry colours, OverrideURL, QualityCheck, auto-type configuration and associations, usage counts, a disabled expiry date, unknown XML (on entries, groups, history snapshots and deleted objects), group CustomData, LastAccessTime and search/auto-type switches, PreviousParentGroup and LocationChanged on history snapshots, a binary's Protected flag, the file's tag order and the order of entries in a group. A facet-only change from another client also never crossed a peer sync, and the convergence digest called the replicas converged. Reproduced red by [save-fidelity-facets.sh](scenarios/save-fidelity-facets.sh) (KDBX 4 and 3.1, read back by keepassxc-cli and keepass-core, plus the binary pool) and [save-fidelity-facets-sync.sh](scenarios/save-fidelity-facets-sync.sh). **Fix (keys-engine):** a per-entry, per-group and per-snapshot facet bundle (migration 0015, `facets.rs`), keepass-core's typed values as JSON plus unknown XML, restored by projection; a sync rule that settles content facets by the later modification time (all-default content never wins a tie), usage state by the larger value and view state locally; Protected flags shared before classify; and content facets in the engine's convergence digest. A mirror built before the bundle existed has nothing captured (`Engine::facet_capture` reports `PredatesBundle`), so it refuses to leave the mirror: one check, `Engine::ensure_facets_captured`, runs in the save funnel (save, re-key, reconcile write-back, KDF adoption) and in `SyncService::attach_engine`, and fails with `MirrorNeedsRebuild` until the mirror is rebuilt from the file.
  - **Proven by** [mirror-predates-facets.sh](scenarios/mirror-predates-facets.sh) (save, sync attach and write-back each refused with the file untouched, across a close and reopen; a rebuild, by deleting the mirror or with `rebuild`, clears it and the next save keeps every facet), with keyhole's `forget-facet-capture` (feature `mirror-test-hooks`) standing in for an old mirror.
  - **Consumer contract:** check `ensureFacetsCaptured()` as the vault opens; on `MirrorNeedsRebuild` rebuild the local data from the file (`rebuildVaultLocalData`) before allowing edits, because an edit made on such a mirror can't be saved and the rebuild discards it. A save or write-back fails with `EngineError.MirrorNeedsRebuild` and `attachEngine` with `SyncVerbError.MirrorNeedsRebuild`; nothing is written and retrying without a rebuild fails the same way.
- **[FIXED] A custom field named after a standard field replaced it on the next read.** KDBX keys an entry's five standard strings (`Title`, `UserName`, `Password`, `URL`, `Notes`) and its custom strings alike by name; the encoder writes the standard ones first and a reader keeps the last occurrence. So a custom field named `UserName` became the entry's username once the file was read again, on this device and every peer, and a protected one turned a hidden value into the plain, displayed username; a protected custom field named `Password` in a whole-entry save was silently dropped. Reproduced red here before the fix. **Fix (keys-engine):** `create_entry`, `save_entry`, `set_non_protected_custom_field` and `set_protected_field` refuse a standard name for a custom field with `EngineError::ReservedFieldName`, before anything is written; `set_protected_field("Password")` still sets the entry's own password. The encoder is left as it is, so a mirror already holding such a field still saves.
  - **Proven by** `scenarios/reserved-field-names.sh` (every name refused through both a single-field write and a whole-entry save; the real username survives a reopen from disk) and `keys-engine`'s `standard_names_are_refused_as_custom_fields_but_the_password_stays_settable`.
  - **Consumer contract:** a custom-field write under one of the five names fails with `ReservedFieldName { name }` and changes nothing; an editor shows that as "choose another name". The entry's password is still written with `setProtectedField(…, "Password", …)`. A mirror that took such a field before this fix still lists it, and a whole-entry save that carries it back is refused by its name; saving without it (removing it in the editor) clears it. `restoreHistory` still writes back what a snapshot holds, so a snapshot taken while such a field existed can restore it.

- **[FIXED] Group-tree integrity: a root bin pointer, a repeated group UUID, and a recycle that cuts a subtree off the root.** Three ways a vault's group tree could leave the shape the mirror relies on, each reproduced red here before the fix. (1) The recycle-bin pointer is last-writer-wins, and nothing stopped it naming the root group, which puts every entry "in the bin". (2) Nothing checked that group UUIDs were unique in a peer copy: a nested group carrying the root's UUID merged as a move of the root under its own descendant, and the cycle breaker then re-rooted the root onto itself without end, holding the write transaction. (3) `recycle_group` checked only "not the bin itself", so recycling a group that contains the bin built a loop detached from the root, and projection, which walks from the root and kept no count, saved a vault without that subtree. **Fix (keys-engine):** a bin facet naming the root is ignored, on a peer merge (the local facet is kept whole) and on a file's first ingest (no bin until one is made, and the dropped pointer's stamp goes with it, so that replica's binless facet can't win the merge and clear its peers' bins); `set_recycle_bin` refuses the root; a vault or peer copy that repeats a group UUID is refused whole before any write (`IngestError::DuplicateGroupId`; keepass-core's decoder has since given a repeat written in the file a derived UUID, so from bytes this now takes a rootless file whose stamped root UUID a nested group carries); the cycle breaker is bounded by the group count and refuses past it; `recycle_group` is a `move_group` into the bin, sharing its ancestor walk, refusing the root, and stamping the move (`location_changed_at`), so a recycle wins move-LWW over an older move elsewhere; projection returns `SchemaInvariant` for any group or entry row the root can't reach, so a damaged mirror refuses to save rather than write a truncated vault, and a group move's ancestor walk refuses a parent loop instead of walking it for ever.
  - **Proven by** `scenarios/bin-pointer-refuses-root.sh`, `scenarios/peer-reused-root-uuid.sh` (the merge used to hang; the scenario kills it after 60 s, and checks that the merge and a plain open give the repeat the same derived UUID) and `scenarios/recycle-group-integrity.sh`; `keys-engine`'s `ingest_peer_refuses_a_repeated_group_uuid`, `ingest_refuses_a_nested_group_carrying_the_stamped_root_uuid` (the one repeat the decoder can't see: a rootless file, built in memory around a real master seed, whose nested group carries the UUID stamped from it) and `a_detached_group_loop_is_refused_not_dropped_or_walked`. The forged inputs come from keyhole's adversarial `forge-tree` verb.
  - **Consumer contract:** `recycleGroup` on the root or on a group that contains the bin fails with `CycleDetected`, like the equivalent `moveGroup`; so does `setRecycleBin` naming the root. A peer copy or vault file that repeats a group UUID as written merges or opens promptly: keepass-core's decoder gives every later holder of the repeat a UUID derived from it and its occurrence, the same for every reader of those bytes, so the root stays the root and the repeat arrives as a separate group. The engine still refuses, with `IngestError::DuplicateGroupId` and without hanging, a repeat the decoder can't see: a file whose root has no UUID, so the engine stamps one from its master seed, with a nested group carrying that stamped UUID, and any vault that didn't come through the decoder. A mirror already holding a detached loop (only reachable before this fix, through `recycleGroup` on a group containing the bin) now fails every save and merge with an internal error instead of saving without that subtree; the recovery is to discard the mirror and re-open the vault file, which still holds the subtree as last saved.

- **[FIXED] After Remove Device the remover stopped serving the old fleet document, so in a two-device account the removed device never read its tombstone and never learned it was removed.** Once the remover had written the old document's records (successor, tombstone) and named its own move, it refused peers' syncs of that document (`reject request reason=NotFound` in the transport log). With no other device still on the old document, the removed device's reads kept listing it as a member, with no successor and nothing in `removed`, for as long as it ran. The re-key still shut it out of every later epoch; what was lost was the removed device knowing, and clearing its account state. **Fix:** `keys-sync` serves the document a move left for a window (`PREVIOUS_DOC_SERVE_WINDOW`, 14 days) from the moment the move is taken up, on every device that takes it up, Remove Device and Lost or Stolen alike, as well as while a remaining device is still to follow. The moment is kept in the state file's fleet record, so a restart doesn't end the window early or start it again; at the window's end the core wakes and lets the document go, deciding from its latest complete read of the account (or the next one, if it has none) that no remaining device is still to follow. A removed device seen again after the window learns nothing from these devices, as before.
  - **Proven by** `scenarios/sync-lifecycle-removed-device-told.sh` (two devices: the removed one, running through the removal, reads itself in `removed` with a successor named and forgets the account; after the remover restarts, a copy of it switched off through the removal still learns; with the window shorter than the time since the move, the remover refuses the old document with `NotFound`), and `keys-sync`'s `a_device_removed_from_an_account_of_two_reads_its_removal_later`, `a_device_removed_by_lost_or_stolen_reads_its_removal_later`, `the_old_document_is_let_go_once_the_window_closes`, `the_window_runs_from_the_move_across_a_relaunch` and `a_move_stamped_ahead_of_the_clock_serves_a_window_from_now`. `formal/removal` adds that a device concludes it was removed only from the account's tombstone of it, however long the old document is served.
  - **What serving it longer exposes** is recorded in `KNOWN-SECURITY-LIMITATIONS.md` §5 ("The old document stays served for a window after the move").
  - **Consumer contract:** a client's "removed from your devices" path (`removed` lists this device, a successor is named, and no move is reported for it) now fires in a two-device account when the removed device is online within the window of the move; past it, Forget Account by hand stays the way out.
- **Each device serves only the fleet document just before its current one, so two removals in a row leave a device away for both behind.** It keeps running, refused by every device it reaches, and its vault goes on looking up to date. Nothing in the account can reach it, so each side says what it knows: `AccountStatus::yet_to_follow` names the devices with no word of their own in the current document (`None` when the read missed entries), for a client to warn with before the next removal, which is never refused; `AccountStatus::no_longer_served_by` lists the devices, of those this one last read as the account's, that have answered for a minute that they don't sync the document it is on, while none does. Neither is stored. A device can't tell being left behind from being removed past the serving window, from the others having forgotten the account, or from their not having read it in full since they started, and one device is enough to raise it while this one reaches no other, a removed one included. So **a client never suggests forgetting the account on this alone**: it says which devices no longer keep its records, and to look at another of the account's devices, one the user has in hand: this device is left behind if that one no longer lists it. If that one names it in `yet_to_follow`, it may only be one move behind and follow by itself, so it is left behind only if the signal still stands after both have been on and online together for several minutes. If that one can't tell (`None`), wait. An empty list proves nothing: the refusals have to go on in one run, without a suspension, and two devices left behind together, still syncing with each other, keep each other from being told.
  - **Recovery:** the device forgets the account and is added again, and the vault is switched on for it and combined with the copy it kept. Its old entry in the account is best removed then: it never says anything of itself, so it stays yet to follow. Removing it is a removal like any other, so the client warns first if another device has yet to follow the last one.
  - **Proven by** `scenarios/sync-lifecycle-away-for-two-removals.sh`, which also has the changes the device made before and after it was left behind reach both copies.

- **[FIXED 2026-12-03, by a move's read gate above] A device can't run Remove Device, or any other fleet write, while the device to be removed is the only one serving content it wrote.** Remove Device (and Lost or Stolen removing one device) now runs past the removed device's unfetched entries, proven by `sync-lifecycle-lone-survivor.sh`; other fleet writes (indexing a vault, taking part) still need a read missing nothing, and once the device is removed they act on the new document, which it never wrote to. In `sync-lifecycle-vault-index.sh`, B took its part in a fresh run (a new holding) and both runs stopped before A had fetched that entry's content. A, restarted alone, saw the entry but couldn't fetch its content: every fleet read ended incomplete at its deadline, and a removal needs a complete read (`FleetUnread`), so A could not remove B until B was back. That is the case Remove Device exists for (a lost device that wrote just before it was lost). Taking part at each unlock writes a holding whenever the heads changed, so it widens the window.
  - **Shown by** that scenario with B offline for the removal (the scenario itself keeps B up).
  - **Consumer contract until fixed:** a client reports `FleetUnread` on Remove Device as waiting for the device's own latest fleet writes, not as a transient retry; the core's fix is a read-completeness rule for removal that can treat the removed device's unfetchable entries as written off (they can only widen what it may hold, which a removal must then re-key or refuse), a design decision for the account.

- **[OPEN, low] A device with no head of its own in a document can publish a copy a peer already serves, before its roster is read.** A device that has proved a document but never published to it (its file was byte for byte a peer's copy) relaunched and published that same copy straight after opening the document, before its account read named the peer whose head offers it; so the rule "a peer already serves this exact file, so don't publish" didn't apply yet. Seen while building `sync-lifecycle-establish.sh`, in a variant where the document still held the peer's copy. It costs one redundant upload and changes no data; a device that has published before is unaffected, since its own head already names the file.
  - **Consumer contract:** none; harmless. A fix would hold a device's first publish to a document until its roster is known.

- **[OPEN] After a device makes a vault's KDF stronger, another device's earlier copy asks there to be adopted as a weakening.** Device A strengthens the vault's KDF settings. B's copy in the document predates the change, so A now sees B's head demand settings weaker than its own vault's, and the core raises a pending change on A that would need a fresh authentication to approve. B adopts A's settings unasked as soon as it is online and publishes a copy at the new settings, which replaces A's question. Until then A's user is shown "adopt weaker settings from B?" about a change they made themselves the other way, and approving it would undo their own strengthening. Nothing is lost or adopted unasked.
  - **Shown by** `scenarios/sync-lifecycle-kdf-unasked.sh`, whose first adoption step waits for A to merge B's adopted copy rather than asserting A never asks.
  - **Consumer contract until fixed:** a client shows a weakening from another of the account's own devices as "that device hasn't caught up yet" rather than as a choice, or holds it back while that device is offline; the core's fix is to recognise a copy whose settings are this vault's settings from before its own last KDF change and keep it waiting quietly, without a prompt, until that device's next copy.

- **[FIXED] A write made while a sync round was running could wait for the next round.** Every local write has the doc's peers dialled (`start_sync`), so that it reaches them even with no gossip neighbour to carry it. But iroh-docs (0.101, `engine/state.rs`, `PeerState::start_connect`) drops a direct dial to a peer while a round with that peer is running, and queues a second round only for a gossip sync report. A round already running may not carry the write. With gossip absent too (the mesh not up yet, or one-sided), the write reached the peer only when something else started a round. The lifecycle scenarios showed it as a peer's copy never arriving within the scenario's wait: on a reopen each device writes its copy while its opening round with the other is still running, and debug logs show the write's dial dropped (`abort connect: sync already running`) in every run. The repair is in the doc's re-dial watch. A write tells the watch when it was stored, and the watch dials for it. The first round with a peer to succeed after the latest write was stored is run again: once no round in the doc has ended for half a second, or after two seconds however many have, the watch dials every peer waiting for one, in one go, so a round that starts after the write carries it. The start time a round is reported with isn't asked: iroh-docs records one running round per peer though two can overlap, so an older round can be reported with a newer one's start while the newer one's refusal is never reported, and a repair that went by it took the write as sent. The pause lets the peer note the end of the last round first (see the next finding). That happens once per peer per write, so a wall clock stepped backwards costs one extra round, not a loop. Until the clock passes the latest write again, a write after such a step waits for the next round, as before. A failed round stays with the owed re-dial schedule.
  - **Proven by** `keys-iroh-sync`'s `the_first_round_to_succeed_after_a_write_is_run_again_once`, `rounds_to_run_again_go_in_one_dial`, `a_round_ending_meanwhile_puts_a_rerun_off_only_so_far`, `a_failed_round_at_a_write_is_left_to_the_schedule`, `a_write_is_read_before_a_round_queued_with_it` and `the_first_round_to_end_after_a_write_is_rerun_for_it`. The race itself is a matter of milliseconds, so the scenarios that showed it (`sync-lifecycle-conflict.sh`, `sync-lifecycle-locked.sh`) are its end-to-end check, not a deterministic proof.
  - **Still open:** with this repair in, `sync-lifecycle-conflict.sh` still failed once in CI with the same signature: one device's post-merge copy never reached the other within the wait. So a second path strands a write. Each lifecycle run now writes the transport's own log (`sync-serve --diagnostic-log`, the client's diagnostic log), and a failure's report ends with each device's iroh-docs engine and keys-iroh-sync lines, so the next failure says which round was dropped or never finished.
  - **Consumer contract:** a write is delivered by a round that starts after it, or by gossip, whatever the state of the mesh, once the path still open above is closed too. A client needs no re-send of its own.

- **[OPEN — upstream] A refused dial can leave a pair running no rounds.** iroh-docs (0.101, `engine/live.rs`, `on_sync_via_connect_finished`) drops a dial the peer refused as already syncing without ending it in its own state, counting on the peer's running round to do that. If that round has already ended on this side, nothing does: this side goes on counting a dial as running, starts no other, and, where its node id is the smaller of the two, refuses the peer's as well. No event says so. Gossip still carries writes while the two are neighbours; otherwise they wait until one side leaves the doc or restarts. It takes a dial that reaches the peer after our side finished the last round and before the peer noted its end of it, which is rare between nodes with one direct path: a probe that dialled again the moment each round ended saw none in 2,400 re-runs on one machine. It isn't rare when the round ran over a relay and the new dial takes a direct path: there the peer noted the end 171 to 258 ms after our side did, and a write made within some 10 ms of a round's end was refused often enough to make a loopback test fail now and then (`a_new_peer_joins_through_a_fetch_only_peer_while_the_writer_is_offline`). **Worked around:** the re-dial watch dials for a write, and runs a round again, only once no round in the doc has ended for half a second (`ROUND_SETTLE_DELAY`), or after two seconds however many have. `a_write_as_a_round_ends_reaches_a_peer_slow_to_note_the_end` pins it with a peer that refuses, and `a_write_just_after_a_round_waits_to_be_dialled_for` and `a_write_waits_for_a_round_whose_end_is_still_queued` pin the wait. **What that leaves:** nothing tells our side when the peer has noted the end, so a peer slower than the wait still refuses, as can one whose round ends as the dial is made or just before the two seconds are up. The owed schedule and a network change still dial at once. The fix belongs upstream, where it is reported (n0-computer/iroh-docs#121) and a change that ends the refused dial in the state is open (n0-computer/iroh-docs#111). That change alone wouldn't deliver the write, since it doesn't dial again.
- **[FIXED] A peer copy whose merge only held a conflict was taken as merged for good.** The engine's peer-copy merge holds a divergence in its conflict rows and, when nothing else came in, answers "no change": there is nothing to save, so nothing is re-sent and no loop starts. But the copy isn't done with: the peer's value lives only in the conflict rows, which dismissing the badge drops, so the engine doesn't record the copy as merged and would take it again. The sync core had only "merged", "no change" and "merged with parked conflicts (save it)", so a held-only merge was reported as no change and the core never offered the copy again; reporting it as parked instead would have held publishing for a save that never comes. **Fix:** `keys-engine`'s peer-copy merge and adoption answer whether the copy is settled (`PeerCopyIngest::settled`) beside the merge result, and `keys-sync` has a fourth outcome, `ConflictsHeld`: offered again after the next unlock, like parked conflicts, but nothing waits for a save. The adapter in `keys-ffi` reads the outcome off two facts, whether the merge left the vault owing a write and whether the copy is settled.
  - **Proven by** `scenarios/sync-lifecycle-conflict.sh` (each device holds the conflict, saves nothing, keeps its own edit, and holds it again when the copy is offered after a reopen), and `keys-sync`'s `a_held_head_holds_nothing_and_waits_for_an_unlock`.
  - **Consumer contract:** a held conflict changes the mirror's conflict rows only; the client shows the badge from them and saves nothing for it.
- **[FIXED] A joined document's first events never reached the sync core.** Joining waits for the first sync round, and the transport subscribed its event pump after the join returned, so a peer coming up during that wait, the first thing a joiner hears, was never reported: the joiner merged the peer's copy yet showed no peer connected. Resuming a document from the store had the same window between starting sync and subscribing. **Fix:** `keys-iroh-sync` subscribes the pump's stream before a joined or resumed document starts syncing, and hands it to the transport.
  - **Proven by** `keys-iroh-sync`'s `a_joiner_hears_of_the_peer_it_joined_through`. The rung-2 scenarios no longer assert the joiner's peer count, because of the open finding below; they warn when it stays at zero.
- **[OPEN — upstream] A joiner can sync while its gossip view never gains the peer.** Two devices sync a document, and the joiner merges the peer's copy and publishes its own, but its gossip view never takes the peer as a neighbour: it reports `peers=0` while the peer reports it. Nothing is lost: every local write reaches the doc's known peers by a direct sync round that starts after it, whatever the joiner's gossip view. The write runs `start_sync` (`IrohNode` after `set_hash`), and the re-dial watch runs again the first round to succeed after the write was stored (see the finding above on a write made while a round was running, which also records a path still open). So the joiner's edits reach the peer on every write, and the peer's edits reach the joiner both by gossip (the joiner is in the peer's active view) and by the peer's own rounds. The one visible effect is the joiner's `peers` reading zero while it is syncing. It heals by itself once the connection between the two closes (an idle one does) and a later round joins again. Seen once in CI on the first join of `sync-lifecycle-locked.sh`, never in local runs.
  - **Where it comes from** (iroh-gossip 0.99.0, and identical in 0.101.0, `src/proto/hyparview.rs`): the joiner's `handle_join` sends `Message::Join` and nothing else; it records no pending request and schedules no timer. The contact's `on_join` calls `add_active(peer, Priority::High, reply = true)`, whose `add_active_unchecked` emits `NeighborUp(joiner)` at once and calls `send_neighbor`, which inserts the joiner into `pending_neighbor_requests` and sends `Message::Neighbor`. The joiner emits `NeighborUp(contact)` only in `on_neighbor`, when that message arrives. The `PendingNeighborRequest` timer is scheduled only on the refill-from-passive path, not on this one, so if the `Neighbor` message never arrives (the connection it was queued on replaced or closed, as the net layer's `PeerState::accept_conn` does when a second connection to the same peer comes up), nothing resends it. The loss itself isn't pinned yet; the missing retry is.
  - **Why a re-join can't heal it:** a later `start_sync` on the joiner runs iroh-docs' `join_peers`, so `gossip.join` sends `Join` again. The contact's `on_join` reaches `add_active`, which finds the joiner already in its active view and calls `send_neighbor` (as `on_forward_join` does for an already-active peer); `send_neighbor` sends only if `pending_neighbor_requests.insert(peer)` succeeds, and the stale entry is still there, so it sends nothing. The entry clears only in `on_disconnect`, `handle_connection_closed`, the refill-path timer, or an `on_neighbor` from the joiner, which the joiner never sends. A keys-iroh-sync-side repair would have to close the connection to the peer, dropping every doc's traffic with it, so the fix belongs upstream: clear the pending entry when a `Join` arrives from a peer already in the active view (so the reply `Neighbor` is sent again), or arm the `PendingNeighborRequest` timeout on the reply path too.
  - **Shown by** `scenarios/sync-common.inc`'s `one_sided_neighbour`, which every `stop` runs: it prints `warn: <device>: one-sided gossip neighbour` rather than failing, and stays a warning. The scenarios assert the sync outcome instead (merged, saved, published, and the merge on disk), and `await_met` proves contact where nothing merges, since the contact side always takes the joiner. `peers` keeps meaning gossip neighbours, so the condition stays visible.
- **[CHARACTERISED — membership is a claim; a vault's secrets are from some current device] A vault's member list can name a device whose secrets don't open, and a current device can seal a member secrets of its own.** A device is a member of a vault when a current device has written it the vault's secrets at the vault's current epoch, and nobody but the recipient can check an envelope. So a current device, or whoever holds its signing key (readable after the device's first unlock), can write a record that lists any device, itself included, and opens as nothing; it can also write over its own earlier record for a member. An envelope opens only for the device it was sealed to, for that vault, document and epoch, with the sealer's device id bound in; it names no sender (HPKE base mode), so whoever holds a current device's signing key can seal a member something that opens, whether or not it holds the vault. So the seam seals only a ticket that gives write access to the document the account signed for the epoch, and a keyfile key that epoch commits to (the account signs a commitment to each epoch's keyfile key); the read takes no other, so no device can plant a keyfile key of its own. A record names its epoch's document too, so two account-signed epochs of one number don't mix their members. An honest listed member that can't open its secrets never writes a holding that says it has them, so it stays `waiting-to-sync`; but a member's state is that device's own word, so a dishonest current device can list itself and claim `ready` while holding nothing. Envelopes also bind the sealer's device id, so a device whose enrolment names another's vault key still can't pass that device's envelopes off as its own.
  - **Proven by** `scenarios/account-vault-secrets.sh`: Carol, enrolled but not a member, rewrites Bob's record to name herself and is listed (`sealers=carol state=waiting-to-sync`) with nothing opening; a thief with Alice's signing key but not her vault key moves Alice's record for Bob to the next epoch or another vault (Bob listed, nothing opens), or puts Alice's keyfile-key envelope in the ticket's place (the ticket doesn't open; the keyfile key, still genuinely Bob's, does); Carol can't seal Bob a write ticket for a document of her own through the seam (`seal refused`); once the vault is switched onto her, the seam refuses her sealing him a keyfile key of her own (`seal refused keyfile=not-committed`), and what she seals him beside Alice's is the vault's own, which Bob takes (`keyfile-key=yes`). That the read itself refuses a ticket for another document, sealed past the seam, is `keys-account`'s `a_ticket_that_opens_for_another_document_is_not_taken`.
  - **Consumer contract:** show a member's state (`waiting-to-sync`, `needs-unlock`, `ready`), not just its presence in the list, and treat it as the member device's own claim: an honest device shows `ready` once it can open the vault, but `ready` is never a reason to trust a device. **Sealing to a device gives it the vault:** seal only to a device the user chose, by its device id as the client knows it from outside the fleet, never from anything the fleet says (members, states, holdings, records that seem to be this device's own, names, device details); the full rule is "Whom to seal to" in `KNOWN-SECURITY-LIMITATIONS.md` §5. A genuine member stuck at `waiting-to-sync` is put right by the user switching the vault onto it again, under that rule. Check that a keyfile key opens the vault before storing it, and never write one over a keyfile that does: a lone sealer's key is taken on its word. The agreement check confirms or refutes a keyfile key a current device seals as a guess (one guess per record it writes), which matters only for a keyfile the device might already know. The last-copy guard reads holdings, never membership, but holdings are each device's own word too: the guard protects against mistakes, not against a compromised current device.

- **[RESOLVED — remove the device and add it again as new] A device that loses its document store keeps reading the fleet but can't write to it.** The node's document author lives in its store, so a device that loses it comes back as a new author, and its enrolment binds the old one for good. Everything it knew comes back from the account's data (the honest case shows its invite, opener included, restored from the fleet alone), and it can answer knocks on its own invites, but what it writes is refused as unbound: it can't record a new opening or a name until the account enrols it again.
  - **Proven by** `scenarios/account-people.sh` (honest case: after the wipe the Mac's rename of Bob is refused, `reason=unbound`, and the name stays).
  - **Resolved by Remove Device:** another device removes it and it is added again as a new device, with a new signing key, endpoint and author. Its old signing key can't come back (the tombstone names its id), and clients enrol fresh keys for every device. The cost is the removal's: the vaults it was a member of are re-keyed and it pairs in from scratch. Re-binding a device's author in place, by a statement the account signs, would spare that and is backlog, not built.
  - **Consumer contract:** a device that finds its author isn't the one its enrolment binds reads only and asks for the device to be removed and paired again. Until then it issues no invites, since an opening it hears it can't record; another device can still verify a Person whose opening was recorded before.
- **[CHARACTERISED — the successor's check, not the sealer, binds what a follower takes] A remaining device whose relay key leaked can be sent a key and ticket as from any device.** The successor secrets are HPKE in auth mode, and auth mode doesn't hold against key-compromise impersonation: whoever holds a recipient's relay key can seal to it as from any sender. A device taken after its first unlock (its sync keys usable, its vault key not) is such a recipient. What stops a forged key and ticket is the account-signed successor's check: a follower takes them only if the check, an HMAC under the opened key of the opened ticket's document, names them.
  - **Proven by** ProVerif's `removal` suite: authenticity holds with the check (`current`, `base`) and fails without it (`nocheck`), with a current device's signing and relay keys leaked and its vault key safe. A write ticket is modelled as carrying the namespace secret its document id derives from, as iroh's does; modelled with the two independent, the check didn't bind and authenticity failed even with it.
  - **Consumer contract:** follow only through `FleetSuccession::follow`, which checks the successor names the key and the ticket's document; never take a key and ticket that merely opened.
- **[OPEN — documented] Two removals at once split the account.** Two devices removing two different devices from one fleet document before either sees the other's successor each move the account to a new document at the same epoch, sealed to the device the other removes. A follower that reads one follows it; one that reads both takes the same one as every other (the higher check), or waits if it can't open it; once followed it refuses the other as stale (not above the epoch it accepted), so the remaining devices split between two documents, each still holding the other removal's device. Detected, not converged: each remover reads the old document while serving it and is told what the other removed (`RemovalPlan::raced`), which the scenario's last case drives (`account-remove --race-with`), so the user can remove that device again; converging the halves is backlog, triggered by a real report. In `KNOWN-SECURITY-LIMITATIONS.md` §5.
  - **Consumer contract:** run one removal at a time; warn before starting a second while a device hasn't yet followed the first.
- **[BY DESIGN] A remaining device lists the removed device's copied enrolment as a refusal.** The remover copies every enrolment into the new fleet document, the removed device's included. The tombstone outranks it, so a reader reports it as `refused author=<remover> reason=removed`.
  - **Shown by** `scenarios/account-remove-device.sh` (`moved_on` asserts it on every read of the new document).
  - **Consumer contract:** don't surface a refusal whose reason is `removed` as a fault.
- **[FIXED — a Person pairing's key sets travel inside the verified session] An open Person sheet told any endpoint that reached it whose it was.** Each side's account public keys, and an identity-key signature over them, used to ride in the exchange's own messages, which are sent before the other party has proved it knows the code. The keys are public values and the signature was bound to its run, so nothing broke; but an endpoint that could reach a device while its Person sheet was open learnt which account was behind it, and held that account's signature saying so, for the price of one burnt code. **Fix:** the exchange carries no account data for either kind. After both confirmations each side sends its signed key set as its first frame of the session, the typing side first; the signature covers the signer's role, the channel identifier, the session id and both CPace shares; the displaying side seals its own only after checking the typing side's; and a sheet reports a Person pairing verified, and hands over the session, only once it has checked the other side's key set. A key set that doesn't check out fails the run like a wrong code.
  - **Proven by** `scenarios/pairing-transcript-binding.sh`: neither account's identity, recovery or encryption key appears in the Hello, Share, Reply or Confirm of a Person run (`wire: account-keys-in-exchange none`, on verifying runs and on a run that fails on a wrong code); the exchange's four messages are the same lengths for a Person pairing as for a device pairing (`wire: exchange-lengths`), so there is no room in them for a key set or anything derived from one; a key-set frame altered on the wire fails the run on whichever side receives it (the displaying side then sends no key set; the typing side records no account, and the displaying side stays "verified, awaiting peer" and can't send); an identity pinned by either side that doesn't match fails the run on the side that pinned it; a tampered Confirm ends the run before the typing side has sealed anything. `scenarios/pairing-code-expiry.sh`: each side's wait for the other's key set times out like any other wait, and the displaying side's starts afresh at its Confirm. `keys-pairing`'s unit tests cover what a peer inside the session could still try: a key set signed against another exchange (a different channel identifier, session id or either share), a side's own key set reflected back at it, and keys that aren't usable keys.
  - **Consumer contract:** carry messages for as long as a sheet's response has a reply, without counting them: a device pairing takes four, a Person pairing six. `PairingSession::peer_account` is set by the time a sheet reports `Verified`. The displaying side of a Person pairing is "verified, awaiting peer" until the typing side's next frame, exactly as in a device pairing: it sent its key set last and can't yet know it was accepted.
- **[FIXED — `keys-pairing::VerifiedSession` makes the displaying side speak second] The side that confirms first could reach "verified" while the other side had not, and nothing stopped it sending.** In the four-message pairing the displaying side checks the typing side's key confirmation and then sends its own as the last message. Its session therefore exists before it can know whether the typing side accepted that last message: `pair-sim --tamper confirm` showed the displaying side `verified` and the typing side `run-failed`. Confidentiality held (only a holder of the session keys can open a frame, and the typing side had proved the code), but "nothing moves until both confirmations verify" was a convention the caller had to remember. Fixed structurally: the displaying side's session refuses to seal (`SessionAwaitingPeer`) until it has opened one authenticated frame from the typing side, which proves that side verified it.
  - **Proven by** `scenarios/pairing-transcript-binding.sh` (the tampered-confirm case asserts the displaying side's session still refuses to send) and `scenarios/pairing-device-verifies.sh` (on a good run the displaying side can't send first, and can once the typing side has).
  - **And the status says so.** A displaying sheet in that state reports `VerifiedAwaitingPeer`, not `Verified`; it turns `Verified` when its session opens the typing side's first frame. `scenarios/pairing-adversarial.sh` (`--attack drop-confirm`) proves the lost-Confirm case: the typing side times out and is charged the run, the displaying side stays `verified-awaiting-peer` and its session refuses to send.
  - **Consumer contract:** in every pairing flow the typing side sends first on the session (a new device's public keys; an inviter's opening frame), and the displaying side answers. A displaying side is paired only at `Verified`; one that stays at `VerifiedAwaitingPeer` gives the pairing up.
- **[FIXED — a `keys-pairing` typing sheet counts every run whose Reply went out] A refusal could hand a spent guess back to the typing side.** The typing side's Reply carries its key confirmation, so whoever receives it can test one guess at the code. Refusals are unauthenticated, and the typing sheet treated a "busy", "code expired" or "unsupported" refusal as "no run took place" in every state, including after its Reply had left. A party answering at the displaying side's endpoint could therefore take a Reply, refuse it, and be handed another on the retype, with the typing side's run budget never moving. Fixed: once the Reply is out, anything but a valid Confirm is a failed run on the typing side; a refusal costs nothing only before the Reply.
  - **Proven by** `scenarios/pairing-adversarial.sh` (`--attack refuse-after-reply`: three refused Replies and the typing sheet is a dead end, with no "no-run" outcome among them).
  - **Consumer contract:** a client never resubmits a code by itself after any outcome. The person retypes, and the sheet's `runs_left` is the budget.
- **[FIXED — `PairingTypeSheet::handle` takes the sender's endpoint id] The typing side listened to anyone.** The displaying sheet pinned a run to the endpoint that started it, but the typing sheet's `handle` took only the message, so which endpoint it came from was left to the caller. The endpoint ids bound into the transcript are public, so a third endpoint could hand the typing side a Share of its own (and collect the Reply), or a forged refusal that ends the sheet. Fixed: `handle` takes the endpoint id the transport authenticated, on both sheets, and the typing sheet ignores (`Ignored`, no state change, nothing sent) every message that isn't from the displaying endpoint it was opened against.
  - **Proven by** `scenarios/pairing-adversarial.sh` (`--attack stranger`: a third endpoint's forged dead-end refusal and its copy of the Share are both ignored mid-run, and the run still verifies, for device and Person pairings).
  - **Consumer contract:** pass `handle` the endpoint id the transport authenticated for the connection the message arrived on, never one read from the message.
- **[FIXED — a `PairingSession` is pinned to its peer and frames carry a type tag] One stray message could kill a completed pairing.** The verified session took a frame with no sender, and any frame that failed to open spoilt it for good. So the peer-pinning the sheets enforce was lost one layer up: a third endpoint's junk, or a late or duplicated exchange message from the genuine peer, handed to `open`, ended the session. Fixed: `open` takes the sender's endpoint id and turns away, untouched, anything not from the endpoint the exchange ran with (`SessionWrongSender`) and anything that isn't a frame (`SessionNotAFrame`; frames now start with their own type byte). Only a frame-typed message from the peer that fails to open spoils the session.
  - **Proven by** `scenarios/pairing-device-verifies.sh` (a stranger's forged frame and a stray Confirm from the peer are both ignored, and the genuine frames then open).
  - **Consumer contract:** as for the sheets, pass `open` the endpoint id the transport authenticated.
- **[FIXED — `keys-engine::Engine::ingest_from_kdbx` refuses a dirty mirror] A full re-ingest silently discarded content the vault file had never received.** `ingest_from_kdbx` *replaces* the mirror with the file's contents — lossless only when the mirror owes the file nothing. But a consumer can reach the ingest path while the persistence watermark is dirty: an edit committed to the mirror, the engine closed before the owed save ran (a debounce window, a save still retrying, a close that skipped the flush, a crash), then a re-open that re-ingests — e.g. to verify the master password by decrypting the file. The ingest wiped the edit and, worse, settled the watermark, so the loss left no trace. `scenarios/reingest-refuses-dirty-mirror.sh` reproduced it with `recycle --no-save` + the new `reingest` verb: dirty in, `recycled: 0` and `dirty=false` out. **Fix:** the engine now returns `EngineError::MirrorOwesWrite` (FFI: `MirrorOwesWrite`) and touches nothing; catching up non-destructively is reconcile's job, and discarding local data outright stays the explicit `rebuild_local_data` (which ingests into a new mirror, so the guard can't wedge the self-heal). `sync_with_disk` no longer treats an *unsigned* mirror that owes a write as fresh — it reconciles instead of ingesting.
  - **Consumer contract:** every FFI ingest route decrypts the file before the engine checks the watermark, so `MirrorOwesWrite` is only ever returned under correct key factors — a wrong password fails first, as itself (pinned by the scenario's step 3). A consumer that re-ingests to verify a password can therefore treat the refusal as "password verified; keep the mirror and flush it" when the file is unchanged since the mirror last corresponded with it.
  - **An ingest is a correspondence point, atomically.** Reading the vault from its file and replacing the mirror with it leaves the mirror owing that file nothing, so `Engine::ingest_from_kdbx` settles the watermark inside its own transaction — never a window where a committed ingest reads as dirty, so a re-ingest of the same file stays idempotent and a failed signature record afterwards leaves the mirror clean (it simply re-ingests next open). The in-memory re-ingest used to rewrite the mirror's own, possibly modified, content deliberately does *not* settle: that content may hold changes no file has seen.

- **[FIXED — `keys-ffi::open_vault_self_healing` now probes the session
  key at open] A field-protection session key rotated out from under a
  *closed* vault was invisible to every consumer, and the one signal a
  consumer did get could not distinguish "the key changed" from "the
  keystore didn't answer".** The sidecar's `SQLCipher` mirror key and its
  field-protection session key are independent. Rotate only the latter
  and the sidecar still opens, still carries a matching kdbx-state
  signature, and still answers `list` — so a consumer's skip-ingest fast
  path engages on a mirror whose every sealed blob has become
  unreadable. The seam's own doc comment recorded this as a known limit
  ("not observable at open"), pushing the detection to whatever surfaced
  first — a reveal, a merge, or a save that `?`-propagates and aborts the
  whole projection — and pushing the *remedy* onto the consumer, which
  had only an undifferentiated failure to reason from. That is the
  fail-open shape: the cheapest remedy a consumer can reach for is to
  throw away key material, and it would reach for it on evidence that
  does not distinguish a rotation from a momentarily-unreachable
  keystore. Fixed at the seam instead: `Engine::session_key_status`
  opens a sample of the sidecar's own sealed blobs under the live key and
  returns `Matches` / `Rotated` / `NoProtectedData`, with a protector
  that cannot produce a key at all surfacing as an `Err` rather than a
  status — deliberately *not* one of `is_recoverable_sidecar_failure`'s
  arms, so the transient can never route into a rebuild.
  `open_vault_self_healing` heals on `Rotated` only, and now reports
  *which* key went stale (`SidecarRebuildReason`). A vault therefore
  repairs itself at its next open with no recovery verb driven from
  above, which is what makes the consumer-side "remember to remediate
  every registered vault" bookkeeping unnecessary rather than merely
  correct. Pinned by `scenarios/se-session-key-recovery.sh` (rotation
  caught at open on a closed vault; unsealed columns and tags survive the
  repair; a conflict row sealed under the lost key is cleared rather than
  left an inert badge; and an unavailable protector fails the open closed
  with the mirror byte-identical afterwards) plus the `keys-ffi`
  integration tests `open_vault_self_healing_rebuilds_a_rotated_session_key_sidecar`
  and `open_vault_self_healing_preserves_the_sidecar_when_the_protector_is_unavailable`.

- **[FIXED — keys-engine `reconcile_peer_meta` write-if-changed] A
  content-identical peer ingest rewrote every scalar Meta `setting`
  row, so under the migration-0012 persistence watermark a no-op merge
  read as "the KDBX owes a write".** Surfaced the moment
  `dirty-watermark.sh` pinned "an identical-peer ingest must leave the
  file's bytes+mtime untouched": the save orchestrator (correctly)
  trusted the watermark, the watermark (correctly) counted the row
  writes, and the row writes were the lie — `reconcile_peer_meta`
  upserted the full merged scalar set even when the merge changed
  nothing, ~16 spurious trigger fires per ingest. Pre-watermark this
  was invisible (the verb saved unconditionally anyway); the honest
  primitive exposed it. Fixed by returning early when the merged Meta
  equals local — a no-op merge is now a no-op write, which is
  load-bearing for sync loop-safety: an orchestrator that flushed
  after every no-op ingest would churn the file's mtime and restart
  the reconcile ping-pong between two watching clients.

- **[CHARACTERISED — inherent interop limit, data-safe at the seam] An
  entry-level last-writer-wins peer that folds a concurrent field edit into
  `<History>` presents an ancestor the field-level reconcile cannot distinguish
  from a deliberate revert.** Keys reconciles an external KDBX change with a
  per-field 3-way merge, basing each field on the true common ancestor found by
  walking both sides' `<History>` (`keepass_merge::find_common_ancestor`). Most
  other KeePass clients merge at **entry granularity**: the newer-modified entry
  wins wholesale and the losing record is preserved as the most-recent history
  rung. That model cannot represent two concurrent edits to *different fields*
  of one record, so on save it linearises the two siblings — burying the other
  side's still-current edit beneath its own as a history rung (with that rung's
  original modification time intact). When such a file lands on our path,
  `find_common_ancestor` **correctly** selects the latest version shared by both
  lineages — which is now that folded edit — and the per-field merge auto-takes
  the peer's value for every field the peer moved off it. Concretely: a local
  `title` edit the peer folded reads as `local == base`, so the peer's (older,
  untouched) title is taken and the local edit reverts, with no conflict parked.
  This is **byte-and-timestamp identical** to the peer having deliberately
  edited that field back — history rungs keep their own modification times, so
  the fold leaves no anomaly — so no merge (LCA or otherwise) can tell the two
  apart, and no client-side logic can recover the edit or raise a non-spurious
  conflict. The only disambiguating signal is out-of-band causality ("did the
  peer actually observe this edit before building past it"), which exists on a
  Keys-controlled sync channel but **not** on a shared file co-edited with a
  foreign client; a file-timestamp heuristic can't separate the two and would
  re-open the mixed-clock precision hazard fixed elsewhere in these Findings.
  **The seam is data-safe:** the loss is committed by the folding peer *before*
  Keys reads the file (its current already holds the reverted value), the
  field-level reconcile merely converges to it and adds no loss, and the folded
  edit survives in `<History>`. This is **not** a regression of the
  ancestor-selection findings below — the ancestor selected here is the genuine
  latest-shared version; the *input lineage* is what the peer folded, not the
  selection. The positive half is the whole point of field-level merge: a
  **fair** peer (history honest to the true base, no fold) reconciles with both
  concurrent field edits preserved. Pinned by
  `scenarios/reconcile-lww-peer-fold.sh` — Arm A (fair peer → both edits
  survive, no conflict) guards the merge's promise; Arm B (folding peer →
  converges to the peer's folded state, no conflict) pins the accepted limit so
  any future hardening trips it consciously.

- **[FIXED] `SearchScope::AnyField` matched only the canonical columns
  (title / username / url / notes) and tag names — never
  `entry_custom_field`, so a token present only in a non-protected custom
  field's value or name was invisible to an "any field" query.** These
  fields are the extra attributes a client renders below the canonical
  four; a value parked in one (an account number, a licence key) is
  exactly what a user reaches for the search box to find, and "Any Field"
  silently couldn't. The fix ORs an `EXISTS` over `entry_custom_field`
  (both `field_name` and `value`, `COLLATE NOCASE`) into the AnyField
  clause. Protected custom fields are unaffected: they live encrypted in
  `entry_protected`, absent from `entry_custom_field` by construction, so
  the clause can't leak ciphertext or match on it — the "protected fields
  are never searched" invariant holds. `TitleOnly` / `NotesOnly` are
  unchanged. Pinned by `scenarios/search-custom-fields.sh` (value + name
  reachable, absent token still misses, survives a close+reopen — custom
  fields are re-derived from the KDBX on ingest, so the cold arm proves
  the round-trip) and the engine test
  `search_anyfield_matches_non_protected_custom_field` (which also asserts
  the value stays out of `TitleOnly`).

- **[FIXED] `group_tree`'s per-group entry counts filtered on the per-entry
  `is_recycled` flag → the same vault counted differently warm vs cold, and
  entries buried under a recycled group counted NOWHERE after a fresh
  ingest.** The flag is only re-derived from ancestry at ingest; a group
  recycle re-parents the group without cascading it. So in the live mirror a
  just-recycled group kept its count (flag still 0 — accidentally right),
  but after a `rm -rf "$VAULT.mirror"` reopen the re-derived flag (1)
  excluded those entries from their own group while the bin root never held
  them — they vanished from every count in the tree. This was the last
  flag-scoped read path; `search` / `search_by_service` /
  `entry_count_excluding_recycle_bin` had already moved to bin-subtree
  membership. For a *direct* count membership needs no clause at all — an
  entry's bin membership is definitionally its own group's, so the exclusion
  reduces to a plain per-group `COUNT(*)`: location alone attributes the
  count, the bin root counts only what sits directly in it, and a group
  recycled with its entries keeps its own count wherever it lives (subtree
  sums are the consumer's job). Pinned by `scenarios/group-counts-in-bin.sh`
  (warm + cold across a fresh ingest) and the engine tests
  `group_tree_counts_are_by_location_not_flag_{warm,cold}`.

- **[FORCING FUNCTION — keepass-core gap closed] keyhole's first keyfile-bearing
  surface forced foreign `.keyx` ingest into `keepass-core`.** Adding `--keyfile`
  / `--new-keyfile` (the first key factor beyond a password to cross the
  `keys-ffi` seam) immediately surfaced that `keepass_core::keyfile_hash`
  *refused* XML keyfiles (KeyFile v1/v2 — the `.keyx` that KeePassXC / KeePass 2
  generate by default), so a Keys-minted keyfile and a foreign one took
  different paths and a real-world keyfile vault couldn't be opened. The gap
  closed at the crate that owns the format: `keepass-core` now decodes v1
  (base64) and v2 (hex + the 4-byte SHA-256 integrity checksum) to the 32-byte
  keyfile hash verbatim, and mints v2 (`generate_keyfile_keyx_v2`), with golden
  round-trip vectors. The seam invariant `scenarios/keyfile-vault.sh` pins: a
  keyfile-keyed vault is **fail-closed without its keyfile** (absent *or* wrong →
  no unlock; the crypto is the only enforcement — there is no "needs-a-keyfile"
  flag to flip), **round-trips** across a `rm -rf "$VAULT.mirror"` fresh-ingest
  reopen, and **rekeys** to a new keyfile (old inert, new opens, content digest
  unchanged) — asserted on **both KDBX 3.1 and KDBX 4**. The v3.1 leg is reached
  by `rekey`-ing the vendored password-only fixture to *add* a keyfile, which the
  engine does without upgrading the on-disk format — proving the composite is
  format-agnostic. The keyfile factor is a client-storage concern: `keys-ffi`
  mints and consumes keyfile *bytes* and never chooses where they live (keyhole
  uses a file; it has no keychain).

- **[CHARACTERISED — seam is data-safe] No `keys-ffi` path re-keys an existing
  vault under a wrong password; the skip-ingest fast path is not a password
  check.** The seam invariant, pinned by the three `scenarios/wrong-password-*.sh`
  / `scenarios/sync-wrong-password-no-rekey.sh` scenarios: every disk-touching
  FFI op (`save_to_kdbx`, `ingest_from_kdbx`, `reconcile_*`, `ingest_peer_*`)
  `open_unlocked`s the existing file FIRST and fails closed on a wrong key,
  before any write — so a wrong password can never re-key a file that already
  exists. The mechanism keyhole characterised:
  - **The skip-ingest fast path does not verify the password.** `Session::open`
    skips ingest when the mirror's recorded `(mtime,size)` signature matches the
    kdbx on disk (the steady-state perf win — no Argon2), and that skip path
    never reads the kdbx, so the open **succeeds for ANY password** without
    verifying it. `scenarios/wrong-password-no-rekey.sh` arms that skip path
    (create + a correct-password mutation → signature matches disk), then
    opens+mutates+saves under a deliberately-wrong password. **The decisive
    result:** the open is accepted (skip, no verify) and the mutation lands in
    the mirror, but the trailing `save_to_kdbx(wrong)` **fails closed** —
    `VaultKeyRefused` (an `Internal` carrying keepass-core's text when first
    characterised) — because it must `open_unlocked(path, wrong)` the on-disk file FIRST (as the
    crypto-envelope template) and a wrong password is rejected there. The
    on-disk kdbx is left untouched: it still opens under the correct password,
    rejects the wrong one, and the wrong-password write never reaches disk.
  - **`save_to_kdbx` cannot re-key an existing kdbx.** It is open-then-reuse,
    not derive-from-password, so it cannot change a vault's password — and
    cannot even *create* a file (its `Kdbx::open` of a missing path is an IO
    error).
  - **No re-key vector for an existing vault, anywhere.**
    `scenarios/sync-wrong-password-no-rekey.sh` drives the three remaining
    disk-touching candidates under a wrong password — `ingest-peer`
    (per-device-key transport merge), `reconcile_with_disk_park_conflicts` (the
    disk-watcher path a sync write to the file triggers), and `create` on a
    fresh path — and pins that the first two **fail closed**
    (`VaultKeyRefused`), leaving both replicas openable only under the correct
    password, while only `create` on a *non-existent* path keys a vault from a
    raw, caller-supplied password. The structural reason is the open-first
    invariant above: `create_empty` is the sole entry point that keys a vault
    from a raw password, and only when there is no file to open.
  - **Consumer contract: the skip path is not a password check.** A consumer
    that relies on the signature-match skip-ingest fast path to avoid
    re-deriving the KDF does NOT thereby verify the typed password. It must
    verify the password by other means before trusting or caching it —
    otherwise it can cache an unverified (wrong) password, which then locks
    subsequent opens out and breaks any signature-mismatch path that rebuilds a
    `CompositeKey` from the cached value. Data-safety lives at the seam (the
    file is never re-keyed); the cache-correctness obligation lives in the
    consumer.
  - **Altitude.** The skip-path open accepting a wrong password is real but
    *not* fixable at this seam without a verify primitive: there is no cheap
    header-auth check (KDBX4 header HMAC needs the Argon2-derived composite key,
    so any real verify pays the KDF the skip exists to avoid). If the seam
    itself should reject a wrong password on the skip path (so every client
    inherits it), that's a `keys-ffi` `verify_password` / header-auth primitive,
    and this scenario is where it'd be gated. keyhole's adapters carry no OS
    keychain, so the consumer-side cache-verification remedy is exercised by a
    consumer's own harness, not here — hence this finding is characterised, not
    "fixed", at this seam.
  - **Also pinned:** `scenarios/wrong-password-ingest-rejected.sh` — the slow
    path (fresh ingest) DOES reject a wrong password, and its error string
    carries a stable marker a consumer's wrong-password classifier can match (so
    the UI can show "Incorrect Password"). That scenario is the canary for
    keepass-core rewording its wrong-key message out from under any consumer's
    classifier — keep the consumer's marker list in sync with the message this
    scenario asserts.

- **[FIXED] History-snapshot deletion didn't propagate cross-peer — a privacy
  gap.** Deleting one history snapshot (the "scrub this old version" action —
  e.g. removing a leaked password from an entry's history) did NOT propagate:
  after a sync the two replicas diverged on history depth forever (A=2
  snapshots, B=3), so the deleted secret lived on every other device. Surfaced
  by the `history` / `delete-history` verbs +
  `scenarios/history-delete-propagates.sh`. **Why:** the cross-peer history
  merge is *lossless* (it unions histories), so a bare local `DELETE` can't
  survive — only a `keys.history_tombstones.v1` record (which the merge prunes
  against) makes a deletion stick. Two sub-causes, both now fixed:
  - **(1, part 1)** `delete_history_at` wrote no tombstone. **Fixed**: the
    engine wrapper writes one via `keepass_merge::add_history_tombstone` (keyed
    by the record's content-hash + mtime) before dropping the row.
  - **(2, part 2)** even with the tombstone in A's custom_data, A's live entry
    equalled B's, so `ingest_peer` classified the entry **InSync and skipped it
    entirely** — the tombstone never reached B (diagnosed: B received 0
    tombstones, kept all 3 snapshots). **Fixed**: a per-shared-entry pass in
    `ingest_peer` (after `reconcile_entry_location`, orthogonal to the content
    verdict — the same "runs for every shared entry" shape) reconciles history
    tombstones via the new `keepass_merge::reconcile_history_tombstones`: it
    unions both sides' OR-sets, prunes the local entry's matching history
    records, and persists by rewriting that entry's `entry_history` rows + the
    tombstone custom_data item (a new per-entry history-rewrite helper — ingest
    only ever did a full clear+reinsert before). It reuses the canonical
    `union_history_tombstones` the disk-reconcile path uses, so the two ingest
    paths can't drift on the CRDT. Loop-safe: idempotent once both sides agree,
    and it only touches history snapshots (never a live record). The new
    `IngestPeerOutcome.history_pruned` bucket drives the save decision.
  The convergence digest is no oracle here (it deliberately excludes history),
  which is why this stayed invisible — `history-delete-propagates.sh` compares
  the snapshot sets directly across a fresh disk read and is now a full
  `run-all.sh` gate. Engine-pinned by `two_engine_history_delete_propagates`;
  `fuzz-convergence.sh`'s mix gained a deterministic `delete-history` op.
  - **Pre-commit review catch — the post-pass must reconcile the side the
    verdict arm actually persisted.** The reconcile bases on a clone of the
    pre-ingest local entry, which is right for InSync / auto-merge / held
    conflicts (the mirror still holds local's history) but WRONG for the
    conflict adopt-peer arm: there `advance_local_entry` rebuilds the entry
    from the peer's resolved copy, so basing on stale local history clobbered
    the just-adopted peer snapshots (silent cross-peer history loss + permanent
    depth divergence; privacy still held — the scrub stuck either way). Fixed by
    selecting the base per arm: the peer entry + its pool when we adopted the
    peer's value, else local. Reaching that arm needs a re-edit-after-park (a
    bare resolve snapshots the loser into history, making the next pull an
    AutoMerge, not an adopt) — pinned by
    [history-delete-conflict-adopt.sh](scenarios/history-delete-conflict-adopt.sh)
    (teeth-verified: red when the post-pass bases on local). A history-only
    propagation also now surfaces in `MergeStats.history_pruned` instead of
    reading as an all-zero `Applied`.

- **[FIXED] Quota-trim of history didn't propagate on the Engine path — the
  `quota_trim` twin of the deletion gap above.** The user-delete half (above)
  tombstones a hand-deleted snapshot, but the Engine's *quota* trim — when an
  edit pushes an entry's history past `Meta::HistoryMaxItems` /
  `HistoryMaxSize`, dropping the oldest snapshots — deleted the row from the
  mirror and wrote **no** tombstone. So a peer that hadn't trimmed yet kept the
  dropped snapshot forever: a quota-trimmed old secret living on another device
  (the lossless history merge has no "this is gone" signal of its own). The FFI
  `Vault::trim_entry_history` path already tombstoned via
  `keepass_merge::prune_history_with_tombstones`; the Engine's edit-path trim
  (`mutations::prune_history`, the single funnel every content edit routes
  through) did not — the two paths had drifted. **Fix:** `prune_history` now
  tombstones every snapshot it evicts for quota, via the shared
  `keepass_merge::add_history_tombstone` (reason `quota_trim`), keyed by the
  record's `(mtime, content-hash)` reconstructed through the **same**
  `projection::snapshot_to_entry` a peer hashes with — so the tombstone the
  trimmer writes matches the record the peer holds, no second source of truth
  for the hash. The session key needed to unwrap a dropped snapshot's protected
  fields is acquired lazily, only on the rare edit that actually evicts. The
  identical trim inside `restore_entry_from_history` tombstones the same way.
  `ingest_peer`'s existing per-entry `reconcile_entry_history_tombstones` then
  prunes the record on any peer that still holds it — no ingest change needed,
  the deletion path is already shared. **Scope note (consumer contract):** the
  owner-rows ingest path *prunes* local history against the unioned tombstone
  set; it does not union the peer's history *in* (replicas may legitimately
  differ in history depth — the convergence digest excludes history for exactly
  this reason). So the guarantee the tombstone delivers is *privacy* — the
  trimmed snapshot is purged from every replica that held it — not full depth
  equality. Pinned by
  [history-quota-trim-propagates.sh](scenarios/history-quota-trim-propagates.sh)
  (RED before the fix: the trimmed snapshot still lived on the peer; new
  `set-history-max` verb arms the cap) + engine
  `two_engine_history_quota_trim_propagates`, both across a fresh disk read.
  **Superseded 2026-12-18** by "A copy's own history cap deleted history on
  every copy" below: the edit and restore trims no longer tombstone. The
  scenario and test still pass, because both copies there hold the same cap,
  so the peer's trim after the merge drops and tombstones the same version.

- **[FIXED] `ingest_peer` ignored vault Meta → a recycle-bin toggle diverged
  replicas permanently (digest-visible).** The owner-rows peer-sync path
  reconciled entries, groups, resolution records and (since the icon finding
  below) the custom-icon pool, but never the scalar `Meta` facets. So toggling
  the recycle bin on one peer left the other untouched, and since the
  convergence digest covers `recycle_bin_enabled` + the bin pointer, the two
  replicas' digests split and never re-converged — a "stuck out of sync" a
  2-Mac soak would otherwise chase for an afternoon (the fuzzer never toggles
  the bin, so it was a blind spot). Two sub-causes: (1) `set_recycle_bin` never
  stamped `recycle_bin_changed`, so there was no LWW arbiter; (2) `ingest_peer`
  had no meta reconcile at all. **Fix:** stamp `recycle_bin_changed` on every
  toggle, and add `ingest::reconcile_peer_meta` — LWW the scalar facets via
  the shared `keepass_merge::merge_meta_scalars` (one rule-set for the
  peer-sync and disk-reconcile paths), persisting via a new scalar-only
  `meta::write_meta_scalars` (the full `write_meta` plain-inserts the
  custom-data/icon list tables and would duplicate resolution rows mid-ingest —
  a regression the fuzzer caught). Proven by
  `scenarios/meta-recycle-bin-converges.sh` (one-sided adopt + LWW, across a
  fresh disk read) + engine `two_engine_recycle_bin_meta_converges`. Needs
  keepass-core (the `merge_meta_scalars` export) to land first. The other
  scalar facets (db name/description, history caps) ride the same reconcile.

- **[FIXED] custom-icon pool not unioned on `ingest_peer` → dangling icon
  reference (digest-blind).** The last 5c sliver. When a peer adds a custom
  icon to a shared entry, the entry's content-addressed `custom_icon_uuid`
  rides the normal content merge and propagates — but the icon BYTES live in
  a separate vault-level pool (`meta_custom_icon`), and `ingest_peer` never
  unioned it. So the adopting replica was left with a reference to an icon
  whose bytes it didn't have. The convergence digest covers the icon *ref*
  but not the pool bytes, so both replicas' digests matched the instant the
  ref propagated — the oracle was blind to the dangling blob (the same class
  of gap the attachment-pool union closed for 5c attachments). Surfaced by a
  new keyhole scenario reading the pool directly across a fresh disk read.
  **Fix:** `ingest::union_peer_custom_icons` — a grow-only `INSERT OR IGNORE`
  of the peer's `meta.custom_icons` into the local pool at the ingest tail
  (alongside `union_peer_tombstones`); keyed by the content-addressed uuid, so
  a present uuid carries identical bytes and only genuinely-new icons land. New
  keyhole verbs `add-custom-icon` / `custom-icon-bytes`; proven by
  `scenarios/custom-icon-cross-peer.sh` (RED before the fix) + engine
  `two_engine_custom_icon_pool_unions` (teeth-checked: both go red with the
  union removed).

- **[FIXED] Fuzzer pickers read `$RANDOM` inside `$(...)` — not
  replayable.** Surfaced by the new double-run replay harness
  (`fuzz-replay-determinism.sh`) during task #29. The target pickers
  (`random_entry` / `random_group` / `random_movable_group`) selected with
  `awk -v r=$((RANDOM))` *inside* a `$(...)` command substitution. bash
  reseeds a **subshell's** `$RANDOM` with run-varying entropy (verified:
  main-shell draws identical across runs, subshell draws differ), so
  `$(...)`-based selection was never reproducible — it silently desynced
  the whole op stream, which is why a hand-reproducible bug could go
  unhit across a 60×40 soak. **Fix:** pickers select via a deterministic
  `pick_idx(n, salt, SEED)` (main-shell op counter, never subshell
  `$RANDOM`) against a UUID-sorted list, with a per-call salt so two picks
  in one mutate (op 9's source+dest) don't collapse; `resolve_all` chooses
  its side by a cksum of `(uuid, $AT)`. This removed a whole class of desync
  but did NOT by itself make the fuzzer replayable — one more instance of
  the *same* trap survived (the per-device op count, also a `$(…)` subshell
  draw); see the cross-run replay residual finding below, now [FIXED]. (It's
  the class of bug task #28's "audit HashMap order" was meant to catch but
  didn't — the headline source was in bash, not the engine.)

- **[FIXED] Fuzzer cross-run replay residual (task #33) — the per-device op
  count was drawn in a `$(seq …)` subshell.** After create-uuid pinning
  (task #29) + the subshell-`$RANDOM` *picker* fix above, two same-seed runs
  STILL diverged intermittently — flaky even at one round (2 fails + 1 pass
  over three back-to-back `fuzz-replay-determinism.sh` runs; symptom: an extra
  `g-$n` group, i.e. an op-7 `create-group` that fired in one run but not the
  other, plus trailing op-target drift). **Mechanism:** the same
  subshell-`$RANDOM` trap as the pickers, one rung up. Each round drew the
  number of "offline" edits per device as `for _ in $(seq 1 $((RANDOM %
  3 + 1)))` — and `$((RANDOM % 3 + 1))` is evaluated *inside* the `$(seq …)`
  command-substitution subshell, which bash reseeds with run-varying entropy.
  So the **count** of mutations per device per round varied run-to-run (an
  extra op → an extra `g-$n` group → cascading op-target drift), and the draw
  didn't even advance the deterministic main-shell stream. Reproduced
  byte-for-byte: a 5-process `bash -c` harness showed the subshell draw
  yielding `x`/`xx`/`xxx` across runs while a main-shell assignment yielded a
  constant. **Fix:** draw the count in the **main shell** first
  (`na=$((RANDOM % 3 + 1)); for _ in $(seq 1 "$na"); …`), a pure function of
  the seeded stream. Within each run both peers always converged (the
  convergence oracle was 30/30 green throughout), so this was purely a
  reproducibility gap, never a convergence bug. **Now solid:**
  `fuzz-replay-determinism.sh` was promoted to a full multi-round, multi-seed
  gate (seeds 42/43/777 × 6 rounds, byte-for-byte) and **re-included in
  `run-all.sh`**; soaked 18/18 across seeds {42,43,777,115,179,7} × rounds
  {1,6,20} and 12/12 at one round, with convergence still 240/240 green over
  the new op stream. The general trap is in `reference_bash_subshell_random`.

- **[FIXED] The replay-determinism harness swallowed the inner fuzzer's
  evidence.** `fuzz-replay-determinism.sh` ran each `fuzz-convergence.sh`
  replay with `>/dev/null` under `set -e`, so when the inner fuzzer's
  convergence/parity oracle fired (a `fail()` — digest divergence, held-
  conflict set differs, contended edit didn't park) the harness exited
  non-zero with **no output at all**: the failing seed's line never printed,
  the `fail()` dump (both devices' `list` / `list-groups` / `inspect`) and the
  `artefacts preserved in: …` path were discarded, and `set -e` aborted before
  later seeds in the sweep could run. The CI line `FAILED:
  fuzz-replay-determinism.sh` thus carried zero signal about *which* seed or
  *which* oracle. **Fix:** capture each run's stdout+stderr to a per-run log
  and, on failure, print it indented under a seed-named header and `return`
  non-zero (so the sweep continues instead of `set -e` aborting). This is the
  instrument for the non-replayable convergence catches below: it does NOT add
  retry/tolerance — a red is still a real catch — it just stops the gate from
  hiding the catch. (Surfaced when an intermittent seed-777 convergence catch
  reddened `main` with an empty log; same seed green on the immediately prior
  build of the identical tree.)

- **[FIXED] `fuzz-attachments.sh` was not replayable from its seed (the same
  subshell-`$RANDOM` trap, never migrated).** The attachment fuzzer's header
  claimed "seeded random", but both its entry picker (`awk -v r=$((RANDOM))`
  evaluated inside `e="$(random_entry …)"`) and its per-device op count
  (`$(seq 1 $((RANDOM % 3 + 1)))`) drew `$RANDOM` inside a subshell — the exact
  two traps `fuzz-convergence.sh` was fixed away from (the picker fix and the
  op-count residual above), never applied to its attachment twin. Verified
  latent: two runs of seed 777 produced 26 vs 25 ops with different targets.
  **Fix (prophylactic — found by auditing `grep -rn '\$RANDOM' scenarios/`, not
  by a failure):** the picker selects via a deterministic main-shell counter
  (`pick_idx`) against the title-sorted list, and the count is drawn in the
  main shell first — mirroring the convergence fuzzer. After: the canonical
  (op, entry-position, attachment) stream is byte-identical across two seed-777
  runs; functional soak stayed green over {42,43,777,115,179,7} × {1,6,20}.
  `fuzz-attachments` has no replay twin gating it, so this was a latent hole (a
  failing run couldn't be replayed), not a live red. **Lesson reinforced: any
  `$RANDOM` reached through `$(...)`/`$(seq …)` is the bug — audit every
  seeded scenario, not just the one a failure points at.**

- **[FIXED] Finding #10 — a dissolved conflict left a ghost badge
  (`parked_conflict_uuids` reported a conflict `held_conflict_payload`
  considered gone).** Surfaced by the hardened fuzzer (parity oracle;
  intermittent — seeds 777, 115, 179 across sweeps). **Mechanism:**
  `held_conflict_payload` (`reconcile.rs:402`) self-heals — when a
  parked entry's stored peer value no longer conflicts with local it
  `drop_conflict_rows` and skips. So a conflict row that *dissolved*
  (local converged to the stored peer value with no ingest arm clearing
  it) lingered until a resolver-open ran that lazy heal, while the cheap
  badge query (`SELECT DISTINCT entry_uuid FROM conflict_entry`) counted
  it immediately → a phantom badge / dead resolver entry. **Isolated
  deterministically by hand** (the fuzzer catch is non-replayable — see
  below): park a clash, then *locally edit* the entry to match the
  parked peer value (no resolve, no re-ingest) → badge stays, resolver
  says gone (`scenarios/conflict-stale-badge-on-local-edit.sh`; read the
  badge with `list-conflicts` ONLY — `show-conflict` triggers the heal
  and erases the evidence).
  - **First fix attempt was wrong** (caught by the pre-land review): a
    blanket `drop_conflict_rows` in `bump_modified` is owner-AGNOSTIC, so
    a local edit toward peer B also wiped peer C's still-unresolved row
    (multi-peer over-clear; guard: `conflict-multipeer-no-overclear.sh`).
  - **Fix (shipped — dissolve-reconciliation):**
    `reconcile::reconcile_conflict_rows(engine, entry)` restores the
    invariant "a `conflict_entry(owner,E)` row exists iff E is present
    locally AND still genuinely diverges from that owner's stored value":
    E gone → drop all of E's rows (covers Finding #11); else per owner,
    re-run the same merge-check the resolver uses and drop only the
    *dissolved* owners (owner-scoped `drop_conflict_rows_for_owner`),
    leaving still-divergent peers parked. Called at three sites:
    post-edit (every content-mutation `Engine` wrapper), post-delete
    (`delete_entry`/`recycle_entry`), and post-ingest
    (`reconcile_all_conflict_rows` sweep at the tail of `Engine::ingest_peer`,
    catching a sync that dissolves a *different* owner's conflict). The
    badge stays a trivial `SELECT` — reconciliation is on the write side
    and is a cheap "any rows?" no-op for non-conflicted entries; only an
    entry actually in conflict pays the projection + per-owner merge.
  - **e2e-pinned (task #31, the post-ingest site):**
    `scenarios/conflict-postingest-sweep-different-owner.sh` drives the
    different-owner case end-to-end through keyhole — hub parks vs p1/p2/p3,
    then adopts p1's propagated resolution (hub → p1's value), which the
    owner-scoped ingest arm only clears for p1; the sweep must additionally
    dissolve p2 (which held the same value) while keeping the genuinely
    divergent p3. A fourth peer keeps the entry badged throughout, so the
    owner-agnostic badge is blind to whether p2 was swept — the assertion
    needs the new `conflict-owners <vault> <entry>` verb (a pure `SELECT`,
    so reading it doesn't trigger the lazy heal and the eager drop is what's
    proven). Surfaced `keys-engine::Engine::conflict_owners` →
    `keys-ffi::Engine::conflict_owners` (the per-owner companion to
    `entries_with_parked_conflict`). Teeth verified: with the sweep removed
    the scenario goes red (`owners=[p2, p3]`, same badge).
  - **NB the fuzzer catch was never replayable** (the root group +
    recycle-bin uuids are minted in `Vault::create_empty`, *outside* the
    engine's seeded `UuidSource`, so they stay random per run; seeds
    777/115/179 each failed once and passed ≥13× on isolated rerun). The
    fix is validated by the deterministic hand-repros + full suite +
    fuzz soak, not by re-catching it in the fuzzer. Truly replayable
    fuzzing still needs the `Vault::create_empty` ids pinned (keepass-core
    follow-up) — the last non-determinism source.

- **[FIXED] Finding #11 — `delete_entry`/`recycle_entry` orphaned
  `conflict_entry` rows → ghost badge for a deleted entry** (pre-existing;
  surfaced by the Finding #10 review). No FK cascade onto `conflict_entry`,
  so removing an entry left its parked rows behind. Fixed for free by the
  #10 dissolve-reconciliation: "entry gone locally → drop all its rows."
  Proven by `scenarios/conflict-delete-clears-badge.sh`.
  - **Cascade-path follow-on:** the dissolve-reconciliation helper covers
    "entry gone → drop its rows", but each delete *site* must call it. The
    single-entry sites (`delete_entry`/`recycle_entry`) did; `delete_group`
    cascade-deletes its descendant entries inside its own transaction and
    initially did not, so a conflicted entry removed via its group's
    deletion kept the same ghost badge until the next post-ingest sweep
    (`reconcile_all_conflict_rows`) or resolver-open lazily healed it.
    `delete_group` now reconciles each cascade-deleted entry after the
    cascade commits — matching `empty_recycle_bin`, which composes the same
    delete primitives and already reconciled. Proven by
    `scenarios/conflict-group-delete-clears-badge.sh`.

- **[FIXED] Finding #12 — attachment classify asymmetry → cross-peer
  conflict-set divergence** (pre-existing; surfaced by the parity oracle
  during the #10/#11 soak, fuzz seed 43, intermittent). An attachment
  divergence (`att-1` RemoteOnly) classified as a CONFLICT from peer A's
  side but was NOT parked on peer B, so the two peers' conflict sets
  differed — one badged it, the other didn't (Bug-D class). It was a
  *genuine live* conflict (`show-conflict` returned a payload), not a
  dissolved ghost, so it sat **outside** the #10/#11 reconcile fix (which
  correctly leaves live conflicts parked). Root cause was in
  `keepass_merge::find_common_ancestor` (the LCA selection that feeds
  `classify`): the pair-selection tiebreak was
  `(min(local,remote) rank, local_mtime, local_rank)` — its `local_*`
  tail flipped under argument swap, so two same-second shared generations
  on opposite sides resolved to different ancestors depending on which
  peer ran `classify` first, and the attachment facet then classified
  asymmetrically. Same family as Finding #8's LCA work, on attachments.
  **Fix** (keepass-core PR #227, keepass-merge): made the key symmetric —
  `(min rank, max rank, matched content hash)`, every component
  order-independent (the pair only scores when the two sides' content
  hashes are equal). mtime dropped from selection entirely (it was only
  ever the now-removed tiebreak); the floored-mtime `KEYS_DEBUG_LCA` dump
  computes it on the fly. Guarded by `lca_is_symmetric_under_argument_swap`
  (asserts the matched content hash, the real selection key, is identical
  under swap) plus the convergence fuzzer. Verified: 480 fuzz rounds
  (12 seeds × 40), including the original seed 43, converge; keepass-merge's
  203 tests pass.

- **[FIXED] Finding #9 — `resolved_at` was stamped from the system
  clock, not the injected engine clock, so under a pinned clock every
  later conflict on a resolved entry was silently suppressed.**
  Surfaced by the hardened convergence fuzzer (`fuzz-convergence.sh`,
  `FUZZ_SEED=99`) once it was made to (a) sync symmetrically — both
  peers ingest before anyone resolves — and (b) pin every stamp via
  `--at`. Symptom: a genuine attachment clash on a previously-resolved
  entry failed to park (silent divergence — each side kept its own
  bytes, no badge), or parked but the resolution never propagated
  (ghost badge on the peer). The single-shot
  `attachment-both-sided-park.sh` passes, so the trigger was the
  *prior resolution*, not attachment handling.
  - **Root cause (via `KEYS_DEBUG_ADOPTION=1`):** `branch=local-holds`
    fired because `local_res` was real-now (`2026-…`) while the pinned
    edits were at the `--at` instant. `apply_conflict_resolution`
    (`conflict_resolution.rs`) stamped the `keys.conflict_resolutions.v1`
    record's `resolved_at` with `chrono::Utc::now()`. The
    resolved-since gate in `ingest_peer` (`edited_after(peer_mtime,
    local_resolved_at)`) then saw every pinned-time edit as *older*
    than the resolution, so `local_resolution_holds` stayed true and
    suppressed the new conflict. A clock-threading miss from the
    controllable-clock slice — the mutation path was threaded, the
    resolution path wasn't.
  - **Fix:** route `resolved_at` through the engine clock —
    `let now = engine.now()` (new `Engine::now() -> DateTime<Utc>`,
    `= self.clock.now()`) instead of `chrono::Utc::now()`.
    **Production (`SystemClock`) is byte-for-byte unchanged**
    (`engine.now()` == `Utc::now()`); only clock-injected test/fuzz
    engines are affected. Proven by
    `scenarios/conflict-resolved-facet-isolation.sh` (the deterministic
    red → green) and the hardened fuzzer (seeds 1 + 99 went red →
    green). Headless analogue of soak Bug D at multi-round scale.

- **[FIXED] DATA LOSS: recycle silently permanent-deleted on any vault
  without a bin group — keys-engine diverged from keepass-core.** Fix
  landed: `keys-engine::recycle_entry` now lazy-creates the bin when the
  flag is enabled (`create_recycle_bin_group`, mirrors keepass-core's
  `find_or_create_recycle_bin`); new Keys vaults default the bin to
  *enabled* (`keys-ffi Vault::create_empty`). Proven by
  `scenarios/recycle-persists.sh` + `scenarios/default-recycle-bin.sh`
  and keys-engine `recycle_entry_enabled_without_bin_lazy_creates…` /
  `…_disabled_without_bin_hard_deletes…`. Every client inherits it on its
  next FFI rebuild — no consumer-side change needed. Original diagnosis
  below for the record:
  - `keepass-core::Kdbx::recycle_entry` (the canonical KDBX model,
    `KeepassCore/.../kdbx.rs:1805`) hard-deletes **only when
    `!enabled && uuid.is_none()`**; otherwise it lazy-creates the bin
    (`find_or_create_recycle_bin`, `kdbx.rs:1927`) and soft-recycles.
  - `keys-engine::recycle_entry` (the SQLite mirror the GUI drives,
    `KeysCore/.../mutations.rs:932`) hard-deletes whenever no
    `is_recycle_bin = 1` group exists, **ignores the `enabled` flag, and
    never lazy-creates.** So it contradicts the model layer's deliberate
    semantics.
  - keys-engine only marks a group `is_recycle_bin = 1` from an ingested
    KDBX that already has one. A fresh Keys/keepassxc vault has none →
    **the first "Move to Trash" is a permanent, tombstoned delete** with
    no recoverable copy. Not an edge case: every new vault until a bin
    exists.
  - **Consumer impact:** any consumer that surfaces `recycle_entry` under a
    "trash"/recoverable label trusts the seam to soft-delete — so this
    divergence silently breaks a recoverability contract the consumer can't
    see, on every vault until a bin exists.
  - **Fix (preferred):** port keepass-core's logic into keys-engine
    `recycle_entry` — when no bin group exists and the bin is enabled,
    lazy-create the "Recycle Bin" group (icon 43, auto-type/search off,
    mark `is_recycle_bin = 1`, stamp meta) then soft-recycle; hard-delete
    only when genuinely disabled. Fixes every client at once; save-to-kdbx
    must serialise the new group + `RecycleBinUUID` (verify on impl).
  - **Open product decision:** should new *Keys* vaults default the bin to
    *enabled*? If they default disabled, even the fix leaves fresh-vault
    deletes permanent while the UI says "trash" — so either default-enable
    at creation or branch the UI on the flag.

- **[FIXED] restore left the entry IN the bin group.**
  `keys-engine::restore_entry` cleared `is_recycled` but never touched
  `group_uuid`, so a "restored" entry still sat in the Trash for every
  group-scoped view and every other KDBX client. Found by
  `scenarios/restore-leaves-bin.sh` going red on its first run (the
  suspicion was recorded in the backlog when the recycle verbs landed).
  Root cause one layer deeper: the engine's mirror had **no
  `previous_parent_uuid` column at all** — KDBX 4.1's
  `<PreviousParentGroup>` was silently dropped on ingest and stripped
  from every save (a round-trip fidelity bug affecting other clients'
  data, not just restore). Fix: migration 0008 adds the column;
  ingest/projection round-trip it; `recycle_entry` / `move_entry`
  record the source group; `restore_entry` returns the entry to its
  recorded previous parent (root when absent/deleted, matching
  KeePassXC). Proven across reopen incl. the subfolder round-trip.

- **[HELD — invariant pinned] mutation and relocation are orthogonal.** An edit to a recycled entry applies *in place* in the bin: the entry stays in the bin group and stays recycled, and its recorded `PreviousParentGroup` survives (restore still returns it to its origin). Only the explicit `restore` verb relocates. The seam already held this; these are guards. `scenarios/edit-recycled-stays-in-bin.sh` drives title / custom field / tags / attachment edits on both a cold (re-ingested) and a warm mirror and checks each from a fresh ingest of the KDBX; it goes red against the relocate-on-edit mutant recorded in its header. `keys-engine/tests/mutations.rs` (`edits_to_a_recycled_entry_apply_in_place_in_the_bin`) pins the same for the `save_entry` + `attach_file` funnel across a KDBX write, reopen and re-ingest into a fresh engine. Consumer contract: a frontend that wants "edit implies restore" must call `restore_entry` explicitly; no engine write verb does it implicitly. Interop: in KDBX the bin is an ordinary group, so an in-bin edit is format-legal, and a foreign client's in-bin edit round-trips with the origin intact.

- **[FIXED] convergence divergence under rapid re-edit around a
  resolution — found by `scenarios/fuzz-convergence.sh`.** Two replicas
  under seeded concurrent entry create/edit/delete + park/resolve/sync
  rounds intermittently ended a round with different content digests,
  or with one side re-parking a conflict whose resolution record it
  should have adopted. **Fix (30/30 soak runs green; fuzzer now a CI
  gate in `run-all.sh`):** every KDBX serialisation of a timestamp is
  second-precision (our encoder writes ISO-8601 `SecondsFormat::Secs`
  for 3.1 *and* 4.x; KDBX4's native base64 form is i64 seconds — so
  the quantisation is version-independent), and the millisecond
  precision existed only in the SQLite mirror. The projection now
  floors times to seconds (`projection::ms_to_dt`) so a projected
  vault equals what a save → load round-trip produces, and
  `resolution_times` floors `resolved_at` to match — making every
  merge/adoption decision a **pure function of disk-serialised
  (synced) bytes** that both peers compute identically. Same-second
  ties resolve deterministically (resolution wins; edit-vs-delete
  ties keep the documented delete-wins rule). Original evidence
  (env `KEYS_DEBUG_ADOPTION=1` instruments
  `keys-engine/src/ingest.rs`):
  - The same edit reads as `…T14:16:23.677Z` from the local mirror
    (millisecond precision) but `…T14:16:23Z` from the peer's KDBX
    (XML times floor to seconds). Every `edited_after` guard in the
    adoption logic mixes the two precisions, so supersession decisions
    wobble by up to a second — same-second races the manual 2-Mac soak
    can never produce, but real sync absolutely can.
  - The "fresh local edit re-opens a resolved conflict" rule (design
    §5.3, correct in isolation) interleaves with that wobble across
    rounds until the replicas silently disagree (digest mismatch with
    no held conflict on either side — the worst outcome class).
  - Repro: `FUZZ_ROUNDS=8 scenarios/fuzz-convergence.sh` fails roughly
    1 run in 2–10; on failure both vaults + mirrors are preserved
    under `$TMPDIR/keyhole-fuzz-failure-*` (replay caveat: mirrors are
    post-failure state — instrument live instead).
  - Likely fix direction: floor mirror-side mtimes to seconds (or
    carry sub-second into the comparison consistently) wherever they
    are compared against KDBX-derived times, and make adoption match
    on the resolved *values* (content hash) rather than time alone.
  - Related (LOW, adversarial-review catch, deferred with 5d):
    cross-peer adoption (`advance_local_entry`) takes the peer's
    `previous_parent_uuid` wholesale while location reconciliation is
    otherwise deferred — fold proper previous-parent merge rules into
    the 5d work.

- **[FIXED] ghost conflict badge: a dissolved held conflict never
  cleared — found by the fuzz soak that validated the Finding #4 fix.**
  When a held conflict's values converged out-of-band (local edited to
  match the peer, or a peer's resolution record synced in),
  `held_conflict_payload` correctly returned `None` ("no conflict
  remains") but left the `conflict_*` owner rows — so
  `entries_with_parked_conflict` re-reported the entry on every read,
  forever: a resolver that opens to nothing and a badge that never
  clears (in the GUI, plausibly kin to the soak's dead-resolver
  sightings). Fix: resolver-open now drops the stale rows for any
  candidate whose rebuilt merge yields no conflict and walks on to the
  next genuinely-held entry, so `None` means "nothing left to
  resolve". Pinned by keys-engine
  `dissolved_held_conflict_clears_badge_at_resolver_open`.

- **[FIXED — every mirror↔file crossing now gates on vault identity] Reconcile had no notion of "this file is a different vault", and the write paths none either.** The disk-watcher reconcile (`reconcile_with_disk_park_conflicts`, and `sync_with_disk` above it) and the peer-blob ingest merged whatever decrypted at the path into the mirror without checking it was the same vault; save and re-key wrote the mirror over whatever decrypted there. Nothing refused the stranger by design. On ingest, one whose groups/entries hang off its own root died mid-merge on a foreign-key violation (rolled back, so the mirror survived, but surfaced as an opaque `Internal` error no consumer can act on), and one with nothing under its root (a fresh root-only database) "reconciled" as `NoChange` — silently accepted as this vault's file. On write, an engine already open when the file was swapped (the window before its watcher fires) simply overwrote the other vault. Fix: one primitive, `Engine::ensure_same_vault`, compares a vault's root-group UUID — the vault's identity, under the rule `verify_vault_identity` also applies (now shared as `keys_engine::identity::is_same_vault`) — against the mirror's root read straight from SQLite (no projection, so the verdict stays definite when projecting would fail, e.g. under a rotated session key). `Engine::ingest_peer` runs it on every peer (the choke point the disk, peer-blob and in-memory peer paths share) before the ingest transaction opens; keys-ffi's save and re-key run it on the file at the path — which they open as the envelope template — under the same engine lock as the write (covering `sync_with_disk`'s write-back too). The engine-level `save_to_kdbx` / `rekey_to_kdbx` stay template-agnostic (any envelope shell is valid; its contents are replaced wholesale), so the write gate lives with the caller that knows the template is the file at the path. A mismatch is the named `EngineError::VaultIdentityMismatch { expected, found }` (keys-ffi: `VaultIdentityMismatch`, carrying only the offered file's root UUID: this vault's own is never rendered, since whoever offered the file may not have unlocked this vault), raised only after the file decrypted, and all-or-nothing: no merge, no signature recorded, no bytes written. Consumer contract: surface it and offer a re-point (gated on `verify_vault_identity`); don't retry — saves keep refusing until the vault is re-pointed, so the other vault's file can't be overwritten, and the owed edit stays in the mirror to land on the right file. The shared rule never matches a nil root — a nil root is no identity to vouch for a file — so a vault whose KDBX carries no root `<UUID>` (keepass-core decodes an absent one as nil; mainstream KeePass writers always emit one) could no longer reconcile or save; it is now given an identity instead (next finding). Pinned by `scenarios/reconcile-refuses-different-vault.sh` (disk swap + peer blob + save + re-key — the write arm opened via `KEYHOLE_SKIP_OPEN_SYNC`, modelling the already-open engine — mirror and file byte-checked, the owed edit landing on A's own file across a fresh re-ingest, plus the same-vault external-edit control), keys-engine `reconcile_vault_identity.rs` (incl. the root-only `NoChange` shape keyhole's bin-minting `create` can't build, and the rotated-session-key ordering) and keys-ffi `sync_vault_identity.rs` (sync / peer / save / re-key). Still open: `sync_with_disk`'s fresh-ingest branch (no recorded signature), a direct `ingest_from_kdbx`, and `open_vault_self_healing`'s sidecar rebuild all replace a mirror (owed edits included) from whatever decrypts at the path without an identity check; and the write gate reads the file at the path before the (slow) unlock, so a swap landing between that read and the atomic rename is a residual window.

- **[FIXED — a vault file's identity is never nil: a nil root takes a stamped one] Once every mirror↔file crossing gated on vault identity, a vault file with no root `<UUID>` could be opened but never saved, synced or re-keyed.** A nil root never matches (two files that both lack one are not thereby the same vault), so every write was refused with a `VaultIdentityMismatch` that named the right file as a stranger. Fix: one primitive, `keys_engine::identity::file_identity` — a file's root-group UUID, or, when the root is nil, the UUID `stamped_root_uuid` derives from its outer-header master seed. Every reader of a vault file takes the identity from there: `ingest_from_kdbx` stamps it into the mirror, the disk / peer-blob reconcile assigns it to the vault it merges, and the writers' gate and `verify_vault_identity` compare it — so all of them stay on the one strict `is_same_vault` rule and agree by construction (a reconcile of the unchanged stamped-from file, e.g. after an mtime-only touch, is the same vault; any other nil-root file has a different seed and is refused). A stamped ingest leaves the watermark owing a write, since the file lacks the identity until the mirror is written back; the post-ingest signature recorder (`record_ingested_kdbx_signature`, used by keys-ffi's ingest and self-heal rebuild) records the signature without settling, so the owe survives to the consumer's flush. The derivation is deterministic, so every device ingesting the same unstamped bytes mints the same identity. Consumer contract: nothing new to handle — a stamped open reads dirty, and the ordinary flush-iff-dirty orchestration writes the identity. Residual: the seed changes on every save, so a writer that keeps dropping the root `<UUID>` and rewrites the file before the stamp lands (or after it, dropping it again) leaves a nil root under a new seed, which reads as a different vault — saves refuse and the mirror keeps the owed edits; recovery is purging the local mirror (`purge_vault_local_data`) and re-ingesting, which discards the owed edits — a consumer should confirm before it does. Pinned by `scenarios/nil-root-stamped-identity.sh` (owed-then-flushed, deterministic across copies, a touch-only reconcile of the unflushed file, clean re-ingest, relink verify, a different nil-root vault refused by reconcile / save / re-key with bytes untouched; red on the pre-fix engine at the owed-write check), keys-ffi `stamp_nil_root_identity.rs` and the `identity` unit tests.

- **[FIXED — history is a lossless union once the live entries merge] History born on one replica after a fork never reached the other through `ingest_peer`, and the replicas' histories diverged for good.** The owner-rows ingest adopted a peer's newer fields (classify's auto-merge result carries local's history unchanged) but folded none of the peer's snapshots in; outside a conflict resolution, the per-entry history pass only reconciled tombstones. The receiver kept no record of the versions it never held, not even its own pre-adoption one, so a previous password was recoverable only on the replica that made the edit. History-only changes (the live values already agree) also read as `NoChange`, so nothing reached the file. The convergence digest excludes history by design, so convergence checks passed. Fix: once local's live entry incorporates the peer's version (`InSync`, auto-merged, or adopted), `ingest_peer` folds the peer's history in via `keepass_merge::fold_entry_history`: a union that honours both sides' `keys.history_tombstones.v1`, then trimmed to the converged history caps by `prune_history_with_tombstones`, which leaves `quota_trim` tombstones so the save path's own truncation can't be re-added on the next pull. An auto-merge that moves local to a new version also snapshots local's pre-merge state, as the disk-merge apply path does; this dedups into the peer's copy of the same version in the usual one-sided case. Any history change counts in `history_pruned`, so the reconcile reports `Applied` and the caller saves. Every history row write now also stores the bytes of the attachments the snapshot references: a snapshot keeps only their SHA-256 and projection resolves it against the blob table, so a folded version whose bytes no live attachment shares used to project attachment-less, stop matching its twin, and be re-folded (and re-saved) on every pull. The converged steady state (identical histories, no tombstones, within the cap) is detected by a direct comparison and skips the fold, so a no-op pull doesn't hash every snapshot. Two guards keep this from corrupting ancestor discovery (classify matches ancestors by content across each side's history): a **held** conflict does not fold, because the peer's intermediate versions would become a false, later common ancestor against which a non-clashing peer edit reads as local's and is silently reverted when the clash dissolves; and the pre-merge snapshot is skipped when the merge leaves the version unchanged (peer behind, or an icon-only change), since a copy of the live version in history would let a peer read this replica's current version as an ancestor and drop a genuine conflict (it is also skipped when either side already records that version under another mtime). Pinned by `scenarios/history-propagates-after-fork.sh` (both directions, concurrent non-clashing edits over pre-fork history, and a peer-only history attachment that must settle after one pull; red on the pre-fix engine with an empty receiver history), `scenarios/held-conflict-history-no-false-ancestor.sh` (red with an unconditional fold, which loses the peer's title edit), the tightened `scenarios/history-quota-trim-propagates.sh` (the replicas now agree on `{v1, v2}`), keys-engine `two_engine_history_created_after_fork_propagates` (incl. the history-only `Applied`) and the `ingest_peer_tests` history-fold units.

- **[FIXED — migration 0013: a held conflict's peer row is the peer's whole entry] The resolver's rebuilt "theirs" was assembled facet by facet, so every facet the row didn't store was decided wrongly on resolve.** A held conflict stores the peer's version as an owner-keyed `conflict_entry` row, and the resolver merges local against the entry rebuilt from it. The row stored standard fields, protected and plain custom fields and icon (0007) plus attachments (0009, Finding #7), but not tags, `<CustomData>` or `<History>`. Three consequences: resolving in local's favour recorded the rejected peer version in history without its tags; with no peer history the rebuilt entry shared no ancestor with local, so `classify_tags` fell back to a union and a tag the peer deleted after the fork survived a choose-remote resolution; and the peer's tag / attachment / history tombstones never reached the resolve-time merge. Adding tags alone made it worse (a union with the peer's tags resurrects a tag deleted locally after the fork, and keep-local gains it), which is why this is fixed as a primitive rather than a fourth facet. Fix: the row is now one record per `(owner, entry)`, the peer's live version plus each history version in the existing `entry_history` snapshot shape (protected values sealed under the session key, attachments by sha into the shared blob pool, with a plain `conflict_entry_blob_ref` list as the pool GC's root). `conflict_rows::write_peer_entry` is its only writer and `conflict_rows::reconstruct_peer_entry` its only reader, rebuilding through the same `snapshot_to_entry` that projects history, so a facet added to the snapshot shape reaches peer rows with no further change. History snapshots now also project their icon (the shape always recorded it; projection dropped it), and the snapshot shape skips a dangling attachment ref instead of recording the sha of empty bytes (which resolved against any zero-byte blob as a present, empty attachment). The entry's location stays out of the row by design: it reconciles apart from the content verdict, and the resolver splices "theirs" into local's placement, local's placement stamps (`<LocationChanged>`, previous parent) included, so a merge that takes the peer's entry whole doesn't clear them. **Consequence for dissolve:** with the peer's history present, the dissolve check's merge against local is a true 3-way, so a row can merge clean while still carrying the peer's non-clashing changes (local never took them while the conflict was held). "Merges clean" therefore no longer means "nothing left to adopt": a dissolve that would change local now lands that clean merge, exactly as a clean pull would, before dropping the row (`reconcile::settle_entry_rows`); dropping it bare stranded the peer's edit, and for the disk-file peer local's next save overwrote the only other copy. Pinned by `scenarios/conflict-dissolve-adopts-peer-changes.sh` (a peer title edit riding on a username clash lands once local converges on the username; red with a bare drop). Rows parked under the old shape are dropped by the migration, since they can't be re-sealed in SQL. A row from a peer replica with its own store re-parks on the next ingest from that peer; a row from the vault file can be the only copy of an external writer's version once local has saved over the file, so held conflicts are resolved before upgrading. Pinned by `scenarios/conflict-row-exact-peer-entry.sh` — keep-local records the rejected version with its tags; keep-local leaves local's tags exactly; a tag deleted locally after the fork doesn't resurrect on choose-remote; a tag the peer deleted is honoured on choose-remote; choose-remote keeps a tag neither side removed — each read back after `rm -rf "$VAULT.mirror"`. Shapes 1 and 4 are red on the previous engine and 2–4 against a tags-only row; plus keys-engine `reconstruct_round_trips_the_whole_entry`, `dangling_attachment_ref_rebuilds_absent` and `whole_entry_upgrade_drops_old_parked_rows`. A one-sided peer attachment add riding on a held conflict now merges on resolve rather than surfacing as a delta (`held_divergent_attachment_survives_resolving_another_entry` asserts its bytes land). keyhole's `history` verb gained `--tags` as the read side.

- **[FIXED — minting a bin stamps `recycle_bin_changed`, and a meta-scalar tie breaks on the value] Two replicas that each minted a recycle-bin group kept different bins for good.** A vault that arrives enabled-but-binless (keepassxc-cli makes them) gets its bin group created per replica — on add, or lazily on first recycle — and the engine's `create_recycle_bin_group` set the bin pointer without stamping `recycle_bin_changed`, its LWW arbiter. Both replicas kept the timestamp the file arrived with, `merge_meta_scalars` saw a tie, and its `later_wins` keeps the incumbent on a tie: each replica kept its own pointer, and treated the other's bin as an ordinary group (so one side's deletes showed as live entries on the other). Fix: the engine stamps `recycle_bin_changed` whenever it mints a bin; keepass-merge breaks a timestamp tie on the value for the per-field-stamped meta scalars (`later_or_greater_wins`; for the bin, the `(enabled, group)` pair, preferring an enabled, designated bin), and keepass-core's meta setters stamp their field's own `*Changed` timestamp. Pinned by `bin-repoint-converges.sh` (each replica mints at a different instant → the later wins on both; both at the same instant → the tie still converges; both across a fresh disk read).

- **[FIXED — a minted bin's uuid derives from the root group's] Replicas that each minted a recycle bin kept two "Recycle Bin" groups.** With the bin pointer converging (above), two replicas of an enabled-but-binless vault that each minted a bin before they first synced still ended up holding both groups: each mint drew a fresh random uuid, the merge kept both groups, and the one the meta merge didn't designate stayed behind as an ordinary "Recycle Bin" folder on every peer. Fix: `mint_recycle_bin` takes the first of a sequence of uuids derived from the root group's (the vault's identity, shared by every copy of the file) that no group holds and no tombstone names, so replicas in the same state mint the same group and a merge holds one bin. Skipping held and tombstoned candidates is load-bearing: a bin kept as an ordinary group while the bin was disabled may hold live entries by the time it's re-enabled, so it is never made the bin again; and reusing a deleted bin's uuid would put the new bin under its own tombstone, which group-tombstone materialisation deletes on every replica holding it while the bin is empty. Bins that already exist keep their uuids. Limits: the candidate a replica picks depends on what it holds, so replicas whose bin histories differ before they first sync can still meet two different bins, and then the designation merge above settles it as before. A replica that hasn't yet seen a peer's delete of a candidate can mint it again, and a bin kept as an ordinary group on one replica can meet a freshly minted bin at the same uuid on a replica that never held it. Both need diverging bin histories before a first sync, and both resolve through the existing designation and group-tombstone rules. Pinned by `replicas-mint-one-bin.sh` (ensure on both, ensure vs lazy mint, disable then re-enable on both, re-mint after a synced delete by recycle, empty re-mint before and after the delete syncs; all across a fresh disk read). `bin-repoint-converges.sh` now gives its replicas different bin histories so they still designate different bins.

- **[FIXED — the peer-blob ingest gates on KDF cost before deriving] A peer blob's outer header set the KDF cost its reader paid before anything about the blob was checked.** A KDBX header names its own KDF parameters, and the KDF has to run before the header HMAC (KDBX4) or the payload (KDBX3) can be verified — the parameters are unauthenticated until then, and keepass-core bounds them only at `u32::MAX` (Argon2 memory in KiB, passes, AES-KDF rounds). So `ingest_peer_kdbx` derived at whatever a blob asked: gigabytes of Argon2 memory (an allocation abort) or billions of passes (hours), before learning whether the blob was even this vault. Replicas of one vault share their KDF parameters — only the salt / transform seed is per-envelope, and a save may rotate it — so the fix compares cost exactly: `keys_engine::KdfCost` is the parameters minus the salt, the mirror's cost is read from the outer-header facts every file ingest records (`meta::read_kdf_cost`, the same rows the Info-tab KDF string renders from), and `ingest_peer_from_kdbx` refuses a blob whose header cost differs, from `Kdbx<HeaderRead>` alone: no derive, nothing written. A mismatch is the named `EngineError::KdfParametersMismatch { local, peer }` (keys-ffi: `KdfParametersMismatch`, both costs as display strings), raised ahead of the password, identity and kind checks. The recorded cost has to stay true for the gate to be honest, which fixed two latent gaps in the fact rows: an in-memory re-ingest (resolving or dissolving a held conflict) ran the `meta.%` wipe and deleted them without rewriting them — the Info tab read "Unknown" after a resolve, and the gate would have refused every later peer — so the wipe now keeps the envelope facts; and the disk-file reconcile now refreshes them from the vault's own file once it has decrypted, writing only on a real cipher / KDF-cost change (a salt rotation writes nothing, since a `meta.*` write advances the persistence watermark). The disk-file reconcile itself was not gated here (it is the vault's own file, whose KDF settings its user may change in any client); the next entry gates it behind the user's approval instead. A mirror with no recorded cost refuses peer blobs with `EngineError::MirrorKdfUnknown` (keys-ffi: `Internal`) rather than deriving unchecked; any file ingest or disk reconcile records the facts. Consumer contract: don't retry the same blob and don't read it as a wrong password; adopting a peer's changed KDF parameters is a re-key, a separate deliberate step. Pinned by `scenarios/peer-kdf-cost-refused.sh` — blobs from the new adversarial `forge-kdf` verb (a real replica with only the header's KDF parameters rewritten, and a KDBX4 header's unkeyed SHA-256 recomputed to match, as any forger could) demanding 6 GiB × `u32::MAX` Argon2 passes and `u32::MAX` KDBX3 AES-KDF rounds are refused under a 30 s watchdog with the file byte-identical; a one-pass-more blob is refused as the KDF-cost error, not a decrypt failure (a decrypt failure is what the pre-fix engine returns, after deriving); a re-keyed replica (fresh salt, same cost), an ordinary replica, and a replica ingested after a conflict resolve all merge, the merge persisting across a fresh re-ingest — and by keys-ffi `sync_peer_kdf_cost.rs` (refusal with the seam state and file untouched, fresh salt merges, unrecorded mirror refuses) and the `kdf_cost` / `meta` unit tests (fact refresh on a cost change but not a salt rotation; the wipe keeping the facts).

- **[FIXED — every derive of a vault file is gated on its KDF settings, past which it needs the user's approval] The vault's own file, and a peer whose KDF settings had legitimately changed, still had no safe path.** The peer gate above left two gaps. The vault's own file was derived at whatever its header asked: on a first open or add (nothing to compare with), on a disk reconcile after the file changed, and on every save (which opens the file as its envelope template). And a peer whose settings had really changed was refused forever. One primitive closes both: **show the settings, get the user's yes, then derive exactly those.** `keys_engine::kdf_cost::check_vault_file` passes a vault file only when its header's cost equals the cost the mirror recorded for it, or — nothing recorded — stays within a `KdfCeiling` (`STANDARD`: 1 GiB of Argon2 memory and an estimated 10 s derive; `MEMORY_CONSTRAINED`: 64 MiB, for a process with a hard memory budget). The estimate uses reference throughputs measured on an M1-class core (the Argon2 implementation fills its lanes one after another, so parallelism doesn't divide the time), taking the low end so it errs long. Anything else is `EngineError::KdfApprovalRequired { recorded, file }`, raised from `Kdbx<HeaderRead>` alone. The caller shows the settings (keys-ffi `read_kdbx_kdf`, header only, and `Engine::recorded_kdf`) and, on the user's yes, repeats the call with `approved_kdf` set to exactly the file's settings. The engine re-reads the header and derives only if it still demands exactly those, so an approval covers one set of settings, checked against the bytes actually derived, and never a file that changed after the user saw it. The gated keys-ffi calls are `ingest_from_kdbx*`, `reconcile_with_disk_park_conflicts*`, `sync_with_disk`, `open_vault_self_healing` and `rebuild_vault_local_data` (all take `approved_kdf`, defaulting to none); `save_to_kdbx*` and `rekey_to_kdbx*` (held to the recorded cost, with no approval: the reconcile is where a change gets approved); and the mirror-less probes `verify_vault_identity` and `mark_test_vault_file` (the ceiling, or an `approved_kdf`; `VaultError::KdfApprovalRequired`). The self-healing rebuild after a rotated session key holds the file to the cost the old mirror recorded, so a heal never asks again for settings already approved. The process ceiling is set once with `set_kdf_ceiling`. For peers, `ingest_peer_kdbx` keeps its exact-match refusal, and the new `adopt_peer_kdbx(…, approved_kdf, …)` is the deliberate path past it. It first brings the mirror current with the vault's own file (gated as ever, under the same approval). It then derives the peer blob only if its header demands exactly the approved cost (otherwise `KdfParametersMismatch`, before deriving) and merges it like any replica, identity and kind gates included. The peer is unlocked without a field protector, so its protected values merge as values rather than through a protector side-table that would overwrite the mirror's newer ones (since the narrowing below, the peer is no longer the save template and is unlocked like any ingested peer; the protector-less unlock moved to the template, the vault's own file). The vault's file must not change across the derive: its stat signature is checked against the mirror's before and after, and a file replaced meanwhile fails `EngineError::VaultFileChanged` with nothing merged or written. Finally it saves the merged mirror to the vault file *inside the peer's envelope* (its cipher and KDF parameters, with fresh seeds; since narrowed to the vault's own envelope with only the KDF replaced — see the next finding), so the vault's file — and every replica it publishes — carries the adopted settings, and the mirror records them as its own; the facts are recorded only after the save lands, and the mirror is left in correspondence with the file it wrote, owing it nothing. Merely recording the peer's cost without re-enveloping the file would leave this vault publishing replicas at the old cost, which every peer that adopted the new one would then refuse. Without approval a peer refusal stays hard. Pinned by `scenarios/kdf-approval.sh`, through the new `kdf` (print a file's or a mirror's settings as an `--approve-kdf` spec), `set-kdf` (re-key a file to other settings, as another client would, via keepass-core's new `Kdbx::rekey_with_kdf`) and `adopt-peer-kdf` verbs and the global `--approve-kdf` / `--kdf-ceiling` flags. The scenario covers: a first open past the memory-constrained ceiling is refused until approved, then opens, and the next open needs nothing; the identity probe is refused there too until approved, then matches; a hostile 6 GiB × `u32::MAX` file is refused fast on a first open, even under another approval; a vault file re-keyed on disk is refused by an open and by a save, with the file byte-identical, until its exact settings are approved, after which they are recorded; a re-keyed peer is refused by `ingest-peer` and adopted by `adopt-peer-kdf`, and the vault's file and recorded settings become the peer's, the merge persists across a fresh re-ingest, and the peer's next replica merges; a stale approval (the peer re-keyed again) and a hostile peer under a benign approval are both refused fast, with nothing changed; and ordinary opens and merges need no approval. Also pinned by keys-ffi `kdf_approval.rs` (an unsaved local edit survives the adoption's save), keys-engine `adopt_peer_kdf.rs` (the settled mirror; a vault file changed under the adoption) and the `kdf_cost` unit tests.
- **[FIXED — a KDF change is judged weaker by a partial order, not the time estimate, and an adoption changes only the KDF] What a KDF approval showed, and what it covered, didn't match the change.** Two gaps in the approval flow above. First, the only judgement of a change on offer was the time estimate (`KdfSummary::estimated_seconds`), and a client comparing estimates misses every downgrade that keeps the time: Argon2 → AES-KDF (memory-hardness lost; Argon2id 64 MiB × 2 ≈ 0.32 s vs AES-KDF 6 M rounds ≈ 0.4 s), 1 GiB × 1 → 8 MiB × 128 (same memory-passes, an eighth of the memory), Argon2id → Argon2d, Argon2 1.3 → 1.0. The judgement now lives in the engine: `KdfCost::weakenings_from(&current)` returns every respect in which proposed settings are weaker — `LosesMemoryHardness`, `LessMemory`, `LessWork` (memory × passes, or AES rounds, within one family — or a quicker estimate for AES-KDF → Argon2 below 19 MiB, OWASP's minimum Argon2id memory, too little to credit as memory-hard), `LosesArgon2id`, `OlderArgon2Version`, or `Unmodelled` for a family this build can't judge. It is a partial order, family first: AES-KDF → Argon2 at 19 MiB or more is not weaker, whatever the estimates, and lanes don't count. keys-ffi exposes it as `kdf_weakenings(current, proposed)`, so a client renders the engine's verdict rather than judging strength itself. Second, `adopt_peer_kdf` saved the merged mirror inside the *peer's* envelope, so an approval of KDF settings also adopted the peer's KDBX version, outer cipher, compression and inner-stream cipher, none of which the user was shown — a KDBX3 peer turned a KDBX4 vault into KDBX3 (no header HMAC). The approval now covers exactly the KDF settings: the save template is the vault's own file (read once, checked against the mirror's recorded signature, its derive gated on the recorded or approved cost, identity-checked), re-keyed with the peer's KDF parameters via `Kdbx::rekey_with_kdf`, and the peer is only ingested. The template's derive is gated on the recorded (or approved) cost under the process's ceiling, and it is unlocked without a field protector like any save template; the peer is unlocked like any ingested peer. Settings the vault's format can't carry (Argon2 in a KDBX3 file) are refused from the headers, before any derive, as `EngineError::KdfUnsupportedByFormat` with nothing merged or written, rather than taken as licence to change the format; a format upgrade would be its own, separately shown change. The derives (template, then peer, then the re-key, so a peer that doesn't open costs no re-key) all run before anything merges; an adoption of an unchanged vault file costs three where it cost one. Pinned by `scenarios/kdf-approval.sh` steps 6–7, through the new `kdf --against <vault>` (print `weaker=…` for a file's settings against a vault's recorded ones), `set-kdf --kdf <spec>` (switch family, variant or version), `envelope` (a header's KDBX version, cipher and compression) and `rewrap` (a vault's contents in another file's envelope — here the vendored KDBX3 fixture's) verbs: each downgrade above, at an estimate no lower than the vault's, is reported weaker and more memory is not; a KDBX3 replica is adopted under its approved AES-KDF and the vault stays KDBX4 with its own cipher and compression, the merge surviving a fresh re-ingest. Also pinned by the `kdf_cost` unit tests and keys-engine `adopt_peer_kdf.rs` (version, cipher and compression kept; a KDF the vault's format can't carry refused with the file and mirror untouched).
- **[FIXED — a resolution is refused if the mirror moved after the resolver opened] Applying a conflict resolution replaced the whole mirror with the snapshot stashed when the resolver opened.** `held_conflict_payload` stashes both vaults for the per-side reveal, and `apply_conflict_resolution` re-ingested the merge of that stashed local vault. Nothing stops the mirror moving while a resolver sits open, so anything landing in between, whether a mutation through the seam, a write on another connection to the mirror or a reconcile adopting an external edit, vanished on apply with no tombstone and no error. Fix: one guard. The stash records `mutation_seq` as of its projection, and the re-ingest refuses inside its transaction if that has moved, with the existing `ResolutionMismatch`, so the seam's shape is unchanged. Nothing is applied, the conflict stays held, and whatever moved the mirror stands. Consumer contract: on `ResolutionMismatch` from `apply_conflict_resolution`, reopen the resolver with `held_conflict_payload` and ask again. Known limit, accepted to keep this one comparison: any move refuses, including an unrelated save or a `touch_entry` from copying a value, though the resolver's own per-side reveal reads the stash and moves nothing. (A re-parked peer row writes only `conflict_*` rows, which don't move `mutation_seq`; the apply used to drop a newer row parked while the resolver was open along with the one the user chose about. It no longer does; see the next entry.) (A settle during resolver-open that lands a merge no longer costs an extra trip: the stash now carries the seq of the projection it was merged from; see the next entry.) The residual this entry named, `reconcile::apply_dissolve` landing through the unguarded `ingest_vault`, is fixed in the next entry. Pinned by `scenarios/resolve-after-mirror-moved.sh` (without the guard it fails at the entry saved while the resolver was open), `apply_refuses_when_the_mirror_moved_after_the_resolver_opened` in `keys-engine/tests/conflict_resolution.rs` and the `ingest_projected_vault_refuses_a_mirror_that_moved` unit test.
- **[FIXED — a held conflict's settle lands only over the projection it was built from] Settling a dissolved conflict replaced the whole mirror from a projection taken earlier, with no check that the mirror was still that projection.** When a held conflict dissolves but its peer row still carries changes local lacks, the settle (`reconcile::settle_entry_rows`, run by the post-ingest sweep, after a local edit of the entry, and on resolver open) merges the row into a projection of the vault and lands the result by wiping and re-ingesting the vault tables. The landing went through `ingest_vault`, which skipped the `mutation_seq` comparison the resolver's apply makes, and the sweep projects once and reuses that projection across every parked entry. Another connection to the mirror can write at any moment, so anything it wrote between the projection and the landing was erased from the mirror with no tombstone and no error, and the next save wrote the loss to the file. Fix: the unguarded form is gone. `ingest::ingest_projected_vault` is now the only way to replace the mirror from memory, and it takes the `mutation_seq` the vault was projected at and returns a typed outcome, `Landed` or `MirrorMoved`. Every replace of the mirror, from a file or from memory, goes through one `ingest::replace_vault`, whose source carries its guard (a file: the mirror owes no write; memory: `mutation_seq` is still the projection's) and checks it inside the replace's IMMEDIATE transaction, before the wipe, so no caller can wipe the mirror unchecked. The settle path carries its projection and that seq together (`LocalProjection`, seq read before the projection, both refreshed whenever the settle re-projects), so no landing can be paired with a stale seq. The resolver's apply maps `MirrorMoved` to the existing `ResolutionMismatch`, so the seam's shape is unchanged. A settle that meets `MirrorMoved` is abandoned rather than retried: nothing is landed, the row stays parked, and the next settle picks it up. Retrying would mean bounding a loop against a writer that may still be writing, while abandoning leaves only a transiently over-reported badge, the state a settle already accepts after a crash. Abandoning is also what lets the scenario show it hit the window. The settle re-projects before returning, so the rest of a sweep is checked against the mirror as it now is. A settle's conflict-row drops are part of the same decision, so they share the landing's guard: every row it judged dissolved, the row it adopted, or every row of an entry deleted locally, is dropped in one IMMEDIATE transaction with the landing (`ingest::drop_projected_rows` when nothing lands), only if `mutation_seq` is still the projection's, and each only if the row is still the one it read. On `MirrorMoved` nothing is dropped, since the judgements were made against a vault that no longer exists. `conflict_*` writes don't move `mutation_seq`, so a newer version of a row re-parked by another connection meanwhile passes the seq check; the as-read comparison leaves it parked for the next pass. The as-read drop (`conflict_rows::drop_peer_row_as_read`) takes an `ingest::AtProjection`, a token only `ingest` makes, right after the seq check, so a drop decided on a projection can't be written without it. Because an abandoned settle can leave a dissolved row parked, and its owner can sort ahead of one that still clashes, resolver open tries every remaining owner of an entry and surfaces the first that still clashes; looking at only the first owner hid the live conflict, and with an entry filter the resolver returned nothing while the badge still reported the entry. That made a second loss reachable: the resolver's apply dropped every owner's row for the resolved entry, including the dissolved-but-unadopted row it had stepped past, whose changes local lacked. The stash now carries the row the resolver surfaced, and the apply drops only the rows the user's choice answers, as read, inside its guarded replace: the surfaced row, and any other owner's row for the entry that parks the same peer value (equal in every field, attachment, icon, tag, `<CustomData>`, expiry and history version, whenever each was last modified, accessed or used), as two peers that synced each other do, so one clash isn't resolved once per owner. Every other owner's row, and a newer version of any of these, stays parked to settle or surface later. Resolver open retries a settle the mirror's moving abandoned once, against the fresh projection, so its `None` still means nothing is left to resolve; if the mirror moves again it fails with `ResolutionMismatch` (open it again) rather than return `None` while the badge still lists the entry. Pinned by `scenarios/dissolve-after-mirror-moved.sh` (red without the fix, at the entry created through a second engine during the settle). That scenario uses the new `update-entry --sidecar-create TITLE --sidecar-at-key-request N`, which opens a second engine on the same mirror and creates an entry through it on the update's Nth session-key request, the one point a test double sees inside an engine call. The update asks for the key four times: for its own edit, for the settle's projection (`project_to_vault`), in the settle itself (`reconcile_conflict_rows`), and to land the adopted merge, so the third request falls between the projection and the landing. The scenario also proves it hit the window: a write before the projection would leave nothing to refuse, the settle would land, and the assertion that the conflict is still held would fail. Also pinned by `keys-engine/src/settle_tests.rs`, which puts a second engine's write inside the settle through a field protector that acts on a chosen session-key request (in-crate, because one test parks a row directly: a peer ingest there would run its own sweep and move the mirror): `a_settle_keeps_a_row_re_parked_while_it_lands` and `a_settle_keeps_a_re_parked_row_it_judged_dissolved` (each red with an unconditional drop), `a_settle_drops_nothing_once_the_mirror_moves` (red when dissolved rows are dropped apart from the guarded landing), `resolver_open_surfaces_a_live_owner_behind_a_dissolved_one`, which resolves the surfaced owner and then checks the stepped-past row is still held and its change lands at the next settle (red when only the first owner is tried, or when the apply drops every owner's row), `a_resolution_answers_every_owner_parking_the_same_value` (red when the apply drops only the surfaced row), and `resolver_open_retries_a_settle_the_mirror_moved` / `resolver_open_fails_rather_than_report_nothing_over_a_parked_row` (red without the retry); by the `drop_projected_rows_drops_only_rows_as_read_over_an_unmoved_mirror` unit test; and by the `ingest_projected_vault_refuses_a_mirror_that_moved` unit test, now asserting the typed outcome. The existing one-shot `KEYHOLE_LAND_FILE_AFTER_READ` hook is now an instance of the same keyhole `on_key_request` primitive, which has one slot: arming it while an action is still pending is fatal, rather than silently dropping that action.
- **[FIXED — a read records the signature of the bytes it read, never a later stat] Bringing a mirror current read the file, derived its key, ingested it and only then stat'd the path.** The derive can take seconds, so a change landing in that window was recorded as seen: the signature matched the new file while the mirror held the old one, nothing merged it, and the next save overwrote it without a word. Every reader had the same order: the fresh ingest, the settling reconcile, and the rebuild and self-heal arms. Fix: a reorder, with no new state. `KdbxStateSignature::read_file` returns a file's bytes with the signature of the same open handle, stat'd before the read. A rename over the path can't come between them, and a writer working in place leaves the signature older than the bytes, which only costs a redundant merge. The recording methods (`record_kdbx_state_signature`, `record_ingested_kdbx_signature`, the crate-private correspondence) now take a signature instead of a path, so a reader can't stat late by accident. Consumer contract: any client-side record of the file's state must follow the same rule: capture it before the read, and never re-stat after one. A consumer that stats too late reintroduces this finding above the seam, whatever the engine records. Residuals: a save still stats the path just after its rename, and a write-back after a reconcile (`sync_with_disk`) or a plain save derives from the file at the path and renames over it with no comparison against what the mirror last read, so a change landing during that derive is overwritten. Pinned by `scenarios/file-change-during-read.sh`, which lands a file at the session key request following the read, on keyhole's test double (red on the pre-fix engine at the fresh-mirror check), and `read_file_signature_describes_the_bytes_read` in `keys-engine/tests/kdbx_state_signature.rs`.
- **[FIXED — a move between two bin groups keeps the entry's recorded origin] Organising inside the recycle bin overwrote where an entry came from.** `move_entry` always recorded the source group as `previous_parent_uuid` (KDBX 4.1 `<PreviousParentGroup>`). For a move from the bin's top level into a bin subfolder, the source is a bin group, so the entry's true origin (the live folder it was recycled from) was lost and a later `restore_entry`, which refuses a bin-subtree origin, fell back to the root. It is the same clobber `recycle_entry` already guards against for a double-recycle. Fix: when both the source and the destination are in the bin subtree, `move_entry` leaves `previous_parent_uuid` unchanged; every other move still records its source. The move itself was already correct: `is_recycled` follows the destination, so a bin → bin move re-parents and stays recycled. Consumer contract: relocating an already-recycled entry to another bin group is `move_entry`; `recycle_entry` on an entry already in the bin is a deliberate no-op and doesn't move it. Pinned by `scenarios/move-within-bin.sh` (a recycled entry and a recycled group moved into a bin subfolder: parent changed, both still recycled, and the entry restores to its original folder, all across a mirror-nuke reopen; red on the pre-fix engine at the restore step) and `move_entry_within_bin_keeps_recycled_and_origin` in `keys-engine/tests/mutations.rs`.
- **[CHARACTERISED — `reorder_group`'s index is the post-removal final position] What `new_position` means was only in a doc comment.** `reorder_group(uuid, new_position)` removes the group from its sibling list, then inserts it at `new_position` (clamped to the end): with siblings `[A B C D E]`, `B → 3` gives `[A C D B E]`. Consumer contract: an index counted with the moved group still in its list ("before sibling N") is one too high for a downward move, and only the group's siblings in engine order count towards it. Pinned by `scenarios/group-reorder.sh` (down by two and by one, up, last → first, first → last, clamp past the end, and a no-op, each across a mirror-nuke reopen). New keyhole verbs `reorder-group`, `recycle-group` and `child-groups` (direct children in sibling order).
- **[FIXED — the history fold keeps each replica's version order within a second] A one-sided change inside one second could classify as a clash on one replica and merge on the other.** `classify` finds the common ancestor by content across both sides' `<History>`, and reads a later position as a later generation (Findings #8, #12). KDBX times are whole seconds, so inside one second the order of a history list is the only record of which version came first. `keepass_merge::merge_histories` (the lossless fold behind every `ingest_peer` history union) bucketed records by second and put all of local's before all of the peer's within a bucket. When a replica's edit, the merge that took it, and a later edit all fell in one second, the peer's older snapshot landed *after* the merged version that descends from it, so the next pull chose that older snapshot as the ancestor and a clean one-sided change read as a both-sided clash. A second shape had the anchor be the peer's *current* version, which the fold never saw. **Fix** (keepass-core#281): within a second the fold merges the two sides as ordered sequences, a record both hold anchoring the other side's records around it; each side's current (and any tombstoned record) anchors without being emitted; concurrent records go in content-hash order, so the order no longer depends on which side ran the fold; and a reorder counts as a history change (in `fold_entry_history` and in the engine's `histories_identical` short-circuit), so replicas persist and settle on one order. **Invariant:** for every replica, a version's history position is after every version it descends from. **Pinned by** `scenarios/history-same-second-order.sh` (pinned clock, both shapes, asserts no conflict on *either* replica, identical content after an honest disk read, and that a sync pass after one catch-up pass writes nothing). `fuzz-attachments.sh` now asserts no conflict on both replicas, not just A. It writes on the wall clock, so which ops share a second varies run to run; that variation is the coverage that reaches this shape.

- **[FIXED — the file's write-back asks whether the file lacks the mirror's content, and a peer that is merely behind is a no-op] An older copy of the vault file put back under a warm mirror undid a recycle, a delete or a move, and an edit survived only because a pull of a stale peer copy always "changed" local.** Two coupled defects in `ingest_peer` / `ingest_kdbx_as_owner` (`crates/keys-engine/src/ingest.rs`, `crates/keys-engine/src/reconcile.rs`).
  - **The pull that never settled.** When local had edited an entry since the copy a peer holds, field-granular `classify` returns `AutoMerged` with a result that *is* local. The arm advanced local with it anyway, counting the entry updated and bumping the mutation watermark, so ingesting the same stale copy reported `~1` and saved on every pull, warm or with a mirror rebuilt from the file. Fix: `merge_leaves_local_unchanged` routes such a verdict (no attachment change, merge equal to local in everything, the icon included) to the in-sync bookkeeping. A peer that is behind catches up by pulling local's head.
  - **The write-back hung off "did local advance?".** The disk path (`FILE_OWNER`) rewrites the file only on `Applied { needs_write_back }`, which was computed only when the pass advanced local. An older file put back advances nothing, so the reconcile returned `NoChange`, settled on the old file, and the next fresh read (another app, another device, a rebuilt mirror) brought a recycled or deleted entry back. The edit shape escaped only through the spurious advance above, so removing that alone would have exposed edits too. Fix: when nothing advanced on the disk path, no conflict was parked and the mirror is clean (a dirty mirror already owes the file a write, which stays the save orchestrator's), compare the file's content digest with the mirror's; if they differ, return `Applied` with empty stats and `needs_write_back: true`, which `sync_with_disk` acts on. A pass that only parked conflicts keeps the park model's no-save rule.
  - **Proven by** `scenarios/putback-older-file-keeps-local.sh` (edit, recycle, delete and move each red without the write-back change; an identical copy put back is not rewritten) and `scenarios/ingest-ancestor-settles.sh` (a stale peer is a no-op warm, warm again and rebuilt; a peer ahead on another field, and one that only changed the icon, still apply).
  - **Consumer contract:** `sync_with_disk` may now return `Applied` with all-zero stats and `wrote_back: true` — "nothing merged in, the file was rewritten because it was behind". A peer ingest of a copy that is merely behind returns `NoChange` where it used to return `Applied { needs_write_back: true }`; nothing is owed to that peer, which pulls local's head itself.
  - **Still open:** the digest excludes history and tombstones, so an older file put back after a *history-only* change (a deleted snapshot, a quota trim) is not rewritten by this rule; the mirror keeps the deletion, the file keeps the snapshot until the next save. Closing it needs a history-aware "file lacks mirror content" comparison.

- **[FIXED — `keys-ffi::verify_vault_identity` reports a damaged file as `Unreadable`, and only a key refusal as `Undecryptable`] A damaged file was reported as a refused key.** The identity verdict opened the picked file through `From<keepass_core::Error> for VaultError`, whose catch-all collapses every failure past the KDBX magic (KDF, truncation, a payload block's HMAC, decompression, XML) into `WrongKey`, and the verdict read every `WrongKey` as `Undecryptable`. So a truncated or corrupt vault file opened with the right password came back as "won't open under this credential", and a consumer following the contract re-prompted for a credential that was already right, then told the user it was wrong. `scenarios/vault-identity-unreadable.sh` reproduced it: one byte flipped in the first payload block, and the end block cut off, each `undecryptable` under the right password. **Fix:** the verdict classifies `keepass-core`'s error itself, matching it directly rather than through `VaultError`'s collapse: a key refusal (the engine's shared `keys_engine::error::is_key_refusal`, true only for `CryptoError::Decrypt`) is `Undecryptable`; I/O, a missing magic and a field-protector failure stay errors; every other failure is the new verdict `VaultIdentityVerdict::Unreadable`, added last so no existing variant's wire index moves. That classification is deliberate, not a fallback: the only failure that can stand for a wrong key is the refusal, so everything else is damage. The outer variants are listed explicitly; one added upstream later trips a `debug_assert!` (release builds read it as `Unreadable`), so a keepass-core pin bump must re-audit new variants against that contract. KDF parameters that don't decode are `Unreadable` too, where they used to surface as `Err(Unexpected)`. A malformed keyfile is still `Undecryptable`: it is key material that doesn't open the file. **The line between the two verdicts depends on the format:** a KDBX4 file proves the key with its keyed header HMAC, so damage past it is `Unreadable`, reached only once the key is proven; a KDBX3 file proves the key only by decrypting and verifying its payload, so payload damage can't be told from a wrong key by design (telling it apart would be a CBC padding oracle) and is `Undecryptable`. Header damage detected without the key (a field that doesn't parse, an unsupported version, KDF parameters that don't decode, a KDBX4 header failing its unkeyed SHA-256 hash) is `Unreadable` under any credential; those checks are unkeyed, so this reveals nothing about the key. A KDBX3 header field that parses but holds the wrong value (compression flags flipped, the inner random stream id changed) is the third kind: the KDBX3 outer header is unauthenticated, so the damage shows only after the key is proven, `Unreadable` under the right key and `Undecryptable` under a wrong one. Both rest on `keepass-core` reporting failures that way: every KDBX3 failure through block-hash verification as a decryption failure, and a KDBX4 header hash mismatch as a format error checked before the KDF. **Consumer contract:** on `Unreadable`, don't re-prompt; reject the file and ask for another copy. The `Vault` surface's own `WrongKey` collapse is unchanged. Pinned by `scenarios/vault-identity-unreadable.sh` (KDBX4: red on the old verdict at the corrupt payload; a wrong password stays `undecryptable` on the intact and both damaged files), and in `keys-ffi/tests/verify_vault_identity.rs` by `damaged_payload_is_unreadable_not_undecryptable`, `undecodable_kdf_parameters_are_unreadable_under_any_password`, `header_failing_its_hash_is_unreadable_under_any_password` (a flipped master-seed byte) and `kdbx3_payload_damage_is_undecryptable_not_unreadable` (against `keepass-core`'s public KDBX3 AES-CBC fixture: every byte of the last two ciphertext blocks flipped, every value of the padding-setting byte, every whole-block truncation), plus per-variant unit tests of the classification in `identity.rs`.

- **[FIXED — a save replaces only a vault file the mirror has absorbed] A save wrote over the vault file whatever it held.** `save_inner` projected the mirror and renamed the result over the file, checking only that the file was the same vault. A file that another writer replaced after the mirror last read or wrote it, with nothing yet merging it (no file watcher alive, a client whose engine was open but not yet told), was overwritten and its changes lost without a word; the save then recorded the overwritten state as corresponding, so nothing flagged it afterwards. The guard that refuses such a write (`VaultFileChanged`) existed, but only the KDF adoption used it. Fix: inside the save, just before the rename, the file at the path must be one the mirror has absorbed: the one it last corresponded with (its recorded stat signature), or the one this engine last reconciled (held in memory: a reconcile that keeps local changes or holds a conflict takes the file in without recording a correspondence). An unsigned mirror's first save, and a path with no file, replace nothing of anyone's and pass. Otherwise the save, the re-key and the KDF adoption (one predicate, `save::ensure_replaceable`) refuse with `VaultFileChanged`, having written nothing. No new stored state. Residual: the check is a stat, then the rename, so a writer landing in that gap of microseconds is still replaced, as with the identity gate.
  - **Proven by** `scenarios/save-refuses-changed-file.sh` (a changed file is refused, keeps the other writer's entry, and the next open merges it and writes both sides; a touched file is refused and then saves after a reconcile that adopted nothing, so there is no refuse-reconcile loop; a re-key is refused the same way; an unchanged file saves as before) and keys-engine `save_refuses_a_file_the_mirror_has_not_absorbed`.
  - **Consumer contract:** a save or re-key can now fail with `VaultFileChanged` where it used to overwrite. Reconcile with the file (`reconcile_with_disk_park_conflicts`, or `sync_with_disk`, which writes back what the merge needs) and save again; the reconcile's absorption lasts for that engine's lifetime, so a new process reconciles again first. A stat-only change (mtime moved, same bytes) also refuses once, and costs one reconcile.
- **[SUPERSEDED by the next entry — the version an adopted conflict resolution overwrites is kept as a history record] An edit the resolver never saw was lost to the resolution with no copy anywhere.** A resolution record (`keys.conflict_resolutions.v1`) is keyed by entry and `resolved_at`, not by the values it settled. So when one side parks a clash, the other edits again, and the first then resolves, the newer edit meets the resolution on the next pull. In `ingest_peer`'s adopt-peer arm (the peer resolved, our edit predates it) the peer's copy replaced the local entry wholesale and the history fold took only the two sides' existing histories, so the local live version was in neither, on any replica. Fix: that arm adds the overwritten live version to the fold as a history record, unless either side's history already holds it or it is the peer's live version too (an icon-only difference: a record of the live version would read as its ancestor and hide a later conflict with it). Tombstones and the converged caps apply to it as to any record, and the fold carries it to the resolver on the next pull. The live outcome is unchanged.
  - **Deliberately not done:** the local-holds arm (we resolved, the peer's edit predates it) still drops the peer's live value rather than folding it into the resolver's history. There it would read to `classify` as an ancestor of the resolution, so an edit the peer then makes to another field would auto-merge over it instead of re-opening the clash, losing the badge. The device that made the edit keeps it live, and as history once it adopts. Residual: if that device never syncs again, the resolver has no copy. A record still isn't bound to the version it settled, so it can still decide the live value over an edit it never saw; that edit now survives as history.
  - **Its scenario** is now `scenarios/resolution-parks-unseen-edit.sh`, which pins the rule below.
  - **Consumer contract:** none changes shape. An adopted resolution can now add a history record.

- **[FIXED — a conflict resolution settles only the versions the resolver knew] A resolution replaced an edit it never saw, with no badge.** A resolution record (`keys.conflict_resolutions.v1`) names an entry, not the versions it chose between, so `ingest_peer` compared times: an edit older than the resolution counted as settled by it. Two devices editing apart break that. B parks a clash, A edits again, B resolves, and A's edit, older than the resolution but unknown to it, was replaced on A's next pull (kept in history since the entry above, but nobody was asked).
  - **The rule** (`ingest::resolution_winner`): a side's resolution settles a clash only when that side's copy of the entry knows the other side's live version. Resolving puts the losing version in the entry's history, and a version deleted or trimmed from there leaves a `keys.history_tombstones.v1` record naming it by second and content hash, so the vault already says what the resolver saw: no new stored field, and existing records need no special case. Otherwise the clash is held on both sides.
  - **Both sides can know each other's version** (each resolved on its own): the later resolution then wins, and an arbitrary order that is the same everywhere breaks a tie. Each keeping its own would leave them different for ever with no badge. It takes edits made in the same second. A resolution dates the entry no earlier than either version, so when the edits are of different seconds the device that keeps the earlier one gives it a new date, the other device doesn't know that version, and it wins whichever resolution was later. Either way both replicas compare the same pair and pick the same one, and the version not picked stays in the history unless someone deleted it.
  - **A guessed ancestor must be guessed alike.** When two devices resolved a clash apart, each value sits in the other's history, so `classify` has two shared ancestors to choose from and goes by their places in the two histories. A resolution is asked first there too (`ingest::each_replaced_the_other`), whether the versions are still in the histories or were deleted from them, but there may be none that covers both versions: each device moved the entry since, say, or both took a third device's change. The guess is the same on both sides of one pair of copies. What broke it was the first device to pull: it kept its value, folded the other's history into its own, and so moved the places. The second then merged a different pair against the other version and kept its own value too, with nothing left to pull. Found by the convergence fuzz at round 9. A pull that keeps our version now folds history only if the peer would still take our version from the result (`ingest::peer_would_take`), and one that keeps it by a resolution leaves the entry alone. The fold is only put off, and with it (when a resolution kept our version) the peer's history deletions, facets and time for that entry: it happens on the next pull after the peer has caught up. Until then the peer's copy counts as unsettled, so it is merged again when next offered (over document sync, after the next unlock) even if its bytes haven't changed, as what comes from a third device can change the answer meanwhile.
  - **An icon-only difference still goes by time.** The icon is no part of a version's identity, so no history record can say the resolver saw the other icon, and no content is at stake.
  - **A resolution is dated no earlier than the entry**, which may be in the future, so that it covers the icon it chose over. It is dated no later either: the next local change is dated a second past the entry, and must not read as covered. So on an entry dated in the future, two resolutions of the same second's versions carry one time, and a fixed tie-break, the same on every device, picks between them rather than the later answer.
  - **A held clash teaches nothing.** While a clash is held, only the peer's deletions of versions this copy holds are taken. The rest of its tombstones wait until the clash is resolved, as each would say that this copy knew a version nobody here has seen, and an earlier resolution of the entry could then settle a clash with it unasked.
  - **Proven by** `scenarios/resolution-parks-unseen-edit.sh` (the race, either device pulling first and either resolving), `scenarios/resolutions-always-settle.sh` (the losing version deleted, a history cap of 0 or 1, a future-dated loser, two devices disagreeing, then also moving the entry or taking a third device's change, three devices; each across a reopen), and `scenarios/fuzz-convergence.sh`, whose rounds now also resolve on both sides at once, delete the losing versions, and edit after the park.
  - **Consumer contract:** no shape changes. A clash can be held again after a resolution, when the other side holds an edit the resolver never saw.
  - **Still open (safe, asks again):** a version pushed out of a small history by later edits on the resolver's own device leaves no tombstone. A copy that pulls only after that holds the clash again. Likewise a move, recycle or restore dates the entry anew, so when the losing version is known only by its tombstone (it was deleted, or the history keeps none), moving it on the device that lost asks once more.
  - **Still open (accepted, no migration):** a copy that held a clash before this rule may already carry a peer's whole tombstone list. With an earlier resolution of the entry, that can settle one clash unasked, with a version still live on a third device.
  - **Still open (accepted, rare):** what is left with a peer waits for that peer to pull. One that only ever sends never does, so a history deletion or facet change of its own for that one entry doesn't arrive, and its copy is merged again each time it is offered. A vault file can't pull: our version is written over it, and what only the file held for that entry (an old version, a history deletion, a facet change) is lost unless a device that wrote it still has its own local data and merges again. That takes an entry whose two versions had each replaced the other, and the writing device gone or rebuilt before its next merge. Folding on the file path instead would let two live devices on one file each keep their own version and rewrite the file at each other.

- **[FIXED — every timestamp the seam writes to a file, or takes in from a file or a client, lies inside KDBX's range, years 1–9999] A timestamp outside years 1–9999 made the next save write a vault that no longer opened.** keepass-core's decoder accepted a KDBX4 base64 second count for any year chrono can hold (past year 260,000, and negative years), and an ISO-8601 time whose offset carried it past 9999-12-31 in UTC. The encoder always writes ISO-8601, which renders such a year signed and five or more digits wide, and its own decoder rejects that form, so the whole file failed to open. The mirror also took any expiry a client handed the seam. One entry's expiry was enough: a file opened as is, an entry copied in from another vault (`import_entry` keeps `expires_at`), or a peer's copy merged in. **Fix:** keepass-core clamps every decoded timestamp into `0001-01-01T00:00:00Z..=9999-12-31T23:59:59Z` and refuses (`XmlError::Unencodable`) to encode one outside it; keys-engine clamps a client's expiry as it stores it and every mirror time as it projects one back into a vault to save, so a save never fails over a mirror that took such a value before.
  - **Proven by** `scenarios/timestamp-out-of-range.sh` (a vault whose entry's expiry is year 10,000 in base64 form saves after an edit and reopens with the expiry at 9999-12-31T23:59:59Z; an expiry the seam is handed one second past either end saves, reopens and reads back at that end). All three legs are red without the fix: the first two leave a file that no longer opens, the third keeps a year-0 expiry no KeePass client can hold. keepass-core's `decoded_timestamps_round_trip` property checks that every timestamp the decoder can produce encodes and reopens.
  - **Consumer contract:** an out-of-range time is moved to the nearest end of the range, not refused; an expiry a client sets reads back as stored, from the mirror and from the file alike. A save can no longer fail on a timestamp.
  - **Still open (accepted, no migration):** a mirror that ingested an out-of-range time before this fix keeps it in its row (and in any history snapshot, which a restore copies back) until that row is next re-ingested; its saves write the clamped value, so only the mirror's own reads see the old one.

- **[FIXED — the projection holds plain text as a KDBX file reads it back] A character a KDBX file can't hold split the mirror from the file.** XML 1.0 has no form for most C0 control characters, so keepass-core leaves them out of a saved file's plain text (as KeePass and KeePassXC do), drops them when it reads one, and reads every line break back as `\n`. A client can still hand the engine such a character (a pasted vertical tab in a title, a bare carriage return in notes), and the mirror keeps it as given. Comparing that mirror with a peer's decoded copy then saw a difference that no edit made: a clash was parked and a history record written over nothing. `projection::project` now applies `Vault::retain_kdbx_text`, so the vault the engine merges and saves from holds what the file will. Protected values are base64 in the file and keep every character.
  - **Proven by** `scenarios/kdbx-text-domain.sh`: a peer leg (a title holding a vertical tab syncs with a peer whose copy came from the file, with no conflict parked, no history and converged digests; red without the projection change), a file leg (reread from disk the title has lost the character and the password kept it) a cr leg (a bare carriage return reads back as a line feed, and the warm digest already agrees) and a name leg (a custom field name holding such a character is refused by the engine when written, and the vault is unchanged; red without the engine check, when the write lands and only the save fails). keepass-core also reads a standard field stored protected (`ProtectNotes` and the like) as it will be written, plain, so a vault with protected notes holding a CRLF doesn't park a clash either.
  - **Consumer contract:** the mirror's own rows keep what the client wrote; the digest, merges and saves see the cleaned text. A custom field name holding such a character is refused when written with `ReservedFieldName { name }` (the variant that already refuses standard names; same shape, so the contract stays "ask for a different name"), because the codec refuses such a key rather than clean it: cleaning could turn it into another key (`Password`, say). A file holding one fails to open.
  - **Still open (accepted, no migration):** a mirror that took such a name before this fix keeps it, and saves of that vault fail with an encoding error until the field is renamed and any history snapshot holding it is removed. Custom data keys aren't written through the seam, so only a peer file could bring one; the codec now reads such a key with U+FFFD in place of each illegal character (next finding).

- **[FIXED — keepass-core reads an illegal character in a key as U+FFFD] One custom field name a KDBX file can't hold made the whole vault refuse to open.** keepass-core refused a key (a custom field name, or a custom data key on the database, a group or an entry) holding a character XML 1.0 forbids, so a file from a writer that doesn't clean its keys didn't open at all. Dropping the character instead could turn `Password` + U+0001 into `Password` and replace the real password. keepass-core now replaces each such character with U+FFFD on read; a replaced key that equals another key in the same collection (the entry's or history snapshot's other fields, the owner's other custom data items) takes the first free `" (2)"`, `" (3)"`, ... suffix, a legally written key keeps its name, and the numbering is deterministic (replaced keys are numbered in the order of their written form). The replaced name is legal, so the vault saves as read; the codec's write-side refusal and the engine's `ReservedFieldName` check on writes are unchanged. keyhole gained a read-only `fields` verb (an entry's custom fields as `name=value`) as the read side.
  - **Proven by** `scenarios/illegal-field-name.sh` (fixture `illegal-field-name.kdbx`, a field named `Pin&#xC;code`): the vault opens, the field reads as `Pin<U+FFFD>code` through the seam, an unrelated edit saves and a fresh process re-reads the same name and value with the mirror removed, and the field can be set under its read name. Red on the previous keepass-core, which refuses to open the file.
  - **Consumer contract:** a field name read from a file can now hold U+FFFD and a `" (n)"` suffix the file didn't. The read is lossy but visible; there is no warnings channel. Writing such a file back writes the replaced name.

- **[FIXED — `save_to_new_kdbx` writes a vault whose file is gone] A vault that outlived its file could not be written anywhere.** Every save opens the file at its path as the crypto envelope to re-encrypt under, so a mirror with no file had no way back to a KDBX. `keys_ffi::Engine::save_to_new_kdbx` (engine `save_to_new_kdbx`) mints the envelope instead: KDBX4, AES-256-CBC, at the KDF settings the mirror recorded for its file, with fresh seeds. The new file is the same vault (root-group UUID, Meta, history, tombstones). The caller says what it is: the vault's file from now on (the mirror corresponds to it, as after any save) or a copy (the mirror still corresponds to the old file, and owes it what it did).
  - **Proven by** `scenarios/save-as-new-file.sh` (file gone, contents and digest intact from a fresh re-ingest; same identity; KDF settings kept, so the original and the new file still merge; an owed edit travels, settled when the new file becomes the vault's and still owed to the old one after a copy; a path holding any file is refused untouched; keyfile kept; KDBX3 becomes KDBX4).
  - **Consumer contract:** the key factors are **not checked**. Every other save proves them by opening the file; here there is none, so a typo would become the vault's password, and anyone able to call it could choose one. A client taking the password from a user verifies it against one already proven and refuses if it can't. A file already at the path is refused, never opened or replaced, so the client asks for an unused name. If the new file becomes the vault's, re-point the vault at it.
  - **Not kept:** the old envelope's outer cipher (if not AES-256-CBC), compression choice and public custom data, none of which the mirror can restore.

- **[FIXED — only a merge with another copy's vault, at the merged cap, writes a history tombstone] A copy's own history cap deleted history on every copy.** History tombstones are grow-only, and every copy applies them whatever its own cap. Three trims tombstoned (reason `quota_trim`) what they dropped at caps that were only this copy's: the edit and restore paths trimmed to the copy's own `<HistoryMaxItems>`, and the disk reconcile's history fold trimmed to the caps converged with the copy's own vault file (`ingest_peer` under the file owner merges the mirror with a file both sides of which are this copy). So a copy holding a low cap (another client's setting, a re-ingest that took the file's cap, or a client allowing 0) turned its next edit, restore, or reconcile of a change another client made to its file into a deletion of those old versions on every copy, whatever cap the others kept. The caps already converge on the more generous one (`merge_meta_scalars`). Fix: those three trims stay local and write no tombstone; the history fold's trim in a merge with another copy (`prune_history_with_tombstones` in `ingest::fold_entry_history_into_mirror`, gated by `HistoryFoldContext::tombstone_trims`) is the only one that tombstones. A copy with the low cap gets the old versions back on its next merge with a copy that keeps more, and its cap converges up. The own-file trim settles: the save after it writes the trimmed history to the file, so the next reconcile finds nothing to add back. The merge's trim tombstones only versions this copy held. A version only the other side offered is dropped without one, and a pass whose union the trim cuts back to exactly what the mirror held is no change. Otherwise a copy that is merely behind (still holding a version this copy dropped at its own cap, which wrote no tombstone) would read as a change on every pull, and its trim would tombstone a version this copy no longer has.
  - **Proven by** `scenarios/history-low-cap-edit-keeps-peer-history.sh` (a copy at cap 1 edits; after a sync both ways the copy at cap 10 still holds every old version and the low-cap copy has them back; control: with both caps at 2, the merge's trim tombstones what it drops and a third copy at cap 10 loses those versions on pulling it), `scenarios/history-low-cap-restore-keeps-peer-history.sh` (the same for a restore) and `scenarios/history-low-cap-own-file-keeps-peer-history.sh` (a copy lowers its cap to 1, another client changes its file, its reconcile trims locally; the cap-10 copy keeps every old version after a sync, and a further open finds nothing to reconcile). Each was red without the fix (the cap-10 copy kept only the versions the low-cap copy kept). keys-engine `an_edit_at_a_low_cap_trims_without_a_tombstone`, `a_restore_at_a_low_cap_trims_without_a_tombstone`. `scenarios/ingest-ancestor-settles.sh` (rebuilt-mirror leg) and keys-engine `pulling_a_copy_behind_a_local_trim_is_no_change` cover the copy that is merely behind; both were red until the merge's trim stopped tombstoning versions only the other side offered.
  - **Consumer contract:** a trim to a copy's own cap is not a deletion. A client that wants an old version gone everywhere deletes it (`delete_history_version`, reason `user_delete`).

- **[FIXED — an unreadable history tombstone list reads as empty] One entry's unparseable `keys.history_tombstones.v1` failed the whole merge, and that entry's edits at its cap; then, held back alone, that entry never merged again.** `ingest_peer`'s history pass parses both sides' lists, and a value that didn't parse aborted the whole pass. Leaving out only that entry kept every later edit to it from every other copy, and each device's save put its own version of it over the file's. Now such a list is left out before the merge compares anything, so the entry merges like any other and goes by the other side's list if that one parses. `keepass_merge` already read one that way. The edit trim doesn't read the list (above).
  - **Proven by** keys-engine `a_copy_with_an_unreadable_tombstone_list_merges_in_full` (from a peer and from the vault file), `a_file_holding_an_unreadable_tombstone_list_is_written_once`, `an_edit_at_the_cap_leaves_an_unreadable_tombstone_list_alone`, and the `ingest_peer_tests` units (unreadable on either side or both, a readable list winning over it, and a peer's conflict resolution adopted). No keyhole scenario: the seam has no way to write a raw custom data value, so the tests put the value in a file with keepass-core's entry editor.
  - **Limit, accepted:** an old version whose deletion only the damaged list recorded can come back from a copy that still has it. Nothing is lost by that. **For whoever changes the list:** a new shape takes a new key (`.v2`), as this build would drop a `.v1` list it can't parse. A new `TombstoneReason` doesn't need one: this build reads a reason it doesn't know as `other`.

- **[FIXED — a restore protects a field either side protects] Restoring a version from before a field was protected unprotected it in the file.** `restore_entry_from_history` rebuilt the live entry's protected set from the snapshot alone, so a custom field added plain and protected later went back to plain when an older version was restored: the next save wrote its value unprotected. Restoring a snapshot another copy contributed (adopted with that copy's edit) did the same. **Fix:** the restore notes the live entry's protected field names before replacing them; a snapshot field is protected afterwards if either the snapshot or the live entry protects it, a plain snapshot value raised that way is sealed under the session key, and everything else restores as before (a field only the live entry has is still dropped).
  - **Proven by** [restore-keeps-protection.sh](scenarios/restore-keeps-protection.sh): plain then protected, restore the plain version, fresh disk read shows `Protected="True"` (red before the fix); the reverse direction (already held); a plain field stays plain and a live-only field goes; and the same on a version adopted from a peer, restored, then synced back to that peer (red before the fix).
  - **The merge, checked alongside:** `ingest_peer` never drops a protection by itself. One copy protecting a field while the other edits something else ends protected on both. But it treats the `Protected` flag as part of the field's value: a one-sided change that writes the field plain (a deliberate unprotect, or a restore that copies an older version's flags) is an ordinary one-sided change, and it propagates, even when the other copy edited the entry concurrently. The merge can't tell an unprotect from a weakening restore, so this stays as is. Likewise, resolving a held conflict by choosing the other side's value for a field takes that side's flag with it (`apply_conflict_resolution`): the user picks a value, and gets its protection level.
  - **Consumer contract:** a client restoring a version needs no protection handling of its own; the restored live entry is at least as protected as the one it replaces. History is not rewritten: the snapshot restored from stays in history as it was, so a value it held plain stays plain there (a history view should mask it by the live entry's flags). A client that unprotects a field should expect that to sync like any other edit.

- **[FIXED — every write of a custom field replaces a same-named field of the other kind] A field could be plain and protected at once.** The mirror keeps plain custom fields in `entry_custom_field` and protected ones in `entry_protected`. `set_protected_field` and `set_non_protected_custom_field` each upserted their own table only, so protecting `Pin` and then setting it plain (or the reverse) left two `Pin`s; `create_entry` and `save_entry` did the same for a list naming one field once of each kind. The projection wrote both to the file, protected first, and keepass-core's decoder reads the repeat as `Pin (2)`: nothing was destroyed, but after a reopen or a sync the name `Pin` held the protected value, which in the protect-then-plain order was the stale one, and the user's new value sat under `Pin (2)`. `build_live_snapshot` (history) kept only the plain one of the two. Now every path that writes one custom field (`write_custom_field` in `keys-engine/src/mutations.rs`: both setters, `create_entry`, `save_entry`, history restore) clears the same-named field from the other table in the same transaction. A file can't bring the state in, since the decoder renames repeated keys.
  - **Proven by** [field-one-kind.sh](scenarios/field-one-kind.sh): protected then plain, plain then protected, and `save-entry --set-protected` then plain, each with a fresh disk read showing one `Pin` of the kind written last (the first leg red before the fix, with `Pin` protected 1111 and `Pin (2)` plain 2222 in the file). keys-engine `a_field_named_twice_in_a_list_keeps_the_later_one_only` covers the list paths keyhole can't express. keyhole gains `set-field --protected` (over `set_protected_field`).
  - **Consumer contract:** writing a field of one kind replaces a field of that name of the other kind, so a plain write unprotects a protected field: a caller that means to keep a field protected writes it protected. In a create or save list naming a field twice (either kind), the later one wins. `entry` lists a field's plain row before its protected one when both exist, so a client re-saving a mirror that already holds both keeps the protected one.
  - **Still open (accepted, no migration):** a mirror that took both before this fix keeps both until that field is next written (either kind collapses it), the entry is re-saved from a client that passes both back, or the mirror is rebuilt from the file (both survive, the second as `Pin (2)`). Saves meanwhile write both, as before. The re-save keeps the protected value, which in the protect-then-plain order is the older one; the plain value it drops stays in the pre-save history record.

- **[FIXED — a user's group delete is one engine verb, and refuses to take the Recycle Bin] Composing a group delete from `recycle_entry` and `delete_group` deletes a Recycle Bin nested under the group, with everything in it.** The seam had no verb for a user's group delete, so the composition was the consumer's: `recycle_entry` for each entry under the group, then `delete_group`, whose cascade removes every group under it. A vault file can nest the bin inside an ordinary group; there the entries go into the bin and the cascade then deletes the bin with them (with keyhole: `move-group` the bin into G, `recycle` G's entry, `delete-group` G; a fresh disk read finds no bin and no entry). The composition is also not atomic, and needs its own copy of the engine's recycle rules to word a confirmation. `discard_group` (`keys-engine/src/mutations.rs`, Engine and FFI `discard_group`) now does it in one transaction, with KeePass's semantics: the group moves into the bin whole, as `recycle_group` moves it (minting the bin when it is enabled but has no group, stamping `<PreviousParentGroup>`), its subgroups and entries still inside it, so the folder structure survives and the group restores whole; with no bin and none kept, or for a group already inside the bin, the group and everything under it are deleted permanently with tombstones. (Its first version recycled the entries loose into the bin and deleted the groups, which lost the folder structure: a restore put every entry at the vault root.) It refuses with `RecycleBinInsideGroup` (last in the FFI enum) for the bin itself or a group with the bin anywhere under it, `CycleDetected` for the root, and `GroupTooDeep` when the subtree would nest past the save limit under the bin, writing nothing. Refusing is the simplest safe answer: moving the bin out first is the user's call (a re-homing delete would move it somewhere they didn't choose). `discard_group_plan` gives the same answer without writing: entry count, subgroup count (every level) and `GroupDiscardFate` (`MovedToRecycleBin` / `DeletedPermanently`).
  - **Proven by** [discard-group.sh](scenarios/discard-group.sh): bin elsewhere (plan and delete agree, the plan writes nothing, G lands in the bin with its subgroup and entries in place, both entries read as recycled and are out of live search, the AutoFill lookup and the live count, and `restore-group` brings the subtree back live), the bin directly inside, two levels down, and the bin itself (all refused, digest unchanged), no bin (everything deleted, no bin minted), a group already in the bin (everything deleted, bin kept), and the root (refused); each across a fresh disk read. keys-engine `discard_group_*` tests, including the depth refusal and an empty group (it goes to the bin too).
  - **Consumer contract:** read the plan for the confirmation, then call `discard_group`, passing `PermanentDelete::Refuse` if the plan promised the bin (see the finding below); its result says what it actually did, which can still differ from the plan if the vault changed in between (a sync, say). On `RecycleBinInsideGroup`, tell the user to move the Recycle Bin out of the group first (or, for the bin itself, to empty it or turn it off). `delete_group` stays the raw cascade (it does not refuse), for callers that mean exactly that. Events: to the bin, `GroupsAdded` for a minted bin then `GroupsRecycled` (as `recycle_group`); deleted permanently, the cascade's `EntriesDeleted` / `GroupsDeleted`. A bin view lists groups as well as entries: what was deleted as a folder sits in the bin as one. Restore it with `restore_group(uuid, None)`: it goes back under the group it came from (its `<PreviousParentGroup>`, stamped by the move into the bin), or to the top level when that group is gone or in the bin; the result's `placement` says which (`OriginalParent` / `TopLevelOriginalUnavailable`), so tell the user when it couldn't go back. Passing a parent restores there (`ChosenParent`); with none, a group outside the bin stays put (`NotInBin`, nothing written). discard-group.sh case 6 proves both placements across a fresh disk read. Only a group directly in the bin is restored to its recorded previous parent: one carried in by a deleted group came from that group, so it is restored to the top level (`TopLevelOriginalUnavailable`), never to wherever an older move had taken it from (case 7). Known limit: an entry restored on its own from inside a deleted group still goes to its recorded previous parent, which for an entry that rode in with the group is wherever an older move took it from (`restore_entry` keeps an entry's origin across moves inside the bin, so its record alone can't tell the two apart). The group side has the mirror-image limit: a live group moved straight under a group that is in the bin (not under the bin itself) is restored to the top level, not to the live group it left, because its record can't be told apart from a stale one; the placement says `TopLevelOriginalUnavailable`, so it is never silent. And a group moved within the bin has its origin overwritten (group moves stamp `<PreviousParentGroup>`; entry moves within the bin keep it), so tidying a deleted folder inside the bin forfeits its way home, again reported as top-level. Only the deleted group is announced (`GroupsRecycled`, later `GroupsRestored`): a consumer keeping per-entry state derived from recycled-ness re-derives the group's whole subtree on those events.
- **[FIXED] A merge between a delete's question and the delete could make it permanent.** A vault with no Recycle Bin, and none to mint, deletes for good, and so does deleting a group already inside the bin. Both can come from a merge after the client asked "move to the Recycle Bin?". `recycle_entry` and `discard_group` now take a `PermanentDelete`: `Refuse` when the user was told it goes to the bin, `Allow` when they were told it is permanent. With `Refuse`, a delete that would be permanent fails with `WouldDeletePermanently` and writes nothing.
  - **Proven by** [delete-expects-bin.sh](scenarios/delete-expects-bin.sh) (`recycle --expect-bin`, `discard-group --expect-bin`): the bin turned off by a merge, the group moved into the bin by a merge, and neither; each across a fresh disk read.
  - **Consumer contract:** pass what the user was told, never `Allow` by default. On `WouldDeletePermanently`, ask again, saying the delete is permanent. With `Allow`, what was deleted still goes to a bin the vault has by now: `discard_group`'s result says so, and for an entry the change event does.
- **[FIXED] An entry under a group in the Recycle Bin read as live on the entry read, and every read ignored a bin designated while disabled.** KeePass deletes a group by moving it into the bin; only the group moves, so the entries under it keep a stored `is_recycled` of 0 until the next ingest re-derives it from ancestry. Search, the AutoFill lookup and the live count already decided "recycled" by bin-subtree membership, but `entry`'s `is_recycled` (the field a client gates a fill on) returned the stored column: after a local `recycle_group` or a peer merge carrying a group's move into the bin, an entry inside read as live until the vault was re-read from its file. Reproduced red by [group-in-bin-reads-recycled.sh](scenarios/group-in-bin-reads-recycled.sh) case 2 (peer merge, warm) and discard-group.sh's warm read. Separately, search, the AutoFill lookup and the live count skipped the bin filter when the bin was disabled, though a file can designate a bin with the bin disabled and a recycle still moves into it (`bin_for_recycling`): entries in such a bin read as live. **Fix (keys-engine):** `entry` derives `is_recycled` from bin-subtree membership, and nothing reads the stored column for that answer; the bin filters key on the designated bin group, enabled or not (as KeePassXC's `isRecycled` does), so with no bin group nothing is recycled.
  - **Proven by** [group-in-bin-reads-recycled.sh](scenarios/group-in-bin-reads-recycled.sh): a vault where `keepassxc-cli rmdir` recycled a folder holding an entry and a subfolder with an entry; a peer's delete merged in, with the bin already shared and with the bin minted by the delete; each checked warm and across a fresh disk read on the entry read, live and in-bin search, the AutoFill lookup and the live count. keys-engine `a_designated_bin_counts_while_disabled` and `a_group_another_client_recycled_reads_as_recycled_after_ingest`.
  - **Consumer contract:** `EntryFull.is_recycled` is true for an entry in the bin or in any group under it; trust it (and the engine's filtered reads) rather than the entry's own group. A client composing "live entries" itself should exclude the whole bin subtree (`group_uuids_in_subtree` from the bin), never only the bin's direct entries.

- **[FIXED — refused by name] Deleting an old version of an entry whose tombstone list can't be read failed with an opaque error.** `delete_history_at` records each deletion in the entry's `keys.history_tombstones.v1` list, so it reaches every copy. When that list doesn't parse (damaged, or written by a newer build in a form this one can't read), the delete was already refused and wrote nothing, but as `Internal`, which a client can't tell from any other fault. It is now `HistoryTombstonesUnreadable` (last in the FFI enum). The refusal itself stays: deleting the version without a tombstone would let another copy bring it back, and replacing the list would drop the deletions it records. The error carries no detail from the list, whose contents are unknown.
  - **Proven by** [history-delete-unreadable-tombstones.sh](scenarios/history-delete-unreadable-tombstones.sh): the delete is refused by name; the version stays, warm and across a fresh disk read; the vault file isn't touched; and deleting another entry's version still works, its save carrying the unreadable list through unchanged. keys-engine `delete_history_at_refuses_an_unreadable_tombstone_list` adds that nothing is announced.
  - **Consumer contract:** on `HistoryTombstonesUnreadable`, tell the user the version is still there: this entry's record of deleted versions can't be read, so this build can't delete versions from it. Don't call the data damaged for certain, as a newer build may be able to read it. Retrying fails the same way.

- **[FIXED — refused by name] A vault could outgrow the largest file keepass-core reads.** A vault file holds at most `DEFAULT_LIMIT_BYTES` (256 MiB) of attachments and XML together, and keepass-core refuses to write more than it reads. keys-engine checked no total, so adding attachments, or merging two copies that each fit, left a mirror that no save could write, reported as an opaque serialisation error. **Fix (keys-engine):** `EngineError::VaultTooLarge` (last in the FFI enum) carries keepass-core's own reason. `attach_file`, `set_attachment` and `import_entry` refuse with it, writing nothing, when the attachments a save would write, plus 16 MiB for the rest of the vault, would pass the limit; an import is refused whole, never with some of its attachments. What counts is each distinct attachment that a live entry or a history version refers to, at the room it takes in the file (a third more in KDBX3); a parked conflict's bytes don't count, as no save writes them. A save makes the same sum, without the allowance, before it builds the file, so a vault far over is refused without first being copied several times in memory. A compressed KDBX3 vault over the limit that way is measured again with each attachment gzipped, one at a time in memory, because keepass-core saves it so when it doesn't fit otherwise; more than the reader would unpack (256 MiB for one attachment, 1 GiB in all) is refused before any is gzipped. Only such a vault pays for that, on every save. Adding an attachment still counts them as they are, so a vault that only fits gzipped can be edited and saved but takes no new attachment. **Why a merge isn't refused:** the merge itself is sound, and refusing it would stall sync and drop the peer's changes. It stays in the mirror, still owed to the file.
  - **Proven by** [vault-size-limit.sh](scenarios/vault-size-limit.sh), at the real limit: an attachment that doesn't fit is refused with the file unchanged and the mirror clean; two copies that each fit merge past the limit, every save is refused with the file byte-for-byte unchanged, and the merged attachment is still in the mirror; removing it from its entry isn't enough, as old versions hold it; the save lands once `largest-attachments` has named those versions and the last is deleted, and the rest, an edit made meanwhile included, survives `rm -rf` of the mirror and a fresh re-read. [vault-size-limit-kdbx3.sh](scenarios/vault-size-limit-kdbx3.sh) does the same for KDBX3: a merge too large as base64 but not gzipped is saved and survives a fresh re-read, as does one just under the limit gzipped, and one four bytes over is refused before the file is built. keys-engine's unit tests cover the exact boundary, shared bytes, history, parked conflicts, KDBX3 and a refused import, and that no attachment is read to check a vault that fits.
  - **Consumer contract:** when adding an attachment or importing an entry fails with `VaultTooLarge`, nothing was written: say the vault has no room for it. When a save fails with it, the file is as it was and every change is safe in the mirror, but each later save fails too until enough is removed. Say so, and that an entry's old versions keep the attachments they had. `largest_attachments` lists what takes the most room and every entry and old version that holds it: the room comes back once all of them have let it go. Replacing an attachment needs room for both, because the version before keeps the old one.

- **[FIXED] Recycling an entry with no Recycle Bin announced a recycle, though the entry was deleted.** With no bin and none kept, `recycle_entry` deletes the entry permanently, with a tombstone, but still emitted `EntriesRecycled`, so a consumer could offer to restore an entry that is gone. It now emits `EntriesDeleted`, as `delete_entry` does. A recycle into a bin that is designated but disabled keeps the entry, and still emits `EntriesRecycled`.
  - **Proven by** keys-engine `recycle_with_the_bin_disabled_announces_a_delete` and `recycle_into_a_designated_but_disabled_bin_announces_a_recycle`: keyhole registers no change observer, so it can't see events.

- **[FIXED — a deleted version still counts as one the entry went through] Deleting an old version could undo the edit made after it.** A merge decides each field against the latest version both copies went through, and looked for that only among the versions both still held. When a copy that hadn't caught up was still on the version deleted from the other's history, the merge fell back to an older one, against which what the stale copy still had looked newly added: a removed attachment or a cleared note came back on the live entry, and a field changed in both versions was held as a conflict. **Fix (keepass-merge):** the tombstone a deletion leaves names the version exactly (time and content hash), so it now stands in for the version, whose content is read from the copy that still has it. Nothing new is stored, and it holds for every field, whichever app made the edit. A version is matched exactly, so a file put back later, with the same name and contents, is a new version and stays. While a conflict is held, a copy now takes only the tombstones of versions it holds: any other would say it went through a version it never did.
  - **Proven by** [history-delete-attachment-stays-removed.sh](scenarios/history-delete-attachment-stays-removed.sh), and [history-delete-keepassxc.sh](scenarios/history-delete-keepassxc.sh) with KeePassXC editing, removing, adding back and merging, in KDBX4 and KDBX3. keepass-merge `tests/deleted_version_ancestor.rs` covers the other fields, an edit on the stale copy and a slow clock, and `lca_is_the_same_once_versions_are_deleted` random histories.
  - **Limits:** if every copy that is merged has lost the version, an app dropped the entry's custom data, or the stale copy was moved since (which gives its version a new time), the older version is used as before. A build from before the fix still brings the file back on its own copy.

- **[FIXED — an old version is named by what it is, not where it sits] A version chosen before a merge could be a different one when acted on.** The calls that act on an old version took its position in the entry's history list, and a position isn't an identity. With versions A, B and C listed, another copy's deletion of A merging in moves B and C down one. Deleting B at its listed position then deleted C, and wrote C's tombstone, so C went from every copy; deleting C was refused as not found while C was still there. Restoring and reading took a position too. **Fix:** `history` gives each version an `id`, and everything that acts on a version takes it. The id is the key a history tombstone already uses (modified time to the second, plus content hash), read off the tombstone the deletion would write, so nothing new is stored and the two can't disagree; it stays the same across list changes, saves and copies. Versions identical in both share an id, and a deletion takes them all, as their one tombstone does on every other copy. An id the entry no longer has is refused as `HistoryVersionGone` (last in the FFI enum). The deletion and its tombstone are now one transaction. Identifying versions takes the session key, once per listing or call, so the listing also carries the values of custom fields nothing protects, rather than cost a key fetch for each. It withholds the rest (`HistoricCustomField::Withheld`, a name and the version's own protected flag, with no value): a field the live entry or any version protects, and a login-code secret even if nothing protects it.
  - **Proven by** [history-version-survives-merge.sh](scenarios/history-version-survives-merge.sh): with another copy's deletion merged in between listing and acting, the version deleted or restored is the one chosen, on both copies and across a fresh disk read, and one that is gone is refused by name, changing nothing. keys-engine `identical_versions_share_an_id_and_go_together` and `a_version_keeps_its_id_through_the_vault_file` cover twins, and the file's whole seconds and line endings.
  - **Consumer contract:** tell versions apart by `id`; `history_index` is for display only. Identical versions share an id, so it can repeat in one listing: show those as one, or add `history_index` where a list needs unique keys. Mask a `Withheld` field whatever its flag says. Never log or print a listed version whole: the generated bindings' own descriptions include its values and id. `HistoryVersionGone` from a delete means what the user asked for has already happened; from anything else, say the version is gone. Either way, list again. An id covers the version's password, so don't log it or keep it outside the vault.

- **[FIXED — a resolution is only about what clashed] Resolving a conflict dropped every other change the other copy had made to the entry.** Two copies change the same field, so the entry is held, and one of them also changes others: the password, say. Those aren't in conflict, and the payload doesn't ask about them. But keepass-merge built the resolved entry from the resolver's own copy and applied only the answers, so the other copy's title, username, password, URL, custom fields (changed, added or removed) and icon were lost whichever side was chosen. Every copy adopts a resolution, so all of them then agreed on the old values, and the convergence checks passed. The other copy's version did stay in the entry's history. **Fix (keepass-merge):** a resolved entry takes what only one side changed from that side, by the same code an ordinary merge uses. Tags and attachments already did. The colours, URL override, base icon, auto-type, expiry and unknown XML aren't compared by the merge, so they go together with the version edited later.
  - **Proven by** [resolve-keeps-one-sided-changes.sh](scenarios/resolve-keeps-one-sided-changes.sh): each side of the clash chosen in turn, with changes made on both copies beside it, read from both files afresh. `fuzz-convergence.sh` now also checks each round that a change one side made beside the clash survives, because agreement alone can't show that both copies lost it. keepass-merge `resolution_keeps_one_sided_changes` covers every kind of change singly and in random mixes.
  - **Consumer contract:** `field_deltas`, `attachment_deltas` and `icon_delta` are the questions, not the differences. A field that differs between `local` and `remote` and has no delta is already settled for the side that changed it, and the answer doesn't affect it. Never show it as identical, or as taking the chosen side's value. The payload doesn't say yet which side that is.

## Usage

```sh
export KEYHOLE_PASSWORD=…          # read from env, never argv/history
keyhole inspect path/to/test.kdbx
keyhole list    path/to/test.kdbx --group <uuid>

# Pairing needs no vault and no password:
keyhole pair-keygen
keyhole pair-sim --kind person --pin right --payload "hello"
keyhole pair-sim --attack refuse-after-reply
keyhole pair-sim --attack drop-confirm
# Over the real transport, on the loopback interface:
keyhole pair-net --flow device-nearby
keyhole pair-net --flow person --payload "hello"
keyhole pair-net --flow person --verify-from sibling
keyhole pair-net --flow person --attack knock-interceptor-first
keyhole pair-link "keys://pair/device/…"
# Add Device, one process per device (throwaway dirs; the room is shared):
keyhole account-fleet-create /tmp/kh/trusted --name Kitchen-Mac
mkdir -m 700 /tmp/kh/room
keyhole account-pair-new /tmp/kh/new --rendezvous /tmp/kh/room --name Bob-Phone &
keyhole account-pair-trusted /tmp/kh/trusted --rendezvous /tmp/kh/room
keyhole account-fleet-read /tmp/kh/new --forget-kept
# The sync lifecycle, one process per device per run (after Add Device above;
# the new device starts from a copy of the vault file):
mkdir -m 700 /tmp/kh/peers
keyhole sync-serve /tmp/kh/trusted --vault /tmp/kh/a.kdbx --peers /tmp/kh/peers \
    --create /tmp/kh/ticket --stop-file /tmp/kh/a.stop &
keyhole sync-serve /tmp/kh/new --vault /tmp/kh/b.kdbx --peers /tmp/kh/peers \
    --join /tmp/kh/ticket --stop-file /tmp/kh/b.stop &
touch /tmp/kh/a.stop /tmp/kh/b.stop   # ends both runs; later runs drop --create/--join
# Or all of it in one process per device, on the sync service's own node:
mkdir -m 700 /tmp/kh2 /tmp/kh2/room /tmp/kh2/peers
keyhole sync-serve /tmp/kh2/a --vault /tmp/kh2/a.kdbx --peers /tmp/kh2/peers \
    --new-account Kitchen-Mac --add-device /tmp/kh2/room --create /tmp/kh2/ticket --stop-file /tmp/kh2/a.stop &
keyhole sync-serve /tmp/kh2/b --vault /tmp/kh2/b.kdbx --peers /tmp/kh2/peers \
    --join-account /tmp/kh2/room --name Bob-Phone --join /tmp/kh2/ticket --stop-file /tmp/kh2/b.stop &
# A vault's secrets sealed per member device (the keyfile is any keyfile;
# the member's 32-byte key is written to --member-keyfile):
keyhole account-vault-secrets --case created --vault-keyfile /tmp/kh/v.key --member-keyfile /tmp/kh/bob.key
# The last-copy guard, asked before and after a relaunch:
keyhole account-last-copy --case honest
# Remove Device, one process per device (the room holds alice, bob, carol and dave):
keyhole account-removal-setup /tmp/kh/rm --shared-keyfile /tmp/kh/v.key
mkdir -m 700 /tmp/kh/rm-room
keyhole account-follow /tmp/kh/rm/bob --rendezvous /tmp/kh/rm-room --serving alice &
keyhole account-follow /tmp/kh/rm/dave --rendezvous /tmp/kh/rm-room --serving alice &
keyhole account-removed-watch /tmp/kh/rm/carol --rendezvous /tmp/kh/rm-room --serving alice &
keyhole account-remove /tmp/kh/rm/alice --device carol --rendezvous /tmp/kh/rm-room \
    --await bob --await dave --await carol
keyhole account-removal-read /tmp/kh/rm/bob --forget-kept
# Lost or Stolen, the same room shape; the setup leaves the recovery code in it:
keyhole account-lost-or-stolen /tmp/kh/rm/alice --recovery-code /tmp/kh/rm/recovery-code \
    --keep bob --keep dave --rendezvous /tmp/kh/rm-room --await bob --await dave --await carol

# Across machines: --public-network instead of --peers, with something
# carrying the rendezvous and ticket files between them, and other devices
# named by id files (keyhole device-id <dir> on the device's own machine):
keyhole device-id /tmp/kh2/b > /tmp/kh2/b.device-id
keyhole sync-serve /tmp/kh2/a --vault /tmp/kh2/a.kdbx --public-network \
    --switch-off /tmp/kh2/b.device-id --stop-file /tmp/kh2/a.stop &

# --at pins the engine clock (epoch-ms) for deterministic LWW stamps:
keyhole --at 5000000 rename-group path/to/test.kdbx <uuid> "New Name"
```
