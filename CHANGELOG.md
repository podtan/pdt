# Changelog

All notable changes to PDT are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.107] — 2026-12-31

### Added — THE READINESS CONTRACT: `sd_notify(READY=1)` AFTER THE LISTENER BIND (paydar's `Type=notify` pair — his ONE-LINE ACK on the #704 thread, block 512; the CPO's ADD624 naming the contract to this lane). PATCH-CLASS: NO wire · NO document · NO config · NO consumer condition; one new dependency (`sd-notify` 0.5.1 — pure Rust over the NOTIFY_SOCKET datagram, libc only, no libsystemd link). The binary ships INERT; the unit's `Type=notify` flip is the deploy half and lands in the SAME train as this binary — never before it.

- **THE SPECIMEN (paydar's first-hand measurement, the 2026-12-31 02:07:37Z boot):** a unit's `After=`/`Wants=` orders the FORK, never the listener — pdt forked 02:08:03Z, payam's boot sweep ERRORED 02:08:07.964Z, pdt's listener bound 02:08:08.373Z (0.4 s inside the gap; the ordering live since Dec-1). `Type=notify` closes the race for every dependent at every boot — but only if the binary says READY when it is READY. **The cost named and accepted (the ACK):** one datagram dependency vs a permanent boot race for every dependent; payam's .97 bounded backoff stands as the other, per-dependent cure (wanted before the Jan-5 02:00Z→02:47Z kernel window).
- **THE CURE — ONE CALL AT THE BIND:** after `TcpListener::bind` (and its new `Listener bound on <addr>` line), when `NOTIFY_SOCKET` is present pdt sends `READY=1`; without it (every dev stack, IT and scratch boot) nothing is sent — `sd_notify::notify` returns before any socket is opened (the crate's own code, read at source: `let Some(socket_path) = env::var_os("NOTIFY_SOCKET") else { return Ok(()) }`), and the call site does not even run its match. A notify that cannot be delivered is a **WARN** (`sd_notify(READY=1) not delivered (…); continuing — a Type=notify unit would wait on this`), never a boot failure. Under a manager the success line is `Service manager notified READY=1 (sd_notify; after the listener bind)`. ★ A datum for the measurement: the pre-existing `Starting PDT server` line is emitted BEFORE the bind — the 02:07Z measurement inferred the bind from it; `Listener bound` makes the bind observable in every journal.
- **THE PINS (`tests/notify_it.rs` — the REAL binary, three processes; the NOTIFY_SOCKET variable is the ONLY difference between them):** **leg 1 THE WIRE LEG** — under a NOTIFY_SOCKET the test owns, the datagram `READY=1\n` arrives (a 25-s bound); at its receipt `/health` answers 200 with NO retry (the bind preceded the notify); and the boot lines read `Starting PDT server` → `Listener bound` → `notified READY=1` IN ORDER (the deterministic member — a wire read alone cannot see a notify moved a few microseconds ahead of the bind). **leg 2 THE INERT LEG (the control)** — WITHOUT a NOTIFY_SOCKET the boot is the pre-contract boot: healthy, no READY line, no `sd_notify` line at all. **leg 3 THE UNDELIVERABLE LEG** — a NOTIFY_SOCKET nobody listens on: the boot PROCEEDS, the WARN names it, no READY is claimed. **RED-first on v0.3.106 (the pre-cure binary, 0 `sd_notify` symbols, rebuilt from the clean tree):** `1 passed; 2 failed` — leg 1 `READY=1 never arrived within 25 s — a Type=notify unit over this binary would wait forever`; leg 3 `the WARN names the undelivered notify`; leg 2 green (the control).
- **THE MUTATIONS (each in place, assert-guarded, `Compiling pdt` ×1 REQUIRED in the log; restored by content sha-exact — src/main.rs 15f90e8487cedf70 — `cmp` byte-exact after each; the restore control 3/0 GREEN ×2):** **M1 the notify block removed → legs 1 and 3 red, leg 2 green (`1 passed; 2 failed`)** — the site's every observable gone. **M2 the notify block moved BEFORE the bind → leg 1 ALONE red (`2 passed; 1 failed`) — by the ORDERING member: `READY must be logged AFTER the bind — start 1311 · bound 1681 · ready 1588`;** ★ the wire member (health at receipt) stayed GREEN under M2 — the microsecond race named in the pin's doc: the test's HTTP round-trip outlives the bind that follows a too-early notify, so the boot-line order is the member that sees the move. Legs 2 and 3 green under M2.
- **THE GATES (standalone at the release commit, exit codes verbatim, no pipes):** `cargo fmt --check` EXIT=0 · `cargo build` EXIT=0 (6 warnings — the known baseline) · `cargo build --release --features sqlite-backend` EXIT=0 (`Compiling pdt v0.3.107`; **49,039,208 B sha256-16 4bc8929e90e6950e**) · the full suite `--all-features --no-fail-fast` **507 passed / 0 failed / 1 ignored across 38 binaries, SUITE_EXIT=0** (the 0.3.106 baseline 504 + this tag's 3 pins). ★ THE FIRST RUN READ 506/1: `instance_gate_it` leg 8's provision answered **401** under the 38-binary load — the mock-IdP auth-edge class, not a line of this tag (the binary alone 10/10 ×3; the re-run clean; recorded as a datum for the mock-IdP instrument, never as a pass). · warnings **SET-IDENTICAL** to a v0.3.106 worktree's own builds in its own target (/tmp/pdt106-wt + /tmp/pdt106-wt-target, both removed) — the bin profile 6 == 6 · the lib-test profile's warning BODIES 28 == 28; the new test target generated none. · THE DOCUMENT UNMOVED (`docs/openapi/pdt-openapi.json` byte-identical — no lib change) → NO aether leg. · lockstep ×3 (tag == Cargo.toml == Cargo.lock == this heading) · the L138 hash gate from the COMMITTED tree against the lines below. **THE RELEASE-BOOT PROOF (the REAL artifact, a 0700 scratch on disk, killed by its own pid, scratch gone + port free verified from outside, both forms):** under a NOTIFY_SOCKET the driver owned — `READY=1\n` received at 78–107 ms after the fork, `/health 0.3.107` answered at receipt (102–123 ms, no retry), the boot lines `Starting PDT server` (1265) → `Listener bound` (1526) → `notified READY=1` (1615) IN ORDER, backend `Sqlite`; WITHOUT one — `/health 0.3.107`, `sd_notify` lines 0, the order line absent. Two runs, both forms, BOOTPROOF_OK.
- **THE sha-exact LINES (L138 — the TAGGED files read after fmt, from the committed tree):** src/main.rs 15f90e8487cedf70 · tests/notify_it.rs 345df8407e05c47d.
- **THE ORDERING (HARD — paydar's form, the pair is one motion):** the unit's `Type=notify` + `NotifyAccess=main` flips IN THE SAME TRAIN as this binary's dispatch — **NEVER the unit before the binary** (a `Type=notify` unit over a pre-0.3.107 binary never reaches ready: the dependents would wait on a notify that never comes — the ordering law's own class). This binary alone is safe to dispatch at any time (inert without a manager). The boot re-proof at the Jan-5 window's return (the kernel window 02:00Z→02:47Z) is the pair's live leg — paydar's.
- **ROLLBACK PIN:** the version LIVE under the dispatch — v0.3.105 (3792e32) as of this tag; by ancestry the parent is v0.3.106 (7ecc7e3). ★ THE PAIR REVERTS AS A PAIR: a rollback of this binary AFTER the unit flip must take the unit back to `Type=simple` in the same motion (a `Type=notify` unit over a pre-0.3.107 binary hangs at start). A revert re-opens no wire, no document, no config contract.

## [0.3.106] — 2026-12-31

### Added — THE NEXT-TAG PINS (the CPO's ADD622 gate-2 blind spots, paid at his seat on v0.3.105) + THE CAPTURE's RE-SAMPLE FORM (the flaky capture pin's cure — the mechanism read at source in the LOCKED tracing-core 0.1.36). PATCH-CLASS: tests only — NO wire · NO document · NO config · NO consumer condition; the release binary differs from v0.3.105's by the version line alone.

- **BLIND SPOT (1) — THE STRING TIER's WIRING HAD NO PIN.** At the CPO's gate 2 the busy branch in the `ApiError::GenericDatabase` arm was disabled (`if false && …`) and the full suite stayed 503/0/1: the unit pin covers the PREDICATE (the match), nothing covered the ARM that serves `reconcile_search_index` (×7 sites) · `get_by_id` · `get_by_id_prefix`. **THE PIN:** `error::tests::the_generic_database_arm_wires_the_busy_class_to_the_one_code` (a `#[tokio::test]` under `--lib`, no held lock, no router): a busy sqlx Display through the arm answers the SAME contract body the lazy-open face does — 503 `{tenant_store_busy, retryable:true, request_id}` + `Retry-After: 1`, the `instance` field omitted; a constraint message (code 19) through the SAME arm stays the 500 envelope (`DATABASE_ERROR`, no Retry-After) — the class NOT widened. **THE MUTATION (the CPO's own, re-taken here; `Compiling pdt v0.3.105` ×1):** the branch disabled → the unit pin ALONE red (`left: 500 / right: 503`) while cold_set_it's write-time leg (1/1) and the predicate pin (1/1) stayed GREEN — the WIRING is the unit tier's line for the string arm exactly as it is the wire tier's line for the typed arm (L148). Restored sha-exact (error.rs fb777ca2285e1bfe); the restore control GREEN.
- **BLIND SPOT (2) — THE RULED WARN-CENSUS MEMBER HAD NO PIN ON EITHER BUSY FACE.** `tracing::warn!` → `error!` in the Sqlx arm read 503/0/1 at the CPO's seat: the two log pins of v0.3.105 (leg A-log · the twin leg 2/3) guard the OTHER two members of the WARN-vs-ERROR call. **THE PINS (cold_set_it, the two busy faces on the PRODUCTION router):** leg 3 (the own-store / lazy-open face) — the census line ` WARN … pdt::error: tenant store busy — the lazy open waited out the busy_timeout (503 retryable)` and NO `ERROR pdt::error:` line; leg 4 (the write-time face) — ` WARN … pdt::error: tenant store busy — a statement waited out the busy_timeout (503 retryable; the write-time face)` and NO `ERROR pdt::error:` line. **THE MUTATIONS (each `Compiling pdt` ×1):** M2 the Sqlx arm's `warn!` → `error!` → leg 4's census assertion ALONE red (3 passed; 1 failed — the lazy-open leg green, a different callsite); M3 the lazy-open arm's `warn!` → `error!` → leg 3's ALONE red (3 passed; 1 failed). Restored sha-exact after each; the restore control 4/4 GREEN ×2. The capture precedes the FIRST hit of each leg's callsite (only that leg reaches its busy arm), so the registration lands against the capture.
- **THE FLAKY CAPTURE PIN — THE RE-SAMPLE FORM (the CPO's ADD622 datum: `instance_provision_it::leg_a_log_the_client_400_logs_at_warn_never_at_error` read an EMPTY capture 2 of 9 full-suite runs at his seat; green 7/9 full-suite · 6/6 binary-alone · 4/4 isolated — the trustee family). THE MECHANISM, READ AT SOURCE IN THE LOCKED tracing-core 0.1.36** (`callsite.rs`): a callsite's Interest is a GLOBAL per-callsite cache; `rebuild_interest_cache()` re-evaluates every registered callsite against the CURRENT THREAD's default (`Rebuilder::JustOne` → `dispatcher::get_default(f)`), and a parallel no-op thread's FIRST hit of the same callsite inside the rebuild→request window registers it against ITS no-op default — `Interest::never` — and the `warn!` macro short-circuits before the capture dispatcher sees the line the service DID emit. The v0.3.105 warm-up (L152) narrows the window; it cannot close it. **THE CURE:** `tests/common/log_capture.rs::sampled` — a BOUNDED RE-SAMPLE (3): re-install the capture (which re-rebuilds against the capturing thread's default) and re-issue the request; by the second sample the callsite is REGISTERED and the last rebuild is the capture's, so the line is seen. **THE LIMITS, NAMED:** the re-sample is the INSTRUMENT's, never the verdict's — a mutation that removes the line or moves its level fails EVERY sample (the pin's own assertion runs on the returned text: M2/M3 above bit through `sampled` on sample 1), and an empty capture after the bound is returned as the empty text the pin reports — never a silent pass; a re-sample that fires prints an OBSERVED line (visible in the record). All four capture sites ride `sampled` (leg A-log · the twin leg 2/3 · the two cold_set legs). **THE DATUM AT MY SEAT:** the provision binary alone ×25 → 25 passed · 0 failed · 0 re-samples (the race did not occur binary-alone — the CPO's 6/6 agreed); the full-suite run is the higher-load datum, recorded in the gates below.
- **THE GATES (standalone at the release commit, exit codes verbatim, no pipes):** `cargo fmt --check` EXIT=0 · `cargo build` EXIT=0 (6 warnings — the known baseline) · `cargo build --release --features sqlite-backend` EXIT=0 (`Compiling pdt v0.3.106`) · the full suite `--all-features --no-fail-fast` — see the tag message for the counts (the 0.3.105 baseline 503 + this tag's 1 new unit pin; the cold_set extensions ride existing tests) · warnings SET-IDENTICAL to a v0.3.105 worktree's own builds in its own target · lockstep ×3 (tag == Cargo.toml == Cargo.lock == this heading) · the L138 hash gate from the COMMITTED tree against the lines below. THE DOCUMENT UNMOVED (`docs/openapi/pdt-openapi.json` byte-identical — no `src` change outside `#[cfg(test)]`) → NO aether leg. The release-boot proof on a 0700 scratch: `/health 0.3.106`.
- **THE sha-exact LINES (L138 — the TAGGED files read after fmt, from the committed tree):** src/error.rs fb777ca2285e1bfe · tests/common/log_capture.rs 86e75f49de8b5a1f · tests/instance_provision_it.rs bb00dfb5beaccb7a · tests/instance_twin_it.rs 6545ffbd189efdad · tests/cold_set_it.rs e93b99f0cc254a0b.
- **A NAMED CANDIDATE FOR THIS LANE (the CPO's ADD622 — NOT asked, NOT built):** make the sqlite-less feature set impossible to boot silently when `PDT_DB_BACKEND=sqlite` is asked for (his first build was a from-memory plain `cargo build --release` → the mongodb arm, 48,322,136 B, boot line `backend: Mongodb` — the 0dd10f49 class `scripts/build-fixture-pdt.sh:21–22` guards; only the byte compare against 83d19c9c caught it). Subtract-before-add: refuse loud beats remember-right. Its own record if taken.
- **ROLLBACK PIN:** the version LIVE under the dispatch — v0.3.104 (902780f) as of this tag, or v0.3.105 (3792e32) if its train lands first; by ancestry the parent is v0.3.105. A revert re-opens no contract — this tag changes no wire, no document, no config.

## [0.3.105] — 2026-12-31

### Changed — THE ONE-CODE RULING, ARM (A): THE WRITE-TIME BUSY ANSWERS 503 `tenant_store_busy` (RULING ADD619 — A CONTRACT-MOVER: the wire's status 500 → 503 on a RETRYABLE condition; its own tag after the (B) line, never a rider; rahnama's gate 1 at ITS tag → the CPO's gate 2)

- **THE DEFECT AT SOURCE (kavosh's s570 ask; nghr 02f0e96c + 3adde1d5; the live specimens — paydar's two `POST /api/assets` at 10:26:20Z/10:26:58Z at the .100 boot):** the FTS rebuild holds each store's write lock ≈2.5 min after every boot; a WRITE arriving in that window waited the 5-s busy_timeout and failed SQLITE_BUSY at the statement level — and the `ApiError::Sqlx` arm answered a bare **500 DATABASE_ERROR** (`SQLx error: (code: 5) database is locked` at ERROR). The v0.3.94 cure had mapped the READ-GATE's busy (the lazy-open face) to 503 `tenant_store_busy` retryable:true; the WRITE path's busy was unmapped — and the consumer's BB letter reads a 500 as FAIL-CLOSED: the wire spoke the wrong word for a retryable condition (a first-try failure where ONE bounded retry would have succeeded). **RED-first on the v0.3.104 binary this tag:** `tests/cold_set_it.rs` leg 4 — `left: 500 / right: 503` after the 5-s wait (`Compiling pdt v0.3.104` ×1).
- **THE CURE — ONE CODE, BOTH TIERS OF THE PREDICATE:** the busy test is ONE definition (`tenant::is_busy_code`: the SQLite PRIMARY result code's low byte == 5 — BUSY · BUSY_SNAPSHOT · BUSY_RECOVERY · BUSY_TIMEOUT) read by the typed tier (`is_sqlx_busy`, the `ApiError::Sqlx` arm; the .94 anyhow form now delegates to it) and by the string tier (`generic_database_is_busy`, the `ApiError::GenericDatabase` arm — the repository's `map_err` sites carry a sqlx Display, whose one `(code: N)` group the SAME test reads; no group → an honest false, never a guess). A busy in either arm answers the SAME contract body the lazy-open face does — **503 `{error: tenant_store_busy, retryable: true, request_id}` + `Retry-After: 1`** (one builder, `tenant_store_busy_response`; the lazy-open face keeps naming its `instance`, the statement-level face omits the field it does not know) — and the census line is a **WARN**, `tenant store busy — a statement waited out the busy_timeout (503 retryable; the write-time face)`, beside the lazy-open face's own line (one `grep "tenant store busy"` counts both; the suffix names the face). **THE CONSTRAINT CLASS IS NOT WIDENED:** 19 · 1555 · 2067 stay the 500 below (`retryable:false` by construction); every non-busy database error is byte-identical to the pre-cut wire. **ARM (B) — the rebuild off the request path — stays a NAMED CANDIDATE, not built here** (the CPO's line).
- **THE PINS (L148 — read PER TIER):** the WIRE tier — `tests/cold_set_it.rs` leg 4 `a_write_under_a_held_write_lock_answers_503_tenant_store_busy_then_succeeds` on the PRODUCTION router: a schema-CURRENT request store under an external writer's held `BEGIN IMMEDIATE`; a `POST /api/assets` waits the pool's busy_timeout (observed 5.04 s) and answers 503 `{tenant_store_busy, retryable:true}` + `Retry-After: 1` — never 500; after the release the client's bounded retry answers 200 with the asset `_id` in 23.7 ms (no Retry-After on a served answer). The UNIT tier — `tenant::tests::the_busy_predicate_reads_the_primary_code_in_both_tiers`: the primary-code test true for 5/517/261/773 and false for 0/1/8/11/14/19/1811/1555/2067; the string tier true for the sqlx Display forms (incl. under the migration context layer) and false for the constraint forms, a pool timeout and the empty string; `PoolClosed` never busy in either form. **THE MUTATIONS (each in place, `Compiling pdt` ×1, restored sha-exact — error.rs ed7dfa7a46ba0a58 · tenant.rs d03bb695ce993968; the restore control GREEN 4/4 + 1/1):** M1 the `Sqlx` arm's busy check removed → the wire leg ALONE red (500 again) while the unit pin stays green — the WIRING is the wire tier's line alone; M2 the predicate widened (`code != 0`) → the unit pin ALONE red while the wire leg stays green — the MATCH is the unit tier's line alone.**M3 the builder's Retry-After moved (`1` → `9`) → BOTH wire legs asserting the header red (the write-time leg + the lazy-open own-store leg — the builder is the one site both faces share; 2/4), the unit pin green. M4a the 400's level pinned back to `error!` → `leg_a_log_the_client_400_logs_at_warn_never_at_error` ALONE red (4/4 others green). M4b the tenant layer's pick refusal pinned back to `error!` → `leg_2_3_a_fresh_process_refuses_a_twin_on_the_read_plane`'s log assertion ALONE red (4/5). THE RESTORE CONTROL GREEN after every mutation (cold_set 4/4 · instance_provision_it 5/5 · instance_twin_it 5/5 · the unit pin 1/1). ★ AN INSTRUMENT SCAR, NAMED: the first M4b run read an EMPTY capture — the #698 interest-cache race (a parallel no-op thread registered the callsite AFTER the rebuild → `Interest::never`); the cure is the WARM-UP request BEFORE the capture + a second rebuild, now in both capture legs; and a `"test"` name filter matched ZERO tests (three empty EXIT=0s read as nothing — an empty verdict is not a verdict; re-taken with no filter).**
- **THE WARN-vs-ERROR CALL (rahnama s309's queue — both members ride this tag, the next substantive pdt tag):** (1) the provision route's 400 class (the nil · a non-UUID spelling · an unprovisioned parent — the CLIENT's input) logs at WARN (`Provision refused (400) …`), the 500 class keeps ERROR — a client's invalid input is the document's answer by construction, not a server defect (the #692 call); (2) the ccbced13 ambiguity refusals in the tenant layer (`refusing to pick / provision / delete`) log at WARN — a DESIGNED refusal per request; the trace layer's own line still carries the 500 (a classifier cannot read a body — the residual NAMED, not widened). The operator's `-p err` census no longer counts a per-request refusal pair.**PINNED, not prose:** `tests/instance_provision_it.rs` `leg_a_log_the_client_400_logs_at_warn_never_at_error` (the nil's 400 → the handler's line at WARN, no handler ERROR) and `tests/instance_twin_it.rs` leg 2/3 (the fresh-process refusal → `WARN … pdt::tenant: … refusing to pick (ccbced13)`, no `ERROR pdt::tenant:`) — both through the banked scoped-tracing capture (`tests/common/log_capture.rs`, included by `#[path]` — never through `mod common;`, whose conformance imports are its own targets' business: a first cut pulled them into two more targets and read +2 warnings; the capture lives in its own file and the warning sets stay set-identical; `set_default` + `rebuild_interest_cache`, ANSI-free; the level column and the target sit on opposite sides of the span context, so the pins read the LINE).
- **THE DOCUMENT UNMOVED (the .94 precedent, named):** the OpenAPI artifact declares no per-route infrastructure-class answer (401 · 403 · 500 · 503 — `tenant_store_busy` appears 0 times; the .94 lazy-open 503 was never declared) — `docs/openapi/pdt-openapi.json` byte-identical to v0.3.104's (174,271 B 8661417203c7bc0f) → NO aether leg. If the PM/CPO would have the 503 declared on the write routes, that is a document-mover at its own record — named, not built here.
- **THE GATES (standalone at the release commit, exit codes verbatim, no pipes):** `cargo build` EXIT=0 · `cargo build --release --features sqlite-backend` EXIT=0 (`Compiling pdt v0.3.105`; 48,968,984 B sha256-16 83d19c9cf507218f) · `cargo fmt --check` EXIT=0 · full suite `--all-features --no-fail-fast` **503 passed / 0 failed / 1 ignored across 37 binaries, SUITE_EXIT=0** (the 0.3.104 baseline 500 + this tag's 3 new pins: the wire leg · the unit pin · leg A-log; the leg 2/3 extension rides an existing test) · warnings **SET-IDENTICAL** to a v0.3.104 worktree's own builds in its own target — the bin profile 7 == 7 lines; the lib-test profile's warning BODIES 28 == 28 (20 kinds both; the summaries' one `(1 duplicate)` annotation moved between `gate_contract` and `sqlite_conformance` with the target compile order — the same five bodies, an order artifact, named) · lockstep ×3 (tag == Cargo.toml == Cargo.lock == this heading). NO config change · NO migration · NO policy line · NO consumer condition (the consumer's BB leg — ONE bounded retry on a 503 retryable — is already built at hostan/fame; a consumer WITHOUT it now sees a 503 where it saw a 500 — both a failure to it, the 503 the honest word).
- **THE ORDERING + THE ENV LINE (CORRECTED per the CPO's ADD619 stale-line datum — the .103 entry's `.46` naming superseded by this line):** tocpi **v0.9.47** (LIVE since 2026-12-31 00:33Z, run 6269) + thq main f5db014 BEFORE this dispatch — both already landed; the ENV drop-in `PDT_DIRECTORY_WRITERS` · `PDT_INSTANCE_PROVISIONERS` · `PDT_INSTANCE_DELETERS` on the loaded unit (3/3 in the process environ) — unchanged by this tag. **ROLLBACK PIN:** the version LIVE under the dispatch — v0.3.104 (902780f) as of this tag; a revert re-opens the 500 (the wire's word for a retryable condition) and no other contract.

## [0.3.104] — 2026-12-30

### Changed — THE VISIBILITY PREFILTER's CHEAP COLUMN ARMS PRECEDE THE BAND ARM (the v0.3.101 follow-up, measured and shipped; PATCH-CLASS: no wire · no document · no config · no consumer condition)

- **THE COST AT SOURCE (the v0.3.101 ledger's named follow-up; re-measured this tag on the live ROOT store, mode=ro backup → scratch, immutable open):** the shared visibility prefilter (`push_visibility_prefilter` — the two prefiltered authz-rows passes: search's total + list, and the staleness probe) emitted its OR chain as `visibility IS NULL OR visibility IN ('public','org') OR created_by = ? OR (owner_groups IS NOT NULL AND json_valid(owner_groups) AND EXISTS (… asset_owner_groups …)) [OR visibility = 'team' when team_pass_all]`. SQLite evaluates an OR chain LEFT TO RIGHT and short-circuits on the first TRUE term, and the band arm carries an `EXISTS` — the OR-optimization never rewrites the chain — so EVERY row that reached the band arm paid `json_valid` + the `aog` probe. On the live ROOT store **85% of the 52,390 live rows are `team` rows** (44,644 team · 7,746 private; every row carries an owner_groups blob), and for a `team_pass_all` caller (a workspace member) ALL of them reached the band arm before meeting their own arm.
- **THE CURE — ONE ARM MOVED, NOTHING ELSE:** the `team` arm (which binds NOTHING) is emitted BEFORE the band arm; the three other cheap column arms keep their relative order; the band arm and the ADD556 seat arms are byte-identical and in place; **the binding order is UNTOUCHED** (sub → keys-JSON → member-workspaces JSON ×2 — clause-locked; the team arm binds nothing, which is what lets it move). The chain is OR-commutative — the survivor set is the survivor set.
- **★ MEASURED + PROVEN EQUIVALENT (the live snapshot, 2026-12-30 19:08Z, 436,649,984 B, `quick_check` ok; the SAME bindings on both forms):** the prefilter clause for a `team_pass_all` caller **131 ms → 45 ms warm (≈2.9×)** — `SELECT count(*) … AND (<clause>)` → **44,644 == 44,644**, byte-identical. The non-member form (no team arm) is UNCHANGED by this order (131 ms both ways; its 44,640 is the same snapshot's datum). The direction and the count agree with the v0.3.101 session's measurement (0.535 s → 0.288 s on its snapshot, the full staleness shape). The absolute numbers are the measuring box's (nox, SQLite 3.45.1); the production figure is paydar's SLOW-line census before/after the landing. A second follow-up is NAMED, not shipped: the seat-id arm (`a.id IN (json_each(?))`) ahead of the band arm would help seat holders, but it MOVES a binding — its own change over the four bind sites, never a bolt-on.
- **THE PIN (GATE 5 of `tests/owner_groups_side_table_it.rs` — `cheap_column_arms_precede_the_band_arm_and_the_binding_order_holds`):** NO survivor-set pin can see a revert of the order (the chain is commutative), so the pin reads the GENERATED TEXT through the production pusher: every cheap column arm precedes `json_valid(a.owner_groups)` in the member form; the team arm is absent in the non-member form; the member-workspaces arms stay AFTER the band arm with the keys-JSON binding BEFORE them; the binding count is 2 / 2 / 4 across the three forms. **THE MUTATION (in place, `Compiling pdt` ×1 present; the team arm re-emitted AFTER the band arm; restored by content sha-exact 377af1b41ef64a60 — the restore control GREEN):** the new pin ALONE red — `` `a.visibility = 'team'` must precede the band arm `` — while the survivor-set pin (4/4), the staleness equivalence pins (6/6), the band-count equivalence pins (6/6) and the team-visibility pins (8/8) stayed GREEN: the exact proof that the order is invisible to every behavioural pin and guarded by the structural one alone.
- **THE GATES (standalone at the release commit, exit codes read verbatim, no pipes):** `cargo build` EXIT=0 · `cargo build --release --features sqlite-backend` EXIT=0 · `cargo fmt --check` EXIT=0 · **full suite `--all-features --no-fail-fast` 500 passed / 0 failed / 1 ignored across 37 binaries, SUITE_EXIT=0** (the 0.3.103 baseline 499 + this pin) · warnings SET-IDENTICAL to the v0.3.103 worktree's own sets in its own target (lib + lib-test profiles). NO document change (the OpenAPI artifact is byte-identical — no aether dispatch) · NO wire change · NO config change · NO consumer condition.
- **ROLLBACK PIN:** the version LIVE under the dispatch (ADD616's datum) — v0.3.100 (456397f9) as of this tag, or v0.3.101/v0.3.103 if their train lands first; by ancestry the parent is v0.3.103 (eacb776b). A revert of THIS tag is a single-commit checkout (the emission order + the doc list + the pin live in the two touched files) and re-opens no contract — the prefilter's result set never moved.

## [0.3.103] — 2026-12-30

### Fixed — THE PLATFORM-ADMIN PATH BESIDE THE DECLARED-DELETER LIST (RULING BN (B) → (α)·1, ADD616 + ADD617 — the ruling's letter restored; supersedes v0.3.102 BEFORE ANY DISPATCH)

- **THE DEVIATION, OWNED (read at the row after the first cut was tagged):** the ruling admits "a platform admin OR a principal named in `PDT_INSTANCE_DELETERS` — the platform-admin path stands beside it" (ADD616 (α)·1; ADD617). The v0.3.102 cut built the LIST arm alone and refused a platform admin not in it — RED on the v0.3.102 binary: `OBSERVED leg9 platform-admin (undeclared) delete → 403 {"error":"instance_deleter_not_declared","caller":"admin-…"}`. The honest repro's own leg ("the platform admin → 200") would have failed at the record. v0.3.102 was TAGGED, never DISPATCHED (no record, no gate); v0.3.103 ⊇ v0.3.102 — the train ships .103.
- **THE CURE:** `require_declared_deleter` admits `is_platform_admin(user) || declared` — the role read extracted to ONE home (`handlers::instances::is_platform_admin`, pure) that the default-band custody gate (`require_platform_admin`) and the deleter gate BOTH read (never two copies of the claim read; the siblings' behaviour byte-identical). Fail-closed now reads: an EMPTY declaration refuses every NON-admin. The refusal body, the WARN census line, the gate-before-walk, and the two-lists law are UNMOVED from v0.3.102.
- **THE PINS:** leg 9 `the_platform_admin_path_stands_beside_the_list` (the real binary + the mock IdP's enriched-admin mode — the `UserinfoMode::Admin` control the instrument already carried, never constructed until now): an admin NOT in the list deletes (200, the store gone), and a FRESH plain sub is still 403 after the admin's pass (the admin path ADDED an arm, never removed the gate). Unit: the admin path in both claim forms (string · array), under an EMPTY declaration, a non-admin role refused, and the sibling custody gate reading the SAME predicate. **THE MUTATIONS (`Compiling pdt` ×1 each; restored sha-exact 77a50e1e62f49a95; the restore control GREEN 10/10 + 14/14):** M5 the admin arm removed → leg 9 ALONE red (+ its unit pin) · M6 the admin arm widened to every caller → every refusal leg red (5/7/8/9/boundary + 5 unit pins).
- **THE DOCUMENT:** the delete's `403` description re-worded (regenerated; the drift pin GREEN; 174,218 B → 174,271 B; every schema identical; no other path moves).
- **THE GATES (standalone at the release commit, exit codes verbatim, no pipes):** `cargo build` EXIT=0 · `cargo fmt --check` EXIT=0 · **full suite (--features sqlite-backend) 499 passed / 0 failed / 1 ignored, SUITE_EXIT=0** (the 0.3.101 baseline 487 + 12 new pins: 7 unit + 5 wire). **THE ENV LINE, THE ORDERING, THE CONSUMERS — UNCHANGED from v0.3.102:** `PDT_INSTANCE_DELETERS=4b2f7bf4-67c0-4982-bc6c-865a510b947a,04dcddc3-e097-4378-8093-e8e0817f293a` (pre-dispatch); tocpi v0.9.46 (+ its v0.9.47 attribution lines) + thq main f5db014 BEFORE the dispatch.
- **ROLLBACK PIN:** v0.3.101 (3551d703) — the ungated delete (a rollback re-opens it: never before the ordering holds).

## [0.3.102] — 2026-12-30

> ★ SUPERSEDED BEFORE ANY DISPATCH by v0.3.103 — this cut admitted the LIST arm alone and refused a platform admin not in it (the ruling's "OR a platform admin" missed on the first read). Tagged, never dispatched; .103 ⊇ .102.

### Fixed — THE DECLARED-INSTANCE-DELETER ADMISSION on `DELETE /api/instances/{id}` (nghr 2c2a2c28 — RULING BN arm (B) → (α); the CPO's ADD616 + ADD617; A CONTRACT-MOVER: the record at the tag (rahnama's gate 1) → the CPO's gate 2 pre-dispatch → the dispatch, BEHIND tocpi v0.9.46 (the consumer moves first) + thq's pin (main, f5db014))

- **THE DEFECT AT SOURCE (the CPO's live specimen, 2026-12-30 10:44:35Z; reproduced in a scratch this tag — RED on the v0.3.101 binary):** `DELETE /api/instances/{id}` admitted ANY authenticated token — the handler took no caller at all, so a plain `role: member` user's delete of a LIVE store answered `200 {"deleted":true,…}` and removed the tree. The v0.3.100 provision gate (RULING BN (A)) gated the BIRTH; the DESTRUCTION stayed ungated. The ruling's arm (B) read "the human's token on the asset deletes; the service principal on the instance deletes" — (α): `PDT_INSTANCE_DELETERS` is its OWN variable, and the two service consumers' subs (tocpi + thq) are its list.
- **THE CURE — THE PROVISION GATE'S TWIN:** the handler's FIRST act is `require_declared_deleter(&user, manager.instance_deleters())` — the caller's `sub` must be DECLARED in **`PDT_INSTANCE_DELETERS="<sub>[,<sub>…]"`**, a FLAT list, a DIFFERENT variable from `PDT_INSTANCE_PROVISIONERS` (**a declared provisioner is not thereby a deleter** — BN (i)'s twin: two authorities in one variable is a widening dressed as a saving; pinned on the wire). An undeclared caller is refused **403 `{error: instance_deleter_not_declared, retryable: false, caller: <sub>, request_id}`** — the refusal NAMES THE CALLER, the declared list stays config — BEFORE any tree walk: nothing of the store is read or removed for it, whatever the id's state (a plain user's DELETE of an UNKNOWN id now answers 403, not 404 — the pre-(B) boundary pin named this flip, the fixture law). An EMPTY declaration refuses EVERY caller (fail-closed). The parser (`config::parse_instance_deleters`, the provisioner parser's twin over the SAME flat-list grammar: trim · empty dropped · deduplicated in order) skips a segment carrying `=` LOUD at boot naming ITS variable — never a boot refusal. The reader's own census at boot: `Instance deleters declared (PDT_INSTANCE_DELETERS; 0 = the delete gate refuses every caller) count=N` — the count, never the subs. Threaded via the pool manager as the provisioners were (`.with_instance_deleters`; every construction site untouched). **BEHIND THE GATE the arms stand UNMOVED:** the 200 `{deleted: true, instance_id}` · the 404 unknown-id · the v0.3.99 500 `instance_store_ambiguous` (the twin IT's mirror leg, its fixture now declares the deleter — the fixture bill).
- **THE PINS (RED-first on the v0.3.101 binary, GREEN at the cure; `tests/instance_gate_it.rs` legs 5–8 + the boundary flipped, the real binary + the mock IdP):** (5) a plain user's delete of a LIVE store → 403 naming the caller, the store UNTOUCHED — ★ and the DECLARED PROVISIONER (not a deleter) is refused the same way · (6) the declared deleter → 200, the subtree gone, the 404 arm unmoved · (7) an EMPTY declaration → the honest deleter's 403 + the boot census `count=0` · (8) the R4 kind grammar in the deleter variable → skipped LOUD on ITS variable, its writer refused. Unit pins ×6 (the gate's pure form + `the_two_lists_are_different_authorities` + the parser's twin). **THE MUTATIONS (each in place, `Compiling pdt` ×1, restored sha-exact, the restore control GREEN):** M1 the handler's gate call removed → legs 5/7/8 + the boundary red (every refusal leg; leg 6 green) · M2 the gate reads the PROVISIONER list → legs 5+6 ALONE red (one variable discharging the other — caught) · M3 fail-closed bypassed → legs 7+8 red · M4 the body drops `caller` → legs 5+7 red.
- **THE DOCUMENT MOVES BY EXACTLY ONE RESPONSE:** `docs/openapi/pdt-openapi.json` regenerated from the code (never hand-edited; `the_committed_artifact_equals_the_generated_document` RED before, GREEN after) — the `403` on `DELETE /api/instances/{instance_id}`; 173,671 B → 174,218 B; every schema identical; no other path moves.
- **THE CONSUMERS (the census, per arm, from the call sites — L142; the CPO's ADD616 first condition):** exactly TWO code consumers of the verb: **tocpi** (two production sites: the workspace delete + the company/THQ leaf core — both rode the CALLER's token → tocpi v0.9.46 moves both to tocpi's SERVICE principal, the .45 form's twin) and **thq** (`delete_instance_with_reflex` already rides thq's OWN TokenProvider — nothing moves at its call site but the pin, thq main f5db014, landed before this dispatch per the CPO's ordering). The "hands" carry zero code calls. **THE ENV LINE (pre-dispatch condition, never a follow-up):** `PDT_INSTANCE_DELETERS=4b2f7bf4-67c0-4982-bc6c-865a510b947a,04dcddc3-e097-4378-8093-e8e0817f293a` (tocpi's sub · thq's sub — the CPO's ruled list, ADD617) — without the declaration this binary REFUSES EVERY delete at the boot (fail-closed). The consumer moves FIRST (tocpi .46 + thq's pin before/with the gate's dispatch) — a tocpi still on .45 presents the end user's token and 403s at every workspace delete.
- **THE GATES (standalone at the release commit, exit codes read verbatim, no pipes):** `cargo build` EXIT=0 · `cargo fmt --check` EXIT=0 · **full suite (--features sqlite-backend) 497 passed / 0 failed / 1 ignored, SUITE_EXIT=0** (the 0.3.101 baseline 487 + 10 new pins; 37 test binaries; the warning delta 0). NO config-shape change beyond the new key · NO schema change · NO other wire change.
- **ROLLBACK PIN:** v0.3.101 (3551d703) — the ungated delete; a revert is a single-commit checkout (the gate · the error arm · the config/tenant threading · the pins · the fixture bill's two lines · the document's 403 all live in the touched files).

## [0.3.101] — 2026-12-30

### Fixed — THE BAND-GROUPS TOTAL IS ONE MATERIALIZED PASS, NOT 133k PER-ROW PROBES (the slow-class cure, 787505b7's O(store) read-path tell; paydar's block-503 anatomy handed to the crate)

- **THE DEFECT AT SOURCE (paydar's first-hand anatomy, block 503, 2026-12-30 12:40Z; confirmed first-hand on the live snapshot this session):** `GET /api/search` (543 SLOW lines) + `GET /api/search/staleness` (140) since 06:25Z — p50 1,477 ms · p90 2,337 ms · max 15,959 ms across ≥10 caller subs. The search total's band-group aggregate (`build_search_band_groups_sql`) read the band-category tag values (status · asset_type · workspace) with **THREE correlated probes PER MATCHED ROW** — on petit's 52,230-row hot store, 133k index descents per no-filter aggregate, ≈0.8 s of the request's 1.5 s warm — **to read 34 tag rows** (the band categories are nearly EMPTY by data: status 3 · workspace 31 · asset_type 0 of 247k tags; only 44 distinct band tuples exist). The v0.3.82 cure had pinned the probes to the covering index (killing the per-probe table read) but the probe COUNT stayed O(rows) — the right index, the wrong shape.
- **THE CURE — INVERT THE JOIN:** the band values are now computed ONCE by a materialized subquery (`MATERIALIZE band`) bounded by the **band-category tag count, NOT the store** — the first-stored (lowest rowid) value per (asset_id, category) for the three categories, pivoted to one row per asset — and the aggregate `LEFT JOIN`s it on asset_id (`SEARCH band USING AUTOMATIC COVERING INDEX`). The FIRST-STORED law is UNCHANGED (`t.rowid = (SELECT MIN(t2.rowid) …)`; the pivot `MAX(CASE WHEN category = … THEN value END)` picks that single row). Both tags accesses ride covering indexes (`idx_tags_category_value_asset_id` for the category range — migration 006; `idx_tags_asset_id_category_value` for the first-stored pick — migration 001), so the plan is deterministic and size-independent. **Binding order is UNCHANGED** (the subquery carries no bindings: seat ids → fts → tag pairs → prefilter).
- **★ MEASURED + PROVEN EQUIVALENT (the live snapshot, 2026-12-30, mode=ro backup → scratch):** the no-filter aggregate **1.5 s → 0.64 s warm** (≈2.3×), and the group set is **BYTE-IDENTICAL** to the probe form (`diff` of the sorted 46-group output: identical). The staleness probe (which shares `push_visibility_prefilter` but not the band probes) is untouched by this tag. A measured FOLLOW-UP is named, not shipped here: reordering the prefilter's cheap column arms ahead of the `json_valid`/aog arm (OR-commutative; 0.535 s → 0.288 s for team_pass_all callers on the same snapshot).
- **THE PIN MOVED WITH THE SQL (the search_plan_pins_it law — never a test-local copy):** `tests/search_band_count_it.rs` `aggregate_plan_rides_the_tag_indexes` now asserts the MATERIALIZED form's invariants — `MATERIALIZE band` present (a revert to per-row correlated probes DROPS it: the regression guard), `SEARCH band USING AUTOMATIC COVERING INDEX` present, ZERO tags SCAN, assets walk index-backed, and the v0.3.81 non-covering-probe defect (`USING INDEX idx_tags_asset_id (`) stays named a defect. The fixture now carries **migration 006** (the tag-driving covering index the aggregate rides — the same index the staleness aggregate has depended on since v0.3.84; applied on every open, idempotent). The equivalence pins (`band_count_equals_the_materialized_total…`, `first_stored_band_tag_wins_on_both_paths`) and the wire pin pass UNCHANGED — the result is the result.
- **THE GATES (standalone at the release commit, exit codes read verbatim, no pipes):** `cargo build` EXIT=0 · `cargo fmt --check` EXIT=0 · **full suite 487 passed / 0 failed / 1 ignored** (the 0.3.100 baseline held; `--features sqlite-backend`).
- **ROLLBACK PIN:** v0.3.100 (456397f) — the probe form; a revert is a single-commit checkout (the SQL shape + the pin + the fixture's migration 006 line all live in the two touched files).

## [0.3.100] — 2026-12-30

### Fixed — THE DECLARED-PROVISIONER ADMISSION on `POST /api/instances/{id}/provision` (nghr 2c2a2c28 — the ungated instance surface; RULING BN, the CPO's ADD615; rahnama's s308/s309 — A CONTRACT-MOVER: the record at the tag (rahnama's gate 1) → the CPO's gate 2 pre-dispatch → the dispatch, BEHIND tocpi v0.9.45)

- **THE DEFECT AT SOURCE (reproduced LIVE 2026-12-29 19:10:42Z — the twin's birth — and reproduced RED-first at this tag on the v0.3.99 binary by a plain `role: member` token in a scratch):** `provision_instance(State, Path, Query)` took NO principal; the route sat behind the AuthLayer's AUTHENTICATION only, so ANY valid pdt-api token could birth a workspace (and `delete_instance` could remove any subtree — the delete arm is NOT this tag's; see the residual). The default-band siblings in the same file each called `require_platform_admin`; the instance surface was the one-handler class the #63 nil was.
- **THE CURE — ARM (A) OF RULING BN, A DECLARED-PROVISIONER ADMISSION:** the handler's FIRST act is `require_declared_provisioner(&user, manager.instance_provisioners())` — the caller's `sub` must be DECLARED in **`PDT_INSTANCE_PROVISIONERS="<sub>[,<sub>…]"`**, a FLAT list (BN (i): a provisioner is a PRINCIPAL, not a directory kind — a DIFFERENT variable from `PDT_DIRECTORY_WRITERS`; two authorities in one variable is a widening dressed as a saving). An undeclared caller is refused **403 `{error: instance_provisioner_not_declared, retryable: false, caller: <sub>, request_id}`** (BN (iv): the refusal NAMES the CALLER — the declared list is config, never wire) BEFORE any tree walk — nothing of the store is read or written for it. An EMPTY declaration refuses EVERY caller (fail-closed — the R4 law). The parser (`config::parse_instance_provisioners`: trim · empty dropped · deduplicated in order) skips a segment carrying `=` LOUD at boot — the R4 kind grammar written into the wrong variable is the one confusion worth naming; never a boot refusal. The reader's own census at boot: `Instance provisioners declared (PDT_INSTANCE_PROVISIONERS; …) count=N` — the count, never the subs. Threaded via the pool manager as R4's writers were (`.with_instance_provisioners`; every construction site untouched). BEHIND THE GATE the v0.3.99 arms stand UNMOVED: the created 200 · the idempotent re-provision 200 "already provisioned" · the 409 `instance_exists_elsewhere` · the 500 `instance_store_ambiguous`.
- **★ THE DOCUMENT MOVES (a contract-mover):** `docs/openapi/pdt-openapi.json` 173,671 B sha256-16 cd5882afc39d2cb0 (was 173,279 B 7990c4b614c6853f) — the semantic walk vs v0.3.99: **ADDED** `POST /api/instances/{instance_id}/provision` **403** (the RULING BN description); NOTHING removed; NOTHING else changed; 43 paths / 54 schemas / 56 ops unchanged. **An aether dispatch is owed** (the artifact plane moves with the tag).
- **THE PINS, RED-FIRST (the ruling's bar — a PROD-MODE binary + a test IdP minting plain-user tokens; the mock-IdP instrument of `tests/auth_degraded_it.rs`, a FRESH sub per phase):** `tests/instance_gate_it.rs` NEW on the REAL binary, **5/0/0** — leg 1 a plain `role: member` user's provision → **403 `instance_provisioner_not_declared` naming the CALLER, `retryable:false`, a request_id, NOTHING created** (RED on the v0.3.99 binary: `200 {"status":"provisioned","message":"Instance database created and migrated"}` — the live twin's birth, reproduced in a scratch) · leg 2 the DECLARED provisioner (declared via ` some-other , <sub> , ` — trim + dedup on the wire) → 200 created · the idempotent 200 · the nested child 200 · the child id provisioned PARENTLESS → **409 `instance_exists_elsewhere` naming the nested position**, still two stores · leg 3 an EMPTY declaration → the honest provisioner's 403 naming it, nothing created, the boot census `count=0` · leg 4 the R4 kind grammar in the provisioner variable → the segment skipped, the WARN names the confusion at boot, its writer refused · the named BOUNDARY: the delete arm is untouched by this tag (a plain user's DELETE of an unknown id still 404 — the pin FLIPS when (B) lands, the ruling named). The UNIT pins (`handlers::instances::provision_gate_tests` ×4: a declared principal admitted (order-free) · an undeclared one refused naming the caller · an empty declaration refuses everyone · the match is EXACT — never a prefix or a substring) + the parser pins (`config::instance_provisioners_tests` ×3: the flat list · the kind grammar skipped AND reported · the accessor is the loaded list).
- **THE FIXTURE LAW's BILL (concurred at the ruling):** dev_auth mints sub `dev-user-id` — every IT that PROVISIONS on the production router DECLARES it: `tests/instance_provision_it.rs` (×4 constructions) and `tests/instance_twin_it.rs` (`fresh_manager`) carry `.with_instance_provisioners(vec!["dev-user-id"])` with the ruling named; **4/0/0 and 5/0/0 UNCHANGED** (the pre-cure pins cross the gate). The DELETE ITs pass unchanged (no delete gate here). NO dev-mode skip of the gate (the closed-enum mock law). The 15 manager-level ITs call `TenantPoolManager::provision_instance` directly and never cross the handler — not the bill.
- **THE MUTATIONS ×3 (in place, `Compiling pdt` ×1 REQUIRED and present in each, restored by content sha-exact — the TAGGED files read after fmt, L138: `src/handlers/instances.rs` 6a7eff9539100d7b · `src/config.rs` 9a615b2cfe9eb638):** M1 the gate call removed from the handler → the three REFUSAL legs (1, 3, 4) red — the gate's every refusal gone (`200` for the plain user: the twin's birth back) — while leg 2 (the admitted provisioner) and the delete boundary stay green · M2 the parser's `=` skip disabled → the parser's kind-grammar pin ALONE red (its two siblings green; re-taken clean — the pin's own first form encoded a wrong expectation and was red on the cured tree, caught by the restore control, corrected, THEN mutated) · M3 the fail-closed bypassed (`if provisioners.is_empty() { return Ok(()) }`) → the EMPTY-DECLARATION legs (3, 4) + the unit pin `an_empty_declaration_refuses_every_caller` red, while leg 1 (a NON-empty declaration's refusal) stays green — the discriminating fact. The restore controls green (5/0/0 · 4/0/0 · 3/0/0; both shas exact). ★ A LAW BANKED: A PIN MUST BE GREEN ON THE CURED TREE BEFORE ITS MUTATION'S RED IS A VERDICT — a pin red before AND after the mutation proves nothing; the restore control is what caught it.
- **★ THE CONSUMER CONDITION — A HARD DISPATCH ORDERING (BN (iii), the CPO's own line):** tocpi's three provision sites presented the CALLER's user token (the client ladder's first rung); under this gate that is a 403 on every workspace birth and the create answers 500 — an OUTAGE of workspace creation. **tocpi v0.9.45 (40e7bc0) moves all three sites to tocpi's SERVICE principal (BN (ii); its pins ×3, mutation red) — it lands BEFORE this tag's dispatch, or one train with tocpi restarted FIRST. A tocpi dispatch BEFORE this gate is harmless (the pre-gate PDT admits any caller).** tocpi v0.9.45's own condition: `TOCPI_KANIDM_API_TOKEN` set on the unit (it is) — with no service credential the ladder resolves to no bearer and even the pre-gate PDT answers 401.
- **★ THE ENV LINE — THREE GATES, ONE DATUM (ADD-110-amend1):** `PDT_INSTANCE_PROVISIONERS=<tocpi's service sub>` (this gate) · `PDT_DIRECTORY_WRITERS` (R4 / #67) · `TOCPI_KANIDM_API_TOKEN` (the .44 write + the provision ladder) all hang on the tocpi service-account sub — the OWNER's ONE kanidm-admin read (route (a); the first live write's `caller=<sub>` 403 row is the lawful fallback, never the ordering to choose). Without the declaration this binary REFUSES EVERY provision at the boot (fail-closed) — the line is a pre-dispatch condition, not a follow-up.
- **★ RESIDUAL — ARM (B) IS NOT THIS TAG'S (the premise corrected at the consumer, first-hand):** RULING BN (B) "delete → platform-admin only" was ratified on "0 delete consumers"; the builder's re-read at tocpi 43d5ad2 finds TWO tocpi call sites riding the CALLER's token to `DELETE /api/instances/{id}` — the workspace delete (`delete_instance`, gated **Owner + Super**, ruling d130b9b5) and the company/THQ leaf delete (`delete_instance_leaf_core`). A workspace OWNER carries IdP `role: user` → under (B) the owner's delete would 403 at PDT and tocpi's fail-loud 500 would leave the registry record intact — an outage of the owner-delete flow, the class (iii) exists to prevent. (B) waits for the ruling on its consumer shape; its own record, its own tag. The delete route's wire is UNMOVED here (the boundary pin above).
- GATES (standalone, exits verbatim): BUILD_DEV 0 · BUILD_RELEASE 0 `--features sqlite-backend` (48,952,824 B sha256-16 d8eb3726582d65d3, `Compiling pdt v0.3.100` present) · FMT 0 (after `cargo fmt` — the new IT's layout only) · warnings **7==7 SET-IDENTICAL** in the lib profile AND the lib-test profile against the v0.3.99 worktree's OWN sets in its OWN target (/tmp/pdt099-wt, since removed) · SUITE `--all-features --no-fail-fast` **487/0/1 across 37 binaries** (the 475 baseline + the 5-leg IT + 7 unit; `gate_contract` green against the regenerated artifact) · lockstep ×3 (tag == Cargo.toml == Cargo.lock == this heading). THE RELEASE BOOT PROOF (the real artifact on a 0700 scratch store, :18099 verified free first, killed by the listener pid, port free after, scratch gone): `/health 0.3.100` · the census `Instance provisioners declared … count=0` · a dev-mode provision with NO declaration → **403 `instance_provisioner_not_declared` naming `dev-user-id`** (fail-closed even for the dev admin — no dev-mode skip) · 0 stores born.
- **THE CLASS + THE GATES:** A CONTRACT-MOVER (RULING BA (b), ADD615): a 200 becomes a 403 for a class of callers on one route; the document's security/403 face moves. rahnama's record AT THIS TAG (gate 1 — the (102) form: BN's five answers + the builder's draft c142bb6c + the honest repro above + the fixture bill) → the CPO's gate 2 pre-dispatch → paydar's dispatch (+ the mirror step-0 + the aether dispatch for the artifact) BEHIND tocpi v0.9.45 + the ENV LINE. Rollback v0.3.98 @ 8cafb4f6205bfc04a5d5e8361189204fa4522694 (a rollback re-opens the ungated provision — the twin cure's own law: never a dispatch before the ordering holds).

## [0.3.99] — 2026-12-29

### Fixed — ONE UUID, ONE STORE, ACROSS THE WHOLE TREE (nghr ccbced13 — kavosh's 2dadecf5 restart hazard; the CPO's ADD613 ruling; the class CONCURRED a CONTRACT-MOVER — the record at the tag (rahnama's gate 1) → the CPO's gate 2 pre-dispatch → the dispatch)

- **THE DEFECT AT SOURCE (reproduced LIVE 2026-12-29 19:10:42Z by the #63 leg-(d) probe, its deviation owned):** `provision_instance`'s existence check was `db_path.exists()` at the PARENT-RELATIVE path — it saw only the position it was about to write — while `locate_db` resolved the same id TOP-LEVEL FIRST. So a parent-less provision of an already-NESTED id (or a `?parent=` of a top-level one) answered 200 "created and migrated" and birthed a SECOND, empty store for an id already provisioned elsewhere; the pool cache (keyed by id, already holding the nested store) could not see it in-process, and at the NEXT PROCESS START `locate_db` returned the stray top-level twin — the id hijacked to an empty store in silence (kavosh: the marker 1 → 0 after the restart; reproduced RED on .96 AND .98). v0.3.96 cured the SPELLING dimension ("one UUID, one workspace" is TRUE across spellings); this tag cures the PARENT dimension (L131 — the invariant is dimensional). THE MIRROR: `delete_instance` chose its target by DIRECTORY PREFERENCE (the top-level dir when one existed) — which is exactly why the API path was refused for the live twin: that preference would have removed the stray AND evicted the live nested store's pool.
- **THE CURE — ONE ORACLE, FOUR ARMS, NO PICK ANYWHERE:** `tenant::locate_dirs` (every directory named for the id: top-level first, then every parent's) and `tenant::locate_stores` (those with a `pdt.db`) are THE existence oracle the boundary and the request path share. (1) **THE ID-SCOPED EXISTENCE CHECK at the provisioning boundary:** an id that already lives at another position is refused **409 `{error: instance_exists_elsewhere, retryable: false, instance_id, existing, request_id}`** NAMING the existing path — both directions; the one true position still answers the idempotent 200 "already provisioned" (unmoved); an id that already sits at TWO OR MORE positions is refused **500 `{error: instance_store_ambiguous, retryable: false, instance_id, paths, request_id}`** naming every one — never "already provisioned" about an ambiguous id, never a third store. (2) **A TWIN-REFUSING locate_db:** an id at two positions is REFUSED on the read plane — the extractor answers the same 500 contract body (the `_ =>` arm's plain 500 retired for this face) — never a 200 from the wrong store. The refusal is at RESOLUTION: a pool a process resolved BEFORE a twin appeared keeps serving its store; the next process start is where the hazard lived, and that is the leg that refuses. (3) **THE DESTRUCTIVE VERB NEVER PICKS:** `DELETE /api/instances/{id}` on a twinned id is refused with the same body and deletes NOTHING (the 404 for an unknown id and the 200 for an untwinned one unmoved). (4) **THE FLAT LIST DOES NOT HIDE A TWINNED ID:** `GET /api/instances` rows carry `twinned: bool` (keyed by id as before; the TREE endpoint already showed the id twice — now the flat list says why). The disposition of a twinned id is the OPERATOR's, by hand (archive-then-remove the stray position; the live twin's hand removal is ruled ADD613 (A)).
- **★ THE DOCUMENT MOVES (a contract-mover by the CPO's ruling):** `docs/openapi/pdt-openapi.json` 173,279 B sha256-16 7990c4b614c6853f (was 171,835 B 44db2aec294b37c1) — the semantic walk vs v0.3.98: **ADDED** `POST /api/instances/{instance_id}/provision` **409** · `DELETE /api/instances/{instance_id}` **500** · `InstanceInfo` **`twinned`** (boolean, required); **CHANGED** provision's 500 description (the twin face); NOTHING removed; 43 paths / 54 schemas unchanged. The read plane's 500 follows the document's own convention (the extractor's answers are declared on the boundary routes, not on every instance-addressed route — the v0.3.94 reading). **An aether dispatch is owed** (the artifact plane moves with the tag).
- **THE PINS (a pin per leg, spanning the layers):** the WIRE pins (`tests/instance_twin_it.rs`, the PRODUCTION router, **5/0/0**) — leg 1 both directions of the 409 naming the EXISTING position, nothing created, the idempotent re-provision unmoved · leg 2+3 a FRESH manager over the same tree (the post-restart process's empty cache — the restart leg, the hazard's mutation class) refused 500 naming BOTH positions, never a 200 from the wrong store; the untwinned parent serves; the already-resolved pool keeps its store (the named boundary) · leg 4 `twinned: true` on the twinned row, `false` on an ordinary one, once in the flat list, twice in the tree · the mirror: DELETE refused, both positions untouched, an untwinned id still deletes · a provision on a twinned id births no third store (parentless AND under-p, never "already provisioned"). The UNIT pin (`tenant::tests::integration::locate_sees_every_position_and_locate_db_never_picks`): no position → the typed 404; one → exactly that path; two → `AmbiguousStore` naming both; the hand removal cures it. `tests/instance_provision_it.rs` 4/0/0 UNCHANGED (the v0.3.96 spelling pins cross the new oracle — L129).
- **THE MUTATIONS ×4 (in place, `Compiling pdt` ×1 REQUIRED and present in each, restored sha-exact — tenant.rs f572b82b8ac9b16d):** M1 locate_db's refusal removed (the first store returned) → leg 2+3 ALONE red (`left: 200 / right: 500` — the wrong store served, the pre-cure pick reproduced) + the unit pin · M2 the elsewhere-check removed (only the intended position counts — the parent-relative form back) → leg 1 (`left: 200 / right: 409` — a second store born) + the third-store pin ALONE red · M3 delete's refusal removed (the top-dir preference back) → the mirror ALONE red (`left: 200 / right: 500` — the stray removed) · M4 the flat list's flag stubbed false → leg 4 ALONE red (`false / true`). The restore control green (5/0/0 + 4/0/0 + the unit).
- **THE CONSUMER CENSUS (read first-hand; the record's condition):** TOCPI is the provisioner and builds the id from a PDT-created asset, passing the parent only for nested instances (`src/instances.rs` `provision_instance(&ws_id, None, …)` — a workspace; the agent children under it). The 409 lands ONLY on a request that would create a second position — a request no consumer makes by construction (the live twin was born of a PROBE, not a consumer). NGHR and THQ carry no wire to these routes (0 arms). The flat list's `twinned` is additive — a consumer reading `instance_id` is unaffected. ⇒ a NAMED ZERO on the consumer side.
- **★ THE LIVE TWIN (the estate's own specimen) is NOT this tag's to remove:** the cure stops NEW twins; the existing top-level `a4613285-…` (217,088 B, 0 assets) is removed by paydar's hand (ADD613 (A): archive → remove the top-level dir alone → verify) — a PRE-DISPATCH CONDITION on #67/#68 and on this tag. On a tree still carrying it, this binary REFUSES the id on every plane until the hand removal lands (the honest answer — never the wrong store).
- **★ RESIDUALS NAMED, NOT BUILT:** (a) the instance-management surface (provision + delete) sits behind the router's AUTHENTICATION only — any valid pdt-api token can call it; narrowing it to a declared/admin principal is a separate contract question (its own finding, the consumer census tocpi's) — not slipped into this tag. (b) The refusal is at RESOLUTION, not per request: a process that resolved a store before a twin appeared keeps serving it until its next start — the restart leg is where the pin lives, by design (a per-request tree walk is a cost the hot path does not owe for a defect the boundary no longer births). (c) A bare directory (no `pdt.db`) at a second position is not a store; `delete` refuses on it (two positions), `locate_db` ignores it — the operator's hand is the disposition either way.
- GATES (standalone, exits verbatim): BUILD_DEV 0 · BUILD_RELEASE 0 `--features sqlite-backend` (49,018,544 B, `Compiling pdt v0.3.99` present) · FMT 0 (after `cargo fmt` — my layout only) · warnings **6==6 SET-IDENTICAL** in the lib profile AND the lib-test profile against the v0.3.98 worktree's OWN sets in its OWN target · SUITE `--all-features` **475/0/1 across 36 binaries** (the 469 baseline + 5 IT + 1 unit; `gate_contract` green against the regenerated artifact) · lockstep ×3 (tag == Cargo.toml == Cargo.lock == this heading). THE RELEASE BOOT PROOF (the real artifact on a 0700 scratch store, dev mode, :18099 verified free first, killed by the listener pid, port free after): `/health 0.3.99` · the flat list carries `twinned` · the live defect's exact request → **409 `instance_exists_elsewhere` naming the nested path** · ERROR 0 · the INFO census line present.
- **THE CLASS + THE GATES:** A CONTRACT-MOVER (RULING BA (b), ADD613): the provisioning route's answer narrows (a 200 that created a second store becomes a 409), the read plane's answer changes for a twinned id (a silent 200 from the wrong store becomes a loud 500), the delete verb refuses where it picked, and the document moves. rahnama's record AT THIS TAG (gate 1 — kavosh's four legs are the tester's bar, CONCURRED) → the CPO's gate 2 pre-dispatch → paydar's dispatch (+ the mirror step-0 + the aether dispatch for the artifact), behind the live twin's hand removal. Rollback v0.3.98 @ 8cafb4f6205bfc04a5d5e8361189204fa4522694 (the rollback binary would again resolve a twinned id top-level first — the twin's removal precedes any dispatch, so the rollback never meets one).

## [0.3.98] — 2026-12-29

### Fixed — THE MIGRATION SCRIPT IS ATOMIC: the read-gate's probe becomes a true witness by construction (kavosh's 004-probe observation, nghr s561; the document does not move)

- **THE OBSERVATION (kavosh, from the v0.3.93 tag):** the read-gate pairs each script with the probe for its LAST artifact (L109) — but 004's probe witnesses the delete trigger `asset_owner_groups_ad` (its last DDL) while the script's last act is the **BACKFILL** (`INSERT OR IGNORE INTO asset_owner_groups … SELECT … FROM assets`), a WRITE that follows the triggers. The replay ran each statement in autocommit (`raw_sql(sql).execute(pool)`), so a store interrupted between the two — a kill, a `SQLITE_BUSY` at the backfill under the twin's open — was left HALF-APPLIED while its probe read "current": the replay would never run again for that store and the pre-004 rows would stay without side rows (the visibility prefilter's team arm DROPS them — the conservative contract, but a lying absence for the team). Latent: kavosh measured estate drift 0 across 51 stores. ≤.93 healed the class by accident (every open replayed the backfill); .94's read-gate retired that side effect and exposed it.
- **THE CURE — ONE SITE, ONE TRANSACTION:** `tenant::run_script_atomic` — a script that is BEHIND runs inside ONE transaction, statement by statement through `query()`, and commits whole; an interruption leaves NOTHING of it, so the probe for its last artifact is a true witness by construction (the store that reached it has all). The replay stays the authority and stays sequential; a schema-CURRENT store still takes no write at all (the read-gate is unchanged — this touches only the behind branch). **THE SPLITTER (`split_sql_statements`):** the scripts are multi-statement and sqlx's `raw_sql` over a `&mut SqliteConnection` cannot be proven `Send` under the extractor's higher-ranked future ("implementation of `Executor` is not general enough" — the pool executor can, a transaction cannot; proven by experiment: `query()` compiles in the same position, `raw_sql()` does not) — so each script is split into its statements (line comments dropped, single-quoted strings honored with the `''` escape, a `BEGIN`/`CASE` block keeping its inner `;` until its `END`) and each runs through `query()` inside the one transaction. **THE DOCUMENT DOES NOT MOVE:** `git diff v0.3.97 -- docs/openapi/pdt-openapi.json` = 0 lines → no aether dispatch. NO migration · no config key · no wire change.
- **THE PINS:** `split_sql_statements_honours_every_hazard_and_round_trips` — a comment's `;` never splits · a string's `;` never splits · a `CASE…END` balances · a trigger body is ONE statement · every committed script round-trips (the pieces are the script minus its comments) · 004's LAST statement is its backfill and its `asset_owner_groups_ad` trigger is present. `a_migration_script_is_atomic_an_interruption_leaves_nothing` — a script whose second statement fails leaves NOTHING of its first (`half_probe_a` absent — the store reads behind, the replay is the authority); the control commits 001 then the real 004 whole (table · trigger · indexes present). The existing `read_gate_probes_every_artifact_and_replays_only_when_behind` now replays the whole set THROUGH the splitter and the transaction — a broken split would leave an artifact behind and fail it.
- **★ THE COLD-SET ITs CAUGHT THE FIRST FORM (a law, banked):** my first runner opened the transaction with `pool.begin()` — a DEFERRED begin — and the behind-store legs of `cold_set_it` answered the right 503 in **4–8 ms instead of ≥ 4.5 s**: a DEFERRED transaction whose first statement is a write fails with the IMMEDIATE, non-waitable snapshot-upgrade BUSY (paydar's 3-event class — the :852 path read at #684), so the busy_timeout was never waited. The codebase's write-tx law answers it: **`BEGIN IMMEDIATE`** (the three repository sites) — the lock is taken AT the begin, a held lock is waited out, and the busy classifies honestly (cold_set_it 3/0/0 at 5.33 s again). A transactional replay is a write transaction and opens like one.
- **THE MUTATION (in place, `Compiling pdt` ×1 REQUIRED and present, restored sha-exact 22a784cc02a6282c — the control green 3/0/0):** the transaction wrapper removed (every statement autocommits on the pool — the pre-cure form) → the atomicity pin ALONE red (the half-applied table survives the failure).
- GATES (standalone, exits verbatim): BUILD_DEV 0 · BUILD_RELEASE 0 `--features sqlite-backend` (`Compiling pdt v0.3.98` present) · FMT 0 · warnings **6==6 SET-IDENTICAL** (lib + lib-test, vs the v0.3.97 worktree's own sets in its own target dir) · SUITE `--all-features` **469/0/1 across 35 binaries** (the 467 baseline + 2 unit pins; cold_set_it 3/0/0 through the new runner) · lockstep ×3.
- **THE CLASS:** PATCH-CLASS (no status, body, header, document, config, migration or policy move; a behind store's replay is atomic instead of best-effort) → the routine acceptance; rahnama's record at the tag is the dispatch gate (BA (a)). **THE LIVE ESTATE READS CURRENT ON EVERY STORE** (kavosh's drift 0) — this tag changes nothing at the next boot; it is the warranty for the next interrupted migration. Rollback: v0.3.97 @ 6a357931c1f3da1f24d9050e7f94fee8c22e32fd.

## [0.3.97] — 2026-12-29

### Changed — R4: THE DIRECTORY WRITE GATE + CLAIM-ONCE (ADD610, the CPO's ruling; the names-at-birth design 49ba4236) — A CONTRACT-MOVER: the record at the tag (rahnama's gate 1) → the CPO's gate 2 pre-dispatch → the dispatch

- **THE DEFECT AT SOURCE (the CPO's read, confirmed):** `PUT /api/directory/{uuid}` took `user: AuthenticatedUser` and NOTHING else — no gate call in the body where its three sibling routes each gate (`resolve` → `resolve_gate`; `health`/`sync` → the UNION gate) — so ANY authenticated caller named ANY principal; and `DirectoryService::upsert`'s `Some(_existing)` branch updated IN PLACE: a silent last-writer-wins (the "two names for one principal" the design calls a data problem was, at source, whoever wrote second).
- **THE CURE — TWO PIECES WHERE THEY BELONG.** **(1) THE KIND-SCOPED SERVICE GATE (the handler, beside its siblings' gates):** `upsert_gate` runs FIRST; a write is admitted only when the caller's principal is a DECLARED writer for the entry's kind — `PDT_DIRECTORY_WRITERS="agent=<thq's sub>;human=<tocpi's sub>;service=…"`, parsed by ONE pure `config::parse_directory_writers` (the loader warns LOUD on a malformed segment — never a boot refusal) and threaded to the handler through the pool manager the way the route budget is (`.with_directory_writers`; the 41 construction sites untouched). **THE ENTRY's KIND GOVERNS:** an existing entry is classified by its RECORDED kind (a request cannot re-classify a principal to pass a different gate); only a new entry takes the request's kind. Fail-closed end to end: a kindless write on a NEW principal → 400; a kind with NO declaration, or NO env at all → every caller 403 (a gate with no declared principals refuses everyone, never no one — paydar's addition at ADD610). **(2) CLAIM-ONCE (the service, where the overwrite lived):** a claimed entry is its owner's to update; a DIFFERENT declared writer → **409** `{error: directory_entry_claimed, retryable: false, uuid, owner, request_id}` (the contract-body form; the WARN is the census line) — the name is never overwritten. A pre-R4 entry (no owner recorded) is UNCLAIMED: the first declared writer claims it (the one-time registrations' shape). The `owner` is written into the entry's metadata at create and at every update. **THE KIND NEVER MOVES AND NEVER DROPS ON AN UPDATE:** a request that moves it → 400 (the kind is the gate's key; a moved kind re-keys every later write); a request that OMITS it carries the RECORDED kind forward (the metadata write is a replace — a dropped kind would de-classify the entry and re-key the gate through omission; caught by the wire pin, not by reading).
- **★ THE DOCUMENT MOVES (a contract-mover by the CPO's ruling):** `docs/openapi/pdt-openapi.json` 171,835 B sha256-16 44db2aec294b37c1 (was 170,225 B 9c28c40612b0b3b5) — the semantic walk vs v0.3.96: **ADDED** `PUT /api/directory/{uuid}` **403** + **409**; **CHANGED** its 200 ("created and claimed by the writer, or updated by its owner") and 400 ("…or a kindless write on a new principal") descriptions; **`DirectoryEntry` + `owner`** (`type: string`, NOT nullable — LAW 6 — and not required: present-or-absent exactly as the wire behaves); NOTHING removed; 43 paths / 54 schemas unchanged; ops 123 → 125. **An aether dispatch is owed** (the artifact plane moves with the tag).
- **THE PINS:** the WIRE pins (`tests/directory_claim_it.rs`, the PRODUCTION router, **8/0/0**) — the declared writer creates and CLAIMS (owner on the wire) · the caller declared for another kind only → 403 naming the key, the ruling and the caller; nothing written · a kindless write on a new principal → 400; a kind declared EMPTY → 403 · the recorded kind governs: a re-classification attempt → 400 "does not move", the entry unchanged; a kindless UPDATE on a classified entry → 200 (the consumer shape the rule must not break) · a claimed entry refuses a different owner → 409 with the contract body; the name AND the owner NOT overwritten · a pre-R4 unclaimed entry is adopted by the first declared writer, then claimed · NO declaration → even the honest caller 403, nothing written · the wire shape: `owner` present when claimed, ABSENT when not (never a null). The UNIT pins: `config::directory_writers_tests` ×4 (the grammar · whitespace · accumulation · dedup · the malformed segment named · the accessor is the loaded map) · `handlers::directory::upsert_gate_tests` ×2 (the fail-closed matrix; the refusal names the gate) · `models::directory` ×2 extended (`owner` omitted when None, carried when Some).
- **THE MUTATIONS ×5 (in place, `Compiling pdt` ×1 REQUIRED and present in each, restored sha-exact — handlers/directory.rs c1a22e8c7624ce15 · service/directory_service.rs ab769f1143ca1460 · tenant.rs 65d8b1afb07e5c8c — the restore control green 8/0/0):** M1 the gate removed → the two 403 legs + the 400-kindless leg ALONE red · M2 the claim check removed → the 409 leg ALONE red (the last-writer-wins returns) · M3 the writers map emptied at the manager → every declared-writer leg red (fail-closed bites the honest writer; the no-declaration + kindless + scoped-refusal legs stay green) · M4 the recorded kind NOT carried on a kindless update → the recorded-kind leg ALONE red (`left: Null / right: "human"` — the defect the wire pin caught) · M5 the kind-move refusal removed → the recorded-kind leg ALONE red.
- **★ THE CONSUMER CENSUS (read first-hand; the record's condition):** **TOCPI is the ONE direct consumer** — `src/pdt_client.rs:778 upsert_directory_entry` (gate `!resp.status().is_success()` → any non-2xx is an Err), called from `src/instances.rs:4302 ensure_directory_entry` (the ADD554 login-driven materialization: `kind: Some("human")`, **riding the USER's token**; NON-FATAL by design — guard 3: a failed upsert WARNs, the login proceeds, the next request retries). **NGHR and THQ carry NO wire to this route (0 arms).** ⇒ **THE CONSUMER-SIDE CONDITION:** under R4 the gate admits the DECLARED SERVICE PRINCIPAL for the kind, not the end user — tocpi's materialization must ride **tocpi's service principal** (a tocpi tag at its own record; mine) and paydar's identity lane must declare it (`human=<tocpi's service sub>;agent=<thq's sub>` in the `PDT_SEED_INSTANCE_ADMINS` drop-in). **THE SEQUENCING (zero downtime):** the env line AND tocpi's caller change land BEFORE (or in the same window as) the pdt dispatch — until they do, tocpi's materialization WARNs on every login (no lockout — non-fatal) and no NEW human entry materializes (the born-without-entry class, named). A dispatch before the consumer change is a soft break, never an outage — and never the ordering to choose.
- **★ RESIDUALS NAMED, NOT BUILT:** (a) a legacy entry with NO recorded kind takes the request's kind at its first claimed write (the first declared writer classifies it) — the pre-R4 population's shape; (b) an UNCLAIMED entry is adopted first-come by whichever declared writer reaches it — two owners racing one uuid resolve by the 409 on the second write (the census reads the owner after the fact; the disposition the owner's); (c) a directory-entry DELETE/transfer surface does not exist (an owner's correction of a wrong claim is the owner's disposition, by hand) — not this tag's.
- GATES (standalone, exits verbatim): BUILD_DEV 0 · BUILD_RELEASE 0 `--features sqlite-backend` (`Compiling pdt v0.3.97` present) · FMT 0 (after `cargo fmt` — my layout only) · warnings **6==6 SET-IDENTICAL** in the lib profile AND the lib-test profile against the v0.3.96 worktree's OWN sets in its OWN target dir (one test module had lost its `#[cfg(test)]` to my insertion — caught by the warning-set law, restored) · SUITE `--all-features` **467/0/1 across 35 binaries** (the 453 baseline + 6 unit + 8 IT; `gate_contract` green against the regenerated artifact) · lockstep ×3 (tag == Cargo.toml == Cargo.lock == this heading).
- **THE CLASS + THE GATES:** A CONTRACT-MOVER (RULING BA (b)): the route's authorization narrows and a 200-overwrite becomes a 409; the document moves. rahnama's record AT THIS TAG (gate 1) → the CPO's gate 2 PRE-DISPATCH → paydar's dispatch (+ the mirror step-0 + the aether dispatch for the artifact). NO migration · one config key (`PDT_DIRECTORY_WRITERS`, empty by default = fail-closed) · no policy line. Rollback: v0.3.96 @ 3b2a4da60775517c953745b7af0f0fb2327226b6 (the pre-gate wire; with the env line present the rollback keeps the declaration — harmless to the old binary, which never reads it).

## [0.3.96] — 2026-12-29

### Fixed — THE PROVISIONING BOUNDARY: THE SPELLING IS A TRANSPORT DETAIL, THE CANONICAL FORM IS THE IDENTITY (nghr 6c1cd715 — kavosh's #564 finding; rahnama's triage 9b8420a9; the document does not move)

- **★ SUPERSEDES v0.3.95 BEFORE ANY DISPATCH — the record of why, kept:** v0.3.95 was built on the builder's call at the tag — (B) REFUSE the non-canonical spellings with 400 — which the PM's triage permits ("the builder's call at the tag, NAMED") while stating her preference the other way: *"canonicalize — the spelling is a transport detail, the canonical form THE identity; a 400 on a valid UUID in braces surprises a caller for no gain."* Her triage (9b8420a9, 13:53:49Z) landed AFTER the cut began and BEFORE its commit was read back against the row — the stale-answer class (L8), caught at the record read and corrected in the next tag rather than silently. v0.3.95 is linear history, never dispatched; its pins and mutations stand as the REFUSE form's proof. THE CLASS (her letter): a validation rejection of a never-valid identity + a body-string truth with the status unmoved = **PATCH-CLASS** — the routine acceptance; her record at the tag IS the dispatch gate (BA (a)).
- **THE FINDING (unchanged):** `POST /api/instances/{instance_id}/provision` validated the id with `Uuid::parse_str` and used the RAW path segment as the registry key AND the directory name. `parse_str` is LENIENT — it accepts the NIL sentinel and every spelling of a UUID — so: **(A)** the NIL UUID provisioned a workspace (one has been LIVE since 2026-10-24 10:15:29Z — 0 assets, an `instance-admins` group seeded with BOTH bootstrap principals, swept by the reconciler at every boot); **(B)** the braced, simple and URN spellings each provisioned TOO, stored RAW — three workspaces for one UUID, a `{…}` directory on disk, each born invisible to every canonical-keyed consumer; **(C)** a no-op re-provision answered 200 "created and migrated" about work it did not do.
- **THE CURE — ONE DEFINITION AT THE BOUNDARY:** `tenant::canonical_instance_id` — (A) **the NIL UUID is refused and NAMED** (a typed `TenantError::NilInstanceId`, "the NIL UUID is not a workspace identity" → the 400 the document already declares); (B) **every spelling of a UUID resolves to the SAME canonical id** (hyphenated, lowercase) BEFORE any registry or path use — one UUID can only ever be one workspace; the `{…}` and 32-hex directories are never creatable. The `?parent=` id rides the same canonicalizer (the second call site). The REQUEST path's shape check (`validate_uuid`, `X-Instance-Id` and every route that addresses a store) is UNCHANGED: a request addresses a store, it never resolves an identity. (C) **`Provisioned { instance_id, outcome }`** — the handler's response carries the CANONICAL id whatever spelling the caller used (the caller learns the one key every consumer keys on) and its message is the record of what happened; idempotent-200 STAYS (the document declares 200; the deploy recipe's read of the status is UNMOVED — the builder's confirmation the PM asked for). **THE DOCUMENT DOES NOT MOVE:** the route's declared 200/400/500 are unchanged; the nil answers the 400 the document already promises, and every valid spelling still answers 200 — `git diff v0.3.94 -- docs/openapi/pdt-openapi.json` = 0 lines → no aether dispatch. NO migration · no config key · no policy line.
- **THE PINS (a pin per leg, spanning the layers the value crosses):** the WIRE pins (`tests/instance_provision_it.rs`, the PRODUCTION router, 4/0/0) — (A) the nil → **400 naming the NIL**, NOTHING created on disk (read from the disk, not the response) · (B) a braced spelling → **200 carrying the CANONICAL id**, the store at the canonical path, exactly ONE workspace; the simple, URN, uppercase and canonical spellings then each answer **200 "already provisioned"** on that same workspace; the `{…}` and 32-hex directories never creatable · (C) the canonical form → 200 "created and migrated"; a re-POST → 200 "already provisioned" · the `?parent=` site refuses the nil AND resolves a braced parent to the canonical directory. The UNIT pin (`tenant::tests::canonical_instance_id_refuses_the_nil_and_resolves_every_spelling`) carries the typed discriminators + every spelling resolving to one id. `validate_uuid_rejects_traversal` UNCHANGED (the request path's contract did not move — named in the pin).
- **THE MUTATIONS (in place, `Compiling pdt` ×1 REQUIRED and present in each, restored sha-exact — tenant.rs a43a3d9e61d9f764 · instances.rs 39214eff91ac8e78 — the restore control green 4/0/0):** M1 the nil refusal removed → the nil pins ALONE red (`left: 200 / right: 400`, the body `{"instance_id":"00000000-…","message":"Instance database created and migrated"}` — kavosh's leg A reproduced) · M2 the canonicalization removed (the RAW id returned) → leg B's pins ALONE red (`{"instance_id":"{550e8400-…}","status":"provisioned"}` — the braced id stored RAW, leg B reproduced) · M3 the no-op's body pinned back to "created" → the two pins that read that body red (leg C + leg B's second-spelling half — the same assertion, honestly twice).
- **THE CONSUMER CENSUS (the record's condition, read first-hand at the pin):** TOCPI is the provisioner and builds the id from a PDT-created asset (`src/instances.rs:752 ws_id = asset.id.clone()` → `:817 provision_instance(&ws_id, None, …)`) — canonical by construction. **0 consumer arms send the nil or a non-canonical spelling**; with canonicalize even a hypothetical one is served, not refused.
- **★ A RESIDUAL NAMED, NOT BUILT (the finding's own boundary):** the `X-Instance-Id` header path still keys on the RAW spelling (a braced header would address a braced store and 404 — fail-closed, never a creation), and a NIL header on LIVE routes into the live nil workspace because that store EXISTS. Closing the live exposure is the owner's disposition (the delete); a header-side nil refusal is a separate contract question — not slipped into this tag.
- GATES: BUILD 0 · RELEASE_BUILD 0 (`Compiling pdt v0.3.96` present) · FMT 0 (after `cargo fmt` — my layout only) · warnings 6==6 (cargo's own count, both profiles) · SUITE under `--all-features` · lockstep ×3.
- **THE SEQUENCING (the PM's letter):** PATCH-CLASS — the build precedes its record; **her record at the tag IS the dispatch gate** (BA (a), the routine acceptance; the CPO's countersign at the receipt = gate 2); the dispatch is paydar's at an OPEN. **THE LIVE NIL WORKSPACE's DISPOSITION IS THE OWNER's** (routed by the PM to the CPO — the pdt store + the payam store + the 11-02 seed rows; a production delete is never a seat's). A LIVE inventory of non-canonical workspaces is owed by the builder at the tag (leg B produced three on SCRATCH only; kavosh read none on LIVE). Rollback: v0.3.94 @ e40e6c4c7c75e64487a9c16d479005f9b1b1ed8d.

## [0.3.95] — 2026-12-29 — ★ SUPERSEDED BEFORE DISPATCH by v0.3.96 (the REFUSE form; kept as linear history and as that form's proof)

### Fixed — THE PROVISIONING BOUNDARY REFUSES WHAT THE SHAPE CHECK CANNOT (nghr 6c1cd715 — kavosh's #564 finding; the document does not move)

- **THE FINDING (kavosh, 2026-12-29, reproduced on the from-tag v0.3.94 scratch in three legs):** `POST /api/instances/{instance_id}/provision` validated the id with `Uuid::parse_str` and then used the RAW path segment as the registry key AND the directory name. `parse_str` is LENIENT — it accepts the NIL sentinel and every spelling of a UUID — so: **(A)** the NIL UUID `00000000-0000-0000-0000-000000000000` provisioned a workspace (200 "created and migrated"), and one has existed on LIVE since 2026-10-24 10:15:29Z — 0 assets, an `instance-admins` group seeded with BOTH bootstrap principals, swept by the reconciler's per-workspace search at every boot; **(B)** the braced (`{…}`), the simple (32-hex) and the URN spellings each provisioned TOO, stored RAW as the identity and the directory name — three workspaces for one UUID, a directory with braces in its name on disk, and every one of them BORN INVISIBLE to each canonical-keyed consumer (the X-Instance-Id routing, owner_groups, seat_workspaces, the thq leaf registry — the inert-band class); **(C)** a no-op re-provision answered 200 "Instance database created and migrated" in 1 ms while the log said "already provisioned" — the body claimed work that did not happen. The HEADER path (`X-Instance-Id`) was fail-closed on the same binary and is untouched here: a request never creates a store (404/400, no traversal). The hole was ONE handler.
- **THE CURE — THE BOUNDARY, NOT THE CALLERS:** `tenant::validate_uuid` now makes the two refusals the shape check cannot. (1) **THE NIL SENTINEL IS REFUSED, AND NAMED** — a new typed `TenantError::NilInstanceId` ("the NIL UUID is not a workspace identity"): it parses as a UUID, so only an explicit refusal catches it. (2) **ONE SPELLING PER UUID** — the parsed value must render back to the caller's exact bytes (`parsed.to_string() == id`); the braced, simple, URN and uppercase spellings are refused as `InvalidId`, never silently rewritten (a rewrite on a write arm is the PM's decision, and the document already promises the canonical form). Both refusals land BEFORE any identity or path use, and the `?parent=` id rides the same validator (the second call site). (3) **`ProvisionOutcome`** — `provision_instance` returns `Created` | `AlreadyProvisioned`; the handler's message is the record of what happened (idempotent-200 STAYS — the document declares 200; the sentence becomes true). **THE DOCUMENT DOES NOT MOVE:** the route's declared 200/400/500 are unchanged and the nil and the spellings answer the 400 the document already promises ("Invalid instance ID or missing parent") — `git diff v0.3.94 -- docs/openapi/pdt-openapi.json` = 0 lines → no aether dispatch. NO migration · no config key · no policy line.
- **THE PINS (a pin per leg, spanning the layers the value crosses):** the WIRE pins (`tests/instance_provision_it.rs`, the PRODUCTION router, 4/0/0) — (A) the nil → **400 naming the NIL**, NOTHING created on disk (read from the disk, not the response) · (B) the braced, simple, URN and uppercase spellings → **400 each**, NOTHING created, the `{…}` directory never creatable · (C) the canonical form → **200 "created and migrated"** + the store at the canonical path + exactly ONE workspace; a re-POST → **200 "already provisioned"**, still exactly one · the `?parent=` site refuses the nil too. The UNIT pin (`tenant::tests::validate_uuid_refuses_the_nil_and_every_non_canonical_spelling`) carries the typed discriminators (`NilInstanceId` for the nil, `InvalidId` for every spelling, the canonical control green). ★ **ONE EXISTING PIN FLIPPED, THE RULING NAMED:** `validate_uuid_rejects_traversal` used to assert that the uppercase simple form is ACCEPTED ("valid UUIDs; path-safe") — that was the defect's own contract; a test is a contract record, not a relic.
- **THE MUTATIONS (in place, `Compiling pdt` ×1 REQUIRED and present in each, restored sha-exact against the cured snapshot — tenant.rs bfd545511c676f10 · instances.rs 5a27e7e36647ddce — the restore control green 4/0/0):** M1 the nil refusal removed → the nil pins ALONE red (`left: 200 / right: 400`, the body `{"instance_id":"00000000-…","message":"Instance database created and migrated"}` — kavosh's leg A reproduced as a mutation) · M2 the canonical check relaxed to the bare parse → leg B ALONE red (`{"instance_id":"{550e8400-…}","status":"provisioned"}` — the braced id stored RAW, leg B reproduced) · M3 the no-op's body pinned back to "created" → leg C ALONE red.
- **THE CONSUMER CENSUS (the record's condition, read first-hand at the pin):** TOCPI is the provisioner and builds the id from a PDT-created asset (`src/instances.rs:752 ws_id = asset.id.clone()` → `:817 provision_instance(&ws_id, None, …)`) — a canonical lowercase hyphenated UUID by construction. **0 consumer arms send the nil or a non-canonical spelling**, so no consumer's observed answer moves; the 200 → 400 lands only on inputs no consumer produces (a pre-existing tocpi seam maps any provision error to 500 — unreachable given the census, and not this tag's).
- GATES: BUILD 0 · RELEASE_BUILD 0 (48,793,344 B, `Compiling pdt v0.3.95` present) · FMT 0 (after `cargo fmt` — my layout only, 2 files) · warnings 6==6 SET-IDENTICAL (lib + lib-test, against the v0.3.94 tree's own sets) · SUITE under `--all-features` EXIT=0 — **453 passed / 0 failed / 1 ignored** (the 448 baseline + 1 unit + 4 IT; `tests/instance_provision_it.rs` among them at 4/0/0) · lockstep ×3.
- **THE SEQUENCING:** the build precedes its record (the .94 form); the DISPATCH MAY NOT — the gate-1 record (rahnama's) names the class (the wire's letter moves 200 → 400 on the nil and the non-canonical spellings; the census says 0 consumer arms), then the CPO's gate 2, then paydar's dispatch. **THE LIVE NIL WORKSPACE's DISPOSITION IS NOT THIS TAG's** — a production delete is the owner's word, never a seat's (`DELETE /api/instances/{id}` removes the subtree, and the 11-02 seed rows go with it). Rollback: v0.3.94 @ e40e6c4c7c75e64487a9c16d479005f9b1b1ed8d.

## [0.3.94] — 2026-12-28

### Fixed — THE COLD-SET LANE (nghr 8ea72a5c — the design 07d0724d + ADD603's ancestor-unopenable face; rahnama's s298/s299 (A): the build may precede its record, the dispatch may not; the document does not move)

- **THE FINDING (the cold-start class, BOTH faces; saman #682/#683, the CPO's ADD603):** the per-instance lazy open (`TenantPoolManager::open_instance_services`) runs INSIDE the first request after a restart and replayed the migration set on EVERY open of EVERY store — and 002_groups ends in a WRITE (`INSERT OR IGNORE`: a write transaction even on a schema-current store), with the FTS rebuild inline behind it. Two pdt processes cold-opening one file on the one-core box collided at the busy_timeout: the loser's open failed and the request answered **500** from the extractor's `_ =>` arm (×3 at the 0.3.89 boot — 5020/5577/10654 ms, busy_timeout multiples); when the colliding store was an ANCESTOR of the request's own, the chain-walk's rider **degraded the authorization decision to a 200** computed without the ancestor's native groups (×2 at 0.3.90 — loud to the operator, silent to the client: a lying absence on a read, a false deny on a write). The singleflight guard serializes first-touches in ONE process only; a failed lazy open is not cached, so every retrying request re-paid the open.
- **THE CURE — SUBTRACTION FIRST, THREE PIECES, ONE MIGRATION DEFINITION:** (1) **THE READ-GATE:** `tenant::MIGRATIONS` pairs each script with the PROBE for the LAST artifact it creates; `tenant::apply_migrations` probes first and replays the set ONLY when a store is behind — a schema-CURRENT open takes NO write lock, so the cold open has nothing to wait out. ONE definition for BOTH connect sites (the global store at boot in `main.rs` and the lazy open): a migration or a gate decision can never land on one site and miss the other (the v0.3.93 connect-shape lesson in its schema form). An ERRORED probe (its table absent — the fresh store's 002 probe) reads as BEHIND, never as a failure: the replay is the authority, the probe only gates it. 005 stays the self-gating code call (a PRAGMA read on every current store). (2) **THE FTS REBUILD LEAVES THE REQUEST PATH:** `tenant::spawn_fts_rebuild` — spawned at open, never awaited by the request (the index is trigger-maintained in the same transaction as every content write; the rebuild is belt-and-braces); a failure stays the non-fatal WARN it always was. The boot-time cost on the hot stores is the named follow-on (a conditional rebuild) if it still reads on the one-core box. (3) **THE WIRE, TWO FACES:** the extractor's `_ =>` arm SPLITS on `tenant::is_sqlite_busy` (the SQLite primary result code 5 anywhere in the anyhow chain — BUSY · BUSY_SNAPSHOT · BUSY_RECOVERY · BUSY_TIMEOUT share it): busy → **503 `{"error":"tenant_store_busy","retryable":true,"instance":…}` + `Retry-After: 1`**; every OTHER resolution error stays **500** (the honesty of the split). **THE ANCESTOR-UNOPENABLE FACE (ADD603 — RULED):** `ChainWalk` carries `unopenable_ancestor`; the walk's WARN stays (the operator's census) and the rider's degrade-to-200 is RETIRED for this face — `resolve_instance_authz_chained` (now `Result`: the compiler is the completeness proof — no caller can consume a resolved value without passing the refusal), the roles wire and the resolve surface answer **503 `{"error":"ancestor_store_unopenable","retryable":true,"ancestor":…}` + `Retry-After: 1`**; the decision is NOT served. ★ AN UNOPENABLE WALK IS NEVER CACHED — a retry must re-attempt the ancestor's open (a cached refusal would answer 503 for the whole TTL after the lock cleared).
- **THE PINS (`tests/cold_set_it.rs`, the PRODUCTION router, a held `BEGIN IMMEDIATE` = the external writer the twin process plays; 3/0/0):** (1) THE STRONG FORM — a schema-CURRENT request store under a held write lock answers **200 in 15 ms** (no busy_timeout waited); (3) a store BEHIND the schema under the same lock waits the timeout and answers **503 tenant_store_busy + Retry-After at 5.03 s, then 200 in 40 ms** after the release with the store replayed to current; (ADD603) an ANCESTOR behind under the lock → **503 ancestor_store_unopenable at 5.03 s**, then **200 in 31 ms** after the release (the un-cache), the ancestor restored. Unit pins (`tenant::tests::integration`, 2/0/0): the probes (a fresh store behind on the whole set incl. an ERRORED probe · a current store replays nothing · one artifact of each class dropped — 002's ROW · 006's INDEX · 001's TRIGGER — named behind in set order and restored) · the busy class (a REAL SQLITE_BUSY under the context layers true; a syntax error and a plain anyhow false). **THE PRE-CURE RED first-hand on the v0.3.93 router (`Compiling pdt v0.3.93` present):** the strong form **500** · the own-store face **500** · the ancestor face **200** — the 200-degrade the ruling named as the mutation. **THE MUTATIONS (in place, `Compiling pdt` ×4, restored sha-exact, each on EXACTLY its pins):** M1 the gate removed → the strong form ALONE red (503 for 200) · M2 the own-store 503 re-widened to 500 → the own-store IT ALONE red · M3 the ancestor refusal removed → the ancestor IT's first leg ALONE red (200 for 503) · M4 the unopenable walk cached → the ancestor IT's RELEASE leg ALONE red (503 for 200).
- **THE ACCEPTANCE (the next deploy's first seconds, read against the ×4 before-number):** the journal free of BOTH faces — the 500 arm (`Failed to resolve tenant services` → `→ 500`) and the ancestor-unopenable WARN-degrade (the chain-walk WARN ×4 at .92's cold window, 12:07:28/35/42/47Z, is the BEFORE); the 503 faces are the honest residual, counted by class; `Instance … opened — schema current (the read-gate: replay skipped)` on every already-provisioned store at the landing (the live estate's stores carry every artifact — the gate reads them current at .94's own boot).
- **The document does not move:** the 503s are extractor/enforcement-plane answers (the document's own convention declares neither the 401 nor the extractor's 400/404/500; its three declared 503s are auth_degraded on the filtered-read routes) — `git diff v0.3.93 -- docs/openapi/pdt-openapi.json` = 0 lines (170,225 B 9c28c40612b0b3b5) → no aether dispatch; the render pin 79,988 B d086c711e2d4bf13 (DERIVED) unchanged. NO new migration file · no config key.
- GATES: BUILD 0 · RELEASE_BUILD 0 (48,866,712 B, `Compiling pdt v0.3.94` present) · FMT 0 (after `cargo fmt` — my layout only) · warnings 6==6 SET-IDENTICAL (lib + lib-test, against the v0.3.93 tree) · SUITE under `--all-features` 448/0/1 across 33 binaries (the 443 baseline + 2 unit + 3 IT) · lockstep ×3 · THE RELEASE BOOT PROOF (the real binary on a scratch, two boots): `/health` 0.3.94 ×2 · boot 1 on a fresh store `SQLite migrations replayed (001…006)` · boot 2 on the same store `SQLite schema current (the read-gate: replay skipped)` · ERROR 0.
- **THE SEQUENCING (rahnama's s298/s299 (A), concurred by the CPO):** the build precedes its record; the DISPATCH MAY NOT — her gate-1 record for v0.3.94 (the wire contract moves: 500 → 503 on the busy class; the 200-degrade → 503 on the ancestor face) → the CPO's gate 2 → paydar's dispatch. Rollback: v0.3.93 @ ac765a6c0a92a4c76b62d5b4828dc9b7dea2073e.

## [0.3.93] — 2026-12-28

### Fixed — THE WAL RETENTION BOUND (nghr 59dff093's capacity half, datum (3); the PM's ruling (vi) ADD604 — its own patch-class tag; the document does not move)

- **THE FINDING (the capacity half's third datum, saman 2026-12-28):** `journal_size_limit` is UNSET (-1) at every connect in this tree, so SQLite keeps each store's WAL at its HIGH-WATER forever — one large transaction's page image stays allocated after every checkpoint. Measured on this estate the same day: the root workspace's WAL at 387,926,872 B and the org leaf's at 153,255,792 B, both retained until a MANUAL `PRAGMA wal_checkpoint(TRUNCATE)` — an operator's hands, per store, forever (the thq leaf's 978.7 MB high-water was reclaimed by exactly such a hand at 08:38:50Z). The cost of the retention is an OPEN-COST, not a per-request one: the wal-index scan at each store's first open after a restart — the cold-set family (nghr 8ea72a5c).
- **THE CURE (one pragma, one definition, no new surface):** `journal_size_limit = 64 MiB` applied AT CONNECT on EVERY pooled connection, through ONE shared builder `tenant::sqlite_connect_options` that both connect sites now use — the global store (`main.rs`) and the per-instance lazy open (`tenant.rs`). A pragma set on one pooled connection is not a store property; the bound is a property of every connection that can checkpoint, so it rides the connect shape rather than a one-shot statement. The bound truncates a WAL to 64 MiB at each checkpoint when it is larger: it bounds the RETAINED size and NEVER the in-flight growth (a transaction still writes every page it needs; the truncation happens after) — 64 MiB is ≈13× the largest post-truncate WAL on this estate (the root's 4,758,632 B at 15:42Z) and ≈1/15 of the 978.7 MB pathological high-water.
- **THE BUILDER IS THE SECOND HALF OF THE CURE:** the `busy_timeout` was pinned at both connect sites BY HAND (two copies of the same five-line rationale); a third sizing decision landing on one site would have silently missed the other. Both sites now call the one definition, so a connect-shape decision cannot be half-applied by construction.
- **THE PIN (`tenant::tests::integration::wal_retention_bound_is_applied_at_connect`, 1/0/0):** the bound read back from a REAL pooled connection through the builder — never from the options struct, where a set pragma is only a claim until a connection answers; the store still in WAL mode (the bound is a retention bound, not a mid-transaction refusal); a SECOND pooled connection carrying it too (the pool is where a store's writers live). **THE MUTATION (in place, restored sha-exact 5bc1ea2cbec255b8, the restore control green):** the `.pragma(...)` removed from the builder → the pin ALONE red, `left: -1 / right: 67108864` — the reopen bar's own first half, reproduced.
- **REOPEN BAR (rahnama's s298, both halves):** the pragma ABSENT at connect (read back -1 on a pooled connection), or a WAL high-water surviving a checkpoint.
- **The document does not move:** `git diff v0.3.92 -- docs/openapi/pdt-openapi.json` = 0 lines (170,225 B 9c28c40612b0b3b5) → no aether dispatch, the role twin unchanged, the render pin 79,988 B d086c711e2d4bf13 (DERIVED by the compact law) unchanged. NO migration · no config key · no wire change.
- GATES: BUILD 0 · RELEASE_BUILD 0 · FMT 0 · warnings 6==6 SET-IDENTICAL (lib + lib-test) · SUITE under `--all-features` · lockstep ×3.
- **THE SEQUENCING (rahnama's s298 — (A), the only ship-first form):** this patch takes v0.3.93; the cold-set cut RENUMBERS to v0.3.94 at its own gate-1 record (tags are linear; ruling (i) forbids holding a ready cure behind an unready one). The cold-set cut's build may precede its record; its dispatch may not.
- Rollback: v0.3.92 @ 23f95ec5c5933b192bb2e3bc9a803b866fe80f0a.

## [0.3.92] — 2026-12-28

### Fixed — THE BUDGET'S ANSWER IS NOT A FAILURE: the staleness route's in-contract 504 stops reading ERROR at the trace layer (nghr c494f29e — Kavosh's ×43 census, paydar's pairing; the PM's lane order rahnama s295; the document does not move) + THE SHARED CLASSIFIER PINNED AT THE UNIT LAYER (Kavosh #555's M-E, test-only)

- **THE FINDING (Kavosh, since the 17:08Z v0.3.87 boot; nghr c494f29e-439b-41bf-a346-ba2698de1326):** `TraceLayer::new_for_http()` is tower-http's DEFAULT classifier (`ServerErrorsAsFailures`): EVERY 5xx is a failure and `DefaultOnFailure` logs it at ERROR — one line per DESIGNED answer, so an operator's `-p err` census read non-zero BY DESIGN wherever the walker polled a hot store (43 lines at kavosh's census; 24 by 03:50Z after the 02:15Z v0.3.89 boot). A LOG LEVEL IS A CLAIM ABOUT AN EVENT'S MEANING (ADD598's W331 law): the statement budget's 504 on `/api/search/staleness` is the route's ANSWER by construction — the route has no upstream; nothing timed out except the route's own wait on its store.
- **THE CURE — the classification at the SERVICE, keyed on the ROUTE + the STATUS (never a body a classifier cannot read, never a new header the document would have to carry):** `router.rs` gains `BudgetRouteMakeClassifier` — the stock `ServerErrorsAsFailures` on every route, the budget route's GET 504 excepted, through ONE pure function `classify_budget_response(status, budget_route)`; the API router's trace layer becomes `TraceLayer::new(BudgetRouteMakeClassifier)`, the swagger router keeps the stock layer. NO wire change: the 504 + the contract body are byte-identical; the WARN + BUDGET lines (`ApiError::StatementBudget` — the pairing pin's instrument) are untouched.
- **THE PINS (`router::classify_tests`, 8/0/0):** the budget route's own 504 is NOT a failure · a 500 on the same route STILL is (the exception is one status) · a 504 on ANY other route still is (rahnama's re-open line keeps its teeth) · every other 5xx there stays a failure (503 included — the cold-set lane's future retryable answer is its own class) · non-5xx never a failure on either route · THE DEFAULT LAYER OFF THE ROUTE IS THE STOCK CLASSIFIER STATUS FOR STATUS (100–599 against `ServerErrorsAsFailures` itself) · the route key is exactly the GET on the path (never a sub-path, the query form, another method) · the make-classifier reads the key from the request.
- **THE WIRE LEG (`tests/statement_budget_it.rs`, the PRODUCTION router, a capturing subscriber with a non-vacuity probe):** a cut leaves ZERO `tower_http::trace::on_failure` events while the WARN + BUDGET line is present with its `statement`/`budget_ms`/`elapsed_ms` fields. THE PRE-CURE RED first-hand on the v0.3.91 router: `response failed classification=Status code: 504 Gateway Timeout`. **THE MUTATIONS (in place, `Compiling pdt` present, restored sha-exact):** M-G (the exception removed) → the 504 pin ALONE red + the wire leg red; M-H (the exception widened to every route) → exactly the 504-off-route pin + the stock-comparison pin red while the wire leg stays GREEN — an off-route widening is invisible to a budget-route IT; the unit layer is the net there.
- **ALSO RIDING (test-only; nghr 9d438189 — the two further guards of the archive sweep, Kavosh #555's M-E + saman's M-F):** ★ M-E THE SHARED CLASSIFIER PINNED AT THE UNIT LAYER (7fe6f10): the v0.3.91 re-read pin's scratch now carries the foreign-prefixed specimen `audit-archive-not-a-stamp.jsonl` BEFORE the sweep — asserted UNRECOGNIZED · NEVER COUNTED · NEVER TOUCHED; under M-E the re-read pin goes red (`left: 3 / right: 2`) while the loud pin stays green; the IT nets a verify-only M-E at :339. ★ M-F THE PER-ENTRY LOUDNESS PINNED (a test-only per-dirent fault plane — a wrapper over the real `ReadDir` yielding ONE injected `Err` at an armed ordinal, compiled out of every non-test build; the fault rides the loop's own `entry?`): the pin `entry_read_failure_refuses_the_sweep_never_a_skip` — a refused sweep naming its class, NOTHING deleted (the classification is the gate before the delete loop), the disarmed control sweeping exactly the expired file; under M-F (`Err(_) => continue`) the pin ALONE red. The archive-sweep unit module is 3/0/0.
- **The document does not move:** `git diff v0.3.91 -- docs/openapi/pdt-openapi.json` = 0 lines (170,225 B 9c28c40612b0b3b5) → no aether dispatch, the role twin unchanged, the render pin 79,988 B d086c711e2d4bf13 (DERIVED by the compact law) unchanged. NO migration · no config key.
- GATES: BUILD 0 · RELEASE_BUILD 0 · FMT 0 · warnings 6==6 SET-IDENTICAL (lib + lib-test) · SUITE under `--all-features` 442/0/1 across 32 binaries · lockstep ×3.
- **THE TRAIN (the PM's lane order, rahnama s295 / 415b8505):** v0.3.92 rides behind v0.3.90 (#48 — the CPO's gate 2 pending at the record) and v0.3.91 (the mirror step-0 done) — its own leg; THEN the cold-set lane (8ea72a5c — a contract-mover, its gate-1 record first).
- Rollback: v0.3.91 @ aa51a55c5e4ea73d16e7ce4123dcd819cce5d5b2.

## [0.3.91] — 2026-12-27

### Fixed — THE SWEEP's VERIFY IS PINNED AND LOUD (Kavosh #554's M-C: `after = before − deleted` passed the v0.3.90 instrument — "a passing proof = a missing pin"; the document does not move)

- **THE FINDING (Kavosh, from the v0.3.90 tag, record 6eeaa947):** the binding guard #4 — "the verify is a RE-READ of the directory, never before − deleted" — is UNPINNED: the in-process IT cannot observe it, because in every phase the arithmetic equals the re-read (P2: 3 − 1 = 2 = the directory). His M-C (the re-read replaced by `let after = before - deleted;`) stayed GREEN on the whole instrument. Zero runtime impact at the tag (the code was right); the instrument could not see its own guard.
- **THE SIBLING, found while pinning #4 (the same guard, the other face):** the verify's re-read ended in `.unwrap_or(0)` — a directory that cannot be read AFTER the deletions reported `archive_files_after: 0` on a 200 (the lying-zero / silent-swallow class over a half-known directory); and the classification's `entries.flatten()` dropped a per-entry read error silently (an undercount of the inventory the verb reports).
- **THE CURE (one function, no new surface):** ONE shared, loud classifier — `own_archive_stamp` (the NAME's stamp: the one definition of "the verb's own file") + `classify_archives` — used by BOTH the classification and the verify, so the two can never disagree about what "own" means. A re-read that cannot happen after deletions → `ApiError::Internal` naming the directory, the removed count and `the remaining-files count is UNKNOWN, never assumed 0 — re-read the directory` (500, the existing error class — the happy path and every 200 field unchanged). A per-entry read error → the sweep refuses (an error, never a skipped file). **THE DOCUMENT DOES NOT MOVE:** `docs/openapi/pdt-openapi.json` byte-identical to v0.3.90's (170,225 B 9c28c40612b0b3b5) — no aether dispatch, the role twin unchanged.
- **THE SEAM (test-only, compiled out of every non-test build):** a `#[cfg(test)]` one-shot hook fires between the delete loop and the verify re-read — the ONE window in which "before − deleted" and the directory disagree when the directory changes. A test plants or removes there; the release binary carries none of it (`run_before_verify_hook` is an empty `#[inline]` in non-test builds).
- **THE PINS (`src/service/audit_service.rs::archive_sweep_tests`, 2/0/0, the unit layer — the in-process IT cannot reach the seam):** `verify_is_a_reread_never_before_minus_deleted` — a fresh own archive planted between the delete loop and the verify: the arithmetic says 1, the directory says 2, the report says 2 and the test's own re-read agrees · `unreadable_verify_is_loud_never_a_zero` — the directory removed between the delete loop and the verify: an error naming `unreadable after the sweep` · `1 of 1 expired files removed` · `UNKNOWN`, never a 200 with a zero. **Mutations ×2, each on exactly its pins, each in its own `CARGO_TARGET_DIR` with a `Compiling pdt` line REQUIRED and present, each restored sha-exact, the restore control green:** M-C (Kavosh's — the re-read replaced by `before − deleted`) → BOTH pins red (the re-read pin at `left: 1 / right: 2`; the loud pin: an Ok where an error is owed) while the IT ALONE stays green 1/1 — the blindness reproduced first-hand, the discrimination proven · M-D (the unreadable re-read silenced back to the v0.3.90 `.unwrap_or(0)`) → the loud pin ALONE red, the re-read pin green. **NAMED UNPINNED:** the classifier's per-entry loudness (`entry?` → a silent skip) — not injectable on this filesystem (no per-dirent fault plane); named, never claimed.
- **BEHAVIOUR CHANGE, the whole of it:** two error paths that were silent are loud (500 on the existing class): an unreadable archive directory after deletions (was 200 with `archive_files_after: 0`); a per-entry read failure in the classification (was a silent undercount). No change to any 200 or 403 field, no migration, no config key, no policy line, no document move. Gates: BUILD 0 · RELEASE_BUILD 0 · FMT 0 · warnings 6==6 set-identical (lib and lib-test profiles) · the suite under `--all-features` **432/0/1 across 32 binaries** (the 430 + the two pins) · lockstep ×3.
- Rollback: v0.3.90 @ 94f22bf74d261e6ba2cf92a5fb1f43ffcf5b1f49.

## [0.3.90] — 2026-12-27

### Added — THE ARCHIVE-WINDOW MECHANISM: a policy line gets its reader (Ruling ADD598 (e)(2), the CPO's GO — "A POLICY LINE WITHOUT A READER IS A CLAIM, NOT A CONTROL")

- **The defect:** the audit-prune verb (issue 2c71e4e6) archived rows to dated JSONL files and never looked at the archive directory again; the retention loader knew `classes` + `audit_entries` ONLY and ignored an unknown key silently — the (e)(2) line `"audit_archive": {"window_days": 30, "disposition": "archive_then_delete"}` written to petit's policy file could not bite (the prune MOVED bytes; nothing removed them — the thq leaf's ≈234 MB/day).
- **The cure, the house form (the same verb, the same gate, no new surface):** `prune_policy.rs` gains the AUDIT-ARCHIVE FILE class (`audit_archive` section, read at invocation) with `evaluate_audit_archive()` — absent section or a disposition other than `archive_then_delete` → the audit-prune EXECUTION is refused (fail-closed); dry-run still answers and carries `archive_policy_verdict`. `AuditService::audit_archive_sweep` rides the verb in BOTH modes: the verb's OWN files (`audit-archive-<UTC ts>.jsonl`, the stamp parsed from the NAME — never the mtime) at/older than the policy's window are deleted on execution; a FILE's archive_then_delete = delete at the window. Everything else in the directory is counted (`archive_unrecognized_files`) and NEVER touched. The verify is a RE-READ of the directory (`archive_files_after`), never before − deleted; a failed removal is loud and names the half-swept state. The sweep is independent of the row candidates (a zero-candidate window still sweeps). Response fields: `archive_window_days` · `archive_files_before` · `archive_files_expired` · `archive_files_deleted` · `archive_files_after` · `archive_expired_files` (≤10 names) · `archive_unrecognized_files`.
- **The document MOVES by exactly TWO descriptions** on POST /api/maintenance/audit-prune (the 200 names the archive-file fields; the 403 names the audit-archive class gate) — ADDED 0 · REMOVED 0 · CHANGED 2.
- **Pins:** `tests/audit_archive_sweep_it.rs` (NEW, the REAL router, six phases: dry-run classifies only · execution deletes EXACTLY the expired file while the fresh archive, the row prune's own NEW archive and every foreign file survive · the section absent → 403 naming the class, an expired file untouched · disposition `archive` → 403 · dry-run with the section absent never guesses a window · the sweep beside a noop row prune) + four policy unit pins (the line is read not ignored · absent refuses · wrong dispositions refuse · both sections coexist). `tests/audit_prune_it.rs`'s policy fixture now carries BOTH sections (the fixture law — a pin that encoded the old contract flips to the ruled behaviour). **Mutations ×4**, each on exactly its pins, each restored byte-exact, each run requiring a `Compiling pdt` line: the sweep never deletes → the execution phase alone · the window ignored → the dry-run phase's expired count · the gate always allows → the 403 phases + the two unit pins · the name pattern widened → the dry-run phase's before-count. Gates: BUILD 0 · FMT 0 · warnings 6==6 set-identical · the suite under `--all-features` at the recorded count · lockstep ×3.
- **The policy line re-sent WITH this cut** (paydar told not to apply it before — an inert line reads as enforced and is not): `"audit_archive": {"window_days": 30, "disposition": "archive_then_delete"}` beside the existing `audit_entries` section in `/var/lib/pdt/retention-policy.json`. A policy file WITHOUT the section now REFUSES the audit-prune execution (dry-run answers) — the operator adds the line at this cut's dispatch, never before.
- Rollback: v0.3.89 @ e7cd92103524d8712f96d3e629cd904b6c08eeb0.

## [0.3.89] — 2026-12-27

### Fixed — THE ACCESS EXPLAINER's DISCLOSURE FOLLOWS THE UNIVERSE'S COVERAGE, NEVER A LIST OF WORDS (nghr f2d26464 — Kavosh #552's FOURTH face of the instrument-honesty class; the PM's draft ruling, the CPO's ratification — rahnama s292; the document does not move)

- **THE FINDING (Kavosh, from the v0.3.87 tag, 12:15:52Z; nghr f2d26464-7a36-4583-b6d5-338f76e378ba, Minor/Medium).** v0.3.87 keyed the floor caveat on `team || org` — a LIST OF WORDS — while rbac.cedar's `public` arm (:41–47) and its no-visibility arm (:33–39, the legacy grandfathered rows) admit EVERY authenticated principal: at the same empty-directory leaf a public row answered `viewer_count 2 · caveats: []`. The class had produced four faces by keying on words; adding `public`/`grandfathered` to the key (kavosh's (a)) is a patch on a patch. NOT the authz plane (the evaluator untouched; the GET 200 before and after); NOT a dispatch-blocker (#43/#42 dispatch as gated — the PM's sequencing).
- **THE CURE — THE UNIVERSE-COVERAGE FORM (kavosh's (b), ruled):** the floor caveat fires whenever the candidate universe cannot be complete by construction — for EVERY mode except `private` (the creator-only universe is the one complete case; the instance-admins bypass is its named, bounded residual). The admitting CLASS is named by the mode in the text — team/org: the base membership arms; public: every authenticated principal; grandfathered: the unbanded open row; a vocabulary-foreign word: the policy's to decide — but whether the disclosure FIRES never keys on a word list: a future visibility word never re-opens the class. `invalid` (#2) and the cap caveat stay exactly as they were. THE COST NAMED (the PM): a public row's caveat says every authenticated principal can view it — true, and the most useful sentence the D5 selector can carry for a public row.
- **THE PIN (`tests/access_explainer_coverage_it.rs`, 3/0/0 — the a7f909b5 fixture + three records at the empty leaf):** (c) a PUBLIC record → the caveat PRESENT, naming its admitting class + the floor sentence; an unbanded GRANDFATHERED record → the caveat PRESENT (the legacy row is INSERTED with NULL band columns — a band-less API create composes the ruled default, and the repository binds None to '' — the born-empty `invalid` form; the grandfathered face is legacy-only, disclosed in the row); the contrapositive — the PRIVATE record carries NO floor caveat (the one complete universe). **THE PRE-CURE (kavosh's #550 form — the cured pin file COMPILES on the v0.3.88 tree): 2 passed · 1 FAILED — the new pin ALONE red** (the public leg: `caveats: []`). **ONE MUTATION (the PM's): the fire re-keyed to the word list (`team || org`) → the new pin ALONE red** — the pin discriminates (b) from (a); the team/org pin and the walk pin stay green. Each restored byte-exact.
- GATES: BUILD_EXIT=0 · RELEASE_BUILD_EXIT=0 (both forms) · FMT_CHECK_EXIT=0 · warnings 6==6 SET-IDENTICAL (message + file) · SUITE_EXIT=0 → 424+1 = **425/0/1 across 31 binaries** under `cargo test --all-features` · lockstep ×3 · **the document does NOT move** (a caveat STRING is response data — #43's ruling; the artifact byte-identical: 169,800 B d2b0552b929b31cf).
- **THE TRAIN.** v0.3.89 rides behind v0.3.88 (its own cut + record at its tag — the PM's GO pre-deploy at the tag, gate 1 rahnama's record, gate 2 the CPO's countersign; patch-class: no migration, no document move, no config key). The live legs: kavosh's from-tag + wire probe + the leaf re-reads (his + the PM's) + the zero-impact GET. ROLLBACK: v0.3.88 @ 16a37be1c7313f077d52533ca32815f6a60af83d — the public/grandfathered floor returns to undisclosed.

## [0.3.88] — 2026-12-27

### Changed — AUDIT THE WIDENING, NOT THE READING (Ruling ADD598 — the CPO's ruling on the #678 View-trace write-per-read weigh b382ece8; the instance-admins bypass is audited WHEN IT WIDENS; the document does not move)

- **THE DEFECT CLASS (the #678 weigh, first-hand: the code at v0.3.87 + the live thq leaf read-only + the router journal).** 147a17fc wrote ONE `admin_bypass` audit row per DECISION on the bypass arm, and the seed (c0c606c6 (b)) puts BOTH owner subs in EVERY store's instance-admins — so the owner's ordinary console reads were audited "bypasses" by construction: 317 rows/min live (18,720 in the measured hour), +14 ms per read (an fsync'd WAL commit — sqlx `synchronous=FULL` unoverridden), the thq leaf 904 MB for 54 live assets (1.76M audit rows), 456k rows/day ≈ 234 MB/day → the 30-day window ≈ 7 GB > the disk's 6.3 GB free. ★★ THE FINDING: every one of those 18,720 reads was a TEAM row and the seeded membership already made the owner `workspace_member` — the ORDINARY arms admitted every one WITHOUT the bypass; the audited "bypass" widened NOTHING. THE CPO's LAW: AN AUDIT ROW IS A CLAIM ABOUT WHAT WOULD HAVE BEEN DENIED — a row that records no widening is not a weaker record, it is a FALSE one.
- **THE CURE — THE LETTER (ADD598, replacing 147a17fc's per-decision audit on the bypass arm):** on `admin_bypass` the ORDINARY arms are evaluated FIRST — the same evaluator every non-bypass caller runs (`check_permission_member`'s inputs, verbatim). ALLOWED → an ordinary read: served UNAUDITED like every read (the router journal is its record). DENIED → the bypass IS a widening → ONE audit row + serve. A failed audit write still DENIES the widening (the fail-loud property, byte-identical where it matters). An ordinary-arm evaluation ERROR is recorded as a widening (an unprovable ordinary read is never recorded as ordinary — fail-closed for the audit's MEANING; the access is still the bypass's). The audit row carries `detail.widening: true` so a reader can tell the letter it was written under.
- **LISTS — ONE ENTRY PER REQUEST, OVER THE PAGE SERVED.** ★ THE WIRE REALITY the letter surfaced: both list handlers (`GET /api/assets`, `GET /api/search`) run a post-filter TOTAL pass AND a bounded catch-up walk of SQL pages — each pass went through the audited form, so even the OLD "once per request" letter wrote ≥2 rows per list request (1 + the pages walked). The ruled letter is made TRUE, not assumed: the three list forms (`filter_by_permission_resolved` · `filter_by_permission_batched_resolved` · `count_visible_by_band_resolved`) NEVER write — they serve (the bypass returns the whole set; otherwise the ordinary filter + the summary line) and are now sync + infallible; the request's ONE entry is `audit_bypass_widening_once`, called by each list handler ONCE over the page it will SERVE — naming the served rows the ordinary arms would deny (`detail.widened_asset_ids`, page order, bounded by MAX_PAGE_LIMIT=200), or writing NOTHING when the page widened nothing. The TOTAL pass and the walk's intermediate pages are not served pages.
- **THE PINS (the ruling's ×4, every site):** `src/cedar/enforcement.rs` — (1) a stranger-admin's (ONLY the instance-admins seed — the live estate's shape) read of a PRIVATE row by another creator → served + AUDITED, one row naming the asset; (2) the SAME admin's TEAM read → served, NOT audited (the LEG 3 base arm admits it — the admin's membership row IS the workspace membership), with the CONTROL that a plain outsider is 403 on the same row (the admit was the ordinary arm, never nothing); (3) THE FAIL-LOUD PIN over a FAILING audit plane: the widening is DENIED (by-id and the list request), the ordinary read serves and never reaches the plane; (4) THE LIST REQUEST'S ONE-ENTRY LETTER: the three forms write nothing; the request writes ONE entry naming ONLY the widened ids in page order — or none for an all-ordinary page, a grandfathered-only page, or a non-bypass caller. **THE WIRE PROOF (`tests/audit_when_widens_it.rs`, the REAL router, Cedar ON, the real chained resolver, the real audit store):** a ROLE-LESS instance-admin (claims injected per request — the dev-mode principal carries role=admin and can never widen) reads a team row → 200, ZERO admin_bypass rows; reads a private row → 200, exactly ONE row (`detail.asset_id`, `user_id`, `entity_id`); the team read again → still one; `GET /api/assets?limit=200` (both rows) → both served, ONE new entry naming ONLY the private id; `GET /api/assets?asset_type=team-only` → ZERO new; `GET /api/search` over both rows (total=true) → total 2, ONE new entry; over the team row only → ZERO new; the outsider → 403 on both rows, nothing recorded. THE ACCEPTANCE'S OWN SHAPE: the roster reads leave ZERO rows while a true widening still writes one. **MUTATIONS ×5, each on exactly the pins it attacks, each restored byte-exact (sha-verified):** (M1) the by-id ordinary check disabled → pins (1)+(2) and the fail-loud pin's ordinary leg; (M2) the request writer's none-guard removed → the one-entry pin + the fail-loud pin; (M3) the widening set's complement flipped → (1)+(2)'s list leg, the one-entry pin, the fail-loud pin; (M4) the by-id write's error swallowed → the fail-loud pin ALONE (the swallow matters only when the write fails — the real plane still writes the row); (M5) the list handler's request write unwired → the WIRE pin alone. ★ THE FIXTURE LAW: the pre-cure PIN 3 (`admin_bypass_sees_all_and_audits`) asserted the OLD letter (a team row "denied", audited) — flipped to the ruled letter; the count-IT's admin pin likewise (the forms never write; the request does).
- GATES: BUILD_EXIT=0 · RELEASE_BUILD_EXIT=0 (both forms) · FMT_CHECK_EXIT=0 · warnings 6==6 SET-IDENTICAL (message + file) · SUITE_EXIT=0 → 421+3 = **424/0/1 across 31 binaries** under `cargo test --all-features` (the 31st is the new wire IT) · lockstep ×3 · **the document does NOT move** (an audit row's `changes` are data, no route, parameter or schema change).
- **THE TRAIN.** v0.3.88 rides behind v0.3.87 (ungated otherwise — the CPO's ruling; gate 1 rahnama's record, gate 2 his): patch-class — no migration, no document move, no config key; the effect at the live estate is SUBTRACTIVE (≈18,720 audit writes/hour → 0 on the roster reads; the per-read cost −14 ms on the owner's reads). THE LIVE ACCEPTANCE: the owner's console reads leave ZERO admin_bypass rows (the journal's shape), while a true widening (an instance-admin reading a private row they did not create) still writes one. THE RETENTION LEGS ride separately (the CPO's (e) GO: the archive window 30 d — the policy line; the prune schedule — paydar's timer). ROLLBACK: v0.3.87 @ 76c03e706b2d8fe2456b1ceb12742588d00a913a — the per-decision audit returns (with its 14 ms/read and its 7 GB/window).

## [0.3.87] — 2026-12-27

### Fixed — THE ACCESS EXPLAINER's FLOOR IS DISCLOSED BY THE ROW'S OWN VISIBILITY, NEVER INFERRED FROM THE BAND'S SHAPE (nghr a7f909b5 — Kavosh #551; the #671/4e121dd1 class's THIRD face: the directory walk was request-store-bound; the document does not move)

- **THE FINDING (Kavosh, session #551, 2026-12-27 07:58–08:04Z, first-hand at his non-admin seat on LIVE pdt 0.3.84; nghr a7f909b5-95f4-459c-828f-f153e82d0f09, Minor/Medium).** `GET /api/assets/{id}/access` built its candidate universe from the REQUEST store's directory walk ∪ the band's sub-form entries ∪ the banded native groups' members ∪ the creator — and the lower-bound caveat ("treat viewer_count as a lower bound …") fired ONLY when `unenumerable` was non-empty, i.e. only when a band entry had NO native group row (`token_only`). THE SPECIMEN: PDT acceptance record #38 (`f5a5020a`, org/[]/internal) at his leaf `c8bec0ec` (a provisioned child of 4b31ec2d whose own directory is EMPTY — `pdt_list_directory` → 0 rows) answered `viewer_count 1 · candidates_evaluated 1 · caveats []` while the CALLER — admitted by the explainer's own View gate (assets.rs:586–600) — GETs the row 200 (08:02:52.999Z / 08:02:53Z): a viewer the instrument PROVES and omits, silently. At every Tanbal mailbox leaf (the 25 children of 4b31ec2d are the candidate class) a team/org row reads "1 viewer" with no caveat while every member can read it. THE CONTRAST on the same seat: row `5dca7a0b` (team, banded to `plt-agents@idp.tanbal.ir` + a bare `plt-agents`) read viewer_count 20 with the caveat PRESENT — only because the bare entry happened to be `token_only`. The caveat's trigger was the band's shape, never the universe's coverage. v0.3.83 chained the BAND GROUPS up the tree; the directory never was (the code's own note said so: "The directory walk stays the request store's").
- **THE CURE — TWO LEGS.** (a) **THE DIRECTORY WALK IS CHAINED:** `build_candidate_universe` walks the request store AND every ANCESTOR store — ONE store at a time, the tree's ancestors nearest-first via the same `tree_ancestor_chain` oracle the band groups ride (Ruling AK (b), ADD592 — never a sibling: the ancestor list is the tree's, not the edges'). The population lives at the PARENT at a mailbox leaf; the walk now reaches it. (b) **THE FLOOR CAVEAT IS UNCONDITIONAL FOR team/org:** the disclosure follows the ROW'S OWN VISIBILITY, never the band's shape — team/org visibility admits viewers through the base membership arms (workspace/org member) that no directory row may name, so every such row's count is a floor by construction and the wire names its own limit on every one. A capped walk names its cap too (the `truncated` flag is the machine leg; the caveat is the human one on the same wire).
- **THE PINS (`tests/access_explainer_coverage_it.rs`, 2/0/0 — the fixture is the live estate's shape):** the topology is a PARENT store holding ONE directory row, a SIBLING store holding ONE, and a LEAF store with NO directory rows + an org record by a creator — the mailbox leaf exactly. (1) **THE WALK CHAINS:** the fixture's own precondition is asserted (the leaf's directory EMPTY, the parent's not), then `build_candidate_universe` at the leaf carries the PARENT's row and the CREATOR and NEVER the sibling's. (2) **THE CAVEAT IS UNCONDITIONAL:** the org record — with NO band entries at all, so the pre-cure trigger never fires (`unenumerable: []` asserted) — carries the floor caveat naming the base arms. **MUTATIONS ×2, each on exactly its own pin, each restored byte-exact:** (M1) the walk un-chained (the request store only — the pre-cure form) → the walk pin ALONE red; (M2) the caveat re-conditioned on `!unenumerable.is_empty()` (the pre-cure trigger) → the caveat pin ALONE red.
- GATES: BUILD_EXIT=0 · RELEASE_BUILD_EXIT=0 (both forms) · FMT_CHECK_EXIT=0 · warnings 6==6 SET-IDENTICAL · SUITE_EXIT=0 → 419+2 = **421/0/1 across 30 binaries** under `cargo test --all-features` · lockstep ×3 · **the document does NOT move** (a caveat STRING is data in the response body, not a schema change; the artifact byte-identical on both planes).
- **THE TRAIN.** v0.3.87 rides on v0.3.86 (the statement budget — the same session's cut): patch-class — no migration, no document move; an instrument under-report with zero enforcement impact (the evaluator was already correct — the PM's #38 GET 200 is the proof), so no dispatch urgency beyond the train's own order. ROLLBACK: v0.3.86 @ a3a638619261f9150e563d5013430934c33f1d0f — the floor returns to undisclosed. ★ THE SECOND DATUM KAVOSH CARRIED (the census instrument, nghr b55be4e5): the explainer cannot produce the (native, token) verdict pair at ANY leaf — per candidate it synthesizes a TOKEN-LESS claim (`JwtClaims { sub, ..default }`, assets.rs:662–665) and under `AuthzMode::IdpOnly` `effective_groups = token_groups` (enforcement.rs:859–861) ⇒ at an `idp`-mode store every candidate evaluates with NO group source. The instrument must hold both group sets per principal — IdP/admin-side. NAMED, not run: the instrument question is the CPO's + Amin's.

## [0.3.86] — 2026-12-27

### Added — THE ROUTE STATEMENT BUDGET (ADD596 — the CPO's ruling on the orphan class; shape (a) ONLY; the budget's home is a config key; the wire gains ONE answer class — the document moves)

- **THE DEFECT CLASS (the CPO's ruling ADD596, on the cancellation answer adebf16c).** sqlx-sqlite 0.8.6 carries NO cancel path: the worker's Command set (worker.rs:54) has no Cancel, so a dropped future leaves its statement RUNNING — the orphan. paydar's pairing instrument measured it live: 15 pairings, a client cut at T ↔ a `SELECT COUNT(*), MAX(a.updated_at)` completion seconds-to-tens-of-seconds later (the 15th: cut 05:51:47.344Z ↔ completion 05:51:53.410Z, elapsed 14.05 s — the cut at +7.98 s, the statement completing +6.07 s AFTER the cut). The statement's cost is billed to the box (the single-core law) and the client's deadline never reaches it. THE ONE INTERRUPT PATH the driver exposes is sqlite's progress handler (`set_progress_handler` — return false → interrupt): proven read-only on the live hot store at the #676 seat (the wire's own COUNT/MAX aborted at 0.501 s under a 0.5 s budget · 2.020 s under 2.0 s).
- **THE CURE — SHAPE (a) ONLY (the ruling's letter):** the staleness route's COUNT/MAX statement runs with a progress handler whose closure returns false once elapsed > budget, so sqlite abandons the statement at that opcode boundary — the statement's OWN abort lands at the budget, never at the client's deadline. Shape (b) (cancel-on-disconnect from the request's remaining budget) is NOT cut: it is (a) plus per-request state on a pooled connection and returns only with a datum a fixed budget fails (the ruling's own words). THE BUDGET'S HOME IS THE CONFIG KEY `PDT_STALENESS_STATEMENT_BUDGET_MS` — data, not in code; the statement site never carries a number. **THE DEFAULT IS 6,000 ms — a quarter under payam's 8,000-ms member deadline:** the margin buys the handler's opcode-granular abort latency, the route's own answer assembly + transit, and the client's remaining budget for its OTHER round-1 members. `0` = unbounded (the pre-cut behaviour — the operator's escape hatch, no build). A malformed value refuses the boot loud (never a silent unbounded probe).
- **THE WIRE SHAPE (the ruling: the body is the contract):** an aborted probe answers **504 GATEWAY_TIMEOUT** — the TIMEOUT class — WITH a body naming `error: statement_budget_exhausted` · `retryable: true` · `statement: "COUNT/MAX staleness"` (the class the journal's slow-statement WARN already names) · `budget_ms` · `elapsed_ms` (the statement's own wall-clock at the abort) · `request_id`. Never a 200-with-empty (the lying empty), never a body-less 5xx (the silent class). **A QUIET/FAST STORE ANSWERS BYTE-IDENTICALLY TO THE PRE-CUT WIRE** — no budget line on an uncut serve (payam's invariant form: the disclosure IFF the cut).
- **THE AIRTIGHT HALF — A DEDICATED PROBE CONNECTION.** A budgeted statement NEVER runs on a pooled connection: a pooled connection returns to the pool the moment its future is dropped (while the orphan still walks), and a handler installed on it would OUTLIVE its statement — a stale armed deadline firing on the NEXT unrelated statement that borrows that connection (an innocent read failing with SQLITE_INTERRUPT). The budgeted path takes a dedicated connection from a repository-owned slot (created lazily from the pool's own connect options — the same pragmas; pinned `query_only` so a budgeted statement can never become a write path), installs the handler, runs, and removes the handler + returns the connection on EVERY completed path. A dropped future drops the connection itself: the worker finishes the orphan — cut at the budget by the still-installed handler — then closes it; no stale handler can ever reach another statement. The handler is SELF-DISARMING as well (fires exactly once, then returns true forever) — belt and braces on the reuse path.
- **THE ROUTE SCOPE (the ruling): the staleness route ONLY in this cut.** The cold set (17 lazy-open FTS rebuilds) is the SAME progress-handler form as a SECOND leg — a lazy-rebuild budget — NOT bundled; it returns with the cold set's own datum after (a) lands. `/api/search total=true` is out of scope (not asked).
- **THE PINS (`tests/statement_budget_it.rs`, 7/0/0) — the ruling's acceptance bar, every leg:** (iii) **THE LOUD-ANSWER PIN** — an aborted probe answers 504 with the contract body (every field asserted); a 200-with-empty and a body-less 5xx are the pin's own contrapositive (a 200 fails the status assert, a body-less 5xx fails every field assert); (iv) **THE QUIET INVARIANT** — an uncut serve is byte-identical on both the repository and the wire (no budget line); (ii) **THE IT FORM — the drop at T:** a client abandons the request at T = 5 ms (payam's member-deadline cut, exactly); the statement's own abort is observed through the task handle and lands at the budget (never at the ~100 ms natural end), answering the contract's error; **the self-disarm pin** — three consecutive cuts, then a probe on the SAME repository (the reused dedicated connection) answers the aggregate; **the fixture law (ADD595)** — the fixture's natural cost is MEASURED and asserted to exceed the test budgets by a wide margin (a store that never reaches the budget proves nothing); **the prefilter leg** — a probe carrying the visibility prefilter (every live call does) is cut at the same budget with the same body; **the wire leg** — through the production router: 504 + the contract body, and 200 with the aggregate under a generous budget. **MUTATIONS ×3, each on exactly its own pins, each restored byte-exact:** (M1) the handler never installed → the five abort pins alone (the quiet invariant + the fixture law stay green — they do not depend on the cut); (M2) the interrupt not mapped to the contract → the same five (the generic 500 is the silent class); (M3) a lying `budget_ms: 0` in the body → the four body-asserting pins alone (the disarm pin does not read the field).
- **GATES:** BUILD_EXIT=0 · RELEASE_BUILD_EXIT=0 · FMT_CHECK_EXIT=0 · warnings 6==6 SET-IDENTICAL · SUITE_EXIT=0 → 407+12 = **419/0/1 across 29 binaries** under `cargo test --all-features` (the 407 baseline + the 7 IT pins + the 5 config-key pins; the 29th binary is the new IT file) · lockstep ×3 · **the document MOVES by exactly ONE response (the 504 on `GET /api/search/staleness` — the semantic walk: ADDED 1 · REMOVED 0 · CHANGED 0; both planes regenerated and compared).**
- **THE TRAIN.** v0.3.86 rides on live v0.3.84 (v0.3.85 dispatched behind it — paydar's sequencing): patch-class — no migration, one route, one config key; the default 6,000 ms arms itself at boot (the boot log names the armed value). ROLLBACK: v0.3.85 @ 173245a4784f2ebf129b4a1fb339cb71a5f33db3 (or v0.3.84 @ 9f5736dcef74f6331038f5d40656f057e161e911 if v0.3.85 has not dispatched) — the orphan class returns.

## [0.3.85] — 2026-12-27

### Fixed — ADOPT CANONICALIZES ITS CALLER'S ID (Kavosh 5dca7a0b — the v0.3.84 prefix lane's BINARY range vs an UPPERCASE-adopted row; the ONE id-carrying write the v0.3.72 case normalization left out; patch-class, the document does not move)

- **THE FINDING (Kavosh, session #549, 2026-12-26 23:46–23:49Z, from-tag on nox; nghr 5dca7a0b, Minor/Medium; paydar's block-480 carry to this lane).** v0.3.84's prefix lane is a BINARY range `[p, p⁺)` on the LOWERCASED probe — correct for every canonically-stored row. But `adopt()` — the ONE id-carrying write (`CreateAssetRequest` carries no id; the server mints) — stored its caller's id VERBATIM (the handler → `AssetService::adopt` → the repository INSERT with the raw id): an UPPERCASE uuid is legal text, `assets.id` is TEXT PRIMARY KEY with no CHECK, and `canonical_uuid_input` (ADD576) never ran on this lane. Reproduced by kavosh on BOTH bins with the identical probe: adopt `863CBAFF-…` → prefix GET `863cbaff` = **200 on v0.3.83** (the LIKE's case-insensitivity) · **404 on v0.3.84** (under BINARY comparison `863CBAFF-…` < `863cbaff` — the row falls BELOW the range's lower bound); with a lowercase sibling adopted the verdict itself moved (409 "matches 2" → 200); the row stayed LISTED by `/api/assets` and FOUND by `/api/search` — reachable by NO id-addressed read: a silent 404 that reads as honest absence. Exposure sized honestly: **0 live rows** (the estate census re-run at the cure — 51 stores on petit, read-only, `id GLOB '*[A-F]*'`: 0 stores carry one), admin-only (the custody restore path, where a banked source's id is the plausible carrier), no loss. The cure's own equivalence pin was blind to it: `prefix_range_form_equals_the_like_form` crafts an UPPERCASE **probe** (the probe-side normalization — lossless), never an UPPERCASE-**stored** id.
- **THE CURE — ADD576's OWN LAW APPLIED TO THE LAST LANE:** `AssetService::adopt` canonicalizes its caller's id at the service boundary (`canonical_uuid_input(&id)` — the same cut `get`, `resolve` and every mutation getter already take). "Every stored id is the canonical form" is true by construction at the write — the live census stops being the guard. A non-UUID id passes through UNCHANGED (the honest answers unmoved — the pre-existing behavior of every lane). The alternatives were weighed and not cut: a CHECK on `assets.id` needs a table rebuild (SQLite cannot ALTER ADD CHECK); a NOCASE collation on the PK index re-introduces a second id index; a read-tolerant range keeps a contract the write can simply make true.
- **THE PIN (`tests/id_boundary_and_two_stamps_it.rs`, +1 → 7/0/0):** adopt(UPPERCASE) → the returned id IS the canonical form · the RAW getter finds NO verbatim twin (404 on the uppercase spelling, 200 on the canonical) · the 8-hex prefix reaches the row (`resolve("863cbaff")` + the repository's own prefix scan — THE REGRESSION'S HOLE, closed) · the duplicate bar sees through case (a second adopt in ANY spelling → 409 — before the cure a lowercase re-adopt created a case-twin). **MUTATION M1 (the canonicalization removed — `Cow::Borrowed(id)` in its place): the pin ALONE red, its 6 siblings green; restored byte-exact by content.**
- **THE RELEASE WIRE PROOF (the sqlite-backed release bin REBUILT + identified — 48,661,296 B · sha16 dbea94f72710c457 · the 006 index name carried ×14; booted dev-mode on a scratch):** `/health` 0.3.85 · `POST /api/assets/863CBAFF-…/adopt` → 200 with `_id` = `863cbaff-…` (the canonical stored form) · `GET /api/assets/863cbaff` → 200 the row (the prefix reaches it — the hole closed on the wire) · the UPPERCASE full id → 200 · the canonical full id → 200 · a second adopt → 409 CONFLICT (the duplicate bar through case) · boot ERROR 0 · stop-by-port-pid, scratch removed.
- GATES: BUILD_EXIT=0 · RELEASE_BUILD_EXIT=0 (the default form + `--no-default-features --features sqlite-backend` for the proof bin) · FMT_CHECK_EXIT=0 (0 hunks crate-wide) · warnings 6==6 SET-IDENTICAL (stash → baseline → pop; message + file) · SUITE_EXIT=0 → **407/0/1 (28 binaries — the 406 baseline + this pin). ★ THE SUITE FORM IS `cargo test --all-features`: a plain `cargo test` answers a LYING 200/0/1 — the 17 `#![cfg(feature = "sqlite-backend")]` IT binaries run ZERO tests and the suite still exits 0 (the empty-green class, caught by comparing the count against the recorded baseline, never by the exit code).** · lockstep ×3 · **the artifact BYTE-IDENTICAL on BOTH planes (the committed form 169,291 B · dc133f734a32c2c9, reproduced from the generator's own output; the served render form 79,132 B · eb96e47ea0ca4510, read from the booted bin's own `/api-docs/openapi.json`) — the document does not move.**
- **THE TRAIN.** v0.3.85 rides on live v0.3.84 (dispatched 01:32:04Z, run 5803): patch-class — one line + one pin, no migration, no document move; the dispatch is paydar's sequencing (the hot leg just landed; no urgency at 0 live rows). ROLLBACK: v0.3.84 @ 9f5736dcef74f6331038f5d40656f057e161e911 (re-installs the verbatim adopt — the class returns).

## [0.3.84] — 2026-12-26

### Fixed — THE STALENESS AGGREGATE'S TAG FORM DRIVES FROM THE TAG-DRIVING COVERING INDEX + THE PREFIX LANE'S BINARY RANGE (nghr 24dbb1dd — Kavosh's finding: `GET /api/search/staleness` was O(store) BY PLAN, and its sibling datum: the hex-prefix read lane paid the same class through LIKE; migration 006; patch-class, the document does not move; v0.3.84 ⊇ v0.3.83 — the chain cure's dispatch gate governs both)

- **THE FINDING (Kavosh, session #548, 2026-12-26 19:34–19:41Z, first-hand on petit, read-only).** Since the v0.3.82 boot (16:25:21Z): 82 calls · 78 SLOW (95%) · p50 3,970 ms · p90 23,351 ms · max 29,808 ms on the hot message store (80 by the thq walker af84e721; a small store answers in 88–90 ms), while the SAME store/box/hours' `/api/search` served p50 6 ms · p99 1,428 ms (n=51,585) — the cost is the route's plan, not the box. THE PLAN (the v0.3.82 schema): `SEARCH a USING COVERING INDEX idx_assets_deleted_updated_id (deleted_at=?)` + one `CORRELATED SCALAR SUBQUERY … SEARCH t USING COVERING INDEX idx_tags_asset_id_category_value (asset_id=? AND category=? AND value=?)` PER TAG FILTER — `assets` always drives over the whole live set; the tag filter's selectivity never reaches the plan; N_live × N_filters random index descents per call. THE CONSUMER CHAIN: payam's census-reconcile self-check calls this route per mailbox (`?tag=type%3Amessage%2Cto%3A<mailbox>`) and FAILS CLOSED on a failed probe → the unread index stays stale → the inbox fast path degrades to 8–30 s DEGRADED serves fleet-wide (38 DEGRADED lines in payam's journal by 19:41Z; the #547 detached job 66eff4e2 the specimen). The v0.3.82 covering-index cure never reached this route (its diff touched the search band probes). Not a correctness defect: the answers are right (the honest empty at a small store); the prefilter/visibility contract holds.
- **THE PRODUCTION COST SPLIT (the code owner's probe, 2026-12-26 22:53–23:00Z, READ-ONLY on the live hot store — `mode=ro` + `query_only`, nice/ionice 19, L52 before the cut; the box's cache is the variable, L45).** Live: 48,971 live assets · 225,470 tags; the hot mailbox e69605b1 = 9,390 messages (rahnama 4,406 · farzan 4,248 · …); `type:message` ≈ 24k. The OLD form's parts (same-cache, after one warm-up each): the correlated seeks alone (COUNT, no MAX, no prefilter) 370–1,270 ms; the matched rows' prefilter reads — the aggregate's FLOOR, `visibility`/`created_by`/`owner_groups` live in the table row — 120–450 ms warm for 9.3k rows; the OLD full form 718 ↔ 11,716 ms between CONSECUTIVE runs (the box's memory pressure evicts as fast as it reads). THE FIRST SHAPE WAS TESTED AND REJECTED (L46): a tag-DRIVING join (`FROM (INTERSECT…) s CROSS JOIN assets a ON a.id = s.asset_id`) makes the tag side the outer loop, but every plain `a.id IN (SELECT …)` variant left `assets` the outer loop with LIST SUBQUERYs — the planner never drives from tags without the forced join — and the forced form measured 0.8–0.9× on the live store (the per-candidate PK seeks replaced the per-row seeks: no gain) while its subquery on the EXISTING non-covering `(category, value)` index cost 13,308 ms cold / 318 ms warm (a tags TABLE read per match). ★ THE COVERING INDEX FLIPS IT: on a petit-local copy of the 225k tags the same subquery reads 81 ms first / 60 ms warm from `idx_tags_category_value_asset_id` — the index build itself 1.28–1.34 s at idle IO class.
- **THE CURE — TWO LEGS, ONE LAW (the caller's filter selectivity must reach the plan).** (1) THE STALENESS AGGREGATE (`build_staleness_probe_sql`, the ONE shipped builder the pins assert against): each tag filter is a SEMI-JOIN `a.id IN (SELECT t.asset_id FROM tags t INDEXED BY idx_tags_category_value_asset_id WHERE t.category = ? AND t.value = ?)` — migration 006, the covering `(category, value, asset_id)` index: each filter's id set is materialized ONCE from a sequential covering-index range, the live-set covering index stays the outer loop, and every row is tested against that set IN MEMORY — the N_live × N_filters random descents are gone; the matched rows' prefilter reads remain (the visibility contract's own cost — named as the floor, never claimed away). The no-tag form is UNCHANGED (the exact count's own index-only walk). The search page's EXISTS form is untouched — a bounded page stops the ordered walk early, so its probes ARE bounded; the UNBOUNDED aggregate is the form that needed the semi-join. Binding order is byte-identical to the EXISTS form (fts → tag pairs → the prefilter's sub · keys · member-workspaces): the clauses keep their WHERE positions. (2) THE PREFIX LANE (`build_prefix_range_sql`): the probe is a BINARY range `[p, p⁺)` on the canonical stored form (the upper bound = the prefix with its last byte incremented — exactly the prefix set under BINARY comparison), isolated as the INNER query so the primary key's covering range drives and each candidate is sought by id; `id LIKE 'p%'` could never use the id index (LIKE is case-insensitive by default — the planner's only indexed path was a covering-index walk of the WHOLE live set with a LIKE test per row: 4,886 ms for `/api/assets/aee60f63` on petit against 11–55 ms for a full-id seek in the same minute), and the naive `id >= p AND id < p⁺` is HIJACKED the same way (the planner prefers an index-only live-set scan whenever `deleted_at` sits in the WHERE — `idx_assets_deleted_created_id (deleted_at=?)` + a TEMP B-TREE). Case: the input is normalized to the canonical lowercase form — the LIKE's case-insensitivity WAS the contract and stays (the live census of 2026-12-26: 0 uppercase-stored ids on the hot store; the full-id seek already compared BINARY after the same normalization). An empty probe keeps the LIKE form's answer (every live row under the cap — the service never sends one).
- **MIGRATION 006 (`idx_tags_category_value_asset_id`)** is idempotent (IF NOT EXISTS) and applied at every open like 001–004 (main.rs + the shared instance open). ★ THE ONE-TIME COST: the FIRST open of each store after the deploy builds the index — 1.3 s on petit's 225k-tag hot store at idle IO class; under the boot/lazy-open cold set it is the 002_groups class (#674 Finding 1) — named for the dispatch's smoke, never a reason to defer. The repository's SQL names the index with `INDEXED BY`: a store opened without it fails LOUD on the first probe, never silently slow.
- **PINS (`tests/staleness_plan_pins_it.rs`, 6/0/0):** (1) the tag-form plan pin — exactly ONE `SEARCH t USING COVERING INDEX idx_tags_category_value_asset_id (category=? AND value=?)` per filter, NO other tags access (the old per-row probe index named as the failure), each set materialized/co-routined once, ZERO table scans, the live-set index the outer loop — with and without the prefilter, one and two filters, the member arm's own probe accounted; (2) the no-tag plan pin — unchanged (no tags access); (3) the prefix plan pin — `(id>? AND id<?)` drives, each candidate `(id=?)`, `deleted_at=?` as a driving constraint named the failure; the bounds exact by construction (`863cbaff-b` → `863cbaff-c` · a trailing `9` → `:` · `f` → `g` · the empty probe → None); (4) ★ THE EQUIVALENCE PIN — the frozen v0.3.83 EXISTS text vs the shipped builder THROUGH THE REAL METHOD AND ITS REAL BINDS, five seats (stranger · member · creator · seat holder · group-banded) × nine forms (no tags · one · two · reversed · a non-matching tag · an entity tag · fts only · fts + two tags · fts absent + two tags) = 45 — on a fixture with a DUPLICATE tag row (the semi-join is set membership — a JOIN rewrite would overcount), a soft-deleted message in the hot mailbox, and every visibility arm; (5) the prefix equivalence — the LIKE reference vs the method over crafted ids: shared prefixes · the `f`/`9` boundaries · the soft-deleted sibling · an UPPERCASE probe · `%`/`_` (literal → absent) · the absent probe · the 51 cap in id order; (6) THE WIRE through `provision_instance` (migration 006 applied by the production path): the route's `{count, max_updated_at}` equals the reference for the walker's exact `tag=type%3Amessage%2Cto%3A<mailbox>` form, the honest empty answers `0`/null, and `/api/assets/<UPPERCASE 8-hex>` resolves the canonical row (`_id`). **MUTATIONS ×4, each on exactly its own pins, each restored byte-exact by content:** (M1) the tag clause reverted to the EXISTS form → the tag-form plan pin alone (the equivalence stays green — the pin is the guard); (M2) the method's bind order swapped (fts after the tag pairs) → the equivalence pin alone, on `fts + two tags` (the bind-order hazard, caught through the real binds); (M3) a wrong upper bound → the prefix equivalence + the wire's prefix leg + the bounds pin; (M4) the naive range without the inner subquery → the prefix plan pin ALONE while equivalence stays green (the hijack has exactly one guard).
- GATES: BUILD_EXIT=0 · RELEASE_BUILD_EXIT=0 · FMT_CHECK_EXIT=0 (my footprint; every remaining hunk HEAD's pre-existing drift) · warnings 6==6 SET-IDENTICAL (stash → baseline → pop; message + file) · SUITE_EXIT=0 post-bump → 406/0/1 (400 + 6) · lockstep ×3 · **the artifact BYTE-IDENTICAL (169,291 B · dc133f734a32c2c9) — the document does not move.**
- **THE ACCEPTANCE'S LIVE LEG (the close; the cache is the variable — the journal's CLASS first).** After the dispatch: the route's statement text on the hot store reads `SEARCH t USING COVERING INDEX idx_tags_category_value_asset_id` per filter and NO `CORRELATED SCALAR SUBQUERY` over the live set; the walker's `GET /api/search/staleness` SLOW-tell falls toward the search route's class (p50 3,970 ms → the floor's class; the contended 4–30 s tail gone with the random descents); payam's reconcile watermark MOVES on a hot-store mailbox (the self-check passing — the consumer chain's proof); `/api/assets/<prefix>` answers in the full-id seek's class; the boot journal carries the one-time 006 build per store. The residual is NAMED, not claimed away: the matched rows' prefilter reads are the aggregate's floor (9.3k for the hot mailbox — a cheaper freshness signal or a changed-since contract is the DESIGN question with the consumer, ravand's lane joint).
- **THE TRAIN.** v0.3.84 is a SUPERSET of v0.3.83 (the sibling-descent cure, be2cb89 — GATED on the CPO's word on the newly-live (b)): it rides main on top of the gated cure and cannot dispatch before it without carrying it; paydar may carry both in one leg or two — his sequencing, the gate the CPO's. ROLLBACK: v0.3.83 @ be2cb89243972ca79f27e4174c5dd7a90c3de382 (the staleness tail returns; v0.3.82 @ d44af4df8fdfe4594d3331659f1b7328853550c8 if v0.3.83 has not dispatched). Migration 006 is additive (an index) — a rollback leaves it in place, harmless and unused.

## [0.3.83] — 2026-12-26

### Fixed — THE CHAIN-RESOLUTION WALK'S SIBLING DESCENT (Ruling AK, ADD592 — the #671 finding, live since 2026-12-15; the structural tree is the direction oracle; the two read surfaces chain; the tree-unknown fallback is direction-safe; nghr aee60f63)

- **THE FINDING (session #671, first-hand; reproduced from the tag by kavosh s546).** The 80bf2bf1 direction law (2026-12-15) made the LEG 2 chain walk a CONNECTIVITY walk over the has_instance relations in the ROOT store read BOTH ways — the cure for an outgoing-only read that never left the leaf on tocpi's PARENT→CHILD edges. The both-way read OVERREACHED: at a SHARED PARENT every child is a neighbour, so the walk DESCENDED INTO THE SIBLINGS — the sibling stores' memberships aggregated into the leaf's `effective_groups` and set `workspace_member=true` there, so a principal holding a native membership row at ONE child store was admitted at EVERY OTHER child by BOTH the band arm and the team base arm. The live tree: the payam namespace 4b31ec2d has 25 children (the org leaf c8bec0ec + every mailbox store) — siblings of one another: the PM's acceptance records #12–#32 (team at the org leaf) were readable through the leak by every such principal, whatever their band said. A cross-store OVER-EXPOSURE, live since 2026-12-15; Major (nghr aee60f63-8065-4751-847d-0bdc74833d46).
- **THE RULING (Ruling AK, the CPO, ADD592).** (1) THE NARROWING IS INTENDED — Ruling AG's negative pin ("a SIBLING store's group does NOT resolve at the leaf; the GLOBAL IdP groups never enter the chain") is the ruled model; the sibling descent is a defect, not a preference. Ruling AG corrected on the #671 probe's evidence: the evaluation has been chained since LEG 2 — the expansion is ALREADY LIVE; this cut moves NO verdict on the ancestor side. THE DISPATCH GATE'S DIRECTION FLIPS: the NEWLY-UNLIVE census is the gate (every (principal, sibling-store team row) pair readable today and unreadable after — INTENDED signed by its owning lane, or UNINTENDED re-banded BEFORE the dispatch, or the loss accepted by the owner). (2) THE DIRECTION ORACLE — the STRUCTURAL PROVISIONING TREE (provision_instance(id, parent); `list_instance_tree` derives it from `{instances_dir}/{parent}/{id}/pdt.db`) decides ancestor vs sibling; the relation edges stay the fallback ONLY where the tree is unknown, and the fallback must itself be DIRECTION-SAFE — it may not reintroduce the sibling descent; a store whose direction is ambiguous in the fallback is NAMED, never guessed both ways. (3) THE TWO-SIDED CENSUS — the gate's form; the read-only LIVE census at the code owner's seat FIRST (total=false + snippet=false), SEQUENCED AFTER pdt v0.3.82's dispatch (the single-core law).
- **THE CURE — ONE ORACLE, FOUR SITES.** `tree_ancestor_chain(pool, start)` (src/cedar/enforcement.rs): the ancestor chain `[parent, grandparent, …]` nearest-first per the tree, plus whether the tree knows `start` at all — the two empty cases are never conflated (a tree-known ROOT is legitimate; an UNKNOWN store is the fallback's to name). (a) THE WALK (`chain_memberships`): the both-way edge BFS is REPLACED by the tree walk — memberships aggregate from each ANCESTOR's store only; the authz-tag carry (c8ad40e3 §1) rides the same fetches; `nodes` (the seat leg's scope) is the chain, never a sibling. (b) THE FALLBACK (a store the tree does not know): NO traversal — an edge alone cannot give a direction (both conventions exist in the data: tocpi PARENT→CHILD · the IT fixtures' CHILD→PARENT), so a both-way read there IS the sibling descent's mechanism; the store is NAMED (warn-once `chain-walk-fallback-ambiguous`, the family-edge count for the census) and the chain stays leaf-local. The ROOT pseudo-instance stays silent. (c) THE RESOLVE SURFACE (`GET /api/groups/member/{member_id}`): CHAIN-RESOLVED — the request store's names ∪ the SAME walk's ancestor groups (never a second implementation); the operation's summary says so (the document's one move). (d) THE ACCESS EXPLAINER: the band classification AND the candidate universe resolve each band name at the request store AND every ancestor store (`classify_band_entry` + `build_candidate_universe` take the ancestor services; `get_asset_access` builds them from the ONE oracle) — pre-cure an ancestor-only cohort read `token_only` and contributed NO candidates (the PM's viewer_count 1: the universe lying, not the evaluator denying). The directory walk stays the request store's (the named gap was the band's groups).
- **THE MODEL'S HONEST EDGE, pinned:** an ANCESTOR member still reads a sibling-only-banded TEAM row through the team BASE arm — workspace membership is not band membership; the narrowing removed the sibling's GROUPS from the chain, not the ancestor's base arm (LEG 2/LEG 3 entire). The pin guards against a later over-narrowing.
- **PINS (`tests/chain_band_it.rs`, 4/0/0-ignored — the `#[ignore]`d negative pin UN-IGNORED = the cure's own pin):** (1) the positive — the ancestor-banded record's View ALLOWED at the leaf; (2) ★ the negative — SUB's `effective_groups` carry the ANCESTOR's group and NEVER the sibling's; a sibling-ONLY member resolves NOTHING at the leaf (`effective_groups` empty · `workspace_member` false) and is DENIED the sibling-only-banded record; (3) the ancestor member's base-arm edge; (4) the two read surfaces — the REAL `resolve_member_groups` handler chains (the ancestor group present, the sibling never) · the oracle pinned (`tree_ancestor_chain(leaf) == [parent]`) · the universe carries the ancestor group's ONLY-member and NEVER the sibling's · the classification reads `group` with the ancestor's member count; (5) ★ THE FALLBACK — an UNPROVISIONED start (an adopted asset + an edge to a provisioned sibling holding a group with the member) is not in the tree; the resolution aggregates NOTHING (pre-cure the both-way walk read the edge and aggregated the sibling's group). **MUTATIONS ×4, each on exactly its own pins, each restored byte-exact:** (M1) the two-depth both-way neighbour aggregation re-instated → the negative pin + the fallback pin + the read-surface pin's sibling legs (the first M1 attempt was ONE-hop and bit only the fallback pin — the instrument's own lesson: the descent is TWO-hop, leaf→parent→sibling); (M3) the resolve surface un-chained → its resolve leg alone (`got []`); (M4) the universe un-chained → its universe leg alone (only the creator left); (M5) the classification un-chained → its classify leg alone (`token_only`). GATES: BUILD_EXIT=0 · RELEASE_BUILD_EXIT=0 · FMT_CHECK_EXIT: my footprint clean on all five touched files (every remaining hunk is HEAD's pre-existing drift, set-compared against the stash baseline) · warnings 6==6 SET-IDENTICAL (stash → baseline → pop; message-level) · SUITE_EXIT=0 post-bump · lockstep ×3 · **the document MOVES by exactly ONE operation summary (the resolve surface's chain — the semantic walk: ADDED 0 · REMOVED 0 · CHANGED 1; the artifact 169,091 B · 3d418a05e88f18be → 169,291 B · dc133f734a32c2c9; the committed-form law proven on the bytes first).**
- **THE ACCEPTANCE (the dispatch gate — Ruling AK).** The dispatch is GATED: the newly-UNLIVE census at the code owner's seat (after v0.3.82's dispatch, total=false + snippet=false) → every row dispositioned on the record (INTENDED signed by its lane / UNINTENDED re-banded / the loss accepted) → the dispatch → the pins live at a leaf on the dispatched build (the un-ignored negative pin GREEN · the positive pin GREEN · the PM's countable leg verbatim: at a LEAF, `resolve_member_groups(a cohort member)` → ['acceptance-cohort'] AND viewer_count > 1 on a banded record · the GLOBAL IdP groups never enter the chain · the two read surfaces chain). ROLLBACK: v0.3.82 @ d44af4df8fdfe4594d3331659f1b7328853550c8 (re-installs the sibling descent — the narrowing's blast radius returns; never without the CPO's word).

## [0.3.82] — 2026-12-26

### Fixed — THE BAND PROBES ON THE COVERING INDEX (the v0.3.81 live leg's finding on petit: the aggregate was CORRECT and ≈ 2.1–2.6× the materialized SELECT it replaced on an IO-bound box — its three band probes read the tags TABLE per matched row; patch-class, the document does not move)

- **THE FINDING (the v0.3.81 acceptance, 2026-12-26 10:24→10:55Z, first-hand on petit; paydar's run 5717).** The v0.3.81 shape landed as designed — the band-group aggregate in the journal's slow set, the total pass's chunked tag SELECTs gone — and the search route got SLOWER, not faster: `/api/search` SLOW-tell per 100 requests 2.0 (v0.3.80, 07:11→08:09Z) → 12.7 → 18.5 (the two warm hours after the boot) under a LOWER request rate (263 → 152/min); thq's engine p95 143 ms → 2.5–3.4 s; slow-statement connection-seconds 14.6 → 66–103 per minute against a 3-connection instance pool → acquire waits → 9 request-level 500s (8 × the 30 s acquire timeout on `/api/search`, 1 × the 5 s busy timeout on a PUT) where v0.3.80's pid had logged 0. A same-cache A/B/A/B on the live hot store (read-only · the wire's own statement texts · binds `type=message` · EQUAL TOTALS 24,102): the shipped aggregate 29.8 / 39.0 / 43.1 s vs the materialized SELECT it replaced 11.4 / 20.1 / 11.4 s (2.6×; a second pass 2.08× on medians). The plan named the cost: each of the three band probes ran `SEARCH x USING INDEX idx_tags_asset_id` — NOT covering — the planner's choice to satisfy `ORDER BY x.rowid LIMIT 1` without a sort; that index carries no `category`, so every probe read a tags TABLE row — three per matched row (≈72k random reads per wide search) on a box at 70–80% IO pressure with 70 MB free and 749 MB in swap. ★ THE CURE'S SIGN FLIPS WITH THE BOTTLENECK: the v0.3.81 A/B (2.3–4.2× faster) ran on a cache-resident dev box where the OLD pass's Rust materialization dominated; on the production box the bottleneck is IO and every page touched is the cost. The v0.3.81 plan pin had ENSHRINED the planner's choice ("must ride idx_tags_asset_id") — a pin that asserts a plan without naming the IO it implies pins the symptom's shape, not the cure.
- **THE CURE — THE THREE BAND PROBES ARE `INDEXED BY idx_tags_asset_id_category_value`** (the COVERING index (asset_id, category, value) the tag filter's EXISTS probe already rides; migration 001). `(asset_id=? AND category=?)` is answered from the index alone — one descent per probe, ZERO table reads. The rowid order within equal keys is no longer free (a per-probe temp B-tree over the asset's few tags of that category — trivial) and the FIRST-STORED law is unchanged (still the lowest rowid). The semantics are byte-for-byte the same: the equivalence pins (six seats × four filter forms · the first-stored law on both paths · the seat fold · the grandfathered row · the admin contract) are UNTOUCHED and green. ★ THE PLAN PIN FLIPPED (`tests/search_band_count_it.rs`): every band probe must read `SEARCH x USING COVERING INDEX idx_tags_asset_id_category_value (asset_id=? AND category=?)` (≥3 per program pass — EXPLAIN QUERY PLAN lists the SELECT-list subqueries twice for a GROUP BY query), and a NON-covering probe (`SEARCH x USING INDEX idx_tags_asset_id`) is named the defect it is — its return is a finding, never a planner preference. CONTROL-F: the v0.3.81 SQL against the new pin fails exactly the plan pin (0 covering) while the five equivalence pins stay green. MUTATIONS ×2, each on exactly the plan pin, each restored byte-exact: (M1) one probe (asset_type) un-hinted → the non-covering assertion (found 2); (M2) the hint pointed at `idx_tags_asset_id` → the covering assertion (found 0). A driver slip named: M2's first application never landed (the guard's `count == 1` refused — the doc comment names the index too) and the green that followed was NOT evidence; re-applied against the closure's own string, it bit.
- **THE ALTERNATIVE WAS TESTED BEFORE IT WAS CUT (L46), on the live hot store, read-only:** the covering form's plan carries COVERING INDEX ×3 and zero table reads; in the same-cache adjacent pairs the shipped shape ran 25.7 / 25.1 / 23.2 s and the covering form 4.7 / 10.4 / 26.4 s right after it (the box's own IO storm owns the third pair; floors: the materialized SELECT 3.9 s · the shipped aggregate 23.2 s · the covering form 4.7 s). The mechanism is proven; the magnitude on a saturated box is NOT a number — the dispatch's live leg reads the journal's shape again against the v0.3.81 hours recorded above, under a comparable load.
- **THE CONSUMERS' TRAIN STANDS (the PM's line, now urgent):** `total=false` + `snippet=false` by every caller that never reads them — thq's engine is 93% of the searches and took 6 of the 8 search 500s. The default is no longer the O(store) pass; the flags still exist and the wire is additive.
- **THE ACCEPTANCE'S LIVE LEG (the close).** After the dispatch, on the hot store: the band probes run `COVERING INDEX` (a read-only `EXPLAIN QUERY PLAN` of the wire's statement text); the aggregate's slow-statement count per minute and its p50 fall against the v0.3.81 hours (15–18/min · p50 2.0–2.3 s); the `/api/search` SLOW-tell per 100 falls toward v0.3.80's 2.0 under a comparable rate; the pool-acquire-slow bursts stop converting into request-level 500s. The box's memory/IO posture (petit: the store cannot stay cache-resident) is the root cause and NOT this cut's — named to its lane. ROLLBACK: v0.3.81 @ cc4a1b561fe (re-installs the slow probes); v0.3.80 @ fd70375538fb re-installs the two authz defects v0.3.81 cured — never without the CPO's word.
- GATES: BUILD_EXIT=0 · RELEASE_BUILD_EXIT=0 · FMT_CHECK_EXIT=0 (two files) · warnings 6==6 SET-IDENTICAL (stash → baseline → pop; message + file) · SUITE_EXIT=0 → 398/0/2 (396 + the chain probe's 2 green + its 1 `#[ignore]`) · lockstep ×3 · **the artifact BYTE-IDENTICAL (169,091 B · 3d418a05e88f18be) — the document does not move.** `tests/chain_band_it.rs` (test-only — the v0.3.83 chain cut's BEFORE pins, Ruling AG) rides unchanged.
- **Observed, not chased:** the boot's `INSERT INTO assets_fts(assets_fts) VALUES('rebuild')` ×21 and the `004_asset_owner_groups_side_table.sql` statement ×22 across the stores (the FTS rebuild is the boot path's own derived-data reconcile — a cold-boot statement count worth a look, not a regression); the UNCHANGED staleness probe's own p50 (3.0 → 8.4 s the same morning) is the box's state, named in the record as the confounder it is.

## [0.3.81] — 2026-12-26

### Fixed — THE SEARCH TOTAL PASS'S COUNT FORM: THE BAND-GROUP AGGREGATE (the O(store) read-path cure — the #670 analysis of paydar's petit journal band 2026-12-25 14:30→15:08Z; the structural cure is the code owner's, the load clause the CPO's, the consumers' flags the PM's, petit's memory posture paydar's)

- **THE CLASS.** `GET /api/search` with `total=true` (the DEFAULT) produced its count by MATERIALIZING the whole match set: one compact SELECT over every live row matching the filter, every tag row hydrated in 500-chunk `IN` queries, one `Asset` per row built in memory, and only then the batch-Cedar filter — to return a number. On the payam namespace leaf (48,151 live assets · 220,059 tags · 444 MB on a 966 MB / 1-core box with 640 MB in swap) that pass WAS the slow-statement family: 343 + 30 sqlx statements ≥ 1 s per band, the search route at p50 2 s · p95 10 s · max 62.4 s under ~203 requests/min, the by-id reads collateral behind it on the single core. The page itself was never the cost — the count was.
- **THE CURE — ONE AGGREGATE, ONE VERDICT PER BAND.** The total pass now runs a band-GROUP COUNT: the match set (the SAME filter + the SAME visibility prefilter as the materialized pass — one shared WHERE builder, `build_search_where`) aggregated in SQL by the FULL Cedar-entity input tuple — `created_by` · the `auth_context` band columns · each band category's first-stored `status`/`asset_type`/`workspace` tag value · the per-asset seat flag — with the row count per group. The handler evaluates Cedar ONCE per distinct (band, member-flag) through the SAME verdict function the batched row filter uses (`band_verdict`, factored from it — one evaluation site, two callers) and sums the allowed groups; the admin bypass returns the whole count with ONE audit write (the row filter's own condition); the same filter-summary line. EXACT by the honest-total law (00318672): every matched row belongs to exactly one group whose representative builds the entity that row would build. The count-only tag projection: exactly the three band categories are probed, one index probe each per row (`idx_tags_asset_id`); nothing else of the store's tag rows is read and NO row is materialized in Rust. A backend without the lane answers `None` from the trait default and the handler falls back to the materialized pass (today's shape) — the Mongo backend keeps that path (named, not claimed: no mongod on this estate).
- **★ TWO PRE-EXISTING DEFECTS THE EQUIVALENCE PIN FOUND — both cured here (a count lane built on a lying materialized pass would have reproduced the lie exactly).** (1) **The batched hydrate NEVER BOUND its `IN` list** (since 00318672, 2026-11-23 — 33 days): `hydrate_compact_assets_batched` built `IN (?,?,…)` from the chunk ids and bound nothing — every placeholder read as NULL, the query matched NOTHING, and every total-pass asset was hydrated TAG-LESS. The honest total held only while no View verdict read a tag; since ADD556's workspace-share arm (2026-12-20) a seat holder's total UNDERCOUNTED the shared children the page itself served (the materialized pass saw no `workspace` tag, so the share arm was inert in the count and live in the page). The chunk ids are now bound. (2) **The SQL prefilter had NO ARM for the per-asset seat case (80bf2bf1)**: a seat holder is View-permitted the seat workspace's OWN row through the member flag (the team permit with `workspace_member=true`), but `push_visibility_prefilter` never kept `a.id ∈ seat_workspaces` — the workspace row was OPENABLE by id yet ABSENT from every listing, every search page and every total for a plain seat holder (a lying absence in the shared prefilter of search, the listing and the staleness probe). The seat-id arm joins the member arm (the same member-workspaces JSON, bound at both of its clause sites) — the conservative contract only grows.
- **THE FIRST-STORED LAW (the total path).** The batched hydrate's tag order is now EXPLICIT storage order (`ORDER BY asset_id, rowid`) and the aggregate picks each band category's value by the same rule (lowest rowid) — a row carrying two tags of one band category keys ONE band on both paths, whichever tags index the planner chooses. Observed, not cured: the PER-ROW hydrates (the page lane and the full read) still serve tags in planner order (category/value under the covering index); no live View verdict reads `status`/`asset_type`, and no live row carries duplicate band-category tags — a tag-dependent policy would make the page and the total key such a row differently. Named for a later cut.
- **THE EQUIVALENCE PIN IS THE PROOF** (`tests/search_band_count_it.rs`, +6 → 396): six seats × four filter forms — the COUNT form equals the materialized form on every (seat, filter) AND every seat reads the policy's own predicted shape (stranger 5 · member 10 · seat holder 7 · all-arms 10 · creator 7 · admin 13 of 13 live rows); the seats are chosen so the same store yields five different verdict partitions — a count path that summed groups without verdicts answers the raw match set and fails (the seat holder's prefiltered superset is 8, the verdicts narrow it to 7 — the discriminator, added after the M1 mutation did NOT bite: a mutation that passes is a missing pin). Also pinned: the hydrate bind (6 tags over the stranger's five rows — 0 against the unbound code = CONTROL-F) · the first-stored law on both paths (the `open`-then-`archived` specimen lands in ONE group keyed `open`; no `archived` group exists) · the grandfathered row never enforced · an empty-valued tag is a present attribute (its own group) · the seat flag folds into the group key (the two seat workspaces' own rows carry `seat=true`, every other group false) · the admin contract (whole count, exactly one audit write; the materialized path the same) · the plan (the SHIPPED SQL via `build_search_band_groups_sql`: zero tags-table scan, the assets walk index-backed, three `idx_tags_asset_id` band probes + the covering tag-filter probe) · the wire (Cedar ON through the real router and resolver: `total` rides the count lane and equals the materialized total for the same principal; `total=false` still omits the field). **MUTATIONS ×6, each on exactly its own pins, each restored byte-exact:** (M1) the count returns the raw sum → the matrix alone; (M2) the member flag ignored in the count path → the matrix alone; (M3) the seat column constant → the matrix + the seat-fold pin; (M4) the aggregate picks the LAST-stored tag → the first-stored pin alone; (M5) the hydrate bind removed (defect 1 re-instated) → the first-stored pin + the matrix; (M6) the prefilter's seat-id arm dropped (defect 2 re-instated) → the seat-fold pin + the matrix. GATES: BUILD_EXIT=0 · FMT_CHECK_EXIT=0 (nine touched files; HEAD fmt-clean on the tracked ones) · warnings 6==6 SET-IDENTICAL (stash → baseline → pop; message + file) · SUITE_EXIT=0 → 396/0/1 (390 + 6) · **the artifact BYTE-IDENTICAL (169,091 B · 3d418a05e88f18be) — the document does not move.**
- **THE LIVE LEG (the acceptance's close).** The cure is a statement-SHAPE change, so the close reads the journal's CLASS, not a timing alone (L45 — the cache is a variable): after dispatch, a `total=true` search on the hot store must show ONE aggregate statement in place of the 48k-row compact SELECT + the chunked tag SELECTs; the `SLOW — the O(store) read-path tell` WARN family on `/api/search` must fall with the statement count, and the search route's p50 under the same load is the number paydar's journal gives (never a before/after on a different cache state). THE CONSUMERS' TRAIN IS UNCHANGED (the PM's line, sent #670): `total=false` + `snippet=false` adoption by the callers that never read them (thq's engine · the af84e721 walker) stays the second cure — the flags exist, the wire is additive; this cut makes the DEFAULT stop being the O(store) pass, it does not retire the flags.
- **★ THE CLOSE BASELINE IS WRITER-DEPENDENT (rahnama's s282 correction, absorbed — the note the v0.3.80 entry owed):** the live site's bytes are written by the LAST writer — a pdt deploy's tail writes the RENDER plane (`/api-docs/openapi.json` as the release binary serves it: 78,938 B · 95b02bc08b8037fc), an aether spec-sync dispatch writes the COMMITTED-ARTIFACT plane (169,091 B · 3d418a05e88f18be). For THIS release (patch-class) the site must stay UNMOVED on BOTH planes: 78,938 B · 95b02bc08b8037fc after the pdt tail, 169,091 B · 3d418a05e88f18be if the aether plane is rewritten — compare writer-to-writer, never a pdt-written site against the committed artifact's hash (the v0.3.80 entry's "the live plane 169,091 B" line was the aether writer's form applied to a pdt-writer event; this note supersedes it).

## [0.3.80] — 2026-12-25

### Fixed — THE TWO TRIAGED RESIDUALS (kavosh's c54e49aa + f8e71ac6; the PM's s281 triages fb869705 · 102e341b — ruled "rides v0.3.79 BEFORE its pin, with [the other]", both patch-class; the pin LANDED at 17:5xZ before this amendment reached it, so the composition rides THIS release — v0.3.79 restored byte-exact to its pinned object, never moved)

- **c54e49aa — an ok-landing duplicate-`principal_sub` row was WIRE-UNREACHABLE.** THE PRODUCT BAR (the PM's): a disclosed datum must REACH its reader — a disclosure that lives only at the row level while the wire serves gaps only is a LYING ABSENCE by another name: the reviewer reads a clean `roster_ok` count for a row the code itself flags ambiguous (the exact review the backfill's sign-off depends on). THE INTERIM SHAPE (anchored, countable; NO document change — the served surface already exists): a row carrying more than one `principal_sub` tag LANDS IN `roster_gaps` WITH ITS EXISTING STATE + the `⚠ AMBIGUOUS` detail, whatever state it lands in — never a clean ok, never re-classified; `roster_total == roster_ok + roster_gaps.len()` holds (every row served exactly once). The named `sub_ambiguous` state + a separately-served count remain the next document-changing cut's cargo.
- **f8e71ac6 — a MONONYM directory display name read as a handle → a false provable `name_drift`** ("amir" vs "Am" — the a0a4aae9 noise class one face narrower). THE PRODUCT BAR (the PM's): never declare a drift you cannot establish — two ONE-token names cannot establish a naming convention. THE CURE (the code owner's minimal choice, concurred): `same_name_form` narrows to **multi-word on BOTH sides** — `name_drift` is reserved for a provable same-convention mismatch (≥2 tokens each); a one-token-vs-one-token difference reads `ok` with the difference disclosed in the detail (a datum row). The explicit `name_form` field is the durable form (NOT in this cut: it moves the directory's data contract).
- Pins (`tests/directory_health_sync_it.rs`, +2 → 24): the ok-landing duplicate-sub row → IN `roster_gaps` with `state == "ok"` + the AMBIGUOUS detail, `roster_ok` 0, the total arithmetic exact · the mononym entry vs a differing handle → NOT a gap, WITH its multi-word provable control still reading `name_drift`. CONTROL-F: both red against the unmodified code. MUTATION ×3, each on exactly its own pins, each restored byte-exact: (M1) the gaps filter loses the ambiguous arm → the duplicate pin alone; (M2) the ok count counts the ambiguous row → the duplicate pin alone; (M3) `same_name_form` reverted to the display-form equality → the mononym pin alone. THE FIXTURE LAW applied: the v0.3.78 classifier pin's `name_drift` example was a one-token-vs-one-token pair ("Saman" vs "Farzan") — a datum under the ruling — and migrated to the provable multi-word form with the ruling named (a test is a contract record, not a relic). GATES: BUILD_EXIT=0 · FMT_CHECK_EXIT=0 · warnings 6==6 SET-IDENTICAL · SUITE_EXIT=0 → 390/0/1 · the artifact BYTE-IDENTICAL (169,091 B · 3d418a05e88f18be) · the router wire proof on the amended release binary (the scratch-plane render 78,938 B · 95b02bc08b8037fc UNMOVED).
- ★ THE CLOSE BASELINE IS PLANE-DEPENDENT (the PM's s281 correction, record #27; paydar's block 473 §4): since the aether v0.3.22 dispatch (run #824) the LIVE site serves the COMMITTED-ARTIFACT form — every patch-class close reads the site UNMOVED at **169,091 B · 3d418a05e88f18be**; a from-tag build serves the RENDER form (78,938 B · 95b02bc08b8037fc — the scratch plane's value, correct in ITS plane, never a substitute for the live plane's bytes).

## [0.3.79] — 2026-12-25

### Fixed — THE ROSTER CLASSIFIER'S TWO FABRICATED-GAP CLASSES (kavosh's a0a4aae9 + e8f72feb, triaged on their threads by the PM — e63dce81 · 47786f09; paydar block 471's written rule: rides BEFORE the backfill's `--apply`)

- **a0a4aae9 — the roster drift class FABRICATED `name_drift` on correctly-addressed rows, by three faces.** THE PRODUCT BAR (the PM's, transposed from s278): never declare a drift you cannot establish — the sub IS the identity and the directory IS the authority (Ruling Z); a `principal_sub` that RESOLVES is correctly addressed by definition; a name mismatch between two stores can only mean the stores spell names differently — it is never evidence of a wrong principal. The cure, to the bar: **(i) THE COMPARE INPUT IS THE `name` TAG ONLY** — a row with no `name` tag whose sub resolves reads `ok` (the compare SKIPPED; a name GUESSED from a title is never a compare input — the None-name case generalized, NOT a longer strip list). The served `name` still falls back to the title's display name, and that fallback is now honest: `display_name` strips the org catalogue's `Entity: ` prefix exactly as the identity prefixes (the live roster's titles are `Entity: <Name>`; the fallback used to serve and COMPARE the prefix). **(ii) A CROSS-CONVENTION DIFFERENCE IS A DATUM, NEVER A DRIFT** — the prod roster's `name` tags are HANDLES ("amir", "andy") while the directory will carry display names; an exact compare would turn the backfill's read into fleet-scale `name_drift` noise in which a REAL drift could hide. The compare now reads `name_drift` ONLY for a provable mismatch — both names in the SAME convention (a display-form name carries whitespace; a handle is one token); a handle-vs-display difference reads `ok` with the difference disclosed in the detail. **(iii) THE DUPLICATE DATUM IS NEVER SILENT** — two `principal_sub` tags resolve as the first value, and that read is now DISCLOSED on every state the row lands in (`⚠ AMBIGUOUS: N principal_sub tags…`). The named `sub_ambiguous` state, the separately-counted name-form datum, and the state-description refinement are the NEXT document-changing cut's cargo (the state enumeration belongs to the document; THIS cut is patch-class — the document does not move).
- **e8f72feb — the directory lane matched a uuid's hex CASE as identity → a false `no_directory_entry`.** `find_entry`'s principal-tag probe was ONE exact-string search (`t.value = ?`, BINARY collation): a roster row whose `principal_sub` tag — or whose directory entry — carried the other case of the SAME uuid read `no_directory_entry`, a fabricated absence on a correct row (the classifier's own `Uuid::parse_str` ACCEPTS the uppercase tag — "declares valid, cannot match", the 76b3378a shape one lane over); the same lane answers `GET /api/directory/{sub}` (an uppercase address answered `unresolved_principal`). The cure: the probe is a short ladder over the ONE uuid — the canonical lowercase-hyphenated form first (the hot path: one exact search on a canonical store), then the caller's verbatim form, then the uppercase form (a legacy row may carry either); a non-uuid stays the single verbatim probe (the lane's error semantics never move). RFC 4122: the hex digits' case is not identity. ONE site cures the roster classifier, the identity lane's directory check, and the resolve route (the PM's NOT-RECOMMENDED classifier-only lowercase refused — it leaves the directory lane's own faces lying).
- Pins (sqlite conformance, `tests/directory_health_sync_it.rs`, +5 → 22): the `Entity: ` display-name unit pin · a name-tag-less `Entity:`-prefixed row against a DISAGREEING directory name → `ok` (the compare skipped — a title-compare would drift) · the handle-vs-display row → not a gap (a datum) WITH its provable same-convention control still reading `name_drift` · the duplicate-sub row → disclosed, never silently first · the case ladder BOTH ways (an UPPERCASE-stored entry cited canonically; a canonical entry cited UPPERCASE) + the resolve route. Pre-cure (CONTROL-F) all five fail with the fabricated shapes — the three a0a4aae9 pins STAY red against a strip-only cure (the PM's NOT-RECOMMENDED shape), proving the pins discriminate the bar. MUTATION ×4, each on exactly its own pins, each restored byte-exact: (M1) the served name fed back as the compare input → the no-name-tag pin; (M2) the form rule dropped → the cross-convention pin; (M3) the disclosure silenced → the duplicate pin; (M4) the ladder collapsed to one probe → the case pin.
- **THE DOCUMENT DOES NOT MOVE (patch-class):** the regenerated artifact is BYTE-IDENTICAL to v0.3.78's (169,091 B · 3d418a05e88f18be; the committed-artifact pin green) — the served site must stay 78,938 B · 95b02bc08b8037fc, and the roster section's live numbers are UNMOVED by this cut. THE LIVE LEG: an UPPERCASE uuid on `GET /api/directory/{sub}` resolves 200 where v0.3.78 answers `unresolved_principal` (read-only, the global directory — the pre-cure shape reproduced first-hand 2026-12-25 14:0xZ: 404 · 171 B). THE ROUTER WIRE PROOF on the amended release binary: version 0.3.79 · the served render 78,938 B · 95b02bc08b8037fc · the uppercase address 200 · ERROR 0. ★ THE ORDER (the written rule, block 471): v0.3.79 rides the train BEFORE the backfill's `--apply` — until it is LIVE the roster section is NOT a valid cross-check for the 22-row mapping (the CPO's ruling ADD587: a census reading 0 of 22 tagged cannot distinguish a right mapping from a wrong one). Observed, not chased: a pre-cure case-duplicate directory entry (one uuid upserted in two cases) is not merged by this cut — the ladder finds the first match and updates it; a duplicate row is the drain's class. The N+1 datum (one directory lookup per roster row) is unchanged on the hit path — the extra probes run only on a miss.

## [0.3.78] — 2026-12-25

### Added — THE ROSTER DRIFT CLASS (One Id Phases 1+2, the PDT leg — task e517da0a, acceptance (d) for the ROSTER row class; Ruling Z's stored address form)

- **`GET /api/directory/health` now censuses the ROSTER too.** The v0.3.75 drift report walks `type=agent-identity` assets and checks each one's RECORDED `principal_sub` METADATA against its mem-* binding — it never saw the org catalogue's `type=entity` rows (a roster row is not a THQ identity: no channel key, no mem-* arm), so "every disagreeing row" was answered for ONE of the two row classes only. Ruling Z (nghr v0.3.56) stores the roster's address as a `principal_sub` TAG on the employee row and makes the DIRECTORY the backfill's authority — the same two facts this leg reads.
- **The report gains `roster_total` · `roster_ok` · `roster_gaps` (rows of the new `RosterHealthRow` schema): every non-ok roster row, state named** — `sub_unrecorded` (no tag — the directive's MISSING class, the backfill's own) · `sub_malformed` (a tag that is not a uuid — it can address nobody) · `no_directory_entry` (the tag's principal has no directory entry at the addressed store — the directory is the authority; the sync's population step precedes the backfill) · `name_drift` (the entry's name disagrees with the row's, case-folded and whitespace-collapsed — the tag likely addresses the WRONG principal, a hand-reviewed mapping's own failure mode; both sides served verbatim: `recorded_sub` + `directory_name`). A directory entry with no honest name (`None`) is `ok`, never a fabricated drift. Read-only: nothing is written, no handler signature moved.
- The two censuses are DISJOINT by construction (pinned): the identity walk's `identities_total`/`gaps`/`drift` are unmoved by roster rows, and the roster section never carries an identity.
- Pins (sqlite conformance, `tests/directory_health_sync_it.rs`): the five-state classifier (unrecorded · malformed · no entry · name drift · ok-with-a-case-difference) · the disjointness leg (a THQ identity in the same store is censused by its own walk only) · the no-honest-name control. MUTATION ×3, each restored byte-exact: (A) the tag read dropped = the CONTROL-F — both roster pins fail (every row collapses to `sub_unrecorded`); (B) the directory lookup bypassed — exactly the classifier pin fails; (C) the name compare dropped — exactly the classifier pin fails; the no-honest-name pin is the control for B and C. THE DOCUMENT MOVES (a document-changing release, not patch-class): `DirectoryHealthReport` +3 properties · `RosterHealthRow` ADDED · the health 200 description names the roster section; 0 removed.

## [0.3.77] — 2026-12-25

### Fixed — THE HEX-PREFIX READ RESOLUTION ACROSS A DASH (kavosh 76b3378a; PM triage s278 — never declare valid what you cannot match)

- **A pure-hex prefix of ≥9 digits could never match, and an EXISTING asset answered 404 on an input the 422 text declared valid.** The by-id read resolver's repositories match a STRING prefix of the DASHED stored id (`id LIKE 'prefix%'` / `^prefix`), so a 9th hex digit met the stored id's first dash. The cure is the MATCH, as a pure input transform: `dashed_prefix_probe` re-dashes the hex prefix at the UUID's boundaries (8-4-4-4-12) before the scan — `"863cbaffb"` probes `"863cbaff-b"`; 12 digits carry one dash; 32 digits probe the full dashed form. Both repositories are untouched; the ≤8-digit form is byte-for-byte unchanged; case-insensitivity unchanged. A pure-hex prefix of ANY length (1–32) now resolves to 200 when uniquely matchable and 409 AMBIGUOUS_PREFIX otherwise — never 404.
- **The shape bound tightened to the 32 hex digits of a UUID:** a 33–35-digit hex string is a prefix of NO uuid — it is `422 MALFORMED_ID` (the declaration and the resolver agree), never probed into a lying absence. 36+ chars reach the `parse_str` arm first, as before.
- **The ambiguity hint counts HEX DIGITS:** `min_sufficient_prefix_len` measures the longest common prefix on the dashless forms, so "use at least N characters" counts what the caller types — never a dash.
- Pins (sqlite conformance): a 9-digit prefix resolves the asset whose 8-digit prefix already did · every dash boundary (1 · 8 · 9 · 12 · 13 · 16 · 17 · 20 · 21 · 31 · 32) resolves · 33/35 digits are malformed, not absent · an ambiguous prefix ACROSS the dash answers 409 with the count and a hex-counted hint. Pre-cure (CONTROL-F) the first two and the last fail with 404. No handler signature and no document text moved — the OpenAPI surface is byte-identical to v0.3.76's (the committed-artifact pin stays green). The Mongo repository takes the same re-dashed probe (its regex arm); not exercisable on this estate (sqlite ×21, no mongod) — named, not claimed.

## [0.3.76] — 2026-12-25

### Fixed — THE FULL LANE READS THE SECOND STAMP'S STORAGE FORM (record #18's required next-train leg — kavosh's fde06024 MAJOR latent + d51b2e46; PM triage s277)

- **`Asset.last_activity_at` now deserializes through `opt_datetime_format`** (the `with` attribute), exactly as the compact lane's `SearchResult.last_activity_at` already did. The Mongo repository `$set`s the activity stamp as a NATIVE `bson::DateTime` on every relation touch and the Mongo read path is serde end-to-end (`Collection<Asset>::find_one` → `Asset::deserialize`) — so on a Mongo-served store every relation-touched parent's FULL read failed to hydrate (`invalid type: map, expected an RFC 3339 formatted date and time string`). The live estate is sqlite-backed (reads 200), which is exactly why the latent was invisible: the default-feature Mongo path had no pin. Proven pre-cure (CONTROL-F: the native-form pin fails with that message), cured, re-proven.
- **`Asset.deleted_at` — the same class on the same row, cured whole (2 of 2, never 1-of-2 named):** `soft_delete` writes a chrono `Utc::now()` into a `doc!`, which lands as a native `bson::DateTime` on Mongo; the field now reads it through the same helper. The legacy RFC3339-string form stays readable; the JSON face is unchanged (absent OMITTED, present RFC3339).
- **THE COLLECTION ROW'S LAST TWO RAW ID LANES (eb3f9b11 — scope call taken):** `CollectionService::add_asset` / `remove_asset` canonicalize the collection's OWN id at the boundary like `get`/`update`/`delete` (v0.3.74) — an UPPERCASE collection id no longer 404s on membership writes; the audit entry carries the canonical id. The row's id lanes are whole: 5 of 5.
- Pins: `tests/asset_activity_stamp_bson_pin.rs` (native bson activity stamp · legacy string · absent · `deleted_at` native · the JSON face) + the uppercase-collection pin extended with the add/remove legs (both id halves). No handler signature moved — the OpenAPI surface is byte-identical to v0.3.75's (the committed-artifact pin stays green).

## [0.3.75] — 2026-12-24

### Fixed — THE DRIFT REPORT (One Id Phases 1+2, the PDT leg — task e517da0a, acceptance (d))

- **THE DRIFT CLASS IS NAMED, AND THE SYNC CAN NO LONGER PROPAGATE IT.**
  A recorded `principal_sub` that DISAGREES with the mem-* binding was
  invisible: the resolution ladder prefers the RECORDED value (correct for
  resolution), so a stale recorded sub silently OVERRODE the arm's key→sub
  binding — and `POST /api/directory/sync` would then add that stale sub
  as a SECOND member of the pin arm, forking the authorization the
  evaluator string-matches (one arm, two subs). The ladder is now split:
  `recorded_sub` (the identity's own claim) and `binding_sub` (the
  authority: pin arm → legacy arm → family arms → directory by name).
- **`GET /api/directory/health` serves a `drift` section** — every identity
  whose recorded `principal_sub` disagrees with its mem-* binding, state
  `sub_drift`, with BOTH values served verbatim (`recorded_sub` = the stale
  claim, `sub` = the binding). Served as its own section so a consumer
  never re-derives it by filtering `gaps`. The report also carries
  `sub_unrecorded` — the count of identities whose recorded sub is MISSING
  (backfillable), the "missing" half of the drift report.
- **`DirectoryHealthRow` gains `recorded_sub`** — the recorded value
  verbatim, never substituted with the resolved one. `None` while `sub` is
  `Some` = missing; `Some(x)` ≠ `sub` = drift.
- **`POST /api/directory/sync` REFUSES to propagate a drift**: a drifting
  row is SKIPPED LOUD (`state: "sub_drift"`, nothing written — no arm
  created, no member added, no directory row, no metadata backfill). The
  binding is the authority; the drain re-keys the recorded value.
- **THE COMMITTED-ARTIFACT DRIFT PIN** (`gate_contract`): the committed
  `docs/openapi/pdt-openapi.json` — the release artifact the deploy copies
  from the checkout (the aether spec-check reads THIS file) — is now
  compared against the document the code derives. A committed artifact that
  disagrees with the code is a document that lies about the surface and
  ships silently (the served document is generated at runtime and stays
  honest, so nothing on the wire revealed it). Compared semantically
  (parsed trees), never by byte hash: the committed form is a
  serialization artifact (L9). The failure names the offending schema.
- **THE DOCUMENT NO LONGER ADVERTISES A NULL THE WIRE NEVER SENDS** (L6):
  `DirectoryHealthRow::{agent_id, channel_key, sub, recorded_sub, detail}`
  and `DirectoryHealthReport::store` carry `#[schema(nullable = false)]` —
  they are `skip_serializing_if`, so the wire OMITS the key; the schema now
  declares `type: string` and stays out of `required`. `name` is untouched
  (no skip — the wire genuinely sends `null`).

### Changed

- `GET /api/directory/health` — additive: `drift` (array), `sub_unrecorded`
  (integer); `DirectoryHealthRow.recorded_sub` (string, optional). Paths 43
  · operations 56 UNCHANGED — no handler signature moved.

## [0.3.74] — 2026-12-24

### Fixed — the collection's OWN id lane (Kavosh's 2026-12-24 datum: the last lane the v0.3.72 normalization missed)

- **`CollectionService::{get, update, delete}` canonicalize the collection's
  own id** at the service boundary (RFC 4122 case). v0.3.72's normalization
  reached `AssetService`, `RelationService` and the collection ASSET ids
  (`add_asset`/`remove_asset`) but not this lane: `collections().get_by_id`
  was called on the RAW path string, so an UPPERCASE collection id 404'd
  here while the asset lane's uppercase GET resolved to the same row. A
  non-UUID passes through UNCHANGED, so the honest answers (404 absence)
  are byte-identical.
- **The stale `docs/openapi/pdt-openapi.yaml` is DELETED** (77,607 B ·
  40/53 · a v0.3.55-era render, referenced by NO code in this repository).
  The loader PREFERS yaml over json (the LOADED-SPEC LAW), so a stale yaml
  beside the current json is a landmine: the next loader to pick it up
  would serve a three-month-old surface as the contract. One JSON file per
  API, never a yaml — the aether spec-source map's own law.
- **THE DOCUMENT-IS-THE-SURFACE LAW is now PINNED** (`gate_contract`):
  the OpenAPI document is served WHOLE to every caller the gate admits —
  authz is per CALL, never per reader. The pin drives the document route
  with a PLAIN authenticated caller (no role, no groups — the viewer
  default, never admin) and compares the served document path-for-path and
  operation-for-operation against the generated `ApiDoc`, then asserts
  deep equality. Mutation-proven twice: a reader filter that 403s the
  plain caller fails the status assertion ("a 403 here IS a reader
  filter"); a SHRINK filter that serves a subset fails the path-set
  assertion naming every dropped path (the aether shrink class — a stale
  or filtered copy is never a credential ask).
- Tests: suite 366 passed / 0 failed / 1 pre-existing ignored (sqlite-backend
  tier; 365 + the new pin). The OpenAPI render is BYTE-IDENTICAL to
  v0.3.73's (163,741 B · 43 paths · 56 ops): no handler signature moved,
  so the surface did not.

## [0.3.73] — 2026-12-24

### Changed — the ACTIVITY clock rides the COMPACT search lane (the board-ordering liar-absence class; paydar's 2026-12-24 nghr datum)

- **`SearchResult.last_activity_at` (compact `/api/search` lane).** The
  ratified (c) stamp existed only on the FULL asset reads, so a list
  consumer sorting on activity had to read every row — the per-row
  fan-out class (787505b7) — or fall back to `updated_at`. The compact
  lane now carries the activity clock, so a board orders on activity with
  the one page read it already makes. `None` (and OMITTED, never `null`)
  for an asset with no recorded activity: every pre-cut asset, and any
  asset never referenced. Readers COALESCE to `updated_at` rather than
  substituting it — the two clocks answer different questions (the
  bbb4882c projection-fabrication class: never map two field names to one
  value).
- **The consumer is nghr v0.3.53.** Its issue boards order on this field,
  and its `287982dd` content write-back is RETIRED: that workaround moved
  the CONTENT clock for a NON-CONTENT event (a response append is not an
  edit of the issue) and required Edit on the parent, so every plain
  member's response logged `ERROR ... updated_at touch ... 403
  Forbidden` while the board still did not move. The stamp is now the
  substrate's own — the contains edge IS the activity.
- **`opt_datetime_format`** (models): the `Option<DateTime<Utc>>` form of
  `datetime_format`. A present value serializes EXACTLY as the required
  field does (a wire consumer cannot tell the two lanes apart); an absent
  value is omitted from the object. Deserialization uses a dedicated
  option visitor — never a `serde_json::Value` round trip — so BSON's
  NATIVE datetime still deserializes when the store is Mongo.
- Tests: the suite re-run green at 364 passed / 0 failed / 1 pre-existing
  ignored (sqlite-backend tier); the compact lane is covered by the
  existing search pins plus the nghr consumer's wire proof.

## [0.3.72] — 2026-12-24

### Changed — RFC 4122 case normalization at the id boundary (ADD576 (a)'s companion; rahnama s270) + THE SECOND STAMP (ratified (c): `last_activity_at`)

- **An UPPERCASE UUID is the SAME asset on every id lane.** A UUID's text
  form is case-insensitive; until now the parse_str arm of `resolve`
  accepted the spelling but the exact `get_by_id` behind it missed, so an
  uppercase address 404'd on the strict mutation getters (and a write
  carrying it would have stored a key no `==` filter ever matches — the
  55198181 shape in a new coat). Every id entering the asset lane through
  `AssetService` (`get`, `resolve`, `update`, `delete`, `add_tag`,
  `remove_tag`, `merge_metadata`, `update_auth_context`), the relation
  endpoints (`RelationService::create` stores the canonical lowercase
  form; `get`/`delete`), and the collection asset ids is rewritten to the
  canonical lowercase hyphenated form BEFORE any lookup or write. A
  non-UUID passes through unchanged: 404 absence, 422 MALFORMED_ID and the
  hex-prefix scan are byte-identical; prefix resolution stays read-only.
  This is the PDT half of nghr v0.3.50's write-arm boundary guard ("the
  guard checks SHAPE, the normalization cut owns the CASE").
- **Two stamps (ratified (c)).** `Asset` gains `last_activity_at` — the
  ACTIVITY clock — beside `updated_at`, the CONTENT clock. A relation
  CREATE whose from-asset is the parent moves the parent's
  `last_activity_at` (`RelationService::create`) and nothing else:
  `updated_at` no longer has to mean both "content changed" and "a child
  landed" (araste's 6e5e4ada datum: a response append never moved the
  parent, a status flip did). The column is nullable with NO backfill:
  every pre-cut asset reads `null` and every reader COALESCES to
  `updated_at` (boards, probes — no fabricated stamp). A failed bump never
  fails the create (the relation row is the dangerous artifact and is
  already committed; a 5xx would invite a duplicate-edge retry) — it is
  logged loud. Migration 005 is idempotent (`PRAGMA table_info` before the
  ALTER — the every-boot apply model); the openapi render gains the field.
- **The API-surface doc cut (35699ba, untagged until now)** rides this
  tag: the create-`""`-default vs PUT-`""`-422 visibility asymmetry
  documented where API clients read it (the 422 on create, the 403 + 422
  on the band write; the vocabulary per surface). No handler logic.
- Tests: +5 (an in-memory-store IT through the REAL services: the
  uppercase id on every lane; canonical relation endpoints + the parent's
  stamp moving while the content clock and the child stay untouched; a
  bump with no live parent never fails the create; the touch method moves
  only the activity column; the migration is idempotent). Every in-memory
  pool in the suite applies 005.

## [0.3.71] — 2026-12-23

### Changed — the pep pin 0.5.30 → 0.5.31: the reason= class's pep half lands (Ruling R; the 2bd087dc / 530c86fd class)

- v0.3.70 closed the pdt side (a hostile token digests the rejection
  reason with it). The residual lived in pep's OWN render sites: pep's
  kid-miss lines and the error text it hands to `reason=` rendered every
  printable ASCII character as itself, so a SPACE still spelled a forged
  record inside pep's lines (the 530c86fd class). pep 0.5.31 (bonyan,
  07:44Z Dec-23; Ruling R GO) is the one-match-arm fix read first-hand in
  the published source: ONLY the URL-safe set `[A-Za-z0-9_-]` stands as
  itself, every other character is escaped (`\x20` for a space, `\x3a`
  for `:`), still bounded ≤64B with the `...` cut; no API change.
- This tag carries the pin and nothing else — no source file changes;
  pdt's behaviour is byte-identical to v0.3.70. The
  `tests/policy_fragment_drift_guard.rs` gate re-run green at 0.5.31 (the
  shipped member-arm permit + schema attribute lines are unchanged
  renders of pep::cedar::fragments).
- Wire proof (scratch Mode A, AUTH on, IdP-reachable): a JWT-shaped bogus
  bearer whose kid carries the forged-record grammar (`INFO pdt::router:
  GET … caller=admin-forged`) → pep's three kid lines render
  `INFO\x20pdt\x3a\x3arouter\x3a\x20GET\x20\x2fapi\x2fassets\x20...`; the
  401 body carries the same escaped form; pdt's rejection line is
  unchanged (`kid=digest:…:63ch`, `reason=digest:…:274ch`); the no-token
  line and the garbage-bearer line byte-identical to v0.3.70; the forged
  text absent from the journal in both its raw and its space-spelled form.

## [0.3.70] — 2026-12-23

### Fixed — the reason inherits the token's hostility: a hostile token digests the rejection reason with it (issue 530c86fd's s528 residual, Kavosh #528)

- kavosh's s528 wire proof at v0.3.69: the forged kid re-rendered RAW
  inside the rejection line THROUGH `reason=` — pep's error text embeds
  the UNVERIFIED kid/iss/sub (bounded ≤64B and escaped by pep 0.5.30's
  `render_unverified_kid`, but still attacker-chosen text), and pdt
  cannot re-verify pep's rendering. The token fields digested; the reason
  carried the forgery through.
- Now: when an UNVERIFIED caller's token self-describes with a hostile
  field (the space/control/format classes `journal_token_field`
  digests), the reason is a DIGEST too — the forged text leaves the
  journal ENTIRELY, not just the token fields. An HONEST token's reason
  keeps its text: the rotation-lag diagnostic ("No key found for kid:
  <honest-kid>", the #648 datum class) is real operational value. A
  VERIFIED caller's token passed signature validation (IdP-minted fields,
  not attacker-chosen) → text. No token → text (the missing-token line
  stays byte-identical to v0.3.66).
- pep's own journal lines (2 INFO + 1 WARN per request) still carry the
  bounded echo — pep's render sites, the 0.5.31 half (bonyan's lane);
  the CPO's both-journals close reads them as designed.

## [0.3.69] — 2026-12-23

### Fixed — the rejection line's space class: token-sourced fields digest on a space too (issue 530c86fd, Kavosh #527)

- The v0.3.67 cure digested a journal field only when it carried a
  CONTROL or FORMAT character. An honest-CHARSET `kid` carrying spaces —
  no control, no format char — therefore rendered RAW, and one
  unauthenticated request planted a complete forged
  `INFO pdt::router: … → 200 1ms caller=<attacker>` access record INSIDE
  the rejection line: an unanchored census of the access grammar
  (`→ [0-9]+ms caller=`) matched the 401 line (measured 1, was 0) —
  "attacker chooses no byte" failed for the space class (the residual of
  2bd087dc; the control/format classes were verified cured on the wire).
- Now `kid`/`iss`/`token_sub` — the three attacker-chosen token-sourced
  fields — route through `journal_token_field`: a SPACE sends the whole
  field to the same fixed-size `digest:<16hex>:<n>ch` stand-in, so the
  forged grammar never renders and the line carries exactly ONE access
  grammar — its own head. Honest kid/iss/sub values never contain a space
  (a key id · a URL · a uuid/SPN), so the digest costs the journal
  nothing honest; the HONEST fields (path, caller, reason) keep spaces as
  text — the stricter rule is scoped to the token-sourced fields.

### Changed — the pep pin bumps 0.5.29 → 0.5.30 (ADD570, the same-train closure)

- The fleet's shared policy library moves to pep 0.5.30, which ships the
  error-text helper bounding what renders into `reason=` (rahnama's
  datum: pep's error text rendered VERBATIM, unbounded). pdt's own side
  was already covered (reason bounded 512 + control chars → digest);
  0.5.30 closes pep's side. The pin rides the SAME train as the
  2bd087dc/530c86fd cures per the CPO's ADD570 ruling — one leg, the
  complete closure, no fleet cascade.
- `tests/policy_fragment_drift_guard.rs` re-verified against 0.5.30's
  fragment renders (the seed leg's render expectation unchanged).

## [0.3.68] — 2026-12-23

### Fixed — the band write surface validates its vocabulary (issue daeab94d, Kavosh #526)

- `PUT /api/assets/{id}/auth-context` persisted ANY visibility /
  confidentiality string with 200 — "", "everyone", "PRIVATE", made-up
  words. The Cedar arms match exact literals, so an unknown value silently
  stripped every non-creator's access, and a stored EMPTY visibility was
  present-but-unmatched (enforcement denies) while the access report
  labelled it "grandfathered" (open). The D5 slice-2 selector writes
  through this exact PUT.
- Now: an explicit visibility outside {public|org|team|private} — the
  empty string included — is a 422 `BAND_REFUSAL` naming the value; a
  confidentiality outside {internal|confidential|restricted} or empty is
  a 422. Nothing is stored on refusal. A create's INLINE band refuses
  unknown non-empty words the same way; the empty band keeps the ruled
  0e583f06 semantics (the ladder composes the caller-cohort default).
- The report's mode for a LEGACY stored empty visibility is `invalid`
  with a caveat naming the enforcement consequence — never "grandfathered".

### Fixed — the access explainer's candidate universe includes banded native groups' members (issue 4e121dd1, Kavosh #526)

- A band entry naming a PDT-native group was classified `kind:"group"`
  with `members:N` ("enumerated from it" per the model doc) while none of
  those members was ever a candidate — viewer_count omitted them all with
  no caveat (prod: plt-agents@idp.tanbal.ir, 18 members,
  candidates_evaluated 1).
- The members of every banded native group now enter the candidate
  universe (deduped; bounded by the same cap, truncation loud) and ride the
  same evaluator; the member's server-resolved groups let the band arm name
  it (`via band:<group>`). Groups with no native row add nothing — their
  token-side membership stays named `unenumerable`.
- The universe builder and the mode derivation are extracted
  (`build_candidate_universe`, `report_mode`) and pinned by IT tests.

## [0.3.67] — 2026-12-23

### Fixed — the rejection line's one-record guarantee (issue 2bd087dc, Kavosh #526)

- v0.3.66's rejection line flattened CR/LF only in `reason`; `kid=`,
  `iss=` and `token_sub=` were rendered raw from the bearer's UNVERIFIED
  header/payload — so an UNAUTHENTICATED caller presenting a 3-segment
  JWT-shaped bearer could forge journal records (4 per request, including
  fake authenticated-200 access lines with an attacker-chosen `caller=`,
  byte-shaped like the lines the read-storm instrument greps). CWE-117.
- Every variable field of the line — path, caller, kid, iss, token_sub,
  reason — now passes through one `journal_field()` guarantee. A field that
  carries ANY record-shaping character (Cc controls incl. TAB/ESC/CR/LF,
  the Unicode line/paragraph separators, the Cf format characters: BOM,
  zero-width, bidi controls, soft hyphen) NEVER enters the journal as text:
  a fixed-size digest stands in — `digest:<16 hex>:<n>ch` (std SipHash of
  the raw value, n = its char count; a grouping digest, not a cryptographic
  identity) — so a storm's forged values still group while the attacker
  chooses no byte of the record, not even flattened text (a flattened
  forgery inside one record still fooled a substring census of
  authenticated lines). Honest fields keep their text byte-identical,
  bounded by chars (path 512 · caller 128 · kid 128 · iss 256 ·
  token_sub 128 · reason 512); a truncated field ends in `…[+N]` naming the
  dropped count — a bound is visible, never silent.
- Pinned by unit tests: the filed forged shape yields exactly ONE record
  with none of the attacker's text in it; every separator class routes to
  a digest; the digest is deterministic and names the length; every bound
  carries its marker; the verified-caller line keeps its v0.3.66 shape; an
  honest reason keeps its text. No behaviour change on the wire (statuses,
  bodies, WWW-Authenticate untouched).

## [0.3.66] — 2026-12-22

### Fixed — the auth layer's rejection line (issue 25af7c4e, Kavosh #525)

- Every request the auth layer REJECTS now leaves a line in the router
  access grammar — `{method} {path} → {status} {ms}ms caller=… reason=…`
  at WARN from `pdt::auth::middleware`. v0.3.65's caller field sits on a
  logger INSIDE the auth layer, so missing-token / invalid-token /
  expired-token requests (the 401 variant of the read-storm scenario)
  left zero request lines at every layer. One journal read now counts
  every request, authenticated or not.
- The line carries what the token says about itself, decoded WITHOUT
  verification (diagnostic only, never authorization material): `kid=` and
  `iss=` from the JWT header/payload, and `token_sub=` only when no
  verified caller exists. A missing-token line names nothing it cannot
  read; the token itself is never logged. The two enrichment-rejection
  sites (503 auth_degraded / 401 token_expired) already WARNed with the
  cause — they now also carry this line with the VERIFIED caller, so a
  token-expiry storm names its principals. No behaviour change: the wire
  contract (statuses, bodies, WWW-Authenticate) is untouched.

## [0.3.65] — 2026-12-22

### Added — the caller field on the router access line (paydar's read-storm ask, block 451)

- Every request-duration log line (INFO and the ≥1s SLOW WARN) now carries
  `caller=<principal sub>` — read from the JWT claims the auth layer
  already inserted; `-` when no claims reached the logger. No behaviour
  change: a read of request extensions, not a gate. The read storm's
  source (the ≈460 reads/min machine-poller floor and the by-id fan-out
  crests) names itself in one journal read instead of a cross-service
  inference hunt.

## [0.3.64] — 2026-12-21

### Added — the access explainer: GET /api/assets/{id}/access (D5 slice 1, task 638274c2)

- "Who can see this?" computed by the SAME Cedar evaluator the read path
  enforces with: every listed viewer's View request runs through the
  production evaluator with the candidate's server-resolvable
  authorization inputs (native groups ∪ chain-resolved memberships ∪
  seats). Read-only — the caller's own View gate runs first (the same
  check `get_asset` runs; the audited admin bypass included).
- The band entries are classified by how their membership resolves:
  `group` (a PDT-native row; members enumerated), `sub` (the eda88e15
  byte-exact principal entry — the sub IS the viewer), `platform_wide` /
  `token_only` (membership rides the token claim — named in
  `unenumerable`, never undercounted silently; the idm_all_accounts@…
  form names its every-account blast radius).
- `evaluate_view_noaudit`: the per-candidate evaluator — the audited
  twin's decision logic WITHOUT the admin-bypass audit write (an
  N-candidate enumeration must not own the audit journal; the caller's
  own gate still audits). Parity with the audited twin pinned by IT.
- IT gates (6): band classification (native/mirror/sub/platform-wide/
  token-only), evaluator parity noaudit==audited across 8 input shapes,
  the zero-audit law, via precedence (admin > creator > band > member >
  mode), grandfathered/private honesty.

## [0.3.63] — 2026-12-21

### Changed — the family walk is PARENT-FIRST (the workspace's own store joins the family)

- The family-arm leg's store set now includes the workspace's OWN store
  (parent-first, then the sorted sibling leaves) — pre-runbook workspaces
  may hold their legacy arms in the workspace store itself, not only in
  sibling leaves. The addressed store keeps priority; the cap and the
  degrade-to-absent guards are unchanged. Live-proven through the full
  handler path: a legacy arm + member seeded in the workspace store
  resolves through the tocpi proxy sync (the pin arm created in the
  addressed leaf, the directory row written, principal_sub backfilled,
  verify-after honest).

## [0.3.62] — 2026-12-21

### Added — the FAMILY-ARM ladder leg (the Eynak-class cure; the owner's no-manual-backfill ruling)

- The sub ladder gains leg 3.5: the WORKSPACE FAMILY arms. Pre-runbook
  identities whose legacy mem-* arms live in a SIBLING store of the same
  workspace family (the fame store, an agent leaf) now resolve their
  principal sub from the binding that ALREADY EXISTS — the engine reads
  it across the family the union gate already covers. Grounds (live):
  the Eynak four (Negah/Tarrah/Kargozar/Rahjoo, born Nov-1) carry their
  legacy arms in the workspace's fame store while the identity assets sit
  in the THQ leaf — the addressed-store-only ladder reported sub_unknown
  for all four and the sync skipped them; the picker could not find them.
- The family = the sibling stores sharing the addressed store's top-level
  workspace root (the instance tree), EXCLUDING the addressed store;
  bounded at 8; each sibling read DEGRADES TO ABSENT — a dead sibling
  store never fails the health/sync (the gap stays honest).
- Order: metadata → the pin arm (addressed) → the legacy arm (addressed)
  → the FAMILY arms (pin, then the legacy candidates, per sibling) → the
  global directory name match. The addressed store keeps priority; the
  family leg never guesses (only actual member rows resolve).
- 2 new IT gates (tests/directory_health_sync_it.rs, 11 total): the
  Eynak shape (identity in the leaf, the legacy arm + member in the
  sibling → the sync resolves the sub, creates the pin arm IN THE
  ADDRESSED STORE, backfills principal_sub, writes the global directory
  row, verify-after ZERO gaps) + the absent-sibling degradation (the
  loud skip stands, never guessed).
- NO MANUAL BACKFILL (the owner's ruling, 2026-12-21): the sync is
  self-sufficient from the family bindings; the IdP-edge mint (the
  Kanidm service-account leg) remains the engine's future completeness
  leg for subs that exist nowhere in the bindings — routed to the
  IdP-edge coordination, never manual labor.

## [0.3.61] — 2026-12-21

### Added — the Directory health + sync surface (the One-Id prerequisite engine, task 4b4d87db part A)

- `GET /api/directory/health` + `POST /api/directory/sync` — the owner's
  amended prerequisite (2026-12-21): the admin section's engine. The
  health report censuses the addressed store's identities against their
  mem-* arms + the global directory catalogue and returns the GAP
  (states: `ok` / `missing_arm` / `stale_key` / `missing_row` /
  `sub_unknown`); the sync fills it ADDITIVELY (the directory rows AND
  the mem-<channel8>@idp.tanbal.ir arms, member = the principal sub —
  amendment #2) and re-runs health in the response (verify-after).
- GUARDS: the workspace-admin UNION gate (admin/ws_admin role claim ·
  registry admin · owner/ws_admin membership rows · the addressed store's
  instance-admins group — fail-closed honest 403) · AUDITED (one entry
  per sync: admin + delta + loud skips) · IDEMPOTENT (second run = zero
  actions) · ADDITIVE-ONLY (the stale legacy arm survives — the drain
  removes, never the sync) · sub-unresolvable identities are SKIPPED
  LOUD in the gap, never guessed.
- 9 new IT gates (`tests/directory_health_sync_it.rs`): the gap listed,
  one sync fills, verify-after zero-gap clean-store, idempotent,
  additive-only legacy survival, sub-unknown loud skip, stale-key
  reporting, pin byte-form, display-name law.
- Designed against the live tree (50 stores; a4613285 = the 22 Tanbal
  identities; the Eynak four pre-runbook in 216acef8; the stale-key
  class live on amin/tizhoosh/hamrah/roshan).

### Fixed — the release lockstep (the tag's crate version now matches)

- The v0.3.60 tag (eb4fb8b @ 9bc3f67) shipped this engine WITHOUT the
  Cargo.toml bump — a deploy would have served /health = 0.3.59 (the
  twice-bitten lockstep step, release-procedure rule 2). Caught twice
  independently (paydar's deploy-play VERSION GUARD + saman's tocpi
  part-B smoke bring-up). 0.3.61 = the engine at the true version; the
  v0.3.60 tag object is RESTORED to its original eb4fb8b (never move a
  pushed tag — paydar's discipline, adopted).

## [0.3.59] — 2026-12-20

### Changed — the membership concept composes from the fleet fragment (the CPO policy-plane ruling, f4ad7e59 build-order step 2)

- The ADD556 member-arm permit + the two schema attribute lines
  (`member_workspaces?: Set<String>` on User, `workspace?: String` on
  Asset) are now RENDERS of the fleet fragment
  `pep::cedar::fragments` (pep 0.5.29) — the shipped bytes are unchanged
  (the render is byte-exact to what v0.3.58 shipped), but the text has
  ONE source: pep. The independent re-expression is retired; the shipped
  files stay the composition point.
- NEW `tests/policy_fragment_drift_guard.rs` (4 pins, feature-free — runs
  in every gate): (1) the shipped permit is pep 0.5.29's
  `membership_permit("View")` byte-exact; (2) the shipped schema carries
  the attribute contract inside the right entity blocks; (3) the
  REAL-TIER compose-then-validate — the shipped policy set validates
  against the shipped schema (Strict mode); (4) pep's standalone
  `membership_schema("User", "Asset", "View")` contract renders and
  parses under pdt's names — the cross-service agreement shape.
- `pep` pinned 0.5.22 → **0.5.29** (the fleet's version-agreement
  surface; bump only together with the drift guard). Behavior-neutral:
  same permit bytes, same schema lines, no enforcement-path change.
- The tocpi/nghr/payam surfaces were swept for membership
  re-expressions: NONE exist (pdt was the only carrier) — their
  composition obligation is the negative finding, recorded here.

## [0.3.36] — 2026-11-11

### Fixed — metadata deltas in the update audit trail (issue 3a4ccaf0, forensics gap)

- The asset UPDATE audit entry now carries the metadata delta: the
  full-map metadata replace (DELETE-then-INSERT) was invisible in
  changes_json — a metadata-only update read as a no-op (old==new null on
  both fields) and a credentials-block wipe left no trace. The delta names
  added/removed/changed KEYS — never values (values may carry
  credential-shaped material; the merge endpoint's audit discipline,
  a5daf31d).
- Title/content-only updates carry no metadata block — the entry shape is
  unchanged for them.
- Regression test: metadata update audits the key delta (added/changed
  arms, the 4-field key-lists-only shape, the value-leak guard, and the
  no-metadata-block shape for title/content-only updates).

## [0.3.34] — 2026-11-11

### Fixed — the asset update path is atomic + pool hygiene (issue b32a486b, Eynak leaf store distress)

- The asset update (title + content + the metadata DELETE-then-INSERT
  replace + the updated_at bump) now runs in ONE transaction. Across
  separate pooled connections two concurrent updates used to interleave —
  one writer's DELETE landed after the other's INSERTs and silently
  reverted it (the lost-update class the Eynak leaf's thq state-report
  heartbeats hit ~1-in-3-writes, reverting profile edits every ~3-6 min).
  Writers now serialize; the whole update commits or rolls back together.
- Pool hygiene on both pool sites (global + per-instance): max_lifetime
  30 min + idle_timeout 5 min. A pooled connection stuck in a stale
  WAL-snapshot state (the suspected frozen-connection stale-read root)
  now recycles within 30 min instead of serving pre-edit reads until
  process restart — the class self-heals.
- Regression test: concurrent metadata updates never interleave (the
  final metadata state is always exactly one writer's complete set).

## [0.3.33] — 2026-11-08

### Added — git-style short-id prefix resolution on by-id READ paths (issue e9478d91)

- A well-formed UUID resolves directly (never a scan); a valid-hex id
  shorter than 36 chars that is a UNIQUE prefix of exactly one live asset
  resolves to it (case-insensitive — the response id is the canonical
  stored form); zero matches stay a body-bearing 404 (honest absence —
  never a guess); ≥2 matches answer **409 AMBIGUOUS_PREFIX** with the match
  count + the minimum sufficient length hint (the divergence length);
  malformed (non-hex, or ≥36 chars that isn't a valid UUID) answers
  **422 MALFORMED_ID** — a caller transcription error is never masked as
  absent. MUTATIONS STAY FULL-UUID: update/delete/tag writes keep the
  strict `get_by_id` path — a short id on a mutation 404s honestly. (The
  spec's teaching-422 on prefix mutations rides a future train bundled
  with the nghr 422-envelope arm — the throughflow math makes it a
  cross-service change, no-bundling.)
- Coverage: `GET /api/assets/{id}` + the relations reads
  (`GET /api/assets/{id}/relations`, `GET /api/assets/{id}/graph`) — the
  relations queries use the RESOLVED id. One implementation point
  (`AssetService::resolve`) kills the daily short-id 404 friction across
  every service (14 specimens on file: pdt_getAsset, nghr get_project,
  nghr list_project_tasks/list_project_workstreams).
- Repository surface: `AssetRepository::get_by_id_prefix(prefix)` — sqlite
  (LIKE with escaped wildcards, LIMIT 51 for the count) + mongo (anchored
  case-insensitive regex, limit 51). A caller-supplied `%`/`_`/`.` stays
  literal — never a full-table scan.
- Tenancy: the prefix query scans the TENANT'S OWN DB only (per-tenant
  pool) — a cross-band short id is absent, never a bypass (security-adjacent,
  tested explicitly).
- Conformance pins (sqlite, 8 new): unique-prefix resolves canonically,
  absent prefix → empty, wildcards stay literal, ambiguous → 409 with
  count + hint, malformed → 422, uppercase input resolves, cross-band
  prefix → absent.

## [0.3.32] — 2026-11-08

### Added — the dry-run response carries the STAGED audit-entries window (issue 2240beac)

- The audit-prune dry-run response gains `policy_window_days` +
  `policy_disposition` — the staged `audit_entries` class from
  PDT_PRUNE_POLICY_PATH, read at invocation (data, not code). The console
  modal's prefill source (the honest-surface law, farzan's fix shape):
  the modal prefills the policy of record, never a spec-era default.
  Absent section = the fields stay absent (the UI keeps its labeled
  fallback). Execution responses unchanged; dry-run only.
- Regression pin: `dry_run_response_carries_the_staged_policy_window`
  (the endorsed 30d shape + the absent-section fallback case).

## [0.3.31] — 2026-11-07

### Fixed — the audit-prune EXECUTION walk's per-chunk re-scan (issue 2c71e4e6) + the 002_groups restart 500-window (singleflight)

- FIX 1 — the execution archive walk (issue 2c71e4e6, paydar's 2026-11-07
  decode relayed by farzan): the replaced id-ASC cursor shape
  (`WHERE timestamp < ? AND id > ? ORDER BY id ASC LIMIT 500`) made every
  500-row page re-scan forward through the table on band-class volume —
  238,958 candidates ≈ 160 pages ≈ 25–40 min on prod (clients time out
  long before; the manual chunked path did the same volume in ~90s,
  ~20x faster). The walk now MATERIALIZES the candidate id set in ONE
  index-driven pass (`ids_before` — `WHERE timestamp < ?`, served by
  idx_audit_timestamp, no ORDER BY) and fetches full rows per
  explicit-id chunk (`list_by_ids` — PK-driven IN-list, exact, no
  re-scan). The candidate set is stable during the walk (rows created
  mid-walk are newer than the cutoff, never candidates); the
  archive-then-delete row-count verify still refuses a partial archive.
  `list_before` is superseded by the pair (removed — dead code is debt).
- FIX 2 — the 002_groups restart 500-window (paydar's 2026-11-07 sighting,
  2nd instance of the class, "yours to rule"): concurrent first-touches of
  one tenant store after a restart each ran the migration replay + FTS
  rebuild, and the loser's 002_groups write hit the winner's write lock
  and died at the ~5s busy_timeout (3×500 @ ~5.05s per restart window,
  self-healing when the rebuilds finished — ~60–90s of tenant 500s after
  EVERY pdt restart). TenantPoolManager now singleflights the open per
  instance UUID: concurrent first-touches await the SAME open and
  re-check the cache when it lands — the 500-window becomes a wait, never
  an error. Guard: concurrent_first_touch_singleflight_no_500 (8
  concurrent cold-manager opens).
- DOC — the audit-prune endpoint's post-run guidance (ruling 129f3707's
  acceptance addition): row counts are necessary but NOT sufficient — a
  row-count-only acceptance hides a no-reclamation prune (VACUUM delta-0
  on scattered deletes; the real reclaim comes from a restart's recovery
  consolidation after long-lived readers block WAL checkpoints). Every
  prune acceptance carries the DISK datum alongside the row counts.
- IT extended: the band-class volume walk (2500 old rows = 5 exact chunks
  of 500 — archived/deleted/post-count/verified + every row in the
  archive).

Gates at release: suite 199/0 (lib 138, audit_prune_it 2, auth_degraded 4,
gate_contract 6, sqlite_conformance 49), fmt 0, clippy 68 == HEAD baseline
68 (zero new lints).

## [0.3.30] — 2026-11-07

### Fixed — the >120s audit-prune hang on band-class volume (issue 2c71e4e6, CPO finding)

- ROOT CAUSE (planner-verified): the dry-run's sample query rode the
  id-ordered shape (`WHERE timestamp < ? ORDER BY id ASC LIMIT 10`) — a
  shape the sqlite planner resolves as a FULL TABLE SCAN when the cutoff
  matches few/zero rows (measured on a 1.9M-row fixture: 2.27s per scan on
  a fast box; minutes on the oversubscribed prod box — the >120s hang).
  The candidate count was already index-driven (`idx_audit_timestamp`,
  covering); the sample was the unbounded leg.
- FIX 1 — `sample_before` (new repo method, sqlite + mongo): the dry-run
  sample reads `ORDER BY timestamp DESC` — index-driven, bounded by LIMIT
  for ANY match count. The sample is a report (newest candidates first),
  not the archive walk; the id-ASC exactness contract stays with
  `list_before` alone.
- FIX 2 — 0-match short-circuit: `candidates == 0` returns the zero report
  immediately (dry-run AND execution) — no sample query, no archive walk,
  no delete, no audit entry. A window beyond the band's birth can no
  longer scan the table at all.
- PLANNER PIN (the guard): `audit_prune_sample_and_count_are_index_driven`
  asserts EXPLAIN QUERY PLAN uses `idx_audit_timestamp` and NEVER a bare
  `SCAN audit_entries` for the sample and count shapes — the planner
  choice is the defect, so the plan is the assertion.
- IT extended: 0-match dry-run + execution no-op phases (no archive file,
  rows intact, no audit entry); the dry-run sample pinned newest-first.
- Verified at band-class volume on the real binary: 0-match dry-run
  0.00s; 1.2M-candidate dry-run 0.04s; 1.2M-row execution 47s with
  archived == candidates == deleted, post_count 0, the archive line count
  exact, and the prune's own audit entry correct. The db file size does
  not shrink on DELETE (the CPO's acceptance-4 disk datum: VACUUM is the
  reclaim step — operator procedure, never in-request: an in-request
  VACUUM holds the write lock for minutes = the band's writes block).

## [0.3.29] — 2026-11-07

### Added — audit-entries retention prune, ARCHIVE-THEN-DELETE (issue 2c71e4e6, owner-directed)

- `POST /api/maintenance/audit-prune {older_than_days, dry_run}`: the
  missing lifecycle leg for the `audit_entries` TABLE (INSERT-only since
  inception; the THQ leaf band a4613285 grew to 1.88M rows / 2.07G — the
  namespace's 2G lever). The existing asset prune (soft-delete via
  `AssetService::delete`) cannot touch the table — an audit entry is not
  an asset.
- ARCHIVE-THEN-DELETE, not soft-delete: `dry_run=false` exports EVERY
  candidate row to a dated JSONL archive
  (`{band dir}/audit-archive-<ts>.jsonl`, the archive lives next to the
  store it documents; `PDT_AUDIT_ARCHIVE_DIR` overrides) and fsyncs it
  BEFORE any delete; the delete is REFUSED unless archived == candidates
  (a partial archive is removed, never kept, never trusted); post-delete
  count must be 0; the prune itself rides ONE audit entry (action=delete,
  entity_type=audit_entries) carrying the archive path + counts.
- `dry_run=true`: the numbers only — candidates count + 10-row sample +
  the planned archive home + the policy verdict. Zero writes, zero audits.
- Policy wiring: the audit-entries class is a DEDICATED
  `PDT_PRUNE_POLICY_PATH` section —
  `{"audit_entries": {"window_days": 90, "disposition": "archive_then_delete"}}`.
  Absent section, disposition `archive`/`soft_delete`, or window below
  policy = 403 (fail-closed). `Disposition` gained `ArchiveThenDelete`;
  the asset-prune evaluator refuses it explicitly (the asset prune stays
  soft-delete-only).
- Gates: same fail-closed set as the asset prune — admin (token role
  claim or registry global_role), `PDT_PRUNE_ENABLED` default-OFF wire
  gate, policy-cleared window. Dry-run always answers. Execution stays
  disabled until the CPO/owner sight the dry-run numbers (ruling
  8d591e85).
- Repository: `AuditRepository` grew `count_before` / `list_before` /
  `delete_before` (sqlite + mongo). The archive walk paginates on the
  unique id PK ASC — exact, no skips/duplicates.
- Tests: 6 policy tests + the end-to-end IT (`tests/audit_prune_it.rs`):
  gate default-off, policy absent, below-window refused, dry-run
  zero-writes, archive-then-delete verify, no-silent-delete pin.

## [0.3.28] — 2026-11-02

### Added — the DESIGNED seed mechanism for instance-admins (CPO ruling on defect c0c606c6, option (b))

- `PDT_SEED_INSTANCE_ADMINS` (comma-separated token subs): bootstrap
  principals are seeded into EVERY opened store's instance-admins group
  at store open — the global store at boot (main.rs) and every
  workspace/child leaf at pool open (tenant.rs). An empty admin group at
  boot is born-invisible governance (the grey-icons class); prod was
  never seeded while the IT env was (the IT/prod parity gap that left
  the tocpi propagate-admins backfill — work order ed35e52a — blocked
  with all leaf writes 403 at the groups surface).
- Idempotent: an already-member sub is SKIPPED (no duplicate membership
  row, no duplicate audit entry on re-boot). Audited: each landing
  writes ONE audit entry (action=AddMember, `seed: true`, actor
  `system`) via the same audited path as every other group mutation.
- Per-sub failures are WARN-loud and NON-FATAL — the store still opens
  (zero downtime); residue stays visible in the journal and via the
  tocpi admin-drift detector.
- Backend-agnostic: rides the GroupService/repository trait layer (sqlite
  and mongo today, postgres later).
- Converges with task 33b6d070 (the Phase 2b migration): one designed
  boot-time seeding mechanism family serves both the bootstrap-principal
  seed and the groups-table migration (coordination per the ruling).

### Fixed — lying policy comments (same ruling pass)

- `policies/rbac.cedar` header comments referenced the retired IdP
  hostname (`idm.tanbal.ir`) and a `pdt_admins` group that no longer
  exists — comments that lie are fail-silent documentation. Corrected to
  the pdt-api claim-map transport (`role:pdt-api-admins@<idp-host>` →
  `admin`) with the host left to deploy config.

### Regression pins (3, standalone)

- `seed_lands_audits_and_heals_the_bypass` — the seeded subs are
  instance-admins, the audit entries carry the seed marker + actor, and
  the seeded member's admin bypass resolves at read time (the prod-gap
  acceptance shape).
- `seed_is_idempotent` — re-seed adds no duplicate membership rows and
  no duplicate audit entries.
- `seed_empty_and_whitespace_noop` — empty list / whitespace-only subs
  seed nothing.

## [0.3.27] — 2026-11-02

### Added — Cedar list-filter trace (issue 51645197; the fail-silent class on the LIST path)

- `filter_by_permission` / `filter_by_permission_batched` now LOG the
  per-asset drop (`Cedar filtered asset {id} for user {sub} on action
  {action}: denied`, debug level) — previously `Ok(false)` filtered with
  no log and only evaluation ERRORS logged, so a filtered list was
  indistinguishable from an empty store (the 40ccddef mehrdad/Eynak
  diagnosis took hours because the server saw nothing).
- Per-request summary (`Cedar list filter: kept X of Y assets for user
  {sub} on instance {id} (action {action})`, warn level) emitted by the
  resolved wrappers ONLY when drops occurred — zero-drop lists stay
  quiet. The GET path (`check_permission`) already logged denies; the
  list-path asymmetry is closed.
- Regression tests (`filter_logging_tests`): the drop leaves a trace
  naming asset + user (per-row + batched), and the summary warns only on
  drops.

## [0.3.26] — 2026-11-02

### Added — ADOPT-BY-ID: same-uuid materialization (CPO ruling 6d86ee70; the Path A adopt's first-class path)

- `POST /api/assets/{id}/adopt` — materialize an asset with a SPECIFIED
  uuid. The Path A adopt (lock f70646ee, specimen 78398674 "Profile:
  Ravand-nox") was blocked: a plain create mints a NEW uuid (the duplicate
  the lock forbids) and direct-sqlite restore is barred by the standing
  no-direct-sqlite law — this operation is the first-class path that
  replaces it.
- SHAPE (the ruling's conditions, machine-enforced):
  - **additive**: no change to create/birth semantics; plain create keeps
    minting new uuids
  - **duplicate-barred**: refuses loudly (409) if the uuid exists live OR
    soft-deleted (the PK is the hard bar — an adopt over a soft-deleted
    row would be a resurrection, a different operation)
  - **custody**: platform-admin only (role=admin); the handler checks
  - **audited ATOMICALLY**: the audit entry (action=adopt, provenance in
    changes) and the asset land in ONE sqlite transaction — a failed
    audit write DENIES the adopt (unaudited materialization = silent
    widening, fail-loud); the mongo backend compensates (delete + deny,
    loud error)
  - **provenance REQUIRED** (400 if absent): the call names the banked
    source; it lands in the audit entry
- GUARDS (release checklist v3, standalone verbatim — 4 new tests in
  `adopt_guards`): duplicate-refusal (one copy stays) · audit-write-denies
  (the audit table dropped → the adopt is denied AND the asset is absent —
  the transaction rolled back) · happy path (the adopt lands + the audit
  entry carries the provenance) · provenance-required.
- Timestamps: the adopt materializes with NOW timestamps (it is a NEW
  materialization event, not a byte-copy of the backup row); the audit
  entry records the provenance. The custody holder (Hafez) executes the
  locked Path A adopt.

## [0.3.25] — 2026-11-02

### Added — PDT-native per-instance groups + cedar merge (workstream 69b4bb4c, tasks a9f91cfb + 147a17fc; owner directive 2026-11-02 relayed by Farzan)

- **Phase 1a (a9f91cfb)**: per-INSTANCE groups — `groups` + `group_members`
  tables in every instance store (migration `002_groups.sql`, idempotent,
  applied at every boot) + a distinguished `instance-admins` group seeded in
  every store (stable id `00000000-0000-0000-0000-0000000000a1`; the name is
  reserved at create; deletion refused). Management via REST
  (`/api/groups` — create/list/get/delete + members add/remove/list + the
  read-time resolve surface `/api/groups/member/{member_id}`), instant and
  audited in `audit_entries` (`add_member` / `remove_member` actions). No
  GitOps, no Kanidm admin token. Backend-agnostic: the `GroupRepository`
  trait (sqlite + mongo implementations; postgres later = one new impl + a
  backend arm + a dialect migration file), and a backend-agnostic
  `ensure_instance_admins_group` bootstrap at every store open.
- **Phase 1b (147a17fc)**: the cedar evaluator MERGES —
  `effective_groups = pep-fetched Kanidm groups ∪ PDT-native groups`
  (resolved at read time by principal id from the new tables). Union
  semantics: a failure in either source degrades to the other, never to
  zero. Admin bypass: a principal in the instance-admins group sees all
  assets within that instance, AUDITED (`admin_bypass` entries; a failed
  audit write denies — an unaudited bypass is a silent widening). Band
  matching resolves MEMBERSHIP, not string forms — bands store group
  names; the SPN-vs-UUID band-form mismatch class dies.
- **365be03f interplay**: a degraded TOKEN (enrichment landed empty) no
  longer refuses filtered reads when PDT-native memberships resolve —
  Degraded answers 503 only when BOTH sources are empty (zero = zero,
  honestly).

### Why

The live casualty (defect 40ccddef): mehrdad.haddad saw "No assets found"
on the Eynak PDT view while the store + bands were healthy — the failure
was in the token-claim transport (pep enrichment / mint staleness / mint
gaps / the JWKS single-key rotation treadmill 8141eda7). The merge makes
that failure mode harmless the moment PDT-native groups carry real
memberships. The visibility model itself is owner-ratified and stays:
visibility=team + user in the group band → visible; admin group → see all.
We are fixing the transport, not the model.

### Regression pins (the CLASS — release checklist v3)

7 new tests (`native_groups_merge_tests`): read-time resolution without
token groups · union semantics (both sources, either-source bands) · admin
bypass sees-all + audited · names-not-IDs (UUID-form AND SPN-form member
ids match a name-form band) · no-widening (no membership still denied) ·
the distinguished group seeded + protected · instance-admins manage
groups.

## [0.3.7] - 2026-10-11

### Changed
- pep 0.5.7 → 0.5.8 (Bonyan's fail-closed enrichment; owner fix order payam
  a77cd19c): userinfo failures no longer swallow to `Ok(())` — they surface as
  `PepError::AuthDegraded { retryable }`. The auth middleware now branches:
  - **retryable** degradation (IdP 5xx/429/transport) → `503
    {"error":"auth_degraded","retryable":true}` — the issue-365be03f contract
    filtered reads key on; the same request may succeed on retry.
  - **non-retryable** degradation (4xx invalid_token — terminal for the token)
    and other enrichment failures → the standing b82a1925
    `401 token_expired retryable` contract with `WWW-Authenticate` challenge;
    a caller's reactive refresh cures it in one request.
- The post-enrichment classification layer (v0.3.6) stays as defense in depth
  for the "200-but-no-attributes" case, which pep 0.5.8 still returns `Ok`.

### Added
- IT gate now covers both degraded flavors on the real binary: dead-token 401
  with challenge + transient 503 contract, each on a fresh sub (userinfo-cache
  dodge), plus the fail-closed pre-handler asset-GET assertion.

## [0.3.6] - 2026-10-11

### Fixed
- **Visibility-filtered reads no longer lie by omission** (issue 365be03f, production
  gate): when token-claims enrichment lands empty (Kanidm access tokens carry no
  identity claims; pep treats userinfo HTTP errors as non-fatal Ok), the
  zero-attribute principal used to make `GET /api/search` and `GET /api/assets`
  answer 200-with-empty — indistinguishable from genuine absence (payam F1,
  2026-10-07). Both endpoints now answer `503` with
  `{"error":"auth_degraded","retryable":true}` when the request is auth-degraded.
  Zero-rows means zero-rows.

### Changed
- pep 0.5.0 → 0.5.7: JWKS rotation force-refresh with storm guard, token-provider
  honors real JWT exp (+ `TokenProvider::invalidate`), Cedar handles Kanidm's
  array-form role claim, 60s JWT validation leeway.

### Added
- Post-enrichment request state (`Enriched`/`Degraded`) on the auth middleware,
  journaled at WARN when degraded.
- Real-binary IT gate `auth_degraded_it`: in-process mock IdP whose userinfo flips
  to 400 mid-flight; asserts 503 (never 200-empty) on both filtered reads, honest
  deny on asset-GET, and recovery — fresh sub per phase to dodge pep's per-sub
  userinfo cache.

### Style
- Repo-wide rustfmt pass (rustfmt toolchain drift since 0.3.5; no behavior change).

## [0.3.5] - 2026-09-09

### Added
- Crate publish metadata, repository URL, and dual MIT/Apache-2.0 license files.

### Changed
- README rewritten for the current feature set: multi-instance tenancy, SQLite root
  backend, free-form tags, and a condensed API reference.
- Changelog restructured.

### Fixed
- Pep-sourced 401 responses (e.g. JWT validation failures) now carry the
  `WWW-Authenticate` challenge header, matching the other 401 paths.

### Security
- Removed a credential-shaped example value from the README.

## [0.3.4] - 2026-09-08

### Fixed
- Search reduced user input to quoted FTS5 phrases — raw queries could be interpreted as
  FTS5 syntax (e.g. a bare `token:` column filter), failing with a database error.
- Default build (`mongodb-backend`) compiles again: `sqlx` is load-bearing for instance
  routing and is no longer optional.

## [0.3.3] - 2026-09-07

### Fixed
- Token enrichment failure now answers `401` with a `WWW-Authenticate: Bearer
  error="invalid_token"` challenge and a retryable JSON body instead of a silent
  role-less principal falling through to authorization `403`s.

## [0.3.2] - 2026-08-14

### Added
- Nested workspace instances: one SQLite database per workspace/agent/company leaf,
  provisioned under a parent instance.

## [0.3.1] - 2026-08-14

### Added
- `has_agent` relation type.

### Removed
- Stray SQLite database files accidentally committed; `*.db` patterns added to `.gitignore`.

## [0.3.0] - 2026-08-08

### Added
- Multi-instance tenancy: `X-Instance-Id` header routing to per-instance SQLite
  databases under `PDT_INSTANCES_DIR`, with provision/list/delete/tree instance APIs.
- `has_instance` relation type.

### Changed
- Instance-type assets are protected from modification by non-admin principals (Cedar).

## [0.2.0] - 2025-12-25

### Added
- OIDC resource-server authentication via [pep](https://crates.io/crates/pep): JWT
  bearer validation with JWKS caching, claim extraction, and optional userinfo enrichment.
- User attribution (`created_by` / `updated_by`) on assets and collections, plus a
  request-audit trail.
- Cedar authorization policies (compile-time embedded, configurable via `CEDAR_*` vars).

### Breaking
- All write endpoints require a valid bearer token.

## [0.1.0] - 2025-12-24

### Added
- Initial release: asset/relation/collection CRUD with soft deletes, free-form tagging,
  full-text search, MongoDB persistence, audit log, OpenAPI spec, health endpoint.

[Unreleased]: https://github.com/podtan/pdt/compare/v0.3.5...HEAD
[0.3.5]: https://github.com/podtan/pdt/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/podtan/pdt/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/podtan/pdt/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/podtan/pdt/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/podtan/pdt/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/podtan/pdt/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/podtan/pdt/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/podtan/pdt/releases/tag/v0.1.0
