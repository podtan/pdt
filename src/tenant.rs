//! Multi-tenant SQLite routing with nested (workspace) instances
//!
//! Layout:
//!
//! ```text
//! {instances_dir}/
//!   {workspace-uuid}/
//!     pdt.db                        ← workspace-level DB (shared, future use)
//!     {child-uuid}/pdt.db           ← child instance (company via NGHR, agent via Fame)
//!     {child-uuid}/pdt.db
//! ```
//!
//! When `X-Instance-Id` header is present, requests are routed to that
//! instance's SQLite database. The header must be a bare UUID (v4 or any
//! RFC 4122 form) — never a path — and may refer to either a workspace
//! (top-level) or a child instance (nested one level). When the header is
//! absent, the global database is used.
//!
//! Instance pools are created lazily on first request and cached. Lazy
//! **pool creation** (opening an already-provisioned database) is allowed
//! for both workspaces and child instances; lazy **database creation** is
//! allowed for NEITHER — a workspace must already be provisioned on disk by
//! the control plane (CPO ruling 2026-10-29, issue 44b13a5f: the request
//! path never creates a database, it fails loud naming the instance id),
//! and a child instance must already exist on disk — otherwise the request
//! is rejected rather than silently materializing a DB for an arbitrary
//! path.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

use crate::models::WorkspaceDefaultBand;
use tracing::{info, warn};

/// THE WAL RETENTION BOUND (pdt v0.3.93 — nghr 59dff093's capacity half,
/// datum (3); the PM's ruling (vi) ADD604: its own patch-class tag).
///
/// SQLite keeps a WAL at its HIGH-WATER forever unless something truncates
/// it: `journal_size_limit` is unset (-1) by default, so one large
/// transaction's page image stays allocated after every checkpoint. The
/// measured cost on this estate (2026-12-28): the root workspace's WAL at
/// 387,926,872 B and the org leaf's at 153,255,792 B — both retained until
/// a MANUAL `PRAGMA wal_checkpoint(TRUNCATE)`, an operator's hands per
/// store, forever. The cost of the retention is an OPEN-COST: the wal-index
/// scan at each store's first open after a restart (the cold-set family —
/// nghr 8ea72a5c), not a per-request cost.
///
/// THE BOUND: 64 MiB. The pragma truncates a WAL to this size at each
/// checkpoint when it is larger, so it bounds the RETAINED size and never
/// the in-flight growth — a transaction still writes every page it needs
/// and the truncation happens after. 64 MiB is ≈13× the largest
/// post-truncate WAL on this estate (the root's 4,758,632 B at 15:42Z) and
/// ≈1/15 of the 978.7 MB pathological high-water: the cold-open scan stays
/// bounded without ever refusing a legitimate write.
///
/// REOPEN BAR (rahnama's s298): the pragma ABSENT at connect (read back -1
/// on a pooled connection), or a WAL high-water surviving a checkpoint.
pub const WAL_JOURNAL_SIZE_LIMIT_BYTES: u32 = 64 * 1024 * 1024;

/// THE ONE CONNECT-SHAPE DEFINITION (pdt v0.3.93): both connect sites — the
/// global store (`main.rs`) and the per-instance lazy open (`below`) —
/// build their options here, so a sizing decision can never land on one
/// site and silently miss the other (the `busy_timeout` was pinned at both
/// by hand; the WAL bound is pinned at both by construction).
pub fn sqlite_connect_options(
    db_path: impl AsRef<std::path::Path>,
    create_if_missing: bool,
) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(create_if_missing)
        .foreign_keys(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        // Explicit sizing of the write-lock wait (paydar's db-locked datum
        // 2026-11-30): sqlx's default is 5s — pinned here so the next
        // sizing look starts from evidence, not an implicit default. The
        // 2–3 ms fast-fail events are the NON-waitable snapshot-upgrade
        // class (fixed at the tx layer: BEGIN IMMEDIATE); only genuine >5s
        // lock-holders expire this. Reopen bar: post-rider events with ≥5s
        // signatures at ≥2/day → revisit sizing with the verbatim statement
        // captures.
        .busy_timeout(std::time::Duration::from_secs(5))
        // THE WAL RETENTION BOUND — see `WAL_JOURNAL_SIZE_LIMIT_BYTES`.
        // Applied at connect on EVERY pooled connection: a pragma set on one
        // connection is not a store property, and the bound is a property of
        // every connection that can checkpoint.
        .pragma(
            "journal_size_limit",
            WAL_JOURNAL_SIZE_LIMIT_BYTES.to_string(),
        )
}

/// THE MIGRATION SET — ONE definition, BOTH connect sites (pdt v0.3.94,
/// nghr 8ea72a5c — design 07d0724d piece (1)): the global store at boot
/// (`main.rs`) and the per-instance lazy open (`open_instance_services`)
/// both call [`apply_migrations`], so a migration can never land on one
/// site and miss the other, and the read-gate can never be half-applied
/// (the v0.3.93 connect-shape lesson in its schema form).
///
/// Each entry pairs a script with the PROBE for the LAST artifact that
/// script creates (its last CREATE / its one INSERT): when every probe
/// answers yes the store is schema-CURRENT and the replay is SKIPPED —
/// the open takes no write lock. THE CLASS THIS CLOSES: pre-cure the
/// replay ran on EVERY open of EVERY store, and 002_groups ends in an
/// `INSERT OR IGNORE` — a WRITE even on a schema-current store — so two
/// processes cold-opening one file (pdt + pdt-baktan on the one-core box)
/// collided at the busy_timeout and the loser answered 500 (the cold-start
/// class, ×3 at the 0.3.89 boot; ×2 more through the chain-walk rider at
/// 0.3.90). The probe for a store whose table is absent ERRORS ("no such
/// table") — an errored probe reads as BEHIND, never as a failure: the
/// replay is the authority, the probe only gates it. A store that is
/// behind replays the WHOLE set (idempotent — exactly the pre-cut
/// behaviour). 005 stays the self-gating code call
/// (`ensure_last_activity_at_column`: PRAGMA table_info, ALTER only when
/// absent) — a read on every current store, so it needs no probe.
pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    (
        "001_initial",
        include_str!("../migrations/sqlite/001_initial.sql"),
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='assets_au')",
    ),
    (
        "002_groups",
        include_str!("../migrations/sqlite/002_groups.sql"),
        "SELECT EXISTS(SELECT 1 FROM groups WHERE id='00000000-0000-0000-0000-0000000000a1')",
    ),
    (
        "003_assets_listing_sort_index",
        include_str!("../migrations/sqlite/003_assets_listing_sort_index.sql"),
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_assets_deleted_created_id')",
    ),
    (
        "004_asset_owner_groups_side_table",
        include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql"),
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='asset_owner_groups_ad')",
    ),
    (
        "006_tags_category_value_asset_id",
        include_str!("../migrations/sqlite/006_tags_category_value_asset_id.sql"),
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_tags_category_value_asset_id')",
    ),
];

/// THE READ-GATE: probe every migration's last artifact; replay the set
/// ONLY when a probe says the store is behind. Returns the names that were
/// behind (empty = the store was current and nothing was written).
pub async fn apply_migrations(pool: &sqlx::SqlitePool) -> Result<Vec<&'static str>> {
    let mut behind: Vec<&'static str> = Vec::new();
    for (name, _sql, probe) in MIGRATIONS {
        let applied = matches!(
            sqlx::query_as::<_, (i64,)>(probe).fetch_one(pool).await,
            Ok((1,))
        );
        if !applied {
            behind.push(name);
        }
    }
    if behind.is_empty() {
        return Ok(behind);
    }
    for (name, sql, _probe) in MIGRATIONS {
        run_script_atomic(pool, name, sql).await?;
    }
    Ok(behind)
}

/// THE SCRIPT IS ATOMIC (pdt v0.3.98 — kavosh's 004-probe observation, nghr
/// s561): one migration script runs inside ONE transaction. Before this,
/// every statement autocommitted, so an interruption between a script's DDL
/// and its last act (004's BACKFILL — a write that follows its triggers)
/// left the store half-applied while the probe for the last DDL artifact
/// read "current": the backfill would never run for that store (latent —
/// estate drift 0 across 51 stores at the observation). With the script
/// atomic, an interruption leaves NOTHING of it and the probe is a true
/// witness by construction: the store that reached the last artifact has
/// all. A schema-current store still takes no write at all (the read-gate
/// is unchanged) — only a store that is BEHIND opens the transaction.
/// SPLIT A SCRIPT INTO ITS STATEMENTS (pdt v0.3.98): the word-aware form
/// the migration scripts need — `--` comments are dropped (they carry `;`),
/// single-quoted strings are honored (`''` is an escaped quote), and a
/// `BEGIN`/`CASE` block keeps its inner `;` until its `END` (a trigger body
/// is ONE statement). A `;` at depth 0 outside a string is the boundary.
/// Every committed script round-trips through this (the pin below), and the
/// read-gate pin proves the split set replays every artifact.
pub fn split_sql_statements(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = sql.chars().peekable();
    let mut depth: u32 = 0;
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            cur.push(c);
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    cur.push(chars.next().unwrap());
                } else {
                    in_string = false;
                }
            }
            continue;
        }
        match c {
            '\'' => {
                in_string = true;
                cur.push(c);
            }
            '-' if chars.peek() == Some(&'-') => {
                // a line comment: drop it whole (it never reaches SQLite)
                chars.next();
                for d in chars.by_ref() {
                    if d == '\n' {
                        cur.push('\n');
                        break;
                    }
                }
            }
            ';' if depth == 0 => {
                let stmt = cur.trim().to_string();
                if !stmt.is_empty() {
                    out.push(stmt);
                }
                cur.clear();
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut word = String::new();
                word.push(c);
                while let Some(&d) = chars.peek() {
                    if d.is_ascii_alphanumeric() || d == '_' {
                        word.push(d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                match word.to_ascii_uppercase().as_str() {
                    "BEGIN" | "CASE" => depth = depth.saturating_add(1),
                    "END" => depth = depth.saturating_sub(1),
                    _ => {}
                }
                cur.push_str(&word);
            }
            c => cur.push(c),
        }
    }
    let stmt = cur.trim().to_string();
    if !stmt.is_empty() {
        out.push(stmt);
    }
    out
}

/// THE SCRIPT IS ATOMIC (pdt v0.3.98 — kavosh's 004-probe observation, nghr
/// s561): one migration script runs inside ONE transaction, statement by
/// statement through `query()` (the Send-provable executor form — sqlx's
/// `raw_sql` over a connection cannot be proven Send under the extractor's
/// higher-ranked future; the pool executor can, a transaction cannot).
/// Before this, every statement autocommitted, so an interruption between
/// a script's DDL and its last act (004's BACKFILL — a write that follows
/// its triggers) left the store half-applied while the probe for the last
/// DDL artifact read "current": the backfill would never run for that
/// store (latent — estate drift 0 across 51 stores at the observation).
/// With the script atomic, an interruption leaves NOTHING of it and the
/// probe is a true witness by construction: the store that reached the
/// last artifact has all. A schema-current store still takes no write at
/// all — only a store that is BEHIND opens the transaction.
pub async fn run_script_atomic(pool: &sqlx::SqlitePool, name: &str, sql: &str) -> Result<()> {
    let statements = split_sql_statements(sql);
    // BEGIN IMMEDIATE — the codebase's write-tx law (the three repository
    // sites): a migration script is write-first, and a DEFERRED begin whose
    // first statement is a write fails with the IMMEDIATE, non-waitable
    // snapshot-upgrade BUSY (paydar's 3-event class — the cold-set ITs
    // caught this form answering 503 in 4 ms instead of waiting the
    // busy_timeout). The IMMEDIATE begin takes the write lock AT the BEGIN,
    // so a held lock is waited out and the busy classifies honestly.
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .with_context(|| format!("Failed to open the transaction for SQLite migration {name}"))?;
    for statement in &statements {
        sqlx::query(statement)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("Failed to run SQLite migration {name}"))?;
    }
    tx.commit()
        .await
        .with_context(|| format!("Failed to commit SQLite migration {name}"))?;
    Ok(())
}

/// THE FTS REBUILD OFF THE REQUEST PATH (design 07d0724d piece (2)): the
/// index is trigger-maintained in the same transaction as every content
/// write — the rebuild is belt-and-braces for a store that got out of
/// sync. Pre-cure it ran INLINE on every lazy open, so the first request
/// to a cold store waited for the whole rebuild and the twin process's
/// rebuild held the write lock against the first request's writers. Now
/// it is spawned and never awaited by the request; a failure stays the
/// non-fatal WARN it always was.
pub fn spawn_fts_rebuild(pool: sqlx::SqlitePool, instance_id: &str) {
    let instance_id = instance_id.to_string();
    tokio::spawn(async move {
        if let Err(e) = sqlx::raw_sql("INSERT INTO assets_fts(assets_fts) VALUES('rebuild');")
            .execute(&pool)
            .await
        {
            warn!(
                "Instance {} FTS rebuild skipped (non-fatal, off the request path): {}",
                instance_id, e
            );
        }
    });
}

/// THE BUSY TEST on a SQLite result code's PRIMARY byte — ONE definition for
/// every tier (pdt v0.3.105, RULING ADD619 arm (A)): sqlx carries the
/// EXTENDED code, so the low byte is the test — BUSY (5) · BUSY_SNAPSHOT
/// (517) · BUSY_RECOVERY (261) · BUSY_TIMEOUT (773) share the primary code
/// and the same retryable meaning: a writer held the store past the
/// busy_timeout. The constraint class (19 · 1555 · 2067) is NOT widened —
/// `retryable:false` by construction.
pub const fn is_busy_code(code: i32) -> bool {
    code & 0xff == 5
}

/// The busy test on a sqlx error — the TYPED tier (the `ApiError::Sqlx`
/// arm reads it; the anyhow form below walks the same predicate).
pub fn is_sqlx_busy(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db) => db
            .code()
            .as_deref()
            .and_then(|c| c.parse::<i32>().ok())
            .is_some_and(is_busy_code),
        _ => false,
    }
}

/// The busy test on a `GenericDatabase` message — the STRING tier: the
/// repository's `map_err(|e| ApiError::GenericDatabase(e.to_string()))`
/// sites carry a sqlx error's Display (`error returned from database:
/// (code: 5) database is locked`), so the SAME code test reads the one
/// `(code: N)` group. A message with no such group is never busy (an
/// honest false, never a guess).
pub fn generic_database_is_busy(msg: &str) -> bool {
    msg.rmatch_indices("(code: ")
        .next()
        .and_then(|(at, _)| msg[at + "(code: ".len()..].split(')').next())
        .and_then(|digits| digits.trim().parse::<i32>().ok())
        .is_some_and(is_busy_code)
}

/// THE BUSY CLASS in an anyhow chain (pdt v0.3.94 — design 07d0724d piece
/// (3)): a sqlx database error whose SQLite PRIMARY result code is
/// SQLITE_BUSY (5) — the predicate above, applied to every cause. The
/// tenant-resolution arm splits on this — busy → 503 retryable (the
/// cold-start class's own-store face); every other resolution error stays
/// 500. The chain is walked because the sqlx error sits under the
/// context layers (`Failed to run SQLite migration 002_groups: … (code: 5)
/// database is locked`).
pub fn is_sqlite_busy(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<sqlx::Error>()
            .is_some_and(is_sqlx_busy)
    })
}

use crate::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use crate::service::group_service::GroupService;
use crate::service::Services;

/// Default max connections per instance pool.
const INSTANCE_POOL_MAX_CONN: u32 = 3;

/// Tenant resolution failure — typed so the request path can map each
/// variant to the right wire class (issue 44b13a5f): an unknown-but-valid
/// instance id is a 404-class request error naming the id (never a 500 and
/// never a silent database creation); a malformed id is a 400; only
/// infrastructure failures are 500-class.
#[derive(Debug, thiserror::Error)]
pub enum TenantError {
    /// Unknown-but-valid-UUID instance id on the request path: no database
    /// exists on disk for it. The request path NEVER creates one — creation
    /// flows only through the explicit provisioning path
    /// ([`TenantPoolManager::provision_instance`]) (CPO ruling 2026-10-29,
    /// issue 44b13a5f).
    #[error("Instance {0} is not provisioned (no database found on disk)")]
    NotProvisioned(String),

    /// Malformed instance id (not a bare UUID) — path-safety rejection.
    #[error("invalid instance id (not a UUID): {0}")]
    InvalidId(String),

    /// The NIL UUID (all zeros) — the uninitialized sentinel, never a
    /// workspace identity. It PARSES as a UUID, so the shape check alone
    /// cannot refuse it; the provisioning boundary must, or an empty
    /// workspace is born and then swept at every boot (nghr 6c1cd715, leg A).
    #[error("invalid instance id (the NIL UUID is not a workspace identity): {0}")]
    NilInstanceId(String),

    /// ONE UUID, ONE STORE — ACROSS THE WHOLE TREE (nghr ccbced13, pdt
    /// v0.3.99; the CPO's ADD613): a provisioning request would place a
    /// store for an id that already lives at ANOTHER path — a parent-less
    /// provision of a nested id, or a `?parent=` of a top-level one. The
    /// boundary refuses, 409 naming the existing position, instead of
    /// birthing a second store the parent-relative existence check could
    /// not see. v0.3.96 cured the spelling dimension; this is the parent
    /// dimension (L131: the invariant is dimensional).
    #[error(
        "instance {instance_id} is already provisioned at {existing} — one UUID, one store: a second position is refused (ccbced13)"
    )]
    StoreExistsElsewhere {
        instance_id: String,
        existing: String,
    },

    /// AN ID THAT RESOLVES AT TWO PATHS IS A TWIN, and NO plane may pick
    /// between the stores: a silent pick serves the wrong store — the
    /// pre-v0.3.99 resolution returned the top-level store first, so after
    /// a process start a stray twin hijacked the id and the request was
    /// served from an empty store in silence (kavosh 2dadecf5). The request
    /// fails LOUD naming every position; the destructive verb refuses the
    /// same way — it never picks by directory preference. The disposition
    /// of a twinned id is the operator's, by hand.
    #[error(
        "instance {instance_id} resolves to {} stores — the request path never picks between stores: {paths:?} (ccbced13)",
        .paths.len()
    )]
    AmbiguousStore {
        instance_id: String,
        paths: Vec<String>,
    },
}

/// Record one on-disk position for an instance id: the first sighting
/// enters the set, every further one marks the id TWINS (ccbced13 — the
/// flat list's oracle; the tree endpoint is where the positions show).
fn note_position(name: &str, seen: &mut HashSet<String>, twinned: &mut HashSet<String>) {
    if !seen.insert(name.to_string()) {
        twinned.insert(name.to_string());
    }
}

/// Validate that an instance ID is a bare UUID (RFC 4122) — the REQUEST
/// path's shape check (`X-Instance-Id` and every route that addresses a
/// store). Path-safety rejection only: a non-UUID is a typed
/// [`TenantError::InvalidId`] → 400 (issue 44b13a5f); an unknown-but-valid
/// id is the caller's 404, never a creation. The CANONICALIZATION and the
/// NIL refusal live at the provisioning boundary
/// ([`canonical_instance_id`]) — a request never creates a store, so it
/// never needs to resolve an identity, only to address one safely.
fn validate_uuid(id: &str) -> Result<()> {
    uuid::Uuid::parse_str(id)
        .map(|_| ())
        .map_err(|_| anyhow::Error::new(TenantError::InvalidId(id.to_string())))
}

/// Canonicalize an instance ID to its ONE identity (RFC 4122, hyphenated,
/// lowercase) — and refuse the NIL sentinel.
///
/// Instance IDs are used to build filesystem paths, so they must never
/// contain separators, traversal sequences, or any other path component.
/// The failure is carried as a typed [`TenantError::InvalidId`] so the
/// request path can map it to 400 instead of 500 (issue 44b13a5f).
///
/// THE TWO THINGS THE SHAPE CHECK ALONE CANNOT DO (nghr 6c1cd715):
/// `Uuid::parse_str` is LENIENT — it also accepts the braced (`{…}`), the
/// simple (32-hex) and the URN spellings, and it accepts the NIL UUID. The
/// RAW string was becoming the registry key AND the directory name, so:
///  * a second spelling of one UUID birthed a SECOND workspace for it,
///    born invisible to every canonical-keyed consumer (leg B);
///  * the NIL UUID birthed an empty workspace that the reconciler then
///    sweeps at every boot (leg A).
/// (A) THE NIL IS REFUSED, AND NAMED — it parses as a UUID, so only an
/// explicit refusal catches it. (B) THE SPELLING IS A TRANSPORT DETAIL, THE
/// CANONICAL FORM IS THE IDENTITY — every spelling of a UUID resolves to
/// the SAME canonical id here, BEFORE any registry or path use, so one UUID
/// can only ever be one workspace (the PM's preference, rahnama's triage
/// 9b8420a9: "a 400 on a valid UUID in braces surprises a caller for no
/// gain"; pdt's own asset lane canonicalizes case at its id boundary since
/// v0.3.72 — this is the same law at the provisioning boundary).
fn canonical_instance_id(id: &str) -> Result<String> {
    let parsed = uuid::Uuid::parse_str(id)
        .map_err(|_| anyhow::Error::new(TenantError::InvalidId(id.to_string())))?;
    if parsed.is_nil() {
        return Err(anyhow::Error::new(TenantError::NilInstanceId(
            id.to_string(),
        )));
    }
    Ok(parsed.to_string())
}

/// What a provisioning call ACTUALLY did — the wire's body must say the
/// truth of it (nghr 6c1cd715, leg C: a no-op re-provision answered
/// "created and migrated" while the log said "already provisioned").
///
/// Idempotent-200 is the design; a body that describes work that did not
/// happen is not. The handler maps this to its message — nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionOutcome {
    /// The store was created and its schema applied.
    Created,
    /// A store already existed at that path — NOTHING was written.
    AlreadyProvisioned,
}

/// A provisioning call's result: the CANONICAL identity it acted on, and
/// what it did. The response carries the canonical id whatever spelling the
/// caller used — the caller learns the one key every consumer keys on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provisioned {
    /// The canonical instance id (hyphenated, lowercase).
    pub instance_id: String,
    /// What happened.
    pub outcome: ProvisionOutcome,
}

/// Extracts the `X-Instance-Id` header from the request.
///
/// When present, handlers use this to route data operations to the correct
/// per-instance SQLite database. When absent, the global database is used.
#[derive(Debug, Clone, Default)]
pub struct TenantContext {
    pub instance_id: Option<String>,
}

impl TenantContext {
    /// Returns the instance ID if set.
    pub fn instance_id(&self) -> Option<&str> {
        self.instance_id.as_deref()
    }

    /// Whether this request is for a specific instance.
    pub fn is_tenant(&self) -> bool {
        self.instance_id.is_some()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for TenantContext {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let instance_id = parts
            .headers
            .get("X-Instance-Id")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());

        Ok(TenantContext { instance_id })
    }
}

/// Manages per-instance SQLite connection pools for nested (workspace) instances.
///
/// Holds a reference to the global `Services` and lazily creates + caches
/// `Services` for each tenant instance.
///
/// Thread-safe via `std::sync::RwLock` — critical sections are trivially fast
/// (HashMap lookup), so blocking is negligible.
#[derive(Clone)]
pub struct TenantPoolManager {
    /// Global services (used when no X-Instance-Id header).
    global_services: Services,
    /// Cached per-instance services, keyed by instance UUID.
    instances: Arc<RwLock<HashMap<String, Services>>>,
    /// Base directory for instance databases (e.g. `/data/instances`).
    instances_dir: PathBuf,
    /// Bootstrap principals (token subs) seeded into every opened
    /// store's instance-admins group (CPO ruling on defect c0c606c6,
    /// option (b) — the DESIGNED seed mechanism). Empty = no seed.
    seed_instance_admins: Vec<String>,
    /// In-flight instance opens, keyed by instance UUID — the singleflight
    /// guard (the 002_groups restart 500-window, paydar's 2026-11-07
    /// sighting, 2nd instance of the class): concurrent first-touches of
    /// one store each ran the migration replay + FTS rebuild, and the
    /// loser's 002_groups write hit the winner's write lock and died at
    /// the ~5s busy_timeout (3×500 @ ~5.05s per restart window,
    /// self-healing when the rebuilds finished). With the guard,
    /// concurrent first-touches await the SAME open and re-check the cache
    /// when it lands — the 500-window becomes a wait, never an error.
    /// Entries are left in place (bounded by the store count, ~tens) — no
    /// cleanup race.
    inflight: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// THE ROUTE STATEMENT BUDGET (ADD596): the config key's value,
    /// threaded to EVERY instance pool this manager opens — one budget
    /// for the whole route, never a per-store number. `None` = unbounded
    /// (the pre-cut behaviour; every construction site that does not opt
    /// in, tests included).
    statement_budget: Option<std::time::Duration>,
    /// R4 (ADD610), pdt v0.3.97: THE KIND-SCOPED DIRECTORY WRITERS — the
    /// config key's map (`PDT_DIRECTORY_WRITERS`), threaded to the handler
    /// layer the way the budget is (one map for the whole route). Empty = no
    /// declared writer and the upsert gate refuses EVERY writer (fail-closed;
    /// every construction site that does not opt in, tests included).
    directory_writers: HashMap<String, Vec<String>>,
    /// RULING BN (ADD615), pdt v0.3.100: THE DECLARED INSTANCE PROVISIONERS
    /// — the config key's FLAT list (`PDT_INSTANCE_PROVISIONERS`), threaded
    /// to the provision handler the way the writers are. Empty = no declared
    /// provisioner and the gate refuses EVERY caller (fail-closed; every
    /// construction site that does not opt in, tests included).
    instance_provisioners: Vec<String>,
    /// RULING BN (B) → (α) (nghr 2c2a2c28, ADD616/ADD617), pdt v0.3.102:
    /// THE DECLARED INSTANCE DELETERS — the config key's FLAT list
    /// (`PDT_INSTANCE_DELETERS`), threaded to the delete handler the way
    /// the provisioners are. Its OWN list, never the provisioner's (a
    /// declared provisioner is not thereby a deleter). Empty = no declared
    /// deleter and the gate refuses EVERY caller (fail-closed).
    instance_deleters: Vec<String>,
}

impl TenantPoolManager {
    /// Create a new manager with the given global services and instances directory.
    pub fn new(
        global_services: Services,
        instances_dir: PathBuf,
        seed_instance_admins: Vec<String>,
    ) -> Self {
        Self {
            global_services,
            instances: Arc::new(RwLock::new(HashMap::new())),
            instances_dir,
            seed_instance_admins,
            inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            statement_budget: None,
            directory_writers: HashMap::new(),
            instance_provisioners: Vec::new(),
            instance_deleters: Vec::new(),
        }
    }

    /// THE DIRECTORY-WRITER DECLARATION (R4, ADD610): the config key's map
    /// the upsert gate reads — set once at boot from the Config; absent =
    /// the gate refuses every writer.
    pub fn with_directory_writers(mut self, writers: HashMap<String, Vec<String>>) -> Self {
        self.directory_writers = writers;
        self
    }

    /// R4 (ADD610): the declared directory writers by kind (the gate's input).
    pub fn directory_writers(&self) -> &HashMap<String, Vec<String>> {
        &self.directory_writers
    }

    /// THE PROVISIONER DECLARATION (RULING BN, ADD615): the config key's
    /// list the provision gate reads — set once at boot from the Config;
    /// absent = the gate refuses every caller.
    pub fn with_instance_provisioners(mut self, provisioners: Vec<String>) -> Self {
        self.instance_provisioners = provisioners;
        self
    }

    /// RULING BN (ADD615): the declared instance provisioners (the gate's input).
    pub fn instance_provisioners(&self) -> &[String] {
        &self.instance_provisioners
    }

    /// THE DELETER DECLARATION (RULING BN (B) → (α), ADD616/ADD617): the
    /// config key's list the delete gate reads — set once at boot from the
    /// Config; absent = the gate refuses every caller.
    pub fn with_instance_deleters(mut self, deleters: Vec<String>) -> Self {
        self.instance_deleters = deleters;
        self
    }

    /// RULING BN (B) → (α): the declared instance deleters (the delete gate's input).
    pub fn instance_deleters(&self) -> &[String] {
        &self.instance_deleters
    }

    /// THE BUDGETED MANAGER (ADD596): the route statement budget every
    /// instance pool this manager opens carries — the config key's value,
    /// one number for the whole route (the global store gets the same
    /// value at its own construction site). `None` = unbounded (the
    /// pre-cut behaviour — every existing construction site unchanged).
    pub fn with_statement_budget(mut self, budget: Option<std::time::Duration>) -> Self {
        self.statement_budget = budget;
        self
    }

    /// Get services for a given tenant. Falls back to global when instance_id is None.
    ///
    /// - Provisioned instances (workspace top-level or nested child): the
    ///   database is opened (pool created lazily) and cached.
    /// - Unknown-but-valid-UUID instances: **error** — the request path
    ///   never creates a database (CPO ruling 2026-10-29, issue 44b13a5f);
    ///   creation flows only through [`TenantPoolManager::provision_instance`].
    /// - Malformed (non-UUID) ids: error (path-safety).
    pub async fn get_services(&self, instance_id: Option<&str>) -> Result<Services> {
        let Some(instance_id) = instance_id else {
            return Ok(self.global_services.clone());
        };

        // Fast path: check cache
        {
            let cache = self.instances.read().unwrap();
            if let Some(services) = cache.get(instance_id) {
                return Ok(services.clone());
            }
        }

        validate_uuid(instance_id)?;

        // Singleflight: one open per instance at a time (the 002_groups
        // restart 500-window — concurrent first-touches raced the migration
        // replay + FTS rebuild; the loser's write died at the ~5s
        // busy_timeout). Late arrivals await the same lock and re-check the
        // cache when the winner lands.
        let open_lock = {
            let mut inflight = self.inflight.lock().unwrap();
            inflight
                .entry(instance_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let _open_guard = open_lock.lock().await;

        // Double-check: the winner may have cached services while we waited.
        {
            let cache = self.instances.read().unwrap();
            if let Some(services) = cache.get(instance_id) {
                return Ok(services.clone());
            }
        }

        // Locate the database for this instance (workspace or child).
        let db_path = self.locate_db(instance_id).await?;

        // Slow path: create new pool + services
        info!("Creating SQLite pool for instance: {}", instance_id);
        // create_if_missing = false: locate_db guarantees the database file
        // exists — the request path never creates one (issue 44b13a5f). If
        // the file vanished between the existence check and this connect,
        // we fail loud instead of silently recreating it.
        let services = self
            .open_instance_services(instance_id, &db_path, false)
            .await?;

        // Cache it
        {
            let mut cache = self.instances.write().unwrap();
            cache.insert(instance_id.to_string(), services.clone());
        }

        Ok(services)
    }

    /// Resolve the `pdt.db` path for an instance ID.
    ///
    /// Checks top-level (`{instances_dir}/{id}/pdt.db`) then nested
    /// (`{instances_dir}/{parent}/{id}/pdt.db`, any parent). A path that
    /// doesn't exist anywhere is an error naming the instance id — the
    /// request path never creates a database (CPO ruling 2026-10-29, issue
    /// 44b13a5f); creation flows only through
    /// [`TenantPoolManager::provision_instance`]. One rule for top-level
    /// and child, no special case.
    /// Every DIRECTORY named `instance_id` under the instances root — the
    /// top-level `{instances_dir}/{id}/` first, then every nested
    /// `{instances_dir}/{parent}/{id}/`, in directory order. The order is
    /// for the MESSAGE, never a preference: a caller that finds more than
    /// one has a twinned id and must refuse, not pick (ccbced13).
    fn locate_dirs(&self, instance_id: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let top = self.instances_dir.join(instance_id);
        if top.is_dir() {
            out.push(top);
        }
        if let Ok(entries) = std::fs::read_dir(&self.instances_dir) {
            for entry in entries.flatten() {
                if !entry.path().is_dir() {
                    continue;
                }
                let candidate = entry.path().join(instance_id);
                if candidate.is_dir() {
                    out.push(candidate);
                }
            }
        }
        out
    }

    /// Every STORE (`pdt.db`) for `instance_id` across the WHOLE tree —
    /// the existence oracle the provisioning boundary and the request path
    /// share (ONE definition, two arms). The parent-relative
    /// `db_path.exists()` it replaces saw only the position it was about
    /// to write — the hole a parent-less provision of a nested id walked
    /// through (ccbced13).
    fn locate_stores(&self, instance_id: &str) -> Vec<PathBuf> {
        self.locate_dirs(instance_id)
            .into_iter()
            .map(|dir| dir.join("pdt.db"))
            .filter(|db| db.exists())
            .collect()
    }

    /// Resolve the ONE store for an instance id — or refuse loud.
    ///
    /// Checks the top-level position and every nested position
    /// (`{instances_dir}/{parent}/{id}/pdt.db`, any parent) — and never
    /// picks between them: an id at ONE position resolves to it; an id at
    /// NO position is the typed 404 (issue 44b13a5f); an id at TWO OR MORE
    /// is `AmbiguousStore` — the request fails LOUD naming every position
    /// (ccbced13, pdt v0.3.99). The request path never creates a database
    /// (CPO ruling 2026-10-29); creation flows only through
    /// [`TenantPoolManager::provision_instance`]. One rule for top-level
    /// and child, no special case.
    async fn locate_db(&self, instance_id: &str) -> Result<PathBuf> {
        let stores = self.locate_stores(instance_id);
        match stores.as_slice() {
            [one] => Ok(one.clone()),
            [] => Err(anyhow::Error::new(TenantError::NotProvisioned(
                instance_id.to_string(),
            ))),
            many => {
                // A DESIGNED refusal (the tree is inconsistent — this WARN names
                // it for the census) at WARN, not ERROR: the trace layer's own
                // line already carries the 500, and the per-request ERROR pair
                // polluted the operator's `-p err` census (rahnama s309's queue,
                // ridden at v0.3.105 — the WARN-vs-ERROR call).
                warn!(
                    "Instance {} resolves to {} stores — refusing to pick (ccbced13): {:?}",
                    instance_id,
                    many.len(),
                    many
                );
                Err(anyhow::Error::new(TenantError::AmbiguousStore {
                    instance_id: instance_id.to_string(),
                    paths: many.iter().map(|p| p.display().to_string()).collect(),
                }))
            }
        }
    }

    /// Resolve the audit-archive home for an instance (issue 2c71e4e6 — the
    /// audit-prune verb): the band directory that hosts the instance's
    /// pdt.db, so the archive lives next to the store it documents. The
    /// global store (instance_id None) archives under
    /// `{instances_dir}/global`. Callers may override the home entirely via
    /// the PDT_AUDIT_ARCHIVE_DIR env (the handler checks it first).
    pub async fn audit_archive_dir(&self, instance_id: Option<&str>) -> Result<PathBuf> {
        match instance_id {
            Some(id) => {
                let db_path = self.locate_db(id).await?;
                Ok(db_path
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| self.instances_dir.clone()))
            }
            None => Ok(self.instances_dir.join("global")),
        }
    }

    /// Create a new SQLite pool for an instance and build Services from it.
    ///
    /// `create_if_missing` is caller-declared: the request path passes
    /// `false` (the database must already exist on disk — issue 44b13a5f);
    /// only the explicit provisioning path passes `true`.
    async fn open_instance_services(
        &self,
        instance_id: &str,
        db_path: &PathBuf,
        create_if_missing: bool,
    ) -> Result<Services> {
        // Ensure directory exists
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create instance directory: {:?}", parent))?;
        }

        info!("Instance SQLite path: {:?}", db_path);

        // Create connection pool
        let pool = SqlitePoolOptions::new()
            .max_connections(INSTANCE_POOL_MAX_CONN)
            // Pool hygiene (issue b32a486b): a pooled connection stuck in
            // a stale WAL-snapshot state (leaked transaction from a
            // DATABASE_ERROR storm) serves pre-edit reads until process
            // restart — the Eynak leaf's ~1-in-3-writes revert signature
            // matches one stuck connection in this 3-conn pool. max_lifetime
            // recycles it within 30 min; idle_timeout reaps never-reused
            // idle connections after 5 min — the class self-heals.
            .max_lifetime(std::time::Duration::from_secs(1800))
            .idle_timeout(std::time::Duration::from_secs(300))
            .connect_with(sqlite_connect_options(db_path, create_if_missing))
            .await
            .context("Failed to connect to instance SQLite")?;

        // THE READ-GATE (pdt v0.3.94 — nghr 8ea72a5c, design 07d0724d (1)):
        // a schema-CURRENT open takes NO write lock — the replay runs only
        // when a probe says the store is behind (ONE definition for both
        // connect sites: `apply_migrations`). 005 stays the self-gating
        // code call (a PRAGMA read on every current store).
        let behind = apply_migrations(&pool).await?;
        crate::repository::ensure_last_activity_at_column(&pool)
            .await
            .context("Failed to run instance activity-column migration (005)")?;

        // THE FTS REBUILD OFF THE REQUEST PATH (design piece (2)) — spawned,
        // never awaited by the request.
        spawn_fts_rebuild(pool.clone(), instance_id);

        if behind.is_empty() {
            info!(
                "Instance {} opened — schema current (the read-gate: replay skipped)",
                instance_id
            );
        } else {
            info!(
                "Instance {} opened — schema replayed ({})",
                instance_id,
                behind.join(", ")
            );
        }

        // Build services from the instance pool
        let asset_repo =
            SqliteAssetRepository::with_statement_budget(pool.clone(), self.statement_budget);
        let relation_repo = SqliteRelationRepository::new(pool.clone());
        let collection_repo = SqliteCollectionRepository::new(pool.clone());
        let audit_repo = SqliteAuditRepository::new(pool.clone());
        let group_repo = SqliteGroupRepository::new(pool);

        let services = Services::from_repositories(
            asset_repo,
            relation_repo,
            collection_repo,
            audit_repo,
            group_repo,
        );
        // Backend-agnostic bootstrap: the distinguished instance-admins
        // group exists in EVERY store (a9f91cfb) — the migration seeds it
        // too; this covers every backend.
        GroupService::ensure_instance_admins_group(&services)
            .await
            .context("Failed to ensure the instance-admins group")?;
        // The DESIGNED seed mechanism (CPO ruling on defect c0c606c6,
        // option (b)): bootstrap principals land in this store's
        // instance-admins at open — audited, idempotent, per-sub
        // non-fatal. An empty admin group at boot is born-invisible
        // governance.
        GroupService::seed_instance_admins(&services, &self.seed_instance_admins, "system")
            .await
            .context("Failed to seed instance-admins bootstrap principals")?;

        Ok(services)
    }

    /// Register a new instance (pre-create its database).
    ///
    /// When `parent_id` is `None`, provisions a top-level workspace at
    /// `{instances_dir}/{instance_id}/pdt.db`.
    ///
    /// When `parent_id` is `Some`, provisions a child instance at
    /// `{instances_dir}/{parent_id}/{instance_id}/pdt.db`. The parent
    /// workspace (and its own `pdt.db`) must already exist.
    ///
    /// Called by TOCPI during provisioning to ensure the database exists
    /// before seeding data via the facade APIs.
    pub async fn provision_instance(
        &self,
        instance_id: &str,
        parent_id: Option<&str>,
    ) -> Result<Provisioned> {
        // ONE SPELLING PER UUID: both ids resolve to their canonical form
        // BEFORE any registry or path use (nghr 6c1cd715, leg B).
        let instance_id = &canonical_instance_id(instance_id)?;
        let parent_id = match parent_id {
            Some(parent) => Some(canonical_instance_id(parent)?),
            None => None,
        };
        let parent_id = parent_id.as_deref();

        let db_path = match parent_id {
            None => self.instances_dir.join(instance_id).join("pdt.db"),
            Some(parent) => {
                let parent_db = self.instances_dir.join(parent).join("pdt.db");
                if !parent_db.exists() {
                    anyhow::bail!(
                        "Parent workspace {} is not provisioned (missing {:?})",
                        parent,
                        parent_db
                    );
                }
                self.instances_dir
                    .join(parent)
                    .join(instance_id)
                    .join("pdt.db")
            }
        };

        // ONE UUID, ONE STORE — ACROSS THE WHOLE TREE (ccbced13, pdt
        // v0.3.99): the existence check reads EVERY position the id could
        // already occupy, not only the one this request is about to write.
        // The parent-relative `db_path.exists()` it replaces let a
        // parent-less provision of a NESTED id (or a `?parent=` of a
        // top-level one) birth a second, empty store for an id already
        // provisioned elsewhere — invisible to this process's cache and
        // hijacking the id at the next process start.
        match self.locate_stores(instance_id).as_slice() {
            [] => {}
            // Already provisioned HERE — idempotent, and the caller is
            // TOLD so (the body's message is the record of what happened).
            [only] if only == &db_path => {
                info!(
                    "Instance {} already provisioned at {:?}",
                    instance_id, db_path
                );
                return Ok(Provisioned {
                    instance_id: instance_id.to_string(),
                    outcome: ProvisionOutcome::AlreadyProvisioned,
                });
            }
            // Already provisioned ELSEWHERE — refused, naming the position.
            [elsewhere] => {
                info!(
                    "Instance {} already provisioned at {:?} — refusing the second position {:?} (ccbced13)",
                    instance_id, elsewhere, db_path
                );
                return Err(anyhow::Error::new(TenantError::StoreExistsElsewhere {
                    instance_id: instance_id.to_string(),
                    existing: elsewhere.display().to_string(),
                }));
            }
            // Already twinned — never "already provisioned" about an
            // ambiguous id, never a third store.
            many => {
                warn!(
                    "Instance {} resolves to {} stores — refusing to provision (ccbced13): {:?}",
                    instance_id,
                    many.len(),
                    many
                );
                return Err(anyhow::Error::new(TenantError::AmbiguousStore {
                    instance_id: instance_id.to_string(),
                    paths: many.iter().map(|p| p.display().to_string()).collect(),
                }));
            }
        }

        self.open_instance_services(instance_id, &db_path, true)
            .await?;
        info!(
            "Instance {} provisioned under parent {:?} at {:?}",
            instance_id, parent_id, db_path
        );
        Ok(Provisioned {
            instance_id: instance_id.to_string(),
            outcome: ProvisionOutcome::Created,
        })
    }

    /// Provision a workspace and all of its children in one call.
    ///
    /// Used when creating a workspace that immediately gets contents.
    pub async fn provision_workspace_tree(
        &self,
        workspace_id: &str,
        child_ids: &[String],
    ) -> Result<()> {
        self.provision_instance(workspace_id, None).await?;
        for child in child_ids {
            self.provision_instance(child, Some(workspace_id)).await?;
        }
        Ok(())
    }

    /// The directory hosting an instance's `pdt.db` (the band directory —
    /// same resolution as [`Self::audit_archive_dir`]). The workspace
    /// default-band config lives HERE, next to the store it governs:
    /// per-store by construction, never inherited from a parent workspace
    /// (ca989667 guard 3).
    pub async fn instance_dir(&self, instance_id: &str) -> Result<PathBuf> {
        let db_path = self.locate_db(instance_id).await?;
        Ok(db_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.instances_dir.clone()))
    }

    /// Read the workspace default band for an instance (ca989667). `None`
    /// when unconfigured — the ruled born-empty honest-private semantics
    /// stand untouched. A present-but-invalid config file fails TOWARD
    /// unconfigured (warn loud, treat as None): a broken policy file must
    /// never widen visibility beyond what an admin explicitly wrote, and
    /// never silently change the ruled default either.
    pub async fn read_default_band(
        &self,
        instance_id: &str,
    ) -> Result<Option<WorkspaceDefaultBand>> {
        validate_uuid(instance_id)?;
        let path = self
            .instance_dir(instance_id)
            .await?
            .join("default_band.json");
        if !path.exists() {
            return Ok(None);
        }
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<WorkspaceDefaultBand>(&bytes) {
                Ok(band) => match band.validate() {
                    Ok(()) => Ok(Some(band)),
                    Err(e) => {
                        warn!(
                            "WORKSPACE DEFAULT BAND (ca989667): config at {:?} failed shape \
                             validation ({e}) — treating the workspace as UNCONFIGURED \
                             (born-empty honest-private stands)",
                            path
                        );
                        Ok(None)
                    }
                },
                Err(e) => {
                    warn!(
                        "WORKSPACE DEFAULT BAND (ca989667): config at {:?} is invalid ({e}) — \
                         treating the workspace as UNCONFIGURED (born-empty honest-private stands)",
                        path
                    );
                    Ok(None)
                }
            },
            Err(e) => {
                warn!(
                    "WORKSPACE DEFAULT BAND (ca989667): config at {:?} unreadable ({e}) — \
                     treating the workspace as UNCONFIGURED",
                    path
                );
                Ok(None)
            }
        }
    }

    /// Write the workspace default band for an instance (the EXPLICIT
    /// per-workspace admin action — ca989667 guard 3). Validates the band
    /// shape, requires the instance to be provisioned, and writes
    /// atomically (temp + rename) so a create never reads a half-file.
    pub async fn write_default_band(
        &self,
        instance_id: &str,
        band: &WorkspaceDefaultBand,
    ) -> Result<PathBuf> {
        validate_uuid(instance_id)?;
        band.validate().map_err(|e| anyhow::Error::msg(e))?;
        // The instance must exist — the config governs a real store, never
        // a hypothetical one (same provisioned-only rule as the request
        // path, issue 44b13a5f).
        let dir = self.instance_dir(instance_id).await?;
        let path = dir.join("default_band.json");
        let tmp = dir.join(".default_band.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(band)?)?;
        std::fs::rename(&tmp, &path)?;
        info!(
            "WORKSPACE DEFAULT BAND (ca989667): instance {} configured — visibility={}, \
             owner_groups={:?} at {:?}",
            instance_id, band.visibility, band.owner_groups, path
        );
        Ok(path)
    }

    /// Remove the workspace default band (back to the ruled honest-private
    /// semantics). Returns whether a config was present.
    pub async fn delete_default_band(&self, instance_id: &str) -> Result<bool> {
        validate_uuid(instance_id)?;
        let path = self
            .instance_dir(instance_id)
            .await?
            .join("default_band.json");
        if !path.exists() {
            return Ok(false);
        }
        std::fs::remove_file(&path)?;
        info!(
            "WORKSPACE DEFAULT BAND (ca989667): instance {} config removed — \
             born-empty honest-private stands again",
            instance_id
        );
        Ok(true)
    }

    /// Recursively delete an instance and all of its children.
    ///
    /// For a workspace: removes `{instances_dir}/{workspace_id}/` including
    /// all nested child databases. For a child instance, use
    /// [`delete_instance`] with the child id (removes only that subtree).
    ///
    /// Any services cached for the removed instances are dropped so the
    /// SQLite files are unlocked on platforms that require it.
    pub async fn delete_instance(&self, instance_id: &str) -> Result<()> {
        validate_uuid(instance_id)?;

        // ONE UUID, ONE POSITION — the destructive verb never picks
        // (ccbced13, pdt v0.3.99): an id that sits at two or more positions
        // is refused LOUD naming every one of them. The pre-v0.3.99 form
        // preferred the top-level directory when one existed — exactly why
        // the API path was refused for the live twin: that preference would
        // have removed the stray AND evicted the pool of the live nested
        // store. The disposition of a twinned id is the operator's, by hand.
        let target_dir = match self.locate_dirs(instance_id).as_slice() {
            [] => anyhow::bail!("Instance {} not found on disk", instance_id),
            [only] => only.clone(),
            many => {
                let paths: Vec<String> = many.iter().map(|p| p.display().to_string()).collect();
                warn!(
                    "Instance {} resolves to {} positions — refusing to delete (ccbced13): {:?}",
                    instance_id,
                    paths.len(),
                    paths
                );
                return Err(anyhow::Error::new(TenantError::AmbiguousStore {
                    instance_id: instance_id.to_string(),
                    paths,
                }));
            }
        };

        // Evict cached pools for this id and all nested ids under the target dir
        {
            let mut cache = self.instances.write().unwrap();
            cache.remove(instance_id);
            if let Ok(entries) = std::fs::read_dir(&target_dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        cache.remove(name);
                    }
                }
            }
        }

        std::fs::remove_dir_all(&target_dir)
            .with_context(|| format!("Failed to delete instance directory {:?}", target_dir))?;

        info!(
            "Instance {} deleted (recursive): {:?}",
            instance_id, target_dir
        );
        Ok(())
    }

    /// Get a list of all active instance IDs (workspaces and children).
    ///
    /// Scans the instances directory for provisioned databases.
    /// Includes both cached (in-memory) and disk-only instances.
    /// Get a list of all active instance IDs (workspaces and children),
    /// each with its TWINS flag — `(id, twinned)`.
    ///
    /// Scans the instances directory for provisioned databases.
    /// Includes both cached (in-memory) and disk-only instances. The set is
    /// keyed by ID, so an id that sits at two positions would appear ONCE —
    /// hidden (ccbced13, the flat list's face; the TREE endpoint shows it
    /// twice). `twinned` is the flat list's honesty: the operator reads the
    /// flag here and the positions in the tree (kavosh's leg 4).
    pub fn list_instances(&self) -> Vec<(String, bool)> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut twinned: HashSet<String> = HashSet::new();
        for (name, path) in self.scan_workspace_dirs() {
            note_position(&name, &mut seen, &mut twinned);
            if let Ok(children) = std::fs::read_dir(&path) {
                for child in children.flatten() {
                    let cpath = child.path();
                    if cpath.is_dir() && cpath.join("pdt.db").exists() {
                        if let Some(cname) = cpath.file_name().and_then(|n| n.to_str()) {
                            note_position(cname, &mut seen, &mut twinned);
                        }
                    }
                }
            }
        }

        let mut ids: HashSet<String> = self.instances.read().unwrap().keys().cloned().collect();
        ids.extend(seen.iter().cloned());

        ids.into_iter()
            .map(|id| {
                let t = twinned.contains(&id);
                (id, t)
            })
            .collect()
    }

    /// List all provisioned instances as (workspace_id, Option<child_id>) pairs.
    ///
    /// Workspaces appear as `(workspace_id, None)`; child instances appear as
    /// `(workspace_id, Some(child_id))`.
    pub fn list_instance_tree(&self) -> Vec<(String, Option<String>)> {
        let mut out = Vec::new();

        if let Ok(entries) = std::fs::read_dir(&self.instances_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let ws_name = match entry.file_name().into_string() {
                    Ok(n) => n,
                    Err(_) => continue,
                };

                // Workspace's own DB
                if path.join("pdt.db").exists() {
                    out.push((ws_name.to_string(), None));
                }

                // Child instances
                if let Ok(children) = std::fs::read_dir(&path) {
                    for child in children.flatten() {
                        let cpath = child.path();
                        if cpath.is_dir() && cpath.join("pdt.db").exists() {
                            if let Some(cname) = child.file_name().to_str() {
                                out.push((ws_name.to_string(), Some(cname.to_string())));
                            }
                        }
                    }
                }
            }
        }

        out
    }

    /// Iterate (directory_name, path) for all workspace dirs on disk.
    fn scan_workspace_dirs(&self) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.instances_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() && path.join("pdt.db").exists() {
                    if let Some(name) = entry.file_name().to_str() {
                        out.push((name.to_string(), path));
                    }
                }
            }
        }
        out
    }

    /// Per-instance store sizes — the FILESYSTEM inventory (read-only stat
    /// walk), not the lazy pool state: idle nested leaves are invisible to
    /// list_instances (d2a4e0ca) but their bands still hold data the
    /// inventory-guard must watch (the b19929a4 hot-store class). Two
    /// levels deep, matching the tenancy structure (workspace/child). A
    /// band missing its pdt.db is skipped (fail-soft per band — an
    /// observation never crashes the surface). Sorted by total bytes
    /// descending — the guard watches the biggest first.
    pub fn store_sizes(&self) -> Vec<StoreSizeRow> {
        let mut rows: Vec<StoreSizeRow> = Vec::new();
        let Ok(top) = std::fs::read_dir(&self.instances_dir) else {
            return rows;
        };
        for entry in top.flatten() {
            let ws_path = entry.path();
            if !ws_path.is_dir() {
                continue;
            }
            let ws_name = entry.file_name().to_string_lossy().to_string();
            if let Some(row) = Self::stat_band(&ws_path, &ws_name, None) {
                rows.push(row);
            }
            // Nested children (one level — the tenancy tree's depth).
            if let Ok(children) = std::fs::read_dir(&ws_path) {
                for child in children.flatten() {
                    let child_path = child.path();
                    if !child_path.is_dir() {
                        continue;
                    }
                    let child_name = child.file_name().to_string_lossy().to_string();
                    if let Some(row) =
                        Self::stat_band(&child_path, &child_name, Some(ws_name.clone()))
                    {
                        rows.push(row);
                    }
                }
            }
        }
        rows.sort_by(|a, b| (b.store_bytes + b.wal_bytes).cmp(&(a.store_bytes + a.wal_bytes)));
        rows
    }

    /// Stat one band's store files. A missing pdt.db yields None (the band
    /// is skipped — fail-soft); a missing -wal yields 0 (WAL is transient).
    fn stat_band(
        dir: &std::path::Path,
        instance_id: &str,
        parent_id: Option<String>,
    ) -> Option<StoreSizeRow> {
        let store_bytes = std::fs::metadata(dir.join("pdt.db")).ok()?.len();
        let wal_bytes = std::fs::metadata(dir.join("pdt.db-wal"))
            .map(|m| m.len())
            .unwrap_or(0);
        Some(StoreSizeRow {
            instance_id: instance_id.to_string(),
            parent_id,
            store_bytes,
            wal_bytes,
        })
    }

    /// Get the global services reference.
    pub fn global(&self) -> &Services {
        &self.global_services
    }
}

/// One instance's store-file sizes (bytes on disk) — the store owner's own
/// measurement. The inventory-guard watches growth like any other guard
/// leg (paydar's dc33b060 ask); the facade surfaces read this over HTTP,
/// never the filesystem (zero cross-service coupling).
#[derive(Debug, Clone)]
pub struct StoreSizeRow {
    pub instance_id: String,
    /// Parent workspace id when the instance is nested (companies, agents).
    pub parent_id: Option<String>,
    /// The pdt.db file size in bytes.
    pub store_bytes: u64,
    /// The SQLite write-ahead log (pdt.db-wal) size in bytes.
    pub wal_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RULING ADD619 arm (A), pdt v0.3.105 — THE BUSY PREDICATE IN BOTH
    /// TIERS (L148: the unit tier owns the pure match; the wire tier owns
    /// the wiring — `tests/cold_set_it.rs` leg 4). The primary-code test
    /// reads every BUSY face (5 · 517 · 261 · 773) and NO constraint face
    /// (19 · 1555 · 2067 — `retryable:false` by construction, never
    /// widened) nor any other class; the string tier (the GenericDatabase
    /// sites carry a sqlx Display) reads the SAME code through its one
    /// `(code: N)` group and answers an honest false where there is none.
    #[test]
    fn the_busy_predicate_reads_the_primary_code_in_both_tiers() {
        for busy in [5, 517, 261, 773] {
            assert!(is_busy_code(busy), "{busy} is a BUSY face");
        }
        for not_busy in [0, 1, 8, 11, 14, 19, 1811, 1555, 2067] {
            assert!(!is_busy_code(not_busy), "{not_busy} is not the busy class");
        }
        for busy in [
            "error returned from database: (code: 5) database is locked",
            "error returned from database: (code: 517) database is locked",
            "error returned from database: (code: 773) database is locked",
            "Failed to run SQLite migration 002_groups: error returned from database: (code: 5) database is locked",
        ] {
            assert!(generic_database_is_busy(busy), "{busy}");
        }
        for not_busy in [
            "error returned from database: (code: 19) constraint failed",
            "error returned from database: (code: 1555) UNIQUE constraint failed: assets.id",
            "error returned from database: (code: 2067) UNIQUE constraint failed",
            "error returned from database: (code: 1) SQL logic error",
            "pool timed out while waiting for an open connection",
            "",
        ] {
            assert!(!generic_database_is_busy(not_busy), "{not_busy}");
        }
        // The typed tier on a NON-database sqlx error is never busy — the
        // constraint class stays 500 through the same arm.
        assert!(
            !is_sqlx_busy(&sqlx::Error::PoolClosed),
            "PoolClosed is not the busy class"
        );
        assert!(!is_sqlite_busy(&anyhow::Error::new(
            sqlx::Error::PoolClosed
        )));
    }

    #[test]
    fn validate_uuid_rejects_traversal() {
        assert!(validate_uuid("../../etc/passwd").is_err());
        assert!(validate_uuid("foo/bar").is_err());
        assert!(validate_uuid("..").is_err());
        assert!(validate_uuid("not-a-uuid").is_err());
        assert!(validate_uuid("").is_err());
        assert!(validate_uuid("550e8400-e29b-41d4-a716-446655440000").is_ok());
        // The REQUEST path's shape check is UNCHANGED by pdt v0.3.96: a
        // request addresses a store, it never resolves an identity — every
        // spelling of a UUID is shape-valid here, and the unknown-but-valid
        // one is the caller's 404. The canonicalization and the NIL refusal
        // live at the PROVISIONING boundary (the next pin) — the one door
        // that creates a store.
        assert!(validate_uuid("550E8400E29B41D4A716446655440000").is_ok());
    }

    /// pdt v0.3.96 — THE PROVISIONING BOUNDARY (nghr 6c1cd715, legs A + B):
    /// the NIL sentinel is refused and NAMED, and every spelling of a UUID
    /// resolves to ONE canonical identity — so one UUID can only ever be one
    /// workspace, whatever spelling the caller used.
    #[test]
    fn canonical_instance_id_refuses_the_nil_and_resolves_every_spelling() {
        // LEG A — the NIL UUID parses, and must still be refused.
        let nil = "00000000-0000-0000-0000-000000000000";
        let err = canonical_instance_id(nil).expect_err("the NIL UUID is not a workspace identity");
        assert!(
            matches!(
                err.downcast_ref::<TenantError>(),
                Some(TenantError::NilInstanceId(_))
            ),
            "the nil refusal is NAMED, never folded into the shape error: {err}"
        );
        assert!(
            err.to_string().contains("NIL UUID"),
            "the message names the nil: {err}"
        );

        // LEG B — the spelling is a transport detail; the canonical form is
        // the identity. The braced, simple, URN and uppercase spellings all
        // resolve to the SAME canonical id.
        let canonical = "550e8400-e29b-41d4-a716-446655440000";
        for spelling in [
            format!("{{{canonical}}}"),      // braced
            canonical.replace('-', ""),      // simple (32-hex)
            format!("urn:uuid:{canonical}"), // URN
            canonical.to_uppercase(),        // uppercase
        ] {
            assert_eq!(
                canonical_instance_id(&spelling).expect("a valid spelling resolves"),
                canonical,
                "every spelling of one UUID is ONE identity: {spelling}"
            );
        }

        // THE CONTROLS — the canonical form is unchanged, and a non-UUID is
        // still the shape error it always was.
        assert_eq!(
            canonical_instance_id(canonical).expect("the canonical form"),
            canonical
        );
        let err = canonical_instance_id("not-a-uuid").expect_err("a non-UUID is refused");
        assert!(
            matches!(
                err.downcast_ref::<TenantError>(),
                Some(TenantError::InvalidId(_))
            ),
            "a non-UUID stays the shape error: {err}"
        );
    }

    #[cfg(feature = "sqlite-backend")]
    mod integration {
        use super::super::*;

        /// pdt v0.3.93 — THE WAL RETENTION BOUND IS APPLIED AT CONNECT
        /// (rahnama's s298 reopen bar, first half: "the pragma absent at
        /// connect"). Read back from a REAL pooled connection through the
        /// ONE builder both connect sites use — never from the options
        /// struct, where a set pragma is only a claim until a connection
        /// answers. The mutation (the `.pragma(...)` removed from the
        /// builder) turns this red by reading -1.
        #[tokio::test]
        async fn wal_retention_bound_is_applied_at_connect() {
            let dir =
                std::env::temp_dir().join(format!("pdt_tenant_wal_bound_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let db = dir.join("pdt.db");
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(2)
                .connect_with(sqlite_connect_options(&db, true))
                .await
                .unwrap();

            let (got,): (i64,) = sqlx::query_as("PRAGMA journal_size_limit")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(
                got,
                i64::from(WAL_JOURNAL_SIZE_LIMIT_BYTES),
                "the WAL retention bound must be set on every pooled connection"
            );

            // The bound is a RETAINED-size bound, never a mid-transaction
            // refusal: the store stays in WAL mode (SQLite keeps every
            // in-flight page and truncates at the checkpoint — the pragma's
            // own contract).
            let (mode,): (String,) = sqlx::query_as("PRAGMA journal_mode")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(mode.to_lowercase(), "wal");

            // The bound is a property of the CONNECT SHAPE, so a SECOND
            // pooled connection must carry it too — a pragma applied to one
            // connection only would leave the store's other checkpointers
            // unbounded (the pool is where a store's writers live).
            let (again,): (i64,) = sqlx::query_as("PRAGMA journal_size_limit")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(again, i64::from(WAL_JOURNAL_SIZE_LIMIT_BYTES));

            pool.close().await;
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// pdt v0.3.94 — THE READ-GATE (nghr 8ea72a5c, design 07d0724d (1)):
        /// a FRESH store is behind on the whole set (002's probe ERRORS —
        /// no table yet — and reads as behind, never as a failure); a
        /// schema-CURRENT store replays NOTHING; a store with one artifact
        /// of each class dropped (002's ROW · 006's INDEX · 001's TRIGGER)
        /// names exactly those behind, in set order, and is restored. The
        /// mutation (the gate removed — the set always replaying) is seen
        /// by the strong-form wire IT (a unit test cannot observe a lock
        /// not taken); THIS pin guards the probes — a probe that could
        /// never answer yes would leave every store "behind" forever (the
        /// pre-cut behaviour wearing the cure's name).
        #[tokio::test]
        async fn read_gate_probes_every_artifact_and_replays_only_when_behind() {
            let dir =
                std::env::temp_dir().join(format!("pdt_tenant_read_gate_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let db = dir.join("pdt.db");
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(sqlite_connect_options(&db, true))
                .await
                .unwrap();

            let behind = apply_migrations(&pool).await.unwrap();
            assert_eq!(
                behind,
                MIGRATIONS.iter().map(|m| m.0).collect::<Vec<_>>(),
                "a fresh store is behind on the whole set (an errored probe reads as behind)"
            );
            let behind = apply_migrations(&pool).await.unwrap();
            assert!(
                behind.is_empty(),
                "a schema-current store replays nothing: {behind:?}"
            );

            sqlx::raw_sql(
                "DELETE FROM groups WHERE id='00000000-0000-0000-0000-0000000000a1';\
                 DROP INDEX idx_tags_category_value_asset_id;\
                 DROP TRIGGER assets_au;",
            )
            .execute(&pool)
            .await
            .unwrap();
            let behind = apply_migrations(&pool).await.unwrap();
            assert_eq!(
                behind,
                vec![
                    "001_initial",
                    "002_groups",
                    "006_tags_category_value_asset_id"
                ],
                "each dropped artifact is named behind, in set order"
            );
            let behind = apply_migrations(&pool).await.unwrap();
            assert!(behind.is_empty(), "restored: {behind:?}");
            let (row,): (i64,) = sqlx::query_as(
                "SELECT EXISTS(SELECT 1 FROM groups WHERE id='00000000-0000-0000-0000-0000000000a1')",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(row, 1, "the replay restored the dropped row");

            pool.close().await;
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// pdt v0.3.98 — THE SPLITTER: every committed script round-trips
        /// (the pieces' join == the comment-stripped script, whitespace-
        /// normalized), and each hazard holds alone — a comment's `;` never
        /// splits, a trigger body is ONE statement, a CASE…END balances, a
        /// string's `;` never splits, 004's backfill is its LAST statement.
        #[test]
        fn split_sql_statements_honours_every_hazard_and_round_trips() {
            // a comment carrying `;` + a string carrying `;` + CASE…END
            let s = "-- a; comment\nCREATE TABLE t(x TEXT DEFAULT 'a;b');\n\
                 SELECT CASE WHEN 1 THEN 2 END; -- trailing; comment\n";
            assert_eq!(
                split_sql_statements(s),
                vec![
                    "CREATE TABLE t(x TEXT DEFAULT 'a;b')".to_string(),
                    "SELECT CASE WHEN 1 THEN 2 END".to_string(),
                ]
            );
            // a trigger body is ONE statement: BEGIN…END keeps its inner `;`
            let trig = "CREATE TRIGGER tr AFTER INSERT ON t BEGIN INSERT INTO u VALUES(1); DELETE FROM v; END;\nSELECT 1;";
            assert_eq!(split_sql_statements(trig), vec![
                "CREATE TRIGGER tr AFTER INSERT ON t BEGIN INSERT INTO u VALUES(1); DELETE FROM v; END".to_string(),
                "SELECT 1".to_string(),
            ]);
            // every committed script round-trips
            // separators are the splitter's to drop: compare without them
            let norm = |t: &str| {
                t.replace(';', " ")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            for (name, sql, _probe) in MIGRATIONS {
                let pieces = split_sql_statements(sql);
                assert!(!pieces.is_empty(), "{name}: no statements");
                assert!(
                    pieces.iter().all(|p| !p.trim().is_empty()),
                    "{name}: an empty piece"
                );
                assert_eq!(
                    norm(&pieces.join(" ")),
                    norm(&split_sql_statements(sql).join(" ")),
                    "{name}: deterministic"
                );
                // the comment-stripped script has the same non-comment tokens
                let stripped: String = sql
                    .lines()
                    .map(|l| match l.find("--") {
                        Some(i) => &l[..i],
                        None => l,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                assert_eq!(
                    norm(&pieces.join(" ")),
                    norm(&stripped),
                    "{name}: the pieces are the script minus its comments"
                );
            }
            // 004's LAST statement is the backfill — the probe-witness point
            let four = split_sql_statements(include_str!(
                "../migrations/sqlite/004_asset_owner_groups_side_table.sql"
            ));
            assert!(
                four.last()
                    .unwrap()
                    .starts_with("INSERT OR IGNORE INTO asset_owner_groups"),
                "004 ends with its backfill: {}",
                four.last().unwrap()
            );
            assert!(four
                .iter()
                .any(|p| p.contains("CREATE TRIGGER IF NOT EXISTS asset_owner_groups_ad")));
        }

        /// pdt v0.3.98 — THE SCRIPT IS ATOMIC (kavosh's 004-probe
        /// observation, nghr s561): a script whose second statement fails
        /// leaves NOTHING of its first — the store reads behind and the
        /// replay is the authority. THE MUTATION: the transaction wrapper
        /// removed (autocommit per statement) → the first statement's table
        /// survives the failure → this pin ALONE red.
        #[tokio::test]
        async fn a_migration_script_is_atomic_an_interruption_leaves_nothing() {
            let dir =
                std::env::temp_dir().join(format!("pdt_tenant_atomic_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let db = dir.join("pdt.db");
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(sqlite_connect_options(&db, true))
                .await
                .unwrap();

            // A two-statement script whose SECOND statement cannot run — the
            // shape of 004 interrupted between its triggers and its backfill.
            let interrupted = "CREATE TABLE half_probe_a(x);\
                 INSERT INTO no_such_table(y) VALUES(1);";
            let err = run_script_atomic(&pool, "interrupted", interrupted)
                .await
                .expect_err("the failing statement surfaces");
            assert!(
                err.to_string().contains("SQLite migration interrupted"),
                "the error names the script: {err}"
            );
            let (row,): (i64,) = sqlx::query_as(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='half_probe_a')",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                row, 0,
                "an interrupted script leaves NOTHING — the first statement rolled back with the failure"
            );

            // The control: well-formed scripts commit WHOLE — 001 first (004's
            // triggers and backfill reference `assets`), then the real 004
            // leaves its table, its triggers and its indexes.
            run_script_atomic(
                &pool,
                "001_initial",
                include_str!("../migrations/sqlite/001_initial.sql"),
            )
            .await
            .expect("001 commits whole");
            run_script_atomic(
                &pool,
                "004_asset_owner_groups_side_table",
                include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql"),
            )
            .await
            .expect("the real script commits whole");
            for artifact in [
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='asset_owner_groups')",
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='asset_owner_groups_ad')",
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_aog_group_value_asset')",
            ] {
                let (row,): (i64,) = sqlx::query_as(artifact).fetch_one(&pool).await.unwrap();
                assert_eq!(row, 1, "the whole script committed: {artifact}");
            }

            pool.close().await;
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// pdt v0.3.94 — THE BUSY CLASS (design 07d0724d (3)): a REAL
        /// SQLITE_BUSY met under the context layers classifies true (the
        /// EXTENDED code's low byte is the primary code 5); a non-busy
        /// sqlx error and a plain anyhow error classify false — the 500
        /// arm keeps every other resolution error.
        #[tokio::test]
        async fn busy_class_is_the_sqlite_primary_code_5_in_the_chain() {
            let dir = std::env::temp_dir()
                .join(format!("pdt_tenant_busy_class_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let db = dir.join("pdt.db");
            let holder = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    sqlite_connect_options(&db, true)
                        .busy_timeout(std::time::Duration::from_secs(1)),
                )
                .await
                .unwrap();
            apply_migrations(&holder).await.unwrap();
            let tx = holder.begin_with("BEGIN IMMEDIATE").await.unwrap();

            let loser = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    sqlite_connect_options(&db, false)
                        .busy_timeout(std::time::Duration::from_millis(50)),
                )
                .await
                .unwrap();
            let err = sqlx::query(
                "INSERT INTO groups (id, name, description, created_at, created_by) VALUES ('x','x','x','x','x')",
            )
            .execute(&loser)
            .await
            .expect_err("the INSERT must meet the held write lock");
            let wrapped =
                anyhow::Error::new(err).context("Failed to run SQLite migration 002_groups");
            assert!(
                is_sqlite_busy(&wrapped),
                "a real SQLITE_BUSY under the context layers is the busy class"
            );

            tx.rollback().await.unwrap();
            let syntax = sqlx::query("THIS IS NOT SQL")
                .execute(&loser)
                .await
                .expect_err("a syntax error");
            assert!(!is_sqlite_busy(
                &anyhow::Error::new(syntax).context("Failed to run SQLite migration 002_groups")
            ));
            assert!(!is_sqlite_busy(&anyhow::anyhow!("boom")));

            holder.close().await;
            loser.close().await;
            let _ = std::fs::remove_dir_all(&dir);
        }

        async fn global_services() -> Services {
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    sqlx::sqlite::SqliteConnectOptions::new()
                        .filename(":memory:")
                        .create_if_missing(true),
                )
                .await
                .unwrap();
            let migration_sql = include_str!("../migrations/sqlite/001_initial.sql");
            sqlx::raw_sql(migration_sql).execute(&pool).await.unwrap();
            let owner_groups_sql =
                include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql");
            sqlx::raw_sql(owner_groups_sql)
                .execute(&pool)
                .await
                .unwrap();
            let groups_sql = include_str!("../migrations/sqlite/002_groups.sql");
            sqlx::raw_sql(groups_sql).execute(&pool).await.unwrap();
            crate::repository::ensure_last_activity_at_column(&pool)
                .await
                .unwrap();

            Services::from_repositories(
                SqliteAssetRepository::new(pool.clone()),
                SqliteRelationRepository::new(pool.clone()),
                SqliteCollectionRepository::new(pool.clone()),
                SqliteAuditRepository::new(pool.clone()),
                SqliteGroupRepository::new(pool),
            )
        }

        async fn manager_with_dir() -> TenantPoolManager {
            let dir =
                std::env::temp_dir().join(format!("pdt_tenant_test_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            TenantPoolManager::new(global_services().await, dir, Vec::new())
        }

        /// pdt v0.3.99 — ONE UUID, ONE STORE ACROSS THE WHOLE TREE (nghr
        /// ccbced13): `locate_dirs`/`locate_stores` see EVERY position an
        /// id occupies (top-level, then nested), `locate_db` resolves
        /// exactly ONE and REFUSES two — never a pick. The mutation (the
        /// refusal removed, the first store returned) turns the twin
        /// assertions ALONE red (a resolved path where the error was owed).
        #[tokio::test]
        async fn locate_sees_every_position_and_locate_db_never_picks() {
            let mgr = manager_with_dir().await;
            let dir = mgr.instances_dir.clone();
            let _ = std::fs::remove_dir_all(&dir);
            let p = uuid::Uuid::new_v4().to_string();
            let c = uuid::Uuid::new_v4().to_string();

            // Nothing yet: no position, no store, the typed 404.
            assert!(mgr.locate_dirs(&c).is_empty());
            assert!(mgr.locate_stores(&c).is_empty());
            assert!(matches!(
                mgr.locate_db(&c)
                    .await
                    .unwrap_err()
                    .downcast_ref::<TenantError>(),
                Some(TenantError::NotProvisioned(_))
            ));

            // One store, nested under P — resolves to exactly that path.
            mgr.provision_instance(&p, None).await.unwrap();
            mgr.provision_instance(&c, Some(&p)).await.unwrap();
            let nested = dir.join(&p).join(&c).join("pdt.db");
            assert_eq!(mgr.locate_stores(&c), vec![nested.clone()]);
            assert_eq!(mgr.locate_dirs(&c), vec![dir.join(&p).join(&c)]);
            assert_eq!(mgr.locate_db(&c).await.unwrap(), nested);

            // The twin, placed by hand — the live estate's exact shape (an
            // empty top-level position for a nested id). v0.3.99 makes the
            // API unable to birth it (the wire pins), so the test places it.
            let top = dir.join(&c);
            std::fs::create_dir_all(&top).unwrap();
            std::fs::copy(&nested, top.join("pdt.db")).unwrap();
            let positions = mgr.locate_dirs(&c);
            assert_eq!(positions.len(), 2, "every position is seen");
            assert_eq!(positions[0], top, "top-level first — for the MESSAGE");
            assert_eq!(mgr.locate_stores(&c).len(), 2);
            let err = mgr.locate_db(&c).await.unwrap_err();
            match err.downcast_ref::<TenantError>() {
                Some(TenantError::AmbiguousStore { instance_id, paths }) => {
                    assert_eq!(instance_id, &c);
                    assert_eq!(paths.len(), 2, "every position is NAMED");
                    assert!(paths.iter().all(|s| s.contains(&c)));
                }
                other => panic!("a twin is AmbiguousStore, never a pick: {other:?}"),
            }
            std::fs::remove_dir_all(&top).unwrap();
            assert_eq!(
                mgr.locate_db(&c).await.unwrap(),
                nested,
                "the hand removal cures the twin — the operator's path"
            );
        }

        #[tokio::test]
        async fn concurrent_first_touch_singleflight_no_500() {
            // The 002_groups restart 500-window guard (paydar's 2026-11-07
            // sighting, 2nd instance of the class): concurrent first-touches
            // of one store must AWAIT the same open, not race it — the
            // loser's 002_groups write hit the winner's write lock and died
            // at the ~5s busy_timeout (3×500 @ ~5.05s per restart window).
            // Smoke guard: 8 concurrent get_services on a COLD manager (the
            // cache is empty, every call takes the open path) all succeed.
            let mgr1 = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            mgr1.provision_instance(&ws, None).await.unwrap();
            let dir = mgr1.instances_dir.clone();
            drop(mgr1);

            let mgr = Arc::new(TenantPoolManager::new(
                global_services().await,
                dir,
                Vec::new(),
            ));
            let mut handles = Vec::new();
            for _ in 0..8 {
                let mgr = mgr.clone();
                let ws = ws.clone();
                handles.push(tokio::spawn(
                    async move { mgr.get_services(Some(&ws)).await },
                ));
            }
            for h in handles {
                h.await
                    .unwrap()
                    .expect("concurrent first-touch must not 500 (singleflight guard)");
            }
        }

        #[tokio::test]
        async fn workspace_provision_creates_top_level_db() {
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            assert!(mgr.instances_dir.join(&ws).join("pdt.db").exists());
        }

        #[tokio::test]
        async fn child_provision_creates_nested_db() {
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            let child = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            mgr.provision_instance(&child, Some(&ws)).await.unwrap();
            assert!(mgr
                .instances_dir
                .join(&ws)
                .join(&child)
                .join("pdt.db")
                .exists());
        }

        #[tokio::test]
        async fn child_requires_existing_parent() {
            let mgr = manager_with_dir().await;
            let missing_parent = uuid::Uuid::new_v4().to_string();
            let child = uuid::Uuid::new_v4().to_string();
            let err = mgr.provision_instance(&child, Some(&missing_parent)).await;
            assert!(err.is_err());
        }

        #[tokio::test]
        async fn provisioning_is_idempotent() {
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            // Second call succeeds without error
            mgr.provision_instance(&ws, None).await.unwrap();
        }

        #[tokio::test]
        async fn provisioning_rejects_traversal() {
            let mgr = manager_with_dir().await;
            assert!(mgr.provision_instance("../evil", None).await.is_err());
            assert!(mgr
                .provision_instance("evil", Some("../parent"))
                .await
                .is_err());
        }

        #[tokio::test]
        async fn routing_finds_child_db() {
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            let child = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            mgr.provision_instance(&child, Some(&ws)).await.unwrap();

            // get_services for the child must resolve to the nested DB
            let services = mgr.get_services(Some(&child)).await.unwrap();
            // Write an asset via the child services and confirm it landed in
            // the nested DB (not global, not workspace) by reopening the file.
            let _created = services
                .assets()
                .create(
                    crate::models::CreateAssetRequest {
                        title: "child-marker".into(),
                        content: None,
                        tags: vec![],
                        metadata: Default::default(),
                        auth_context: None,
                    },
                    "test-user",
                )
                .await
                .unwrap();

            // Open the nested DB directly and confirm the marker exists
            let direct = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    sqlx::sqlite::SqliteConnectOptions::new()
                        .filename(mgr.instances_dir.join(&ws).join(&child).join("pdt.db")),
                )
                .await
                .unwrap();
            let row: (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM assets WHERE title = 'child-marker'")
                    .fetch_one(&direct)
                    .await
                    .unwrap();
            assert_eq!(row.0, 1, "marker must be in the nested child DB");
        }

        #[tokio::test]
        async fn routing_rejects_non_uuid_header() {
            let mgr = manager_with_dir().await;
            assert!(mgr.get_services(Some("../etc")).await.is_err());
            assert!(mgr.get_services(Some("nope")).await.is_err());
        }

        // ---- Issue 44b13a5f: the request path never creates a database ----

        #[tokio::test]
        async fn get_services_unknown_uuid_fails_loud_zero_disk_writes() {
            // Acceptance 1: unknown-but-valid-UUID X-Instance-Id → error
            // naming the instance id, ZERO disk writes.
            let mgr = manager_with_dir().await;
            let unknown = uuid::Uuid::new_v4().to_string();

            let err = match mgr.get_services(Some(&unknown)).await {
                Err(e) => e,
                Ok(_) => panic!("unknown-but-valid-UUID instance id must fail loud"),
            };

            // Typed error carrying the instance id (the extractor maps this
            // to 404 naming the id — never a 500, never a creation).
            let typed = err
                .downcast_ref::<TenantError>()
                .expect("tenant resolution failure must be the typed TenantError");
            match typed {
                TenantError::NotProvisioned(id) => assert_eq!(id, &unknown),
                other => panic!("expected NotProvisioned, got {:?}", other),
            }

            // Zero disk writes: the instances dir must still be empty.
            let entries: Vec<_> = std::fs::read_dir(&mgr.instances_dir).unwrap().collect();
            assert!(
                entries.is_empty(),
                "request path must not materialize any workspace directory or database"
            );
        }

        #[tokio::test]
        async fn get_services_unknown_nested_uuid_also_fails_loud() {
            // One rule for top-level and child, no special case: a valid
            // UUID with no database anywhere (top-level or nested) fails
            // loud even when OTHER workspaces are provisioned.
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            let unknown_child = uuid::Uuid::new_v4().to_string();

            let err = match mgr.get_services(Some(&unknown_child)).await {
                Err(e) => e,
                Ok(_) => panic!("unknown nested instance id must fail loud"),
            };
            let typed = err
                .downcast_ref::<TenantError>()
                .expect("must be the typed TenantError");
            assert!(
                matches!(typed, TenantError::NotProvisioned(_)),
                "expected NotProvisioned, got {:?}",
                typed
            );
            // The provisioned workspace is untouched.
            assert!(mgr.instances_dir.join(&ws).join("pdt.db").exists());
        }

        #[tokio::test]
        async fn provisioning_path_still_works_after_fail_loud() {
            // Acceptance 2 + 4: the explicit provisioning path still
            // provisions + serves, and a failed request-path attempt writes
            // nothing and does not poison a later provisioning.
            let mgr = manager_with_dir().await;

            // Failed attempt on an unknown id writes nothing.
            let late = uuid::Uuid::new_v4().to_string();
            assert!(mgr.get_services(Some(&late)).await.is_err());
            let entries: Vec<_> = std::fs::read_dir(&mgr.instances_dir).unwrap().collect();
            assert!(entries.is_empty());

            // The explicit provisioning path provisions + seeds.
            mgr.provision_instance(&late, None).await.unwrap();
            assert!(mgr.instances_dir.join(&late).join("pdt.db").exists());

            // The request path now resolves the provisioned workspace.
            let services = mgr.get_services(Some(&late)).await.unwrap();
            let _created = services
                .assets()
                .create(
                    crate::models::CreateAssetRequest {
                        title: "post-fix-marker".into(),
                        content: None,
                        tags: vec![],
                        metadata: Default::default(),
                        auth_context: None,
                    },
                    "test-user",
                )
                .await
                .unwrap();

            // Existing workspaces unaffected: the earlier workspace still
            // resolves on the request path.
            let ws = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            mgr.get_services(Some(&ws)).await.unwrap();
        }

        #[tokio::test]
        async fn delete_workspace_removes_children() {
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            let a = uuid::Uuid::new_v4().to_string();
            let b = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            mgr.provision_instance(&a, Some(&ws)).await.unwrap();
            mgr.provision_instance(&b, Some(&ws)).await.unwrap();

            mgr.delete_instance(&ws).await.unwrap();
            assert!(!mgr.instances_dir.join(&ws).exists());
        }

        #[tokio::test]
        async fn delete_child_keeps_workspace() {
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            let child = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            mgr.provision_instance(&child, Some(&ws)).await.unwrap();

            mgr.delete_instance(&child).await.unwrap();
            assert!(mgr.instances_dir.join(&ws).join("pdt.db").exists());
            assert!(!mgr.instances_dir.join(&ws).join(&child).exists());
        }

        #[tokio::test]
        async fn list_instance_tree_reports_hierarchy() {
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            let child = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            mgr.provision_instance(&child, Some(&ws)).await.unwrap();

            let tree = mgr.list_instance_tree();
            assert!(tree.contains(&(ws.clone(), None)));
            assert!(tree.contains(&(ws, Some(child))));
        }

        #[tokio::test]
        async fn default_band_write_read_delete_roundtrip() {
            // ca989667: the EXPLICIT per-workspace admin surface — write,
            // read back, delete, read back None.
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();

            // Unconfigured reads None (the ruled honest-private stands).
            assert!(mgr.read_default_band(&ws).await.unwrap().is_none());

            let band = WorkspaceDefaultBand {
                visibility: "team".to_string(),
                owner_groups: vec![
                    "plt-agents@idp.tanbal.ir".to_string(),
                    "plt-agents".to_string(),
                ],
            };
            mgr.write_default_band(&ws, &band).await.unwrap();
            let read = mgr
                .read_default_band(&ws)
                .await
                .unwrap()
                .expect("configured");
            assert_eq!(read, band);

            assert!(mgr.delete_default_band(&ws).await.unwrap());
            assert!(!mgr.delete_default_band(&ws).await.unwrap()); // idempotent
            assert!(mgr.read_default_band(&ws).await.unwrap().is_none());
        }

        #[tokio::test]
        async fn default_band_never_inherited_from_parent_workspace() {
            // ca989667 guard 3: the config lives NEXT TO the instance's own
            // pdt.db — a parent workspace's config must NEVER cascade to a
            // child store (and a child's config must not leak to the parent).
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            let child = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            mgr.provision_instance(&child, Some(&ws)).await.unwrap();

            let band = WorkspaceDefaultBand {
                visibility: "team".to_string(),
                owner_groups: vec!["plt-agents".to_string()],
            };
            mgr.write_default_band(&ws, &band).await.unwrap();

            // The child store reads None — no inheritance, ever.
            assert!(mgr.read_default_band(&child).await.unwrap().is_none());
            // The parent reads its own config.
            assert!(mgr.read_default_band(&ws).await.unwrap().is_some());

            // And the reverse: a child-scoped config is invisible to the parent.
            let child_band = WorkspaceDefaultBand {
                visibility: "team".to_string(),
                owner_groups: vec!["other-cohort".to_string()],
            };
            mgr.write_default_band(&child, &child_band).await.unwrap();
            let read_child = mgr.read_default_band(&child).await.unwrap().unwrap();
            assert_eq!(read_child.owner_groups, vec!["other-cohort".to_string()]);
        }

        #[tokio::test]
        async fn default_band_rejects_non_team_and_empty_cohort() {
            // ca989667: the grant is a COHORT band — "public" (world-visible)
            // and empty-cohort shapes are rejected at the write surface.
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();

            let public_band = WorkspaceDefaultBand {
                visibility: "public".to_string(),
                owner_groups: vec!["plt-agents".to_string()],
            };
            assert!(mgr.write_default_band(&ws, &public_band).await.is_err());

            let empty_cohort = WorkspaceDefaultBand {
                visibility: "team".to_string(),
                owner_groups: vec![],
            };
            assert!(mgr.write_default_band(&ws, &empty_cohort).await.is_err());

            // Nothing was written by the rejected attempts.
            assert!(mgr.read_default_band(&ws).await.unwrap().is_none());
        }

        #[tokio::test]
        async fn default_band_invalid_config_fails_toward_unconfigured() {
            // ca989667: a present-but-invalid config file is treated as
            // UNCONFIGURED (warn loud) — a broken policy file never widens
            // visibility and never silently changes the ruled default.
            let mgr = manager_with_dir().await;
            let ws = uuid::Uuid::new_v4().to_string();
            mgr.provision_instance(&ws, None).await.unwrap();
            let dir = mgr.instance_dir(&ws).await.unwrap();
            std::fs::write(dir.join("default_band.json"), b"{ not json").unwrap();
            assert!(mgr.read_default_band(&ws).await.unwrap().is_none());

            // A semantically-invalid band (public) on disk is also unconfigured.
            std::fs::write(
                dir.join("default_band.json"),
                br#"{"visibility":"public","owner_groups":["x"]}"#,
            )
            .unwrap();
            assert!(mgr.read_default_band(&ws).await.unwrap().is_none());
        }

        #[tokio::test]
        async fn default_band_requires_provisioned_instance() {
            // The config governs a REAL store, never a hypothetical one
            // (same provisioned-only rule as the request path, 44b13a5f).
            let mgr = manager_with_dir().await;
            let ghost = uuid::Uuid::new_v4().to_string();
            let band = WorkspaceDefaultBand {
                visibility: "team".to_string(),
                owner_groups: vec!["plt-agents".to_string()],
            };
            assert!(mgr.write_default_band(&ghost, &band).await.is_err());
        }
    }
}
