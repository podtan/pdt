//! SQLite implementation of AssetRepository

use std::collections::HashMap;

use chrono::Utc;
use sqlx::sqlite::SqlitePool;
use sqlx::ConnectOptions;
use uuid::Uuid;

use crate::error::{ApiError, Result};
use crate::models::{
    AddTagRequest, Asset, AuthContext, CreateAssetRequest, SearchIndexDrift, Tag,
    UpdateAssetRequest,
};
use crate::repository::traits::AssetRepository;

pub struct SqliteAssetRepository {
    pool: SqlitePool,
    /// THE ROUTE STATEMENT BUDGET (ADD596 — the CPO's ruling on the orphan
    /// class, shape (a) ONLY): the staleness route's COUNT/MAX statement
    /// runs on a DEDICATED connection with a sqlite progress handler that
    /// interrupts it once elapsed exceeds this budget. `None` = unbounded
    /// — the pre-cut behaviour, byte-identical (every construction site
    /// that does not opt in). Data, not in code: the value is the config
    /// key `PDT_STALENESS_STATEMENT_BUDGET_MS` (default 6,000), threaded
    /// here at construction so the statement site never carries a number.
    statement_budget: Option<std::time::Duration>,
    /// THE DEDICATED PROBE CONNECTION (the airtight half of the cure): a
    /// budgeted statement NEVER runs on a pooled connection. A pooled
    /// connection returns to the pool the moment its future is dropped —
    /// while the orphan statement is still walking — and a progress
    /// handler installed on it would outlive its statement: a stale armed
    /// deadline would fire on the NEXT unrelated statement that borrows
    /// that connection (an innocent read failing with SQLITE_INTERRUPT).
    /// Here the connection is TAKEN from this slot for the statement's
    /// life and PUT BACK only on a completed path; a dropped future drops
    /// the connection itself (the worker finishes the orphan — cut at the
    /// budget by the still-installed handler — then closes), so no stale
    /// handler can ever reach another statement. Lazily created from the
    /// pool's own connect options (the same pragmas); only when a budget
    /// is configured.
    probe_conn: std::sync::Mutex<Option<sqlx::sqlite::SqliteConnection>>,
}

/// The cursor clause kind for the shared search-page SQL builder — the
/// wire cursor is the keyset form ("updated_at|id"); the bare-id form is
/// the legacy fallback.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchCursorKind {
    None,
    Keyset,
    IdOnly,
}

/// The shared search WHERE clause — ONE source of truth for the filter
/// shape across `search`, `search_compact`, `search_authz_rows`,
/// `search_authz_rows_prefiltered`, AND the band-group COUNT aggregate
/// (`search_band_groups_prefiltered`, v0.3.81 — the count and the page
/// read the SAME match set by construction). Emits ` WHERE
/// a.deleted_at IS NULL` + the FTS subquery (when `fts`) + one covering
/// tag-EXISTS probe per tag filter + the cursor clause (when present).
#[doc(hidden)]
pub fn build_search_where(fts: bool, tag_filter_count: usize, cursor: SearchCursorKind) -> String {
    let mut sql = String::from(" WHERE a.deleted_at IS NULL");
    if fts {
        sql.push_str(
            " AND a.rowid IN (SELECT assets_fts.rowid FROM assets_fts WHERE assets_fts MATCH ?)",
        );
    }
    for _ in 0..tag_filter_count {
        sql.push_str(
            " AND EXISTS (SELECT 1 FROM tags t WHERE t.asset_id = a.id AND t.category = ? AND t.value = ?)",
        );
    }
    match cursor {
        SearchCursorKind::None => {}
        SearchCursorKind::Keyset => {
            sql.push_str(" AND (a.updated_at < ? OR (a.updated_at = ? AND a.id < ?))");
        }
        SearchCursorKind::IdOnly => sql.push_str(" AND a.id < ?"),
    }
    sql
}

/// The shared search FILTER-clause builder — ONE source of truth for the
/// WHERE shape across `search`, `search_compact`, `search_authz_rows`, and
/// `search_authz_rows_prefiltered`, and the surface the plan-pin IT
/// asserts against (issue 114616ac pin (a): the EXPLAIN regression pins
/// must exercise the SHIPPED SQL, never a test-local copy that can drift).
/// Emits: `SELECT {select_list} FROM assets a` + [`build_search_where`]
/// (the WHERE shape, shared with the band-group COUNT aggregate).
/// Callers append the prefilter (prefiltered pass only) via
/// `push_visibility_prefilter`, then the ORDER/LIMIT tail via
/// [`finish_search_order`].
#[doc(hidden)]
pub fn build_search_filter_sql(
    select_list: &str,
    fts: bool,
    tag_filter_count: usize,
    cursor: SearchCursorKind,
) -> String {
    let mut sql = format!("SELECT {select_list} FROM assets a");
    sql.push_str(&build_search_where(fts, tag_filter_count, cursor));
    sql
}

/// The shared search ORDER/LIMIT tail — the ordered-index walk shape the
/// plan pins assert (idx_assets_deleted_updated_id serves the sort; the
/// LIMIT bounds the walk). `with_limit=false` is the total-pass shape
/// (unbounded match set).
#[doc(hidden)]
pub fn finish_search_order(sql: &mut String, with_limit: bool) {
    sql.push_str(" ORDER BY a.updated_at DESC, a.id DESC");
    if with_limit {
        sql.push_str(" LIMIT ?");
    }
}

/// THE BAND-GROUP COUNT AGGREGATE's SQL (pdt v0.3.81; the covering-index
/// form v0.3.82) — the SHIPPED shape the plan pin asserts against (the
/// search_plan_pins_it law: never a test-local copy). `SELECT created_by ·
/// the auth_context band columns · each band category's FIRST-STORED tag
/// value (lowest rowid — the hydrator's storage order) · the seat flag ·
/// COUNT(*)` over the SAME match set as the materialized total pass
/// ([`build_search_where`] + the visibility prefilter), `GROUP BY` every
/// selected input. Binding order = string order: the seat ids (SELECT list)
/// → the fts text → the tag pairs → the prefilter's sub · keys ·
/// member-workspaces.
///
/// ★ THE BAND VALUES COME FROM ONE MATERIALIZED PASS, NOT PER-ROW PROBES
/// (pdt v0.3.101 — the slow-class cure, 787505b7's O(store) tell, paydar's
/// block-503 anatomy). The v0.3.81/v0.3.82 shape probed the tags table
/// THREE TIMES PER MATCHED ROW (status · asset_type · workspace, each a
/// correlated scalar subquery — v0.3.82 pinned them to the COVERING index
/// `idx_tags_asset_id_category_value` to kill the per-probe table read, but
/// the probe COUNT stayed O(rows)): 133k index descents on petit's 52k-row
/// hot store for a no-filter aggregate, ≈0.8 s of the request's 1.5 s warm —
/// to read 34 tag rows (the band categories are nearly EMPTY by data:
/// status 3 · workspace 31 · asset_type 0 of 247k tags). The cure INVERTS
/// the join: ONE materialized subquery (`MATERIALIZE band`) computes the
/// first-stored band value per asset ONCE — bounded by the band-category
/// tag count, NOT the store — and the aggregate LEFT JOINs it on asset_id
/// (an automatic covering index over the few materialized rows). Measured
/// on the live snapshot 2026-12-30: 1.5 s → 0.64 s warm, and the group set
/// is BYTE-IDENTICAL to the probe form (the equivalence pin). The
/// FIRST-STORED law is unchanged — the lowest rowid per (asset_id,
/// category), via `t.rowid = (SELECT MIN(t2.rowid) …)`; the pivot
/// `MAX(CASE WHEN category = … THEN value END)` picks that single row. The
/// plan is pinned to the materialized form (search_band_count_it): the
/// per-row correlated band probe is the regression the pin names, and the
/// v0.3.81 non-covering-probe table-read defect stays named a defect.
#[doc(hidden)]
pub fn build_search_band_groups_sql(
    fts: bool,
    tag_filter_count: usize,
    prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
    seat_count: usize,
) -> String {
    let seat_col = if seat_count == 0 {
        "0".to_string()
    } else {
        format!(
            "CASE WHEN a.id IN ({}) THEN 1 ELSE 0 END",
            vec!["?"; seat_count].join(",")
        )
    };
    // The band-category tag values, materialized ONCE (v0.3.101): the
    // first-stored (lowest rowid) value per (asset_id, category) for the
    // three band categories, pivoted to one row per asset. Bounded by the
    // band-category tag count, NOT the store size — the LEFT JOIN attaches
    // it to the matching rows by asset_id (an automatic covering index over
    // the few materialized rows). The subquery carries NO bindings (the
    // categories are literals), so the binding order is UNCHANGED from the
    // probe form: the seat ids (SELECT list) → the fts text → the tag pairs
    // → the prefilter's sub · keys · member-workspaces.
    let mut sql = format!(
        "SELECT a.created_by, a.visibility, a.confidentiality, a.owner_groups, \
         band.status_val, band.asset_type_val, band.workspace_val, \
         {seat_col}, COUNT(*) \
         FROM assets a \
         LEFT JOIN ( \
             SELECT t.asset_id, \
                 MAX(CASE WHEN t.category = 'status' THEN t.value END) AS status_val, \
                 MAX(CASE WHEN t.category = 'asset_type' THEN t.value END) AS asset_type_val, \
                 MAX(CASE WHEN t.category = 'workspace' THEN t.value END) AS workspace_val \
             FROM tags t INDEXED BY idx_tags_category_value_asset_id \
             WHERE t.category IN ('status', 'asset_type', 'workspace') \
               AND t.rowid = (SELECT MIN(t2.rowid) FROM tags t2 \
                              INDEXED BY idx_tags_asset_id_category_value \
                              WHERE t2.asset_id = t.asset_id AND t2.category = t.category) \
             GROUP BY t.asset_id \
         ) band ON band.asset_id = a.id{}",
        build_search_where(fts, tag_filter_count, SearchCursorKind::None)
    );
    if let Some(pf) = prefilter {
        SqliteAssetRepository::push_visibility_prefilter(&mut sql, pf);
    }
    sql.push_str(" GROUP BY 1, 2, 3, 4, 5, 6, 7, 8");
    sql
}

/// THE STALENESS AGGREGATE's SQL (pdt v0.3.84; nghr 24dbb1dd — Kavosh's
/// finding: the route was O(store) BY PLAN) — the SHIPPED shape the plan
/// pin asserts against (the search_plan_pins_it law: never a test-local
/// copy). `SELECT COUNT(*), MAX(a.updated_at)` over the caller-visible
/// conservative superset; the visibility prefilter appended when present.
///
/// ★ THE TAG FILTERS ARE A SEMI-JOIN FROM THE TAG-DRIVING COVERING INDEX
/// (`a.id IN (SELECT t.asset_id FROM tags t INDEXED BY
/// idx_tags_category_value_asset_id WHERE t.category = ? AND t.value = ?)`
/// — migration 006), NOT the search WHERE's per-row EXISTS probe. The
/// EXISTS form made `assets` the outer loop with ONE tags-index descent
/// PER LIVE ROW PER FILTER: N_live × N_filters random seeks (≈98k on
/// petit's hot store per probe) whatever the filter's selectivity — the
/// route's 1.9–30 s tail under the box's IO pressure, and the consumer
/// chain behind it (payam's census-reconcile self-check failing closed per
/// mailbox). The IN form materializes each filter's id set ONCE from a
/// sequential covering-index range (the hot mailbox's two filters: 13.3 s
/// cold on the old non-covering index → 81 ms first / 60 ms warm with 006),
/// keeps the live-set covering index as the outer loop, and tests each row
/// against that set in memory. The matched rows' prefilter reads remain
/// (the visibility contract's own cost — the aggregate's floor, measured
/// 120–350 ms warm for the hot mailbox's 9.3k rows). The search page's
/// EXISTS form is untouched: a bounded page stops the ordered walk early,
/// so its probes ARE bounded — the unbounded aggregate is the form that
/// needed the semi-join. Binding order is UNCHANGED from the EXISTS form
/// (the fts text → the tag pairs → the prefilter's sub · keys ·
/// member-workspaces): the clauses keep their WHERE positions.
#[doc(hidden)]
pub fn build_staleness_probe_sql(
    fts: bool,
    tag_filter_count: usize,
    prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
) -> String {
    let mut sql =
        String::from("SELECT COUNT(*), MAX(a.updated_at) FROM assets a WHERE a.deleted_at IS NULL");
    if fts {
        sql.push_str(
            " AND a.rowid IN (SELECT assets_fts.rowid FROM assets_fts WHERE assets_fts MATCH ?)",
        );
    }
    for _ in 0..tag_filter_count {
        sql.push_str(
            " AND a.id IN (SELECT t.asset_id FROM tags t INDEXED BY idx_tags_category_value_asset_id \
             WHERE t.category = ? AND t.value = ?)",
        );
    }
    if let Some(pf) = prefilter {
        SqliteAssetRepository::push_visibility_prefilter(&mut sql, pf);
    }
    sql
}

/// THE ROUTE STATEMENT BUDGET (ADD596) — the progress handler's install
/// and removal, and the interrupt's discriminator.
///
/// The ONE interrupt path sqlx-sqlite 0.8.6 exposes is sqlite's progress
/// handler (`set_progress_handler`): the callback returns `false` → the
/// statement is abandoned at that opcode boundary. The closure is
/// SELF-DISARMING: it fires exactly once (the first invocation past the
/// budget) and returns `true` forever after — a handler that outlives its
/// statement (a dropped future returns the connection to the pool before
/// the removal runs) can never interrupt a LATER statement on that pooled
/// connection. The removal below is the normal path's cleanup; the
/// self-disarm is the dropped-future path's guard. Both are load-bearing.
///
/// `num_ops` = the approximate VM instructions between invocations
/// (sqlite3_progress_handler's own contract). 1,000 keeps the abort
/// latency opcode-granular (the CPO's margin names exactly this term)
/// while the callback's cost stays a rounding error on a COUNT/MAX walk.
const STATEMENT_BUDGET_PROGRESS_OPS: i32 = 1_000;

/// Install the budget handler on a dedicated connection (the caller holds
/// it for the statement's life — the pool never lends it out mid-walk).
/// `armed` is the DROP GUARD's flag: the closure consults it on every
/// invocation, so a handler that outlives its statement (a dropped future
/// returns the connection to the pool before the removal runs) is INERT —
/// disarmed by the guard's Drop, which cannot await the handle lock.
async fn install_statement_budget(
    conn: &mut sqlx::sqlite::SqliteConnection,
    started: std::time::Instant,
    budget: std::time::Duration,
) -> Result<()> {
    let mut handle = conn
        .lock_handle()
        .await
        .map_err(|e| ApiError::Internal(format!("statement budget lock: {e}")))?;
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fired_in_cb = std::sync::Arc::clone(&fired);
    handle.set_progress_handler(STATEMENT_BUDGET_PROGRESS_OPS, move || {
        if fired_in_cb.load(std::sync::atomic::Ordering::Relaxed) {
            return true; // already fired — never interrupt a later statement
        }
        if started.elapsed() < budget {
            return true; // under the budget — continue
        }
        fired_in_cb.store(true, std::sync::atomic::Ordering::Relaxed);
        false // interrupt THIS statement
    });
    Ok(())
}

/// Remove the budget handler — called on every COMPLETED path so a pooled
/// connection never carries a stale deadline into its next statement.
async fn remove_statement_budget(conn: &mut sqlx::sqlite::SqliteConnection) -> Result<()> {
    let mut handle = conn
        .lock_handle()
        .await
        .map_err(|e| ApiError::Internal(format!("statement budget unlock: {e}")))?;
    handle.remove_progress_handler();
    Ok(())
}

/// The interrupt's discriminator: sqlite abandons a progress-handler-
/// interrupted statement with SQLITE_INTERRUPT (9) — the code the driver
/// surfaces verbatim. Any other database error is NOT a budget cut and
/// must keep its own class (a lying "budget exhausted" over a genuine
/// defect would be the silent class in a new costume).
fn is_statement_interrupt(err: &sqlx::Error) -> bool {
    match err.as_database_error() {
        Some(db) => db.code().as_deref() == Some("9"),
        None => false,
    }
}

/// The exclusive upper bound of a canonical-id prefix's BINARY range — the
/// prefix with its LAST byte incremented (`…4751` → `…4752`; a trailing `9`
/// → `:` and `f` → `g`, neither a character of a canonical id). Under
/// BINARY comparison `[p, p⁺)` is EXACTLY the set of strings that begin
/// with `p`: any such string agrees with `p⁺` on every byte but the last of
/// `p`, where it carries that byte — smaller; any string differing earlier
/// is below `p` or above `p⁺`. The probe always ends in an ASCII hex digit
/// (`is_hex_prefix_shape` + the re-dash at 8/12/16/20 put the dashes
/// BEFORE digits), so the increment never leaves ASCII.
#[doc(hidden)]
pub fn prefix_range_upper_bound(lower: &str) -> Option<String> {
    let mut upper = lower.to_string();
    let last = upper.pop()?;
    upper.push((last as u8 + 1) as char);
    Some(upper)
}

/// The hex-prefix read lane's SQL (pdt v0.3.84) — the SHIPPED shape the
/// plan pin asserts against (never a test-local copy): the BINARY id range
/// is the INNER query (its only indexable predicate → the primary key's
/// covering range), each candidate is sought by id in the outer loop, the
/// row read once, the LIMIT bounding the walk. See `get_by_id_prefix`.
#[doc(hidden)]
pub fn build_prefix_range_sql() -> &'static str {
    "SELECT a.id, a.title, a.content, a.created_at, a.updated_at, a.last_activity_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups
     FROM (SELECT id FROM assets WHERE id >= ? AND id < ?) s
     CROSS JOIN assets a ON a.id = s.id
     WHERE a.deleted_at IS NULL ORDER BY a.id LIMIT 51"
}

impl SqliteAssetRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            statement_budget: None,
            probe_conn: std::sync::Mutex::new(None),
        }
    }

    /// THE BUDGETED FORM (ADD596): the staleness route's statement budget
    /// — `None` = unbounded (the pre-cut wire, byte-identical). The
    /// production construction sites pass the config key's value; every
    /// other site (tests, the mongodb arm) stays unbounded.
    pub fn with_statement_budget(pool: SqlitePool, budget: Option<std::time::Duration>) -> Self {
        Self {
            pool,
            statement_budget: budget,
            probe_conn: std::sync::Mutex::new(None),
        }
    }

    /// The route statement budget this repository serves (the disclosed
    /// value — `None` when unbounded).
    #[doc(hidden)]
    pub fn statement_budget(&self) -> Option<std::time::Duration> {
        self.statement_budget
    }

    /// Take the dedicated probe connection (creating it from the pool's
    /// own connect options on first use — the same pragmas, never a second
    /// configuration source). `None` while another probe holds it: the
    /// caller falls back to a FRESH dedicated connection (two probes never
    /// share a handler, and neither ever touches the pool).
    fn take_probe_conn(&self) -> Option<sqlx::sqlite::SqliteConnection> {
        self.probe_conn.lock().expect("probe conn mutex").take()
    }

    /// Put the probe connection back (completed paths only).
    fn return_probe_conn(&self, conn: sqlx::sqlite::SqliteConnection) {
        *self.probe_conn.lock().expect("probe conn mutex") = Some(conn);
    }

    /// The conservative visibility prefilter clause (LEG 2, 787505b7) —
    /// shared by the two prefiltered authz-rows passes. A row survives the
    /// prefilter iff it COULD match a Cedar View permit arm:
    ///   1. `visibility IS NULL` — grandfathered (no auth_context): the
    ///      no-visibility-attr permit allows every authenticated caller;
    ///   2. `visibility IN ('public','org')` — the public/org permits;
    ///   3. `created_by = :sub` — the ownership permit has NO visibility
    ///      condition (the creator sees the row under every visibility);
    ///   4. (LEG 3, da08eead) `visibility = 'team'` when the caller is a
    ///      WORKSPACE MEMBER of the instance chain (`team_pass_all`) — the
    ///      team-visibility BASE arm (visibility=team = the workspace
    ///      member set resolved at read time) makes every team row
    ///      potentially visible without any band overlap.
    ///   5. `owner_groups` overlaps the caller's team-match keys — the
    ///      team permit (groups ∪ sub ∪ spn keys, entity.rs) — probed via
    ///      the `asset_owner_groups` side table (migration 004, the
    ///      tags-pattern semi-join; the per-row `json_each(a.owner_groups)`
    ///      TVF it replaced is structurally unindexable and WAS the
    ///      abfe48c6 slow-statement family). The base-row
    ///      `json_valid` guard stays: side-table drift (a derived-data
    ///      class, efc67d06's) can only DROP a row from the prefiltered
    ///      pass, never widen it — the conservative contract holds under
    ///      drift in either direction.
    ///   6. (ADD556, the workspace-share law) the row carries a
    ///      `workspace` tag whose value is one of the caller's SEAT
    ///      workspaces (`member_workspaces`) — the member arm admits View
    ///      on the workspace's OWN children at the Cedar layer, so the SQL
    ///      pass must keep those rows (a band-carrying child — the
    ///      born-empty '' form included — is otherwise dropped HERE and
    ///      the lying-empty survives in listings; born-empty NULL-form
    ///      rows ride arm 1). Probed via the `tags` table
    ///      (idx_tags_asset_id_category_value covers the semi-join).
    ///      Appended ONLY when the seat set is non-empty: the zero-seat
    ///      path keeps today's clause bytes and binding count. Cedar stays
    ///      the authority; the clause stays conservative (keeps rows Cedar
    ///      may deny, never drops one it admits).
    /// The clause is CONSERVATIVE by construction: it can keep rows Cedar
    /// denies (e.g. a private row with an overlapping owner_groups), never
    /// drop a row Cedar allows — the batch-Cedar filter downstream stays
    /// the authority. `json_valid` guards the aggregate against a
    /// malformed owner_groups blob (hydrate treats those as empty; the
    /// prefilter neither crashes nor widens on them). Bindings, in clause
    /// order: sub, keys-JSON, [member-workspaces-JSON when non-empty].
    #[doc(hidden)]
    pub fn push_visibility_prefilter(
        query_str: &mut String,
        _prefilter: &crate::repository::traits::VisibilityPrefilter,
    ) {
        // THE ARM ORDER (v0.3.104): the cheap COLUMN arms (NULL / public /
        // org / created_by / team) precede the expensive band arm. SQLite
        // evaluates an OR chain left to right and short-circuits on the
        // first TRUE term; the band arm carries an EXISTS subquery, so the
        // OR-optimization never rewrites the chain and every row that
        // REACHES it pays `json_valid` + the `aog` probe. On the live ROOT
        // store 85% of the rows are team rows — a `team_pass_all` caller
        // (a workspace member) answers them at the team arm instead: the
        // clause 131 ms → 45 ms on the 52,390-row snapshot, the SAME count
        // (OR-commutative). The non-member form has no team arm and is
        // unchanged by this order. The BINDING order is untouched — the
        // team arm binds nothing (sub, keys-JSON, [member-workspaces ×2]).
        query_str.push_str(
            " AND (a.visibility IS NULL OR a.visibility IN ('public','org') OR a.created_by = ?",
        );
        // LEG 3 base arm: team rows survive the SQL pass for workspace
        // members (binds nothing — the bindings below are unchanged).
        if _prefilter.team_pass_all {
            query_str.push_str(" OR a.visibility = 'team'");
        }
        query_str.push_str(
            " OR (a.owner_groups IS NOT NULL AND json_valid(a.owner_groups) \
             AND EXISTS (SELECT 1 FROM asset_owner_groups aog \
             WHERE aog.asset_id = a.id \
             AND aog.group_value IN (SELECT value FROM json_each(?))))",
        );
        // ADD556 member arm: workspace-tagged rows survive for seat
        // holders (binding: the member-workspaces JSON — LAST, after the
        // keys-JSON binding; the arm is appended only when the set is
        // non-empty so the binding count always matches the clause).
        // v0.3.81 — THE PER-ASSET SEAT ARM (80bf2bf1) joins it: the seat
        // workspace's OWN row (a.id ∈ the seat set) is View-permitted to a
        // seat holder through the member flag (the ROOT-store case — the
        // team permit with workspace_member=true), so the SQL pass must
        // keep it too; without this arm the workspace row was openable by
        // id yet ABSENT from every listing/search and from the total for a
        // plain seat holder (found by the band-count equivalence pin). The
        // SAME member-workspaces JSON binds TWICE (the id arm, then the
        // tag arm) — conservative: the superset only grows.
        if !_prefilter.member_workspaces.is_empty() {
            query_str.push_str(
                " OR a.id IN (SELECT value FROM json_each(?)) \
                 OR EXISTS (SELECT 1 FROM tags t WHERE t.asset_id = a.id \
                 AND t.category = 'workspace' \
                 AND t.value IN (SELECT value FROM json_each(?)))",
            );
        }
        query_str.push_str(")");
    }

    /// The ADD556 member-workspaces binding — the JSON array form of the
    /// seat set, `None` when empty (the clause arm is absent then; the
    /// binding count must always match the clause). Shared by the
    /// prefiltered passes so the binding order stays clause-locked.
    /// v0.3.81: the arm binds the JSON TWICE (the per-asset seat-id arm,
    /// then the workspace-tag arm) — every caller binds it `.bind(mw).bind(mw)`.
    #[doc(hidden)]
    pub fn member_workspaces_binding(
        pf: &crate::repository::traits::VisibilityPrefilter,
    ) -> crate::error::Result<Option<String>> {
        if pf.member_workspaces.is_empty() {
            return Ok(None);
        }
        serde_json::to_string(&pf.member_workspaces)
            .map(Some)
            .map_err(|e| {
                crate::error::ApiError::Internal(format!("prefilter member workspaces: {e}"))
            })
    }

    /// Read-only handle to the backing pool — the reconcile tests simulate
    /// trigger-bypassing drift (the exact class the reconcile contract
    /// catches), which needs direct SQL alongside the repository calls.
    pub fn pool_handle(&self) -> &SqlitePool {
        &self.pool
    }

    /// Hydrate an Asset from the base row + tags + metadata.
    async fn hydrate_asset(&self, row: &AssetRow) -> Result<Asset> {
        // Load tags
        let tag_rows: Vec<TagRow> = sqlx::query_as::<_, TagRow>(
            "SELECT id, category, value, added_by, added_at FROM tags WHERE asset_id = ?",
        )
        .bind(&row.id)
        .fetch_all(&self.pool)
        .await?;

        let tags: Vec<Tag> = tag_rows
            .into_iter()
            .map(|t| Tag {
                id: t.id,
                category: t.category,
                value: t.value,
                added_by: t.added_by,
                added_at: parse_datetime(&t.added_at),
            })
            .collect();

        // Load metadata
        let meta_rows: Vec<MetadataRow> = sqlx::query_as::<_, MetadataRow>(
            "SELECT key, value_json FROM asset_metadata WHERE asset_id = ?",
        )
        .bind(&row.id)
        .fetch_all(&self.pool)
        .await?;

        let metadata: HashMap<String, serde_json::Value> = meta_rows
            .into_iter()
            .filter_map(|m| serde_json::from_str(&m.value_json).ok().map(|v| (m.key, v)))
            .collect();

        // Build auth_context from flattened columns
        let auth_context = if row.visibility.is_some()
            || row.confidentiality.is_some()
            || row.owner_groups.is_some()
        {
            Some(AuthContext {
                visibility: row.visibility.clone().unwrap_or_default(),
                owner_groups: row
                    .owner_groups
                    .as_ref()
                    .and_then(|g| serde_json::from_str(g).ok())
                    .unwrap_or_default(),
                confidentiality: row.confidentiality.clone().unwrap_or_default(),
            })
        } else {
            None
        };

        Ok(Asset {
            id: row.id.clone(),
            title: row.title.clone(),
            content: row.content.clone(),
            tags,
            metadata,
            created_at: parse_datetime(&row.created_at),
            updated_at: parse_datetime(&row.updated_at),
            // Absent on every pre-cut row — readers coalesce to updated_at.
            last_activity_at: row.last_activity_at.as_ref().map(|s| parse_datetime(s)),
            created_by: row.created_by.clone(),
            updated_by: row.updated_by.clone(),
            deleted_at: row.deleted_at.as_ref().map(|s| parse_datetime(s)),
            auth_context,
        })
    }

    async fn hydrate_assets(&self, rows: Vec<AssetRow>) -> Result<Vec<Asset>> {
        let mut assets = Vec::with_capacity(rows.len());
        for row in rows {
            assets.push(self.hydrate_asset(&row).await?);
        }
        Ok(assets)
    }

    /// Hydrate compact-page rows (no content column — content stays None;
    /// the caller fetches bodies for the visible page via `get_contents`).
    async fn hydrate_compact_assets(&self, rows: Vec<AssetCompactRow>) -> Result<Vec<Asset>> {
        let mut assets = Vec::with_capacity(rows.len());
        for row in &rows {
            // Load tags
            let tag_rows: Vec<TagRow> = sqlx::query_as::<_, TagRow>(
                "SELECT id, category, value, added_by, added_at FROM tags WHERE asset_id = ?",
            )
            .bind(&row.id)
            .fetch_all(&self.pool)
            .await?;

            let tags = tag_rows.into_iter().map(tag_row_to_tag).collect();
            assets.push(compact_row_to_asset(row, tags));
        }
        Ok(assets)
    }

    /// Full-set hydration with BATCHED tag loading — the page hydration's
    /// per-row tag SELECT is N+1, acceptable at ≤limit rows but not at
    /// full-match-set size (the post-filter total pass runs it over every
    /// match, store-sized for a q-less search — issue 00318672). One chunked
    /// `IN` query per 500 assets keeps it O(store/500) round-trips.
    /// v0.3.81 — TWO CURES, found by the band-count equivalence pin:
    /// (1) the chunk ids are now BOUND. Since 00318672 the `IN (?,?,…)`
    /// list was built from `ids` but never bound — every placeholder read
    /// as NULL, the query matched NOTHING, and every total-pass asset was
    /// hydrated TAG-LESS (the honest total held only while no View verdict
    /// read a tag; since ADD556's workspace-share arm a seat holder's total
    /// undercounted the shared children the page itself served).
    /// (2) the tag order is EXPLICIT storage order (`asset_id, rowid`) —
    /// the band-group COUNT aggregate picks each band category's
    /// FIRST-STORED value by the same rule (lowest rowid), so a row with
    /// duplicate band-category tags builds the same Cedar entity on both
    /// paths regardless of which tags index the planner chooses.
    async fn hydrate_compact_assets_batched(
        &self,
        rows: Vec<AssetCompactRow>,
    ) -> Result<Vec<Asset>> {
        const CHUNK: usize = 500;
        let mut tags_by_asset: HashMap<String, Vec<Tag>> = HashMap::new();
        for chunk in rows.chunks(CHUNK) {
            let ids: Vec<&str> = chunk.iter().map(|r| r.id.as_str()).collect();
            let placeholders = vec!["?"; ids.len()].join(",");
            let sql = format!(
                "SELECT asset_id, id, category, value, added_by, added_at \
                 FROM tags WHERE asset_id IN ({placeholders}) ORDER BY asset_id, rowid"
            );
            let mut q = sqlx::query_as::<_, (String, String, String, String, String, String)>(&sql);
            for id in &ids {
                q = q.bind(*id);
            }
            let tag_rows = q.fetch_all(&self.pool).await?;
            for tr in tag_rows {
                tags_by_asset.entry(tr.0).or_default().push(Tag {
                    id: tr.1,
                    category: tr.2,
                    value: tr.3,
                    added_by: tr.4,
                    added_at: parse_datetime(&tr.5),
                });
            }
        }
        Ok(rows
            .iter()
            .map(|row| {
                let tags = tags_by_asset.remove(&row.id).unwrap_or_default();
                compact_row_to_asset(row, tags)
            })
            .collect())
    }
}

/// Pure row→Asset construction shared by both compact hydrators (the per-row
/// page hydrator and the batched full-set hydrator) — one place for the
/// auth_context reconstruction so the two cannot drift.
fn compact_row_to_asset(row: &AssetCompactRow, tags: Vec<Tag>) -> Asset {
    // Compact path carries no metadata (the compact response shape
    // has no metadata field).
    let metadata: HashMap<String, serde_json::Value> = HashMap::new();

    // The band columns → auth_context (the ONE reconstruction site —
    // shared with the band-group representative, v0.3.81).
    let auth_context = crate::models::auth_context_from_band_columns(
        row.visibility.clone(),
        row.confidentiality.clone(),
        row.owner_groups.clone(),
    );

    Asset {
        id: row.id.clone(),
        title: row.title.clone(),
        content: None,
        tags,
        metadata,
        created_at: parse_datetime(&row.created_at),
        updated_at: parse_datetime(&row.updated_at),
        // The compact lane serves the activity clock (v0.3.73) — the
        // column was read since v0.3.72 but mapped to None here, which
        // forced every list consumer sorting on activity into a per-row
        // read (the 787505b7 fan-out class). NULL stays None: never a
        // fabricated copy of `updated_at`.
        last_activity_at: row.last_activity_at.as_ref().map(|s| parse_datetime(s)),
        created_by: row.created_by.clone(),
        updated_by: row.updated_by.clone(),
        deleted_at: row.deleted_at.as_ref().map(|s| parse_datetime(s)),
        auth_context,
    }
}

fn tag_row_to_tag(t: TagRow) -> Tag {
    Tag {
        id: t.id,
        category: t.category,
        value: t.value,
        added_by: t.added_by,
        added_at: parse_datetime(&t.added_at),
    }
}

/// Reduce a raw user search string to a safe FTS5 MATCH expression.
///
/// Every non-alphanumeric-separated token is emitted as a double-quoted FTS5
/// phrase (adjacent phrases = implicit AND). This strips ALL FTS5 query
/// syntax from user input — column filters (`token:` → `no such column:`
/// failures), boolean operators, NEAR, `*` prefixes, parentheses — while
/// preserving plain multi-word matching. `char::is_alphanumeric` is
/// unicode-aware, so Persian and other non-ASCII titles stay searchable.
/// Quoted tokens can never contain a quote (the splitter removes them), so
/// no escaping is needed. Empty/whitespace/symbol-only input yields an empty
/// string; the caller skips the MATCH clause entirely in that case.
fn build_fts_match_query(raw: &str) -> String {
    raw.split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| format!("\"{}\"", t))
        .collect::<Vec<_>>()
        .join(" ")
}

#[async_trait::async_trait]
impl AssetRepository for SqliteAssetRepository {
    async fn create(&self, request: CreateAssetRequest, user_id: &str) -> Result<Asset> {
        let now = Utc::now();
        let id = Uuid::new_v4().to_string();
        let auth_ctx = request
            .auth_context
            .or_else(|| Some(AuthContext::default()));

        // Insert asset row
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&request.title)
        .bind(&request.content)
        .bind(now.to_rfc3339())
        .bind(now.to_rfc3339())
        .bind(user_id)
        .bind(user_id)
        .bind(auth_ctx.as_ref().map(|c| c.visibility.clone()).unwrap_or_default())
        .bind(auth_ctx.as_ref().map(|c| c.confidentiality.clone()).unwrap_or_default())
        .bind(auth_ctx.as_ref().map(|c| serde_json::to_string(&c.owner_groups).unwrap_or_default()))
        .execute(&self.pool)
        .await?;

        // Insert tags
        for tag_req in &request.tags {
            let tag_id = Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO tags (id, asset_id, category, value, added_by, added_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&tag_id)
            .bind(&id)
            .bind(&tag_req.category)
            .bind(&tag_req.value)
            .bind(user_id)
            .bind(now.to_rfc3339())
            .execute(&self.pool)
            .await?;
        }

        // Insert metadata
        for (key, value) in &request.metadata {
            let value_json = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
            sqlx::query("INSERT INTO asset_metadata (asset_id, key, value_json) VALUES (?, ?, ?)")
                .bind(&id)
                .bind(key)
                .bind(&value_json)
                .execute(&self.pool)
                .await?;
        }

        // Re-fetch the created asset
        self.get_by_id(&id).await
    }

    async fn get_by_id(&self, id: &str) -> Result<Asset> {
        let row = sqlx::query_as::<_, AssetRow>(
            "SELECT id, title, content, created_at, updated_at, last_activity_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups
             FROM assets WHERE id = ? AND deleted_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| ApiError::GenericDatabase(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("Asset not found: {}", id)))?;

        self.hydrate_asset(&row).await
    }

    /// The hex-prefix read lane (issue e9478d91's unique-prefix resolution;
    /// the service re-dashes and shape-guards the probe before this). pdt
    /// v0.3.84 (nghr 24dbb1dd, the sibling datum): a BINARY RANGE on the
    /// canonical stored form, isolated in a driving subquery — NOT a LIKE
    /// pattern. `id LIKE 'p%'` cannot be served by the id index (LIKE is
    /// case-insensitive by default, so the planner's only indexed path was
    /// a covering-index walk of the WHOLE live set with a LIKE test per row:
    /// 4,886 ms for one 8-hex prefix on petit's hot store, against 11–55 ms
    /// for a full-id seek in the same minute). The naive `id >= p AND id <
    /// p⁺` is hijacked the same way — the planner prefers an index-only
    /// live-set scan whenever `deleted_at` sits in the WHERE — so the range
    /// is the INNER query (its only indexable predicate is the id range →
    /// the primary key's covering range) and the outer loop seeks each
    /// candidate by id, reading the row once, stopping at the LIMIT.
    /// Case: the caller's input is normalized to the canonical lowercase
    /// form (the LIKE's case-insensitivity was the contract; the stored ids
    /// are lowercase — the full-id seek already compares BINARY after the
    /// same normalization, and the live census of 2026-12-26 found 0
    /// uppercase-stored ids). An empty probe keeps the LIKE form's answer
    /// (every live row, the same cap) — the service never sends one.
    async fn get_by_id_prefix(&self, prefix: &str) -> Result<Vec<Asset>> {
        let lower = prefix.to_ascii_lowercase();
        // An empty prefix matched EVERY id under the LIKE form (`LIKE '%'`);
        // the service's shape guard never sends one, but the repository
        // method's answer must not move by accident — the unbounded walk
        // (id order, the same cap) is that same answer.
        let Some(upper) = prefix_range_upper_bound(&lower) else {
            let rows = sqlx::query_as::<_, AssetRow>(
                "SELECT id, title, content, created_at, updated_at, last_activity_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups
                 FROM assets WHERE deleted_at IS NULL ORDER BY id LIMIT 51",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;
            return self.hydrate_assets(rows).await;
        };
        let rows = sqlx::query_as::<_, AssetRow>(build_prefix_range_sql())
            .bind(&lower)
            .bind(&upper)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;

        self.hydrate_assets(rows).await
    }

    async fn update(&self, id: &str, request: UpdateAssetRequest, user_id: &str) -> Result<Asset> {
        let now = Utc::now().to_rfc3339();

        // Verify exists and not deleted
        let existing = self.get_by_id(id).await?;

        // ONE transaction: title + content + metadata + updated_at bump
        // (issue b32a486b). The metadata replace is DELETE-then-INSERT —
        // across separate pooled connections two concurrent updates
        // interleave (one writer's DELETE lands after the other's INSERTs
        // and silently reverts it — the lost-update class the Eynak leaf
        // heartbeats hit). The transaction serializes writers and commits
        // or rolls the whole update back together.
        //
        // BEGIN IMMEDIATE (SQLx db-locked class, paydar's 3-event datum
        // 2026-11-30): a deferred BEGIN whose first statement is a write can
        // fail with an IMMEDIATE, non-waitable SQLITE_BUSY (the WAL
        // snapshot-upgrade conflict — sqlite3_busy_timeout() never applies,
        // hence the 2–3 ms fast-fail 500s). IMMEDIATE acquires the write
        // lock at BEGIN under the busy handler, so contention waits instead
        // of fast-failing. All three write txs in this repo are write-first
        // with their pre-check reads OUTSIDE the tx, so the flip is
        // semantics-preserving: same serialization, strictly earlier lock
        // acquisition, no read snapshot to invalidate.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        // Update title
        if let Some(ref title) = request.title {
            sqlx::query("UPDATE assets SET title = ?, updated_at = ?, updated_by = ? WHERE id = ? AND deleted_at IS NULL")
                .bind(title)
                .bind(&now)
                .bind(user_id)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }

        // Update content
        if let Some(ref content) = request.content {
            sqlx::query("UPDATE assets SET content = ?, updated_at = ?, updated_by = ? WHERE id = ? AND deleted_at IS NULL")
                .bind(content)
                .bind(&now)
                .bind(user_id)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }

        // Update metadata
        if let Some(ref metadata) = request.metadata {
            // Clear existing metadata
            sqlx::query("DELETE FROM asset_metadata WHERE asset_id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;

            // Insert new metadata
            for (key, value) in metadata {
                let value_json =
                    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
                sqlx::query(
                    "INSERT INTO asset_metadata (asset_id, key, value_json) VALUES (?, ?, ?)",
                )
                .bind(id)
                .bind(key)
                .bind(&value_json)
                .execute(&mut *tx)
                .await?;
            }

            sqlx::query("UPDATE assets SET updated_at = ?, updated_by = ? WHERE id = ? AND deleted_at IS NULL")
                .bind(&now)
                .bind(user_id)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }

        // If nothing was set, just bump updated_at
        if request.title.is_none() && request.content.is_none() && request.metadata.is_none() {
            sqlx::query("UPDATE assets SET updated_at = ?, updated_by = ? WHERE id = ? AND deleted_at IS NULL")
                .bind(&now)
                .bind(user_id)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;

        self.get_by_id(id).await
    }

    /// Merge metadata keys — UPSERT per key in ONE transaction (issue
    /// a5daf31d). Never a full-map replace: the keys the caller does not
    /// send are untouched, so a concurrent writer's keys survive. The
    /// (asset_id, key) primary key makes the upsert exact.
    async fn merge_metadata(
        &self,
        id: &str,
        metadata: &HashMap<String, serde_json::Value>,
        user_id: &str,
    ) -> Result<Asset> {
        let now = Utc::now().to_rfc3339();

        // Verify exists and not deleted (get_by_id errors on absence)
        self.get_by_id(id).await?;

        // BEGIN IMMEDIATE — see update() for the db-locked rationale
        // (write-first tx, pre-checks outside; waits under the busy handler
        // instead of fast-failing the snapshot upgrade).
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        for (key, value) in metadata {
            let value_json = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
            sqlx::query(
                "INSERT INTO asset_metadata (asset_id, key, value_json) VALUES (?, ?, ?) \
                 ON CONFLICT(asset_id, key) DO UPDATE SET value_json = excluded.value_json",
            )
            .bind(id)
            .bind(key)
            .bind(&value_json)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "UPDATE assets SET updated_at = ?, updated_by = ? WHERE id = ? AND deleted_at IS NULL",
        )
        .bind(&now)
        .bind(user_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.get_by_id(id).await
    }

    async fn soft_delete(&self, id: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let result =
            sqlx::query("UPDATE assets SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL")
                .bind(&now)
                .bind(id)
                .execute(&self.pool)
                .await?;

        if result.rows_affected() == 0 {
            return Err(ApiError::NotFound(format!("Asset not found: {}", id)));
        }

        Ok(())
    }

    async fn list(
        &self,
        limit: i64,
        cursor: Option<&str>,
        asset_type_tag: Option<&str>,
        sort_by: &str,
        order: &str,
    ) -> Result<(Vec<Asset>, Option<String>)> {
        let sort_field = match sort_by {
            "created_at" => "created_at",
            _ => "updated_at",
        };

        let sort_order = if order.eq_ignore_ascii_case("asc") {
            "ASC"
        } else {
            "DESC"
        };

        let comparator = if sort_order == "DESC" { "<" } else { ">" };

        // Build query dynamically
        let mut query_str = format!(
            "SELECT a.id, a.title, a.content, a.created_at, a.updated_at, a.last_activity_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups
             FROM assets a
             WHERE a.deleted_at IS NULL"
        );

        // Filter by asset type tag
        if asset_type_tag.is_some() {
            query_str.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM tags t WHERE t.asset_id = a.id AND t.category = 'asset_type' AND t.value = ?)")
            );
        }

        // Cursor pagination
        if let Some(c) = cursor {
            if let Some((date_str, id_part)) = c.split_once('|') {
                query_str.push_str(&format!(
                    " AND (a.{sf} {cmp} ? OR (a.{sf} = ? AND a.id {cmp} ?))",
                    sf = sort_field,
                    cmp = comparator
                ));
                // We'll bind date_str, date_str, id_part
            } else {
                query_str.push_str(&format!(" AND a.id {} ?", comparator));
            }
        }

        query_str.push_str(&format!(
            " ORDER BY a.{} {}, a.id {} LIMIT ?",
            sort_field, sort_order, sort_order
        ));

        let mut q = sqlx::query_as::<_, AssetRow>(&query_str);

        if let Some(at) = asset_type_tag {
            q = q.bind(at);
        }

        if let Some(c) = cursor {
            if let Some((date_str, id_part)) = c.split_once('|') {
                q = q.bind(date_str).bind(date_str).bind(id_part);
            } else {
                q = q.bind(c);
            }
        }

        let rows = q.bind(limit + 1).fetch_all(&self.pool).await?;

        let assets = self.hydrate_assets(rows).await?;

        let next_cursor = if assets.len() > limit as usize {
            let assets = &assets[..limit as usize];
            assets.last().map(|a| {
                let date_val = if sort_field == "created_at" {
                    a.created_at.to_rfc3339()
                } else {
                    a.updated_at.to_rfc3339()
                };
                format!("{}|{}", date_val, a.id)
            })
        } else {
            None
        };

        // Trim to limit
        let assets = if assets.len() > limit as usize {
            assets[..limit as usize].to_vec()
        } else {
            assets
        };

        Ok((assets, next_cursor))
    }

    async fn search(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<Asset>, Option<String>)> {
        // Full-text search via FTS5. The user string is reduced to quoted
        // phrases BEFORE binding (see build_fts_match_query): FTS5 parses the
        // MATCH string as an expression, where a bare `token:` reads as a
        // column filter and fails the whole request with `no such column:
        // <token>` (SQLx code 1) — the Sep 7-8 prod incident (5 events, 3
        // seats: hyphenated, multi-word, and numeric queries all 500'd).
        // The SQL parameter binding was always safe; the FTS5 expression was
        // not.
        let fts_query: Option<String> = query
            .filter(|q| !q.is_empty())
            .map(build_fts_match_query)
            .filter(|q| !q.is_empty());

        // Build query via the SHARED builder — the plan-pin IT asserts this
        // exact shipped shape (issue 114616ac pin (a)).
        let cursor_kind = match cursor {
            None => SearchCursorKind::None,
            Some(c) if c.split_once('|').is_some() => SearchCursorKind::Keyset,
            Some(_) => SearchCursorKind::IdOnly,
        };
        let mut query_str = build_search_filter_sql(
            "DISTINCT a.id, a.title, a.content, a.created_at, a.updated_at, a.last_activity_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups",
            fts_query.is_some(),
            tag_filters.len(),
            cursor_kind,
        );
        finish_search_order(&mut query_str, true);

        let mut q = sqlx::query_as::<_, AssetRow>(&query_str);

        if let Some(q_text) = &fts_query {
            q = q.bind(q_text);
        }

        for (category, value) in &tag_filters {
            q = q.bind(category).bind(value);
        }

        if let Some(c) = cursor {
            if let Some((date_str, id_part)) = c.split_once('|') {
                q = q.bind(date_str).bind(date_str).bind(id_part);
            } else {
                q = q.bind(c);
            }
        }

        let rows = q.bind(limit + 1).fetch_all(&self.pool).await?;

        let assets = self.hydrate_assets(rows).await?;

        let next_cursor = if assets.len() > limit as usize {
            let trimmed = &assets[..limit as usize];
            trimmed
                .last()
                .map(|a| format!("{}|{}", a.updated_at.to_rfc3339(), a.id))
        } else {
            None
        };

        let assets = if assets.len() > limit as usize {
            assets[..limit as usize].to_vec()
        } else {
            assets
        };

        Ok((assets, next_cursor))
    }

    /// Compact search: same matching, ordering, and pagination as `search`,
    /// but the SELECT omits a.content and drops DISTINCT (issue eea5bcff).
    ///
    /// The compact response path only needs a snippet — the caller fetches
    /// content for the visible page via `get_contents` in a second phase.
    /// The old query read every matched body off disk per search and the
    /// response discarded it; DISTINCT was pure dedupe-overhead on content
    /// blobs — this query is a semi-join (EXISTS tag filters + FTS
    /// `rowid IN`), it cannot multiply rows.
    async fn search_compact(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<Asset>, Option<String>)> {
        // FTS5 MATCH via the same quoted-phrase reduction as `search`
        // (build_fts_match_query — the Sep 7-8 expression-injection class).
        let fts_query: Option<String> = query
            .filter(|q| !q.is_empty())
            .map(build_fts_match_query)
            .filter(|q| !q.is_empty());

        // Build query via the SHARED builder — the plan-pin IT asserts this
        // exact shipped shape (issue 114616ac pin (a)); the page-1 hot query
        // (payam's bounded road, the console page-1) is THIS shape.
        let cursor_kind = match cursor {
            None => SearchCursorKind::None,
            Some(c) if c.split_once('|').is_some() => SearchCursorKind::Keyset,
            Some(_) => SearchCursorKind::IdOnly,
        };
        let mut query_str = build_search_filter_sql(
            "a.id, a.title, a.created_at, a.updated_at, a.last_activity_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups",
            fts_query.is_some(),
            tag_filters.len(),
            cursor_kind,
        );
        finish_search_order(&mut query_str, true);

        let mut q = sqlx::query_as::<_, AssetCompactRow>(&query_str);

        if let Some(q_text) = &fts_query {
            q = q.bind(q_text);
        }

        for (category, value) in &tag_filters {
            q = q.bind(category).bind(value);
        }

        if let Some(c) = cursor {
            if let Some((date_str, id_part)) = c.split_once('|') {
                q = q.bind(date_str).bind(date_str).bind(id_part);
            } else {
                q = q.bind(c);
            }
        }

        let rows = q.bind(limit + 1).fetch_all(&self.pool).await?;

        let assets = self.hydrate_compact_assets(rows).await?;

        let next_cursor = if assets.len() > limit as usize {
            let trimmed = &assets[..limit as usize];
            trimmed
                .last()
                .map(|a| format!("{}|{}", a.updated_at.to_rfc3339(), a.id))
        } else {
            None
        };

        let assets = if assets.len() > limit as usize {
            assets[..limit as usize].to_vec()
        } else {
            assets
        };

        Ok((assets, next_cursor))
    }

    /// Full match set for the search plane's POST-FILTER total (issue
    /// 00318672): every live asset matching the text/tag filter, in search
    /// order (updated_at DESC, id DESC), NO limit, NO cursor, compact
    /// projection (no content — the total pass never renders bodies) with
    /// batched tag loading. The caller batch-Cedar-filters the result; the
    /// visible count is the honest total. WHERE shape kept in lockstep with
    /// `search` — the conformance drift guard asserts id-set equality.
    async fn search_authz_rows(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
    ) -> Result<Vec<Asset>> {
        // Same quoted-phrase FTS5 reduction as `search` (build_fts_match_query
        // — the Sep 7-8 expression-injection class).
        let fts_query: Option<String> = query
            .filter(|q| !q.is_empty())
            .map(build_fts_match_query)
            .filter(|q| !q.is_empty());

        // Shared builder, no cursor, no LIMIT (the total-pass shape).
        let mut query_str = build_search_filter_sql(
            "a.id, a.title, a.created_at, a.updated_at, a.last_activity_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups",
            fts_query.is_some(),
            tag_filters.len(),
            SearchCursorKind::None,
        );
        finish_search_order(&mut query_str, false);

        let mut q = sqlx::query_as::<_, AssetCompactRow>(&query_str);

        if let Some(q_text) = &fts_query {
            q = q.bind(q_text);
        }

        for (category, value) in &tag_filters {
            q = q.bind(category).bind(value);
        }

        let rows = q.fetch_all(&self.pool).await?;
        self.hydrate_compact_assets_batched(rows).await
    }

    async fn search_authz_rows_prefiltered(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
    ) -> Result<Vec<Asset>> {
        let Some(pf) = prefilter else {
            return self.search_authz_rows(query, tag_filters).await;
        };
        // Same quoted-phrase FTS5 reduction as `search` (build_fts_match_query
        // — the Sep 7-8 expression-injection class).
        let fts_query: Option<String> = query
            .filter(|q| !q.is_empty())
            .map(build_fts_match_query)
            .filter(|q| !q.is_empty());

        // Shared builder + the visibility prefilter (pushed BETWEEN the
        // filter clauses and the ORDER BY), no cursor, no LIMIT.
        let mut query_str = build_search_filter_sql(
            "a.id, a.title, a.created_at, a.updated_at, a.last_activity_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups",
            fts_query.is_some(),
            tag_filters.len(),
            SearchCursorKind::None,
        );

        Self::push_visibility_prefilter(&mut query_str, pf);

        finish_search_order(&mut query_str, false);

        let keys_json = serde_json::to_string(&pf.keys)
            .map_err(|e| crate::error::ApiError::Internal(format!("prefilter keys: {e}")))?;
        let member_ws_json = Self::member_workspaces_binding(pf)?;
        let mut q = sqlx::query_as::<_, AssetCompactRow>(&query_str);
        if let Some(q_text) = &fts_query {
            q = q.bind(q_text);
        }
        for (category, value) in &tag_filters {
            q = q.bind(category).bind(value);
        }
        q = q.bind(&pf.sub).bind(&keys_json);
        if let Some(mw) = &member_ws_json {
            // v0.3.81: bound TWICE — the per-asset seat-id arm, then the
            // workspace-tag arm (the clause's two json_each sites).
            q = q.bind(mw).bind(mw);
        }

        let rows = q.fetch_all(&self.pool).await?;
        self.hydrate_compact_assets_batched(rows).await
    }

    /// THE SEARCH TOTAL PASS'S COUNT FORM (pdt v0.3.81 — the O(store)
    /// read-path cure; the #670 analysis: on the 48k-row payam namespace
    /// leaf the total pass materialized every match and hydrated every
    /// tag row into memory on a 966 MB / 1-core box — to produce a
    /// COUNT). ONE aggregate: the match set grouped in SQL by the FULL
    /// Cedar-entity input tuple — `created_by` · the auth_context band
    /// columns · each band category's FIRST-STORED tag value (lowest
    /// rowid — the hydrator's storage order, explicit on both paths since
    /// v0.3.81) · the per-asset SEAT flag — with the row count per group.
    /// The WHERE shape is [`build_search_where`] + the SAME visibility
    /// prefilter the materialized pass applies, so the count and the page
    /// read the SAME match set by construction; the caller evaluates Cedar
    /// ONCE per distinct (band, member-flag) and sums the allowed groups
    /// — EXACT by the honest-total law (00318672), never a materialized
    /// walk. THE COUNT-ONLY TAG PROJECTION: exactly the three band
    /// categories are probed (one covering-index probe each); nothing
    /// else of the store's tag rows is read. `seat_workspaces` joins the
    /// group key only when non-empty (the member flag is constant
    /// otherwise). Some(..) on this backend — the trait default's `None`
    /// keeps the materialized pass for a backend without this lane.
    async fn search_band_groups_prefiltered(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
        seat_workspaces: &[String],
    ) -> Result<Option<Vec<crate::models::SearchBandGroup>>> {
        let fts_query: Option<String> = query
            .filter(|q| !q.is_empty())
            .map(build_fts_match_query)
            .filter(|q| !q.is_empty());

        let query_str = build_search_band_groups_sql(
            fts_query.is_some(),
            tag_filters.len(),
            prefilter,
            seat_workspaces.len(),
        );

        // Hoisted so the bound JSON outlives the query (the same form as
        // the staleness probe).
        let keys_json: Option<String> =
            match prefilter {
                Some(pf) => Some(serde_json::to_string(&pf.keys).map_err(|e| {
                    crate::error::ApiError::Internal(format!("prefilter keys: {e}"))
                })?),
                None => None,
            };
        let member_ws_json: Option<String> = match prefilter {
            Some(pf) => Self::member_workspaces_binding(pf)?,
            None => None,
        };

        // Bind in STRING order: the seat CASE sits in the SELECT list
        // (before the WHERE), then the WHERE binds (fts → tag pairs →
        // the prefilter's sub · keys · member-workspaces).
        let mut q = sqlx::query_as::<
            _,
            (
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
                i64,
                i64,
            ),
        >(&query_str);
        for seat in seat_workspaces {
            q = q.bind(seat);
        }
        if let Some(q_text) = &fts_query {
            q = q.bind(q_text);
        }
        for (category, value) in &tag_filters {
            q = q.bind(category).bind(value);
        }
        if let (Some(pf), Some(keys)) = (prefilter, keys_json.as_deref()) {
            q = q.bind(&pf.sub).bind(keys);
            if let Some(mw) = &member_ws_json {
                // v0.3.81: bound TWICE — the per-asset seat-id arm, then
                // the workspace-tag arm (the clause's two json_each sites).
                q = q.bind(mw).bind(mw);
            }
        }

        let rows = q.fetch_all(&self.pool).await?;
        Ok(Some(
            rows.into_iter()
                .map(
                    |(
                        created_by,
                        visibility,
                        confidentiality,
                        owner_groups,
                        status,
                        asset_type,
                        workspace,
                        seat,
                        count,
                    )| crate::models::SearchBandGroup {
                        created_by,
                        visibility,
                        confidentiality,
                        owner_groups,
                        status,
                        asset_type,
                        workspace,
                        seat: seat != 0,
                        count: count.max(0) as u64,
                    },
                )
                .collect(),
        ))
    }

    /// Count assets matching the search filter — the true total for
    /// PaginatedResponse (issue b040d645). Same WHERE shape as `search`
    /// (FTS subquery + tag EXISTS), cursor-independent, no LIMIT.
    async fn count_search(
        &self,
        query: Option<&str>,
        tag_filters: &[(String, String)],
    ) -> Result<u64> {
        let mut query_str =
            String::from("SELECT COUNT(DISTINCT a.id) FROM assets a WHERE a.deleted_at IS NULL");

        // Same quoted-phrase FTS5 reduction as `search` — a bare `token:`
        // bound as MATCH grammar is an expression-injection 500
        // (build_fts_match_query).
        let fts_query: Option<String> = query
            .filter(|q| !q.is_empty())
            .map(build_fts_match_query)
            .filter(|q| !q.is_empty());
        if fts_query.is_some() {
            query_str.push_str(
                " AND a.rowid IN (SELECT assets_fts.rowid FROM assets_fts WHERE assets_fts MATCH ?)",
            );
        }

        for _ in tag_filters.iter() {
            query_str.push_str(
                " AND EXISTS (SELECT 1 FROM tags t WHERE t.asset_id = a.id AND t.category = ? AND t.value = ?)",
            );
        }

        let mut q = sqlx::query_scalar::<_, i64>(&query_str);

        if let Some(q_text) = &fts_query {
            q = q.bind(q_text);
        }

        for (category, value) in tag_filters {
            q = q.bind(category).bind(value);
        }

        let count = q.fetch_one(&self.pool).await?;
        Ok(count.max(0) as u64)
    }

    /// Count assets matching the list filter — the true total for
    /// /api/assets PaginatedResponse (issue b040d645). Same WHERE shape as
    /// `list` (asset_type EXISTS), cursor-independent, no LIMIT.
    async fn count_list(&self, asset_type_tag: Option<&str>) -> Result<u64> {
        let mut query_str =
            String::from("SELECT COUNT(*) FROM assets a WHERE a.deleted_at IS NULL");

        if asset_type_tag.is_some() {
            query_str.push_str(
                " AND EXISTS (SELECT 1 FROM tags t WHERE t.asset_id = a.id AND t.category = 'asset_type' AND t.value = ?)",
            );
        }

        let mut q = sqlx::query_scalar::<_, i64>(&query_str);

        if let Some(at) = asset_type_tag {
            q = q.bind(at);
        }

        let count = q.fetch_one(&self.pool).await?;
        Ok(count.max(0) as u64)
    }

    /// Full match set for the /api/assets listing's POST-FILTER total (issue
    /// eac81884 — the 00318672 pattern ported from search). Same WHERE shape
    /// as `list` (deleted_at IS NULL + asset_type EXISTS), no cursor, no
    /// LIMIT, compact projection (no content — the total pass never renders
    /// bodies) with batched tag loading. Ordering mirrors `list`'s default
    /// (updated_at DESC, id DESC); ordering is irrelevant to the count
    /// contract but keeps the method's "in list order" shape honest.
    async fn list_authz_rows(&self, asset_type_tag: Option<&str>) -> Result<Vec<Asset>> {
        let mut query_str = String::from(
            "SELECT a.id, a.title, a.created_at, a.updated_at, a.last_activity_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups
             FROM assets a
             WHERE a.deleted_at IS NULL",
        );

        if asset_type_tag.is_some() {
            query_str.push_str(
                " AND EXISTS (SELECT 1 FROM tags t WHERE t.asset_id = a.id AND t.category = 'asset_type' AND t.value = ?)",
            );
        }

        query_str.push_str(" ORDER BY a.updated_at DESC, a.id DESC");

        let mut q = sqlx::query_as::<_, AssetCompactRow>(&query_str);

        if let Some(at) = asset_type_tag {
            q = q.bind(at);
        }

        let rows = q.fetch_all(&self.pool).await?;
        self.hydrate_compact_assets_batched(rows).await
    }

    async fn list_authz_rows_prefiltered(
        &self,
        asset_type_tag: Option<&str>,
        prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
    ) -> Result<Vec<Asset>> {
        let Some(pf) = prefilter else {
            return self.list_authz_rows(asset_type_tag).await;
        };
        let mut query_str = String::from(
            "SELECT a.id, a.title, a.created_at, a.updated_at, a.last_activity_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups
             FROM assets a
             WHERE a.deleted_at IS NULL",
        );

        if asset_type_tag.is_some() {
            query_str.push_str(
                " AND EXISTS (SELECT 1 FROM tags t WHERE t.asset_id = a.id AND t.category = 'asset_type' AND t.value = ?)",
            );
        }
        Self::push_visibility_prefilter(&mut query_str, pf);
        query_str.push_str(" ORDER BY a.updated_at DESC, a.id DESC");

        let keys_json = serde_json::to_string(&pf.keys)
            .map_err(|e| crate::error::ApiError::Internal(format!("prefilter keys: {e}")))?;
        let member_ws_json = Self::member_workspaces_binding(pf)?;
        let mut q = sqlx::query_as::<_, AssetCompactRow>(&query_str);
        if let Some(at) = asset_type_tag {
            q = q.bind(at);
        }
        q = q.bind(&pf.sub).bind(&keys_json);
        if let Some(mw) = &member_ws_json {
            // v0.3.81: bound TWICE — the per-asset seat-id arm, then the
            // workspace-tag arm (the clause's two json_each sites).
            q = q.bind(mw).bind(mw);
        }
        let rows = q.fetch_all(&self.pool).await?;
        self.hydrate_compact_assets_batched(rows).await
    }

    async fn staleness_probe(
        &self,
        query: Option<&str>,
        tag_filters: &[(String, String)],
        prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
    ) -> Result<crate::models::StalenessProbe> {
        let fts_query: Option<String> = query
            .filter(|q| !q.is_empty())
            .map(build_fts_match_query)
            .filter(|q| !q.is_empty());
        // v0.3.84 (nghr 24dbb1dd): the ONE builder the plan pin asserts
        // against — the tag filters ride the tag-driving covering index
        // (migration 006) as a semi-join; the bindings below keep the
        // clause order (fts → tag pairs → prefilter).
        let query_str =
            build_staleness_probe_sql(fts_query.is_some(), tag_filters.len(), prefilter);

        // Hoisted so the bound borrow outlives the query (the keys JSON
        // must live as long as the bound statement).
        let keys_json: Option<String> =
            match prefilter {
                Some(pf) => Some(serde_json::to_string(&pf.keys).map_err(|e| {
                    crate::error::ApiError::Internal(format!("prefilter keys: {e}"))
                })?),
                None => None,
            };
        let member_ws_json: Option<String> = match prefilter {
            Some(pf) => Self::member_workspaces_binding(pf)?,
            None => None,
        };

        let mut q = sqlx::query_as::<_, (i64, Option<String>)>(&query_str);
        if let Some(q_text) = &fts_query {
            q = q.bind(q_text);
        }
        for (category, value) in tag_filters {
            q = q.bind(category).bind(value);
        }
        if let (Some(pf), Some(keys)) = (prefilter, keys_json.as_deref()) {
            q = q.bind(&pf.sub).bind(keys);
            if let Some(mw) = &member_ws_json {
                // v0.3.81: bound TWICE — the per-asset seat-id arm, then
                // the workspace-tag arm (the clause's two json_each sites).
                q = q.bind(mw).bind(mw);
            }
        }

        // THE ROUTE STATEMENT BUDGET (ADD596 — the CPO's ruling on the
        // orphan class, shape (a) ONLY). sqlx-sqlite 0.8.6 carries NO
        // cancel path (the worker Command set has no Cancel): a dropped
        // future leaves the statement running — the orphan. The interrupt
        // lives in sqlite's progress handler, the ONE path the driver
        // exposes: the statement is run on a DEDICATED connection with a
        // handler that returns false once elapsed > budget, which makes
        // sqlite abandon the statement at that opcode boundary — the
        // statement's own abort lands at the budget, never at the
        // client's deadline. THE SELF-DISARMING LAW: the handler fires
        // EXACTLY ONCE (the first invocation past the budget), then
        // returns true forever — a handler that outlives its statement (a
        // dropped future returns the connection to the pool before the
        // removal below runs) can never interrupt a LATER statement on
        // that pooled connection. The unbounded form (budget None) is the
        // pre-cut path, byte-identical.
        let Some(budget) = self.statement_budget else {
            let (count, max_updated_at) = q.fetch_one(&self.pool).await?;
            return Ok(crate::models::StalenessProbe {
                count: count.max(0) as u64,
                max_updated_at,
            });
        };

        let mut conn = match self.take_probe_conn() {
            Some(conn) => conn,
            None => {
                let opts = self.pool.connect_options();
                let mut fresh = opts
                    .connect()
                    .await
                    .map_err(|e| ApiError::Internal(format!("statement budget probe conn: {e}")))?;
                // The probe is a READ: pin the dedicated connection to
                // query_only so a budgeted statement can never become a
                // write path by a future edit of the SQL builder.
                sqlx::query("PRAGMA query_only = ON")
                    .execute(&mut fresh)
                    .await
                    .map_err(|e| ApiError::Internal(format!("probe conn query_only: {e}")))?;
                fresh
            }
        };
        let started = std::time::Instant::now();
        install_statement_budget(&mut conn, started, budget).await?;
        let outcome = q.fetch_one(&mut conn).await;
        // Remove the handler on EVERY completed path — the dedicated
        // connection is reused by the next probe, and a stale deadline
        // must never ride into it. (A dropped future drops the connection
        // instead — see the field's comment: no stale handler survives.)
        let removed = remove_statement_budget(&mut conn).await;
        if let Err(e) = removed {
            tracing::warn!("statement budget handler removal failed: {e}");
        }
        self.return_probe_conn(conn);
        match outcome {
            Ok((count, max_updated_at)) => Ok(crate::models::StalenessProbe {
                count: count.max(0) as u64,
                max_updated_at,
            }),
            Err(e) if is_statement_interrupt(&e) => Err(ApiError::StatementBudget {
                statement: "COUNT/MAX staleness",
                budget_ms: budget.as_millis() as u64,
                elapsed_ms: started.elapsed().as_millis() as u64,
            }),
            Err(e) => Err(e.into()),
        }
    }

    /// Batch content fetch for the compact-path second phase: one query for
    /// the visible page's bodies instead of one per matched row. Absent and
    /// soft-deleted ids are simply missing from the map.
    async fn get_contents(&self, ids: &[String]) -> Result<HashMap<String, String>> {
        let mut out = HashMap::new();
        if ids.is_empty() {
            return Ok(out);
        }

        let placeholders = vec!["?"; ids.len()].join(",");
        let sql = format!(
            "SELECT id, content FROM assets WHERE id IN ({}) AND deleted_at IS NULL",
            placeholders
        );
        let mut q = sqlx::query_as::<_, (String, Option<String>)>(&sql);
        for id in ids {
            q = q.bind(id);
        }
        let rows = q.fetch_all(&self.pool).await?;

        for (id, content) in rows {
            if let Some(c) = content {
                out.insert(id, c);
            }
        }
        Ok(out)
    }

    async fn add_tag(&self, asset_id: &str, request: AddTagRequest, user_id: &str) -> Result<Tag> {
        // Verify asset exists
        self.get_by_id(asset_id).await?;

        let tag = Tag {
            id: Uuid::new_v4().to_string(),
            category: request.category,
            value: request.value,
            added_by: user_id.to_string(),
            added_at: Utc::now(),
        };

        sqlx::query(
            "INSERT INTO tags (id, asset_id, category, value, added_by, added_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&tag.id)
        .bind(asset_id)
        .bind(&tag.category)
        .bind(&tag.value)
        .bind(&tag.added_by)
        .bind(tag.added_at.to_rfc3339())
        .execute(&self.pool)
        .await?;

        sqlx::query("UPDATE assets SET updated_at = ? WHERE id = ?")
            .bind(Utc::now().to_rfc3339())
            .bind(asset_id)
            .execute(&self.pool)
            .await?;

        Ok(tag)
    }

    async fn remove_tag(&self, asset_id: &str, tag_id: &str) -> Result<()> {
        let result = sqlx::query("DELETE FROM tags WHERE id = ? AND asset_id = ?")
            .bind(tag_id)
            .bind(asset_id)
            .execute(&self.pool)
            .await?;

        if result.rows_affected() == 0 {
            // Could be tag not found or asset not found
            self.get_by_id(asset_id).await?; // Will 404 if asset doesn't exist
        }

        sqlx::query("UPDATE assets SET updated_at = ? WHERE id = ?")
            .bind(Utc::now().to_rfc3339())
            .bind(asset_id)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    /// THE SECOND STAMP's writer (ruling (c)): `UPDATE … SET last_activity_at`
    /// and nothing else — the content clock is not touched. NotFound when no
    /// live row carries the id.
    async fn touch_last_activity(&self, id: &str) -> Result<()> {
        let result = sqlx::query(
            "UPDATE assets SET last_activity_at = ? WHERE id = ? AND deleted_at IS NULL",
        )
        .bind(Utc::now().to_rfc3339())
        .bind(id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(ApiError::NotFound(format!("Asset not found: {}", id)));
        }
        Ok(())
    }

    async fn exists(&self, id: &str) -> Result<bool> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM assets WHERE id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;

        Ok(row.0 > 0)
    }

    async fn update_auth_context(&self, id: &str, auth_context: &AuthContext) -> Result<Asset> {
        let result = sqlx::query(
            "UPDATE assets SET visibility = ?, confidentiality = ?, owner_groups = ?, updated_at = ?
             WHERE id = ? AND deleted_at IS NULL",
        )
        .bind(&auth_context.visibility)
        .bind(&auth_context.confidentiality)
        .bind(serde_json::to_string(&auth_context.owner_groups).unwrap_or_default())
        .bind(Utc::now().to_rfc3339())
        .bind(id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(ApiError::NotFound(format!("Asset not found: {}", id)));
        }

        self.get_by_id(id).await
    }

    /// ADOPT (CPO ruling 6d86ee70): materialize an asset with a SPECIFIED
    /// id. Duplicate-barred + audited in ONE transaction — the audit entry
    /// and the asset land together or not at all (a failed audit write
    /// DENIES the adopt: unaudited materialization = silent widening).
    async fn adopt(
        &self,
        id: &str,
        request: CreateAssetRequest,
        user_id: &str,
        provenance: &str,
    ) -> Result<Asset> {
        // Duplicate bar: refuse if the id exists in ANY form (live or
        // soft-deleted — the PK is the hard bar; an adopt over a
        // soft-deleted row would be a resurrection, a different operation).
        let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM assets WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        if exists.is_some() {
            return Err(ApiError::Conflict(format!(
                "adopt refused: asset {} already exists in this store (duplicate-barred, ruling 6d86ee70)",
                id
            )));
        }

        let now = Utc::now();
        let auth_ctx = request
            .auth_context
            .or_else(|| Some(AuthContext::default()));

        // ONE transaction: asset + tags + metadata + audit entry.
        // BEGIN IMMEDIATE — see update() for the db-locked rationale
        // (write-first tx, pre-checks outside).
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let insert = sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)",
        )
        .bind(id)
        .bind(&request.title)
        .bind(&request.content)
        .bind(now.to_rfc3339())
        .bind(now.to_rfc3339())
        .bind(user_id)
        .bind(user_id)
        .bind(auth_ctx.as_ref().map(|c| c.visibility.clone()).unwrap_or_default())
        .bind(auth_ctx.as_ref().map(|c| c.confidentiality.clone()).unwrap_or_default())
        .bind(auth_ctx.as_ref().map(|c| serde_json::to_string(&c.owner_groups).unwrap_or_default()))
        .execute(&mut *tx)
        .await?;
        if insert.rows_affected() != 1 {
            return Err(ApiError::Internal(format!(
                "adopt: asset {} insert affected {} rows (expected 1)",
                id,
                insert.rows_affected()
            )));
        }

        for tag_req in &request.tags {
            let tag_id = Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO tags (id, asset_id, category, value, added_by, added_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&tag_id)
            .bind(id)
            .bind(&tag_req.category)
            .bind(&tag_req.value)
            .bind(user_id)
            .bind(now.to_rfc3339())
            .execute(&mut *tx)
            .await?;
        }

        for (key, value) in &request.metadata {
            let value_json = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
            sqlx::query("INSERT INTO asset_metadata (asset_id, key, value_json) VALUES (?, ?, ?)")
                .bind(id)
                .bind(key)
                .bind(&value_json)
                .execute(&mut *tx)
                .await?;
        }

        // The audit entry IN the transaction — a failed audit write rolls
        // the whole adopt back (the ruling's deny, machine-enforced).
        let changes = serde_json::json!({
            "title": request.title,
            "provenance": provenance,
            "tags": request.tags.len(),
        });
        sqlx::query(
            "INSERT INTO audit_entries (id, entity_type, entity_id, action, changes_json, user_id, timestamp)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind("asset")
        .bind(id)
        .bind("adopt")
        .bind(serde_json::to_string(&changes).unwrap_or_else(|_| "{}".to_string()))
        .bind(user_id)
        .bind(now.to_rfc3339())
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.get_by_id(id).await
    }

    async fn reconcile_search_index(
        &self,
        repair: bool,
        sample_limit: u32,
    ) -> Result<SearchIndexDrift> {
        // The refresh contract (the list-shows/GET-404 family: e410455a,
        // 92b7a94e, 49fe8037): the FTS index is DERIVED data keyed by
        // assets.rowid; the assets table is the truth. Repair = the full
        // rebuild command — the same boot-time contract (main.rs) — which
        // re-derives the index from the live rows: orphans drop out,
        // unindexed rows enter. No asset row is touched.
        if repair {
            sqlx::raw_sql("INSERT INTO assets_fts(assets_fts) VALUES('rebuild');")
                .execute(&self.pool)
                .await
                .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;
        }

        // ORPHANS: indexed rowids with NO assets row at all (hard-removed
        // outside the trigger contract). Soft-deleted rows still live in
        // `assets` (deleted_at set) — they are NOT orphans.
        //
        // ENUMERATION SURFACE: the `assets_fts_docsize` shadow table — one
        // row per indexed document, keyed by rowid. A bare scan of the
        // FTS table itself reads THROUGH to the content table (verified
        // empirically: it returns every assets rowid, indexed or not) and
        // cannot enumerate the index.
        let orphan_ids: Vec<i64> = sqlx::query_scalar(
            "SELECT d.id FROM assets_fts_docsize d \
             WHERE NOT EXISTS (SELECT 1 FROM assets a WHERE a.rowid = d.id) \
             ORDER BY d.id LIMIT ?",
        )
        .bind(sample_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;

        let orphan_total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM assets_fts_docsize d \
             WHERE NOT EXISTS (SELECT 1 FROM assets a WHERE a.rowid = d.id)",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;

        // UNINDEXED: live rows the index does not know — text search can
        // never surface them.
        let unindexed_ids: Vec<String> = sqlx::query_scalar(
            "SELECT a.id FROM assets a \
             WHERE a.deleted_at IS NULL \
             AND NOT EXISTS (SELECT 1 FROM assets_fts_docsize d WHERE d.id = a.rowid) \
             ORDER BY a.rowid LIMIT ?",
        )
        .bind(sample_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;

        let unindexed_total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM assets a \
             WHERE a.deleted_at IS NULL \
             AND NOT EXISTS (SELECT 1 FROM assets_fts_docsize d WHERE d.id = a.rowid)",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;

        let indexed_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM assets_fts_docsize")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;

        let live_total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM assets WHERE deleted_at IS NULL")
                .fetch_one(&self.pool)
                .await
                .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;

        // Informational: soft-deleted rows still indexed — expected state
        // (the read path filters deleted_at IS NULL; the index entry is
        // harmless). Reported so an operator never mistakes it for drift.
        let soft_deleted_indexed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM assets a \
             WHERE a.deleted_at IS NOT NULL \
             AND EXISTS (SELECT 1 FROM assets_fts_docsize d WHERE d.id = a.rowid)",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| ApiError::GenericDatabase(e.to_string()))?;

        Ok(SearchIndexDrift {
            indexed_rowids: indexed_total.max(0) as u64,
            live_assets: live_total.max(0) as u64,
            orphan_count: orphan_total.max(0) as u64,
            unindexed_count: unindexed_total.max(0) as u64,
            soft_deleted_indexed: soft_deleted_indexed.max(0) as u64,
            orphan_samples: orphan_ids.iter().map(|r| r.to_string()).collect(),
            unindexed_samples: unindexed_ids,
            repaired: repair,
        })
    }
}

// --- Row types for sqlx ---

#[derive(sqlx::FromRow)]
struct AssetRow {
    id: String,
    title: String,
    content: Option<String>,
    created_at: String,
    updated_at: String,
    last_activity_at: Option<String>,
    created_by: String,
    updated_by: String,
    deleted_at: Option<String>,
    visibility: Option<String>,
    confidentiality: Option<String>,
    owner_groups: Option<String>,
}

/// Compact-page row: same columns as AssetRow minus content (issue eea5bcff
/// — the compact path fetches bodies for the visible page in a second
/// phase, so the page query stops reading every content blob off disk).
#[derive(sqlx::FromRow)]
struct AssetCompactRow {
    id: String,
    title: String,
    created_at: String,
    updated_at: String,
    /// The ACTIVITY clock (v0.3.73): the compact SELECT already read this
    /// column; the row now carries it so the compact lane can serve it
    /// (paydar's board-ordering datum). Nullable, never fabricated.
    last_activity_at: Option<String>,
    created_by: String,
    updated_by: String,
    deleted_at: Option<String>,
    visibility: Option<String>,
    confidentiality: Option<String>,
    owner_groups: Option<String>,
}

#[derive(sqlx::FromRow)]
struct TagRow {
    id: String,
    category: String,
    value: String,
    added_by: String,
    added_at: String,
}

#[derive(sqlx::FromRow)]
struct MetadataRow {
    key: String,
    value_json: String,
}

fn parse_datetime(s: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .unwrap_or_else(|_| chrono::Utc::now())
}

/// Migration 005 — the activity column (draft ruling (c), ADD576): nullable,
/// no backfill (pre-cut rows read as None and coalesce to updated_at).
/// SQLite has no `ADD COLUMN IF NOT EXISTS`, and this codebase applies every
/// migration on every boot, so the column's presence is checked through
/// `PRAGMA table_info` before the ALTER — idempotent by construction.
pub async fn ensure_last_activity_at_column(pool: &sqlx::SqlitePool) -> Result<()> {
    let cols: Vec<(i32, String, String, i32, Option<String>, i32)> =
        sqlx::query_as("PRAGMA table_info(assets)")
            .fetch_all(pool)
            .await?;
    if cols.iter().any(|c| c.1 == "last_activity_at") {
        return Ok(());
    }
    sqlx::query("ALTER TABLE assets ADD COLUMN last_activity_at TEXT")
        .execute(pool)
        .await?;
    Ok(())
}
