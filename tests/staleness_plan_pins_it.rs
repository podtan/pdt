//! STALENESS-AGGREGATE + PREFIX-LANE PLAN PINS (nghr 24dbb1dd — Kavosh's
//! finding: `GET /api/search/staleness` was O(store) BY PLAN; the sibling
//! datum: the hex-prefix read lane paid the same class through LIKE). pdt
//! v0.3.84.
//!
//! THREE gates in one file, every pin against the SHIPPED builders
//! (`build_staleness_probe_sql` / `build_prefix_range_sql` — the functions
//! the repository methods run, never a test-local copy that can drift).
//!
//! GATE ONE — THE PLAN PINS (the cost class, never an index name alone):
//!   * the tag form: every tag filter is a SEMI-JOIN from the tag-driving
//!     covering index (migration 006), materialized ONCE (a LIST SUBQUERY /
//!     co-routine) — the per-row correlated tags probe over the live set
//!     (`CORRELATED SCALAR SUBQUERY … SEARCH t … (asset_id=? …)`) is the
//!     pinned failure: N_live × N_filters random descents, the route's
//!     1.9–30 s tail on petit. ZERO table scans anywhere.
//!   * the no-tag form: UNCHANGED — no tags access at all, the live-set
//!     index the outer loop (the exact count's own cost class).
//!   * the prefix form: the BINARY id range is the INNER loop (the primary
//!     key's covering range), each candidate sought by id; the live-set
//!     covering walk (`deleted_at=?` as the driving constraint) is the
//!     pinned failure.
//!
//! GATE TWO — THE EQUIVALENCE PINS: the new SQL through the REAL repository
//! method (the real binds — the order fts → tag pairs → prefilter is part
//! of the contract) answers exactly what the v0.3.83 EXISTS form answered,
//! across seats × filter forms, on a fixture with a DUPLICATE tag row (the
//! semi-join is set membership — a JOIN rewrite would overcount), a
//! soft-deleted sibling, and every visibility arm. The reference is the
//! frozen prior text, executed with the same binds.
//!
//! GATE THREE — THE WIRE: through the production provisioning path (which
//! runs migration 006), the route's JSON equals the reference count; the
//! prefix route resolves an UPPERCASE probe case-insensitively to the
//! canonical row.
//!
//! Run: cargo test --features sqlite-backend --test staleness_plan_pins_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use pdt::auth::config::AuthConfig;
use pdt::auth::middleware::AuthLayer;
use pdt::repository::traits::VisibilityPrefilter;
use pdt::repository::{
    build_prefix_range_sql, build_staleness_probe_sql, prefix_range_upper_bound, AssetRepository,
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::router::build_router;
use pdt::service::Services;
use pdt::tenant::TenantPoolManager;
use pep::oidc_resource_server::ResourceServerClient;
use sqlx::Row;
use tower::ServiceExt;

const ALL_MIGRATIONS: [&str; 6] = [
    include_str!("../migrations/sqlite/001_initial.sql"),
    include_str!("../migrations/sqlite/002_groups.sql"),
    include_str!("../migrations/sqlite/003_assets_listing_sort_index.sql"),
    include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql"),
    include_str!("../migrations/sqlite/005_asset_last_activity_at.sql"),
    include_str!("../migrations/sqlite/006_tags_category_value_asset_id.sql"),
];

async fn migrated_pool() -> sqlx::sqlite::SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(":memory:")
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .expect("in-memory SQLite");
    for m in ALL_MIGRATIONS {
        sqlx::raw_sql(m)
            .execute(&pool)
            .await
            .expect("migration runs");
    }
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("activity-column migration (005)");
    pool
}

/// The hot message store's shape at fixture scale: half messages (`type:
/// message` + a skewed `to:<mailbox>` + two more tags), half entity rows;
/// the visibility arms seeded deliberately (team rows with a group band,
/// a private-by-creator slice, a public slice); ONE duplicate tag row
/// (the same (asset, category, value) twice — the live estate carries the
/// class, the v0.3.79 triage named it); ONE soft-deleted message in the
/// hot mailbox; the seat workspace's OWN row + a workspace-tagged child.
async fn seed_hot_shape(pool: &sqlx::sqlite::SqlitePool, n: usize) {
    let now = "2026-12-26T00:00:00.000000000+00:00";
    for i in 0..n {
        let id = format!("00000000-0000-4000-8000-{:012}", i);
        let ts = format!(
            "2026-12-25T{:02}:{:02}:{:02}.000000000+00:00",
            23 - i / 3600 % 24,
            59 - i / 60 % 60,
            59 - i % 60
        );
        let (visibility, owner_groups, created_by) = match i % 11 {
            0 => ("public", "[]", "seed"),
            7 => ("private", "[]", "seed"),
            _ => (
                "team",
                "[\"plt-agents\"]",
                if i % 2 == 0 { "seed" } else { "other" },
            ),
        };
        let deleted = if i == 4 {
            Some("2026-12-26T01:00:00.000000000+00:00")
        } else {
            None
        };
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, ?, ?, ?, ?, 'seed', ?, ?, '', ?)",
        )
        .bind(&id)
        .bind(format!("row {i}"))
        .bind(format!("the body of row {i}"))
        .bind(&ts)
        .bind(&ts)
        .bind(created_by)
        .bind(deleted)
        .bind(visibility)
        .bind(owner_groups)
        .execute(pool)
        .await
        .expect("asset insert");
        let tags: Vec<(&str, String)> = if i % 2 == 0 {
            let mb = if i % 5 == 0 { 0 } else { (i % 24) + 1 };
            vec![
                ("type", "message".to_string()),
                ("to", format!("mailbox-{mb:02}")),
                ("kind", "direct".to_string()),
                ("from", format!("agent-{:02}", i % 40)),
            ]
        } else {
            vec![
                ("type", "entity".to_string()),
                ("domain", "pdt".to_string()),
                ("status", "open".to_string()),
                ("reporter", format!("r-{:02}", i % 30)),
            ]
        };
        for (c, v) in &tags {
            sqlx::query(
                "INSERT INTO tags (id, asset_id, category, value, added_by, added_at) VALUES (?, ?, ?, ?, 'seed', ?)",
            )
            .bind(format!("t-{id}-{c}-{v}"))
            .bind(&id)
            .bind(c)
            .bind(v)
            .bind(now)
            .execute(pool)
            .await
            .expect("tag insert");
        }
    }
    // The duplicate tag row on row 0 (type:message twice) — the count must not move.
    sqlx::query(
        "INSERT INTO tags (id, asset_id, category, value, added_by, added_at) VALUES ('t-dup', '00000000-0000-4000-8000-000000000000', 'type', 'message', 'seed', ?)",
    )
    .bind(now)
    .execute(pool)
    .await
    .expect("duplicate tag insert");
    // The seat workspace's OWN row (id == the workspace id) + a workspace-tagged child.
    for (id, vis, ws_tag) in [
        ("ws-1", "private", false),
        ("ffffffff-ffff-4fff-8fff-fffffffffff1", "private", true),
    ] {
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, 'seat row', 'c', '2026-12-25T00:00:00.000000000+00:00', '2026-12-25T00:00:00.000000000+00:00', 'other', 'seed', NULL, ?, '', '[]')",
        )
        .bind(id)
        .bind(vis)
        .execute(pool)
        .await
        .expect("seat row insert");
        if ws_tag {
            sqlx::query(
                "INSERT INTO tags (id, asset_id, category, value, added_by, added_at) VALUES ('t-ws-child', ?, 'workspace', 'ws-1', 'seed', ?)",
            )
            .bind(id)
            .bind(now)
            .execute(pool)
            .await
            .expect("workspace tag insert");
        }
    }
}

fn seat(name: &str) -> VisibilityPrefilter {
    match name {
        "stranger" => VisibilityPrefilter {
            sub: "stranger".into(),
            keys: vec!["nobody".into()],
            team_pass_all: false,
            member_workspaces: vec![],
        },
        "member" => VisibilityPrefilter {
            sub: "stranger".into(),
            keys: vec!["nobody".into()],
            team_pass_all: true,
            member_workspaces: vec![],
        },
        "creator" => VisibilityPrefilter {
            sub: "seed".into(),
            keys: vec!["seed".into()],
            team_pass_all: false,
            member_workspaces: vec![],
        },
        "seat" => VisibilityPrefilter {
            sub: "stranger".into(),
            keys: vec!["nobody".into()],
            team_pass_all: false,
            member_workspaces: vec!["ws-1".into()],
        },
        "banded" => VisibilityPrefilter {
            sub: "stranger".into(),
            keys: vec!["plt-agents".into()],
            team_pass_all: false,
            member_workspaces: vec![],
        },
        other => panic!("unknown seat {other}"),
    }
}

/// THE REFERENCE — the v0.3.83 staleness SQL, frozen text (`git show
/// v0.3.83:src/repository/sqlite_asset_repository.rs`, the EXISTS form),
/// with the SAME shared visibility prefilter the shipped builder appends.
fn reference_sql(fts: bool, tag_count: usize, pf: Option<&VisibilityPrefilter>) -> String {
    let mut sql =
        String::from("SELECT COUNT(*), MAX(a.updated_at) FROM assets a WHERE a.deleted_at IS NULL");
    if fts {
        sql.push_str(
            " AND a.rowid IN (SELECT assets_fts.rowid FROM assets_fts WHERE assets_fts MATCH ?)",
        );
    }
    for _ in 0..tag_count {
        sql.push_str(
            " AND EXISTS (SELECT 1 FROM tags t WHERE t.asset_id = a.id AND t.category = ? AND t.value = ?)",
        );
    }
    let mut out = sql.clone();
    if let Some(p) = pf {
        // The prefilter clause is the SHARED builder (unchanged by the cut);
        // append it through the shipped builder so the reference differs
        // from the new SQL ONLY in the tag clause.
        let new = build_staleness_probe_sql(fts, 0, Some(p));
        let prefix = build_staleness_probe_sql(fts, 0, None);
        out = format!(
            "{}{}",
            sql,
            new.strip_prefix(&prefix)
                .expect("the no-prefilter builder is a prefix of the prefiltered one")
        );
    }
    out
}

/// Run a (count, max) query with string binds, in bind order.
async fn run_agg(
    pool: &sqlx::sqlite::SqlitePool,
    sql: &str,
    binds: &[&str],
) -> (i64, Option<String>) {
    let mut q = sqlx::query_as::<_, (i64, Option<String>)>(sql);
    for b in binds {
        q = q.bind(*b);
    }
    q.fetch_one(pool).await.expect("aggregate runs")
}

async fn explain(pool: &sqlx::sqlite::SqlitePool, sql: &str, binds: &[&str]) -> String {
    let full = format!("EXPLAIN QUERY PLAN {sql}");
    let mut q = sqlx::query(&full);
    for b in binds {
        q = q.bind(*b);
    }
    let rows = q.fetch_all(pool).await.expect("explain runs");
    rows.iter()
        .map(|r| r.try_get::<String, _>("detail").unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" | ")
}

fn count_of(plan: &str, needle: &str) -> usize {
    plan.matches(needle).count()
}

// ───────────────────────── GATE ONE: the plan pins ─────────────────────────

/// PIN 1 — the tag form (the walker's shape: two filters + the visibility
/// prefilter): each filter is ONE materialized semi-join from the
/// tag-driving covering index; the per-row correlated tags probe is GONE;
/// no table scan anywhere.
#[tokio::test]
async fn plan_pin_staleness_tag_form_drives_from_the_tag_index() {
    let pool = migrated_pool().await;
    seed_hot_shape(&pool, 240).await;
    for (label, pf, k) in [
        ("two filters + prefilter", Some(seat("member")), 2),
        ("two filters, no prefilter", None, 2),
        ("one filter + prefilter", Some(seat("stranger")), 1),
        ("one filter + the member arm", Some(seat("seat")), 1),
    ] {
        let sql = build_staleness_probe_sql(false, k, pf.as_ref());
        // Binds in clause order: the tag pairs, then the prefilter's
        // sub · keys · [member-workspaces ×2].
        let mut binds: Vec<String> = vec![];
        for (c, v) in [("type", "message"), ("to", "mailbox-00")].iter().take(k) {
            binds.push(c.to_string());
            binds.push(v.to_string());
        }
        if let Some(p) = &pf {
            binds.push(p.sub.clone());
            binds.push(serde_json::to_string(&p.keys).unwrap());
            if !p.member_workspaces.is_empty() {
                let mw = serde_json::to_string(&p.member_workspaces).unwrap();
                binds.push(mw.clone());
                binds.push(mw);
            }
        }
        let refs: Vec<&str> = binds.iter().map(String::as_str).collect();
        let plan = explain(&pool, &sql, &refs).await;
        assert_eq!(
            count_of(&plan, "SEARCH t USING COVERING INDEX idx_tags_category_value_asset_id (category=? AND value=?)"),
            k,
            "{label}: exactly one covering-index seek per filter, plan: {plan}"
        );
        let member_arm = pf
            .as_ref()
            .map(|p| !p.member_workspaces.is_empty())
            .unwrap_or(false);
        // Every tags access is either a covering filter seek or (only when
        // the prefilter carries the member arm) that arm's per-MATCHED-row
        // workspace probe — the per-LIVE-row correlated probe is the defect.
        assert_eq!(
            count_of(&plan, "SEARCH t"),
            k + if member_arm { 1 } else { 0 },
            "{label}: no tags access beyond the filter seeks (and the member arm's own probe), plan: {plan}"
        );
        if !member_arm {
            assert_eq!(
                count_of(&plan, "idx_tags_asset_id_category_value"),
                0,
                "{label}: the old per-row probe index must not appear, plan: {plan}"
            );
        }
        assert!(
            count_of(&plan, "LIST SUBQUERY") + count_of(&plan, "CO-ROUTINE") >= k,
            "{label}: each filter's id set is materialized/co-routined ONCE, plan: {plan}"
        );
        assert!(
            !plan.contains("SCAN t")
                && !plan.contains("SCAN tags")
                && !plan.contains("SCAN a ")
                && !plan.contains("SCAN assets"),
            "{label}: ZERO table scan allowed, plan: {plan}"
        );
        assert!(
            plan.contains("SEARCH a USING"),
            "{label}: the live-set index stays the outer loop (the aggregate's own cost class), plan: {plan}"
        );
    }
    pool.close().await;
}

/// PIN 2 — the no-tag form is UNCHANGED: no tags access, the live-set index
/// the outer loop (with and without the prefilter).
#[tokio::test]
async fn plan_pin_staleness_no_tag_form_unchanged() {
    let pool = migrated_pool().await;
    seed_hot_shape(&pool, 60).await;
    let plan = explain(&pool, &build_staleness_probe_sql(false, 0, None), &[]).await;
    assert!(
        !plan.contains("SEARCH t"),
        "no tags access without tag filters, plan: {plan}"
    );
    assert!(
        plan.contains("SEARCH a USING"),
        "the live-set index drives, plan: {plan}"
    );
    let plan = explain(
        &pool,
        &build_staleness_probe_sql(false, 0, Some(&seat("member"))),
        &["stranger", "[\"nobody\"]"],
    )
    .await;
    assert!(
        !plan.contains("SEARCH t"),
        "no tags access without tag filters (prefiltered), plan: {plan}"
    );
    assert!(
        plan.contains("SEARCH a USING"),
        "the live-set index drives (prefiltered), plan: {plan}"
    );
    pool.close().await;
}

/// PIN 3 — the prefix lane: the BINARY id range is the INNER loop (the
/// primary key's covering range), each candidate sought by id; the
/// live-set covering walk is the pinned failure.
#[tokio::test]
async fn plan_pin_prefix_range_drives_from_the_primary_key() {
    let pool = migrated_pool().await;
    seed_hot_shape(&pool, 60).await;
    let plan = explain(
        &pool,
        build_prefix_range_sql(),
        &[
            "00000000-0000-4000-8000-00000000000",
            "00000000-0000-4000-8000-00000000001",
        ],
    )
    .await;
    assert!(
        plan.contains("(id>? AND id<?)"),
        "the id range is an index range on the primary key, plan: {plan}"
    );
    assert!(
        plan.contains("(id=?)"),
        "each candidate is sought by id, plan: {plan}"
    );
    assert!(
        !plan.contains("deleted_at=?") && !plan.contains("SCAN a ") && !plan.contains("SCAN assets"),
        "the live-set covering walk (deleted_at as the driving constraint) is the pinned failure, plan: {plan}"
    );
    // The bounds are exact by construction.
    assert_eq!(
        prefix_range_upper_bound("863cbaff-b").as_deref(),
        Some("863cbaff-c")
    );
    assert_eq!(
        prefix_range_upper_bound("0f0f0f0f-1111-4222-8333-44444444444f").as_deref(),
        Some("0f0f0f0f-1111-4222-8333-44444444444g")
    );
    assert_eq!(
        prefix_range_upper_bound("9999999").as_deref(),
        Some("999999:")
    );
    assert_eq!(prefix_range_upper_bound("").as_deref(), None);
    pool.close().await;
}

// ─────────────────────── GATE TWO: the equivalence pins ───────────────────────

/// The frozen v0.3.83 EXISTS form vs the shipped builder, through the REAL
/// repository method with the real binds, across five seats × every
/// filter form — on the duplicate-tag / soft-deleted / every-arm fixture.
#[tokio::test]
async fn staleness_new_form_equals_the_v0_3_83_form_across_seats_and_filters() {
    let pool = migrated_pool().await;
    seed_hot_shape(&pool, 240).await;
    let repo = SqliteAssetRepository::new(pool.clone());
    let hot: Vec<(String, String)> = vec![
        ("type".into(), "message".into()),
        ("to".into(), "mailbox-00".into()),
    ];
    let forms: Vec<(&str, Option<&str>, Vec<(String, String)>)> = vec![
        ("no tags, no fts", None, vec![]),
        ("one tag", None, vec![("to".into(), "mailbox-00".into())]),
        ("two tags", None, hot.clone()),
        (
            "two tags reversed",
            None,
            vec![hot[1].clone(), hot[0].clone()],
        ),
        (
            "a non-matching tag",
            None,
            vec![("to".into(), "mailbox-99".into())],
        ),
        ("entity tag", None, vec![("type".into(), "entity".into())]),
        ("fts only", Some("body"), vec![]),
        ("fts + two tags", Some("body"), hot.clone()),
        ("fts absent + two tags", Some("zzznosuchword"), hot.clone()),
    ];
    let mut checked = 0;
    for seat_name in ["stranger", "member", "creator", "seat", "banded"] {
        let pf = seat(seat_name);
        for (label, q, tags) in &forms {
            let fts = q.map(|s| s.to_string());
            // The NEW form — the real method (its own binds).
            let got = repo
                .staleness_probe(q.as_deref(), tags, Some(&pf))
                .await
                .unwrap_or_else(|e| panic!("{seat_name}/{label}: probe: {e}"));
            // The REFERENCE — the frozen text, binds in the v0.3.83 order:
            // fts → tag pairs → sub, keys, [member-workspaces ×2].
            let sql = reference_sql(fts.is_some(), tags.len(), Some(&pf));
            let keys = serde_json::to_string(&pf.keys).unwrap();
            let mw = serde_json::to_string(&pf.member_workspaces).unwrap();
            let mut binds: Vec<String> = vec![];
            if let Some(f) = &fts {
                // build_fts_match_query quotes every token — the reference binds
                // the same quoted text the shipped method derives.
                binds.push(format!("\"{f}\""));
            }
            for (c, v) in tags {
                binds.push(c.clone());
                binds.push(v.clone());
            }
            binds.push(pf.sub.clone());
            binds.push(keys);
            if !pf.member_workspaces.is_empty() {
                binds.push(mw.clone());
                binds.push(mw);
            }
            let refs: Vec<&str> = binds.iter().map(String::as_str).collect();
            let (count, max) = run_agg(&pool, &sql, &refs).await;
            assert_eq!(
                (got.count as i64, got.max_updated_at.clone()),
                (count, max),
                "{seat_name}/{label}: the new form must answer exactly the v0.3.83 form"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 45, "5 seats × 9 forms");
    // The FTS text must be QUOTED by the shipped path (build_fts_match_query)
    // — the reference binds the same quoted text the method derives: assert
    // the method's own FTS leg is live (a matching word counts > 0).
    let any = repo
        .staleness_probe(Some("body"), &[], None)
        .await
        .expect("fts probe");
    assert!(any.count > 0, "the fts form matches the seeded bodies");
    pool.close().await;
}

/// The prefix lane vs the frozen LIKE form over crafted ids: shared
/// prefixes, the 'f'/'9' last-char boundaries, a soft-deleted sibling, an
/// UPPERCASE probe (the contract's case-insensitivity), wildcards (literal
/// → absent), the absent probe, the 51 cap.
#[tokio::test]
async fn prefix_range_form_equals_the_like_form() {
    let pool = migrated_pool().await;
    let now = "2026-12-26T00:00:00.000000000+00:00";
    let crafted = [
        ("0f0f0f0f-1111-4222-8333-444444444444", None),
        ("0f0f0f0f-2222-4222-8333-444444444444", None),
        (
            "0f0f0f0f-3333-4222-8333-444444444444",
            Some("2026-12-26T01:00:00.000000000+00:00"),
        ),
        ("99999999-aaaa-4bbb-8ccc-dddddddddddd", None),
        ("9999999a-aaaa-4bbb-8ccc-dddddddddddd", None),
        ("abcdef01-1234-4abc-8def-0123456789ab", None),
    ];
    for (i, (id, deleted)) in crafted.iter().enumerate() {
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, 'c', ?, ?, 'seed', 'seed', ?, 'private', '', '[]')",
        )
        .bind(id)
        .bind(format!("crafted {i}"))
        .bind(now)
        .bind(now)
        .bind(deleted)
        .execute(&pool)
        .await
        .expect("crafted insert");
    }
    seed_hot_shape(&pool, 120).await; // random-ish shared prefixes + the 51-cap population
    let repo = SqliteAssetRepository::new(pool.clone());
    let like = |p: &str| -> String {
        let escaped = p
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        escaped
    };
    for probe in [
        "0f0f0f0f",
        "0F0F0F0F",
        "0f0f0f0f-1",
        "0f0f0f0f-3",
        "9999999",
        "99999999-a",
        "abcdef01",
        "ABCDEF01",
        "abcdef01-1234-4abc-8def-0123456789",
        "0",
        "f",
        "9",
        "00000000-0000-4000-8000-000000000000",
        "%",
        "_",
        "zzzzzzzz",
        "",
    ] {
        let pattern = format!("{}%", like(probe));
        let expected: Vec<String> = sqlx::query_as::<_, (String,)>(
            "SELECT id FROM assets WHERE id LIKE ? ESCAPE '\\' AND deleted_at IS NULL ORDER BY id LIMIT 51",
        )
        .bind(&pattern)
        .fetch_all(&pool)
        .await
        .expect("like reference")
        .into_iter()
        .map(|r| r.0)
        .collect();
        let got: Vec<String> = repo
            .get_by_id_prefix(probe)
            .await
            .unwrap_or_else(|e| panic!("prefix {probe:?}: {e}"))
            .into_iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(
            got, expected,
            "prefix {probe:?}: the range form must answer exactly the LIKE form"
        );
    }
    // The cap: a 1-char prefix never exceeds 51 rows, in id order.
    let got = repo.get_by_id_prefix("0").await.expect("cap probe");
    assert_eq!(got.len(), 51, "the 51-row cap holds");
    assert!(got.windows(2).all(|w| w[0].id < w[1].id), "ids in order");
    pool.close().await;
}

// ───────────────────────────── GATE THREE: the wire ─────────────────────────────

async fn wire_router(
    dir: std::path::PathBuf,
) -> (axum::Router, TenantPoolManager, String, std::path::PathBuf) {
    let services = sqlite_services().await;
    let tenant_manager = TenantPoolManager::new(services, dir.clone(), Vec::new());
    let auth_layer = AuthLayer::new(
        AuthConfig {
            enabled: false,
            issuer_url: "http://127.0.0.1:1".to_string(),
            expected_audience: None,
            dev_mode: true,
            userinfo_url: None,
            trusted_issuers: None,
        },
        ResourceServerClient::new(),
    );
    let app = build_router(tenant_manager.clone(), auth_layer, None);
    let band = uuid::Uuid::new_v4().to_string();
    tenant_manager
        .provision_instance(&band, None)
        .await
        .expect("band provisions (runs migration 006 through the production path)");
    let db_path = dir.join(&band).join("pdt.db");
    (app, tenant_manager, band, db_path)
}

async fn sqlite_services() -> Services {
    let pool = migrated_pool().await;
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool),
    )
}

async fn get(app: &axum::Router, band: &str, path: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .header("X-Instance-Id", band)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// Through the production provisioning path (migration 006 applied there):
/// the route answers the reference count for the walker's exact wire form,
/// the honest empty for an absent tag, and the prefix route resolves an
/// UPPERCASE probe to the canonical row.
#[tokio::test]
async fn wire_staleness_and_prefix_routes_answer_through_the_production_schema() {
    let dir = std::env::temp_dir().join(format!("pdt_staleness_pins_it_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let (app, tenant_manager, band, db_path) = wire_router(dir.clone()).await;
    assert!(db_path.exists(), "band db exists after provisioning");
    {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&db_path)
                    .foreign_keys(true),
            )
            .await
            .expect("open band db");
        seed_hot_shape(&pool, 120).await;
        // The index the route names must exist on the production-provisioned schema.
        let n: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_tags_category_value_asset_id'",
        )
        .fetch_one(&pool)
        .await
        .expect("sqlite_master");
        assert_eq!(n.0, 1, "migration 006 ran through provision_instance");
        // The reference count for the dev seat (the dev-mode seat sees everything: team_pass_all).
        let (count, max): (i64, Option<String>) = sqlx::query_as(&reference_sql(false, 2, None))
            .bind("type")
            .bind("message")
            .bind("to")
            .bind("mailbox-00")
            .fetch_one(&pool)
            .await
            .expect("reference");
        pool.close().await;

        let (status, body) = get(
            &app,
            &band,
            "/api/search/staleness?tag=type%3Amessage%2Cto%3Amailbox-00",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "200: {body}");
        assert_eq!(
            body["count"].as_u64(),
            Some(count as u64),
            "the wire count equals the reference: {body}"
        );
        assert_eq!(
            body["max_updated_at"].as_str().map(str::to_string),
            max,
            "the wire max equals the reference: {body}"
        );
        // The walker's exact wire form (nghr 24dbb1dd): the `tag` scalar, comma-separated.
        let (status, body) = get(
            &app,
            &band,
            "/api/search/staleness?tag=type%3Amessage%2Cto%3Amailbox-99",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "200: {body}");
        assert_eq!(body["count"].as_u64(), Some(0), "the honest empty: {body}");
        assert!(
            body["max_updated_at"].is_null(),
            "an empty scope answers null: {body}"
        );

        // The prefix lane on the wire: an 8-hex prefix (the caller types
        // HEX — a dashed probe is the service's own re-dash, never the
        // input) of a row with a unique prefix resolves to the canonical
        // row; a 1-char prefix the 120 seeds share answers 409.
        let unique = "7e5711a2-9b3c-4d5e-8f90-123456789abc";
        {
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    sqlx::sqlite::SqliteConnectOptions::new()
                        .filename(&db_path)
                        .foreign_keys(true),
                )
                .await
                .expect("reopen band db");
            sqlx::query(
                "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
                 VALUES (?, 'unique prefix row', 'c', '2026-12-26T00:00:00.000000000+00:00', '2026-12-26T00:00:00.000000000+00:00', 'seed', 'seed', NULL, 'private', '', '[]')",
            )
            .bind(unique)
            .execute(&pool)
            .await
            .expect("unique-prefix row");
            pool.close().await;
        }
        let (status, body) = get(
            &app,
            &band,
            &format!("/api/assets/{}", unique[..8].to_uppercase()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "200: {body}");
        // The wire key is `_id` (L42 — read the id from the response's own key).
        assert_eq!(
            body["_id"].as_str(),
            Some(unique),
            "the UPPERCASE probe resolves the canonical row: {body}"
        );
        let (status, body) = get(&app, &band, "/api/assets/0").await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "409 for an ambiguous prefix: {body}"
        );
    }
    drop(tenant_manager);
    let _ = std::fs::remove_dir_all(&dir);
}
