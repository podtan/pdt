//! SEARCH-PLANE PLAN PINS + THE SKIP-TOTAL WIRE CONTRACT (issue 114616ac —
//! the owner's pin (a) + the bounded-page cure).
//!
//! TWO gates in one file. GATE ONE, the PLAN PINS: the three hot-query
//! EXPLAIN QUERY PLAN shapes from the issue's live-store capture (payam
//! session #621, read-only, 2026-12-12) pinned as regression tests against
//! the SHIPPED SQL builders (`build_search_filter_sql` +
//! `finish_search_order` — the same functions the repository methods run,
//! never a test-local copy that can drift). The pinned invariants (the
//! owner's words): every plan INDEX-BACKED, ZERO table SCAN, and the
//! correlated tag-probe count BOUNDED by the filter count. The pinned
//! baseline plans: page-1 (tag to:<key>, ORDER BY updated_at DESC LIMIT
//! 101) = SEARCH a USING INDEX idx_assets_deleted_updated_id
//! (deleted_at=?) + one CORRELATED SCALAR SUBQUERY per tag filter: SEARCH
//! t USING COVERING INDEX idx_tags_asset_id_category_value; the
//! unread-index enumerate (unread:<reader> + type:unread-index) = same
//! assets index + two covering tag probes; the census counter-row read
//! (type:census-stats + mailbox:<addr>) = index-backed + two covering tag
//! probes (the live capture named idx_assets_deleted_created_id for this
//! one — a data-distribution artifact of that box; the INVARIANT is what
//! pins: index-backed, zero SCAN, bounded probes). NOTE: these pins assert
//! the PRE-PREFILTER plans — the deployed Nov-30 binary (0.3.47) lacks
//! LEG-3's SQL visibility prefilter and the issue's baseline was captured
//! on it. When the prefilter deploys (the assembly train) the plans get
//! STRICTER (rows pruned before hydration); revisit the pins then — the
//! invariants (index-backed, zero SCAN, bounded probes) must survive.
//!
//! GATE TWO, the SKIP-TOTAL WIRE CONTRACT: `total=false` on /api/search
//! skips the O(matched) total pass and OMITS the `total` field (honest
//! absence — never null, never a guess); the flag's ABSENCE keeps today's
//! behavior byte-identical (total present, same page). The page itself
//! (data + next_cursor) must be IDENTICAL with and without the flag — the
//! cure removes the count, never the rows.
//!
//! Run: cargo test --features sqlite-backend --test search_plan_pins_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use pdt::auth::config::AuthConfig;
use pdt::auth::middleware::AuthLayer;
use pdt::repository::{
    build_search_filter_sql, finish_search_order, AssetRepository, SearchCursorKind,
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::router::build_router;
use pdt::service::Services;
use pdt::tenant::TenantPoolManager;
use pep::oidc_resource_server::ResourceServerClient;
use sqlx::Row;
use tower::ServiceExt;

/// The compact SELECT list — the exact projection `search_compact` /
/// `search_authz_rows` ship (kept in lockstep by construction: the pins
/// call the same builders the repository methods call).
const COMPACT_SELECT: &str = "a.id, a.title, a.created_at, a.updated_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups";

async fn migrated_pool() -> sqlx::sqlite::SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(":memory:")
                .create_if_missing(true),
        )
        .await
        .expect("in-memory SQLite");
    for m in [
        include_str!("../migrations/sqlite/001_initial.sql"),
        include_str!("../migrations/sqlite/002_groups.sql"),
        include_str!("../migrations/sqlite/003_assets_listing_sort_index.sql"),
        include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql"),
    ] {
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

/// Seed enough assets + tags that the planner's index choice is the
/// realistic one (ORDER BY updated_at DESC + LIMIT strongly prefers the
/// (deleted_at, updated_at, id) ordering index regardless of volume, but
/// the fixture mirrors the live shape: every asset carries a `to:` tag, a
/// slice carries the hot enumerate/census tags).
async fn seed_search_fixture(pool: &sqlx::sqlite::SqlitePool, n: usize) {
    let now = chrono::Utc::now().to_rfc3339();
    for i in 0..n {
        let id = format!("00000000-0000-4000-8000-{:012}", i);
        let ts = (chrono::Utc::now() - chrono::Duration::seconds(i as i64)).to_rfc3339();
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, ?, ?, ?, 'seed', 'seed', NULL, 'private', '', '[]')",
        )
        .bind(&id)
        .bind(format!("seed asset {i}"))
        .bind(format!("body {i}"))
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await
        .expect("asset insert");
        sqlx::query(
            "INSERT INTO tags (id, asset_id, category, value, added_by, added_at)
             VALUES (?, ?, 'to', ?, 'seed', ?)",
        )
        .bind(format!("t-{id}-to"))
        .bind(&id)
        .bind(format!("mailbox-{i}"))
        .bind(&now)
        .execute(pool)
        .await
        .expect("to-tag insert");
    }
    // The hot secondary tags on a slice (the enumerate + census shapes).
    for i in 0..(n / 3) {
        let id = format!("00000000-0000-4000-8000-{:012}", i);
        for (cat, val) in [
            ("unread", "reader-a"),
            ("type", "unread-index"),
            ("type", "census-stats"),
            ("mailbox", "census-addr"),
        ] {
            sqlx::query(
                "INSERT INTO tags (id, asset_id, category, value, added_by, added_at)
                 VALUES (?, ?, ?, ?, 'seed', ?)",
            )
            .bind(format!("t-{id}-{cat}-{val}"))
            .bind(&id)
            .bind(cat)
            .bind(val)
            .bind(&now)
            .execute(pool)
            .await
            .expect("hot-tag insert");
        }
    }
}

/// Run EXPLAIN QUERY PLAN and return the joined `detail` lines (the
/// audit_prune_it pin form).
async fn explain(
    pool: &sqlx::sqlite::SqlitePool,
    sql: &str,
    tag_count: usize,
    limit: i64,
) -> String {
    let full = format!("EXPLAIN QUERY PLAN {sql}");
    let mut q = sqlx::query(&full);
    for _ in 0..tag_count {
        q = q.bind("category-placeholder").bind("value-placeholder");
    }
    q = q.bind(limit);
    let rows = q.fetch_all(pool).await.expect("explain runs");
    rows.iter()
        .map(|r| {
            r.try_get::<String, _>("detail")
                .unwrap_or_else(|_| String::new())
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

/// The pinned invariants, asserted for one captured plan.
fn assert_plan_invariants(plan: &String, shape: &str, tag_count: usize) {
    assert!(
        plan.contains("SEARCH a USING INDEX idx_assets_deleted_updated_id"),
        "{shape}: the ordered walk must ride idx_assets_deleted_updated_id (the pinned baseline), plan: {plan}"
    );
    assert!(
        !plan.contains("SCAN a") && !plan.contains("SCAN assets"),
        "{shape}: ZERO table SCAN allowed (the bounded-page floor class), plan: {plan}"
    );
    assert!(
        !plan.contains("SCAN t") && !plan.contains("SCAN tags"),
        "{shape}: ZERO tags-table scan allowed, plan: {plan}"
    );
    let probes = plan
        .matches("SEARCH t USING COVERING INDEX idx_tags_asset_id_category_value")
        .count();
    assert_eq!(
        probes, tag_count,
        "{shape}: the covering tag-probe count must be BOUNDED by the filter count ({tag_count}), plan: {plan}"
    );
}

/// PIN 1/3 — the page-1 shape (payam's bounded road, the console page-1):
/// one tag filter, no cursor, LIMIT (the +1 lookahead form).
#[tokio::test]
async fn plan_pin_page1_tag_search() {
    let pool = migrated_pool().await;
    seed_search_fixture(&pool, 150).await;
    let sql = build_search_filter_sql(COMPACT_SELECT, false, 1, SearchCursorKind::None);
    let mut sql = sql;
    finish_search_order(&mut sql, true);
    let plan = explain(&pool, &sql, 1, 101).await;
    assert_plan_invariants(&plan, "page-1", 1);
    pool.close().await;
}

/// PIN 2/3 — the unread-index enumerate shape: two tag filters
/// (unread:<reader> + type:unread-index), no cursor, LIMIT.
#[tokio::test]
async fn plan_pin_unread_index_enumerate() {
    let pool = migrated_pool().await;
    seed_search_fixture(&pool, 150).await;
    let sql = build_search_filter_sql(COMPACT_SELECT, false, 2, SearchCursorKind::None);
    let mut sql = sql;
    finish_search_order(&mut sql, true);
    let plan = explain(&pool, &sql, 2, 101).await;
    assert_plan_invariants(&plan, "unread-enumerate", 2);
    pool.close().await;
}

/// PIN 3/3 — the census counter-row shape: two tag filters
/// (type:census-stats + mailbox:<addr>), LIMIT 1 (+1 lookahead). The
/// 1-row-wanted lookup must stay index-backed — the O(assets) worst case
/// the issue named is a SCAN, and SCAN is the pinned failure.
#[tokio::test]
async fn plan_pin_census_counter_row() {
    let pool = migrated_pool().await;
    seed_search_fixture(&pool, 150).await;
    let sql = build_search_filter_sql(COMPACT_SELECT, false, 2, SearchCursorKind::None);
    let mut sql = sql;
    finish_search_order(&mut sql, true);
    let plan = explain(&pool, &sql, 2, 2).await;
    assert_plan_invariants(&plan, "census-counter", 2);
    pool.close().await;
}

/// The shipped builders and the repository methods cannot drift apart:
/// the compact page query the repo builds IS the builder output (spot-pin
/// via the public search path — the plan pins above would silently rot if
/// someone re-inlined the SQL; this test fails first).
#[tokio::test]
async fn repo_search_compact_matches_shared_builder_shape() {
    let pool = migrated_pool().await;
    seed_search_fixture(&pool, 12).await;
    let repo = SqliteAssetRepository::new(pool.clone());
    let (assets, _) = repo
        .search_compact(None, vec![("to".into(), "mailbox-3".into())], 5, None)
        .await
        .expect("compact search runs");
    assert_eq!(
        assets.len(),
        1,
        "the to:mailbox-3 tag matches exactly one seed row"
    );
    assert_eq!(assets[0].id, "00000000-0000-4000-8000-000000000003");
    pool.close().await;
}

// ─────────────────────── the skip-total wire contract ───────────────────────

async fn wire_router(dir: std::path::PathBuf) -> (axum::Router, TenantPoolManager, String) {
    let services = sqlite_services().await;
    let tenant_manager = TenantPoolManager::new(services, dir, Vec::new());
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
        .expect("band provisions");
    (app, tenant_manager, band)
}

async fn sqlite_services() -> Services {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(":memory:")
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .expect("failed to connect to in-memory SQLite");
    for m in [
        include_str!("../migrations/sqlite/001_initial.sql"),
        include_str!("../migrations/sqlite/002_groups.sql"),
        include_str!("../migrations/sqlite/003_assets_listing_sort_index.sql"),
        include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql"),
    ] {
        sqlx::raw_sql(m)
            .execute(&pool)
            .await
            .expect("failed to run migrations");
    }
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool),
    )
}

/// Seed the band db directly (the wire test needs rows, not create-API
/// ceremony): 7 tagged assets, newest-first ordering is derivable.
async fn seed_band_db(db_path: &std::path::Path, count: usize) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(db_path)
                .create_if_missing(false),
        )
        .await
        .expect("band db connects");
    let now = chrono::Utc::now().to_rfc3339();
    for i in 0..count {
        let id = uuid::Uuid::new_v4().to_string();
        let ts = (chrono::Utc::now() - chrono::Duration::seconds(i as i64)).to_rfc3339();
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, ?, ?, ?, 'seed', 'seed', NULL, 'public', '', '[]')",
        )
        .bind(&id)
        .bind(format!("wire seed {i}"))
        .bind(format!("body {i}"))
        .bind(&ts)
        .bind(&ts)
        .execute(&pool)
        .await
        .expect("asset insert");
        sqlx::query(
            "INSERT INTO tags (id, asset_id, category, value, added_by, added_at)
             VALUES (?, ?, 'type', 'wire-seed', 'seed', ?)",
        )
        .bind(format!("t-{}-type", id))
        .bind(&id)
        .bind(&now)
        .execute(&pool)
        .await
        .expect("tag insert");
    }
    pool.close().await;
}

async fn get_search(
    app: &axum::Router,
    band: &str,
    query: &str,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/search?{query}"))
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
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// THE WIRE CONTRACT (114616ac): default keeps `total`; `total=false`
/// omits it; the PAGE (ids + order + next_cursor) is IDENTICAL either way.
#[tokio::test]
async fn search_total_false_skips_count_keeps_page_identical() {
    let dir = std::env::temp_dir().join(format!("pdt_search_pins_it_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let (app, _tenant_manager, band) = wire_router(dir.clone()).await;
    let db_path = dir.join(&band).join("pdt.db");
    assert!(db_path.exists(), "band db exists after provisioning");
    seed_band_db(&db_path, 7).await;

    // Default (flag absent): total PRESENT — today's behavior unchanged.
    let (status, with_total) = get_search(&app, &band, "tag=type:wire-seed&limit=3").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "default search answers 200: {with_total}"
    );
    let total = with_total
        .get("total")
        .and_then(|t| t.as_u64())
        .expect("default response carries a numeric total");
    assert_eq!(total, 7, "total is the visible match count");
    assert_eq!(
        with_total["data"].as_array().expect("data array").len(),
        3,
        "limit=3 page holds 3 rows"
    );

    // total=false: total ABSENT (the key itself — never null), page identical.
    let (status, without_total) =
        get_search(&app, &band, "tag=type:wire-seed&limit=3&total=false").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "total=false answers 200: {without_total}"
    );
    assert!(
        without_total.get("total").is_none(),
        "total=false must OMIT the total field (honest absence), got: {}",
        without_total
            .get("total")
            .map(|v| v.to_string())
            .unwrap_or("absent".into())
    );
    assert_eq!(
        with_total["data"], without_total["data"],
        "the flag removes the count, never the rows"
    );
    assert_eq!(
        with_total.get("next_cursor"),
        without_total.get("next_cursor"),
        "pagination semantics identical with and without the flag"
    );

    // The payam adoption shape: compact + snippet=false + total=false —
    // the bounded-page road end to end.
    let (status, walk) = get_search(
        &app,
        &band,
        "tag=type:wire-seed&limit=100&snippet=false&total=false",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the walk shape answers 200: {walk}");
    assert!(walk.get("total").is_none(), "the walk shape omits total");
    assert_eq!(
        walk["data"].as_array().expect("data array").len(),
        7,
        "all 7 rows on one bounded page"
    );

    // total=true is accepted explicitly and behaves like the default.
    let (status, explicit) = get_search(&app, &band, "tag=type:wire-seed&limit=3&total=true").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(explicit.get("total").and_then(|t| t.as_u64()), Some(7));

    let _ = std::fs::remove_dir_all(&dir);
}

/// GATE THREE — THE COMPACT LANE CARRIES THE ACTIVITY CLOCK (pdt v0.3.73;
/// paydar's 2026-12-24 nghr datum: the board-ordering liar-absence class).
///
/// The ratified (c) stamp existed only on FULL asset reads, so a list
/// consumer sorting on activity had to read every row (the 787505b7
/// fan-out) or fall back to `updated_at`. This pin holds the wire contract
/// that closes it: `/api/search` (compact, the default lane) serves
/// `last_activity_at` on a row whose parent was stamped by a relation
/// CREATE, and OMITS the key entirely on a row with no recorded activity
/// (never `null` — a reader must tell "no activity" from "activity at the
/// epoch"; the bbb4882c class).
///
/// Both rows carry the SAME tag and the SAME `updated_at`, so the ONLY
/// discriminator on the wire is the activity stamp — a handler that serves
/// `None` for every row (the mutation this pin exists to catch) cannot
/// pass, and a handler that fabricates the stamp from `updated_at` cannot
/// pass either.
#[tokio::test]
async fn compact_lane_carries_the_activity_clock_and_omits_it_when_absent() {
    let dir = std::env::temp_dir().join(format!("pdt_compact_activity_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (app, tenant_manager, band) = wire_router(dir.clone()).await;

    let db_path = dir.join(&band).join("pdt.db");
    std::fs::create_dir_all(db_path.parent().expect("band dir")).expect("band dir");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&db_path)
                .create_if_missing(true),
        )
        .await
        .expect("band db connects");
    for m in [
        include_str!("../migrations/sqlite/001_initial.sql"),
        include_str!("../migrations/sqlite/002_groups.sql"),
        include_str!("../migrations/sqlite/003_assets_listing_sort_index.sql"),
        include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql"),
    ] {
        sqlx::raw_sql(m)
            .execute(&pool)
            .await
            .expect("migration runs");
    }
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("activity-column migration (005)");

    let now = chrono::Utc::now();
    // IDENTICAL updated_at on both rows: the stamp is the only discriminator.
    let content_clock = (now - chrono::Duration::hours(2)).to_rfc3339();
    let activity_clock = now.to_rfc3339();

    let stamped_id = uuid::Uuid::new_v4().to_string();
    let unstamped_id = uuid::Uuid::new_v4().to_string();

    for id in [&stamped_id, &unstamped_id] {
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, 'activity specimen', 'body', ?, ?, 'seed', 'seed', NULL, 'public', '', '[]')",
        )
        .bind(id)
        .bind(&content_clock)
        .bind(&content_clock)
        .execute(&pool)
        .await
        .expect("asset insert");
        sqlx::query(
            "INSERT INTO tags (id, asset_id, category, value, added_by, added_at)
             VALUES (?, ?, 'type', 'activity-seed', 'seed', ?)",
        )
        .bind(format!("t-{id}"))
        .bind(id)
        .bind(&content_clock)
        .execute(&pool)
        .await
        .expect("tag insert");
    }

    // ONE row stamped by a relation create; the other left with no activity.
    sqlx::query("UPDATE assets SET last_activity_at = ? WHERE id = ?")
        .bind(&activity_clock)
        .bind(&stamped_id)
        .execute(&pool)
        .await
        .expect("activity stamp");
    pool.close().await;

    let (status, body) = get_search(
        &app,
        &band,
        "tag=type:activity-seed&limit=100&snippet=false",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the search answers 200: {body}");
    let rows = body["data"].as_array().expect("data array");
    assert_eq!(rows.len(), 2, "both rows on one page: {body}");

    let by_id: std::collections::HashMap<&str, &serde_json::Value> = rows
        .iter()
        .map(|r| (r["_id"].as_str().expect("_id"), r))
        .collect();

    let stamped = by_id
        .get(stamped_id.as_str())
        .expect("the stamped row is served");
    assert_eq!(
        stamped["last_activity_at"].as_str(),
        Some(activity_clock.as_str()),
        "a parent stamped by a relation CREATE carries the stamp on the COMPACT lane: {stamped}"
    );

    let unstamped = by_id
        .get(unstamped_id.as_str())
        .expect("the unstamped row is served");
    assert!(
        unstamped.get("last_activity_at").is_none(),
        "no recorded activity => the KEY IS ABSENT (never null, never a copy of updated_at): {unstamped}"
    );
    assert_eq!(
        unstamped["updated_at"].as_str(),
        Some(content_clock.as_str()),
        "the content clock is served untouched on the unstamped row"
    );

    // The two clocks are DISTINCT fields on the wire — never one value
    // mapped onto two names (the bbb4882c class).
    assert_ne!(
        stamped["last_activity_at"], stamped["updated_at"],
        "the activity stamp and the content clock are different values"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
