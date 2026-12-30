//! THE SEARCH TOTAL PASS'S COUNT FORM — THE BAND-GROUP AGGREGATE (pdt
//! v0.3.81 — the O(store) read-path cure; the #670 analysis).
//!
//! THE CLASS: `GET /api/search` with `total=true` (the default) fetched
//! EVERY match (compact projection), hydrated EVERY tag row in 500-chunk
//! `IN` queries, built one `Asset` per row in memory, and only then
//! batch-Cedar-filtered — to produce a COUNT. On the 48,151-row / 220,059-
//! tag payam namespace leaf (966 MB RAM · 640 MB swap · 1 core) that pass
//! WAS the slow-statement family (343 + 30 sqlx slow statements per
//! band; p50 2 s · max 62.4 s under ~203 searches/min).
//!
//! THE CURE: ONE aggregate — the match set grouped in SQL by the FULL
//! Cedar-entity input tuple (`created_by` · the auth_context band columns
//! · each band category's first-stored tag value · the per-asset seat
//! flag) with the row count per group; one Cedar verdict per distinct
//! (band, member-flag) — the batched row filter's own dedup law — and the
//! visible total is the sum of the allowed groups. EXACT by the honest-
//! total law (00318672): the equivalence with the materialized pass is
//! THE pin, across seats that exercise every permit arm and across the
//! filter forms; a count path that ignored verdicts (summed every group)
//! fails the stranger/member discrimination; a count path that mis-keyed
//! a band fails the duplicate-tag and seat-fold pins.
//!
//! Run: cargo test --features sqlite-backend --test search_band_count_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::collections::HashMap;
use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use pep::cedar::{CedarAuthorizer, CedarConfig};
use pep::oidc::types::JwtClaims;
use sqlx::Row;
use tower::ServiceExt;

use pdt::auth::config::AuthConfig;
use pdt::auth::middleware::AuthLayer;
use pdt::cedar::enforcement::{
    count_visible_by_band_resolved, filter_by_permission_batched_resolved, visibility_prefilter,
    ResolvedAuthz,
};
use pdt::repository::{
    build_search_band_groups_sql, AssetRepository, SqliteAssetRepository, SqliteAuditRepository,
    SqliteCollectionRepository, SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::router::build_router;
use pdt::service::Services;
use pdt::tenant::TenantPoolManager;
use pep::oidc_resource_server::ResourceServerClient;

// ───────────────────────────── the fixture ─────────────────────────────

const SUB: &str = "creator-sub";
const OTHER: &str = "other-sub";
const WS_ID: &str = "11111111-2222-4333-8444-555555555555";
/// A second seat whose OWN asset is PRIVATE: the per-asset seat flag
/// admits only the team permit, so the row SURVIVES the SQL prefilter (it
/// could match) and is DENIED by Cedar — the discriminator that separates
/// "sum with verdicts" from "sum without verdicts" (the M1 mutation).
const WS2_ID: &str = "22222222-3333-4444-8555-666666666666";
const LEAF_WS: &str = "99999999-8888-4777-8666-555555555555";

/// One seeded row — the band columns + the tags in STORAGE ORDER (the
/// insertion order is the rowid order the first-stored law reads).
struct SeedRow {
    id: &'static str,
    created_by: &'static str,
    visibility: Option<&'static str>,
    owner_groups: &'static str,
    tags: &'static [(&'static str, &'static str)],
    content: &'static str,
    deleted: bool,
}

const fn row(
    id: &'static str,
    created_by: &'static str,
    visibility: Option<&'static str>,
    owner_groups: &'static str,
    tags: &'static [(&'static str, &'static str)],
) -> SeedRow {
    SeedRow {
        id,
        created_by,
        visibility,
        owner_groups,
        tags,
        content: "plain body",
        deleted: false,
    }
}

/// 14 rows, 13 live: every permit arm of rbac.cedar has a row, plus the
/// duplicate-band-tag specimen, the empty-string-tag specimen, the
/// grandfathered row, the seat workspace and its shared child, and one
/// soft-deleted row the match set must exclude.
const FIXTURE: &[SeedRow] = &[
    // a1 — the creator's private row (the created_by permit).
    row(
        "a0000000-0000-4000-8000-000000000001",
        SUB,
        Some("private"),
        "[]",
        &[
            ("status", "open"),
            ("asset_type", "document"),
            ("workspace", LEAF_WS),
        ],
    ),
    // a2 — team row the tarrah-team group reads (the band permit).
    row(
        "a0000000-0000-4000-8000-000000000002",
        OTHER,
        Some("team"),
        "[\"tarrah-team\"]",
        &[("status", "open"), ("asset_type", "document")],
    ),
    // a3 — team row only a workspace member reads (the base arm).
    row(
        "a0000000-0000-4000-8000-000000000003",
        OTHER,
        Some("team"),
        "[\"someone-else\"]",
        &[("status", "closed"), ("asset_type", "document")],
    ),
    // a4 — grandfathered: no auth_context at all (the no-visibility permit).
    row(
        "a0000000-0000-4000-8000-000000000004",
        OTHER,
        None,
        "NULL",
        &[("status", "open")],
    ),
    // a5 — public.
    row(
        "a0000000-0000-4000-8000-000000000005",
        OTHER,
        Some("public"),
        "[]",
        &[("asset_type", "note")],
    ),
    // a6 — public with TWO status tags: `open` stored first, `archived`
    // second — the first-stored law's specimen (a band keyed on the
    // second value would be a different group than the row's own entity).
    row(
        "a0000000-0000-4000-8000-000000000006",
        OTHER,
        Some("public"),
        "[]",
        &[
            ("status", "open"),
            ("status", "archived"),
            ("asset_type", "document"),
        ],
    ),
    // a7 — the seat workspace's OWN row (team; a seat holder's per-asset
    // flag turns the base arm on for exactly this row).
    row(
        WS_ID,
        OTHER,
        Some("team"),
        "[\"ws-admins\"]",
        &[("asset_type", "workspace")],
    ),
    // a8 — the workspace's shared child (the workspace-share arm: a seat
    // holder reads it through member_workspaces, nobody else).
    row(
        "a0000000-0000-4000-8000-000000000008",
        OTHER,
        Some("team"),
        "[\"ws-admins\"]",
        &[("workspace", WS_ID)],
    ),
    // a9 — public with an EMPTY-VALUED status tag: a present attr with
    // value "" — a different Cedar entity than "no status tag" (a5).
    row(
        "a0000000-0000-4000-8000-000000000009",
        OTHER,
        Some("public"),
        "[]",
        &[("status", "")],
    ),
    // a10 — soft-deleted: in NO match set.
    SeedRow {
        id: "a0000000-0000-4000-8000-000000000010",
        created_by: OTHER,
        visibility: Some("public"),
        owner_groups: "[]",
        tags: &[("asset_type", "document")],
        content: "plain body",
        deleted: true,
    },
    // a11 — org.
    row(
        "a0000000-0000-4000-8000-000000000011",
        OTHER,
        Some("org"),
        "[]",
        &[],
    ),
    // a12 — the creator's needle (the q + tag-filter forms).
    SeedRow {
        id: "a0000000-0000-4000-8000-000000000012",
        created_by: SUB,
        visibility: Some("private"),
        owner_groups: "[]",
        tags: &[("type", "doc")],
        content: "the needle body",
        deleted: false,
    },
    // a13 — the group's needle (the q + tag-filter forms under the band).
    SeedRow {
        id: "a0000000-0000-4000-8000-000000000013",
        created_by: OTHER,
        visibility: Some("team"),
        owner_groups: "[\"tarrah-team\"]",
        tags: &[("type", "doc")],
        content: "needle too",
        deleted: false,
    },
    // a14 — the second seat's own row, PRIVATE by another creator: kept by
    // the prefilter's seat-id arm, denied by Cedar for every seat here.
    row(
        WS2_ID,
        OTHER,
        Some("private"),
        "[]",
        &[("asset_type", "workspace")],
    ),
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
    // Migration 006 — the tag-driving covering index (category, value,
    // asset_id). The band-groups aggregate's materialized band subquery
    // rides it (`INDEXED BY idx_tags_category_value_asset_id`), the same
    // index the staleness aggregate's tag semi-join rides (v0.3.84). The
    // fixture must carry it or the aggregate's plan errors "no such index".
    sqlx::raw_sql(include_str!(
        "../migrations/sqlite/006_tags_category_value_asset_id.sql"
    ))
    .execute(&pool)
    .await
    .expect("tag-index migration (006)");
    pool
}

fn services(pool: sqlx::sqlite::SqlitePool) -> Services {
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool),
    )
}

async fn seed(pool: &sqlx::sqlite::SqlitePool) {
    let now = chrono::Utc::now().to_rfc3339();
    for (i, r) in FIXTURE.iter().enumerate() {
        let ts = (chrono::Utc::now() - chrono::Duration::seconds(i as i64)).to_rfc3339();
        let owner_groups: Option<String> = if r.owner_groups == "NULL" {
            None
        } else {
            Some(r.owner_groups.to_string())
        };
        // The grandfathered row is ALL-NULL on the band columns — any
        // `Some` (even "") makes an auth_context (the compact row's rule).
        let confidentiality = r.visibility.map(|_| "");
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, last_activity_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)",
        )
        .bind(r.id)
        .bind(format!("row {}", r.id))
        .bind(r.content)
        .bind(&ts)
        .bind(&ts)
        .bind(r.created_by)
        .bind(r.created_by)
        .bind(r.deleted.then_some(&now))
        .bind(r.visibility)
        .bind(confidentiality)
        .bind(owner_groups)
        .execute(pool)
        .await
        .expect("asset insert");
        // Tags in STORAGE ORDER — the rowid order is the insertion order.
        for (j, (category, value)) in r.tags.iter().enumerate() {
            sqlx::query(
                "INSERT INTO tags (id, asset_id, category, value, added_by, added_at)
                 VALUES (?, ?, ?, ?, 'seed', ?)",
            )
            .bind(format!("t-{i}-{j}"))
            .bind(r.id)
            .bind(category)
            .bind(value)
            .bind(&now)
            .execute(pool)
            .await
            .expect("tag insert");
        }
    }
}

// ───────────────────────────── the seats ─────────────────────────────

/// The REAL policy set + schema (embedded — the bytes the binary ships).
fn test_authorizer() -> CedarAuthorizer {
    let config = CedarConfig {
        policy_path: PathBuf::from("/nonexistent/policies.cedar"),
        schema_path: None,
        entities_path: None,
        default_decision: Default::default(),
        validate_on_load: true,
        policy_store_url: None,
        policy_store_token: None,
        embedded_policy: Some(include_str!("../policies/rbac.cedar")),
        embedded_schema: Some(include_str!("../policies/schema.cedarschema")),
    };
    CedarAuthorizer::new(config).expect("embedded policy loads")
}

fn make_claims(sub: &str, groups: &[&str]) -> JwtClaims {
    let mut extra = HashMap::new();
    extra.insert(
        "groups".to_string(),
        serde_json::Value::Array(
            groups
                .iter()
                .map(|g| serde_json::Value::String(g.to_string()))
                .collect(),
        ),
    );
    JwtClaims {
        sub: sub.to_string(),
        iss: "https://idp.tanbal.ir".to_string(),
        aud: None,
        exp: 9999999999,
        iat: None,
        email: Some(format!("{sub}@example.com")),
        name: None,
        preferred_username: None,
        extra,
    }
}

fn resolved(groups: Vec<&str>, admin: bool, member: bool, seats: Vec<&str>) -> ResolvedAuthz {
    ResolvedAuthz {
        effective_groups: groups.iter().map(|g| g.to_string()).collect(),
        admin_bypass: admin,
        workspace_member: member,
        seat_workspaces: seats.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

struct Scenario {
    name: &'static str,
    claims: JwtClaims,
    resolved: ResolvedAuthz,
}

/// Six seats — every permit arm of the policy is the ONLY thing letting a
/// row through for at least one seat, so a count path that skipped the
/// verdicts (or mis-keyed one arm) cannot match every seat.
fn scenarios() -> Vec<Scenario> {
    vec![
        Scenario {
            name: "stranger (no groups, no member, no seat)",
            claims: make_claims("stranger-sub", &[]),
            resolved: resolved(vec![], false, false, vec![]),
        },
        Scenario {
            name: "workspace member + tarrah-team",
            claims: make_claims("member-sub", &["tarrah-team"]),
            resolved: resolved(vec!["tarrah-team"], false, true, vec![]),
        },
        Scenario {
            name: "seat holder (no groups)",
            claims: make_claims("seat-sub", &[]),
            resolved: resolved(vec![], false, false, vec![WS_ID, WS2_ID]),
        },
        Scenario {
            name: "seat holder + member + group (every arm at once)",
            claims: make_claims("all-arms-sub", &["tarrah-team"]),
            resolved: resolved(vec!["tarrah-team"], false, true, vec![WS_ID, WS2_ID]),
        },
        Scenario {
            name: "the creator",
            claims: make_claims(SUB, &[]),
            resolved: resolved(vec![], false, false, vec![]),
        },
        Scenario {
            name: "instance admin (the audited bypass)",
            claims: make_claims("admin-sub", &[]),
            resolved: resolved(vec![], true, false, vec![]),
        },
    ]
}

/// The policy's own arithmetic per seat for the unfiltered match set —
/// the predicted shape IS the pin (a count path that returned the raw
/// match count for every seat would pass a self-comparison and fail here).
fn predicted_unfiltered(seat: &str) -> u64 {
    match seat {
        "stranger (no groups, no member, no seat)" => 5, // a4 a5 a6 a9 a11
        "workspace member + tarrah-team" => 10,          // + a2 a3 a7 a8 a13
        "seat holder (no groups)" => 7, // + a7 (the per-asset flag) a8 (the share arm)
        "seat holder + member + group (every arm at once)" => 10,
        "the creator" => 7, // + a1 a12
        "instance admin (the audited bypass)" => 13,
        other => panic!("no predicted shape for seat {other}"),
    }
}

/// The needle rows (a12 by the creator, a13 by the band) — the q / tag
/// filter forms narrow to exactly these two.
fn predicted_filtered(seat: &str) -> u64 {
    match seat {
        "stranger (no groups, no member, no seat)" | "seat holder (no groups)" => 0,
        "workspace member + tarrah-team" | "seat holder + member + group (every arm at once)" => 1, // a13
        "the creator" => 1, // a12
        "instance admin (the audited bypass)" => 2,
        other => panic!("no predicted shape for seat {other}"),
    }
}

type Filters = Vec<(Option<&'static str>, Vec<(&'static str, &'static str)>)>;

fn filter_forms() -> Filters {
    vec![
        (None, vec![]),
        (None, vec![("type", "doc")]),
        (Some("needle"), vec![]),
        (Some("needle"), vec![("type", "doc")]),
    ]
}

/// THE EQUIVALENCE HARNESS — one seat × one filter form: the aggregate's
/// row sum equals the materialized pass's match count (the SAME WHERE),
/// the Cedar-summed total equals the materialized pass's filtered count,
/// and both equal the policy's predicted shape.
async fn assert_equivalence(
    services: &Services,
    authorizer: &CedarAuthorizer,
    scenario: &Scenario,
    q: Option<&str>,
    tags: &[(&str, &str)],
    expected: u64,
) -> u64 {
    let pf = visibility_prefilter(&scenario.claims, &scenario.resolved);
    let tag_filters: Vec<(String, String)> = tags
        .iter()
        .map(|(c, v)| (c.to_string(), v.to_string()))
        .collect();

    let rows = services
        .assets()
        .search_authz_rows_prefiltered(q, tag_filters.clone(), pf.as_ref())
        .await
        .expect("the materialized pass runs");
    let groups = services
        .assets()
        .search_band_groups_prefiltered(
            q,
            tag_filters,
            pf.as_ref(),
            &scenario.resolved.seat_workspaces,
        )
        .await
        .expect("the aggregate runs")
        .expect("the sqlite backend carries the band-count lane");

    let summed: u64 = groups.iter().map(|g| g.count).sum();
    assert_eq!(
        summed,
        rows.len() as u64,
        "{} / q={q:?} tags={tags:?}: the aggregate must read the SAME match set as the materialized pass (the shared WHERE)",
        scenario.name
    );

    let materialized = filter_by_permission_batched_resolved(
        authorizer,
        &scenario.claims,
        &scenario.resolved,
        Some("leaf"),
        "View",
        rows,
    )
    .len() as u64;
    let counted = count_visible_by_band_resolved(
        authorizer,
        &scenario.claims,
        &scenario.resolved,
        Some("leaf"),
        "View",
        groups,
    );

    assert_eq!(
        counted, materialized,
        "{} / q={q:?} tags={tags:?}: the band-group total must EQUAL the materialized total",
        scenario.name
    );
    assert_eq!(
        counted, expected,
        "{} / q={q:?} tags={tags:?}: the predicted shape (the policy's own arithmetic) — a count path that skipped the verdicts fails here",
        scenario.name
    );
    counted
}

/// ★ THE PIN: six seats × four filter forms — the COUNT form equals the
/// materialized form on every one, and every seat reads its predicted
/// shape. The seats are chosen so that the same match set yields SIX
/// different verdict partitions (the stranger's 5, the member's 10, the
/// seat holder's 7, the creator's 7 by a different partition, the admin's
/// 12) — a count path that summed groups without verdicts answers 12 for
/// every seat and fails.
#[tokio::test]
async fn band_count_equals_the_materialized_total_across_seats_and_filters() {
    let pool = migrated_pool().await;
    seed(&pool).await;
    let services = services(pool.clone());
    let authorizer = test_authorizer();

    for scenario in scenarios() {
        for (q, tags) in filter_forms() {
            let expected = if q.is_some() || !tags.is_empty() {
                predicted_filtered(scenario.name)
            } else {
                predicted_unfiltered(scenario.name)
            };
            assert_equivalence(&services, &authorizer, &scenario, q, &tags, expected).await;
        }
    }
    // The discrimination, stated twice. (a) The partitions differ across
    // seats on the SAME store (13 live rows).
    let all = scenarios();
    let stranger = &all[0];
    let member = &all[1];
    let s = assert_equivalence(&services, &authorizer, stranger, None, &[], 5).await;
    let m = assert_equivalence(&services, &authorizer, member, None, &[], 10).await;
    assert!(
        s < m && m < 13,
        "the count must follow the VERDICTS, not the match set: stranger {s} < member {m} < admin 13"
    );
    // (b) ★ THE VERDICT DISCRIMINATOR: for the seat holder the SQL
    // prefilter's superset is STRICTLY larger than the visible set — the
    // private second seat's own row survives the pass and is DENIED by
    // Cedar — so a count path that summed the groups without verdicts
    // would read 8 here, not 7 (the M1 mutation's missing pin, found and
    // added this session).
    let holder = &all[2];
    let pf = visibility_prefilter(&holder.claims, &holder.resolved).expect("narrowed");
    let groups = services
        .assets()
        .search_band_groups_prefiltered(None, vec![], Some(&pf), &holder.resolved.seat_workspaces)
        .await
        .unwrap()
        .unwrap();
    let summed: u64 = groups.iter().map(|g| g.count).sum();
    assert_eq!(summed, 8, "the seat holder's prefiltered superset: 5 open + the team seat row + its child + the PRIVATE seat row");
    let counted = count_visible_by_band_resolved(
        &authorizer,
        &holder.claims,
        &holder.resolved,
        Some("leaf"),
        "View",
        groups,
    );
    assert_eq!(
        counted, 7,
        "and the verdicts narrow it to 7 — the private seat row is denied"
    );
    pool.close().await;
}

/// ★ THE HYDRATE BIND + THE FIRST-STORED LAW (v0.3.81, both paths): the
/// materialized pass HYDRATES TAGS AT ALL (pre-cure, since 00318672, the
/// batched hydrate's `IN` list was never bound — every total-pass asset
/// was tag-less; the first assertion below is RED against that code =
/// CONTROL-F), and a row with two `status` tags keys its band on the
/// FIRST-STORED value (lowest rowid) — the materialized pass hydrates
/// tags in explicit storage order and reads that value; the aggregate's
/// correlated probe picks the same row. The specimen a6 (public, `open`
/// then `archived`) must land in ONE group keyed `open`, and NO group
/// keyed `archived` may exist for it.
#[tokio::test]
async fn first_stored_band_tag_wins_on_both_paths() {
    let pool = migrated_pool().await;
    seed(&pool).await;
    let services = services(pool.clone());
    let claims = make_claims("stranger-sub", &[]);
    let resolved = resolved(vec![], false, false, vec![]);
    let pf = visibility_prefilter(&claims, &resolved);

    let rows = services
        .assets()
        .search_authz_rows_prefiltered(None, vec![], pf.as_ref())
        .await
        .expect("materialized pass");
    let dup = rows
        .iter()
        .find(|a| a.id == "a0000000-0000-4000-8000-000000000006")
        .expect("the duplicate-tag specimen is in the match set");
    let statuses: Vec<&str> = dup
        .tags
        .iter()
        .filter(|t| t.category == "status")
        .map(|t| t.value.as_str())
        .collect();
    assert_eq!(
        statuses,
        vec!["open", "archived"],
        "the materialized pass HYDRATES the row's tags, in STORAGE order (first-stored first)"
    );
    assert_eq!(
        dup.tags
            .iter()
            .find(|t| t.category == "status")
            .map(|t| t.value.as_str()),
        Some("open"),
        "the materialized entity keys the band on the first-stored value"
    );
    // The hydrate bind, across the match set: every tag row of the five
    // visible-to-the-SQL-pass rows reaches its asset (a4 1 · a5 1 · a6 3 ·
    // a9 1 · a11 0 = 6) — pre-cure this read 0.
    let hydrated: usize = rows.iter().map(|a| a.tags.len()).sum();
    assert_eq!(
        hydrated, 6,
        "every tag row of the match set is hydrated exactly once"
    );

    let groups = services
        .assets()
        .search_band_groups_prefiltered(None, vec![], pf.as_ref(), &[])
        .await
        .unwrap()
        .unwrap();
    let open_group = groups
        .iter()
        .find(|g| {
            g.created_by == OTHER
                && g.visibility.as_deref() == Some("public")
                && g.status.as_deref() == Some("open")
                && g.asset_type.as_deref() == Some("document")
        })
        .expect("the specimen's group is keyed on the FIRST-STORED status");
    assert_eq!(
        open_group.count, 1,
        "exactly one row in the open+document public group"
    );
    assert!(
        !groups
            .iter()
            .any(|g| g.status.as_deref() == Some("archived")),
        "no group may be keyed on the second-stored value — the specimen must not split"
    );
    assert_eq!(
        groups.iter().map(|g| g.count).sum::<u64>(),
        rows.len() as u64,
        "the whole match set is accounted for exactly once"
    );
    pool.close().await;
}

/// ★ THE BAND-SHAPE PINS: the grandfathered row (no auth_context) is its
/// own group and never enforced; an EMPTY-VALUED status tag is a present
/// attribute — a different group from "no status tag" (both counted for
/// everyone); the per-asset SEAT flag folds into the group key only when
/// the caller holds seats (the seat workspace's own row carries seat=true,
/// every other group seat=false, and the flag-less caller reads the
/// constant false).
#[tokio::test]
async fn band_shape_grandfathered_empty_tag_and_seat_fold() {
    let pool = migrated_pool().await;
    seed(&pool).await;
    let services = services(pool.clone());

    // A caller WITHOUT seats: the seat column is constant false.
    let plain = resolved(vec![], false, false, vec![]);
    let claims = make_claims("stranger-sub", &[]);
    let pf = visibility_prefilter(&claims, &plain);
    let groups = services
        .assets()
        .search_band_groups_prefiltered(None, vec![], pf.as_ref(), &[])
        .await
        .unwrap()
        .unwrap();
    assert!(
        groups.iter().all(|g| !g.seat),
        "a caller without seats reads seat=false on every group"
    );
    let grandfathered = groups
        .iter()
        .find(|g| g.created_by == OTHER && g.visibility.is_none())
        .expect("the grandfathered row is a group");
    assert!(
        !grandfathered.enforced(),
        "no auth_context → never Cedar-enforced (always counted)"
    );
    assert!(
        grandfathered.auth_context().is_none(),
        "the representative builds NO auth_context for a NULL band — the no-visibility permit arm"
    );
    let empty_status = groups
        .iter()
        .find(|g| g.status.as_deref() == Some(""))
        .expect("an empty-valued status tag is its own group (a present attribute)");
    assert_eq!(empty_status.count, 1, "a9 alone");
    let rep = empty_status.representative();
    assert_eq!(
        rep.auth_context.as_ref().map(|c| c.visibility.as_str()),
        Some("public"),
        "the representative carries the band columns as auth_context"
    );
    assert_eq!(
        rep.tags.iter().find(|t| t.category == "status").map(|t| t.value.as_str()),
        Some(""),
        "an empty-valued tag is PRESENT on the representative (a distinct Cedar entity from no-tag)"
    );
    let no_status_public = groups
        .iter()
        .find(|g| {
            g.created_by == OTHER && g.visibility.as_deref() == Some("public") && g.status.is_none()
        })
        .expect("a no-status public row is its own group");
    assert_eq!(
        no_status_public.count, 1,
        "a5 (note) alone — a6 carries a status tag"
    );

    // A SEAT HOLDER (two seats): the seat workspaces' own rows fold to
    // seat=true, every other group stays seat=false — the per-asset OR is
    // IN the key.
    let holder = resolved(vec![], false, false, vec![WS_ID, WS2_ID]);
    let hclaims = make_claims("seat-sub", &[]);
    let hpf = visibility_prefilter(&hclaims, &holder);
    let hgroups = services
        .assets()
        .search_band_groups_prefiltered(None, vec![], hpf.as_ref(), &holder.seat_workspaces)
        .await
        .unwrap()
        .unwrap();
    let seat_groups: Vec<_> = hgroups.iter().filter(|g| g.seat).collect();
    assert_eq!(
        seat_groups.len(),
        2,
        "exactly two groups carry the seat flag — the two seat workspaces' own rows (distinct bands: team vs private)"
    );
    assert_eq!(seat_groups[0].count, 1);
    assert_eq!(seat_groups[1].count, 1);
    assert!(
        seat_groups
            .iter()
            .any(|g| g.asset_type.as_deref() == Some("workspace")
                && g.visibility.as_deref() == Some("team")),
        "one of them is the team seat workspace's row (asset_type workspace)"
    );
    assert!(
        seat_groups
            .iter()
            .any(|g| g.visibility.as_deref() == Some("private")),
        "the other is the PRIVATE seat workspace's own row — kept by the pass, denied by Cedar for this seat"
    );
    let hrows = services
        .assets()
        .search_authz_rows_prefiltered(None, vec![], hpf.as_ref())
        .await
        .unwrap();
    assert_eq!(hrows.len(), 8, "the seat holder's prefiltered match set: the five open rows + the team seat row + its shared child + the private seat row");
    assert_eq!(
        hgroups.iter().map(|g| g.count).sum::<u64>(),
        hrows.len() as u64,
        "the seat fold changes the grouping, never the match set"
    );
    assert!(
        hrows.iter().any(|a| a.id == WS_ID),
        "★ the per-asset seat arm: the workspace's OWN row now survives the SQL pass for its seat holder (pre-cure: dropped — openable by id, absent from every listing and from the total)"
    );
    pool.close().await;
}

/// ★ THE ADMIN CONTRACT under Ruling ADD598 (pdt v0.3.88): the bypass
/// returns the whole count (13 — every live row) and the two FORMS write
/// NOTHING (a form is a pass, not a served page — the request's ONE entry
/// is the handler's `audit_bypass_widening_once` over the served page,
/// pinned on the wire by tests/audit_when_widens_it.rs). This fixture DOES
/// widen (a1 is another creator's PRIVATE row) — the materialized form
/// and the count form still agree under the bypass.
#[tokio::test]
async fn admin_bypass_counts_the_whole_match_set_and_the_forms_never_write() {
    let pool = migrated_pool().await;
    seed(&pool).await;
    let services = services(pool.clone());
    let authorizer = test_authorizer();
    let scenario = Scenario {
        name: "admin",
        claims: make_claims("admin-sub", &[]),
        resolved: resolved(vec![], true, false, vec![]),
    };
    let pf = visibility_prefilter(&scenario.claims, &scenario.resolved);
    assert!(pf.is_none(), "the admin is never narrowed in SQL");

    async fn audit_rows(pool: &sqlx::sqlite::SqlitePool) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit_entries")
            .fetch_one(pool)
            .await
            .unwrap()
    }
    let before = audit_rows(&pool).await;

    let groups = services
        .assets()
        .search_band_groups_prefiltered(None, vec![], None, &[])
        .await
        .unwrap()
        .unwrap();
    let counted = count_visible_by_band_resolved(
        &authorizer,
        &scenario.claims,
        &scenario.resolved,
        Some("leaf"),
        "View",
        groups,
    );
    assert_eq!(counted, 13, "the bypass counts every live row");
    assert_eq!(
        audit_rows(&pool).await - before,
        0,
        "the count form NEVER writes (ADD598 — the request writes once, over the served page)"
    );

    let rows = services
        .assets()
        .search_authz_rows_prefiltered(None, vec![], None)
        .await
        .unwrap();
    let materialized = filter_by_permission_batched_resolved(
        &authorizer,
        &scenario.claims,
        &scenario.resolved,
        Some("leaf"),
        "View",
        rows,
    )
    .len() as u64;
    assert_eq!(
        materialized, counted,
        "the two forms agree under the bypass too"
    );
    assert_eq!(
        audit_rows(&pool).await - before,
        0,
        "the materialized form NEVER writes either"
    );
    pool.close().await;
}

/// ★ THE PLAN PIN (the search_plan_pins_it law — the SHIPPED SQL, never a
/// test-local copy): the aggregate touches the tags table through ONE
/// MATERIALIZED PASS, not per-row probes. The band-category values
/// (status · asset_type · workspace) are computed ONCE by a `MATERIALIZE
/// band` subquery — bounded by the band-category tag count, NOT the store —
/// each tags access a `SEARCH … USING COVERING INDEX` (the category range
/// `idx_tags_category_value_asset_id`; the first-stored pick
/// `idx_tags_asset_id_category_value`), and the aggregate LEFT JOINs the
/// materialized rows on asset_id via `SEARCH band USING AUTOMATIC COVERING
/// INDEX`. Never a tags SCAN, never a bare assets SCAN (the O(store) worst
/// case), and — the regression this pin exists to catch — NEVER a per-row
/// correlated band probe: the v0.3.81/v0.3.82 shape probed tags three times
/// per matched row (133k descents on petit's 52k-row store to read 34 tag
/// rows); a revert to that shape drops `MATERIALIZE band` and fails this
/// pin. The assets walk is index-backed; the band join is index-backed over
/// the materialized rows.
#[tokio::test]
async fn aggregate_plan_rides_the_tag_indexes() {
    let pool = migrated_pool().await;
    seed(&pool).await;
    let stranger = resolved(vec![], false, false, vec![]);
    let claims = make_claims("stranger-sub", &[]);
    let pf = visibility_prefilter(&claims, &stranger).expect("a plain seat is narrowed");

    // One tag filter + the prefilter (no seats): the shape the page-1
    // console search runs.
    let sql = build_search_band_groups_sql(false, 1, Some(&pf), 0);
    let full = format!("EXPLAIN QUERY PLAN {sql}");
    let mut q = sqlx::query(&full);
    q = q.bind("type").bind("doc"); // the tag filter pair
    q = q
        .bind(&pf.sub)
        .bind(serde_json::to_string(&pf.keys).unwrap());
    let rows = q.fetch_all(&pool).await.expect("explain runs");
    let plan = plan_text(&rows);
    eprintln!("PLAN(no seats): {plan}");
    assert_plan_invariants(&plan, "no-seats");

    // With a seat: the CASE joins the key; the band shape is unchanged
    // (+ the prefilter's workspace-tag arm's covering probe).
    let holder = resolved(vec![], false, false, vec![WS_ID]);
    let hclaims = make_claims("seat-sub", &[]);
    let hpf = visibility_prefilter(&hclaims, &holder).expect("narrowed");
    let sql = build_search_band_groups_sql(false, 0, Some(&hpf), 1);
    let full = format!("EXPLAIN QUERY PLAN {sql}");
    let mut q = sqlx::query(&full);
    q = q.bind(WS_ID);
    q = q
        .bind(&hpf.sub)
        .bind(serde_json::to_string(&hpf.keys).unwrap())
        .bind(serde_json::to_string(&hpf.member_workspaces).unwrap())
        .bind(serde_json::to_string(&hpf.member_workspaces).unwrap());
    let rows = q.fetch_all(&pool).await.expect("explain runs");
    let plan = plan_text(&rows);
    eprintln!("PLAN(seat): {plan}");
    assert_plan_invariants(&plan, "seat");
    pool.close().await;
}

fn plan_text(rows: &[sqlx::sqlite::SqliteRow]) -> String {
    rows.iter()
        .map(|r| {
            r.try_get::<String, _>("detail")
                .unwrap_or_else(|_| String::new())
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

fn assert_plan_invariants(plan: &str, shape: &str) {
    assert!(
        !plan.contains("SCAN t") && !plan.contains("SCAN tags") && !plan.contains("SCAN x"),
        "{shape}: ZERO tags-table scan allowed — every tag touch is an index probe, plan: {plan}"
    );
    assert!(
        plan.contains("SEARCH a USING INDEX"),
        "{shape}: the assets walk must be index-backed, plan: {plan}"
    );
    assert!(
        !plan.contains("SCAN assets") && !plan.contains("SCAN a |") && !plan.contains("SCAN a\n"),
        "{shape}: a bare assets SCAN is the O(store) worst case the pin names, plan: {plan}"
    );
    // v0.3.101: the band-category values are MATERIALIZED ONCE (bounded by
    // the band-category tag count, not the store) and the join rides an
    // automatic covering index over the materialized rows. A revert to the
    // per-row correlated probe shape (the v0.3.81/v0.3.82 form — three
    // probes per matched row, 133k descents on petit's 52k-row store to
    // read 34 tag rows) DROPS `MATERIALIZE band`: this is the regression
    // guard, the O(store) tag-access defect the pin exists to catch.
    assert!(
        plan.contains("MATERIALIZE band"),
        "{shape}: the band-category values must be materialized ONCE (MATERIALIZE band) — a per-row correlated band probe is the O(store) regression, plan: {plan}"
    );
    assert!(
        plan.contains("SEARCH band USING AUTOMATIC COVERING INDEX"),
        "{shape}: the band join must ride an automatic covering index over the materialized rows, plan: {plan}"
    );
    // The v0.3.81 production defect — a NON-covering band probe
    // (`SEARCH … USING INDEX idx_tags_asset_id (`, a table-row read per
    // probe) — stays named a defect, never a planner preference. (The
    // covering form `USING COVERING INDEX idx_tags_asset_id_category_value`
    // does NOT contain this substring: "COVERING " sits between USING and
    // INDEX, and the index name is longer.)
    let non_covering = plan.matches("USING INDEX idx_tags_asset_id (").count();
    assert!(
        non_covering == 0,
        "{shape}: a NON-covering band probe (idx_tags_asset_id) reads the tags table per row — the IO-starved-box defect (found {non_covering}), plan: {plan}"
    );
}

// ───────────────────────────── the wire ─────────────────────────────

/// The dev-mode principal the AuthLayer injects (auth disabled): sub
/// `dev-user-id`, groups `["developers"]`, preferred_username `dev-user`
/// — NOT seeded into instance-admins, so Cedar applies and the band
/// permits are live on the wire.
async fn wire_router(
    dir: std::path::PathBuf,
) -> (axum::Router, TenantPoolManager, Services, String) {
    let services = services(migrated_pool().await);
    let tenant_manager = TenantPoolManager::new(services.clone(), dir, Vec::new());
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
    let app = build_router(tenant_manager.clone(), auth_layer, Some(test_authorizer()));
    let band = uuid::Uuid::new_v4().to_string();
    tenant_manager
        .provision_instance(&band, None)
        .await
        .expect("band provisions");
    (app, tenant_manager, services, band)
}

async fn seed_band_db(db_path: &std::path::Path) {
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
    // 9 live rows for the dev user: 3 public · 1 org · 1 grandfathered ·
    // 1 private-by-dev (created_by) · 2 team owned by "developers" · 2 team
    // sealed to another group · 1 public with a duplicate status tag.
    let rows: Vec<(&str, Option<&str>, &str, &str, &[(&str, &str)])> = vec![
        ("w1", Some("public"), "someone", "[]", &[("type", "wire")]),
        ("w2", Some("public"), "someone", "[]", &[("type", "wire")]),
        (
            "w3",
            Some("public"),
            "someone",
            "[]",
            &[("type", "wire"), ("status", "open"), ("status", "archived")],
        ),
        ("w4", Some("org"), "someone", "[]", &[("type", "wire")]),
        ("w5", None, "someone", "NULL", &[("type", "wire")]),
        (
            "w6",
            Some("private"),
            "dev-user-id",
            "[]",
            &[("type", "wire")],
        ),
        (
            "w7",
            Some("team"),
            "someone",
            "[\"developers\"]",
            &[("type", "wire")],
        ),
        (
            "w8",
            Some("team"),
            "someone",
            "[\"developers\"]",
            &[("type", "wire")],
        ),
        (
            "w9",
            Some("team"),
            "someone",
            "[\"sealed-cohort\"]",
            &[("type", "wire")],
        ),
        (
            "w10",
            Some("team"),
            "someone",
            "[\"sealed-cohort\"]",
            &[("type", "wire")],
        ),
    ];
    for (i, (id, vis, by, groups, tags)) in rows.iter().enumerate() {
        let ts = (chrono::Utc::now() - chrono::Duration::seconds(i as i64)).to_rfc3339();
        let owner_groups: Option<String> = if *groups == "NULL" {
            None
        } else {
            Some(groups.to_string())
        };
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, 'wire body', ?, ?, ?, ?, NULL, ?, '', ?)",
        )
        .bind(format!("00000000-0000-4000-8000-{id}"))
        .bind(format!("wire {id}"))
        .bind(&ts)
        .bind(&ts)
        .bind(by)
        .bind(by)
        .bind(vis)
        .bind(owner_groups)
        .execute(&pool)
        .await
        .expect("asset insert");
        for (j, (c, v)) in tags.iter().enumerate() {
            sqlx::query(
                "INSERT INTO tags (id, asset_id, category, value, added_by, added_at)
                 VALUES (?, ?, ?, ?, 'seed', ?)",
            )
            .bind(format!("t-{i}-{j}"))
            .bind(format!("00000000-0000-4000-8000-{id}"))
            .bind(c)
            .bind(v)
            .bind(&now)
            .execute(&pool)
            .await
            .expect("tag insert");
        }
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

/// ★ THE WIRE PIN (Cedar ON): `GET /api/search` with the default
/// `total=true` now rides the COUNT lane through the real router and the
/// real chained resolver — the wire total equals the materialized total
/// for the SAME principal on the SAME band store (10 live rows; the dev
/// user the AuthLayer injects carries `role=admin`, so the role permit
/// admits all ten and the predicted shape is 10 — the VERDICT arithmetic
/// across narrowed seats is the service-level matrix above; this pin is
/// the handler's wiring). `total=false` still omits the field (the
/// 114616ac contract, unmoved).
#[tokio::test]
async fn wire_total_rides_the_count_lane_and_matches_the_materialized_total() {
    let dir = std::env::temp_dir().join(format!("pdt_band_count_it_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let (app, _tenant_manager, _global, band) = wire_router(dir.clone()).await;
    let db_path = dir.join(&band).join("pdt.db");
    assert!(db_path.exists(), "band db exists after provisioning");
    seed_band_db(&db_path).await;

    let (status, with_total) = get_search(&app, &band, "tag=type:wire&limit=3").await;
    assert_eq!(status, StatusCode::OK, "search answers 200: {with_total}");
    assert_eq!(
        with_total.get("total").and_then(|t| t.as_u64()),
        Some(10),
        "the wire total rides the count lane: 10 live rows, the role-admin dev seat reads all ten: {with_total}"
    );
    assert_eq!(
        with_total["data"].as_array().expect("data array").len(),
        3,
        "limit=3 page holds 3 rows"
    );

    // The SAME principal's materialized total, service-level: the two
    // forms agree on the live band store through the real resolver.
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&db_path)
                .create_if_missing(false),
        )
        .await
        .expect("band db connects");
    let band_services = services(pool.clone());
    let mut extra = HashMap::new();
    extra.insert(
        "role".to_string(),
        serde_json::Value::String("admin".to_string()),
    );
    extra.insert(
        "groups".to_string(),
        serde_json::Value::Array(vec![serde_json::Value::String("developers".to_string())]),
    );
    let dev_claims = JwtClaims {
        sub: "dev-user-id".to_string(),
        iss: "dev-issuer".to_string(),
        aud: Some("dev-audience".to_string()),
        exp: 9999999999,
        iat: Some(0),
        email: Some("dev@example.com".to_string()),
        name: Some("Dev User".to_string()),
        preferred_username: Some("dev-user".to_string()),
        extra,
    };
    let dev_resolved = resolved(vec!["developers"], false, false, vec![]);
    let pf = visibility_prefilter(&dev_claims, &dev_resolved);
    let rows = band_services
        .assets()
        .search_authz_rows_prefiltered(None, vec![("type".into(), "wire".into())], pf.as_ref())
        .await
        .unwrap();
    assert_eq!(rows.len(), 10, "the match set holds all 10 live rows");
    let materialized = filter_by_permission_batched_resolved(
        &test_authorizer(),
        &dev_claims,
        &dev_resolved,
        Some(&band),
        "View",
        rows,
    )
    .len();
    assert_eq!(
        materialized, 10,
        "the materialized form reads the same 10 for the dev user"
    );
    pool.close().await;

    let (status, without_total) =
        get_search(&app, &band, "tag=type:wire&limit=3&total=false").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        without_total.get("total").is_none(),
        "total=false still OMITS the field (honest absence): {without_total}"
    );
    assert_eq!(
        with_total["data"], without_total["data"],
        "the flag removes the count, never the rows"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
