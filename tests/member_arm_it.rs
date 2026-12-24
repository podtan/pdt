//! ADD556 MEMBER-ARM IT GATES — the workspace-share law (CPO work order
//! 2026-12-20, owner-live; tracking issue 42318a4c).
//!
//! THE LAW: membership on a workspace carries View on that workspace's OWN
//! contents — derived from the membership row AT READ TIME, never
//! per-asset retrofits. Both read planes pinned here:
//! - THE PER-ASSET CEDAR PLANE (the tocpi collect_children shape:
//!   get_relations + get_asset per child as the caller — the denial was
//!   the child get_asset, silently skipped into the lying-empty);
//! - THE SQL PREFILTER PLANE (the search/list authz-rows passes — a
//!   band-carrying child, the born-empty '' form included, was dropped
//!   SQL-side and never reached Cedar).
//!
//! Constraints pinned: VIEW ONLY (Edit keeps the band arms + creator
//! ownership); exact per-workspace match NEVER-across (a seat on W1 admits
//! nothing tagged W2); untagged assets inert (the born-empty protection
//! remains OUTSIDE membership reach); the SEAT form only feeds the member
//! set (the estate's team rows keep their existing governance).
//!
//! Run: cargo test --features sqlite-backend --test member_arm_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::collections::HashMap;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use pdt::cedar::enforcement::{
    check_permission_resolved, evaluate_permission_member, filter_by_permission_batched_member,
    visibility_prefilter, ResolvedAuthz,
};
use pdt::models::{AddTagRequest, AuthContext, CreateAssetRequest, Tag};
use pdt::repository::traits::{AssetRepository, GroupRepository};
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::service::{AssetService, SearchService, Services};

use pep::cedar::{CedarAuthorizer, CedarConfig};

const MEMBER_SUB: &str = "11111111-2222-3333-4444-555555555555";
const OTHER_SUB: &str = "99999999-8888-7777-6666-555555555555";
const STRANGER_SUB: &str = "44444444-5555-6666-7777-888888888888";
const WS_1: &str = "aaaaaaaa-0000-0000-0000-000000000001";
const WS_2: &str = "bbbbbbbb-0000-0000-0000-000000000002";

/// Fresh in-memory SQLite with migrations (the conformance setup shape).
async fn setup_sqlite() -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(":memory:")
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .expect("failed to connect to in-memory SQLite");

    let migration_sql = include_str!("../migrations/sqlite/001_initial.sql");
    sqlx::raw_sql(migration_sql)
        .execute(&pool)
        .await
        .expect("failed to run migrations");
    let owner_groups_sql =
        include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql");
    sqlx::raw_sql(owner_groups_sql)
        .execute(&pool)
        .await
        .expect("failed to run owner-groups side-table migration (004)");
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("failed to run activity-column migration (005)");
    let groups_sql = include_str!("../migrations/sqlite/002_groups.sql");
    sqlx::raw_sql(groups_sql)
        .execute(&pool)
        .await
        .expect("failed to run groups migrations");

    pool
}

/// All five repositories over one in-memory store, wrapped in Services.
async fn setup_services() -> Services {
    let pool = setup_sqlite().await;
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool.clone()),
    )
}

/// The REAL policy set + schema (embedded — the same bytes the binary
/// ships), so the gates pin the actual ADD556 arm, not a test double.
fn test_authorizer() -> CedarAuthorizer {
    let config = CedarConfig {
        policy_path: std::path::PathBuf::from("/nonexistent/policies.cedar"),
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

/// The member claims — the tocpi member form: a seat holder whose token
/// carries NO group matching the child's band (the headerless global-pool
/// evaluation shape: seat_workspaces is the ONLY membership material).
fn member_claims(sub: &str) -> pep::oidc::types::JwtClaims {
    let mut extra = HashMap::new();
    extra.insert(
        "groups".to_string(),
        serde_json::Value::Array(vec![serde_json::Value::String(
            "unrelated-group".to_string(),
        )]),
    );
    pep::oidc::types::JwtClaims {
        sub: sub.to_string(),
        iss: "https://idp.tanbal.ir".to_string(),
        aud: None,
        exp: 9999999999,
        iat: None,
        email: Some(format!("{}@example.com", sub)),
        name: None,
        preferred_username: None,
        extra,
    }
}

/// A workspace CHILD asset built directly (bypasses the birth guard — the
/// tests pin the CEDAR/PREFILTER planes, not the birth ladder): the tocpi
/// stamp form (visibility=team + the ws-admin SPN the caller's keys do
/// NOT carry) or the born-empty '' form (the heal-record shape), plus the
/// `workspace` tag the birth stamps write.
fn child_asset(
    id: &str,
    workspace_tag: Option<&str>,
    band: AuthContext,
    created_by: &str,
) -> pdt::models::Asset {
    let mut tags = vec![Tag {
        id: uuid::Uuid::new_v4().to_string(),
        category: "asset_type".to_string(),
        value: "company".to_string(),
        added_by: created_by.to_string(),
        added_at: chrono::Utc::now(),
    }];
    if let Some(ws) = workspace_tag {
        tags.push(Tag {
            id: uuid::Uuid::new_v4().to_string(),
            category: "workspace".to_string(),
            value: ws.to_string(),
            added_by: created_by.to_string(),
            added_at: chrono::Utc::now(),
        });
    }
    pdt::models::Asset {
        id: id.to_string(),
        title: format!("child {id}"),
        content: None,
        tags,
        metadata: HashMap::new(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        last_activity_at: None,
        created_by: created_by.to_string(),
        updated_by: created_by.to_string(),
        deleted_at: None,
        auth_context: Some(band),
    }
}

fn tocpi_stamp_band() -> AuthContext {
    // The tocpi birth-stamp form: team + the workspace admin SPN — a key
    // the member's token does NOT carry (the exact Eynak shape).
    AuthContext {
        visibility: "team".to_string(),
        owner_groups: vec![format!("ws-{WS_1}-admins@idp.tanbal.ir")],
        confidentiality: String::new(),
    }
}

fn born_empty_band() -> AuthContext {
    // The born-empty '' form (the heal-record shape): auth_context present,
    // every field empty — matches NO View permit except admin/creator.
    AuthContext {
        visibility: String::new(),
        owner_groups: vec![],
        confidentiality: String::new(),
    }
}

/// A ResolvedAuthz for a seat holder on exactly one workspace.
fn resolved_with_seats(seats: &[String]) -> ResolvedAuthz {
    ResolvedAuthz {
        effective_groups: vec!["unrelated-group".to_string()],
        admin_bypass: false,
        workspace_member: false,
        seat_workspaces: seats.to_vec(),
        token_groups: vec!["unrelated-group".to_string()],
        native_groups: vec![],
    }
}

// ───────────────────── the per-asset Cedar plane ─────────────────────

/// THE ACCEPTANCE SHAPE (sadegh sees Eynak's contents): a seat holder on
/// W Views W's child — the tocpi stamp band (team + ws-admin SPN, no key
/// overlap) does not matter; the membership row does.
#[tokio::test]
async fn member_arm_admits_view_on_workspace_child() {
    let authorizer = test_authorizer();
    let claims = member_claims(MEMBER_SUB);
    let child = child_asset("child-1", Some(WS_1), tocpi_stamp_band(), OTHER_SUB);
    let allowed = evaluate_permission_member(
        &authorizer,
        &claims,
        &["unrelated-group".to_string()],
        false,
        &[WS_1.to_string()],
        "View",
        &child,
    )
    .expect("evaluation succeeds");
    assert!(
        allowed,
        "ADD556: a seat holder on W must View W's own child (the workspace-share law)"
    );
}

/// The born-empty '' form (the heal-record shape) — the EXACT class the
/// ruling closes: the child admits nobody today except admin/creator; the
/// member arm admits the seat holder at read time (NO data-side retrofit —
/// the owner's constraint honored).
#[tokio::test]
async fn member_arm_admits_born_empty_child_for_seat_holder() {
    let authorizer = test_authorizer();
    let claims = member_claims(MEMBER_SUB);
    let child = child_asset("child-born-empty", Some(WS_1), born_empty_band(), OTHER_SUB);
    let allowed = evaluate_permission_member(
        &authorizer,
        &claims,
        &["unrelated-group".to_string()],
        false,
        &[WS_1.to_string()],
        "View",
        &child,
    )
    .expect("evaluation succeeds");
    assert!(
        allowed,
        "ADD556: the born-empty workspace child must be member-visible at read time"
    );
}

/// NEVER ACROSS: a seat on W1 admits nothing tagged W2 — exact
/// per-workspace match, the ruling's first constraint.
#[tokio::test]
async fn member_arm_never_across_workspaces() {
    let authorizer = test_authorizer();
    let claims = member_claims(MEMBER_SUB);
    let child = child_asset("child-other-ws", Some(WS_2), tocpi_stamp_band(), OTHER_SUB);
    let allowed = evaluate_permission_member(
        &authorizer,
        &claims,
        &["unrelated-group".to_string()],
        false,
        &[WS_1.to_string()],
        "View",
        &child,
    )
    .expect("evaluation succeeds");
    assert!(
        !allowed,
        "ADD556: a seat on W1 must NOT View W2's children (never-across)"
    );
}

/// VIEW ONLY: Edit keeps the band arms + creator ownership — a member-wide
/// Edit arm is a widening the order does not name.
#[tokio::test]
async fn member_arm_is_view_only() {
    let authorizer = test_authorizer();
    let claims = member_claims(MEMBER_SUB);
    let child = child_asset("child-1", Some(WS_1), tocpi_stamp_band(), OTHER_SUB);
    let allowed = evaluate_permission_member(
        &authorizer,
        &claims,
        &["unrelated-group".to_string()],
        false,
        &[WS_1.to_string()],
        "Edit",
        &child,
    )
    .expect("evaluation succeeds");
    assert!(!allowed, "ADD556: the member arm must NOT carry Edit");
}

/// The born-empty protection remains OUTSIDE membership reach: an UNTAGGED
/// born-empty row admits nobody new (the arm is inert without the tag).
#[tokio::test]
async fn member_arm_untagged_child_inert() {
    let authorizer = test_authorizer();
    let claims = member_claims(MEMBER_SUB);
    let child = child_asset("child-untagged", None, born_empty_band(), OTHER_SUB);
    let allowed = evaluate_permission_member(
        &authorizer,
        &claims,
        &["unrelated-group".to_string()],
        false,
        &[WS_1.to_string()],
        "View",
        &child,
    )
    .expect("evaluation succeeds");
    assert!(
        !allowed,
        "ADD556: an untagged born-empty row must stay invisible (born-empty protection outside membership reach)"
    );
}

/// The resolved production path (check_permission_resolved — the get_asset
/// gate the tocpi collect_children child fetch rides): seat holder Ok,
/// non-member Forbidden.
#[tokio::test]
async fn resolved_path_admits_seat_holder_and_denies_non_member() {
    let services = setup_services().await;
    let authorizer = test_authorizer();
    let child = child_asset("child-1", Some(WS_1), tocpi_stamp_band(), OTHER_SUB);

    let member = member_claims(MEMBER_SUB);
    check_permission_resolved(
        &services,
        &authorizer,
        &member,
        &resolved_with_seats(&[WS_1.to_string()]),
        None,
        "View",
        &child,
    )
    .await
    .expect("seat holder must pass the get_asset gate");

    let other = member_claims(STRANGER_SUB);
    let denied = check_permission_resolved(
        &services,
        &authorizer,
        &other,
        &resolved_with_seats(&[]),
        None,
        "View",
        &child,
    )
    .await;
    assert!(
        denied.is_err(),
        "a non-member must NOT pass the get_asset gate on the child"
    );
}

// ───────────────────── the SQL prefilter plane ─────────────────────

/// THE BOTH-READ-PLANES GATE: a band-carrying workspace child (the tocpi
/// stamp form, no key overlap) must SURVIVE the SQL prefilter for a seat
/// holder — today it is dropped SQL-side and the lying-empty survives in
/// listings even though Cedar would admit it. A non-member's prefilter
/// (empty seat set) keeps it dropped.
#[tokio::test]
async fn prefilter_keeps_workspace_tagged_rows_for_seat_holders() {
    let services = setup_services().await;

    // The child: born through the service (the guard applies — team +
    // caller cohort lands; the workspace TAG is what the member arm keys
    // on), then re-stamped to the tocpi form the way tocpi's post-create
    // stamp does — the band the member's keys do NOT overlap.
    let created = AssetService::create(
        &services,
        CreateAssetRequest {
            title: "eynak-company".to_string(),
            content: Some("the company child".to_string()),
            tags: vec![
                AddTagRequest {
                    category: "asset_type".to_string(),
                    value: "company".to_string(),
                },
                AddTagRequest {
                    category: "workspace".to_string(),
                    value: WS_1.to_string(),
                },
            ],
            metadata: HashMap::new(),
            auth_context: Some(tocpi_stamp_band()),
        },
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("child created");

    // A decoy child tagged to the OTHER workspace — must stay dropped for
    // a WS_1 seat holder (never-across, SQL-side too).
    AssetService::create(
        &services,
        CreateAssetRequest {
            title: "other-ws-company".to_string(),
            content: Some("another workspace's child".to_string()),
            tags: vec![
                AddTagRequest {
                    category: "asset_type".to_string(),
                    value: "company".to_string(),
                },
                AddTagRequest {
                    category: "workspace".to_string(),
                    value: WS_2.to_string(),
                },
            ],
            metadata: HashMap::new(),
            auth_context: Some(tocpi_stamp_band()),
        },
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("decoy child created");

    // The seat holder's prefilter: the WS_1 child survives the SQL pass.
    let pf = visibility_prefilter(
        &member_claims(MEMBER_SUB),
        &resolved_with_seats(&[WS_1.to_string()]),
    )
    .expect("non-admin prefilter");
    let rows = SearchService::search_authz_rows_prefiltered(&services, None, vec![], Some(&pf))
        .await
        .expect("prefiltered search");
    assert!(
        rows.iter().any(|a| a.id == created.id),
        "ADD556: the workspace-tagged child must survive the seat holder's SQL prefilter (got {:?})",
        rows.iter().map(|a| a.title.clone()).collect::<Vec<_>>()
    );
    assert!(
        !rows.iter().any(|a| a.title == "other-ws-company"),
        "never-across: the other workspace's child must stay dropped"
    );

    // The non-member's prefilter (empty seat set): the child stays dropped.
    let pf_other = visibility_prefilter(&member_claims(STRANGER_SUB), &resolved_with_seats(&[]))
        .expect("non-admin prefilter");
    let rows_other =
        SearchService::search_authz_rows_prefiltered(&services, None, vec![], Some(&pf_other))
            .await
            .expect("prefiltered search");
    assert!(
        !rows_other.iter().any(|a| a.id == created.id),
        "a non-member's prefilter must keep the child dropped (no widening)"
    );
}

// ───────────────────── the batched filter (band key) ─────────────────────

/// THE BAND-KEY GATE: two children sharing ONE band but tagged to
/// DIFFERENT workspaces build DIFFERENT Cedar entities (the member arm
/// evaluates resource.workspace) — the batched filter must render
/// distinct verdicts, never share one across the workspace boundary.
#[tokio::test]
async fn batched_filter_renders_distinct_verdicts_per_workspace_tag() {
    let authorizer = test_authorizer();
    let claims = member_claims(MEMBER_SUB);
    let mine = child_asset("child-mine", Some(WS_1), tocpi_stamp_band(), OTHER_SUB);
    let theirs = child_asset("child-theirs", Some(WS_2), tocpi_stamp_band(), OTHER_SUB);

    let kept = filter_by_permission_batched_member(
        &authorizer,
        &claims,
        &["unrelated-group".to_string()],
        false,
        &[WS_1.to_string()],
        "View",
        vec![mine, theirs],
    );
    let ids: Vec<&str> = kept.iter().map(|a| a.id.as_str()).collect();
    assert!(
        ids.contains(&"child-mine"),
        "the seat holder's workspace child must survive the batched filter"
    );
    assert!(
        !ids.contains(&"child-theirs"),
        "the other workspace's child must NOT survive (the band key must split per workspace tag)"
    );
}
