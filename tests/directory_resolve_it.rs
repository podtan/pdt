//! THE DIRECTORY-RESOLVE IT GATES (e6aaacf0 cure, ADD549 ruling) — the
//! administer-gated `GET /api/directory/resolve?q=` backend.
//!
//! Acceptance pins (the ruling, binding):
//! (a) resolve by email → 200 {principal_uuid, display_name, asset_id} —
//!     the asset_id is the USER asset bridged via the `sub` tag (the
//!     membership-write target), never the directory-entry backing asset;
//! (b) resolve by display name and by principal uuid → same answer shape;
//! (c) stranger q → LOUD 404 (never a guess, never a fake name);
//! (d) the answer carries IDENTIFIERS ONLY — no content, no metadata
//!     dump, no email echo beyond the honest display name;
//! (e) the gate matrix: token-admin / registry-admin / owner row /
//!     ws_admin row → allowed; member row / no roles → DENIED (fail-closed);
//! (f) entry known but no user asset yet → asset_id honestly ABSENT (the
//!     not-yet-logged-in stub case — the caller decides with the
//!     principal uuid already honest).
//!
//! Run: cargo test --features sqlite-backend --test directory_resolve_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use pdt::error::ApiError;
use pdt::models::directory::UpsertDirectoryRequest;
use pdt::models::{AddTagRequest, CreateAssetRequest};
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::service::directory_service::DirectoryService;
use pdt::service::{AssetService, Services};

const SUB: &str = "9f2a3bed-cf29-470b-80b3-f2ccf22b117c";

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

/// Seed the production shape: a user asset (type=user, sub tag, email tag,
/// username tag) + its directory entry (the backfill's own derivation).
async fn seed_user_and_entry(services: &Services, with_user_asset: bool) -> String {
    // The user asset — what tocpi's membership relation writes to.
    if with_user_asset {
        let request = CreateAssetRequest {
            title: "Saman".to_string(),
            content: None,
            tags: vec![
                AddTagRequest {
                    category: "type".to_string(),
                    value: "user".to_string(),
                },
                AddTagRequest {
                    category: "sub".to_string(),
                    value: SUB.to_string(),
                },
                AddTagRequest {
                    category: "email".to_string(),
                    value: "saman@tanbal.ir".to_string(),
                },
                AddTagRequest {
                    category: "username".to_string(),
                    value: "saman".to_string(),
                },
            ],
            metadata: Default::default(),
            auth_context: None,
        };
        AssetService::create(services, request, "system", &[], None, None)
            .await
            .expect("seed user asset");
    }

    // The directory entry — the upsert API (the import path the backfill
    // rides; idempotent by uuid).
    DirectoryService::upsert(
        services,
        SUB,
        UpsertDirectoryRequest {
            name: Some("Saman".to_string()),
            kind: Some("agent".to_string()),
            email: Some("saman@tanbal.ir".to_string()),
            role: Some("platform-services".to_string()),
        },
        "system",
    )
    .await
    .expect("seed directory entry");

    SUB.to_string()
}

#[tokio::test]
async fn resolve_by_email_bridges_the_user_asset() {
    let services = setup_services().await;
    seed_user_and_entry(&services, true).await;

    let answer = DirectoryService::resolve_by_query(&services, "saman@tanbal.ir")
        .await
        .expect("resolve by email");
    assert_eq!(answer.principal_uuid, SUB);
    assert_eq!(answer.display_name.as_deref(), Some("Saman"));
    let asset_id = answer.asset_id.expect("asset_id bridged via the sub tag");

    // The bridge lands on the USER asset (the membership-write target),
    // never the directory-entry backing asset.
    let user = AssetService::get(&services, &asset_id)
        .await
        .expect("bridged asset exists");
    assert_eq!(user.title, "Saman");
    assert!(user
        .tags
        .iter()
        .any(|t| t.category == "type" && t.value == "user"));
    assert!(!user
        .tags
        .iter()
        .any(|t| t.category == "type" && t.value == "directory_entry"));
}

#[tokio::test]
async fn resolve_is_case_insensitive_on_email_and_name() {
    let services = setup_services().await;
    seed_user_and_entry(&services, true).await;

    let by_email = DirectoryService::resolve_by_query(&services, "Saman@Tanbal.IR")
        .await
        .expect("ci email");
    assert_eq!(by_email.principal_uuid, SUB);

    let by_name = DirectoryService::resolve_by_query(&services, "SAMAN")
        .await
        .expect("ci name");
    assert_eq!(by_name.principal_uuid, SUB);
}

#[tokio::test]
async fn resolve_by_principal_uuid_hits_the_exact_entry() {
    let services = setup_services().await;
    seed_user_and_entry(&services, true).await;

    let answer = DirectoryService::resolve_by_query(&services, SUB)
        .await
        .expect("resolve by uuid");
    assert_eq!(answer.principal_uuid, SUB);
    assert!(answer.asset_id.is_some());
}

#[tokio::test]
async fn stranger_query_is_a_loud_404_never_a_guess() {
    let services = setup_services().await;
    seed_user_and_entry(&services, true).await;

    let err = DirectoryService::resolve_by_query(&services, "stranger@elsewhere.ir")
        .await
        .expect_err("stranger 404s honestly");
    match err {
        ApiError::NotFound(msg) => {
            assert!(msg.contains("unresolved_query"), "loud marker: {msg}");
            assert!(msg.contains("stranger@elsewhere.ir"), "q echoed: {msg}");
        }
        other => panic!("expected NotFound, got {other:?}"),
    }

    // Partial matches are NOT matches (exact ci only — no fuzzy leakage).
    assert!(DirectoryService::resolve_by_query(&services, "sama")
        .await
        .is_err());
    assert!(
        DirectoryService::resolve_by_query(&services, "saman@tanbal")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn empty_query_is_a_400() {
    let services = setup_services().await;
    let err = DirectoryService::resolve_by_query(&services, "   ")
        .await
        .expect_err("empty q 400s");
    assert!(matches!(err, ApiError::BadRequest(_)));
}

#[tokio::test]
async fn entry_without_user_asset_answers_asset_id_absent() {
    // The not-yet-logged-in case: the directory knows the principal (the
    // backfill rode an agent row or the entry was imported ahead of first
    // login) but no user/agent asset carries the sub yet — asset_id is
    // honestly ABSENT, the principal uuid still answers.
    let services = setup_services().await;
    seed_user_and_entry(&services, false).await;

    let answer = DirectoryService::resolve_by_query(&services, "saman@tanbal.ir")
        .await
        .expect("entry resolves");
    assert_eq!(answer.principal_uuid, SUB);
    assert_eq!(answer.display_name.as_deref(), Some("Saman"));
    assert!(
        answer.asset_id.is_none(),
        "no user asset yet — asset_id absent, never a fabricated id"
    );
}

#[tokio::test]
async fn answer_shape_is_identifiers_only() {
    let services = setup_services().await;
    seed_user_and_entry(&services, true).await;

    let answer = DirectoryService::resolve_by_query(&services, "saman@tanbal.ir")
        .await
        .expect("resolve");
    let json = serde_json::to_value(&answer).expect("serialize");
    // The wire shape: principal_uuid + display_name + asset_id — NOTHING else.
    let keys: Vec<&str> = json
        .as_object()
        .expect("object")
        .keys()
        .map(|s| s.as_str())
        .collect();
    assert_eq!(keys.len(), 3, "identifiers only, got {keys:?}");
    assert!(keys.contains(&"principal_uuid"));
    assert!(keys.contains(&"display_name"));
    assert!(keys.contains(&"asset_id"));
    // No content leak: the user asset's content/metadata never ride.
    assert!(json.get("content").is_none());
    assert!(json.get("metadata").is_none());
    assert!(json.get("email").is_none());
}

/// The end-to-end service path with a REAL roles-wire answer: seed the
/// caller's membership row (owner on a workspace) and confirm the roles
/// wire resolves the exact admit/deny inputs the gate (unit-pinned in
/// handlers/directory.rs) consumes — the wire-shaped integration of pin (e).
#[tokio::test]
async fn gate_admits_owner_row_and_denies_member_row_from_the_roles_wire() {
    let services = setup_services().await;

    // A workspace + two members: an owner and a plain member (the
    // has_access relation metadata form the roles wire resolves).
    let ws_id = uuid::Uuid::new_v4().to_string();
    let owner_sub = uuid::Uuid::new_v4().to_string();
    let member_sub = uuid::Uuid::new_v4().to_string();

    let ws = CreateAssetRequest {
        title: format!("workspace {ws_id}"),
        content: None,
        tags: vec![AddTagRequest {
            category: "type".to_string(),
            value: "workspace".to_string(),
        }],
        metadata: Default::default(),
        auth_context: None,
    };
    let ws_asset = AssetService::create(&services, ws, "system", &[], None, None)
        .await
        .expect("workspace asset");

    for (sub, role) in [
        (owner_sub.as_str(), "owner"),
        (member_sub.as_str(), "member"),
    ] {
        let user = CreateAssetRequest {
            title: format!("user {sub}"),
            content: None,
            tags: vec![
                AddTagRequest {
                    category: "type".to_string(),
                    value: "user".to_string(),
                },
                AddTagRequest {
                    category: "sub".to_string(),
                    value: sub.to_string(),
                },
            ],
            metadata: Default::default(),
            auth_context: None,
        };
        let user_asset = AssetService::create(&services, user, "system", &[], None, None)
            .await
            .expect("user asset");
        pdt::service::RelationService::create(
            &services,
            pdt::models::CreateRelationRequest {
                from_asset_id: user_asset.id.clone(),
                relation_type: pdt::models::RelationType::HasAccess,
                to_asset_id: ws_asset.id.clone(),
                metadata: {
                    let mut m = std::collections::HashMap::new();
                    m.insert(
                        "role".to_string(),
                        serde_json::Value::String(role.to_string()),
                    );
                    m
                },
            },
            "system",
        )
        .await
        .expect("membership relation");
    }

    // The roles wire resolves both rows (chain-resolved membership).
    let owner_answer = pdt::service::RolesService::resolve(&services, &owner_sub)
        .await
        .expect("owner roles");
    let member_answer = pdt::service::RolesService::resolve(&services, &member_sub)
        .await
        .expect("member roles");

    let owner_rows: Vec<&str> = owner_answer
        .membership
        .iter()
        .map(|r| r.role.as_str())
        .collect();
    let member_rows: Vec<&str> = member_answer
        .membership
        .iter()
        .map(|r| r.role.as_str())
        .collect();

    // The wire-shaped assertions: the roles wire resolves the owner row as
    // owner and the member row as member — the exact inputs the gate
    // (unit-pinned in handlers/directory.rs) admits/denies.
    assert_eq!(member_answer.global_role, "user");
    assert_eq!(member_rows, vec!["member"], "member row — the deny input");
    assert_eq!(owner_rows, vec!["owner"], "owner row — the admit input");
}
