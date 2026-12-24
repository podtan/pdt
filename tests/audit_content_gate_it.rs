//! Audit content-gate IT (ruled 2026-11-30 — Roshan #439 relay via paydar
//! 01c3624a): `pdt_listAuditEntries` returned the FULL `changes.old/new`
//! entity snapshots for entities the caller cannot View (specimen
//! f176ad6f: 403 on get_asset, body fully readable in the audit feed) —
//! the audit feed was a visibility bypass (the 51645197 Cedar list-filter
//! class on a second plane).
//!
//! THE FIX (two legs, both O(1) per request — no per-row Cedar evals):
//!   Leg 1 — /api/audit is METADATA-OPEN, CONTENT-GATED: `changes` content
//!     only for instance-admins members (the distinguished fail-closed
//!     gate); everyone else gets the {"redacted": true} marker with all
//!     metadata fields intact.
//!   Leg 2 — /api/assets/{id}/history gates on View of THAT asset (the
//!     get_asset gate, reused verbatim; authorizer-None dev stacks keep
//!     the get_asset no-enforcement convention).
//!
//! Guards (against the REAL router, dev-mode claims sub=dev-user-id):
//!   1. NON-ADMIN FEED: every row's changes carries redacted=true; the
//!      seeded content marker appears NOWHERE in the response body.
//!   2. ADMIN FEED (dev sub seeded into the band's instance-admins):
//!      full content served.
//!   3. METADATA SURVIVES redaction (id/entity_type/entity_id/action/
//!      user_id/timestamp all present on redacted rows).
//!   4. HISTORY ROUTE stays 200 + full content in dev (authorizer None —
//!      the get_asset convention; the View gate itself is enforcement-
//!      test-covered).

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use pdt::auth::config::AuthConfig;
use pdt::auth::middleware::AuthLayer;
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::router::build_router;
use pdt::service::Services;
use pdt::tenant::TenantPoolManager;
use pep::oidc_resource_server::ResourceServerClient;
use serde_json::Value;
use tower::ServiceExt;

/// The dev-mode injected sub (auth/middleware.rs mock claims).
const DEV_SUB: &str = "dev-user-id";
/// The distinguished instance-admins group (002_groups.sql seed).
const INSTANCE_ADMINS_ID: &str = "00000000-0000-0000-0000-0000000000a1";
/// A content marker seeded INTO changes_json — the leak canary: if this
/// string appears in a redacted response, the gate failed.
const CONTENT_MARKER: &str = "AUDIT-CONTENT-GATE-IT-SECRET-BODY";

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
    // 002_groups seeds the distinguished instance-admins group (the leg-1
    // gate's membership source).
    let groups_sql = include_str!("../migrations/sqlite/002_groups.sql");
    sqlx::raw_sql(groups_sql)
        .execute(&pool)
        .await
        .expect("failed to run groups migrations");

    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool),
    )
}

/// Seed audit rows whose changes_json carries the CONTENT_MARKER — the
/// shape the pre-fix feed leaked verbatim.
async fn seed_audit_rows(db_path: &PathBuf) -> Vec<String> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(db_path)
                .create_if_missing(false)
                .foreign_keys(true),
        )
        .await
        .expect("band db connects");

    let base = chrono::Utc::now() - chrono::Duration::hours(1);
    let changes = serde_json::json!({
        "old": {"content": format!("{CONTENT_MARKER}-old")},
        "new": {"content": format!("{CONTENT_MARKER}-new")}
    })
    .to_string();

    let mut ids = Vec::new();
    for i in 0..3usize {
        let id = uuid::Uuid::new_v4().to_string();
        let ts = (base - chrono::Duration::minutes(i as i64)).to_rfc3339();
        sqlx::query(
            "INSERT INTO audit_entries (id, entity_type, entity_id, action, changes_json, user_id, timestamp)
             VALUES (?, 'asset', ?, 'update', ?, 'some-actor', ?)",
        )
        .bind(&id)
        .bind(format!("entity-{i}"))
        .bind(&changes)
        .bind(&ts)
        .execute(&pool)
        .await
        .expect("audit row inserts");
        ids.push(id);
    }
    pool.close().await;
    ids
}

/// Seed (or remove) the dev sub's instance-admins membership on the band.
async fn set_dev_admin_membership(db_path: &PathBuf, member: bool) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(db_path)
                .create_if_missing(false)
                .foreign_keys(true),
        )
        .await
        .expect("band db connects");
    if member {
        sqlx::query(
            "INSERT OR IGNORE INTO group_members (group_id, member_id, added_by, added_at)
             VALUES (?, ?, 'it-fixture', ?)",
        )
        .bind(INSTANCE_ADMINS_ID)
        .bind(DEV_SUB)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&pool)
        .await
        .expect("membership insert");
    } else {
        sqlx::query("DELETE FROM group_members WHERE group_id = ? AND member_id = ?")
            .bind(INSTANCE_ADMINS_ID)
            .bind(DEV_SUB)
            .execute(&pool)
            .await
            .expect("membership delete");
    }
    pool.close().await;
}

async fn build_app(dir: &std::path::Path) -> (axum::Router, TenantPoolManager) {
    let services = sqlite_services().await;
    let tenant_manager = TenantPoolManager::new(services, dir.to_path_buf(), Vec::new());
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
    (app, tenant_manager)
}

async fn get_json(app: &axum::Router, uri: &str, band: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("X-Instance-Id", band)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8 << 20)
        .await
        .expect("body");
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
async fn audit_feed_redacts_content_for_non_admins_and_serves_it_to_instance_admins() {
    // ---- Fixture: workspace + band + 3 content-bearing audit rows ----
    let dir = std::env::temp_dir().join(format!("pdt_audit_gate_it_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");

    let (app, tenant_manager) = build_app(&dir).await;

    let workspace = uuid::Uuid::new_v4().to_string();
    let band = uuid::Uuid::new_v4().to_string();
    tenant_manager
        .provision_instance(&workspace, None)
        .await
        .expect("workspace provisions");
    tenant_manager
        .provision_instance(&band, Some(&workspace))
        .await
        .expect("band provisions");
    let band_db = dir.join(&workspace).join(&band).join("pdt.db");
    assert!(band_db.exists(), "band db exists after provisioning");

    let seeded = seed_audit_rows(&band_db).await;
    assert_eq!(seeded.len(), 3, "3 seeded rows");

    // ---- Guard 1: NON-ADMIN feed — content redacted, marker absent ----
    let (status, json) = get_json(&app, "/api/audit?limit=10", &band).await;
    assert_eq!(status, StatusCode::OK, "feed must 200: {json}");
    let data = json["data"].as_array().expect("data array");
    assert_eq!(data.len(), 3, "all rows served (metadata is open)");
    for e in data {
        assert_eq!(
            e["changes"],
            serde_json::json!({ "redacted": true }),
            "non-admin row changes must be the redaction marker: {e}"
        );
        // Guard 3: metadata survives.
        assert!(e["_id"].is_string(), "id preserved: {e}");
        assert_eq!(e["entity_type"], "asset", "entity_type preserved: {e}");
        assert!(e["entity_id"].is_string(), "entity_id preserved: {e}");
        assert_eq!(e["action"], "update", "action preserved: {e}");
        assert_eq!(e["user_id"], "some-actor", "actor preserved: {e}");
        assert!(e["timestamp"].is_string(), "timestamp preserved: {e}");
    }
    let body = serde_json::to_string(&json).expect("body string");
    assert!(
        !body.contains(CONTENT_MARKER),
        "THE LEAK PIN: seeded content must appear NOWHERE in a non-admin feed response"
    );

    // ---- Guard 2: ADMIN feed (dev sub in instance-admins) — full content ----
    set_dev_admin_membership(&band_db, true).await;
    let (status, json) = get_json(&app, "/api/audit?limit=10", &band).await;
    assert_eq!(status, StatusCode::OK, "admin feed must 200: {json}");
    let data = json["data"].as_array().expect("data array");
    assert_eq!(data.len(), 3, "all rows served");
    let admin_rows_with_content = data
        .iter()
        .filter(|e| {
            e["changes"]["new"]["content"]
                .as_str()
                .map(|c| c.contains(CONTENT_MARKER))
                .unwrap_or(false)
        })
        .count();
    assert_eq!(
        admin_rows_with_content, 3,
        "instance-admins member sees FULL changes content: {json}"
    );
    set_dev_admin_membership(&band_db, false).await;

    // Teardown: no stray state.
    std::fs::remove_dir_all(&dir).expect("tmpdir removes");
}

#[tokio::test]
async fn asset_history_stays_served_in_dev_and_records_content() {
    // ---- Fixture: workspace + band + one asset (created via the API so
    // its create lands on the audit trail) ----
    let dir = std::env::temp_dir().join(format!("pdt_history_it_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");

    let (app, tenant_manager) = build_app(&dir).await;

    let workspace = uuid::Uuid::new_v4().to_string();
    let band = uuid::Uuid::new_v4().to_string();
    tenant_manager
        .provision_instance(&workspace, None)
        .await
        .expect("workspace provisions");
    tenant_manager
        .provision_instance(&band, Some(&workspace))
        .await
        .expect("band provisions");

    // Create an asset through the real router (dev mode — the create is
    // the audit entry the history route will serve).
    let create_body = serde_json::json!({
        "title": "history-gate-it asset",
        "content": "HISTORY-IT-BODY"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/assets")
                .header("X-Instance-Id", &band)
                .header("content-type", "application/json")
                .body(Body::from(create_body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK, "asset creates in dev");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let created: Value = serde_json::from_slice(&bytes).expect("asset json");
    let asset_id = created["_id"]
        .as_str()
        .or(created["id"].as_str())
        .expect("asset id")
        .to_string();

    // ---- Guard 4: history route serves in dev (authorizer None — the
    // get_asset no-enforcement convention) with content ----
    let (status, json) = get_json(&app, &format!("/api/assets/{asset_id}/history"), &band).await;
    assert_eq!(status, StatusCode::OK, "history must 200 in dev: {json}");
    let entries = json.as_array().expect("history array");
    assert!(
        !entries.is_empty(),
        "the create is on the audit trail: {json}"
    );
    let body = serde_json::to_string(&json).expect("body string");
    assert!(
        body.contains("HISTORY-IT-BODY") || body.contains("history-gate-it asset"),
        "dev history carries content (the View gate is authorizer-gated): {body}"
    );

    // Teardown: no stray state.
    std::fs::remove_dir_all(&dir).expect("tmpdir removes");
}
