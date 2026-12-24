//! Audit-listing filter IT (issue 1aac2ff7 — the advertised-but-dead
//! filter class, Roshan #496 via paydar): the MCP surface
//! (`pdt_listAuditEntries`) advertised `asset_id` + `action` filters, but
//! the REST handler bound only `entity_type`/`entity_id`/`user_id` —
//! serde silently dropped the unknown query params and every
//! asset_id/action-filtered call degraded to the UNFILTERED newest-first
//! serve (a lying feed: the caller believes the filter applied).
//!
//! THE CURE (this train): `asset_id` is an ACCEPTED serde alias of
//! `entity_id`; `action` is a real validated filter (normalized through
//! the AuditAction enum to the canonical stored snake_case form; an
//! unknown value is a loud 400 — never a silent drop back to the
//! unfiltered feed).
//!
//! Guards (against the REAL router, dev-mode admin claims):
//!   1. ALIAS: `?asset_id=<id>` filters exactly that entity's rows (the
//!      advertised MCP form is live).
//!   2. CANONICAL: `?entity_id=<id>` still filters (no regression).
//!   3. ACTION: `?action=create` returns only create rows from a mixed
//!      seed; `?action=add_tag` returns only add_tag rows.
//!   4. COMPOSED: `?entity_id=<id>&action=create` intersects.
//!   5. UNKNOWN ACTION: `?action=nonsense` → 400 BAD_REQUEST naming the
//!      valid forms — the loud failure, not the silent unfiltered serve.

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

    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool),
    )
}

/// Seed a mixed-action audit set: entity-A gets 2 creates + 1 update +
/// 1 add_tag; entity-B gets 1 create + 1 update. Returns (entity_a,
/// entity_b).
async fn seed_mixed_audit_entries(db_path: &PathBuf) -> (String, String) {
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

    let entity_a = format!("entity-a-{}", uuid::Uuid::new_v4());
    let entity_b = format!("entity-b-{}", uuid::Uuid::new_v4());
    let base = chrono::Utc::now() - chrono::Duration::hours(1);

    // (entity, action, minutes-ago) — distinct timestamps keep the
    // keyset cursor deterministic; ordering within the assertion set
    // does not matter, only membership.
    let rows = [
        (&entity_a, "create", 60),
        (&entity_a, "create", 50),
        (&entity_a, "update", 40),
        (&entity_a, "add_tag", 30),
        (&entity_b, "create", 20),
        (&entity_b, "update", 10),
    ];
    for (i, (entity, action, mins_ago)) in rows.iter().enumerate() {
        let ts = (base - chrono::Duration::minutes(*mins_ago as i64)).to_rfc3339();
        sqlx::query(
            "INSERT INTO audit_entries (id, entity_type, entity_id, action, changes_json, user_id, timestamp)
             VALUES (?, 'asset', ?, ?, '{}', 'seed-filter-it', ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(entity)
        .bind(action)
        .bind(&(i as i64).to_string())
        .bind(&ts)
        .execute(&pool)
        .await
        .expect("mixed audit row inserts");
    }
    pool.close().await;
    (entity_a, entity_b)
}

async fn get_audit(app: axum::Router, band_id: &str, query: &str) -> (StatusCode, Value) {
    let uri = format!("/api/audit?limit=50{query}");
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
                .header("X-Instance-Id", band_id)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
        .await
        .expect("body");
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn entry_ids(json: &Value) -> Vec<String> {
    json["data"]
        .as_array()
        .expect("data array")
        .iter()
        .map(|e| e["_id"].as_str().expect("entry id").to_string())
        .collect()
}

#[tokio::test]
async fn audit_listing_asset_id_alias_and_action_filters_actually_filter() {
    // ---- Fixture: workspace + band + mixed-action seed ----
    let dir = std::env::temp_dir().join(format!("pdt_audit_filter_it_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");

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

    let (entity_a, entity_b) = seed_mixed_audit_entries(&band_db).await;

    // ---- Guard 0 (the defect shape, for contrast): unfiltered serves all 6 ----
    let (status, json) = get_audit(app.clone(), &band, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        entry_ids(&json).len(),
        6,
        "unfiltered serve sees all 6 rows"
    );

    // ---- Guard 1: the ADVERTISED alias form filters ----
    let (status, json) = get_audit(app.clone(), &band, &format!("&asset_id={entity_a}")).await;
    assert_eq!(status, StatusCode::OK, "asset_id alias must 200: {json}");
    let ids = entry_ids(&json);
    assert_eq!(ids.len(), 4, "asset_id=<a> returns exactly a's 4 rows");
    let b_rows = json["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["entity_id"].as_str() == Some(entity_b.as_str()))
        .count();
    assert_eq!(b_rows, 0, "no entity-b rows leak through the a filter");

    // ---- Guard 2: the canonical form still filters (no regression) ----
    let (status, json) = get_audit(app.clone(), &band, &format!("&entity_id={entity_b}")).await;
    assert_eq!(status, StatusCode::OK);
    let ids = entry_ids(&json);
    assert_eq!(ids.len(), 2, "entity_id=<b> returns exactly b's 2 rows");

    // ---- Guard 3: the action filter filters (mixed seed) ----
    let (status, json) = get_audit(app.clone(), &band, "&action=create").await;
    assert_eq!(status, StatusCode::OK, "action=create must 200: {json}");
    let actions: Vec<String> = json["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().expect("action").to_string())
        .collect();
    assert_eq!(
        actions.len(),
        3,
        "3 create rows seeded across both entities"
    );
    assert!(
        actions.iter().all(|a| a == "create"),
        "every served row is a create: {actions:?}"
    );

    let (status, json) = get_audit(app.clone(), &band, "&action=add_tag").await;
    assert_eq!(status, StatusCode::OK);
    let actions: Vec<String> = json["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().expect("action").to_string())
        .collect();
    assert_eq!(
        actions,
        vec!["add_tag".to_string()],
        "exactly the 1 add_tag row"
    );

    // ---- Guard 4: composed filters intersect ----
    let (status, json) = get_audit(
        app.clone(),
        &band,
        &format!("&entity_id={entity_a}&action=create"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ids = entry_ids(&json);
    assert_eq!(ids.len(), 2, "a ∧ create = a's 2 creates");
    let all_a: bool = json["data"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["entity_id"].as_str() == Some(entity_a.as_str()));
    assert!(all_a, "composed filter serves only entity-a rows");

    // ---- Guard 5: unknown action → loud 400, never the unfiltered feed ----
    let (status, json) = get_audit(app.clone(), &band, "&action=nonsense").await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unknown action filter must 400: {status} {json}"
    );
    let msg = json["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("unknown audit action filter"),
        "400 names the defect: {msg}"
    );
    assert!(
        msg.contains("add_tag"),
        "400 carries the valid forms: {msg}"
    );
}

#[tokio::test]
async fn audit_listing_action_filter_normalizes_canonical_forms_only() {
    // The canonical stored form is the AuditAction serde snake_case. The
    // filter must match it EXACTLY after normalization — a value that
    // parses (e.g. "create") filters; a value that does not parse
    // (e.g. "CREATE", "Create") is refused 400 rather than silently
    // matching nothing or everything.
    let dir = std::env::temp_dir().join(format!("pdt_audit_filter_it2_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");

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
    let (entity_a, _entity_b) = seed_mixed_audit_entries(&band_db).await;

    // snake_case canonical form filters.
    let (status, json) = get_audit(app.clone(), &band, "&action=admin_bypass").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "canonical snake_case form 200s: {json}"
    );
    assert!(entry_ids(&json).is_empty(), "no admin_bypass rows seeded");

    // Non-canonical spellings are REFUSED, not silently accepted.
    for bad in ["CREATE", "Create", "addTag"] {
        let (status, json) = get_audit(app.clone(), &band, &format!("&action={bad}")).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "non-canonical action '{bad}' must 400 (loud), got {status}: {json}"
        );
    }

    // And the alias + canonical action compose on the a-entity set.
    let (status, json) = get_audit(
        app.clone(),
        &band,
        &format!("&asset_id={entity_a}&action=update"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        entry_ids(&json).len(),
        1,
        "a ∧ update = the single update row"
    );
}
