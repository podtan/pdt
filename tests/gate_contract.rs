//! Gate-contract regression tests (ruled contract bbc5b79f — issue e0db0993,
//! F17): authenticated-by-default fleet policy-store contract.
//!
//! Pins the gate per surface at the REAL production router
//! (`pdt::router::build_router` — the exact shape the binary serves):
//! - `/health` stays public (load-bearing for health checks).
//! - `/api/cedar/policies` + `/swagger-ui` + `/api-docs/openapi.json` are
//!   GATED — 401 without a token when auth is enabled.
//! - Dev stacks (auth disabled + dev_mode) keep working — mock claims
//!   injected, every surface reachable (the local IT-gate contract,
//!   procedure d4ff6605).

mod common;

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

fn auth_config(enabled: bool, dev_mode: bool) -> AuthConfig {
    AuthConfig {
        enabled,
        // Unreachable issuer — the gate tests never reach JWT validation:
        // enabled + no token 401s at the bearer-extraction leg, and the
        // dev-mode router injects mock claims without validating.
        issuer_url: "http://127.0.0.1:1".to_string(),
        expected_audience: None,
        dev_mode,
        userinfo_url: None,
        trusted_issuers: None,
    }
}

async fn router_with(enabled: bool, dev_mode: bool) -> axum::Router {
    let services = sqlite_services().await;
    let tenant_manager = TenantPoolManager::new(
        services,
        PathBuf::from("/tmp/pdt-gate-test-instances"),
        Vec::new(),
    );
    let auth_layer = AuthLayer::new(auth_config(enabled, dev_mode), ResourceServerClient::new());
    build_router(tenant_manager, auth_layer, None)
}

async fn status_of(app: axum::Router, uri: &str) -> StatusCode {
    let response = app
        .oneshot(
            Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    response.status()
}

#[tokio::test]
async fn cedar_policies_gate_401_without_token() {
    // Ruled contract bbc5b79f: the authorization model must not be readable
    // by unauthenticated callers.
    let app = router_with(true, false).await;
    assert_eq!(
        status_of(app, "/api/cedar/policies").await,
        StatusCode::UNAUTHORIZED,
        "/api/cedar/policies must be gated"
    );
}

#[tokio::test]
async fn swagger_ui_gate_401_without_token() {
    // Ruled contract bbc5b79f: documentation UIs expose the full API
    // surface; they serve operators/agents, not the public.
    let app = router_with(true, false).await;
    assert_eq!(
        status_of(app.clone(), "/swagger-ui/").await,
        StatusCode::UNAUTHORIZED,
        "/swagger-ui must be gated"
    );
    assert_eq!(
        status_of(app, "/api-docs/openapi.json").await,
        StatusCode::UNAUTHORIZED,
        "/api-docs/openapi.json must be gated"
    );
}

#[tokio::test]
async fn health_stays_public_load_bearing() {
    // Ruled contract bbc5b79f: health checks are the allowlisted
    // unauthenticated flow.
    let app = router_with(true, false).await;
    assert_eq!(
        status_of(app, "/health").await,
        StatusCode::OK,
        "/health stays public (load-bearing)"
    );
}

#[tokio::test]
async fn dev_mode_router_keeps_every_surface_reachable() {
    // The local IT-gate contract (procedure d4ff6605): dev stacks run
    // AUTH_ENABLED=false AUTH_DEV_MODE=true — the gate must not break them.
    let app = router_with(false, true).await;
    assert_eq!(status_of(app, "/health").await, StatusCode::OK);
    let app = router_with(false, true).await;
    assert_eq!(
        status_of(app, "/api/cedar/policies").await,
        StatusCode::OK,
        "dev-mode cedar policies reachable"
    );
    let app = router_with(false, true).await;
    assert_eq!(
        status_of(app, "/api-docs/openapi.json").await,
        StatusCode::OK,
        "dev-mode openapi spec reachable"
    );
}

// ---- Issue 44b13a5f: the request path never creates a workspace DB ----

#[tokio::test]
async fn unknown_instance_id_404s_naming_the_id_zero_disk_writes() {
    // Acceptance 1 (CPO ruling 2026-10-29): unknown-but-valid-UUID
    // X-Instance-Id on a REAL request → 404 naming the instance id, zero
    // disk writes. Dev mode so the request reaches the tenant extractor.
    let dir = std::env::temp_dir().join(format!("pdt_gate_44b13a5f_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    let services = sqlite_services().await;
    let tenant_manager = TenantPoolManager::new(services, dir.clone(), Vec::new());
    let auth_layer = AuthLayer::new(auth_config(false, true), ResourceServerClient::new());
    let app = build_router(tenant_manager, auth_layer, None);

    let unknown = uuid::Uuid::new_v4().to_string();
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/assets")
                .header("X-Instance-Id", &unknown)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "unknown-but-valid-UUID instance id must 404, never 200-empty"
    );
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .expect("body");
    let body = String::from_utf8(body.to_vec()).expect("utf8 body");
    assert!(
        body.contains(&unknown),
        "404 body must name the instance id, got: {}",
        body
    );

    // Zero disk writes: the instances dir must still be empty.
    let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(
        entries.is_empty(),
        "request path must not materialize any workspace directory or database"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn malformed_instance_id_400s_not_500() {
    // The same extractor maps a malformed (non-UUID) X-Instance-Id to 400
    // (request-class), not 500 (server-fault) — issue 44b13a5f.
    let dir = std::env::temp_dir().join(format!("pdt_gate_44b13a5f_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    let services = sqlite_services().await;
    let tenant_manager = TenantPoolManager::new(services, dir.clone(), Vec::new());
    let auth_layer = AuthLayer::new(auth_config(false, true), ResourceServerClient::new());
    let app = build_router(tenant_manager, auth_layer, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/assets")
                .header("X-Instance-Id", "../../etc/passwd")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "malformed instance id must 400 (request-class), not 500"
    );
    let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(entries.is_empty(), "no disk writes on a rejected id");

    std::fs::remove_dir_all(&dir).ok();
}
