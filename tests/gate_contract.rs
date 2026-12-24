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

/// The OpenAPI operation set — the pin's path-item comparison key.
const METHODS: [&str; 8] = [
    "get", "post", "put", "patch", "delete", "options", "head", "trace",
];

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

/// THE DOCUMENT-IS-THE-SURFACE LAW (procedure 54993533 law 2; the owner's
/// PIN LAW: "the surface is curation, not authz") — the OpenAPI document
/// is served WHOLE to every caller the gate admits. Authz is per CALL,
/// never per reader: a backend that Cedar-filters its document by reader
/// produces a spec copy that SHRANK, and a shrunk copy is a stale render
/// or a defect, never a credential ask (the aether shrink class — pdt's
/// own copy 3d084bcc94cf was v0.3.60's 40/53 render).
///
/// THE PIN: the document route is driven with a PLAIN authenticated caller
/// — a principal carrying NO role and NO group, the viewer default (never
/// admin) — and the served document is compared PATH FOR PATH against the
/// generated `ApiDoc`. A reader-filtered document answers a SUBSET and the
/// set comparison fails naming the dropped paths; a Cedar layer on the
/// document route answers 403 for exactly this caller and the status
/// assertion fails first. Both halves bite.
#[tokio::test]
async fn the_openapi_document_is_whole_for_a_plain_authenticated_caller() {
    use utoipa::OpenApi as _;

    // Auth DISABLED + dev_mode OFF: the auth layer passes the request
    // through untouched (no mock claims injected), so the principal below
    // is the ONLY identity the router sees — a plain viewer, the exact
    // subject a reader filter would discriminate against.
    let app = router_with(false, false).await;

    let plain = pep::oidc::types::JwtClaims {
        sub: "plain-viewer".to_string(),
        iss: "http://127.0.0.1:1".to_string(),
        aud: None,
        exp: 9999999999,
        iat: None,
        email: Some("plain@example.com".to_string()),
        name: None,
        preferred_username: None,
        extra: std::collections::HashMap::new(),
    };
    let mut req = Request::builder()
        .uri("/api-docs/openapi.json")
        .body(Body::empty())
        .expect("request");
    req.extensions_mut().insert(plain);

    let response = app.oneshot(req).await.expect("response");
    let status = response.status();
    assert_eq!(
        status,
        StatusCode::OK,
        "the document route serves a plain authenticated caller — a 403 here IS a reader filter"
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let served: serde_json::Value = serde_json::from_slice(&body).expect("served spec is JSON");

    // THE WHOLE-DOCUMENT ASSERTION: the served path set == the generated
    // path set, and every path item carries the same operations.
    let generated = pdt::openapi::ApiDoc::openapi();
    let generated_json = serde_json::to_value(&generated).expect("generated spec serializes");
    let generated_paths = generated_json["paths"]
        .as_object()
        .expect("generated spec carries paths");
    let served_paths = served["paths"]
        .as_object()
        .expect("served spec carries paths");

    let mut generated_set: Vec<&String> = generated_paths.keys().collect();
    generated_set.sort();
    let mut served_set: Vec<&String> = served_paths.keys().collect();
    served_set.sort();
    assert_eq!(
        generated_set, served_set,
        "the served document is WHOLE — a reader-filtered copy drops paths (the aether shrink class)"
    );
    for (path, item) in generated_paths {
        let served_item = served_paths
            .get(path)
            .expect("path present in the served document");
        let generated_ops: Vec<&String> = item
            .as_object()
            .expect("path item is an object")
            .keys()
            .filter(|m| METHODS.contains(&m.as_str()))
            .collect();
        let served_ops: Vec<&String> = served_item
            .as_object()
            .expect("served path item is an object")
            .keys()
            .filter(|m| METHODS.contains(&m.as_str()))
            .collect();
        assert_eq!(
            generated_ops, served_ops,
            "the operations on {path} are served whole"
        );
    }
    // The document is not merely equal in path count — it IS the generated
    // document (no field-level pruning of the surface).
    assert_eq!(
        generated_json, served,
        "the served document equals the generated document — the surface is never curated per reader"
    );
}

/// THE COMMITTED-ARTIFACT DRIFT PIN (the document-is-the-surface law's
/// third face, banked with the e517da0a drift report): the committed
/// `docs/openapi/pdt-openapi.json` IS the release artifact the deploy
/// copies from the checkout (paydar's block-464 copy-from-checkout design —
/// the aether spec-check reads THIS file, never a live pull). A committed
/// artifact that disagrees with what the code derives is a document that
/// lies about the surface, and it ships silently: the served document is
/// generated at runtime and stays honest, so nothing on the wire reveals
/// the drift. This pin compares the COMMITTED file against the generated
/// document — semantically (parsed trees equal), never by byte hash: the
/// committed form is a pretty-printed serialization and the byte form is
/// an artifact of the writer, not of the document (L9).
///
/// WHEN THIS FAILS: regenerate (`cargo run -q --features sqlite-backend
/// --bin generate-openapi`), re-serialize in the committed form
/// (`json.dumps(indent=4, ensure_ascii=True) + "\n"`), and re-run. Never
/// hand-edit the artifact.
#[test]
fn the_committed_artifact_equals_the_generated_document() {
    use utoipa::OpenApi as _;

    let committed: serde_json::Value = {
        let raw = include_str!("../docs/openapi/pdt-openapi.json");
        serde_json::from_str(raw).expect("the committed artifact is valid JSON")
    };
    let generated =
        serde_json::to_value(pdt::openapi::ApiDoc::openapi()).expect("generated spec serializes");

    // Path-level first: the failure message a maintainer needs.
    let committed_paths: Vec<&String> = committed["paths"]
        .as_object()
        .expect("committed artifact carries paths")
        .keys()
        .collect();
    let generated_paths: Vec<&String> = generated["paths"]
        .as_object()
        .expect("generated spec carries paths")
        .keys()
        .collect();
    assert_eq!(
        committed_paths, generated_paths,
        "the COMMITTED artifact's path set drifted from the generated document"
    );

    // Schema-level: the whole document, field for field. A nullable-lie or a
    // dropped property fails HERE, with the offending schema named.
    let committed_schemas = committed["components"]["schemas"]
        .as_object()
        .expect("committed artifact carries schemas");
    let generated_schemas = generated["components"]["schemas"]
        .as_object()
        .expect("generated spec carries schemas");
    assert_eq!(
        committed_schemas.len(),
        generated_schemas.len(),
        "the COMMITTED artifact's schema count drifted from the generated document"
    );
    for (name, generated_schema) in generated_schemas {
        let committed_schema = committed_schemas.get(name).unwrap_or_else(|| {
            panic!("schema {name} is generated but MISSING from the committed artifact")
        });
        assert_eq!(
            committed_schema, generated_schema,
            "schema {name} in the COMMITTED artifact disagrees with the generated document"
        );
    }

    // The whole document, as the final word.
    assert_eq!(
        committed, generated,
        "the COMMITTED artifact equals the generated document — the release artifact is never stale"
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
