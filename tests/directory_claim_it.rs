//! R4 (ADD610, pdt v0.3.97) — THE DIRECTORY WRITE GATE + CLAIM-ONCE, pinned
//! on the PRODUCTION router (`build_router`, dev auth).
//!
//! THE DEFECT AT SOURCE (the CPO's read, handlers/directory.rs + the
//! service): `upsert_directory_entry` took `user: AuthenticatedUser` and
//! NOTHING else — any authenticated caller named any principal — and the
//! `Some(_existing)` branch updated IN PLACE: a silent last-writer-wins.
//!
//! THE CURE, TWO PIECES WHERE THEY BELONG:
//!  (1) THE KIND-SCOPED SERVICE GATE (the handler, beside its siblings'
//!      gates): the caller's principal ∈ the writers DECLARED for the
//!      entry's kind (`PDT_DIRECTORY_WRITERS`, threaded through the pool
//!      manager); an existing entry is classified by its RECORDED kind (a
//!      request cannot re-classify a principal to pass a different gate);
//!      a kindless write on a NEW principal cannot be classified → 400;
//!      no declaration → every writer refused (fail-closed).
//!  (2) CLAIM-ONCE (the service, where the overwrite lived): a claimed
//!      entry is its owner's to update; a different declared writer → 409
//!      {error: directory_entry_claimed, retryable: false, uuid, owner};
//!      a pre-R4 entry (no owner) is UNCLAIMED — the first declared writer
//!      claims it; an update never moves the kind (the gate's key) → 400.
//!
//! THE MUTATIONS (each on exactly its pins; a `Compiling pdt` line REQUIRED
//! before any verdict): the gate removed → the 403 + the 400-kindless legs
//! ALONE red · the claim check removed → the 409 leg ALONE red (the
//! overwrite returns) · the writers map left empty at the manager → the
//! create leg red (fail-closed bites the honest writer).
//!
//! Run: cargo test --features sqlite-backend --test directory_claim_it -- --nocapture
#![cfg(feature = "sqlite-backend")]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use pdt::auth::config::AuthConfig;
use pdt::auth::middleware::AuthLayer;
use pdt::models::{AddTagRequest, CreateAssetRequest};
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::router::build_router;
use pdt::service::Services;
use pdt::tenant::TenantPoolManager;
use pep::oidc_resource_server::ResourceServerClient;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::collections::HashMap;
use tower::ServiceExt;

/// The dev-mode principal the AuthLayer injects (auth disabled) — the caller
/// every request in this file runs as (search_band_count_it's own datum).
const WRITER: &str = "dev-user-id";
/// A DIFFERENT declared owner — never the caller here; the claim-once's foil.
const OTHER_OWNER: &str = "thq-service";

/// A unique scratch instances-dir under the OS temp root — removed at the
/// end of each test (the 0182ee44 teardown law).
struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pdt-dirclaim-{}-{}",
            tag,
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        ScratchDir(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for ScratchDir {
    type Target = std::path::Path;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// The GLOBAL store: in-memory, migrated by the raw scripts (the cold_set_it
/// form).
async fn global_services() -> Services {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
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
        include_str!("../migrations/sqlite/006_tags_category_value_asset_id.sql"),
    ] {
        sqlx::raw_sql(m)
            .execute(&pool)
            .await
            .expect("migration runs");
    }
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("activity-column migration (005)");
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool),
    )
}

fn dev_auth() -> AuthLayer {
    AuthLayer::new(
        AuthConfig {
            enabled: false,
            issuer_url: "http://127.0.0.1:1".to_string(),
            expected_audience: None,
            dev_mode: true,
            userinfo_url: None,
            trusted_issuers: None,
        },
        ResourceServerClient::new(),
    )
}

/// The R4 declaration the gate reads: WRITER owns `human`; `agent` belongs to
/// a service that is never the caller here; `service` is declared EMPTY.
fn declared_writers() -> HashMap<String, Vec<String>> {
    HashMap::from([
        ("human".to_string(), vec![WRITER.to_string()]),
        ("agent".to_string(), vec![OTHER_OWNER.to_string()]),
        ("service".to_string(), vec![]),
    ])
}

async fn app_with(
    global: &Services,
    temp: &ScratchDir,
    writers: HashMap<String, Vec<String>>,
) -> axum::Router {
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![])
        .with_directory_writers(writers);
    build_router(pool, dev_auth(), None)
}

async fn put(
    app: &axum::Router,
    uuid: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/directory/{uuid}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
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

async fn get(app: &axum::Router, uuid: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/directory/{uuid}"))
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

/// Seed a directory entry DIRECTLY on the store (the pre-R4 / other-owner
/// fixtures the fixed dev caller cannot write through the gate).
async fn seed_entry(global: &Services, uuid: &str, kind: &str, owner: Option<&str>, title: &str) {
    let mut metadata: HashMap<String, serde_json::Value> = HashMap::new();
    metadata.insert(
        "principal_uuid".to_string(),
        serde_json::Value::String(uuid.to_string()),
    );
    metadata.insert(
        "kind".to_string(),
        serde_json::Value::String(kind.to_string()),
    );
    if let Some(owner) = owner {
        metadata.insert(
            "owner".to_string(),
            serde_json::Value::String(owner.to_string()),
        );
    }
    global
        .assets()
        .create(
            CreateAssetRequest {
                title: title.to_string(),
                content: None,
                tags: vec![
                    AddTagRequest {
                        category: "type".to_string(),
                        value: pdt::models::directory::DIRECTORY_ENTRY_TYPE.to_string(),
                    },
                    AddTagRequest {
                        category: pdt::models::directory::PRINCIPAL_TAG.to_string(),
                        value: uuid.to_string(),
                    },
                ],
                metadata,
                auth_context: None,
            },
            "seeder",
        )
        .await
        .expect("seed entry");
}

fn new_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ───────────────────────── the pins ─────────────────────────

/// (1) THE DECLARED WRITER creates and CLAIMS the entry: 200, the body
/// carries the owner, the GET reads it back. THE MUTATION: the writers map
/// left empty at the manager → 403 here (fail-closed bites the honest writer).
#[tokio::test]
async fn the_declared_writer_creates_and_claims_the_entry() {
    let temp = ScratchDir::new("create");
    let global = global_services().await;
    let app = app_with(&global, &temp, declared_writers()).await;
    let uuid = new_uuid();

    let (status, body) = put(
        &app,
        &uuid,
        serde_json::json!({"name": "Saman", "kind": "human", "email": "saman@tanbal.ir"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the declared writer is admitted: {body}"
    );
    assert_eq!(body["uuid"], uuid);
    assert_eq!(body["name"], "Saman");
    assert_eq!(body["kind"], "human");
    assert_eq!(
        body["owner"], WRITER,
        "the entry is CLAIMED by its writer at birth"
    );

    let (status, body) = get(&app, &uuid).await;
    assert_eq!(status, StatusCode::OK, "the entry resolves: {body}");
    assert_eq!(body["owner"], WRITER);
}

/// (2) THE GATE IS KIND-SCOPED: the caller declared for `human` only is
/// REFUSED 403 on an `agent` write, the refusal names the key and the ruling,
/// and NOTHING is written (the principal stays unresolved). THE MUTATION: the
/// gate removed → 200 here (any caller names any principal — the hole).
#[tokio::test]
async fn an_undeclared_caller_for_the_kind_is_refused_403_and_nothing_is_written() {
    let temp = ScratchDir::new("scope");
    let global = global_services().await;
    let app = app_with(&global, &temp, declared_writers()).await;
    let uuid = new_uuid();

    let (status, body) = put(
        &app,
        &uuid,
        serde_json::json!({"name": "An Agent", "kind": "agent"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "kind-scoped refusal: {body}");
    assert_eq!(body["code"], "FORBIDDEN");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("PDT_DIRECTORY_WRITERS"),
        "names the key: {message}"
    );
    assert!(message.contains("R4"), "names the ruling: {message}");
    assert!(message.contains(WRITER), "names the caller: {message}");

    let (status, body) = get(&app, &uuid).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "nothing was written: {body}");
}

/// (3) A KINDLESS WRITE on a NEW principal cannot be classified → 400, loud;
/// nothing written. (A kind declared EMPTY refuses every caller the same 403
/// way — the fail-closed shape for an undeclared population.)
#[tokio::test]
async fn a_kindless_write_on_a_new_principal_is_refused_400() {
    let temp = ScratchDir::new("kindless");
    let global = global_services().await;
    let app = app_with(&global, &temp, declared_writers()).await;

    let uuid = new_uuid();
    let (status, body) = put(&app, &uuid, serde_json::json!({"name": "No Kind"})).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a kindless write is refused loud: {body}"
    );
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("requires kind"),
        "names the ask: {body}"
    );
    let (status, _) = get(&app, &uuid).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "nothing was written");

    // A kind declared with NO writer: every caller refused (403, not 400).
    let uuid = new_uuid();
    let (status, body) = put(
        &app,
        &uuid,
        serde_json::json!({"name": "A Service", "kind": "service"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an empty declaration refuses everyone: {body}"
    );
}

/// (4) THE RECORDED KIND GOVERNS an existing entry: the owner (declared for
/// the recorded kind) sending a DIFFERENT kind is admitted by the gate (the
/// recorded kind classifies it) and then refused by the service — the kind
/// is the gate's key and does not move on an update (400); the entry is
/// byte-for-byte unchanged.
#[tokio::test]
async fn the_recorded_kind_governs_and_never_moves_on_an_update() {
    let temp = ScratchDir::new("recorded");
    let global = global_services().await;
    let app = app_with(&global, &temp, declared_writers()).await;
    let uuid = new_uuid();

    let (status, _) = put(
        &app,
        &uuid,
        serde_json::json!({"name": "Saman", "kind": "human"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The re-classification attempt: admitted by the gate (recorded = human,
    // the caller is declared for human), refused by the service.
    let (status, body) = put(
        &app,
        &uuid,
        serde_json::json!({"name": "Saman", "kind": "agent"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the kind never moves: {body}"
    );
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("does not move"),
        "names the law: {body}"
    );
    let (_, body) = get(&app, &uuid).await;
    assert_eq!(body["kind"], "human", "the recorded kind stands");
    assert_eq!(body["owner"], WRITER, "the owner stands");

    // THE CONSUMER SHAPE the rule must NOT break: an owner's name-only update
    // (no kind in the request) is admitted — the recorded kind classifies it.
    let (status, body) = put(&app, &uuid, serde_json::json!({"name": "Saman Nox"})).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a kindless UPDATE on a classified entry is admitted: {body}"
    );
    assert_eq!(body["name"], "Saman Nox");
    assert_eq!(body["kind"], "human");
}

/// (5) CLAIM-ONCE: an entry claimed by ANOTHER owner refuses the caller 409
/// with the contract body {error: directory_entry_claimed, retryable: false,
/// uuid, owner, request_id}; the name is NOT overwritten. THE MUTATION: the
/// claim check removed → 200 here (the silent last-writer-wins returns).
#[tokio::test]
async fn a_claimed_entry_refuses_a_different_owner_409_and_is_not_overwritten() {
    let temp = ScratchDir::new("claimed");
    let global = global_services().await;
    let app = app_with(&global, &temp, declared_writers()).await;
    let uuid = new_uuid();
    seed_entry(&global, &uuid, "human", Some(OTHER_OWNER), "Owned Name").await;

    let (status, body) = put(
        &app,
        &uuid,
        serde_json::json!({"name": "Stolen Name", "kind": "human"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "claim-once refuses the cross-owner write: {body}"
    );
    assert_eq!(body["error"], "directory_entry_claimed");
    assert_eq!(
        body["retryable"], false,
        "another owner's write is not a wait-and-retry answer"
    );
    assert_eq!(body["uuid"], uuid);
    assert_eq!(body["owner"], OTHER_OWNER, "the census reads WHO owns it");
    assert!(
        body["request_id"].as_str().is_some_and(|s| !s.is_empty()),
        "request_id present"
    );

    let (status, body) = get(&app, &uuid).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "Owned Name", "the name was NOT overwritten");
    assert_eq!(body["owner"], OTHER_OWNER, "the owner was NOT overwritten");
}

/// (6) A PRE-R4 ENTRY (no owner recorded) is UNCLAIMED: the first declared
/// writer for its kind ADOPTS it (claims + updates) — the one-time
/// registrations (D3) are exactly these first writes.
#[tokio::test]
async fn an_unclaimed_pre_r4_entry_is_adopted_by_the_first_declared_writer() {
    let temp = ScratchDir::new("unclaimed");
    let global = global_services().await;
    let app = app_with(&global, &temp, declared_writers()).await;
    let uuid = new_uuid();
    seed_entry(&global, &uuid, "human", None, "Legacy Name").await;

    let (status, body) = put(
        &app,
        &uuid,
        serde_json::json!({"name": "Registered Name", "kind": "human"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the unclaimed entry is adopted: {body}"
    );
    assert_eq!(body["name"], "Registered Name");
    assert_eq!(
        body["owner"], WRITER,
        "claimed by the first declared writer"
    );

    // And from now on it is CLAIMED: the same owner updates, the rule holds.
    let (status, body) = put(
        &app,
        &uuid,
        serde_json::json!({"name": "Registered Name 2"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the owner updates its own entry: {body}"
    );
    assert_eq!(body["name"], "Registered Name 2");
    assert_eq!(body["owner"], WRITER);
}

/// (7) NO DECLARATION = NO WRITER: with the writers map empty at the manager
/// (the pre-deploy shape — the env not yet landed), even the honest caller is
/// refused 403 — fail-closed, never "no gate". Nothing is written.
#[tokio::test]
async fn no_declaration_refuses_every_writer() {
    let temp = ScratchDir::new("nodecl");
    let global = global_services().await;
    let app = app_with(&global, &temp, HashMap::new()).await;
    let uuid = new_uuid();

    let (status, body) = put(
        &app,
        &uuid,
        serde_json::json!({"name": "Saman", "kind": "human"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "no declaration refuses everyone: {body}"
    );
    let (status, _) = get(&app, &uuid).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "nothing was written");
}

/// (8) THE 200 SHAPE: the entry the writer reads back is the entry the wire
/// serves — the owner on the wire, and an unclaimed fixture omits `owner`
/// entirely (never a null — LAW 6).
#[tokio::test]
async fn the_wire_shape_owner_present_when_claimed_absent_when_not() {
    let temp = ScratchDir::new("shape");
    let global = global_services().await;
    let app = app_with(&global, &temp, declared_writers()).await;

    let legacy = new_uuid();
    seed_entry(&global, &legacy, "human", None, "Legacy").await;
    let (status, body) = get(&app, &legacy).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.get("owner").is_none(),
        "an unclaimed entry omits owner — never a null: {body}"
    );

    let fresh = new_uuid();
    let (status, body) = put(
        &app,
        &fresh,
        serde_json::json!({"name": "Fresh", "kind": "human"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["owner"], WRITER,
        "a claimed entry carries its owner: {body}"
    );
}
