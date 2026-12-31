//! THE COLD-SET LANE's WIRE PINS (pdt v0.3.94 — nghr 8ea72a5c, design
//! 07d0724d; ADD603's ancestor-unopenable face).
//!
//! THE CLASS: two pdt processes cold-opening one store collided at the
//! busy_timeout because the migration replay ran on EVERY open and
//! 002_groups ends in a WRITE (`INSERT OR IGNORE` — a write even on a
//! schema-current store); the loser's open failed and the request answered
//! 500 (×3 at the 0.3.89 boot). When the colliding store was an ANCESTOR
//! of the request's own, the chain-walk rider DEGRADED the authorization
//! decision to a 200 computed without the ancestor's native groups (×2 at
//! 0.3.90 — loud to the operator, silent to the client).
//!
//! THE CURE, pinned on the PRODUCTION router (a held `BEGIN IMMEDIATE` is
//! the external writer the twin process plays in production):
//!  (1) THE READ-GATE — the strong form: a schema-CURRENT request store
//!      under a held write lock answers 200 WITHOUT waiting for the
//!      busy_timeout (the open took no write lock).
//!  (3) THE OWN-STORE FACE — a request store BEHIND the schema under the
//!      same held lock waits the timeout and answers 503
//!      {tenant_store_busy, retryable:true} + Retry-After — never 500 —
//!      then 200 after the release (a failed lazy open is not cached).
//!  (ADD603) THE ANCESTOR FACE — a request whose ANCESTOR store cannot be
//!      opened within the wait answers 503 {ancestor_store_unopenable,
//!      retryable:true}: the decision is NOT served (pre-cure: a 200-
//!      degrade); the unopenable walk is NOT cached — 200 after the
//!      release, with the ancestor's store restored.
//!
//! THE MUTATIONS (each on exactly its pins; a `Compiling pdt` line
//! REQUIRED before any verdict): the gate removed (the set always
//! replaying) → the strong form ALONE red · the own-store 503 re-widened
//! to 500 → the own-store IT red · the ancestor refusal removed (the
//! degrade restored) → the ancestor IT's first leg red · the unopenable
//! walk cached → the ancestor IT's release leg red.
//!
//! Run: cargo test --features sqlite-backend --test cold_set_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use pdt::auth::config::AuthConfig;
use pdt::auth::middleware::AuthLayer;
use pdt::models::{AddTagRequest, AdoptAssetRequest};
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::router::build_router;
use pdt::service::{AssetService, Services};
use pdt::tenant::TenantPoolManager;
use pep::oidc_resource_server::ResourceServerClient;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use tower::ServiceExt;

#[path = "common/log_capture.rs"]
mod log_capture;

use log_capture::sampled;

const SUB: &str = "11111111-2222-3333-4444-555555555555";

/// A unique scratch instances-dir under the OS temp root — removed at the
/// end of each test (no stray state, ever; the 0182ee44 teardown law).
struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pdt-coldset-{}-{}",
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

/// The GLOBAL store: in-memory, migrated by the raw scripts (so this file
/// compiles on the PRE-CUT tree too — the RED-first proof is run against
/// v0.3.93, where `tenant::apply_migrations` does not exist).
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

/// A workspace + a LEAF under it (the structural provisioning tree is the
/// walk's direction oracle — `provision_instance(id, parent)` writes the
/// child at `{dir}/{parent}/{id}/pdt.db`, and `list_instance_tree` derives
/// the chain from exactly that record). Returns (ws, leaf).
async fn provision_tree(pool: &TenantPoolManager, global: &Services) -> (String, String) {
    let ws_id = uuid::Uuid::new_v4().to_string();
    let leaf_id = uuid::Uuid::new_v4().to_string();
    for id in [&ws_id, &leaf_id] {
        AssetService::adopt(
            global,
            id,
            AdoptAssetRequest {
                title: format!("instance {id}"),
                content: None,
                tags: vec![AddTagRequest {
                    category: "asset_type".to_string(),
                    value: "instance".to_string(),
                }],
                metadata: Default::default(),
                auth_context: None,
                provenance: "cold_set_it fixture — the instance asset".to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset in the global store");
    }
    pool.provision_instance(&ws_id, None)
        .await
        .expect("workspace store");
    pool.provision_instance(&leaf_id, Some(&ws_id))
        .await
        .expect("leaf store");
    (ws_id, leaf_id)
}

/// Put a store BEHIND the schema: drop 006's covering index (the newest
/// migration's artifact). The next open's gate names it behind and the
/// replay takes the write lock to restore it.
async fn drop_006_index(db_path: &std::path::Path) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(db_path)
                .create_if_missing(false)
                .journal_mode(SqliteJournalMode::Wal),
        )
        .await
        .expect("direct pool over the store");
    sqlx::raw_sql("DROP INDEX idx_tags_category_value_asset_id;")
        .execute(&pool)
        .await
        .expect("drop 006's index");
    pool.close().await;
}

async fn has_006_index(db_path: &std::path::Path) -> bool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(db_path)
                .create_if_missing(false)
                .journal_mode(SqliteJournalMode::Wal),
        )
        .await
        .expect("direct pool over the store");
    let (got,): (i64,) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_tags_category_value_asset_id')",
    )
    .fetch_one(&pool)
    .await
    .expect("probe");
    pool.close().await;
    got == 1
}

/// THE EXTERNAL WRITER the twin process plays in production: a dedicated
/// connection holding `BEGIN IMMEDIATE` (the write lock) across the
/// request. Readers proceed (WAL); every writer waits the busy_timeout.
async fn hold_write_lock(db_path: &std::path::Path) -> sqlx::Transaction<'static, sqlx::Sqlite> {
    let holder = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(db_path)
                .create_if_missing(false)
                .journal_mode(SqliteJournalMode::Wal)
                .busy_timeout(Duration::from_secs(1)),
        )
        .await
        .expect("holder pool");
    holder
        .begin_with("BEGIN IMMEDIATE")
        .await
        .expect("held BEGIN IMMEDIATE")
}

/// GET /api/roles/{sub} with X-Instance-Id — the roles wire rides the
/// TenantState extractor (the request store's open) AND the chain-walk
/// (the ancestors' opens), so ONE route exercises both faces. Returns
/// (status, Retry-After, body, elapsed).
async fn roles_get(
    app: &axum::Router,
    instance: &str,
) -> (StatusCode, Option<String>, serde_json::Value, Duration) {
    let t0 = Instant::now();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/roles/{SUB}"))
                .header("X-Instance-Id", instance)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, retry_after, json, t0.elapsed())
}

/// POST /api/assets with X-Instance-Id — a WRITE on the request's own store
/// (pdt v0.3.105, RULING ADD619 arm (A)): the lazy open is read-only and
/// succeeds under a held lock; the INSERT is the statement that waits the
/// pool's busy_timeout and fails BUSY. Returns (status, Retry-After, body,
/// elapsed).
async fn assets_post(
    app: &axum::Router,
    instance: &str,
    title: &str,
) -> (StatusCode, Option<String>, serde_json::Value, Duration) {
    let payload = serde_json::json!({
        "title": title,
        "tags": [{"category": "type", "value": "test"}],
    });
    let t0 = Instant::now();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/assets")
                .header("X-Instance-Id", instance)
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, retry_after, json, t0.elapsed())
}

// ───────────────────────── the pins ─────────────────────────

/// (1) THE STRONG FORM — THE READ-GATE. The request's own store is
/// schema-CURRENT and an external writer holds its write lock across the
/// request: the open takes NO write lock (the probes are reads; the replay
/// is skipped; the FTS rebuild is off the request path), so the request
/// answers 200 well inside the busy_timeout. THE MUTATION: the gate
/// removed → the replay's 002 INSERT waits the 5-s busy_timeout → BUSY →
/// 503 — this leg ALONE goes red (the other two legs replay as before).
#[tokio::test]
async fn a_schema_current_store_under_a_held_write_lock_answers_200_without_waiting() {
    let temp = ScratchDir::new("strong");
    let global = global_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);
    let (_ws_id, leaf_id) = provision_tree(&pool, &global).await;
    let app = build_router(pool, dev_auth(), None);

    let leaf_db = temp.join(&_ws_id).join(&leaf_id).join("pdt.db");
    let held = hold_write_lock(&leaf_db).await;

    let (status, _retry_after, body, elapsed) = roles_get(&app, &leaf_id).await;
    assert_eq!(status, StatusCode::OK, "the strong form: {body}");
    assert!(
        body.get("authz_mode").is_some(),
        "the roles wire's answer is served whole: {body}"
    );
    assert!(
        elapsed < Duration::from_millis(2_500),
        "no busy_timeout was waited — the open took no write lock (took {elapsed:?})"
    );
    eprintln!("OBSERVED strong form: 200 in {elapsed:?} under a held BEGIN IMMEDIATE");

    held.rollback().await.expect("release");
}

/// (3) THE OWN-STORE FACE. The request's own store is BEHIND the schema
/// (006's index dropped) under a held write lock: the replay takes the
/// write lock, waits the busy_timeout and fails BUSY → 503
/// {tenant_store_busy, retryable:true} + Retry-After — the client
/// classifies retryable from the STATUS, never a 500; after the release
/// the next request re-opens (a failed lazy open is not cached), replays,
/// and answers 200. THE MUTATION: the 503 re-widened to 500 → the first
/// leg red.
#[tokio::test]
async fn a_behind_store_under_a_held_write_lock_answers_503_retryable_then_200() {
    let temp = ScratchDir::new("own");
    let global = global_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);
    let (ws_id, leaf_id) = provision_tree(&pool, &global).await;
    let app = build_router(pool, dev_auth(), None);

    let leaf_db = temp.join(&ws_id).join(&leaf_id).join("pdt.db");
    drop_006_index(&leaf_db).await;
    assert!(
        !has_006_index(&leaf_db).await,
        "the fixture: the store is behind (006 dropped)"
    );
    let held = hold_write_lock(&leaf_db).await;

    // pdt v0.3.106 — THE RE-SAMPLE FORM + THE RULED WARN-CENSUS MEMBER's PIN
    // (the CPO's ADD622 blind spot (2): `warn!` → `error!` on this face read
    // 503/0/1 — the level had no pin on either busy face). The capture
    // precedes the FIRST hit of this callsite (only this leg reaches the
    // lazy-open busy arm), so the registration lands against the capture;
    // the bounded re-sample covers the residual (log_capture.rs).
    let (log, _sample, out) = sampled(
        || {
            let app = app.clone();
            let leaf = leaf_id.clone();
            async move { roles_get(&app, &leaf).await }
        },
        "tenant store busy — the lazy open waited out",
    )
    .await;
    let (status, retry_after, body, elapsed) = out.expect("the sample ran");
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the own-store busy class answers 503, never 500: {body}"
    );
    assert_eq!(body["error"].as_str(), Some("tenant_store_busy"), "{body}");
    assert_eq!(body["retryable"], serde_json::Value::Bool(true), "{body}");
    assert_eq!(body["instance"].as_str(), Some(leaf_id.as_str()), "{body}");
    assert!(body["request_id"].as_str().is_some_and(|s| !s.is_empty()));
    let census = log
        .lines()
        .find(|l| l.contains("tenant store busy — the lazy open waited out"))
        .unwrap_or_else(|| panic!("the lazy-open busy census line is captured: {log}"));
    assert!(
        census.contains(" WARN ") && census.contains("pdt::error"),
        "the ruled WARN-census member: the lazy-open busy is a WARN of the error module: {census}"
    );
    assert!(
        !log.lines()
            .any(|l| l.contains("ERROR") && l.contains("pdt::error")),
        "a designed retryable answer is never logged at ERROR: {log}"
    );
    eprintln!("OBSERVED lazy-open busy-at-WARN: {census}");
    assert_eq!(
        retry_after.as_deref(),
        Some("1"),
        "Retry-After times the client's bounded retry"
    );
    assert!(
        elapsed >= Duration::from_millis(4_500),
        "the failure is the busy_timeout waited out, within the wait ({elapsed:?})"
    );
    eprintln!("OBSERVED own-store face: 503 tenant_store_busy retryable + Retry-After 1 after {elapsed:?}");

    held.rollback().await.expect("release");

    let (status, retry_after, body, elapsed) = roles_get(&app, &leaf_id).await;
    assert_eq!(status, StatusCode::OK, "200 after the release: {body}");
    assert!(retry_after.is_none(), "no Retry-After on a served answer");
    assert!(
        elapsed < Duration::from_millis(2_500),
        "the retry did not wait a busy_timeout ({elapsed:?})"
    );
    assert!(
        has_006_index(&leaf_db).await,
        "the retry's open replayed the behind store to current"
    );
    eprintln!("OBSERVED own-store face: 200 in {elapsed:?} after the release; 006 restored");
}

/// (4) THE WRITE-TIME FACE (RULING ADD619 arm (A) — THE ONE-CODE RULING,
/// pdt v0.3.105). The request's own store is schema-CURRENT and opens
/// freely; an external writer holds its write lock across the request and
/// the request WRITES: the statement waits the pool's busy_timeout (5 s)
/// and fails BUSY at the statement level — the FTS-rebuild contention's
/// exact shape (two POST /api/assets at every .100 boot answered a bare
/// 500 DATABASE_ERROR; the consumer's BB letter reads a 500 as
/// fail-closed — the wire spoke the wrong word for a retryable condition).
/// THE CURE: the Sqlx arm maps the busy class to the SAME code the
/// lazy-open face answers — 503 {tenant_store_busy, retryable:true} +
/// Retry-After: 1 — never 500; the WARN line is the operator's census.
/// THE MUTATION (L148, read per tier): the arm's busy check removed → 500
/// again — this leg ALONE red while the unit pins stay green (the
/// predicate intact: the WIRING is the wire tier's line alone).
#[tokio::test]
async fn a_write_under_a_held_write_lock_answers_503_tenant_store_busy_then_succeeds() {
    let temp = ScratchDir::new("write");
    let global = global_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);
    let (ws_id, leaf_id) = provision_tree(&pool, &global).await;
    let app = build_router(pool, dev_auth(), None);

    let leaf_db = temp.join(&ws_id).join(&leaf_id).join("pdt.db");
    let held = hold_write_lock(&leaf_db).await;

    // pdt v0.3.106 — THE RULED WARN-CENSUS MEMBER's PIN on the write-time
    // face (the CPO's ADD622 blind spot (2); the capture precedes the first
    // hit of the Sqlx arm's callsite — only this leg reaches it).
    let (log, _sample, out) = sampled(
        || {
            let app = app.clone();
            let leaf = leaf_id.clone();
            async move { assets_post(&app, &leaf, "busy write pin").await }
        },
        "the write-time face",
    )
    .await;
    let (status, retry_after, body, elapsed) = out.expect("the sample ran");
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the write-time busy class answers 503, never 500: {body}"
    );
    assert_eq!(body["error"].as_str(), Some("tenant_store_busy"), "{body}");
    assert_eq!(body["retryable"], serde_json::Value::Bool(true), "{body}");
    assert!(
        body["request_id"].as_str().is_some_and(|s| !s.is_empty()),
        "{body}"
    );
    assert_eq!(
        retry_after.as_deref(),
        Some("1"),
        "Retry-After times the client's bounded retry"
    );
    assert!(
        elapsed >= Duration::from_millis(4_500),
        "the failure is the busy_timeout waited out at the statement ({elapsed:?})"
    );
    let census = log
        .lines()
        .find(|l| l.contains("the write-time face"))
        .unwrap_or_else(|| panic!("the write-time busy census line is captured: {log}"));
    assert!(
        census.contains(" WARN ") && census.contains("pdt::error"),
        "the ruled WARN-census member: the write-time busy is a WARN of the error module: {census}"
    );
    assert!(
        !log.lines()
            .any(|l| l.contains("ERROR") && l.contains("pdt::error")),
        "a designed retryable answer is never logged at ERROR: {log}"
    );
    eprintln!("OBSERVED write-time face: 503 tenant_store_busy retryable + Retry-After 1 after {elapsed:?}; the WARN census: {census}");

    held.rollback().await.expect("release");

    let (status, retry_after, body, elapsed) = assets_post(&app, &leaf_id, "busy write pin").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the client's bounded retry succeeds after the release: {body}"
    );
    assert!(retry_after.is_none(), "no Retry-After on a served answer");
    assert!(
        body["_id"].as_str().is_some_and(|s| !s.is_empty()),
        "the asset was created: {body}"
    );
    assert!(
        elapsed < Duration::from_millis(2_500),
        "the retry did not wait a busy_timeout ({elapsed:?})"
    );
    eprintln!(
        "OBSERVED write-time face: 200 {} after the release in {elapsed:?}",
        body["_id"].as_str().unwrap_or("?")
    );
}

/// (ADD603) THE ANCESTOR-UNOPENABLE FACE. The request's own store is
/// current and free; its ANCESTOR (the workspace store) is behind the
/// schema under a held write lock, so the chain-walk's ancestor-open waits
/// the busy_timeout and fails. THE RULING: the decision is NOT served —
/// 503 {ancestor_store_unopenable, retryable:true} + Retry-After (pre-cure:
/// a 200-degrade computed without the ancestor's native groups — the
/// mutation that must read RED first on the pre-cut router). The
/// unopenable walk is NOT cached: after the release the next request
/// re-attempts the open and answers 200 with the ancestor restored.
#[tokio::test]
async fn an_unopenable_ancestor_store_refuses_the_decision_503_then_serves_200() {
    let temp = ScratchDir::new("ancestor");
    let global = global_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);
    let (ws_id, leaf_id) = provision_tree(&pool, &global).await;
    let app = build_router(pool, dev_auth(), None);

    let ws_db = temp.join(&ws_id).join("pdt.db");
    drop_006_index(&ws_db).await;
    assert!(
        !has_006_index(&ws_db).await,
        "the fixture: the ANCESTOR store is behind (006 dropped)"
    );
    let held = hold_write_lock(&ws_db).await;

    let (status, retry_after, body, elapsed) = roles_get(&app, &leaf_id).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the ancestor-unopenable face answers 503, NEVER a degraded 200: {body}"
    );
    assert_eq!(
        body["error"].as_str(),
        Some("ancestor_store_unopenable"),
        "{body}"
    );
    assert_eq!(body["retryable"], serde_json::Value::Bool(true), "{body}");
    assert_eq!(body["ancestor"].as_str(), Some(ws_id.as_str()), "{body}");
    assert!(body["request_id"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(
        retry_after.as_deref(),
        Some("1"),
        "Retry-After on the refusal"
    );
    assert!(
        elapsed >= Duration::from_millis(4_500),
        "the ancestor-open waited out the busy_timeout ({elapsed:?})"
    );
    eprintln!("OBSERVED ancestor face: 503 ancestor_store_unopenable retryable after {elapsed:?}");

    held.rollback().await.expect("release");

    let (status, retry_after, body, elapsed) = roles_get(&app, &leaf_id).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the refusal is NOT cached — 200 after the release: {body}"
    );
    assert!(retry_after.is_none());
    assert!(
        elapsed < Duration::from_millis(2_500),
        "the retry re-attempted the ancestor's open without a busy wait ({elapsed:?})"
    );
    assert!(
        has_006_index(&ws_db).await,
        "the ancestor store was replayed to current by the retry"
    );
    eprintln!(
        "OBSERVED ancestor face: 200 in {elapsed:?} after the release; the ancestor restored"
    );
}
