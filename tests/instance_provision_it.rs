//! THE PROVISIONING BOUNDARY's WIRE PINS (pdt v0.3.95 — nghr 6c1cd715).
//!
//! THE CLASS: `POST /api/instances/{instance_id}/provision` validated the
//! id with `Uuid::parse_str` — LENIENT: it accepts the NIL sentinel and
//! every spelling of a UUID (braced, simple 32-hex, URN, uppercase) — and
//! then used the RAW path segment as the registry key AND the directory
//! name. So one UUID could exist as several workspaces, each born
//! invisible to every canonical-keyed consumer (the X-Instance-Id routing,
//! owner_groups, seat_workspaces, the thq leaf registry), and the NIL UUID
//! birthed an empty workspace that the reconciler then swept at every boot
//! (LIVE since 2026-10-24 — kavosh's #564 finding). A no-op re-provision
//! answered 200 "created and migrated" while the log said "already
//! provisioned" — the body lied about work that did not happen.
//!
//! THE CURE, pinned here on the PRODUCTION router (the value crosses the
//! path string → the validator → the directory join, so the pin must span
//! the layers — the mutation-that-does-not-bite law):
//!  (A) the NIL UUID → 400, the message NAMES the nil, NOTHING is created;
//!  (B) every non-canonical spelling → 400, NOTHING is created — one
//!      spelling per UUID, the `{…}` directory never creatable;
//!  (C) the canonical form → 200 "created and migrated" + the store on
//!      disk; a re-POST → 200 "already provisioned" (idempotent-200 stays;
//!      the sentence becomes true).
//!
//! THE MUTATIONS (each on exactly its pins; a `Compiling pdt` line
//! REQUIRED before any verdict): the nil refusal removed → leg A ALONE red
//! · the canonical check relaxed to the bare parse → leg B ALONE red · the
//! handler's message pinned back to "created" → leg C ALONE red.
//!
//! Run: cargo test --features sqlite-backend --test instance_provision_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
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
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tower::ServiceExt;

#[path = "common/log_capture.rs"]
mod log_capture;

use log_capture::sampled;

/// A unique scratch instances-dir under the OS temp root — removed at the
/// end of each test (no stray state, ever; the 0182ee44 teardown law).
struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pdt-provision-{}-{}",
            tag,
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        ScratchDir(dir)
    }

    /// How many entries exist under the instances dir — the "nothing was
    /// created" oracle, read from the DISK rather than from the response.
    fn entries(&self) -> usize {
        std::fs::read_dir(&self.0).map(|rd| rd.count()).unwrap_or(0)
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

/// The GLOBAL store: in-memory, migrated by the raw scripts.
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

/// POST the provision route with `id` as the RAW path segment (percent-
/// encoded exactly as a client would send it) and return (status, body).
async fn provision(app: &axum::Router, raw_path_segment: &str) -> (StatusCode, String) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/instances/{raw_path_segment}/provision"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("router answers");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&bytes).to_string())
}

/// LEG A — the NIL UUID parses as a UUID, and must still be refused: a 400
/// whose message NAMES the nil, with NOTHING created on disk.
#[tokio::test]
async fn leg_a_the_nil_uuid_is_refused_and_creates_nothing() {
    let temp = ScratchDir::new("nil");
    let pool = TenantPoolManager::new(global_services().await, temp.to_path_buf(), vec![])
        // RULING BN (ADD615), the FIXTURE LAW's BILL: dev_auth mints sub
        // `dev-user-id` — the gate admits it ONLY because this fixture
        // DECLARES it (no dev-mode skip of the gate; the closed-enum mock law).
        .with_instance_provisioners(vec!["dev-user-id".to_string()]);
    let app = build_router(pool, dev_auth(), None);

    let (status, body) = provision(&app, "00000000-0000-0000-0000-000000000000").await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the nil is not an identity: {body}"
    );
    assert!(
        body.contains("NIL UUID"),
        "the refusal NAMES the nil (never a generic shape error): {body}"
    );
    assert_eq!(
        temp.entries(),
        0,
        "nothing is created on disk for a refused id"
    );
}

/// LEG A-log — THE CLIENT's 400 IS A WARN, NEVER AN ERROR (pdt v0.3.105:
/// the WARN-vs-ERROR call's first member — rahnama s309's queue; the #692
/// call). The provision route's 400 class (the nil — the CLIENT's input) is
/// the document's answer by construction: the handler's census line reads
/// WARN; no ERROR line is written for it (the 500 class keeps ERROR). The
/// mutation: the level pinned back to `error!` → this leg ALONE red.
#[tokio::test]
async fn leg_a_log_the_client_400_logs_at_warn_never_at_error() {
    let temp = ScratchDir::new("nillog");
    let pool = TenantPoolManager::new(global_services().await, temp.to_path_buf(), vec![])
        .with_instance_provisioners(vec!["dev-user-id".to_string()]);
    let app = build_router(pool, dev_auth(), None);

    // WARM-UP (the #698 scar's race form): a callsite FIRST hit on a
    // parallel no-op thread AFTER the rebuild registers `Interest::never`
    // and the capture reads empty — register it HERE first (a refusal writes
    // nothing), THEN install the capture + rebuild.
    let (warm_status, _) = provision(&app, "00000000-0000-0000-0000-000000000000").await;
    assert_eq!(warm_status, StatusCode::BAD_REQUEST);
    // pdt v0.3.106 — THE RE-SAMPLE FORM (the CPO's ADD622 datum: this leg
    // read an EMPTY capture 2 of 9 full-suite runs at his seat; the
    // mechanism — a per-callsite GLOBAL Interest re-cached `never` by a
    // parallel no-op thread's first hit AFTER the rebuild — is read at
    // source in `tests/common/log_capture.rs`). The warm-up above stays
    // (L152 — it narrows the window); the bounded re-sample closes it.
    let (log, _sample, out) = sampled(
        || {
            let app = app.clone();
            async move { provision(&app, "00000000-0000-0000-0000-000000000000").await }
        },
        "Provision refused (400)",
    )
    .await;
    let (status, body) = out.expect("the sample ran");
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // The level column and the target sit on OPPOSITE sides of the span
    // context (`… WARN request{…}: pdt::handlers::instances: …`) — read the
    // LINE, never a contiguous string.
    let census = log
        .lines()
        .find(|l| l.contains("Provision refused (400)"))
        .unwrap_or_else(|| panic!("the 400's census line is captured: {log}"));
    assert!(
        census.contains(" WARN ") && census.contains("pdt::handlers::instances"),
        "the 400's census line is a WARN of the handler: {census}"
    );
    assert!(
        !log.lines()
            .any(|l| l.contains("ERROR") && l.contains("pdt::handlers::instances")),
        "a client's invalid input is never logged at ERROR: {log}"
    );
    eprintln!("OBSERVED 400-at-WARN: {census}");
}

/// LEG B — THE SPELLING IS A TRANSPORT DETAIL, THE CANONICAL FORM IS THE
/// IDENTITY: every spelling of one UUID provisions the SAME workspace — the
/// response carries the CANONICAL id, the store lives at the canonical
/// path, the `{…}` directory is never creatable, and a further spelling
/// finds it already provisioned. One UUID, one workspace, by construction.
#[tokio::test]
async fn leg_b_every_spelling_is_one_workspace() {
    let temp = ScratchDir::new("spellings");
    let pool = TenantPoolManager::new(global_services().await, temp.to_path_buf(), vec![])
        // RULING BN (ADD615), the FIXTURE LAW's BILL: dev_auth mints sub
        // `dev-user-id` — the gate admits it ONLY because this fixture
        // DECLARES it (no dev-mode skip of the gate; the closed-enum mock law).
        .with_instance_provisioners(vec!["dev-user-id".to_string()]);
    let app = build_router(pool, dev_auth(), None);

    let canonical = "550e8400-e29b-41d4-a716-446655440000";
    let braced = format!("%7B{canonical}%7D"); // {…} as a client encodes it
    let simple = canonical.replace('-', "");
    let urn = format!("urn:uuid:{canonical}");
    let upper = canonical.to_uppercase();

    let (status, body) = provision(&app, &braced).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a valid spelling provisions: {body}"
    );
    assert!(
        body.contains(&format!("\"instance_id\":\"{canonical}\"")),
        "the response carries the CANONICAL id, never the caller's spelling: {body}"
    );
    assert!(
        body.contains("created and migrated"),
        "the FIRST provisioning describes the work it did: {body}"
    );
    assert!(
        temp.join(canonical).join("pdt.db").exists(),
        "the store is at the CANONICAL path"
    );
    assert_eq!(temp.entries(), 1, "ONE workspace for one UUID");

    // Every further spelling addresses the SAME workspace.
    for (label, segment) in [
        ("simple-32-hex", simple.as_str()),
        ("urn", urn.as_str()),
        ("uppercase", upper.as_str()),
        ("canonical", canonical),
    ] {
        let (status, body) = provision(&app, segment).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{label}: the same workspace, idempotent-200 — {body}"
        );
        assert!(
            body.contains("already provisioned"),
            "{label}: a second spelling finds it provisioned, never births another — {body}"
        );
        assert!(
            body.contains(&format!("\"instance_id\":\"{canonical}\"")),
            "{label}: the canonical id — {body}"
        );
    }

    assert_eq!(
        temp.entries(),
        1,
        "still ONE workspace — no spelling ever births a second store"
    );
    assert!(
        !temp.join(format!("{{{canonical}}}")).exists(),
        "the `{{…}}` directory is never creatable"
    );
    assert!(
        !temp.join(&simple).exists(),
        "the 32-hex directory is never creatable either"
    );
}

/// LEG B's CONTROL + LEG C — the canonical form is the ONE spelling that
/// provisions (200 "created and migrated", the store on disk), and a
/// re-POST of it answers 200 "already provisioned" — the truth, not a
/// claim of work that did not happen.
#[tokio::test]
async fn leg_c_the_canonical_form_provisions_once_and_the_no_op_tells_the_truth() {
    let temp = ScratchDir::new("canonical");
    let pool = TenantPoolManager::new(global_services().await, temp.to_path_buf(), vec![])
        // RULING BN (ADD615), the FIXTURE LAW's BILL: dev_auth mints sub
        // `dev-user-id` — the gate admits it ONLY because this fixture
        // DECLARES it (no dev-mode skip of the gate; the closed-enum mock law).
        .with_instance_provisioners(vec!["dev-user-id".to_string()]);
    let app = build_router(pool, dev_auth(), None);

    let id = "550e8400-e29b-41d4-a716-446655440000";

    let (status, body) = provision(&app, id).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the canonical form provisions: {body}"
    );
    assert!(
        body.contains("created and migrated"),
        "the FIRST provisioning describes the work it did: {body}"
    );
    assert!(
        temp.join(id).join("pdt.db").exists(),
        "the store exists at the canonical path"
    );
    assert_eq!(temp.entries(), 1, "exactly one workspace for one UUID");

    let (status_again, body_again) = provision(&app, id).await;
    assert_eq!(
        status_again,
        StatusCode::OK,
        "idempotent-200 is the design (the document declares 200): {body_again}"
    );
    assert!(
        body_again.contains("already provisioned"),
        "the no-op's body tells the TRUTH of what happened: {body_again}"
    );
    assert!(
        !body_again.contains("created and migrated"),
        "the no-op must not claim work it did not do: {body_again}"
    );
    assert_eq!(
        temp.entries(),
        1,
        "the re-POST created nothing (still exactly one workspace)"
    );
}

/// THE SECOND CALL SITE — the `?parent=` id rides the same canonicalizer:
/// a nil parent is refused, and a braced parent resolves to the canonical
/// parent (the child lands under the canonical parent's directory).
#[tokio::test]
async fn the_parent_site_refuses_the_nil_and_resolves_the_spelling() {
    let temp = ScratchDir::new("parent");
    let pool = TenantPoolManager::new(global_services().await, temp.to_path_buf(), vec![])
        // RULING BN (ADD615), the FIXTURE LAW's BILL: dev_auth mints sub
        // `dev-user-id` — the gate admits it ONLY because this fixture
        // DECLARES it (no dev-mode skip of the gate; the closed-enum mock law).
        .with_instance_provisioners(vec!["dev-user-id".to_string()]);
    let app = build_router(pool, dev_auth(), None);

    let child = "550e8400-e29b-41d4-a716-446655440000";
    let uri =
        format!("/api/instances/{child}/provision?parent=00000000-0000-0000-0000-000000000000");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("router answers");
    let status = response.status();
    let body = String::from_utf8_lossy(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body"),
    )
    .to_string();

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a nil parent is not an identity: {body}"
    );
    assert!(
        body.contains("NIL UUID"),
        "the nil is named at the parent site too: {body}"
    );
    assert_eq!(temp.entries(), 0, "nothing is created on disk");

    // THE SPELLING AT THE PARENT SITE: a braced parent resolves to the
    // canonical parent, so the child lands under the canonical directory —
    // one spelling per UUID at BOTH call sites.
    let parent = uuid::Uuid::new_v4().to_string();
    let (status, body) = provision(&app, &parent).await;
    assert_eq!(status, StatusCode::OK, "the parent provisions: {body}");

    let braced_parent = format!("%7B{parent}%7D");
    let uri = format!("/api/instances/{child}/provision?parent={braced_parent}");
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("router answers");
    let status = response.status();
    let body = String::from_utf8_lossy(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body"),
    )
    .to_string();

    assert_eq!(
        status,
        StatusCode::OK,
        "a braced parent resolves to the canonical parent: {body}"
    );
    assert!(
        temp.join(&parent).join(child).join("pdt.db").exists(),
        "the child lands under the CANONICAL parent's directory"
    );
    assert_eq!(temp.entries(), 1, "no second parent directory for one UUID");
}
