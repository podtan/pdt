//! ONE UUID, ONE STORE — ACROSS THE WHOLE TREE (pdt v0.3.99 — nghr
//! ccbced13; the CPO's ADD613 ruling; kavosh's 2dadecf5 restart hazard).
//!
//! THE DEFECT AT SOURCE (reproduced live 2026-12-29 19:10:42Z by the
//! #63 leg-(d) probe): `provision_instance`'s existence check was
//! `db_path.exists()` at the PARENT-RELATIVE path, while `locate_db`
//! resolved the same id TOP-LEVEL FIRST. A parent-less provision of a
//! NESTED id therefore birthed a second, empty store (200 "created and
//! migrated") that this process could not see (the pool cache was keyed
//! by id and already held the nested store) — and that HIJACKED the id at
//! the next process start (kavosh: the marker 1 → 0 after the restart).
//! v0.3.96 cured the SPELLING dimension; this tag cures the PARENT
//! dimension (L131: the invariant is dimensional).
//!
//! THE CURE, pinned here on the PRODUCTION router — the CPO's bar, four
//! legs, each on its own pin so a mutation bites exactly one:
//!  (1) THE ID-SCOPED EXISTENCE CHECK at the provisioning boundary: an id
//!      that already lives at another position is refused 409 NAMING the
//!      existing path — both directions (a parent-less provision of a
//!      nested id; a `?parent=` of a top-level one); nothing is created;
//!  (2) A TWIN-REFUSING locate_db: an id at two positions is refused on
//!      the READ plane — 500 `instance_store_ambiguous` naming BOTH — never
//!      a 200 from the wrong store;
//!  (3) THE RESTART-LEG PIN: the hazard's mutation class IS the process
//!      start — a FRESH manager over the same tree (the post-restart
//!      process's empty cache) refuses, never serves the twin;
//!  (4) THE FLAT LIST does not hide a twinned id: `twinned: true` on its
//!      row (the TREE endpoint names the positions);
//!  + THE MIRROR: the destructive verb (`DELETE`) refuses a twin the same
//!      way and deletes NOTHING — it never picks by directory preference
//!      (that preference is exactly why the API path was refused for the
//!      live twin: it would have evicted the live nested pool).
//!
//! THE MUTATIONS (each in place, `Compiling pdt` ×1 REQUIRED and present;
//! restored sha-exact): M1 locate_db's refusal removed (the first store
//! returned) → legs (2)+(3) ALONE red (a 200 from the top-level twin) ·
//! M2 the elsewhere-check removed (the parent-relative `exists()` back) →
//! leg (1) ALONE red (200 created; a second store on disk) · M3 delete's
//! refusal removed (the top-dir preference back) → the mirror ALONE red ·
//! M4 the flat list's flag stubbed false → leg (4) ALONE red.
//!
//! Run: cargo test --features sqlite-backend --test instance_twin_it -- --nocapture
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
            "pdt-twin-{}-{}",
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

/// The GLOBAL store: in-memory, migrated by the raw scripts (the same
/// harness the provisioning pins use).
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
        SqliteGroupRepository::new(pool.clone()),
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

/// A pool manager over the scratch tree — each call is a FRESH process's
/// worth of cache (the restart leg's instrument: the pool cache is the only
/// in-process state the hazard lives in).
fn fresh_manager(dir: &ScratchDir, global: Services) -> TenantPoolManager {
    // RULING BN (ADD615), the FIXTURE LAW's BILL: dev_auth mints sub
    // `dev-user-id` — every fresh manager DECLARES it (a fresh process reads
    // the declaration the same way; no dev-mode skip of the gate).
    // RULING BN (B) → (α) (ADD616/ADD617), pdt v0.3.102 — the bill's second
    // line: the mirror leg's DELETE is gated too, by ITS OWN list; the
    // declared deleter here is the same dev caller, declared separately
    // (the two lists never discharge each other).
    TenantPoolManager::new(global, dir.to_path_buf(), vec![])
        .with_instance_provisioners(vec!["dev-user-id".to_string()])
        .with_instance_deleters(vec!["dev-user-id".to_string()])
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    instance_header: Option<&str>,
) -> (StatusCode, serde_json::Value, String) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(id) = instance_header {
        builder = builder.header("X-Instance-Id", id);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from("{}")).expect("request"))
        .await
        .expect("router answers");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes).to_string();
    let json = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    (status, json, text)
}

async fn provision(
    app: &axum::Router,
    id: &str,
    parent: Option<&str>,
) -> (StatusCode, serde_json::Value, String) {
    let uri = match parent {
        Some(p) => format!("/api/instances/{id}/provision?parent={p}"),
        None => format!("/api/instances/{id}/provision"),
    };
    call(app, "POST", &uri, None).await
}

/// The twin, placed BY HAND — the live estate's exact shape (the pre-
/// v0.3.99 API's output: an empty top-level position for a nested id). The
/// v0.3.99 API cannot birth it (leg 1), so the pins that need a pre-existing
/// twin place it directly, as the operator would find it.
fn twin_by_hand(from_db: &std::path::Path, to_dir: &std::path::Path) {
    std::fs::create_dir_all(to_dir).expect("twin dir");
    for suffix in ["", "-wal", "-shm"] {
        let src = std::path::PathBuf::from(format!("{}{}", from_db.display(), suffix));
        if src.exists() {
            std::fs::copy(&src, to_dir.join(format!("pdt.db{suffix}"))).expect("twin copy");
        }
    }
}

fn count_stores(dir: &ScratchDir, id: &str) -> usize {
    let mut n = 0;
    if dir.join(id).join("pdt.db").exists() {
        n += 1;
    }
    if let Ok(entries) = std::fs::read_dir(dir.to_path_buf()) {
        for entry in entries.flatten() {
            if entry.path().join(id).join("pdt.db").exists() {
                n += 1;
            }
        }
    }
    n
}

/// LEG 1 — THE ID-SCOPED EXISTENCE CHECK, both directions. A parent-less
/// provision of an already-NESTED id and a `?parent=` of an already
/// TOP-LEVEL id are each refused 409 naming the EXISTING position; nothing
/// is created; the idempotent re-provision on the one true position still
/// answers "already provisioned" (the 200 the document declares, unmoved).
#[tokio::test]
async fn leg_1_a_second_position_is_refused_409_naming_the_existing_one() {
    let temp = ScratchDir::new("leg1");
    let global = global_services().await;
    let app = build_router(fresh_manager(&temp, global.clone()), dev_auth(), None);
    let p = "10000000-0000-4000-8000-000000000001";
    let c = "10000000-0000-4000-8000-000000000002";
    let d = "10000000-0000-4000-8000-000000000003";

    // P top-level, C nested under P — the honest shape.
    let (s, _, b) = provision(&app, p, None).await;
    assert_eq!(s, StatusCode::OK, "P provisions: {b}");
    let (s, _, b) = provision(&app, c, Some(p)).await;
    assert_eq!(s, StatusCode::OK, "C nests under P: {b}");
    assert!(b.contains("Nested instance database created"), "{b}");
    assert_eq!(count_stores(&temp, c), 1);

    // (a) the live defect's exact request: C with NO parent.
    let (s, j, b) = provision(&app, c, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "a second position is refused: {b}");
    assert_eq!(j["error"], "instance_exists_elsewhere", "{b}");
    assert_eq!(j["retryable"], false, "{b}");
    assert_eq!(j["instance_id"], c, "{b}");
    let existing = j["existing"].as_str().expect("existing is named");
    assert!(
        existing.contains(p) && existing.ends_with(&format!("{c}/pdt.db")),
        "the EXISTING nested position is named: {existing}"
    );
    assert!(
        j["request_id"].is_string(),
        "the contract body carries request_id: {b}"
    );
    assert!(
        !temp.join(c).exists(),
        "NOTHING is created at the refused position"
    );
    assert_eq!(count_stores(&temp, c), 1, "still ONE store for C");

    // (b) the mirror direction: D top-level, then D under P.
    let (s, _, b) = provision(&app, d, None).await;
    assert_eq!(s, StatusCode::OK, "D provisions top-level: {b}");
    let (s, j, b) = provision(&app, d, Some(p)).await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "a nested second position is refused: {b}"
    );
    assert_eq!(j["error"], "instance_exists_elsewhere", "{b}");
    let existing = j["existing"].as_str().expect("existing is named");
    assert!(
        existing.ends_with(&format!("/{d}/pdt.db")) && !existing.contains(p),
        "the EXISTING top-level position is named: {existing}"
    );
    assert!(!temp.join(p).join(d).exists(), "nothing nested is created");
    assert_eq!(count_stores(&temp, d), 1);

    // The idempotent re-provision on the ONE true position is UNMOVED.
    let (s, _, b) = provision(&app, c, Some(p)).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "the true position re-provisions idempotently: {b}"
    );
    assert!(b.contains("already provisioned"), "{b}");
    let (s, _, b) = provision(&app, p, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b.contains("already provisioned"), "{b}");
    assert_eq!(count_stores(&temp, c), 1);
}

/// LEG 2 + LEG 3 — THE READ PLANE REFUSES A TWIN; THE RESTART LEG. With a
/// twin on disk, a FRESH manager over the same tree (the post-restart
/// process: an empty pool cache) REFUSES the id on an instance-addressed
/// route — 500 `instance_store_ambiguous` naming BOTH positions — never a
/// 200 from the wrong store (kavosh's marker 1 → 0 reproduced as a
/// refusal). THE NAMED BOUNDARY: the process that RESOLVED the nested
/// store by a request BEFORE the twin appeared keeps serving it from its
/// cache (a resolution that already happened); the next process start is
/// where the hazard lived, and that is the leg that refuses. The
/// untwinned parent still serves (the control).
#[tokio::test]
async fn leg_2_3_a_fresh_process_refuses_a_twin_on_the_read_plane() {
    let temp = ScratchDir::new("leg2");
    let global = global_services().await;
    let p = "20000000-0000-4000-8000-000000000001";
    let c = "20000000-0000-4000-8000-000000000002";

    let app = build_router(fresh_manager(&temp, global.clone()), dev_auth(), None);
    let (s, _, b) = provision(&app, p, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _, b) = provision(&app, c, Some(p)).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // A request resolves the nested store in THIS process (kavosh's marker
    // write) — the pool is cached from the nested path.
    let (s, _, b) = call(&app, "GET", "/api/assets?limit=1", Some(c)).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "the nested store serves before the twin: {b}"
    );

    // The pre-existing twin, by hand.
    twin_by_hand(&temp.join(p).join(c).join("pdt.db"), &temp.join(c));
    assert_eq!(count_stores(&temp, c), 2);

    // A FRESH process's worth of cache over the same tree — the restart.
    let fresh = build_router(fresh_manager(&temp, global.clone()), dev_auth(), None);
    // pdt v0.3.105 — the WARN-vs-ERROR call's second member (rahnama s309's
    // queue): the refusal's own census line in the tenant layer is a WARN
    // (a DESIGNED refusal per request); the trace layer's line for the 500
    // is the residual named in the CHANGELOG. The mutation: the level pinned
    // back to `error!` → this leg ALONE red.
    // WARM-UP (the #698 scar's race form — see instance_provision_it leg
    // A-log): the refusal's callsite registered by a first read (a refusal
    // serves nothing and writes nothing), THEN the capture + rebuild.
    let _ = call(&fresh, "GET", "/api/assets?limit=1", Some(c)).await;
    // pdt v0.3.106 — THE RE-SAMPLE FORM (the CPO's ADD622 datum; see
    // tests/common/log_capture.rs — the per-callsite GLOBAL Interest can be
    // re-cached `never` after the rebuild by a parallel no-op thread).
    let (log, _sample, out) = sampled(
        || {
            let fresh = fresh.clone();
            let c = c.to_string();
            async move { call(&fresh, "GET", "/api/assets?limit=1", Some(&c)).await }
        },
        "refusing to pick (ccbced13)",
    )
    .await;
    let (s, j, b) = out.expect("the sample ran");
    // Read the LINE (the level column and the target sit on opposite sides
    // of the span context), never a contiguous string.
    let census = log
        .lines()
        .find(|l| l.contains("refusing to pick (ccbced13)"))
        .unwrap_or_else(|| panic!("the refusal's census line is captured: {log}"));
    assert!(
        census.contains(" WARN ") && census.contains("pdt::tenant"),
        "the ambiguity refusal's census line is a WARN of the tenant layer: {census}"
    );
    assert!(
        !log.lines()
            .any(|l| l.contains("ERROR") && l.contains("pdt::tenant")),
        "the tenant layer never logs the designed refusal at ERROR: {log}"
    );
    eprintln!("OBSERVED refusal-at-WARN: {census}");
    assert_eq!(
        s,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a twinned id is refused on the read plane — never a 200 from the wrong store: {b}"
    );
    assert_eq!(j["error"], "instance_store_ambiguous", "{b}");
    assert_eq!(j["retryable"], false, "{b}");
    assert_eq!(j["instance_id"], c, "{b}");
    let paths = j["paths"].as_array().expect("every position is named");
    assert_eq!(paths.len(), 2, "{b}");
    assert!(
        paths.iter().all(|x| x.as_str().unwrap_or("").contains(c)),
        "both positions named: {b}"
    );

    // The control: the untwinned parent still serves on the fresh process.
    let (s, _, b) = call(&fresh, "GET", "/api/assets?limit=1", Some(p)).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "an untwinned id resolves on a fresh process: {b}"
    );

    // THE NAMED BOUNDARY: the process that resolved the nested store
    // BEFORE the twin appeared keeps serving it from its cache — the
    // refusal is at RESOLUTION, and the restart is where it bites.
    let (s, _, b) = call(&app, "GET", "/api/assets?limit=1", Some(c)).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "an already-resolved pool keeps its store: {b}"
    );
}

/// LEG 4 — THE FLAT LIST DOES NOT HIDE A TWINNED ID: the row carries
/// `twinned: true`; an ordinary row carries `false`; the TREE endpoint is
/// where the two positions show (kavosh's leg 4).
#[tokio::test]
async fn leg_4_the_flat_list_names_a_twinned_id() {
    let temp = ScratchDir::new("leg4");
    let global = global_services().await;
    let p = "40000000-0000-4000-8000-000000000001";
    let c = "40000000-0000-4000-8000-000000000002";

    let app = build_router(fresh_manager(&temp, global.clone()), dev_auth(), None);
    provision(&app, p, None).await;
    provision(&app, c, Some(p)).await;
    twin_by_hand(&temp.join(p).join(c).join("pdt.db"), &temp.join(c));

    let fresh = build_router(fresh_manager(&temp, global.clone()), dev_auth(), None);
    let (s, j, b) = call(&fresh, "GET", "/api/instances", None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let rows = j.as_array().expect("the flat list is an array");
    let row_of = |id: &str| {
        rows.iter()
            .find(|r| r["instance_id"] == id)
            .unwrap_or_else(|| panic!("{id} is listed: {b}"))
    };
    assert_eq!(row_of(c)["twinned"], true, "the twinned id is NAMED: {b}");
    assert_eq!(row_of(p)["twinned"], false, "an ordinary id is not: {b}");
    assert_eq!(
        rows.iter().filter(|r| r["instance_id"] == c).count(),
        1,
        "keyed by id — once, with the flag (the tree names the positions)"
    );

    let (s, j, b) = call(&fresh, "GET", "/api/instances/tree", None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let tree = j.as_array().expect("the tree is an array");
    let as_workspace = tree.iter().filter(|n| n["workspace_id"] == c).count();
    let as_child = tree
        .iter()
        .filter(|n| n["workspace_id"] == p)
        .flat_map(|n| n["children"].as_array().cloned().unwrap_or_default())
        .filter(|ch| ch == c)
        .count();
    assert_eq!(
        as_workspace, 1,
        "the top-level twin shows as a workspace: {b}"
    );
    assert_eq!(as_child, 1, "the nested store shows as P's child: {b}");
}

/// THE MIRROR — the destructive verb never picks: a twin is refused with
/// the contract body naming every position and NOTHING is deleted (the
/// pre-v0.3.99 top-dir preference would have removed the stray AND evicted
/// the live nested pool). An untwinned id still deletes (the control).
#[tokio::test]
async fn the_mirror_delete_refuses_a_twin_and_deletes_nothing() {
    let temp = ScratchDir::new("mirror");
    let global = global_services().await;
    let p = "50000000-0000-4000-8000-000000000001";
    let c = "50000000-0000-4000-8000-000000000002";
    let q = "50000000-0000-4000-8000-000000000003";

    let app = build_router(fresh_manager(&temp, global.clone()), dev_auth(), None);
    provision(&app, p, None).await;
    provision(&app, c, Some(p)).await;
    provision(&app, q, None).await;
    twin_by_hand(&temp.join(p).join(c).join("pdt.db"), &temp.join(c));

    let (s, j, b) = call(&app, "DELETE", &format!("/api/instances/{c}"), None).await;
    assert_eq!(
        s,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a twin is refused: {b}"
    );
    assert_eq!(j["error"], "instance_store_ambiguous", "{b}");
    assert_eq!(
        j["paths"].as_array().map(|a| a.len()),
        Some(2),
        "both named: {b}"
    );
    assert!(
        temp.join(c).join("pdt.db").exists(),
        "the top-level twin is untouched"
    );
    assert!(
        temp.join(p).join(c).join("pdt.db").exists(),
        "the live nested store is untouched"
    );
    assert_eq!(count_stores(&temp, c), 2, "NOTHING deleted");

    // The control: an untwinned id deletes.
    let (s, j, b) = call(&app, "DELETE", &format!("/api/instances/{q}"), None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(j["deleted"], true, "{b}");
    assert!(!temp.join(q).exists(), "gone");
}

/// A provision on an ALREADY-twinned id is refused the same way — never
/// "already provisioned" about an ambiguous id, never a third store.
#[tokio::test]
async fn a_provision_on_a_twinned_id_births_no_third_store() {
    let temp = ScratchDir::new("third");
    let global = global_services().await;
    let p = "60000000-0000-4000-8000-000000000001";
    let c = "60000000-0000-4000-8000-000000000002";

    let app = build_router(fresh_manager(&temp, global.clone()), dev_auth(), None);
    provision(&app, p, None).await;
    provision(&app, c, Some(p)).await;
    twin_by_hand(&temp.join(p).join(c).join("pdt.db"), &temp.join(c));

    for (label, parent) in [("parentless", None), ("under-p", Some(p))] {
        let (s, j, b) = provision(&app, c, parent).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{label}: {b}");
        assert_eq!(j["error"], "instance_store_ambiguous", "{label}: {b}");
        assert!(
            !b.contains("already provisioned"),
            "{label}: never 'already provisioned' about a twin: {b}"
        );
    }
    assert_eq!(
        count_stores(&temp, c),
        2,
        "still exactly the two — no third store"
    );
}
