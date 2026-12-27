//! pdt v0.3.90 — THE ARCHIVE-WINDOW MECHANISM (Ruling ADD598 (e)(2), the CPO's GO:
//! "A POLICY LINE WITHOUT A READER IS A CLAIM, NOT A CONTROL") — the audit-prune verb's
//! ARCHIVE-FILE SWEEP, through the REAL router (`pdt::router::build_router`).
//!
//! WHY ONE TEST: the execution gates (PDT_PRUNE_ENABLED / PDT_PRUNE_POLICY_PATH) are
//! process-global env reads at invocation — every phase shares one fixture and one
//! serial test (the form of tests/audit_prune_it.rs).
//!
//! THE FIXTURE (the live estate's shape): a band dir holding
//!   - an EXPIRED archive  `audit-archive-<now−40d>.jsonl` (the verb's own shape, past the
//!     policy's 30-day archive window),
//!   - a FRESH archive    `audit-archive-<now−2d>.jsonl` (inside the window),
//!   - FOREIGN files      `notes.txt` + the band's own `pdt.db` (NEVER the verb's — never
//!     touched),
//!   - 25 old + 5 fresh audit rows (the row prune runs BESIDE the sweep and writes a NEW
//!     archive that must SURVIVE the sweep).
//!
//! THE PINS (each a phase; mutations name them in the cut record):
//!   P1 DRY-RUN classifies only — zero writes; the policy's window (30), the expired file
//!      named, archive_policy_verdict "allowed".
//!   P2 EXECUTION deletes EXACTLY the expired file — the fresh archive, the row prune's own
//!      NEW archive and every foreign file survive; the verify is a re-read (after == before
//!      − deleted); the row report beside it intact.
//!   P3 FAIL-CLOSED: the policy WITHOUT the audit_archive section → 403 naming the class;
//!      an expired file placed before the call is UNTOUCHED (a staged line the verb does
//!      not read would have swept — or worse, never swept; here the verb READS it and
//!      refuses without it).
//!   P4 DISPOSITION GUARD: disposition `archive` → 403 naming archive_then_delete; nothing
//!      deleted.
//!   P5 DRY-RUN with the section absent answers (the numbers are the gate's input): the
//!      verdict "refused: …", the window null, expired null — never a guessed window.
//!   P6 DRY-RUN under a cleared policy with an expired file present → zero writes.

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
        .expect("migrations");
    let owner_groups_sql =
        include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql");
    sqlx::raw_sql(owner_groups_sql)
        .execute(&pool)
        .await
        .expect("004");
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("005");
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool),
    )
}

async fn seed_audit_rows(db_path: &PathBuf, old_count: usize, fresh_count: usize) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(db_path)
                .create_if_missing(false),
        )
        .await
        .expect("band db connects");
    let old_ts = (chrono::Utc::now() - chrono::Duration::days(400)).to_rfc3339();
    let fresh_ts = chrono::Utc::now().to_rfc3339();
    for i in 0..old_count {
        sqlx::query(
            "INSERT INTO audit_entries (id, entity_type, entity_id, action, changes_json, user_id, timestamp)
             VALUES (?, 'asset', ?, 'update', '{}', 'seed-old', ?)",
        )
        .bind(format!("00000000-0000-4000-8000-{:012}", i))
        .bind(format!("old-entity-{i}"))
        .bind(&old_ts)
        .execute(&pool)
        .await
        .expect("old audit row inserts");
    }
    for i in 0..fresh_count {
        sqlx::query(
            "INSERT INTO audit_entries (id, entity_type, entity_id, action, changes_json, user_id, timestamp)
             VALUES (?, 'asset', ?, 'update', '{}', 'seed-fresh', ?)",
        )
        .bind(format!("00000000-0000-4000-9000-{:012}", i))
        .bind(format!("fresh-entity-{i}"))
        .bind(&fresh_ts)
        .execute(&pool)
        .await
        .expect("fresh audit row inserts");
    }
    pool.close().await;
}

/// An archive file of the verb's EXACT name shape, stamped `days_ago` days back.
/// The stamp is the WHOLE middle of the name (no tag) — the fixture asserts the verb's
/// own parse on the name it wrote.
fn write_archive(band_dir: &std::path::Path, days_ago: i64) -> String {
    let ts = (chrono::Utc::now() - chrono::Duration::days(days_ago))
        .format(pdt::service::AuditService::AUDIT_ARCHIVE_STAMP_FMT)
        .to_string();
    let name = format!(
        "{}{ts}.jsonl",
        pdt::service::AuditService::AUDIT_ARCHIVE_PREFIX
    );
    assert!(
        chrono::NaiveDateTime::parse_from_str(
            name.strip_prefix(pdt::service::AuditService::AUDIT_ARCHIVE_PREFIX)
                .unwrap()
                .strip_suffix(".jsonl")
                .unwrap(),
            pdt::service::AuditService::AUDIT_ARCHIVE_STAMP_FMT
        )
        .is_ok(),
        "the fixture's own precondition: the name is the verb's shape"
    );
    std::fs::write(band_dir.join(&name), "{\"id\":\"fixture\"}\n").expect("archive fixture writes");
    name
}

/// A file that is NOT the verb's (a foreign name with the verb's prefix — the pattern's
/// discriminator: an unparseable stamp is unrecognized, never a candidate).
fn write_foreign_prefixed(band_dir: &std::path::Path) -> String {
    let name = "audit-archive-not-a-stamp.jsonl".to_string();
    std::fs::write(band_dir.join(&name), "foreign\n").expect("foreign prefixed fixture writes");
    name
}

fn present(band_dir: &std::path::Path, name: &str) -> bool {
    band_dir.join(name).exists()
}

/// Count the verb's own archives on disk by the SAME predicate the sweep uses.
fn own_archives(band_dir: &std::path::Path) -> usize {
    std::fs::read_dir(band_dir)
        .expect("band dir reads")
        .flatten()
        .filter(|e| e.path().is_file())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.starts_with(pdt::service::AuditService::AUDIT_ARCHIVE_PREFIX)
                && n.ends_with(".jsonl")
                && n.strip_prefix(pdt::service::AuditService::AUDIT_ARCHIVE_PREFIX)
                    .and_then(|r| r.strip_suffix(".jsonl"))
                    .and_then(|s| {
                        chrono::NaiveDateTime::parse_from_str(
                            s,
                            pdt::service::AuditService::AUDIT_ARCHIVE_STAMP_FMT,
                        )
                        .ok()
                    })
                    .is_some()
        })
        .count()
}

async fn post_audit_prune(
    app: axum::Router,
    band_id: &str,
    older_than_days: u32,
    dry_run: bool,
) -> (StatusCode, serde_json::Value) {
    let body = format!(
        r#"{{"older_than_days": {}, "dry_run": {}}}"#,
        older_than_days, dry_run
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/maintenance/audit-prune")
                .header("X-Instance-Id", band_id)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[tokio::test]
async fn archive_sweep_reads_the_policy_line_and_deletes_only_expired_own_files() {
    let dir = std::env::temp_dir().join(format!(
        "pdt_audit_archive_sweep_it_{}",
        uuid::Uuid::new_v4()
    ));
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
    let band_dir = dir.join(&workspace).join(&band);
    let band_db = band_dir.join("pdt.db");
    assert!(band_db.exists(), "band db exists after provisioning");
    seed_audit_rows(&band_db, 25, 5).await;

    // THE FIXTURE FILES.
    let expired = write_archive(&band_dir, 40);
    let fresh = write_archive(&band_dir, 2);
    let foreign_prefixed = write_foreign_prefixed(&band_dir);
    std::fs::write(band_dir.join("notes.txt"), "operator notes\n").expect("foreign file writes");
    assert_eq!(
        own_archives(&band_dir),
        2,
        "two of the verb's own archives before any call"
    );

    let policy_both = dir.join("policy-both.json");
    std::fs::write(
        &policy_both,
        r#"{"classes": [],
            "audit_entries": {"window_days": 90, "disposition": "archive_then_delete"},
            "audit_archive": {"window_days": 30, "disposition": "archive_then_delete"}}"#,
    )
    .expect("both-sections policy writes");
    let policy_rows_only = dir.join("policy-rows-only.json");
    std::fs::write(
        &policy_rows_only,
        r#"{"classes": [], "audit_entries": {"window_days": 90, "disposition": "archive_then_delete"}}"#,
    )
    .expect("rows-only policy writes (the pre-v0.3.90 shape)");
    let policy_archive_wrong = dir.join("policy-archive-wrong.json");
    std::fs::write(
        &policy_archive_wrong,
        r#"{"classes": [],
            "audit_entries": {"window_days": 90, "disposition": "archive_then_delete"},
            "audit_archive": {"window_days": 30, "disposition": "archive"}}"#,
    )
    .expect("wrong-disposition policy writes");

    // ---- P1: DRY-RUN classifies only (zero writes) ----
    std::env::remove_var("PDT_PRUNE_ENABLED");
    std::env::set_var("PDT_PRUNE_POLICY_PATH", &policy_both);
    let (status, body) = post_audit_prune(app.clone(), &band, 90, true).await;
    assert_eq!(status, StatusCode::OK, "dry-run answers 200: {body}");
    assert_eq!(
        body["archive_window_days"], 30,
        "the window is the POLICY's: {body}"
    );
    assert_eq!(body["archive_policy_verdict"], "allowed", "{body}");
    assert_eq!(body["archive_files_before"], 2, "{body}");
    assert_eq!(body["archive_files_expired"], 1, "{body}");
    assert_eq!(
        body["archive_files_deleted"], 0,
        "dry-run deletes nothing: {body}"
    );
    assert_eq!(
        body["archive_expired_files"][0], expired,
        "the expired file is NAMED: {body}"
    );
    assert!(
        body["archive_unrecognized_files"].as_u64().unwrap() >= 3,
        "notes.txt + the foreign-prefixed file + pdt.db are unrecognized, never candidates: {body}"
    );
    assert!(
        present(&band_dir, &expired),
        "P1 zero writes: the expired file survives the dry-run"
    );

    // ---- P2: EXECUTION deletes EXACTLY the expired file ----
    std::env::set_var("PDT_PRUNE_ENABLED", "1");
    let (status, body) = post_audit_prune(app.clone(), &band, 90, false).await;
    assert_eq!(status, StatusCode::OK, "execution answers 200: {body}");
    // The row prune ran beside the sweep and wrote ITS OWN new archive first.
    assert_eq!(body["candidates"], 25, "{body}");
    assert_eq!(body["archived"], 25, "{body}");
    assert_eq!(body["deleted"], 25, "{body}");
    assert_eq!(body["verified"], true, "{body}");
    let row_archive = body["archive_path"]
        .as_str()
        .expect("archive_path")
        .to_string();
    let row_archive_name = std::path::Path::new(&row_archive)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .expect("the row archive's name");
    assert_eq!(
        body["archive_files_before"], 3,
        "expired + fresh + the row prune's NEW archive: {body}"
    );
    assert_eq!(body["archive_files_expired"], 1, "{body}");
    assert_eq!(body["archive_files_deleted"], 1, "{body}");
    assert_eq!(
        body["archive_files_after"], 2,
        "THE VERIFY is a re-read: {body}"
    );
    assert_eq!(own_archives(&band_dir), 2, "on disk: fresh + new remain");
    assert!(
        !present(&band_dir, &expired),
        "the EXPIRED archive is deleted at the window"
    );
    assert!(present(&band_dir, &fresh), "the FRESH archive survives");
    assert!(
        present(&band_dir, &row_archive_name),
        "the row prune's own NEW archive survives the sweep"
    );
    assert!(
        present(&band_dir, "notes.txt"),
        "a foreign file is NEVER touched"
    );
    assert!(
        present(&band_dir, &foreign_prefixed),
        "the verb's prefix with an unparseable stamp is NEVER touched"
    );
    assert!(band_db.exists(), "the store itself is never a candidate");

    // ---- P3: FAIL-CLOSED — the section absent refuses; nothing swept ----
    let expired2 = write_archive(&band_dir, 45);
    std::env::set_var("PDT_PRUNE_POLICY_PATH", &policy_rows_only);
    let (status, body) = post_audit_prune(app.clone(), &band, 90, false).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the rows-only policy (pre-v0.3.90 shape) must 403: {body}"
    );
    let text = body.to_string();
    assert!(
        text.contains("audit-archive"),
        "the 403 names the class: {text}"
    );
    assert!(text.contains("fail-closed"), "{text}");
    assert!(
        present(&band_dir, &expired2),
        "P3: an expired file is UNTOUCHED when the section is absent"
    );
    assert_eq!(
        own_archives(&band_dir),
        3,
        "nothing swept: expired2 + fresh + new"
    );

    // ---- P4: DISPOSITION GUARD — `archive` refuses; nothing swept ----
    std::env::set_var("PDT_PRUNE_POLICY_PATH", &policy_archive_wrong);
    let (status, body) = post_audit_prune(app.clone(), &band, 90, false).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "disposition archive must 403: {body}"
    );
    assert!(body.to_string().contains("archive_then_delete"), "{}", body);
    assert!(
        present(&band_dir, &expired2),
        "P4: nothing swept under a wrong disposition"
    );

    // ---- P5: DRY-RUN with the section ABSENT answers, never guesses a window ----
    // (the rows-only policy — the pre-v0.3.90 shape; P4's file carried the section
    // with a wrong disposition, which still classifies by its window while refusing.)
    std::env::set_var("PDT_PRUNE_POLICY_PATH", &policy_rows_only);
    let (status, body) = post_audit_prune(app.clone(), &band, 90, true).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "dry-run answers with the section absent: {body}"
    );
    assert!(
        body["archive_policy_verdict"]
            .as_str()
            .unwrap_or("")
            .starts_with("refused:"),
        "{}",
        body
    );
    assert!(
        body["archive_window_days"].is_null(),
        "no window is guessed: {body}"
    );
    assert!(
        body["archive_files_expired"].is_null(),
        "no verdict of the sweep's own: {body}"
    );
    assert_eq!(
        body["archive_files_before"], 3,
        "the inventory still answers: {body}"
    );
    assert!(present(&band_dir, &expired2), "P5: zero writes");

    // ---- P6: DRY-RUN under a cleared policy with an expired file present → zero writes ----
    std::env::set_var("PDT_PRUNE_POLICY_PATH", &policy_both);
    let (status, body) = post_audit_prune(app.clone(), &band, 90, true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["archive_files_expired"], 1,
        "expired2 is the candidate: {body}"
    );
    assert_eq!(body["archive_files_deleted"], 0, "{body}");
    assert!(present(&band_dir, &expired2), "P6: zero writes");
    // And the execution under the cleared policy sweeps exactly it.
    let (status, body) = post_audit_prune(app.clone(), &band, 90, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["candidates"], 0,
        "the rows were pruned in P2 — the noop short-circuit: {body}"
    );
    assert_eq!(body["noop"], true, "{body}");
    assert_eq!(
        body["archive_files_before"], 3,
        "expired2 + fresh + the P2 row archive — the sweep counts the dir as it is: {body}"
    );
    assert_eq!(
        body["archive_files_deleted"], 1,
        "THE SWEEP RUNS BESIDE A NOOP ROW PRUNE: {body}"
    );
    assert_eq!(body["archive_files_after"], 2, "{body}");
    assert!(!present(&band_dir, &expired2), "expired2 swept");
    assert!(present(&band_dir, "notes.txt"));

    std::env::remove_var("PDT_PRUNE_ENABLED");
    std::env::remove_var("PDT_PRUNE_POLICY_PATH");
    let _ = std::fs::remove_dir_all(&dir);
}
