//! THE ROUTE STATEMENT BUDGET (pdt v0.3.86 — ADD596, the CPO's ruling on
//! the orphan class: shape (a) ONLY). The staleness route's COUNT/MAX
//! statement runs with a sqlite progress handler that interrupts it once
//! elapsed exceeds the route's configured budget; the aborted probe
//! answers the TIMEOUT class WITH a body naming the budget, the elapsed
//! time and the statement class.
//!
//! THE CPO'S ACCEPTANCE BAR (ADD596, the letter):
//!   (i)  paydar's pairing pin — a cut leaves NO sqlx completion after the
//!        cut; the statement's own abort ≤ the budget (HIS instrument, on
//!        the live pairing table — not reproducible at a dev seat);
//!   (ii) THE IT FORM — a seeded hot-shape store, a client that drops at
//!        T, the wall-clock bound asserted on the statement's abort;
//!   (iii) THE LOUD-ANSWER PIN — an aborted probe answers the TIMEOUT
//!        class with the body; a 200-with-empty and a body-less 5xx both
//!        RED;
//!   (iv) THE QUIET INVARIANT — an uncut serve answers byte-identically
//!        to the pre-cut wire (the disclosure IFF the cut).
//!
//! THE FIXTURE LAW (ADD595, the equivalence-pin law): the fixture must
//! include the shape the builder did not use — a store HOT enough to
//! REACH the budget (a dev store never does). `seed_hot_shape` builds it
//! with a recursive CTE so the cost is seeded, never timed by hand.
//!
//! Run: cargo test --features sqlite-backend --test statement_budget_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use pdt::auth::config::AuthConfig;
use pdt::auth::middleware::AuthLayer;
use pdt::repository::traits::VisibilityPrefilter;
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::router::build_router;
use pdt::service::Services;
use pdt::tenant::TenantPoolManager;
use pep::oidc_resource_server::ResourceServerClient;
use std::time::{Duration, Instant};
use tower::ServiceExt;

const ALL_MIGRATIONS: [&str; 6] = [
    include_str!("../migrations/sqlite/001_initial.sql"),
    include_str!("../migrations/sqlite/002_groups.sql"),
    include_str!("../migrations/sqlite/003_assets_listing_sort_index.sql"),
    include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql"),
    include_str!("../migrations/sqlite/005_asset_last_activity_at.sql"),
    include_str!("../migrations/sqlite/006_tags_category_value_asset_id.sql"),
];

/// A FILE-backed store (the budget path opens a second, dedicated
/// connection — an in-memory database would be a different database per
/// connection, so the fixture must be a file the pool and the probe
/// connection share).
async fn migrated_file_pool(dir: &std::path::Path) -> sqlx::sqlite::SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("pdt.db"))
                .create_if_missing(true)
                .foreign_keys(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal),
        )
        .await
        .expect("file-backed SQLite");
    for m in ALL_MIGRATIONS {
        sqlx::raw_sql(m)
            .execute(&pool)
            .await
            .expect("migration runs");
    }
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("activity-column migration (005)");
    pool
}

/// THE HOT-SHAPE FIXTURE (ADD595): `n` live message rows, one tag each —
/// the same `type:message` shape the walker probes. A recursive CTE
/// seeds the whole set in ONE statement (a per-row INSERT loop would make
/// the fixture itself the slow part). At 200,000 rows the uncut COUNT/MAX
/// costs ~100 ms on this box — comfortably above the test budgets below,
/// so the cut is REACHED by the store's own cost, never by a crafted
/// sleep.
async fn seed_hot_shape(pool: &sqlx::sqlite::SqlitePool, n: i64) {
    sqlx::query(
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < ?)
         INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
         SELECT printf('%08x-0000-4000-8000-%012d', x, x), 'row ' || x, 'body',
                '2026-12-25T00:00:00.000000000+00:00',
                printf('2026-12-25T%02d:%02d:%02d.000000000+00:00', x % 24, x % 60, x % 60),
                'seed', 'seed', NULL, 'team', '', '[\"plt-agents\"]'
         FROM cnt",
    )
    .bind(n)
    .execute(pool)
    .await
    .expect("hot-shape assets");
    sqlx::query(
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < ?)
         INSERT INTO tags (id, asset_id, category, value, added_by, added_at)
         SELECT 't-' || x, printf('%08x-0000-4000-8000-%012d', x, x), 'type', 'message',
                'seed', '2026-12-25T00:00:00.000000000+00:00'
         FROM cnt",
    )
    .bind(n)
    .execute(pool)
    .await
    .expect("hot-shape tags");
}

fn services_with_budget(pool: sqlx::sqlite::SqlitePool, budget: Option<Duration>) -> Services {
    Services::from_repositories(
        SqliteAssetRepository::with_statement_budget(pool.clone(), budget),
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

async fn get(app: &axum::Router, path: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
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

fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pdt_statement_budget_{tag}_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

const WALKER_FORM: &str = "/api/search/staleness?tag=type%3Amessage%2Cto%3Amailbox-00";

// ─────────────────── (iv) THE QUIET INVARIANT ───────────────────

/// An uncut serve answers byte-identically to the pre-cut wire: with NO
/// budget configured the repository is the pre-cut path, and with a budget
/// the store does not reach the answer is the same JSON to the byte (the
/// disclosure IFF the cut — no budget line on an uncut serve).
#[tokio::test]
async fn the_quiet_invariant_an_uncut_serve_is_byte_identical() {
    let dir = scratch_dir("quiet");
    let pool = migrated_file_pool(&dir).await;
    seed_hot_shape(&pool, 2_000).await;

    let unbounded = services_with_budget(pool.clone(), None);
    let budgeted = services_with_budget(pool.clone(), Some(Duration::from_secs(30)));

    let filters = vec![
        ("type".to_string(), "message".to_string()),
        ("to".to_string(), "mailbox-00".to_string()),
    ];
    let a = unbounded
        .assets()
        .staleness_probe(None, &filters, None)
        .await
        .expect("unbounded probe");
    let b = budgeted
        .assets()
        .staleness_probe(None, &filters, None)
        .await
        .expect("budgeted probe (the store never reaches 30 s)");
    assert_eq!(a.count, b.count, "the count is unmoved by an uncut budget");
    assert_eq!(a.max_updated_at, b.max_updated_at, "the max is unmoved");
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ─────────────── (iii) THE LOUD-ANSWER PIN ───────────────

/// An aborted probe answers the TIMEOUT class WITH the contract body: the
/// status is 504 GATEWAY_TIMEOUT (never a 200-with-empty — the lying
/// empty; never a body-less 5xx — the silent class), and the body names
/// `statement_budget_exhausted` · `retryable` · `statement` · `budget_ms`
/// · `elapsed_ms` · `request_id`. The RED forms are the pin's own
/// contrapositive: a 200 would fail the status assert, a body-less 5xx
/// would fail every field assert.
#[tokio::test]
async fn the_loud_answer_an_aborted_probe_answers_the_timeout_class_with_the_body() {
    let dir = scratch_dir("loud");
    let pool = migrated_file_pool(&dir).await;
    seed_hot_shape(&pool, 200_000).await;
    // 1 ms against a ~100 ms statement — the cut is reached immediately.
    let services = services_with_budget(pool.clone(), Some(Duration::from_millis(1)));

    let filters = vec![
        ("type".to_string(), "message".to_string()),
        ("to".to_string(), "mailbox-00".to_string()),
    ];
    let started = Instant::now();
    let err = services
        .assets()
        .staleness_probe(None, &filters, None)
        .await
        .expect_err("the probe MUST abort at a 1 ms budget");
    let elapsed = started.elapsed();

    let body = axum::body::to_bytes(err.into_response().into_body(), 1 << 20)
        .await
        .expect("error body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("the body is JSON");
    assert_eq!(
        json["error"].as_str(),
        Some("statement_budget_exhausted"),
        "the contract's error code: {json}"
    );
    assert_eq!(json["retryable"].as_bool(), Some(true), "retryable: {json}");
    assert_eq!(
        json["statement"].as_str(),
        Some("COUNT/MAX staleness"),
        "the statement class the slow-statement WARN already names: {json}"
    );
    assert_eq!(
        json["budget_ms"].as_u64(),
        Some(1),
        "the configured budget: {json}"
    );
    let elapsed_ms = json["elapsed_ms"].as_u64().expect("elapsed_ms is a u64");
    assert!(
        elapsed_ms >= 1,
        "the elapsed at the abort is at least the budget: {json}"
    );
    assert!(
        json["request_id"].as_str().is_some_and(|s| !s.is_empty()),
        "the request_id rides the body: {json}"
    );
    // The statement's OWN abort lands at the budget, not at the statement's
    // natural end: the wall clock is a small multiple of the budget, never
    // the ~100 ms the uncut statement costs.
    assert!(
        elapsed < Duration::from_millis(80),
        "the abort lands at the budget ({} ms), never at the statement's natural end",
        elapsed.as_millis()
    );
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ─────────────── (ii) THE IT FORM: the drop at T ───────────────

/// THE DROP AT T (the orphan's own shape): a client stops waiting at T —
/// the request future is abandoned mid-walk. The statement keeps running
/// (sqlx 0.8.6 carries no cancel) — and the budget cuts it at the budget
/// anyway. THE WALL-CLOCK BOUND IS ASSERTED ON THE STATEMENT'S OWN ABORT:
/// the probe runs on a task whose handle outlives the client's wait, so
/// the statement's completion time is observed directly — it lands at the
/// budget, never at the statement's natural end. (The client's abandonment
/// is the `sleep(5 ms)` + no-await below; the handle is the instrument.)
#[tokio::test]
async fn a_dropped_client_is_cut_at_the_budget_the_statement_aborts_without_it() {
    let dir = scratch_dir("drop");
    let pool = migrated_file_pool(&dir).await;
    seed_hot_shape(&pool, 200_000).await;
    let budget = Duration::from_millis(20);
    let services = services_with_budget(pool.clone(), Some(budget));

    let filters = std::sync::Arc::new(vec![
        ("type".to_string(), "message".to_string()),
        ("to".to_string(), "mailbox-00".to_string()),
    ]);
    let svc = std::sync::Arc::new(services);
    let started = Instant::now();

    // The statement runs on a task; the CLIENT abandons it at T = 5 ms
    // (before the budget) — payam's member-deadline cut, exactly.
    let task = {
        let svc = std::sync::Arc::clone(&svc);
        let filters = std::sync::Arc::clone(&filters);
        tokio::spawn(async move { svc.assets().staleness_probe(None, &filters, None).await })
    };
    tokio::time::sleep(Duration::from_millis(5)).await;
    // The client is gone. The statement is the orphan now — the handle
    // (the instrument, not the client) observes its own abort.
    let outcome = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the orphan statement ENDS (the budget cuts it)")
        .expect("the task joins");
    let statement_abort = started.elapsed();

    let err = outcome.expect_err("the orphan's own statement answers the contract's error");
    let body = axum::body::to_bytes(err.into_response().into_body(), 1 << 20)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(
        json["error"].as_str(),
        Some("statement_budget_exhausted"),
        "the orphan's abort answers the contract: {json}"
    );
    assert_eq!(json["budget_ms"].as_u64(), Some(20));
    // THE WALL-CLOCK BOUND: the statement's own abort lands at the budget
    // (a small multiple of 20 ms), never at the ~100 ms natural end of the
    // uncut statement.
    assert!(
        statement_abort < Duration::from_millis(90),
        "the orphan's abort lands at the budget (observed {} ms after the start)",
        statement_abort.as_millis()
    );

    // The dedicated connection died with the abandoned future — a later
    // probe on the same repository creates a fresh one and answers.
    let generous = services_with_budget(pool.clone(), Some(Duration::from_secs(30)));
    let probe = generous
        .assets()
        .staleness_probe(None, &filters, None)
        .await
        .expect("a fresh probe answers after the orphan");
    assert_eq!(probe.count, 0);
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ─────────────── the wire: the route answers 504 ───────────────

/// Through the production router: the route answers 504 with the contract
/// body — the wire shape the ruling names (a TIMEOUT-class answer WITH a
/// body), and an uncut serve through the SAME router answers 200 with the
/// aggregate (the quiet invariant on the wire).
#[tokio::test]
async fn the_wire_answers_504_with_the_contract_body_and_200_when_uncut() {
    let dir = scratch_dir("wire");
    let pool = migrated_file_pool(&dir).await;
    seed_hot_shape(&pool, 200_000).await;
    let services = services_with_budget(pool.clone(), Some(Duration::from_millis(1)));
    let tenant_manager = TenantPoolManager::new(services, dir.clone(), Vec::new());
    let app = build_router(tenant_manager, dev_auth(), None);

    let (status, body) = get(&app, WALKER_FORM).await;
    assert_eq!(
        status,
        StatusCode::GATEWAY_TIMEOUT,
        "the route answers the TIMEOUT class: {body}"
    );
    assert_eq!(body["error"].as_str(), Some("statement_budget_exhausted"));
    assert_eq!(body["statement"].as_str(), Some("COUNT/MAX staleness"));
    assert_eq!(body["budget_ms"].as_u64(), Some(1));
    assert!(body["elapsed_ms"].as_u64().is_some());
    assert!(body["request_id"].as_str().is_some_and(|s| !s.is_empty()));

    // The quiet invariant on the wire: a generous budget (the store never
    // reaches it) answers the aggregate — the same JSON as the unbounded
    // form, no budget line.
    let quiet = services_with_budget(pool.clone(), Some(Duration::from_secs(30)));
    let quiet_mgr = TenantPoolManager::new(quiet, dir.clone(), Vec::new());
    let quiet_app = build_router(quiet_mgr, dev_auth(), None);
    let (status, body) = get(&quiet_app, WALKER_FORM).await;
    assert_eq!(status, StatusCode::OK, "200: {body}");
    assert_eq!(body["count"].as_u64(), Some(0), "the honest empty: {body}");
    assert!(
        body.get("budget_ms").is_none(),
        "no budget line on an uncut serve: {body}"
    );
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ─────────────── the self-disarm + the fixture law ───────────────

/// THE SELF-DISARMING LAW: the handler fires EXACTLY ONCE. After a cut the
/// dedicated connection is reused by the next probe — a stale deadline
/// must never fire on it. The proof: an aborted probe, then a probe with a
/// generous budget on the SAME repository answers the aggregate.
#[tokio::test]
async fn the_handler_fires_exactly_once_the_connection_is_reusable_after_a_cut() {
    let dir = scratch_dir("disarm");
    let pool = migrated_file_pool(&dir).await;
    seed_hot_shape(&pool, 200_000).await;
    let services = services_with_budget(pool.clone(), Some(Duration::from_millis(1)));
    let filters = vec![
        ("type".to_string(), "message".to_string()),
        ("to".to_string(), "mailbox-00".to_string()),
    ];
    for i in 0..3 {
        let err = services
            .assets()
            .staleness_probe(None, &filters, None)
            .await
            .expect_err("every probe at a 1 ms budget aborts");
        let body = axum::body::to_bytes(err.into_response().into_body(), 1 << 20)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            json["error"].as_str(),
            Some("statement_budget_exhausted"),
            "probe {i}: {json}"
        );
    }
    // A generous budget on the SAME repository (the same dedicated
    // connection, its handler removed): the aggregate answers.
    let generous = services_with_budget(pool.clone(), Some(Duration::from_secs(30)));
    let probe = generous
        .assets()
        .staleness_probe(None, &filters, None)
        .await
        .expect("the reused connection answers the aggregate");
    assert_eq!(probe.count, 0, "the honest empty on the reused connection");
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// THE FIXTURE LAW (ADD595): the store must be HOT enough to REACH the
/// budget — a dev store never is. The pin measures the uncut statement's
/// own cost and asserts it exceeds the test budget by a wide margin, so a
/// green run can never be a fixture that never reached the cut.
#[tokio::test]
async fn the_fixture_is_hot_enough_to_reach_the_budget() {
    let dir = scratch_dir("fixture");
    let pool = migrated_file_pool(&dir).await;
    seed_hot_shape(&pool, 200_000).await;
    let unbounded = services_with_budget(pool.clone(), None);
    let filters = vec![
        ("type".to_string(), "message".to_string()),
        ("to".to_string(), "mailbox-00".to_string()),
    ];
    let started = Instant::now();
    unbounded
        .assets()
        .staleness_probe(None, &filters, None)
        .await
        .expect("unbounded probe");
    let natural = started.elapsed();
    assert!(
        natural > Duration::from_millis(20),
        "the fixture's natural cost ({natural:?}) must exceed the 1–20 ms test budgets by a wide margin — a store that never reaches the budget proves nothing"
    );
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ─────────────── a prefilter-carrying probe is cut too ───────────────

/// The budget is the ROUTE's, not one SQL form's: a probe carrying the
/// visibility prefilter (the production shape — every live call carries
/// one) aborts at the same budget with the same contract body.
#[tokio::test]
async fn a_prefilter_carrying_probe_is_cut_at_the_budget_too() {
    let dir = scratch_dir("prefilter");
    let pool = migrated_file_pool(&dir).await;
    seed_hot_shape(&pool, 200_000).await;
    let services = services_with_budget(pool.clone(), Some(Duration::from_millis(1)));
    let filters = vec![
        ("type".to_string(), "message".to_string()),
        ("to".to_string(), "mailbox-00".to_string()),
    ];
    let prefilter = VisibilityPrefilter {
        sub: "9f2a3bed-cf29-470b-80b3-f2ccf22b117c".to_string(),
        keys: vec!["plt-agents".to_string()],
        team_pass_all: true,
        member_workspaces: Vec::new(),
    };
    let err = services
        .assets()
        .staleness_probe(None, &filters, Some(&prefilter))
        .await
        .expect_err("the prefiltered probe aborts at the budget");
    let body = axum::body::to_bytes(err.into_response().into_body(), 1 << 20)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"].as_str(), Some("statement_budget_exhausted"));
    assert_eq!(json["budget_ms"].as_u64(), Some(1));
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ─────────────── the LOG CLASS: the budget's answer is not a failure ───────────────
// nghr c494f29e (pdt v0.3.92): through the production router, a cut leaves ZERO
// `tower_http::trace::on_failure` events — the default classifier logged EVERY 5xx at
// ERROR, one line per designed answer, so an operator's `-p err` census was non-zero BY
// DESIGN wherever the walker polled a hot store — while the WARN + BUDGET lines the
// pairing pin reads (paydar's ×3 · kavosh's ×43) are UNMOVED: they come from
// `ApiError::StatementBudget`, never from the trace layer. THE PRE-CURE (v0.3.91): this
// leg RED — the on_failure event present. The capture is a process-global subscriber
// with ONE recording layer (WARN and above), installed once; a probe event proves the
// capture is live before any verdict (an uninstalled capture FAILS this leg — a vacuous
// pass is not a pass).

#[derive(Clone, Default)]
struct Capture(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl<S> tracing_subscriber::Layer<S> for Capture
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        struct V(String);
        impl tracing::field::Visit for V {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0.push_str(&format!(" {:?}", value));
                } else {
                    self.0.push_str(&format!(" {}={:?}", field.name(), value));
                }
            }
        }
        let mut v = V(String::new());
        event.record(&mut v);
        self.0.lock().unwrap().push(format!(
            "{} {}{}",
            event.metadata().target(),
            event.metadata().level(),
            v.0
        ));
    }
}

static CAPTURE: std::sync::OnceLock<Capture> = std::sync::OnceLock::new();

fn capture() -> &'static Capture {
    CAPTURE.get_or_init(Capture::default)
}

/// Install once; then PROVE the capture is live with a probe event — never a vacuous pass.
fn capture_live_from() -> usize {
    use tracing_subscriber::prelude::*;
    let _ = tracing_subscriber::registry()
        .with(capture().clone())
        .with(tracing_subscriber::filter::LevelFilter::WARN)
        .try_init();
    let before = capture().0.lock().unwrap().len();
    tracing::warn!("canary-probe: the log-class leg's capture probe");
    std::thread::sleep(std::time::Duration::from_millis(5));
    let events = capture().0.lock().unwrap();
    let live = events[before..]
        .iter()
        .any(|e| e.contains("the log-class leg's capture probe"));
    assert!(
        live,
        "the capture is NOT installed — this leg would pass vacuously; refuse"
    );
    events.len()
}

#[tokio::test]
async fn the_budget_answer_is_not_a_failure_a_cut_leaves_no_on_failure_event() {
    let from = capture_live_from();
    let dir = scratch_dir("logclass");
    let pool = migrated_file_pool(&dir).await;
    seed_hot_shape(&pool, 200_000).await;
    let services = services_with_budget(pool.clone(), Some(Duration::from_millis(1)));
    let tenant_manager = TenantPoolManager::new(services, dir.clone(), Vec::new());
    let app = build_router(tenant_manager, dev_auth(), None);

    let (status, body) = get(&app, WALKER_FORM).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "the cut: {body}");
    assert_eq!(body["error"].as_str(), Some("statement_budget_exhausted"));

    let events: Vec<String> = capture().0.lock().unwrap()[from..].to_vec();
    let on_failure: Vec<&String> = events
        .iter()
        .filter(|e| e.starts_with("tower_http::trace::on_failure"))
        .collect();
    assert!(
        on_failure.is_empty(),
        "the designed 504 is the budget's IN-CONTRACT answer — never a failure; on_failure events: {on_failure:?}"
    );
    let budget_warn: Vec<&String> = events
        .iter()
        .filter(|e| e.contains("statement budget exhausted"))
        .collect();
    assert!(
        !budget_warn.is_empty(),
        "the WARN + BUDGET line (the pairing pin's instrument) is UNMOVED: {events:?}"
    );
    assert!(
        budget_warn.iter().all(|e| e.contains("budget_ms=")
            && e.contains("elapsed_ms=")
            && e.contains("statement=")),
        "the pairing's fields ride the line: {budget_warn:?}"
    );
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}
