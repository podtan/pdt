//! RULING ADD598 IT GATES — AUDIT THE WIDENING, NOT THE READING (pdt
//! v0.3.88; the CPO's ruling on the #678 View-trace write-per-read weigh).
//!
//! THE LETTER (replaces 147a17fc's per-DECISION audit on the bypass arm):
//! an instance-admins bypass is audited WHEN IT WIDENS — when the ordinary
//! arms would DENY; an ordinary-arm read serves UNAUDITED like every read
//! (the router journal is its record); a failed audit write still DENIES
//! the widening.
//!
//! THE WIRE PROOF on the REAL router (Cedar ON, the real chained resolver,
//! the real audit store) — the acceptance's own shape: the owner's roster
//! reads leave ZERO admin_bypass rows while a true widening still writes
//! one, and the list lanes write ONE entry naming the widened ids (or
//! none).
//!
//! THE CALLER: a ROLE-LESS instance-admin — claims injected into the
//! request extensions (the dev-mode principal carries role=admin, whose
//! role arm admits everything and can therefore never widen). Seeded ONLY
//! into the leaf's instance-admins — the live estate's shape (c0c606c6
//! (b)): the seed makes the admin a workspace_member, so TEAM rows are
//! ordinary reads for them; a PRIVATE row by another creator is the
//! widening. THE CONTROL: a plain outsider is 403 on both rows and writes
//! nothing (no bypass, no audit).
//!
//! Run: cargo test --features sqlite-backend --test audit_when_widens_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use pdt::auth::config::AuthConfig;
use pdt::auth::middleware::AuthLayer;
use pdt::repository::traits::GroupRepository;
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::router::build_router;
use pdt::service::Services;
use pdt::tenant::TenantPoolManager;
use pep::cedar::{CedarAuthorizer, CedarConfig};
use pep::oidc::types::JwtClaims;
use pep::oidc_resource_server::ResourceServerClient;
use serde_json::{json, Value};
use tower::ServiceExt;

const ADMIN_SUB: &str = "a0000000-0000-4000-8000-0000000000a1";
const CREATOR_SUB: &str = "c0000000-0000-4000-8000-0000000000c1";
const OUTSIDER_SUB: &str = "0e000000-0000-4000-8000-0000000000e1";

/// A role-LESS principal (role=user, no groups claim): nothing the role
/// arm or a band could admit — the ordinary arms decide everything.
fn claims(sub: &str) -> JwtClaims {
    let mut extra = std::collections::HashMap::new();
    extra.insert(
        "role".to_string(),
        serde_json::Value::String("user".to_string()),
    );
    JwtClaims {
        sub: sub.to_string(),
        iss: "https://idp.tanbal.ir".to_string(),
        aud: None,
        exp: 9999999999,
        iat: None,
        email: Some(format!("{sub}@example.com")),
        name: None,
        preferred_username: None,
        extra,
    }
}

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
        .expect("in-memory sqlite");
    sqlx::raw_sql(include_str!("../migrations/sqlite/001_initial.sql"))
        .execute(&pool)
        .await
        .expect("migrations");
    sqlx::raw_sql(include_str!(
        "../migrations/sqlite/004_asset_owner_groups_side_table.sql"
    ))
    .execute(&pool)
    .await
    .expect("004");
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("005");
    sqlx::raw_sql(include_str!("../migrations/sqlite/002_groups.sql"))
        .execute(&pool)
        .await
        .expect("002");
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool),
    )
}

/// The REAL policy set + schema (embedded — the bytes the binary ships).
fn test_authorizer() -> CedarAuthorizer {
    let config = CedarConfig {
        policy_path: PathBuf::from("/nonexistent/policies.cedar"),
        schema_path: None,
        entities_path: None,
        default_decision: Default::default(),
        validate_on_load: true,
        policy_store_url: None,
        policy_store_token: None,
        embedded_policy: Some(include_str!("../policies/rbac.cedar")),
        embedded_schema: Some(include_str!("../policies/schema.cedarschema")),
    };
    CedarAuthorizer::new(config).expect("embedded policy loads")
}

/// The router with NOTHING injected (auth disabled, dev_mode OFF — the
/// test supplies the caller's claims per request) + Cedar ON + a
/// provisioned leaf. Returns (app, tenant manager, leaf id).
async fn wire_router(dir: std::path::PathBuf) -> (axum::Router, TenantPoolManager, String) {
    let services = sqlite_services().await;
    let tenant_manager = TenantPoolManager::new(services, dir, Vec::new());
    let auth_layer = AuthLayer::new(
        AuthConfig {
            enabled: false,
            issuer_url: "http://127.0.0.1:1".to_string(),
            expected_audience: None,
            dev_mode: false,
            userinfo_url: None,
            trusted_issuers: None,
        },
        ResourceServerClient::new(),
    );
    let app = build_router(tenant_manager.clone(), auth_layer, Some(test_authorizer()));
    let leaf = uuid::Uuid::new_v4().to_string();
    tenant_manager
        .provision_instance(&leaf, None)
        .await
        .expect("leaf provisions");
    (app, tenant_manager, leaf)
}

async fn send(
    app: axum::Router,
    caller: &JwtClaims,
    leaf: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("X-Instance-Id", leaf)
        .extension(caller.clone());
    let body = match body {
        Some(json) => {
            builder = builder
                .header("Content-Type", "application/json")
                .header("Accept", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .oneshot(builder.body(body).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8 << 20)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

/// Create a row IN THE LEAF as `creator` with an explicit band + an
/// asset_type tag (the list lanes' filter key). Returns the asset id.
async fn create_row(
    app: axum::Router,
    creator: &JwtClaims,
    leaf: &str,
    title: &str,
    asset_type: &str,
    visibility: &str,
    owner_groups: Value,
) -> String {
    let (status, json) = send(
        app,
        creator,
        leaf,
        "POST",
        "/api/assets",
        Some(json!({
            "title": title,
            "content": "ADD598 wire fixture",
            "tags": [
                { "category": "asset_type", "value": asset_type },
                { "category": "add598", "value": "wire" },
            ],
            "auth_context": { "visibility": visibility, "owner_groups": owner_groups, "confidentiality": "" }
        })),
    )
    .await;
    assert!(
        status.is_success(),
        "create {title} must succeed: {status} {json}"
    );
    json["_id"]
        .as_str()
        .expect("the id from the _id key")
        .to_string()
}

/// The admin_bypass audit rows at the leaf, read by the ADMIN (the
/// audit feed's `changes` are redacted for non-admins — the admin sees
/// the detail).
async fn bypass_rows(app: axum::Router, admin: &JwtClaims, leaf: &str) -> Vec<Value> {
    let (status, json) = send(
        app,
        admin,
        leaf,
        "GET",
        "/api/audit?action=admin_bypass&limit=200",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "audit feed: {json}");
    json["data"].as_array().expect("data array").clone()
}

#[tokio::test]
async fn wire_audit_when_widens_not_the_reading() {
    let dir = std::env::temp_dir().join(format!("pdt_audit_when_widens_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let (app, tenant_manager, leaf) = wire_router(dir.clone()).await;

    // THE STRANGER-ADMIN: ONLY the leaf's instance-admins membership (the
    // live estate's seeded shape).
    let leaf_services = tenant_manager
        .get_services(Some(&leaf))
        .await
        .expect("leaf services");
    let admins = leaf_services
        .groups()
        .get_group_by_name(pdt::models::INSTANCE_ADMINS_GROUP)
        .await
        .expect("resolve")
        .expect("instance-admins seeded by 002");
    leaf_services
        .groups()
        .add_member(&admins.id, ADMIN_SUB, "fixture")
        .await
        .expect("seed the stranger-admin");

    // THE ROWS (another creator): a TEAM row banded on a cohort nobody
    // here holds (the base arm is the ONLY ordinary admit) + a PRIVATE row
    // (creator-only — the ordinary arms deny everyone else).
    let creator = claims(CREATOR_SUB);
    let team_id = create_row(
        app.clone(),
        &creator,
        &leaf,
        "team row",
        "team-only",
        "team",
        json!(["a-cohort-nobody-holds"]),
    )
    .await;
    let private_id = create_row(
        app.clone(),
        &creator,
        &leaf,
        "private row",
        "private-only",
        "private",
        json!([]),
    )
    .await;

    let admin = claims(ADMIN_SUB);
    let outsider = claims(OUTSIDER_SUB);

    // THE BASELINE: the two creates were the CREATOR's ordinary writes —
    // no bypass row exists.
    assert!(
        bypass_rows(app.clone(), &admin, &leaf).await.is_empty(),
        "the fixture writes no admin_bypass row"
    );

    // (1) THE ORDINARY READ: the admin GETs the TEAM row — the LEG 3 base
    // arm admits (the seeded membership IS the workspace membership) →
    // 200 and ZERO audit rows.
    let (status, json) = send(
        app.clone(),
        &admin,
        &leaf,
        "GET",
        &format!("/api/assets/{team_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the team row serves: {json}");
    assert_eq!(json["_id"], json!(team_id));
    assert!(
        bypass_rows(app.clone(), &admin, &leaf).await.is_empty(),
        "an ordinary read leaves ZERO admin_bypass rows"
    );

    // (2) THE WIDENING: the admin GETs the PRIVATE row — the ordinary arms
    // deny → the bypass serves AND writes exactly one row naming the asset.
    let (status, json) = send(
        app.clone(),
        &admin,
        &leaf,
        "GET",
        &format!("/api/assets/{private_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the widening serves: {json}");
    assert_eq!(json["_id"], json!(private_id));
    let rows = bypass_rows(app.clone(), &admin, &leaf).await;
    assert_eq!(rows.len(), 1, "ONE admin_bypass row per widening: {rows:?}");
    assert_eq!(rows[0]["action"], "admin_bypass");
    assert_eq!(rows[0]["user_id"], ADMIN_SUB);
    assert_eq!(rows[0]["entity_id"], leaf);
    assert_eq!(rows[0]["changes"]["action"], "View");
    assert_eq!(rows[0]["changes"]["detail"]["asset_id"], private_id);
    assert_eq!(rows[0]["changes"]["detail"]["widening"], true);

    // (3) THE ORDINARY READ AGAIN — still exactly one row (the roster
    // reads never add audit rows).
    let (status, _) = send(
        app.clone(),
        &admin,
        &leaf,
        "GET",
        &format!("/api/assets/{team_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        bypass_rows(app.clone(), &admin, &leaf).await.len(),
        1,
        "ordinary reads stay unaudited"
    );

    // (4) THE LIST LANE (the per-request one-write letter): the whole page
    // — both rows served, ONE new entry naming ONLY the private id.
    let (status, json) = send(
        app.clone(),
        &admin,
        &leaf,
        "GET",
        "/api/assets?limit=200",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the list serves: {json}");
    let served: Vec<&str> = json["data"]
        .as_array()
        .expect("data")
        .iter()
        .filter_map(|a| a["_id"].as_str())
        .collect();
    assert_eq!(
        served.len(),
        2,
        "the bypass serves the whole page: {served:?}"
    );
    let rows = bypass_rows(app.clone(), &admin, &leaf).await;
    assert_eq!(rows.len(), 2, "the list wrote ONE entry");
    assert_eq!(rows[0]["changes"]["detail"]["assets_visible"], 2);
    assert_eq!(rows[0]["changes"]["detail"]["assets_widened"], 1);
    assert_eq!(
        rows[0]["changes"]["detail"]["widened_asset_ids"],
        json!([private_id])
    );

    // (5) THE QUIET LIST: a page matching ONLY the team row → 200 with the
    // row, ZERO new entries (nothing widened).
    let (status, json) = send(
        app.clone(),
        &admin,
        &leaf,
        "GET",
        "/api/assets?asset_type=team-only&limit=200",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the quiet list serves: {json}");
    assert_eq!(json["data"].as_array().expect("data").len(), 1);
    assert_eq!(
        bypass_rows(app.clone(), &admin, &leaf).await.len(),
        2,
        "an all-ordinary page writes NOTHING"
    );

    // (6) THE SEARCH REQUEST (total=true rides the count form for the
    // total, the walk for the page — ONE entry per request over the page
    // served): a match set of both rows (the shared tag) → the total 2, ONE
    // new entry naming ONLY the private id; a match set of the team row
    // only → the total 1, ZERO new entries.
    let (status, json) = send(
        app.clone(),
        &admin,
        &leaf,
        "GET",
        "/api/search?tag=add598:wire&limit=5",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the search serves: {json}");
    assert_eq!(json.get("total").and_then(Value::as_u64), Some(2), "{json}");
    assert_eq!(json["data"].as_array().map(Vec::len), Some(2), "{json}");
    let rows = bypass_rows(app.clone(), &admin, &leaf).await;
    assert_eq!(rows.len(), 3, "the search request wrote ONE entry");
    assert_eq!(rows[0]["changes"]["detail"]["assets_visible"], 2);
    assert_eq!(rows[0]["changes"]["detail"]["assets_widened"], 1);
    assert_eq!(
        rows[0]["changes"]["detail"]["widened_asset_ids"],
        json!([private_id])
    );
    let (status, json) = send(
        app.clone(),
        &admin,
        &leaf,
        "GET",
        "/api/search?tag=asset_type:team-only&limit=5",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the quiet search serves: {json}");
    assert_eq!(json.get("total").and_then(Value::as_u64), Some(1), "{json}");
    assert_eq!(
        bypass_rows(app.clone(), &admin, &leaf).await.len(),
        3,
        "an all-ordinary aggregate writes NOTHING"
    );

    // (7) THE CONTROL: the plain outsider — 403 on BOTH rows (the team row
    // by the band arm's refusal + the inert base arm; the private row by
    // the creator-only arm), and NO audit row (no bypass → nothing to
    // record). The admin's 200s above were the ordinary arm (team) and the
    // audited widening (private), never a blanket.
    for id in [&team_id, &private_id] {
        let (status, _) = send(
            app.clone(),
            &outsider,
            &leaf,
            "GET",
            &format!("/api/assets/{id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "the outsider is 403 on {id}");
    }
    assert_eq!(
        bypass_rows(app.clone(), &admin, &leaf).await.len(),
        3,
        "a non-admin's denials are ordinary denials — nothing recorded"
    );

    // TEARDOWN (the 0182ee44 law — no stray state).
    drop(app);
    drop(tenant_manager);
    std::fs::remove_dir_all(&dir).ok();
}
