//! ACCESS EXPLAINER IT GATES — D5 slice 1 (task 638274c2, the 👁 surface).
//!
//! THE LAW: the explainer computes "who can see this?" with the SAME
//! Cedar evaluator the read path enforces with — never a parallel
//! band-shape guess. Pinned here, against the REAL embedded policy set:
//! - BAND CLASSIFICATION: native group rows enumerate members; bare-sub
//!   entries are the viewer (eda88e15); platform-wide IdP forms with no
//!   native row (idm_all_accounts@… — the 52c212e0 specimen) and
//!   token-only names are NAMED unenumerable, never undercounted
//!   silently;
//! - EVALUATOR PARITY: `evaluate_view_noaudit` (the explainer's
//!   per-candidate call) decides EXACTLY what the audited twin
//!   (`check_permission_resolved`) decides for the same inputs — the
//!   explainer may not disagree with enforcement, in either direction;
//! - VIA PRECEDENCE: admin > creator > band:<entry> > member > mode;
//! - THE NO-AUDIT LAW: the per-candidate enumeration writes ZERO audit
//!   rows (a UI element must not own the audit journal).
//!
//! Run: cargo test --features sqlite-backend --test access_explainer_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::collections::HashMap;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use pdt::cedar::enforcement::{check_permission_resolved, evaluate_view_noaudit, ResolvedAuthz};
use pdt::handlers::assets::{classify_band_entry, viewer_via};
use pdt::models::{Asset, AuthContext, Tag};
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::service::Services;

use pep::cedar::{CedarAuthorizer, CedarConfig};
use pep::oidc::types::JwtClaims;

const CREATOR_SUB: &str = "11111111-2222-3333-4444-555555555555";
const MEMBER_SUB: &str = "22222222-2222-3333-4444-555555555555";
const ADMIN_SUB: &str = "33333333-2222-3333-4444-555555555555";
const STRANGER_SUB: &str = "44444444-2222-3333-4444-555555555555";
const BAND_SUB: &str = "55555555-2222-3333-4444-555555555555";

async fn setup_sqlite() -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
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
    let groups_sql = include_str!("../migrations/sqlite/002_groups.sql");
    sqlx::raw_sql(groups_sql)
        .execute(&pool)
        .await
        .expect("failed to run groups migrations");

    pool
}

async fn setup_services() -> Services {
    let pool = setup_sqlite().await;
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool.clone()),
    )
}

/// The REAL policy set + schema (embedded — the same bytes the binary
/// ships), so the gates pin the actual arms, not a test double.
fn test_authorizer() -> CedarAuthorizer {
    let config = CedarConfig {
        policy_path: std::path::PathBuf::from("/nonexistent/policies.cedar"),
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

fn claims_for(sub: &str, groups: &[&str]) -> JwtClaims {
    let mut extra = HashMap::new();
    extra.insert(
        "groups".to_string(),
        serde_json::Value::Array(
            groups
                .iter()
                .map(|g| serde_json::Value::String(g.to_string()))
                .collect(),
        ),
    );
    JwtClaims {
        sub: sub.to_string(),
        iss: "https://idp.tanbal.ir".to_string(),
        aud: None,
        exp: 9999999999,
        iat: None,
        email: Some(format!("{}@example.com", sub)),
        name: None,
        preferred_username: None,
        extra,
    }
}

fn team_asset(created_by: &str, band: AuthContext) -> Asset {
    Asset {
        id: uuid::Uuid::new_v4().to_string(),
        title: "the customer brief".to_string(),
        content: None,
        tags: vec![Tag {
            id: uuid::Uuid::new_v4().to_string(),
            category: "asset_type".to_string(),
            value: "company".to_string(),
            added_by: created_by.to_string(),
            added_at: chrono::Utc::now(),
        }],
        metadata: HashMap::new(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        created_by: created_by.to_string(),
        updated_by: created_by.to_string(),
        deleted_at: None,
        auth_context: Some(band),
    }
}

/// The 52c212e0 specimen shape: team + a native team group + an IdP
/// band-mirror + a bare-sub entry + the platform-wide all-accounts form +
/// a token-only ghost.
fn specimen_band() -> AuthContext {
    AuthContext {
        visibility: "team".to_string(),
        owner_groups: vec![
            "team-ops".to_string(),
            "plt-agents@idp.tanbal.ir".to_string(),
            BAND_SUB.to_string(),
            "idm_all_accounts@idp.tanbal.ir".to_string(),
            "ghost-group@idp.tanbal.ir".to_string(),
        ],
        confidentiality: String::new(),
    }
}

/// Seed the store: the native groups + members + the directory rows.
async fn seed(services: &Services) {
    let team = services
        .groups()
        .create_group("team-ops", "the native team", "test")
        .await
        .expect("team-ops created");
    services
        .groups()
        .add_member(&team.id, MEMBER_SUB, "test")
        .await
        .expect("member added to team-ops");

    let mirror = services
        .groups()
        .create_group("plt-agents@idp.tanbal.ir", "the band mirror", "test")
        .await
        .expect("mirror created");
    services
        .groups()
        .add_member(&mirror.id, MEMBER_SUB, "test")
        .await
        .expect("member added to the mirror");

    let admins = services
        .groups()
        .get_group_by_name(pdt::models::INSTANCE_ADMINS_GROUP)
        .await
        .expect("admins group readable")
        .expect("instance-admins exists (bootstrap)");
    services
        .groups()
        .add_member(&admins.id, ADMIN_SUB, "test")
        .await
        .expect("admin added");

    for (uuid, name, kind) in [
        (CREATOR_SUB, "tarazoo", "human"),
        (MEMBER_SUB, "tarrah", "human"),
        (ADMIN_SUB, "the admin", "human"),
        (STRANGER_SUB, "a stranger", "human"),
        (BAND_SUB, "band-entry-agent", "agent"),
    ] {
        pdt::service::DirectoryService::upsert(
            services,
            uuid,
            pdt::models::UpsertDirectoryRequest {
                name: Some(name.to_string()),
                kind: Some(kind.to_string()),
                email: None,
                role: None,
            },
            "test",
        )
        .await
        .expect("directory entry upserted");
    }
}

/// The leaf-level ResolvedAuthz for a candidate — the same resolution
/// shape `resolve_instance_authz` produces (native groups + admin
/// bypass); the explainer's per-candidate path wraps this with the
/// chained resolver in the live handler.
async fn resolve_leaf(services: &Services, claims: &JwtClaims) -> ResolvedAuthz {
    let native = services
        .groups()
        .memberships_for(&claims.sub)
        .await
        .unwrap_or_default();
    let admin = services
        .groups()
        .is_instance_admin(&claims.sub)
        .await
        .unwrap_or(false);
    let mut effective = native.clone();
    if let Some(serde_json::Value::Array(groups)) = claims.extra.get("groups") {
        for g in groups {
            if let serde_json::Value::String(s) = g {
                effective.push(s.clone());
            }
        }
    }
    effective.sort();
    effective.dedup();
    ResolvedAuthz {
        effective_groups: effective,
        admin_bypass: admin,
        workspace_member: !native.is_empty(),
        seat_workspaces: Vec::new(),
        token_groups: Vec::new(),
        native_groups: native,
    }
}

#[tokio::test]
async fn band_classification_names_the_unenumerable() {
    let services = setup_services().await;
    seed(&services).await;

    // Native group row → kind=group with the member count.
    let (g, u) = classify_band_entry(&services, "team-ops")
        .await
        .expect("classify");
    assert_eq!(g.kind, "group", "native row classifies group");
    assert_eq!(g.members, Some(1), "the native member count");
    assert!(u.is_none(), "native rows are enumerable");

    // IdP band-mirror WITH a native row → group (enumerable), not
    // platform_wide — the native row wins.
    let (g, u) = classify_band_entry(&services, "plt-agents@idp.tanbal.ir")
        .await
        .expect("classify");
    assert_eq!(
        g.kind, "group",
        "the native mirror row wins over the name form"
    );
    assert_eq!(g.members, Some(1));
    assert!(u.is_none());

    // Bare-sub entry → kind=sub (the eda88e15 arm; the sub IS the viewer).
    let (g, u) = classify_band_entry(&services, BAND_SUB)
        .await
        .expect("classify");
    assert_eq!(g.kind, "sub");
    assert!(u.is_none());

    // Platform-wide form with NO native row → named unenumerable (the
    // 52c212e0 answer: every authenticated account).
    let (g, u) = classify_band_entry(&services, "idm_all_accounts@idp.tanbal.ir")
        .await
        .expect("classify");
    assert_eq!(g.kind, "platform_wide");
    let u = u.expect("platform-wide no-row entries are unenumerable");
    assert!(
        u.reason.contains("every authenticated account"),
        "the all-accounts form names its blast radius, got: {}",
        u.reason
    );

    // Token-only ghost → named unenumerable.
    let (g, u) = classify_band_entry(&services, "ghost-group@idp.tanbal.ir")
        .await
        .expect("classify");
    assert_eq!(g.kind, "token_only");
    assert!(u.is_some(), "token-only entries are named, never silent");
}

#[tokio::test]
async fn evaluator_parity_noaudit_matches_the_audited_twin() {
    let services = setup_services().await;
    seed(&services).await;
    let authorizer = test_authorizer();
    let asset = team_asset(CREATOR_SUB, specimen_band());

    for (sub, groups) in [
        (CREATOR_SUB, vec![]),
        (MEMBER_SUB, vec![]),
        (ADMIN_SUB, vec![]),
        (STRANGER_SUB, vec![]),
        (BAND_SUB, vec![]),
        (STRANGER_SUB, vec!["team-ops"]),
        (STRANGER_SUB, vec!["plt-agents@idp.tanbal.ir"]),
        (STRANGER_SUB, vec!["idm_all_accounts@idp.tanbal.ir"]),
    ] {
        let claims = claims_for(sub, &groups);
        let resolved = resolve_leaf(&services, &claims).await;
        let noaudit = evaluate_view_noaudit(&authorizer, &resolved, &claims, &asset)
            .expect("noaudit evaluates");
        let audited = check_permission_resolved(
            &services,
            &authorizer,
            &claims,
            &resolved,
            None,
            "View",
            &asset,
        )
        .await
        .is_ok();
        assert_eq!(
            noaudit, audited,
            "the explainer's evaluator must decide EXACTLY what enforcement decides for sub {sub} groups {groups:?}"
        );
    }

    // The spot-truths behind the parity loop:
    // creator + native member + admin + band-sub + band-group admitted;
    // the bare stranger denied; the token-only all-accounts form does NOT
    // admit through the server-resolvable half (it rides tokens — named
    // unenumerable, never fabricated into the viewer list).
    let stranger_claims = claims_for(STRANGER_SUB, &[]);
    let stranger_resolved = resolve_leaf(&services, &stranger_claims).await;
    assert!(
        !evaluate_view_noaudit(&authorizer, &stranger_resolved, &stranger_claims, &asset).unwrap(),
        "a stranger with no resolvable grant is NOT a viewer"
    );
    let token_claims = claims_for(STRANGER_SUB, &["idm_all_accounts@idp.tanbal.ir"]);
    let token_resolved = resolve_leaf(&services, &token_claims).await;
    assert!(
        evaluate_view_noaudit(&authorizer, &token_resolved, &token_claims, &asset).unwrap(),
        "the token half DOES admit on the real wire — the explainer's floor is honest because the unenumerable entry names it"
    );
}

#[tokio::test]
async fn noaudit_enumeration_writes_zero_audit_rows() {
    let services = setup_services().await;
    seed(&services).await;
    let authorizer = test_authorizer();
    let asset = team_asset(CREATOR_SUB, specimen_band());

    let before = audit_count(&services).await;
    for sub in [CREATOR_SUB, MEMBER_SUB, ADMIN_SUB, STRANGER_SUB, BAND_SUB] {
        let claims = claims_for(sub, &[]);
        let resolved = resolve_leaf(&services, &claims).await;
        let _ = evaluate_view_noaudit(&authorizer, &resolved, &claims, &asset);
    }
    let after = audit_count(&services).await;
    assert_eq!(
        before, after,
        "the per-candidate enumeration writes ZERO audit rows — a UI element must not own the audit journal"
    );
}

async fn audit_count(services: &Services) -> usize {
    let (entries, _) =
        pdt::service::AuditService::list(services, None, None, None, None, 1000, None)
            .await
            .expect("audit list");
    entries.len()
}

#[test]
fn via_precedence_admin_beats_everything() {
    let asset = team_asset(CREATOR_SUB, specimen_band());
    assert_eq!(
        viewer_via(true, STRANGER_SUB, &asset, &[], false, "team"),
        "admin",
        "admin bypass is the strongest via"
    );
}

#[test]
fn via_precedence_creator_then_band_then_member() {
    let asset = team_asset(CREATOR_SUB, specimen_band());
    assert_eq!(
        viewer_via(false, CREATOR_SUB, &asset, &[], false, "team"),
        "creator",
        "the creator's via is creator even inside band reach"
    );
    assert_eq!(
        viewer_via(false, BAND_SUB, &asset, &[], false, "team"),
        format!("band:{}", BAND_SUB),
        "a bare-sub band entry names the entry"
    );
    assert_eq!(
        viewer_via(
            false,
            MEMBER_SUB,
            &asset,
            &["team-ops".to_string()],
            false,
            "team"
        ),
        "band:team-ops",
        "a native group member names the matched entry"
    );
    assert_eq!(
        viewer_via(false, STRANGER_SUB, &asset, &[], true, "team"),
        "member",
        "the membership arm's via is member"
    );
    assert_eq!(
        viewer_via(false, STRANGER_SUB, &asset, &[], false, "public"),
        "public",
        "the mode arm's via is the mode"
    );
    assert_eq!(
        viewer_via(false, STRANGER_SUB, &asset, &[], false, "team"),
        "policy",
        "an allowed candidate with no named arm reads policy — listed, never dropped"
    );
}

#[tokio::test]
async fn grandfathered_and_private_modes_classify_honestly() {
    let services = setup_services().await;
    seed(&services).await;
    let authorizer = test_authorizer();

    // Grandfathered (no auth_context): every candidate is a viewer via
    // grandfathered — the OPEN state is named, never dressed as a band.
    let open = team_asset(CREATOR_SUB, AuthContext::default());
    let open = Asset {
        auth_context: None,
        ..open
    };
    let stranger = claims_for(STRANGER_SUB, &[]);
    let resolved = resolve_leaf(&services, &stranger).await;
    assert!(
        evaluate_view_noaudit(&authorizer, &resolved, &stranger, &open).unwrap(),
        "grandfathered admits every candidate — the open state is named"
    );

    // Private: creator yes, member-of-anything no (the private arm has no
    // member arm — only creator + admin).
    let private = team_asset(
        CREATOR_SUB,
        AuthContext {
            visibility: "private".to_string(),
            owner_groups: vec![],
            confidentiality: String::new(),
        },
    );
    let member = claims_for(MEMBER_SUB, &[]);
    let member_resolved = resolve_leaf(&services, &member).await;
    assert!(
        !evaluate_view_noaudit(&authorizer, &member_resolved, &member, &private).unwrap(),
        "private has no member arm — membership admits nothing"
    );
    let creator = claims_for(CREATOR_SUB, &[]);
    let creator_resolved = resolve_leaf(&services, &creator).await;
    assert!(
        evaluate_view_noaudit(&authorizer, &creator_resolved, &creator, &private).unwrap(),
        "private admits the creator"
    );
}
