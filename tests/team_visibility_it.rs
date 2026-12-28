//! LEG 3 IT GATES — team-visibility read-time semantics + the additive
//! band override (workstream da08eead, owner-ratified 2026-12-07).
//!
//! Field classes being closed:
//! - THE MEMBER-SET BASE ARM: `visibility=team` means THE WORKSPACE MEMBER
//!   SET resolved AT READ TIME — a caller holding a membership row in the
//!   asset's instance chain (teams leaf+chain via group_members, or a
//!   has_access/has_instance seat in the ROOT store scoped to the chain)
//!   VIEWS team-scoped assets regardless of the band entries. The Eynak
//!   gap's second half: Tarrah (seat holder) sees Negah's projects even
//!   where the born band names a cohort she is not in.
//! - BANDS BECOME ADDITIVE OVERRIDES: owner_groups entries (share-with-team
//!   writes the team's canonical NAME — the banked band law) grant on top
//!   of the member set; they are no longer the membership carrier.
//! - THE NO-WIDENING CONTROLS: no membership → no base arm; a seat on an
//!   UNRELATED workspace never widens this chain; PRIVATE stays
//!   creator-only (the deletion-list guard); the conservative SQL
//!   prefilter keeps team rows for members (team_pass_all) and never
//!   drops a row Cedar allows.
//!
//! Run: cargo test --features sqlite-backend --test team_visibility_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::collections::HashMap;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use pdt::cedar::enforcement::{
    evaluate_permission_member, resolve_instance_authz_chained, visibility_prefilter, TenantState,
};
use pdt::models::{
    AddTagRequest, AdoptAssetRequest, AuthContext, CreateAssetRequest, CreateRelationRequest,
    RelationType,
};
use pdt::repository::traits::{AssetRepository, GroupRepository, RelationRepository};
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::service::{AssetService, GroupService, RelationService, Services};
use pdt::tenant::TenantPoolManager;

use pep::cedar::{CedarAuthorizer, CedarConfig};

const SUB: &str = "11111111-2222-3333-4444-555555555555";
const OTHER_SUB: &str = "99999999-8888-7777-6666-555555555555";

/// A unique scratch instances-dir under the OS temp root — removed at the
/// end of each test (no stray state, ever; the 0182ee44 teardown law).
struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pdt-teamvis-{}-{}",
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

/// Fresh in-memory SQLite with migrations (the conformance setup shape).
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
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("failed to run activity-column migration (005)");
    let groups_sql = include_str!("../migrations/sqlite/002_groups.sql");
    sqlx::raw_sql(groups_sql)
        .execute(&pool)
        .await
        .expect("failed to run groups migrations");

    pool
}

/// All five repositories over one in-memory store, wrapped in Services.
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
/// ships), so the gates pin the actual LEG 3 arms, not a test double.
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

fn make_claims(sub: &str) -> pep::oidc::types::JwtClaims {
    let mut extra = HashMap::new();
    extra.insert(
        "groups".to_string(),
        serde_json::Value::Array(vec![serde_json::Value::String("plt-agents".to_string())]),
    );
    pep::oidc::types::JwtClaims {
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

fn asset_req(title: &str, band: Option<AuthContext>) -> CreateAssetRequest {
    CreateAssetRequest {
        title: title.to_string(),
        content: Some(format!("body of {title}")),
        tags: vec![AddTagRequest {
            category: "asset_type".to_string(),
            value: "document".to_string(),
        }],
        metadata: HashMap::new(),
        auth_context: band,
    }
}

fn team_band(owner_groups: Vec<String>) -> Option<AuthContext> {
    Some(AuthContext {
        visibility: "team".to_string(),
        owner_groups,
        confidentiality: String::new(),
    })
}

/// The shared topology: workspace W + leaf L under it (instance assets +
/// the has_instance parent edge in the ROOT store), both provisioned.
/// Returns (pool, ws_id, leaf_id).
async fn setup_chain(tag: &str) -> (ScratchDir, TenantPoolManager, String, String) {
    let temp = ScratchDir::new(tag);
    let global = setup_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);

    let ws_id = uuid::Uuid::new_v4().to_string();
    let leaf_id = uuid::Uuid::new_v4().to_string();
    for id in [&ws_id, &leaf_id] {
        AssetService::adopt(
            &global,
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
                provenance:
                    "team_visibility_it fixture — the instance asset the parent edge FKs to"
                        .to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset in root store (adopt — the SPECIFIED id)");
    }
    RelationService::create(
        &global,
        CreateRelationRequest {
            from_asset_id: leaf_id.clone(),
            to_asset_id: ws_id.clone(),
            relation_type: RelationType::HasInstance,
            metadata: HashMap::new(),
        },
        "system",
    )
    .await
    .expect("parent edge");

    pool.provision_instance(&ws_id, None)
        .await
        .expect("ws store");
    pool.provision_instance(&leaf_id, Some(&ws_id))
        .await
        .expect("leaf store");
    (temp, pool, ws_id, leaf_id)
}

/// A user asset tagged `sub` in the ROOT store (the roles service's
/// principal lookup key) — the seat carrier.
async fn seed_user_asset(global: &Services, sub: &str) -> String {
    let asset = AssetService::create(
        global,
        asset_req(&format!("user {sub}"), None),
        "system",
        &[],
        None,
        None,
    )
    .await
    .expect("user asset in root store");
    AssetService::add_tag(
        global,
        &asset.id,
        AddTagRequest {
            category: "sub".to_string(),
            value: sub.to_string(),
        },
        "system",
    )
    .await
    .expect("sub tag");
    asset.id
}

/// Grant `sub` a member SEAT on `workspace_id` (has_access in the ROOT
/// store — where tocpi's member management writes them).
async fn grant_seat(global: &Services, user_asset_id: &str, workspace_id: &str) {
    RelationService::create(
        global,
        CreateRelationRequest {
            from_asset_id: user_asset_id.to_string(),
            to_asset_id: workspace_id.to_string(),
            relation_type: RelationType::HasAccess,
            metadata: HashMap::from([("role".to_string(), "member".into())]),
        },
        "system",
    )
    .await
    .expect("seat row");
}

// ───────────────────────── the base arm ─────────────────────────

/// THE ACCEPTANCE SHAPE (Eynak, second half): a workspace SEAT holder
/// (has_access in the ROOT store) resolves workspace_member=true in a LEAF
/// evaluation and VIEWS a team asset whose band names a cohort they are
/// not in — the member set is the carrier, the band is additive.
#[tokio::test]
async fn workspace_seat_holder_views_team_assets_in_the_leaf() {
    let (_temp, pool, ws_id, leaf_id) = setup_chain("seat").await;
    let global = pool.global();

    let user_asset = seed_user_asset(global, SUB).await;
    grant_seat(global, &user_asset, &ws_id).await;

    // Negah's project: born team, band names a cohort SUB is not in.
    let leaf = pool.get_services(Some(&leaf_id)).await.expect("leaf");
    let project = AssetService::create(
        &leaf,
        asset_req("negah project", team_band(vec!["negah-cohort".into()])),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("team asset in leaf");

    let tx = TenantState {
        services: leaf.clone(),
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved.workspace_member,
        "a seat on the workspace must resolve workspace_member=true in the leaf"
    );

    let authorizer = test_authorizer();
    let allowed = evaluate_permission_member(
        &authorizer,
        &make_claims(SUB),
        &resolved.effective_groups,
        resolved.workspace_member,
        &[],
        "View",
        &project,
    )
    .expect("cedar eval");
    assert!(
        allowed,
        "THE BASE ARM: workspace member views the team asset regardless of the band"
    );
}

/// A TEAM member (group_members in the workspace store) resolves the base
/// arm in a LEAF evaluation and sees a BANDLESS team asset
/// (visibility=team, owner_groups empty — the born-empty/band-cleared
/// state). The state is written at the REPOSITORY layer (storage truth,
/// however it came to be — the band-carrier-era CREATE refusal was
/// RETIRED, deletion list 2faa028a: the service layer now keeps a declared
/// team-bandless AS DECLARED; see
/// declared_team_bandless_create_is_kept_as_declared). The READ-TIME
/// semantics must make the stored state visible to the member set
/// regardless of how it came to be stored.
#[tokio::test]
async fn team_member_views_bandless_team_asset_in_the_leaf() {
    let (_temp, pool, ws_id, leaf_id) = setup_chain("team").await;

    let ws = pool.get_services(Some(&ws_id)).await.expect("ws");
    let group = GroupService::create(&ws, "tarrah-team", "the proving team", "system")
        .await
        .expect("workspace group");
    GroupService::add_member(&ws, &group.id, SUB, "system")
        .await
        .expect("member add");

    let leaf = pool.get_services(Some(&leaf_id)).await.expect("leaf");
    let project = leaf
        .assets()
        .create(asset_req("bandless project", team_band(vec![])), OTHER_SUB)
        .await
        .expect("bandless team asset in leaf (repository — storage truth)");

    let tx = TenantState {
        services: leaf.clone(),
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved.workspace_member,
        "a team row up the chain must resolve workspace_member=true"
    );

    let authorizer = test_authorizer();
    let allowed = evaluate_permission_member(
        &authorizer,
        &make_claims(SUB),
        &resolved.effective_groups,
        resolved.workspace_member,
        &[],
        "View",
        &project,
    )
    .expect("cedar eval");
    assert!(
        allowed,
        "the born-empty case: visibility=team + empty owner_groups is visible to the member set"
    );
}

/// THE RETIREMENT GATE (deletion list 2faa028a): the birth guard no longer
/// refuses team-without-cohort at CREATE. LEG 3 read-time semantics make a
/// bandless team asset honestly member-visible (the base arm), and bands
/// are additive overrides — so a DECLARED team stays team, bandless: no
/// fill from the caller's groups (an undeclared widening under additive
/// semantics), no downgrade to private (a silent defeat of stated intent).
/// The service layer preserves the declaration for BOTH caller shapes
/// (with and without a groups claim).
#[tokio::test]
async fn declared_team_bandless_create_is_kept_as_declared() {
    let (_temp, pool, _ws_id, leaf_id) = setup_chain("team-keep").await;

    let leaf = pool.get_services(Some(&leaf_id)).await.expect("leaf");
    for (tag, caller_groups) in [
        ("with-groups", vec!["plt-agents".to_string()]),
        ("group-less", vec![]),
    ] {
        let project = AssetService::create(
            &leaf,
            asset_req(&format!("declared team-bandless {tag}"), team_band(vec![])),
            OTHER_SUB,
            &caller_groups,
            None,
            None,
        )
        .await
        .expect("declared team-bandless create (service layer)");
        let ctx = project.auth_context.expect("stored context");
        assert_eq!(
            ctx.visibility, "team",
            "{tag}: a declared team is never downgraded to private (the \
             band-carrier-era refusal is retired)"
        );
        assert!(
            ctx.owner_groups.is_empty(),
            "{tag}: no fill from the caller's groups — bands are additive \
             overrides, the declaration is the whole intent"
        );
    }
}

// ───────────────────────── the no-widening controls ─────────────────────────

/// NO WIDENING: a sub with NO membership anywhere resolves
/// workspace_member=false and a team asset with a non-matching band stays
/// DENIED — the base arm grants only what memberships carry.
#[tokio::test]
async fn no_membership_stays_denied_on_team_assets() {
    let (_temp, pool, _ws_id, leaf_id) = setup_chain("none").await;

    let leaf = pool.get_services(Some(&leaf_id)).await.expect("leaf");
    let project = AssetService::create(
        &leaf,
        asset_req(
            "sealed project",
            team_band(vec!["someone-elses-cohort".into()]),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("team asset in leaf");

    let tx = TenantState {
        services: leaf.clone(),
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        !resolved.workspace_member,
        "no membership rows → no base arm (the no-widening control)"
    );

    let authorizer = test_authorizer();
    let allowed = evaluate_permission_member(
        &authorizer,
        &make_claims(SUB),
        &resolved.effective_groups,
        resolved.workspace_member,
        &[],
        "View",
        &project,
    )
    .expect("cedar eval");
    assert!(
        !allowed,
        "no membership + non-matching band → DENIED (the token's plt-agents group grants nothing here)"
    );
}

/// CHAIN SCOPING: a seat on an UNRELATED workspace never widens this
/// chain's team visibility — the seat leg matches against the WALKED
/// nodes only.
#[tokio::test]
async fn seat_on_unrelated_workspace_does_not_widen() {
    let (_temp, pool, _ws_id, leaf_id) = setup_chain("unrelated").await;
    let global = pool.global();

    // An unrelated workspace X (instance asset + store) with a seat for SUB.
    let x_id = uuid::Uuid::new_v4().to_string();
    AssetService::adopt(
        global,
        &x_id,
        AdoptAssetRequest {
            title: format!("instance {x_id}"),
            content: None,
            tags: vec![AddTagRequest {
                category: "asset_type".to_string(),
                value: "instance".to_string(),
            }],
            metadata: Default::default(),
            auth_context: None,
            provenance: "team_visibility_it fixture — the unrelated workspace".to_string(),
        },
        "system",
    )
    .await
    .expect("unrelated instance asset");
    pool.provision_instance(&x_id, None).await.expect("x store");
    let user_asset = seed_user_asset(global, SUB).await;
    grant_seat(global, &user_asset, &x_id).await;

    let leaf = pool.get_services(Some(&leaf_id)).await.expect("leaf");
    let project = AssetService::create(
        &leaf,
        asset_req(
            "sealed project",
            team_band(vec!["someone-elses-cohort".into()]),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("team asset in leaf");

    let tx = TenantState {
        services: leaf.clone(),
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        !resolved.workspace_member,
        "a seat on workspace X must NOT light the base arm for a leaf under W (chain-scoped)"
    );

    let authorizer = test_authorizer();
    let allowed = evaluate_permission_member(
        &authorizer,
        &make_claims(SUB),
        &resolved.effective_groups,
        resolved.workspace_member,
        &[],
        "View",
        &project,
    )
    .expect("cedar eval");
    assert!(!allowed, "unrelated seat → still denied");
}

/// THE DELETION-LIST GUARD: PRIVATE stays creator-only — a workspace
/// member does NOT gain private assets (the base arm is team-scoped by
/// construction; this gate pins it against policy drift).
#[tokio::test]
async fn private_stays_creator_only_for_workspace_members() {
    let (_temp, pool, ws_id, _leaf_id) = setup_chain("private").await;
    let global = pool.global();

    let user_asset = seed_user_asset(global, SUB).await;
    grant_seat(global, &user_asset, &ws_id).await;

    let ws = pool.get_services(Some(&ws_id)).await.expect("ws");
    let private_asset = AssetService::create(
        &ws,
        asset_req(
            "negah private note",
            Some(AuthContext {
                visibility: "private".to_string(),
                owner_groups: vec![],
                confidentiality: String::new(),
            }),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("private asset");

    let tx = TenantState {
        services: ws.clone(),
        authorizer: None,
        instance_id: Some(ws_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(resolved.workspace_member, "the seat lights the base arm");

    let authorizer = test_authorizer();
    let allowed = evaluate_permission_member(
        &authorizer,
        &make_claims(SUB),
        &resolved.effective_groups,
        resolved.workspace_member,
        &[],
        "View",
        &private_asset,
    )
    .expect("cedar eval");
    assert!(
        !allowed,
        "PRIVATE untouched: the workspace member does not view another's private asset"
    );
}

// ───────────────────────── the additive band override ─────────────────────────

/// THE ADDITIVE OVERRIDE (share-with-team mechanics): the band entry
/// carrying the team's canonical NAME grants a team member INDEPENDENT of
/// the base arm — pinned with workspace_member=false to isolate the band
/// arm (the member's effective groups carry the name via the read-time
/// resolution; the band matches membership, not string forms).
#[tokio::test]
async fn band_entry_grants_additively_via_membership_resolution() {
    let (_temp, pool, ws_id, leaf_id) = setup_chain("band").await;

    let ws = pool.get_services(Some(&ws_id)).await.expect("ws");
    let group = GroupService::create(&ws, "tarrah-team", "the proving team", "system")
        .await
        .expect("workspace group");
    GroupService::add_member(&ws, &group.id, SUB, "system")
        .await
        .expect("member add");

    let leaf = pool.get_services(Some(&leaf_id)).await.expect("leaf");
    // The share-with-team write: the band carries the team NAME.
    let project = AssetService::create(
        &leaf,
        asset_req("shared project", team_band(vec!["tarrah-team".into()])),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("shared asset in leaf");

    // The caller's effective groups resolve the team name at read time
    // (the LEG 2 walk); the band arm matches MEMBERSHIP.
    let tx = TenantState {
        services: leaf.clone(),
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved.effective_groups.iter().any(|g| g == "tarrah-team"),
        "the walk aggregates the workspace-store team into the caller's effective groups"
    );

    let authorizer = test_authorizer();
    // workspace_member=false ISOLATES the band arm from the base arm.
    let allowed = evaluate_permission_member(
        &authorizer,
        &make_claims(SUB),
        &resolved.effective_groups,
        false,
        &[],
        "View",
        &project,
    )
    .expect("cedar eval");
    assert!(
        allowed,
        "the band arm grants additively: team name in owner_groups + resolved membership → View"
    );
}

// ───────────────────────── the conservative SQL prefilter ─────────────────────────

/// THE PREFILTER MATCHES THE BASE ARM: with team_pass_all=true (a
/// workspace member) the SQL pass keeps team rows WITHOUT band overlap;
/// with false it keeps only the overlap rows. Cedar stays the authority —
/// the prefilter may keep extra rows, never drop a visible one.
#[tokio::test]
async fn prefilter_team_pass_all_keeps_team_rows_for_members_only() {
    let (_temp, pool, ws_id, leaf_id) = setup_chain("prefilter").await;

    let ws = pool.get_services(Some(&ws_id)).await.expect("ws");
    let group = GroupService::create(&ws, "tarrah-team", "the proving team", "system")
        .await
        .expect("workspace group");
    GroupService::add_member(&ws, &group.id, SUB, "system")
        .await
        .expect("member add");

    let leaf = pool.get_services(Some(&leaf_id)).await.expect("leaf");
    let _shared = AssetService::create(
        &leaf,
        asset_req("shared project", team_band(vec!["tarrah-team".into()])),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("shared asset");
    let _sealed = AssetService::create(
        &leaf,
        asset_req(
            "sealed project",
            team_band(vec!["someone-elses-cohort".into()]),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("sealed asset");

    // MEMBER: team_pass_all=true → BOTH team rows survive the SQL pass
    // (Cedar then denies the sealed one — the superset contract).
    let member_pf = visibility_prefilter(
        &make_claims(SUB),
        &pdt::cedar::enforcement::ResolvedAuthz {
            effective_groups: vec!["tarrah-team".into()],
            admin_bypass: false,
            workspace_member: true,
            seat_workspaces: Vec::new(),
            ..Default::default()
        },
    )
    .expect("member prefilter");
    assert!(member_pf.team_pass_all, "member → team_pass_all");
    let rows =
        pdt::service::AssetService::list_authz_rows_prefiltered(&leaf, None, Some(&member_pf))
            .await
            .expect("prefiltered rows");
    let ids: Vec<&str> = rows.iter().map(|a| a.title.as_str()).collect();
    assert!(
        ids.contains(&"shared project") && ids.contains(&"sealed project"),
        "team_pass_all keeps BOTH team rows in the SQL superset; got {ids:?}"
    );

    // NON-MEMBER: team_pass_all=false → only the band-overlap row
    // survives; the sealed row is dropped in SQL (Cedar would deny it
    // anyway — the conservative contract holds).
    let other_pf = visibility_prefilter(
        &make_claims(SUB),
        &pdt::cedar::enforcement::ResolvedAuthz {
            effective_groups: vec![],
            admin_bypass: false,
            workspace_member: false,
            seat_workspaces: Vec::new(),
            ..Default::default()
        },
    )
    .expect("non-member prefilter");
    assert!(!other_pf.team_pass_all, "non-member → no team pass");
    let rows =
        pdt::service::AssetService::list_authz_rows_prefiltered(&leaf, None, Some(&other_pf))
            .await
            .expect("prefiltered rows");
    let ids: Vec<&str> = rows.iter().map(|a| a.title.as_str()).collect();
    assert!(
        !ids.contains(&"sealed project"),
        "non-member: the no-overlap team row is dropped in SQL (Cedar denies it anyway); got {ids:?}"
    );
}
