//! THE BAND SIDE OF THE CHAIN (pdt v0.3.82 — Ruling AG; the #670/#671
//! design call): a record whose band names a group that exists ONLY at an
//! ancestor store.
//!
//! THE FIRST-HAND QUESTION this file settles before any cut (L46 in
//! reverse — a concurrence must survive the test too): WHICH surfaces of
//! the band side are store-bound TODAY?
//!   (1) THE CEDAR EVALUATION — `resolve_instance_authz_chained` aggregates
//!       the caller's memberships in every ANCESTOR store (LEG 2,
//!       v0.3.73/v0.3.74), so a View of a team asset banded with an
//!       ancestor-only group is ALREADY permitted to that group's members
//!       at the leaf;
//!   (2) `GET /api/groups/resolve` (`resolve_member_groups`) reads ONE
//!       store — the same member reads `[]` for the ancestor group;
//!   (3) THE ACCESS EXPLAINER's candidate UNIVERSE is store-bound — the
//!       band's group members are enumerated at the request store only,
//!       so the same record reports a viewer_count that misses them (the
//!       PM's probe: viewer_count 1 at her leaf).
//! If (1) holds, v0.3.82 moves NO verdict: it makes the two READ surfaces
//! tell the truth the evaluator already acts on — and the "newly-live"
//! census is a census of the EXISTING live state, not of a new expansion.
//!
//! THE FINDING (session #671, first-hand): the SIBLING leg is RED today —
//! the 80bf2bf1 direction law's both-ways edge read descends from a shared
//! parent into every child, so a sibling store's memberships resolve at the
//! leaf (the band arm AND the team base arm). Recorded as the `#[ignore]`d
//! negative pin; the cure is pdt v0.3.82's (the CPO's ruling on its
//! narrowing blast radius gates the cut).
//!
//! Run: cargo test --features sqlite-backend --test chain_band_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::collections::HashMap;
use std::path::PathBuf;

use pdt::cedar::enforcement::{
    check_permission_resolved, resolve_instance_authz_chained, TenantState,
};
use pdt::models::{
    AdoptAssetRequest, AuthContext, CreateAssetRequest, CreateRelationRequest, RelationType,
};
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::service::{AssetService, GroupService, RelationService, Services};
use pdt::tenant::TenantPoolManager;
use pep::cedar::{CedarAuthorizer, CedarConfig};
use pep::oidc::types::JwtClaims;

const SUB: &str = "cohort-member-sub";
const OTHER: &str = "other-creator-sub";
const ANCESTOR_GROUP: &str = "ancestor-cohort";
const SIBLING_GROUP: &str = "sibling-cohort";
const GLOBAL_GROUP: &str = "global-cohort";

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

fn make_claims(sub: &str) -> JwtClaims {
    let mut extra = HashMap::new();
    extra.insert("groups".to_string(), serde_json::Value::Array(vec![]));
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

async fn migrated_pool() -> sqlx::sqlite::SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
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
    ] {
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

fn services(pool: sqlx::sqlite::SqlitePool) -> Services {
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool),
    )
}

#[allow(dead_code)]
struct Topology {
    dir: PathBuf,
    pool: TenantPoolManager,
    _global: Services,
    parent_id: String,
    leaf_id: String,
    sibling_id: String,
    /// the banded team record at the LEAF, created by OTHER, its band
    /// naming the three groups (ancestor · sibling · global).
    record_id: String,
}

/// ROOT (global) store: the instance assets + the has_instance edges
/// (leaf → parent; sibling → parent) + the global group. PARENT store:
/// `ancestor-cohort` with SUB. SIBLING store: `sibling-cohort` with SUB.
/// LEAF store: the record by OTHER, banded [ancestor, sibling, global].
async fn topology() -> Topology {
    let dir = std::env::temp_dir().join(format!("pdt_chain_band_it_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let global = services(migrated_pool().await);
    let pool = TenantPoolManager::new(global.clone(), dir.clone(), vec![]);
    let parent_id = uuid::Uuid::new_v4().to_string();
    let leaf_id = uuid::Uuid::new_v4().to_string();
    let sibling_id = uuid::Uuid::new_v4().to_string();
    for id in [&parent_id, &leaf_id, &sibling_id] {
        AssetService::adopt(
            &global,
            id,
            AdoptAssetRequest {
                title: format!("instance {id}"),
                content: None,
                tags: vec![pdt::models::AddTagRequest {
                    category: "asset_type".to_string(),
                    value: "instance".to_string(),
                }],
                metadata: Default::default(),
                auth_context: None,
                provenance: "chain_band_it fixture".to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset in root store");
    }
    for child in [&leaf_id, &sibling_id] {
        RelationService::create(
            &global,
            CreateRelationRequest {
                from_asset_id: child.clone(),
                to_asset_id: parent_id.clone(),
                relation_type: RelationType::HasInstance,
                metadata: HashMap::new(),
            },
            "system",
        )
        .await
        .expect("parent edge");
    }
    pool.provision_instance(&parent_id, None)
        .await
        .expect("parent store");
    pool.provision_instance(&leaf_id, Some(&parent_id))
        .await
        .expect("leaf store");
    pool.provision_instance(&sibling_id, Some(&parent_id))
        .await
        .expect("sibling store");

    // The three groups, each with SUB as a member, in three different stores.
    for (store, name) in [
        (None, GLOBAL_GROUP),
        (Some(&parent_id), ANCESTOR_GROUP),
        (Some(&sibling_id), SIBLING_GROUP),
    ] {
        let svcs = pool
            .get_services(store.map(String::as_str))
            .await
            .expect("store services");
        let group = GroupService::create(&svcs, name, &format!("{name} fixture"), "system")
            .await
            .expect("group created");
        GroupService::add_member(&svcs, &group.id, SUB, "system")
            .await
            .expect("member added");
    }

    // The record at the LEAF by OTHER: team, banded with all three names.
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let record = AssetService::create(
        &leaf,
        CreateAssetRequest {
            title: "the acceptance record".to_string(),
            content: Some("body".to_string()),
            tags: vec![pdt::models::AddTagRequest {
                category: "type".to_string(),
                value: "issue".to_string(),
            }],
            metadata: HashMap::new(),
            auth_context: Some(AuthContext {
                visibility: "team".to_string(),
                owner_groups: vec![
                    ANCESTOR_GROUP.to_string(),
                    SIBLING_GROUP.to_string(),
                    GLOBAL_GROUP.to_string(),
                ],
                confidentiality: String::new(),
            }),
        },
        OTHER,
        &[],
        None,
        None,
    )
    .await
    .expect("the banded record at the leaf");

    Topology {
        dir,
        pool: pool.clone(),
        _global: global,
        parent_id,
        leaf_id,
        sibling_id,
        record_id: record.id,
    }
}

async fn leaf_tx(t: &Topology) -> TenantState {
    let leaf = t
        .pool
        .get_services(Some(&t.leaf_id))
        .await
        .expect("leaf services");
    TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(t.leaf_id.clone()),
        pool: t.pool.clone(),
    }
}

/// (1) THE EVALUATION IS ALREADY CHAINED: at the leaf, SUB (a member of
/// `ancestor-cohort` ONLY in the PARENT store) is permitted View of the
/// leaf's team record banded with that name — the LEG 2 walk feeds the
/// team permit. THE SIBLING LEG IS RED TODAY — see the `#[ignore]`d
/// negative pin below (the 80bf2bf1 bidirectional walk descends into
/// siblings through the shared parent). (The first-hand datums the
/// v0.3.82 design is cut against.)
#[tokio::test]
async fn the_evaluation_of_an_ancestor_banded_record_is_already_chained() {
    let t = topology().await;
    let tx = leaf_tx(&t).await;
    let authorizer = test_authorizer();
    let claims = make_claims(SUB);
    let resolved = resolve_instance_authz_chained(&tx, &claims).await;
    eprintln!(
        "LEAF resolved for {SUB}: effective_groups={:?} native={:?} member={}",
        resolved.effective_groups, resolved.native_groups, resolved.workspace_member
    );
    let record = tx
        .services()
        .assets()
        .get_by_id(&t.record_id)
        .await
        .expect("record");
    let verdict = check_permission_resolved(
        tx.services(),
        &authorizer,
        &claims,
        &resolved,
        Some(&t.leaf_id),
        "View",
        &record,
    )
    .await;
    eprintln!(
        "VIEW verdict for {SUB} on the ancestor+sibling+global-banded record: {:?}",
        verdict.as_ref().map(|_| "ALLOW").map_err(|e| e.to_string())
    );
    assert!(
        verdict.is_ok(),
        "the ancestor-store group's member is ALREADY permitted View at the leaf (LEG 2 feeds the team permit): {:?}",
        verdict.err()
    );

    let _ = std::fs::remove_dir_all(&t.dir);
}

/// ★ THE NEGATIVE PIN (Ruling AG: "a SIBLING store's group does NOT
/// resolve at the leaf") — RED TODAY, recorded as the pre-cure shape and
/// `#[ignore]`d until the walk is cured (un-ignore = the cure's pin).
/// THE FINDING (first-hand, session #671): the 80bf2bf1 DIRECTION LAW reads
/// has_instance edges BOTH ways; at a shared PARENT both children are
/// neighbours, so the walk DESCENDS INTO THE SIBLING — the sibling
/// store's memberships aggregate into the leaf's `effective_groups`
/// (`["ancestor-cohort", "sibling-cohort"]` in the probe) and set
/// `workspace_member=true` there. A member of a sibling-only group is
/// therefore admitted at the leaf by BOTH the band arm and the team base
/// arm. The live tree: 4b31ec2d has 25 children (the org leaf
/// c8bec0ec + every mailbox store) — siblings of one another.
#[tokio::test]
#[ignore = "RED today — the 80bf2bf1 bidirectional walk descends into siblings through the shared parent; the v0.3.82 cure's negative pin (Ruling AG); un-ignore when the walk is cured"]
async fn a_sibling_store_group_does_not_resolve_at_the_leaf() {
    let t = topology().await;
    let tx = leaf_tx(&t).await;
    let authorizer = test_authorizer();
    let claims = make_claims(SUB);
    let resolved = resolve_instance_authz_chained(&tx, &claims).await;
    assert!(
        !resolved.effective_groups.iter().any(|g| g == SIBLING_GROUP),
        "the sibling's group must not resolve at the leaf; got {:?}",
        resolved.effective_groups
    );
    // A record banded ONLY with the SIBLING store's group: the sibling is
    // not an ancestor — the walk never reaches it — DENY.
    let sibling_only = AssetService::create(
        &tx.services(),
        CreateAssetRequest {
            title: "sibling-banded".to_string(),
            content: None,
            tags: vec![],
            metadata: HashMap::new(),
            auth_context: Some(AuthContext {
                visibility: "team".to_string(),
                owner_groups: vec![SIBLING_GROUP.to_string()],
                confidentiality: String::new(),
            }),
        },
        OTHER,
        &[],
        None,
        None,
    )
    .await
    .expect("sibling-banded record");
    let verdict2 = check_permission_resolved(
        tx.services(),
        &authorizer,
        &claims,
        &resolved,
        Some(&t.leaf_id),
        "View",
        &sibling_only,
    )
    .await;
    eprintln!(
        "VIEW verdict on the sibling-only-banded record: {:?}",
        verdict2
            .as_ref()
            .map(|_| "ALLOW")
            .map_err(|e| e.to_string())
    );
    assert!(
        verdict2.is_err(),
        "a SIBLING store's group is not an ancestor — the walk must not reach it"
    );
    let _ = std::fs::remove_dir_all(&t.dir);
}

/// (2)+(3) THE TWO READ SURFACES ARE STORE-BOUND TODAY — the gap
/// v0.3.82 closes, as the pre-cure shape (CONTROL-F for the cut).
#[tokio::test]
async fn the_resolve_surface_and_the_explainer_universe_are_store_bound_today() {
    let t = topology().await;
    let tx = leaf_tx(&t).await;
    let names = GroupService::memberships_for(tx.services(), SUB)
        .await
        .expect("memberships at the leaf store");
    eprintln!("RESOLVE at the leaf for {SUB}: {names:?}");
    // The store-bound truth today: the leaf store holds NO group; the
    // ancestor's name is absent from the one-store read.
    assert!(
        !names.iter().any(|g| g == ANCESTOR_GROUP),
        "pre-cure: the resolve surface reads ONE store — the ancestor group is absent (the gap)"
    );

    // The explainer's candidate universe: the band's groups resolved at
    // the request store only.
    let mut band_groups_found = 0;
    for name in [ANCESTOR_GROUP, SIBLING_GROUP, GLOBAL_GROUP] {
        if tx
            .services()
            .groups()
            .get_group_by_name(name)
            .await
            .expect("lookup")
            .is_some()
        {
            band_groups_found += 1;
        }
    }
    eprintln!("BAND groups resolvable at the leaf store: {band_groups_found} of 3");
    assert_eq!(
        band_groups_found, 0,
        "pre-cure: NONE of the band's three groups exist at the leaf store — the explainer's universe cannot see their members"
    );
    let _ = std::fs::remove_dir_all(&t.dir);
}
