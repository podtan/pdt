//! THE BAND SIDE OF THE CHAIN — THE CURE'S PINS (pdt v0.3.83 — Ruling AK,
//! ADD592; the #670/#671 design call ruled 2026-12-26): a record whose band
//! names a group that exists ONLY at an ancestor store.
//!
//! THE FIRST-HAND QUESTION this file settled BEFORE the cut (L46 in
//! reverse — a concurrence must survive the test too): WHICH surfaces of
//! the band side were store-bound?
//!   (1) THE CEDAR EVALUATION — `resolve_instance_authz_chained` aggregates
//!       the caller's memberships in every ANCESTOR store (LEG 2,
//!       v0.3.73/v0.3.74), so a View of a team asset banded with an
//!       ancestor-only group was ALREADY permitted to that group's members
//!       at the leaf;
//!   (2) `GET /api/groups/member/{id}` (`resolve_member_groups`) read ONE
//!       store — the same member read `[]` for the ancestor group;
//!   (3) THE ACCESS EXPLAINER's candidate UNIVERSE + band classification
//!       were store-bound — the band's group members were enumerated at the
//!       request store only, so the same record reported a viewer_count
//!       that missed them (the PM's probe: viewer_count 1 at her leaf).
//! (1) held, so the cure moves NO verdict on the ancestor side: it makes
//! the two READ surfaces tell the truth the evaluator already acts on —
//! the "newly-live" census is a census of the EXISTING live state.
//!
//! ★ THE FINDING (session #671, first-hand; reproduced from the tag by
//! kavosh s546): the SIBLING leg was RED — the 80bf2bf1 direction law's
//! both-ways edge read descends from a shared parent into every child, so
//! a sibling store's memberships resolved at the leaf (the band arm AND
//! the team base arm). RULING AK (the CPO, ADD592): the narrowing is
//! INTENDED — a defect live since 2026-12-15, not a preference; THE
//! STRUCTURAL TREE IS THE DIRECTION ORACLE (both edge conventions exist in
//! the data — tocpi PARENT→CHILD · the IT fixtures' CHILD→PARENT — and a
//! convention cannot discriminate what the provisioning record states);
//! the tree-unknown fallback is DIRECTION-SAFE (no traversal — NAMED for
//! the census, never guessed both ways); the NEWLY-UNLIVE census is the
//! dispatch gate. THE CURE (pdt v0.3.83): `tree_ancestor_chain` + the walk
//! on it + the two read surfaces chained. Nghr row aee60f63.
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
/// A member of the ANCESTOR group ONLY — the universe's positive
/// discriminator (a candidate the store-bound lookup could never see).
const ANCESTOR_ONLY: &str = "ancestor-only-sub";
/// A member of the SIBLING group ONLY — the universe's negative
/// discriminator (the sibling is never an ancestor; its members must not
/// be candidates).
const SIBLING_ONLY: &str = "sibling-only-sub";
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

    // The three groups, each with SUB as a member, in three different
    // stores; the ancestor and the sibling each carry an ONLY-member (the
    // universe's two discriminators).
    for (store, name, only_member) in [
        (None, GLOBAL_GROUP, None),
        (Some(&parent_id), ANCESTOR_GROUP, Some(ANCESTOR_ONLY)),
        (Some(&sibling_id), SIBLING_GROUP, Some(SIBLING_ONLY)),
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
        if let Some(only) = only_member {
            GroupService::add_member(&svcs, &group.id, only, "system")
                .await
                .expect("only-member added");
        }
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

/// (1) THE EVALUATION IS ALREADY CHAINED — THE CURE'S POSITIVE PIN: at the
/// leaf, SUB (a member of `ancestor-cohort` ONLY in the PARENT store) is
/// permitted View of the leaf's team record banded with that name — the
/// TREE walk feeds the team permit from the ANCESTOR store (pre-cure the
/// both-way edge walk fed it too — and overreached into the sibling; the
/// narrowing's other side is the negative pin below, Ruling AK).
#[tokio::test]
async fn the_evaluation_of_an_ancestor_banded_record_is_already_chained() {
    let t = topology().await;
    let tx = leaf_tx(&t).await;
    let authorizer = test_authorizer();
    let claims = make_claims(SUB);
    let resolved = resolve_instance_authz_chained(&tx, &claims)
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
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

/// ★ THE NEGATIVE PIN — THE SIBLING DESCENT CURED (Ruling AK: "a SIBLING
/// store's group does NOT resolve at the leaf"; UN-IGNORED = the v0.3.83
/// cure's pin — kavosh reproduced the RED shape from the tag, s546: `the
/// sibling's group must not resolve at the leaf; got
/// ["ancestor-cohort","sibling-cohort"]`).
/// THE PRE-CURE MECHANISM (first-hand, session #671): the 80bf2bf1
/// DIRECTION LAW read has_instance edges BOTH ways; at a shared PARENT
/// both children are neighbours, so the walk DESCENDED INTO THE SIBLING —
/// the sibling store's memberships aggregated into the leaf's
/// `effective_groups` and set `workspace_member=true` there, so a member
/// of a sibling-only group was admitted at the leaf by BOTH the band arm
/// and the team base arm. The live tree: 4b31ec2d has 25 children (the
/// org leaf c8bec0ec + every mailbox store) — siblings of one another:
/// the PM's acceptance records #12–#32 were readable through the leak
/// (nghr aee60f63). THE CURE: the STRUCTURAL TREE is the direction
/// oracle (`tree_ancestor_chain`) — the walk climbs parent links only.
#[tokio::test]
async fn a_sibling_store_group_does_not_resolve_at_the_leaf() {
    let t = topology().await;
    let tx = leaf_tx(&t).await;
    let authorizer = test_authorizer();

    // (i) SUB (an ANCESTOR-group member): the sibling's group is ABSENT
    // from its effective groups — the walk climbs the tree, never the
    // edges into the sibling — and the ANCESTOR's group still resolves
    // (the narrowing's positive side: the cure is not a chainectomy).
    let claims = make_claims(SUB);
    let resolved = resolve_instance_authz_chained(&tx, &claims)
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    eprintln!(
        "LEAF resolved for {SUB}: effective_groups={:?} member={}",
        resolved.effective_groups, resolved.workspace_member
    );
    assert!(
        !resolved.effective_groups.iter().any(|g| g == SIBLING_GROUP),
        "the sibling's group must not resolve at the leaf; got {:?}",
        resolved.effective_groups
    );
    assert!(
        resolved
            .effective_groups
            .iter()
            .any(|g| g == ANCESTOR_GROUP),
        "the ANCESTOR's group still resolves at the leaf: {:?}",
        resolved.effective_groups
    );

    // A record banded ONLY with the SIBLING store's group.
    let sibling_only_record = AssetService::create(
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

    // (ii) ★ THE BAND-ARM DISCRIMINATOR: a caller whose ONLY membership is
    // the SIBLING's group. PRE-CURE the both-way walk descended into the
    // sibling and admitted it at the leaf — the defect, live since
    // 2026-12-15; the tree walk never reaches the sibling: NOTHING resolves
    // for it at the leaf's chain — DENY on the band arm AND the base arm.
    let claims2 = make_claims(SIBLING_ONLY);
    let resolved2 = resolve_instance_authz_chained(&tx, &claims2)
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    eprintln!(
        "LEAF resolved for {SIBLING_ONLY}: effective_groups={:?} member={}",
        resolved2.effective_groups, resolved2.workspace_member
    );
    assert!(
        resolved2.effective_groups.is_empty() && !resolved2.workspace_member,
        "a sibling-only member resolves NOTHING at the leaf — got {:?} / member {}",
        resolved2.effective_groups,
        resolved2.workspace_member
    );
    let verdict2 = check_permission_resolved(
        tx.services(),
        &authorizer,
        &claims2,
        &resolved2,
        Some(&t.leaf_id),
        "View",
        &sibling_only_record,
    )
    .await;
    eprintln!(
        "VIEW verdict for {SIBLING_ONLY} on the sibling-only-banded record: {:?}",
        verdict2
            .as_ref()
            .map(|_| "ALLOW")
            .map_err(|e| e.to_string())
    );
    assert!(
        verdict2.is_err(),
        "a SIBLING store's group is not an ancestor — the walk must not reach it"
    );

    // (iii) THE MODEL'S HONEST EDGE, pinned so no later cure over-narrows:
    // SUB — a genuine ANCESTOR member — still reads the sibling-only-banded
    // TEAM row through the team BASE arm (workspace membership is not band
    // membership). Ruling AK's narrowing removed the sibling's GROUPS from
    // the chain; the ancestor's base arm is the LEG 2/LEG 3 design entire.
    let verdict3 = check_permission_resolved(
        tx.services(),
        &authorizer,
        &claims,
        &resolved,
        Some(&t.leaf_id),
        "View",
        &sibling_only_record,
    )
    .await;
    eprintln!(
        "VIEW verdict for {SUB} (ancestor member) on the sibling-only-banded record: {:?}",
        verdict3
            .as_ref()
            .map(|_| "ALLOW")
            .map_err(|e| e.to_string())
    );
    assert!(
        verdict3.is_ok(),
        "the ancestor member's team BASE arm is unchanged (workspace_member={}): {:?}",
        resolved.workspace_member,
        verdict3
            .as_ref()
            .map(|_| "ALLOW")
            .map_err(|e| e.to_string())
    );
    let _ = std::fs::remove_dir_all(&t.dir);
}

/// (2)+(3) THE TWO READ SURFACES CHAIN — AND NEVER REACH A SIBLING (the
/// v0.3.83 cure's pin; the pre-cure shape was the CONTROL-F: the resolve
/// surface read ONE store — the ancestor group absent — and the
/// explainer's universe was store-bound).
#[tokio::test]
async fn the_two_read_surfaces_chain_and_never_reach_a_sibling() {
    let t = topology().await;
    let tx = leaf_tx(&t).await;

    // (2) THE RESOLVE SURFACE through the REAL handler: the ancestor's
    // group resolves at the leaf; the sibling's never does.
    let json = pdt::handlers::group::resolve_member_groups(
        tx.clone(),
        axum::extract::Path(SUB.to_string()),
    )
    .await
    .expect("resolve surface");
    let names = json.0.groups;
    eprintln!("RESOLVE at the leaf for {SUB}: {names:?}");
    assert!(
        names.iter().any(|g| g == ANCESTOR_GROUP),
        "the resolve surface chains: the ancestor-only group resolves at the leaf — got {names:?}"
    );
    assert!(
        !names.iter().any(|g| g == SIBLING_GROUP),
        "the sibling's group NEVER resolves at the leaf — got {names:?}"
    );

    // THE ORACLE ITSELF, PINNED: the leaf's chain is the PARENT only.
    let (ancestor_ids, known) = pdt::cedar::enforcement::tree_ancestor_chain(&t.pool, &t.leaf_id);
    assert!(known, "the leaf is in the provisioning tree");
    assert_eq!(
        ancestor_ids,
        vec![t.parent_id.clone()],
        "the tree chain is the PARENT only — never the sibling"
    );

    // (3) THE EXPLAINER's universe + band classification over the tree's
    // ancestor stores: the ancestor group's ONLY-member is a candidate and
    // the band entry classifies `group`; the sibling's ONLY-member is NOT.
    let mut ancestors = Vec::new();
    for id in &ancestor_ids {
        ancestors.push(
            t.pool
                .get_services(Some(id))
                .await
                .expect("ancestor services"),
        );
    }
    let record = tx
        .services()
        .assets()
        .get_by_id(&t.record_id)
        .await
        .expect("record");
    let (candidates, truncated) =
        pdt::handlers::assets::build_candidate_universe(tx.services(), &record, &ancestors)
            .await
            .expect("universe");
    assert!(!truncated);
    let subs: Vec<&str> = candidates.iter().map(|(s, _, _)| s.as_str()).collect();
    eprintln!("UNIVERSE at the leaf: {subs:?}");
    assert!(
        subs.contains(&ANCESTOR_ONLY),
        "the ancestor group's ONLY-member is a candidate (the chain): {subs:?}"
    );
    assert!(
        subs.contains(&SUB),
        "SUB (an ancestor-group member) is a candidate: {subs:?}"
    );
    assert!(
        !subs.contains(&SIBLING_ONLY),
        "the sibling group's ONLY-member is NEVER a candidate: {subs:?}"
    );
    let (grant, unenum) =
        pdt::handlers::assets::classify_band_entry(tx.services(), ANCESTOR_GROUP, &ancestors)
            .await
            .expect("classify ancestor band");
    assert_eq!(
        grant.kind, "group",
        "the ancestor-only band entry classifies group (enumerable), not token_only"
    );
    assert_eq!(
        grant.members,
        Some(2),
        "the ancestor group's member count (SUB + the ONLY-member)"
    );
    assert!(unenum.is_none());
    // The one-store lookup still finds nothing at the leaf — the chain is
    // the handler's work, never a store that grew a group.
    assert!(
        tx.services()
            .groups()
            .get_group_by_name(ANCESTOR_GROUP)
            .await
            .expect("lookup")
            .is_none(),
        "the leaf STORE still holds no such group"
    );
    let _ = std::fs::remove_dir_all(&t.dir);
}

/// ★ THE FALLBACK PIN — DIRECTION-SAFE BY CONSTRUCTION (Ruling AK's one
/// condition on the fallback): a store the tree does NOT know does not get
/// its edges traversed. An edge alone cannot give a direction (both
/// conventions exist in the data) — a both-way read there IS the sibling
/// descent's mechanism — so the walk stays leaf-local and the store is
/// NAMED (warn-once) for the census: an unknown direction is an inability
/// to look, never a guess both ways.
///
/// THE FIXTURE: the SIBLING is provisioned (in the tree; its store holds
/// `sibling-cohort` with SUB); the START is an ADOPTED asset with a
/// has_instance edge to the sibling but is NEVER provisioned — the tree
/// does not know it. Pre-cure the both-way walk traversed the edge and
/// aggregated `sibling-cohort`; the cure's fallback aggregates NOTHING.
/// Driven through the pub resolver (the walk is crate-internal).
#[tokio::test]
async fn an_unprovisioned_start_never_traverses_its_edges() {
    let dir = std::env::temp_dir().join(format!("pdt_chain_fallback_it_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let global = services(migrated_pool().await);
    let pool = TenantPoolManager::new(global.clone(), dir.clone(), vec![]);
    let sibling_id = uuid::Uuid::new_v4().to_string();
    let start_id = uuid::Uuid::new_v4().to_string();
    for id in [&sibling_id, &start_id] {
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
                provenance: "chain_fallback_it fixture".to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset in root store");
    }
    // The edge in the IT-fixture convention (child → parent): pre-cure the
    // both-way walk read it in EITHER direction and descended.
    RelationService::create(
        &global,
        CreateRelationRequest {
            from_asset_id: start_id.clone(),
            to_asset_id: sibling_id.clone(),
            relation_type: RelationType::HasInstance,
            metadata: HashMap::new(),
        },
        "system",
    )
    .await
    .expect("edge");
    pool.provision_instance(&sibling_id, None)
        .await
        .expect("sibling store");
    // The START is deliberately NOT provisioned — the tree must not know it.
    let sibling = pool
        .get_services(Some(&sibling_id))
        .await
        .expect("sibling services");
    let group = GroupService::create(&sibling, SIBLING_GROUP, "fallback fixture", "system")
        .await
        .expect("group created");
    GroupService::add_member(&sibling, &group.id, SUB, "system")
        .await
        .expect("member added");

    let (chain, known) = pdt::cedar::enforcement::tree_ancestor_chain(&pool, &start_id);
    assert!(!known, "the tree does not know the unprovisioned start");
    assert!(chain.is_empty());

    let tx = TenantState {
        services: global,
        authorizer: None,
        instance_id: Some(start_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    eprintln!(
        "FALLBACK resolution from the unprovisioned start: effective_groups={:?}",
        resolved.effective_groups
    );
    assert!(
        !resolved.effective_groups.iter().any(|g| g == SIBLING_GROUP),
        "the direction-safe fallback NEVER traverses the edge — the sibling's group must not aggregate; got {:?}",
        resolved.effective_groups
    );
    assert!(
        resolved.effective_groups.is_empty(),
        "the fallback is leaf-local — nothing aggregates (the global store holds no group for SUB): {:?}",
        resolved.effective_groups
    );
    let _ = std::fs::remove_dir_all(&dir);
}
