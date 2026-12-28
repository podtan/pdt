//! LEG 2 IT GATES — chain-resolved memberships + the conservative
//! visibility prefilter + the staleness probe (workstream da08eead,
//! issue 787505b7, payam contract §C.2 rider).
//!
//! Field classes being closed:
//! - THE WORKSPACE-SEAT GAP (semantic 4c63ee70): the visibility evaluator
//!   read only the caller's token + THIS instance's group tables — a
//!   workspace-seat holder (a Team member in the workspace store) saw
//!   nothing in the leaf stores under that workspace (Eynak: Tarrah saw
//!   1 of 3 projects, by creator-owns accident). The chain-walk
//!   aggregates ancestor memberships (leaf → workspace → root over the
//!   EXISTING has_instance relation in the ROOT store).
//! - THE O(store) READ PATH (787505b7): the total pass fetched the FULL
//!   match set per listing call before the batch-Cedar filter. The
//!   conservative prefilter narrows the SQL fetch to a SUPERSET of the
//!   caller's Cedar-visible rows — Cedar stays the authority.
//! - THE STALENESS RIDER (payam contract §C.2, word b0ef60fb): one
//!   indexed aggregate (max updated_at + count) over the caller-visible
//!   superset — the freshen-gate second input, no walk.
//!
//! Run: cargo test --features sqlite-backend --test chain_walk_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::collections::HashMap;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use pdt::cedar::enforcement::{
    resolve_instance_authz_chained, resolve_roles_wire, visibility_prefilter, ResolvedAuthz,
    TenantState,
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

const SUB: &str = "11111111-2222-3333-4444-555555555555";
const OTHER_SUB: &str = "99999999-8888-7777-6666-555555555555";

/// A unique scratch instances-dir under the OS temp root — removed at the
/// end of each test (no stray state, ever; the 0182ee44 teardown law).
struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pdt-chainwalk-{}-{}",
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
    // 006: the staleness aggregate's tag filters name this index (v0.3.84).
    let tag_driving_sql = include_str!("../migrations/sqlite/006_tags_category_value_asset_id.sql");
    sqlx::raw_sql(tag_driving_sql)
        .execute(&pool)
        .await
        .expect("failed to run tag-driving index migration (006)");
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

// ───────────────────────── chain-walk gates ─────────────────────────

/// THE ACCEPTANCE SHAPE: a workspace-store Team member resolves the
/// workspace group in a LEAF store's evaluation — the Eynak gap closed
/// (Tarrah's seat on the workspace reaches the Tarrah leaf).
#[tokio::test]
async fn chain_walk_aggregates_workspace_store_memberships_into_leaf_evaluation() {
    let temp = ScratchDir::new("ws");
    let global = setup_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);

    // The instance ASSETS in the root store (the has_instance FK requires
    // the rows to exist) — workspace 8d6a8fc4-shape + leaf 432e4e56-shape.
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
                provenance: "chain_walk_it fixture — the instance asset the parent edge FKs to"
                    .to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset in root store (adopt — the SPECIFIED id)");
    }

    // The parent edge: leaf → workspace, has_instance, in the ROOT store
    // (auto-written at every leaf creation in prod; written explicitly
    // here — the relation IS the design's parent link).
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

    // Provision both stores; the WORKSPACE store carries the Team.
    pool.provision_instance(&ws_id, None)
        .await
        .expect("ws store");
    pool.provision_instance(&leaf_id, Some(&ws_id))
        .await
        .expect("leaf store");
    let ws = pool.get_services(Some(&ws_id)).await.expect("ws services");
    let group = GroupService::create(&ws, "tarrah-team", "the proving team", "system")
        .await
        .expect("workspace group");
    GroupService::add_member(&ws, &group.id, SUB, "system")
        .await
        .expect("member add");

    // The LEAF evaluation resolves the workspace-store membership.
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let tx = TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved.effective_groups.iter().any(|g| g == "tarrah-team"),
        "chain-walk must aggregate the workspace-store group into the leaf evaluation; got {:?}",
        resolved.effective_groups
    );
    // The token groups claim survives AGGREGATION (nothing retires).
    assert!(
        resolved.effective_groups.iter().any(|g| g == "plt-agents"),
        "token groups are never retired by the chain-walk"
    );
}

/// THE NO-WIDENING CONTROL: a sub with NO workspace-store seat resolves
/// nothing from the chain — the walk grants only what memberships carry.
#[tokio::test]
async fn chain_walk_grants_nothing_without_a_workspace_store_seat() {
    let temp = ScratchDir::new("ws");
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
                provenance: "chain_walk_it fixture — the instance asset the parent edge FKs to"
                    .to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset (adopt — the SPECIFIED id)");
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
    let ws = pool.get_services(Some(&ws_id)).await.expect("ws services");
    let group = GroupService::create(&ws, "tarrah-team", "the proving team", "system")
        .await
        .expect("workspace group");
    // The OTHER principal is the member — SUB is not.
    GroupService::add_member(&ws, &group.id, OTHER_SUB, "system")
        .await
        .expect("member add");

    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let tx = TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        !resolved.effective_groups.iter().any(|g| g == "tarrah-team"),
        "no seat → no chain grant (the no-widening control); got {:?}",
        resolved.effective_groups
    );
}

/// THE FAIL-LOUD RIDER: a leaf with NO resolvable parent edge degrades to
/// leaf-local visibility — the leaf's own memberships still resolve, the
/// walk does not panic, and the degradation is loud (the WARN journal is
/// the loud half; this gate pins the behavioral half).
#[tokio::test]
async fn chain_walk_degrades_to_leaf_local_when_the_parent_edge_is_missing() {
    let temp = ScratchDir::new("ws");
    let global = setup_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);

    let leaf_id = uuid::Uuid::new_v4().to_string();
    pool.provision_instance(&leaf_id, None)
        .await
        .expect("leaf store");
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    // The LEAF's own group — leaf-local membership must survive the walk.
    let group = GroupService::create(&leaf, "leaf-local-team", "leaf store", "system")
        .await
        .expect("leaf group");
    GroupService::add_member(&leaf, &group.id, SUB, "system")
        .await
        .expect("member add");

    let tx = TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved
            .effective_groups
            .iter()
            .any(|g| g == "leaf-local-team"),
        "leaf-local memberships survive a parentless walk; got {:?}",
        resolved.effective_groups
    );
    // The only OTHER group the leaf store can carry is the
    // migration-seeded instance-admins (002_groups) — and only if a
    // member row for SUB exists (it does not here: the seed list is
    // empty). Assert the chain contributed NOTHING beyond leaf-local
    // material: no workspace-store group names appear.
    assert!(
        !resolved.effective_groups.iter().any(|g| g == "tarrah-team"),
        "the parentless walk contributed zero chain groups"
    );
}

/// THE CACHE (per (sub, workspace), short TTL): a repeat call inside the
/// TTL serves the CACHED result — an ancestor-membership change landing
/// after the first call is invisible until the entry expires (the
/// designed staleness bound, 30s).
#[tokio::test]
async fn chain_walk_cache_serves_the_ttl_window() {
    let temp = ScratchDir::new("ws");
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
                provenance: "chain_walk_it fixture — the instance asset the parent edge FKs to"
                    .to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset (adopt — the SPECIFIED id)");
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
    let ws = pool.get_services(Some(&ws_id)).await.expect("ws services");
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let tx = TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };

    // Call 1 — no group yet: the empty chain is cached.
    let first = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(!first.effective_groups.iter().any(|g| g == "tarrah-team"));

    // The membership lands AFTER the first call.
    let group = GroupService::create(&ws, "tarrah-team", "the proving team", "system")
        .await
        .expect("workspace group");
    GroupService::add_member(&ws, &group.id, SUB, "system")
        .await
        .expect("member add");

    // Call 2 INSIDE the TTL — the cached (stale) result serves. The
    // designed staleness bound: the change lands within 30s, never later.
    let second = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        !second.effective_groups.iter().any(|g| g == "tarrah-team"),
        "inside the TTL the cache serves — the designed staleness bound"
    );
}

// ───────────────────── ADD488 roles-wire parity gates ─────────────────────

/// THE PARITY LEG (CPO ADD488): a principal holding ONLY root/workspace-level
/// membership (a has_access seat on the workspace in the ROOT store) must
/// appear in the wire's membership[] WITH the leaf workspace — enforcement
/// and the wire must answer IDENTICALLY for the same (sub, workspace): the
/// enforcement seat-leg resolves workspace_member=true for (sub, leaf) and
/// the wire carries the inherited leaf row. The direct-only wire
/// (roles_service.rs:55–87 @ 9bd0ece) is the named defect this gate kills.
#[tokio::test]
async fn roles_wire_parity_root_only_seat_appears_as_the_leaf_workspace_row() {
    let temp = ScratchDir::new("parity");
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
                provenance: "chain_walk_it fixture — the instance asset the parent edge FKs to"
                    .to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset (adopt — the SPECIFIED id)");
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

    // The principal asset + the ONLY seat: has_access on the WORKSPACE in
    // the ROOT store — zero leaf rows anywhere (the root-only shape).
    let user_asset = AssetService::create(
        &global,
        asset_req(&format!("user {SUB}"), None),
        "system",
        &[],
        None,
        None,
    )
    .await
    .expect("user asset in root store");
    AssetService::add_tag(
        &global,
        &user_asset.id,
        AddTagRequest {
            category: "sub".to_string(),
            value: SUB.to_string(),
        },
        "system",
    )
    .await
    .expect("sub tag");
    RelationService::create(
        &global,
        CreateRelationRequest {
            from_asset_id: user_asset.id.clone(),
            to_asset_id: ws_id.clone(),
            relation_type: RelationType::HasAccess,
            metadata: HashMap::from([("role".to_string(), "member".into())]),
        },
        "system",
    )
    .await
    .expect("the workspace seat");

    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let tx = TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };

    // ENFORCEMENT half: the seat resolves workspace_member=true in the leaf.
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved.workspace_member,
        "enforcement: the workspace seat resolves workspace_member=true in the leaf"
    );

    // WIRE half: the SAME (sub, workspace) answers the inherited leaf row —
    // IDENTICALLY with enforcement (the parity requirement).
    let answer = resolve_roles_wire(&tx, SUB).await.expect("wire answer");
    let leaf_row = answer
        .membership
        .iter()
        .find(|m| m.workspace_id == leaf_id)
        .expect("THE PARITY LEG: the root-only seat must appear as the leaf workspace row");
    assert_eq!(
        leaf_row.role, "member",
        "the inherited row carries the matched seat's role"
    );
    // The direct seat row for the workspace itself is preserved alongside.
    assert!(
        answer
            .membership
            .iter()
            .any(|m| m.workspace_id == ws_id && m.role == "member"),
        "the direct seat row for the workspace is preserved"
    );
}

/// THE NO-WIDENING CONTROL (ADD488 parity): a sub with NO seat anywhere
/// gets NO inherited leaf row, and enforcement agrees (workspace_member
/// stays false) — the wire never fabricates membership from the chain
/// alone, and the unknown-sub least-privilege shape is preserved.
#[tokio::test]
async fn roles_wire_grants_no_inherited_row_without_a_chain_seat() {
    let temp = ScratchDir::new("parity-none");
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
                provenance: "chain_walk_it fixture — the instance asset the parent edge FKs to"
                    .to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset (adopt — the SPECIFIED id)");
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

    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let tx = TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };

    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        !resolved.workspace_member,
        "enforcement: no seat → no workspace-member base arm"
    );

    let answer = resolve_roles_wire(&tx, SUB).await.expect("wire answer");
    assert!(
        !answer.membership.iter().any(|m| m.workspace_id == leaf_id),
        "no seat → no inherited leaf row (the no-widening control)"
    );
    assert!(
        answer.membership.is_empty(),
        "the unknown/no-seat sub keeps the least-privilege empty membership"
    );
}

// ───────────────────── conservative prefilter gates ─────────────────────

/// The prefilter draws a CONSERVATIVE superset of the caller's
/// Cedar-visible rows: another principal's private rows never leave the
/// store; the caller's own rows, public rows, and team rows with an
/// overlapping key do; a PRIVATE row with an overlapping owner_groups is
/// KEPT (Cedar denies it downstream — the prefilter may keep extra rows,
/// never drop a visible one).
#[tokio::test]
async fn prefilter_draws_the_conservative_superset_of_cedar_visible_rows() {
    let services = setup_services().await;

    // OTHER_SUB's private row — must NEVER reach the caller's candidate set.
    AssetService::create(
        &services,
        asset_req(
            "others-private",
            Some(AuthContext {
                visibility: "private".into(),
                owner_groups: vec![],
                confidentiality: "".into(),
            }),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("others private row");

    // SUB's private row — the creator arm.
    AssetService::create(
        &services,
        asset_req(
            "my-private",
            Some(AuthContext {
                visibility: "private".into(),
                owner_groups: vec![],
                confidentiality: "".into(),
            }),
        ),
        SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("my private row");

    // A team row keyed to team-x — SUB carries the key.
    AssetService::create(
        &services,
        asset_req(
            "team-row",
            Some(AuthContext {
                visibility: "team".into(),
                owner_groups: vec!["team-x".into()],
                confidentiality: "".into(),
            }),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("team row");

    // A PUBLIC row — visible to everyone.
    AssetService::create(
        &services,
        asset_req(
            "public-row",
            Some(AuthContext {
                visibility: "public".into(),
                owner_groups: vec![],
                confidentiality: "".into(),
            }),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("public row");

    // THE CONSERVATIVE EDGE: a PRIVATE row with an overlapping
    // owner_groups — the prefilter KEEPS it (Cedar's private policy has
    // no team arm and denies it downstream).
    AssetService::create(
        &services,
        asset_req(
            "private-with-overlap",
            Some(AuthContext {
                visibility: "private".into(),
                owner_groups: vec!["team-x".into()],
                confidentiality: "".into(),
            }),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("private with overlap");

    let pf = visibility_prefilter(
        &make_claims(SUB),
        &ResolvedAuthz {
            effective_groups: vec!["team-x".into()],
            admin_bypass: false,
            workspace_member: false,
            seat_workspaces: Vec::new(),
            ..Default::default()
        },
    )
    .expect("non-admin caller gets a prefilter");
    assert_eq!(pf.sub, SUB);
    assert!(pf.keys.contains(&"team-x".to_string()));
    assert!(
        pf.keys.iter().any(|k| k == SUB),
        "the sub rides the keys (the team sub-arm)"
    );

    let rows = services
        .assets()
        .list_authz_rows_prefiltered(None, Some(&pf))
        .await
        .expect("prefiltered rows");
    let titles: Vec<&str> = rows.iter().map(|a| a.title.as_str()).collect();

    assert!(
        !titles.contains(&"others-private"),
        "another principal's private row never leaves the store"
    );
    assert!(
        titles.contains(&"my-private"),
        "the creator arm keeps the caller's private row"
    );
    assert!(
        titles.contains(&"team-row"),
        "the team arm keeps the overlapping-key row"
    );
    assert!(titles.contains(&"public-row"), "public rows always survive");
    assert!(
        titles.contains(&"private-with-overlap"),
        "CONSERVATIVE: the prefilter keeps rows Cedar will deny — never drops a visible one"
    );

    // The unfiltered form (admin arms) sees everything — including the
    // row the prefiltered form excluded.
    let all = services
        .assets()
        .list_authz_rows_prefiltered(None, None)
        .await
        .expect("unfiltered rows");
    assert!(all.iter().any(|a| a.title == "others-private"));
}

/// The admin arms get NO prefilter: admin_bypass and the role==admin
/// claim both disable the narrowing (Cedar's first permit allows
/// everything — a SQL narrowing would under-fetch and lie by absence).
#[tokio::test]
async fn prefilter_is_withdrawn_for_the_admin_arms() {
    let resolved = ResolvedAuthz {
        effective_groups: vec![],
        admin_bypass: true,
        workspace_member: false,
        seat_workspaces: Vec::new(),
        ..Default::default()
    };
    assert!(
        visibility_prefilter(&make_claims(SUB), &resolved).is_none(),
        "admin_bypass withdraws the prefilter"
    );

    let mut claims = make_claims(SUB);
    claims.extra.insert(
        "role".to_string(),
        serde_json::Value::String("admin".to_string()),
    );
    let resolved = ResolvedAuthz {
        effective_groups: vec![],
        admin_bypass: false,
        workspace_member: false,
        seat_workspaces: Vec::new(),
        ..Default::default()
    };
    assert!(
        visibility_prefilter(&claims, &resolved).is_none(),
        "the role==admin claim arm withdraws the prefilter"
    );
}

// ───────────────────── staleness-probe gates ─────────────────────

/// The probe answers MAX(updated_at) + COUNT over the caller-visible
/// conservative superset — one aggregate, honest empty on an empty scope,
/// scoped by the tag filters.
#[tokio::test]
async fn staleness_probe_answers_over_the_caller_visible_superset() {
    let services = setup_services().await;

    let mine = AssetService::create(
        &services,
        asset_req(
            "probe-visible",
            Some(AuthContext {
                visibility: "private".into(),
                owner_groups: vec![],
                confidentiality: "".into(),
            }),
        ),
        SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("visible row");
    let _team = AssetService::create(
        &services,
        asset_req(
            "probe-team",
            Some(AuthContext {
                visibility: "team".into(),
                owner_groups: vec!["team-x".into()],
                confidentiality: "".into(),
            }),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("team row");
    let _hidden = AssetService::create(
        &services,
        asset_req(
            "probe-hidden",
            Some(AuthContext {
                visibility: "private".into(),
                owner_groups: vec![],
                confidentiality: "".into(),
            }),
        ),
        OTHER_SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("hidden row");

    let pf = visibility_prefilter(
        &make_claims(SUB),
        &ResolvedAuthz {
            effective_groups: vec!["team-x".into()],
            admin_bypass: false,
            workspace_member: false,
            seat_workspaces: Vec::new(),
            ..Default::default()
        },
    )
    .expect("prefilter");

    let probe = services
        .assets()
        .staleness_probe(None, &[], Some(&pf))
        .await
        .expect("probe");
    assert_eq!(
        probe.count, 2,
        "the hidden private row is not the caller's business"
    );
    // The newest VISIBLE row: `team` was created after `mine` and is
    // visible via team-x — the max is ITS updated_at, not the first row's.
    let expected_max = mine.updated_at.max(_team.updated_at).to_rfc3339();
    assert_eq!(
        probe.max_updated_at.as_deref(),
        Some(expected_max.as_str()),
        "max(updated_at) over the visible superset"
    );

    // Scoped by a tag filter — the same grammar as /api/search.
    let probe = services
        .assets()
        .staleness_probe(
            None,
            &[("asset_type".to_string(), "absent".to_string())],
            Some(&pf),
        )
        .await
        .expect("scoped probe");
    assert_eq!(probe.count, 0, "the scoped empty is the HONEST empty");
    assert_eq!(
        probe.max_updated_at, None,
        "an empty scope answers null, never a lie"
    );

    // The unfiltered form (admin arms) answers over the whole store.
    let probe = services
        .assets()
        .staleness_probe(None, &[], None)
        .await
        .expect("admin probe");
    assert_eq!(
        probe.count, 3,
        "no prefilter → the raw store is the answer set"
    );
}

// ───────────────────── wire-shape regression guards ─────────────────────

/// The prefiltered and unfiltered authz-rows passes agree on the rows
/// BOTH must return (the conformance drift-guard shape): the prefilter
/// never reorders or reshapes — it only removes rows no View permit arm
/// could allow.
#[tokio::test]
async fn prefiltered_pass_is_a_subset_in_list_order() {
    let services = setup_services().await;
    for (title, band, creator) in [
        (
            "a-public",
            Some(AuthContext {
                visibility: "public".into(),
                owner_groups: vec![],
                confidentiality: "".into(),
            }),
            OTHER_SUB,
        ),
        (
            "b-team",
            Some(AuthContext {
                visibility: "team".into(),
                owner_groups: vec!["team-x".into()],
                confidentiality: "".into(),
            }),
            OTHER_SUB,
        ),
        (
            "c-mine",
            Some(AuthContext {
                visibility: "private".into(),
                owner_groups: vec![],
                confidentiality: "".into(),
            }),
            SUB,
        ),
    ] {
        AssetService::create(&services, asset_req(title, band), creator, &[], None, None)
            .await
            .expect("row");
    }

    let pf = visibility_prefilter(
        &make_claims(SUB),
        &ResolvedAuthz {
            effective_groups: vec!["team-x".into()],
            admin_bypass: false,
            workspace_member: false,
            seat_workspaces: Vec::new(),
            ..Default::default()
        },
    )
    .expect("prefilter");

    let unfiltered = services
        .assets()
        .list_authz_rows(None)
        .await
        .expect("unfiltered");
    let filtered = services
        .assets()
        .list_authz_rows_prefiltered(None, Some(&pf))
        .await
        .expect("filtered");

    // Same order (updated_at DESC, id DESC), filtered is a subsequence.
    let mut it = filtered.iter();
    let mut matched = 0;
    for u in &unfiltered {
        if let Some(f) = it.next() {
            if f.id == u.id {
                matched += 1;
            }
        }
    }
    assert_eq!(
        matched,
        filtered.len(),
        "the filtered set preserves the unfiltered order"
    );
    assert_eq!(filtered.len(), 3, "all three rows survive for this caller");
}

// ───────────────────── 80bf2bf1 regression pins (2026-12-15) ─────────────────────
//
// THE DIRECTION LAW: the chain is a CONNECTIVITY walk over has_instance,
// read in BOTH directions. Production edges are tocpi's PARENT→CHILD form
// (Workspace--has_instance-->Company/THQ, instances.rs:2427/3348) plus the
// User--has_instance-->Workspace ownership edge (:754); the original walk
// read only leaf→parent outgoing edges (and the old fixtures seeded that
// form), so the team base arm was inert fleet-wide.

/// THE TOCPI-FORM DIRECTION: the edge points workspace→leaf (the form
/// tocpi actually writes) — the walk from the leaf still reaches the
/// workspace store and aggregates its Team.
#[tokio::test]
async fn chain_walk_reads_the_tocpi_parent_to_child_edge_form() {
    let temp = ScratchDir::new("ws-tocpi-form");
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
                provenance: "chain_walk_it 80bf2bf1 fixture — tocpi-form topology".to_string(),
            },
            "system",
        )
        .await
        .expect("instance asset in root store");
    }

    // THE TOCPI FORM: Workspace --has_instance--> leaf (PARENT→CHILD).
    RelationService::create(
        &global,
        CreateRelationRequest {
            from_asset_id: ws_id.clone(),
            to_asset_id: leaf_id.clone(),
            relation_type: RelationType::HasInstance,
            metadata: HashMap::new(),
        },
        "system",
    )
    .await
    .expect("tocpi-form edge");

    pool.provision_instance(&ws_id, None)
        .await
        .expect("ws store");
    pool.provision_instance(&leaf_id, Some(&ws_id))
        .await
        .expect("leaf store");
    let ws = pool.get_services(Some(&ws_id)).await.expect("ws services");
    let group = GroupService::create(&ws, "tocpi-form-team", "the proving team", "system")
        .await
        .expect("workspace group");
    GroupService::add_member(&ws, &group.id, SUB, "system")
        .await
        .expect("member add");

    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let tx = TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved
            .effective_groups
            .iter()
            .any(|g| g == "tocpi-form-team"),
        "the walk must traverse the tocpi parent→child edge form; got {:?}",
        resolved.effective_groups
    );
}

/// THE OWNERSHIP-EDGE GUARD: the User--has_instance-->Workspace edge
/// (tocpi workspace birth, instances.rs:754) must NEVER pull the user
/// asset into the chain — no traversal, no store opened for it.
#[tokio::test]
async fn chain_walk_never_traverses_into_a_principal_asset() {
    let temp = ScratchDir::new("ws-user-guard");
    let global = setup_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);

    let ws_id = uuid::Uuid::new_v4().to_string();
    let leaf_id = uuid::Uuid::new_v4().to_string();
    let user_id = uuid::Uuid::new_v4().to_string();
    for (id, atype) in [
        (&ws_id, "instance"),
        (&leaf_id, "instance"),
        (&user_id, "user"),
    ] {
        AssetService::adopt(
            &global,
            id,
            AdoptAssetRequest {
                title: format!("{atype} {id}"),
                content: None,
                tags: vec![AddTagRequest {
                    category: "type".to_string(),
                    value: atype.to_string(),
                }],
                metadata: Default::default(),
                auth_context: None,
                provenance: "chain_walk_it 80bf2bf1 fixture — ownership-edge guard".to_string(),
            },
            "system",
        )
        .await
        .expect("asset in root store");
    }

    // The tocpi-form chain edge AND the ownership edge.
    for (from, to) in [(&ws_id, &leaf_id), (&user_id, &ws_id)] {
        RelationService::create(
            &global,
            CreateRelationRequest {
                from_asset_id: from.clone(),
                to_asset_id: to.clone(),
                relation_type: RelationType::HasInstance,
                metadata: HashMap::new(),
            },
            "system",
        )
        .await
        .expect("edge");
    }

    pool.provision_instance(&ws_id, None)
        .await
        .expect("ws store");
    pool.provision_instance(&leaf_id, Some(&ws_id))
        .await
        .expect("leaf store");

    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let tx = TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(leaf_id.clone()),
        pool: pool.clone(),
    };
    // The walk must complete without opening a store for the user asset —
    // and the scratch instances-dir must NOT carry a user-id directory.
    let _ = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        !temp.join(&user_id).exists(),
        "the walk must never open an instance store for a principal asset"
    );
}

/// THE SEATED-WORKSPACE-ASSET CASE (the CPO scope extension — the
/// sadegh.soltan shape): a seat ON workspace W (has_access in the ROOT
/// store, sub-keyed) evaluating ASSET W itself with the request's
/// instance context = ROOT — the traversal cannot reach W, the
/// seat-workspace OR must.
#[tokio::test]
async fn seat_on_workspace_admits_when_evaluating_the_workspace_asset() {
    use pdt::service::RolesService;

    let temp = ScratchDir::new("ws-seat-asset");
    let global = setup_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);

    let ws_id = uuid::Uuid::new_v4().to_string();
    AssetService::adopt(
        &global,
        &ws_id,
        AdoptAssetRequest {
            title: "workspace under test".to_string(),
            content: None,
            tags: vec![AddTagRequest {
                category: "type".to_string(),
                value: "workspace".to_string(),
            }],
            metadata: Default::default(),
            auth_context: None,
            provenance: "chain_walk_it 80bf2bf1 fixture — seated workspace asset".to_string(),
        },
        "system",
    )
    .await
    .expect("workspace asset in root store");

    // The member's principal asset + the seat (has_access, role=member).
    let user_asset_id = uuid::Uuid::new_v4().to_string();
    AssetService::adopt(
        &global,
        &user_asset_id,
        AdoptAssetRequest {
            title: "member principal".to_string(),
            content: None,
            tags: vec![
                AddTagRequest {
                    category: "type".to_string(),
                    value: "user".to_string(),
                },
                AddTagRequest {
                    category: "sub".to_string(),
                    value: SUB.to_string(),
                },
            ],
            metadata: Default::default(),
            auth_context: None,
            provenance: "chain_walk_it 80bf2bf1 fixture — member principal".to_string(),
        },
        "system",
    )
    .await
    .expect("principal asset");
    RelationService::create(
        &global,
        CreateRelationRequest {
            from_asset_id: user_asset_id.clone(),
            to_asset_id: ws_id.clone(),
            relation_type: RelationType::HasAccess,
            metadata: HashMap::from([(
                "role".to_string(),
                serde_json::Value::String("member".to_string()),
            )]),
        },
        "system",
    )
    .await
    .expect("member seat");

    // The request's instance context is the ROOT store (tocpi's
    // workspace-list fetch shape) — the walk starts there and cannot
    // reach W by traversal.
    let tx = TenantState {
        services: global.clone(),
        authorizer: None,
        instance_id: Some("00000000-0000-0000-0000-000000000000".to_string()),
        pool: pool.clone(),
    };
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(SUB))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved.seat_workspaces.iter().any(|w| w == &ws_id),
        "the seat-workspace set must carry W; got {:?}",
        resolved.seat_workspaces
    );
    // THE PER-ASSET CONTRACT (the exact expression check_permission_resolved
    // and both filter paths evaluate): the resolver-level workspace_member
    // stays FALSE here by design (the walk from ROOT cannot reach W by
    // traversal) — the seat admits at the per-asset OR.
    let member_flag_for_w =
        resolved.workspace_member || resolved.seat_workspaces.iter().any(|w| w == &ws_id);
    assert!(
        member_flag_for_w,
        "a seat ON workspace W must admit the member when evaluating asset W itself (the per-asset OR)"
    );
    // The negative control: an UNRELATED asset id does not admit.
    let member_flag_unrelated =
        resolved.workspace_member || resolved.seat_workspaces.iter().any(|w| w == &user_asset_id);
    assert!(
        !member_flag_unrelated || user_asset_id == ws_id,
        "the seat on W must never widen to an unrelated asset"
    );
    // The roles wire agrees (the ADD488 identical-answer contract).
    let wire = resolve_roles_wire(&tx, SUB).await.expect("roles wire");
    assert!(
        wire.membership.iter().any(|m| m.workspace_id == ws_id),
        "the roles wire must serve the seat row for W"
    );
}

/// THE PRODUCTION SHAPE, VERBATIM (c262f978 — the fixture-vs-prod pin):
/// tocpi fetches the workspace asset HEADERLESS (pdt_client.rs:185
/// x_instance_id=None → the global pool, instance_id=None) and the seat
/// leg used to live inside the instance gate — seat_workspaces stayed
/// empty on exactly the path that evaluates the workspace asset, and the
/// per-asset OR went inert (plain member sadegh.soltan 403'd on View of
/// his own workspace though the roles wire resolved his seat). The pin:
/// instance_id=None, a seated member's token WITHOUT groups → the seat
/// set carries W and the per-asset OR admits; a stranger with no seat →
/// it does not.
#[tokio::test]
async fn seat_on_workspace_admits_on_the_headerless_production_shape() {
    let temp = ScratchDir::new("ws-seat-asset-headerless");
    let global = setup_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);

    let ws_id = uuid::Uuid::new_v4().to_string();
    AssetService::adopt(
        &global,
        &ws_id,
        AdoptAssetRequest {
            title: "workspace under test (headerless)".to_string(),
            content: None,
            tags: vec![AddTagRequest {
                category: "type".to_string(),
                value: "workspace".to_string(),
            }],
            metadata: Default::default(),
            auth_context: None,
            provenance: "chain_walk_it c262f978 fixture — seated workspace asset, headerless shape"
                .to_string(),
        },
        "system",
    )
    .await
    .expect("workspace asset in root store");

    // The member's principal asset + the seat (has_access, role=member).
    let user_asset_id = uuid::Uuid::new_v4().to_string();
    AssetService::adopt(
        &global,
        &user_asset_id,
        AdoptAssetRequest {
            title: "member principal".to_string(),
            content: None,
            tags: vec![
                AddTagRequest {
                    category: "type".to_string(),
                    value: "user".to_string(),
                },
                AddTagRequest {
                    category: "sub".to_string(),
                    value: SUB.to_string(),
                },
            ],
            metadata: Default::default(),
            auth_context: None,
            provenance: "chain_walk_it c262f978 fixture — member principal".to_string(),
        },
        "system",
    )
    .await
    .expect("principal asset");
    RelationService::create(
        &global,
        CreateRelationRequest {
            from_asset_id: user_asset_id.clone(),
            to_asset_id: ws_id.clone(),
            relation_type: RelationType::HasAccess,
            metadata: HashMap::from([(
                "role".to_string(),
                serde_json::Value::String("member".to_string()),
            )]),
        },
        "system",
    )
    .await
    .expect("member seat");

    // THE PRODUCTION REQUEST SHAPE: NO X-Instance-Id — the global pool,
    // instance_id=None (the form tocpi's unscoped client sends; the old
    // fixture's Some("00000000-…") was the headered shape tocpi never
    // sends).
    let tx = TenantState {
        services: global.clone(),
        authorizer: None,
        instance_id: None,
        pool: pool.clone(),
    };
    // A seated member's token WITHOUT groups (the 4b7960b8 class — the
    // shared pdt-api client no longer grants `groups`, so the band arm's
    // group clause is empty; the seat is the only membership carrier).
    let mut claims = make_claims(SUB);
    claims
        .extra
        .insert("groups".to_string(), serde_json::Value::Array(vec![]));
    let resolved = resolve_instance_authz_chained(&tx, &claims)
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved.seat_workspaces.iter().any(|w| w == &ws_id),
        "HEADERLESS: the seat-workspace set must carry W (the hoisted seat leg); got {:?}",
        resolved.seat_workspaces
    );
    assert!(
        !resolved.workspace_member,
        "headerless evaluations have no chain — the base arm stays false by design"
    );
    // THE PER-ASSET CONTRACT (the exact expression check_permission_resolved
    // and both filter paths evaluate): the seat admits at the OR.
    let member_flag_for_w =
        resolved.workspace_member || resolved.seat_workspaces.iter().any(|w| w == &ws_id);
    assert!(
        member_flag_for_w,
        "HEADERLESS: a seat ON workspace W must admit the member when evaluating asset W itself (the per-asset OR)"
    );
    // The negative control: an UNRELATED asset id does not admit.
    let member_flag_unrelated =
        resolved.workspace_member || resolved.seat_workspaces.iter().any(|w| w == &user_asset_id);
    assert!(
        !member_flag_unrelated || user_asset_id == ws_id,
        "the seat on W must never widen to an unrelated asset"
    );

    // THE STRANGER (the 403 half of the pin): a sub with NO seat resolves
    // an empty seat-workspace set → the OR never fires.
    let stranger = "99999999-8888-7777-6666-555555555555";
    let resolved_stranger = resolve_instance_authz_chained(&tx, &make_claims(stranger))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert!(
        resolved_stranger.seat_workspaces.is_empty(),
        "a stranger with no seat must resolve an empty seat-workspace set; got {:?}",
        resolved_stranger.seat_workspaces
    );
    let stranger_flag = resolved_stranger.workspace_member
        || resolved_stranger
            .seat_workspaces
            .iter()
            .any(|w| w == &ws_id);
    assert!(
        !stranger_flag,
        "a stranger with no seat must NOT be admitted on the workspace asset (the 403 half)"
    );

    // The roles wire agrees (the ADD488 identical-answer contract): the
    // wire serves the seat row for the member and nothing for the stranger.
    let wire = resolve_roles_wire(&tx, SUB).await.expect("roles wire");
    assert!(
        wire.membership.iter().any(|m| m.workspace_id == ws_id),
        "the roles wire must serve the seat row for W (headerless too)"
    );
}
