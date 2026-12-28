//! THE AUTHZ-MODE IT GATES (c8ad40e3, spec of record e93272a6 §9) — the
//! per-workspace authz mode (`idp|pdt|merge`), the nearest-tag-wins
//! resolution, the roles-wire mode field, and the platform-wide-group
//! scope guard.
//!
//! Acceptance pins:
//! (a) workspace tagged `pdt` + token carrying idm_all_accounts → ZERO
//!     idp-derived visibility (the token groups contribute nothing);
//! (b) tagged `merge` → the union (byte-parity with the pre-mode bytes);
//! (c) tagged `idp` → the token groups ONLY (plt-agents rides — the
//!     golden effective_groups comparison);
//! (d) platform-wide grant from a non-owning workspace → loud refusal
//!     under `enforce`, recorded-not-refused under `log` (the audit row
//!     is the evidence leg); the owning workspace's own forms pass;
//! (e) the Dec-7 manual test path (team → member → share → list) stays
//!     green — pinned by chain_walk_it + team_visibility_it (untouched).
//! Plus: nearest-tag-wins inheritance · untagged default (warn-once is
//! unit-pinned in enforcement.rs) · roles wire carries authz_mode ·
//! ROOT-plane union regression.
//!
//! Run: cargo test --features sqlite-backend --test authz_mode_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::collections::HashMap;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use pdt::cedar::authz_mode::{entry_is_platform_wide, AuthzMode};
use pdt::cedar::enforcement::{
    resolve_instance_authz, resolve_instance_authz_chained, resolve_roles_wire, ResolvedAuthz,
    TenantState,
};
use pdt::models::{
    AddTagRequest, AdoptAssetRequest, AuthContext, CreateAssetRequest, CreateRelationRequest,
    RelationType,
};
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::service::{AssetService, GroupService, RelationService, Services};
use pdt::tenant::TenantPoolManager;

const SUB: &str = "11111111-2222-3333-4444-555555555555";

/// The IdP token claim set the acceptance matrix speaks about: the
/// platform-wide leak forms + the plt-agents rider (spec §9 (a)/(c)).
fn idp_claims_groups() -> Vec<String> {
    vec![
        "idm_all_accounts@idp.tanbal.ir".to_string(),
        "plt-agents@idp.tanbal.ir".to_string(),
    ]
}

fn make_claims(groups: Vec<String>) -> pep::oidc::types::JwtClaims {
    let mut extra = HashMap::new();
    extra.insert(
        "groups".to_string(),
        serde_json::Value::Array(groups.into_iter().map(serde_json::Value::String).collect()),
    );
    pep::oidc::types::JwtClaims {
        sub: SUB.to_string(),
        iss: "https://idp.tanbal.ir".to_string(),
        aud: None,
        exp: 9999999999,
        iat: None,
        email: Some(format!("{SUB}@example.com")),
        name: None,
        preferred_username: None,
        extra,
    }
}

/// A unique scratch instances-dir under the OS temp root — removed at the
/// end of each test (no stray state, ever; the 0182ee44 teardown law).
struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pdt-authzmode-{}-{}",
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

/// The two-node topology: workspace (ancestor) + leaf, the production
/// tocpi parent→child edge form, both stores provisioned. `ws_tags` /
/// `leaf_tags` land on the ROOT-store instance assets (the mode/guard
/// tags the walk reads).
async fn setup_topology(
    ws_tags: Vec<AddTagRequest>,
    leaf_tags: Vec<AddTagRequest>,
) -> (ScratchDir, TenantPoolManager, String, String) {
    let temp = ScratchDir::new("topo");
    let global = setup_services().await;
    let pool = TenantPoolManager::new(global.clone(), temp.to_path_buf(), vec![]);

    let ws_id = uuid::Uuid::new_v4().to_string();
    let leaf_id = uuid::Uuid::new_v4().to_string();

    // The workspace asset: type=workspace (the INSTANCE_FAMILY form) +
    // the caller's tags.
    let mut ws_tag_set = vec![AddTagRequest {
        category: "type".to_string(),
        value: "workspace".to_string(),
    }];
    ws_tag_set.extend(ws_tags);
    AssetService::adopt(
        &global,
        &ws_id,
        AdoptAssetRequest {
            title: format!("workspace {ws_id}"),
            content: None,
            tags: ws_tag_set,
            metadata: Default::default(),
            auth_context: None,
            provenance: "authz_mode_it fixture — the workspace instance asset".to_string(),
        },
        "system",
    )
    .await
    .expect("workspace asset");

    // The leaf asset: type=instance + the caller's tags.
    let mut leaf_tag_set = vec![AddTagRequest {
        category: "type".to_string(),
        value: "instance".to_string(),
    }];
    leaf_tag_set.extend(leaf_tags);
    AssetService::adopt(
        &global,
        &leaf_id,
        AdoptAssetRequest {
            title: format!("leaf {leaf_id}"),
            content: None,
            tags: leaf_tag_set,
            metadata: Default::default(),
            auth_context: None,
            provenance: "authz_mode_it fixture — the leaf instance asset".to_string(),
        },
        "system",
    )
    .await
    .expect("leaf asset");

    // The production tocpi edge form: Workspace--has_instance-->Leaf
    // (PARENT→CHILD — the direction law, 80bf2bf1).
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
    .expect("parent edge");

    pool.provision_instance(&ws_id, None)
        .await
        .expect("ws store");
    pool.provision_instance(&leaf_id, Some(&ws_id))
        .await
        .expect("leaf store");

    (temp, pool, ws_id, leaf_id)
}

/// A PDT-native team in the LEAF store (the native half of the matrix).
async fn seed_native_team(pool: &TenantPoolManager, leaf_id: &str, name: &str) {
    let leaf = pool
        .get_services(Some(leaf_id))
        .await
        .expect("leaf services");
    let group = GroupService::create(&leaf, name, "the native team", "system")
        .await
        .expect("native group");
    GroupService::add_member(&leaf, &group.id, SUB, "system")
        .await
        .expect("native member");
}

async fn leaf_tx(pool: &TenantPoolManager, leaf_id: &str) -> TenantState {
    let leaf = pool
        .get_services(Some(leaf_id))
        .await
        .expect("leaf services");
    TenantState {
        services: leaf,
        authorizer: None,
        instance_id: Some(leaf_id.to_string()),
        pool: pool.clone(),
    }
}

// ───────────────────────── acceptance (a): tagged pdt ─────────────────────────

/// (a) workspace tagged `pdt` + token carrying idm_all_accounts → ZERO
/// idp-derived visibility: the effective groups are the NATIVE rows only.
#[tokio::test]
async fn tagged_pdt_zero_idp_derived_visibility() {
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_mode".to_string(),
            value: "pdt".to_string(),
        }],
        vec![],
    )
    .await;
    seed_native_team(&pool, &leaf_id, "tarrah-team").await;

    let tx = leaf_tx(&pool, &leaf_id).await;
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(idp_claims_groups()))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");

    assert_eq!(
        resolved.effective_groups,
        vec!["tarrah-team".to_string()],
        "pdt mode: the token groups (idm_all_accounts, plt-agents) contribute NOTHING to authz; got {:?}",
        resolved.effective_groups
    );
    // The native half is intact + the halves are carried for the wire.
    assert_eq!(resolved.native_groups, vec!["tarrah-team".to_string()]);
    assert_eq!(
        resolved.token_groups,
        vec![
            "idm_all_accounts@idp.tanbal.ir".to_string(),
            "plt-agents@idp.tanbal.ir".to_string()
        ]
    );
    // The native-keyed base arm is UNCHANGED by the mode.
    assert!(
        resolved.workspace_member,
        "native team row → workspace_member"
    );
}

// ───────────────────────── acceptance (b): tagged merge ─────────────────────────

/// (b) tagged `merge` → the UNION, deduped + sorted (byte-parity with the
/// pre-mode bytes).
#[tokio::test]
async fn tagged_merge_is_the_union() {
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_mode".to_string(),
            value: "merge".to_string(),
        }],
        vec![],
    )
    .await;
    seed_native_team(&pool, &leaf_id, "tarrah-team").await;

    let tx = leaf_tx(&pool, &leaf_id).await;
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(idp_claims_groups()))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");

    assert_eq!(
        resolved.effective_groups,
        vec![
            "idm_all_accounts@idp.tanbal.ir".to_string(),
            "plt-agents@idp.tanbal.ir".to_string(),
            "tarrah-team".to_string()
        ],
        "merge mode: the deterministic union (sorted, deduped)"
    );
}

// ───────────────────────── acceptance (c): tagged idp ─────────────────────────

/// (c) tagged `idp` → the token groups ONLY (plt-agents rides) — the
/// golden effective_groups comparison.
#[tokio::test]
async fn tagged_idp_token_groups_only() {
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_mode".to_string(),
            value: "idp".to_string(),
        }],
        vec![],
    )
    .await;
    seed_native_team(&pool, &leaf_id, "tarrah-team").await;

    let tx = leaf_tx(&pool, &leaf_id).await;
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(idp_claims_groups()))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");

    assert_eq!(
        resolved.effective_groups,
        vec![
            "idm_all_accounts@idp.tanbal.ir".to_string(),
            "plt-agents@idp.tanbal.ir".to_string()
        ],
        "idp mode: byte-parity with the IdP-driven posture — the token claim set, exactly"
    );
    // The native-keyed base arm still fires (the mode never touches it).
    assert!(resolved.workspace_member);
}

// ───────────────────────── nearest-tag-wins inheritance ─────────────────────────

/// The leaf is untagged; the WORKSPACE (ancestor) carries the tag — the
/// inheritance form governs the leaf's resolution.
#[tokio::test]
async fn nearest_tag_wins_inherits_from_the_ancestor() {
    // The tag on the WORKSPACE; the leaf untagged.
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_mode".to_string(),
            value: "pdt".to_string(),
        }],
        vec![],
    )
    .await;
    seed_native_team(&pool, &leaf_id, "tarrah-team").await;

    let tx = leaf_tx(&pool, &leaf_id).await;
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(idp_claims_groups()))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert_eq!(
        resolved.effective_groups,
        vec!["tarrah-team".to_string()],
        "the workspace's pdt tag governs its untagged leaf (carried-to-every-leaf inheritance)"
    );

    // The leaf's OWN tag beats the ancestor's (nearest wins).
    let (_temp2, pool2, _ws2, leaf2) = setup_topology(
        vec![AddTagRequest {
            category: "authz_mode".to_string(),
            value: "idp".to_string(),
        }],
        vec![AddTagRequest {
            category: "authz_mode".to_string(),
            value: "merge".to_string(),
        }],
    )
    .await;
    seed_native_team(&pool2, &leaf2, "tarrah-team").await;
    let tx2 = leaf_tx(&pool2, &leaf2).await;
    let resolved2 = resolve_instance_authz_chained(&tx2, &make_claims(idp_claims_groups()))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert_eq!(
        resolved2.effective_groups.len(),
        3,
        "the leaf's own merge tag beats the ancestor's idp tag"
    );
}

/// An UNKNOWN tag value → same as missing: the deployment default
/// (merge — the ship state), never a silent inherit and never an error.
#[tokio::test]
async fn unknown_tag_value_falls_to_the_default() {
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_mode".to_string(),
            value: "pdt-only".to_string(), // the typo class
        }],
        vec![],
    )
    .await;
    seed_native_team(&pool, &leaf_id, "tarrah-team").await;

    let tx = leaf_tx(&pool, &leaf_id).await;
    let resolved = resolve_instance_authz_chained(&tx, &make_claims(idp_claims_groups()))
        .await
        .expect("resolved — no unopenable ancestor in this fixture");
    assert_eq!(
        resolved.effective_groups.len(),
        3,
        "unknown value → the deployment default (merge = the union); got {:?}",
        resolved.effective_groups
    );
}

// ───────────────────────── the roles wire ─────────────────────────

/// The roles wire carries the chain-resolved authz_mode (spec §3).
#[tokio::test]
async fn roles_wire_carries_authz_mode() {
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_mode".to_string(),
            value: "pdt".to_string(),
        }],
        vec![],
    )
    .await;

    let tx = leaf_tx(&pool, &leaf_id).await;
    let answer = resolve_roles_wire(&tx, SUB).await.expect("roles wire");
    assert_eq!(
        answer.authz_mode, "pdt",
        "the wire serves the chain-resolved mode string"
    );

    // ROOT-plane (no instance context) → the deployment default.
    let root = TenantState {
        services: pool.global().clone(),
        authorizer: None,
        instance_id: None,
        pool: pool.clone(),
    };
    let root_answer = resolve_roles_wire(&root, SUB).await.expect("root wire");
    assert_eq!(
        root_answer.authz_mode, "merge",
        "ROOT-plane serves the deployment default (the ship state)"
    );
}

// ───────────────────────── ROOT-plane union regression ─────────────────────────

/// ROOT-plane keeps TODAY's union semantics (the mode is PER WORKSPACE by
/// ruling — the leaf-local resolver has no workspace context).
#[tokio::test]
async fn root_plane_keeps_the_union() {
    let services = setup_services().await;
    let resolved = resolve_instance_authz(
        &services,
        &make_claims(vec![
            "plt-agents@idp.tanbal.ir".to_string(),
            "local-team".to_string(),
        ]),
    )
    .await;
    // The native half is empty (no group rows in this fresh store) — the
    // union is exactly the token set (sorted, deduped); the pre-mode bytes.
    assert_eq!(
        resolved.effective_groups,
        vec![
            "local-team".to_string(),
            "plt-agents@idp.tanbal.ir".to_string()
        ],
        "ROOT-plane union semantics unchanged"
    );
    assert_eq!(resolved.token_groups, resolved.effective_groups);
    assert!(resolved.native_groups.is_empty());
}

// ───────────────────────── acceptance (d): the scope guard ─────────────────────────

/// (d) enforce: a platform-wide grant from a non-owning workspace → the
/// loud refusal (422 class); the owning forms pass.
#[tokio::test]
async fn scope_guard_enforce_refuses_platform_wide_grants() {
    let (_temp, pool, ws_id, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_scope_guard".to_string(),
            value: "enforce".to_string(),
        }],
        vec![],
    )
    .await;
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");

    // The platform-wide form from the LEAF (non-owning) → refused.
    let err = pdt::service::scope_guard::enforce_scope_guard(
        Some(&leaf),
        &pool,
        Some(&leaf_id),
        SUB,
        "create_group",
        &["plt-agents@idp.tanbal.ir".to_string()],
    )
    .await;
    let refusal = matches!(
        err,
        Err(pdt::error::ApiError::ScopeGuardRefusal(ref msg)) if msg.contains("plt-agents@idp.tanbal.ir")
    );
    assert!(
        refusal,
        "enforce refuses the platform-wide mirror from a non-owning workspace; got {err:?}"
    );

    // The workspace's OWN scoped form → passes even under enforce.
    let owned = format!("ws-{leaf_id}-editors");
    pdt::service::scope_guard::enforce_scope_guard(
        Some(&leaf),
        &pool,
        Some(&leaf_id),
        SUB,
        "create_group",
        &[owned],
    )
    .await
    .expect("the owning workspace's own scoped form passes");

    // The workspace ITSELF as the acting context owns its namespace too.
    let ws = pool.get_services(Some(&ws_id)).await.expect("ws services");
    pdt::service::scope_guard::enforce_scope_guard(
        Some(&ws),
        &pool,
        Some(&ws_id),
        SUB,
        "create_group",
        &[format!("ws-{ws_id}-editors")],
    )
    .await
    .expect("the workspace's own namespace passes from the workspace context");

    // Bare-UUID + raw-sub forms pass untouched (the disclosed v1 boundary).
    pdt::service::scope_guard::enforce_scope_guard(
        Some(&leaf),
        &pool,
        Some(&leaf_id),
        SUB,
        "create_group",
        &["9f2a3bed-cf29-470b-80b3-f2ccf22b117c".to_string()],
    )
    .await
    .expect("bare-UUID entries pass (the disclosed v1 boundary)");
}

/// (d) log: the same grant is RECORDED (warn + the audit row) and NOT
/// refused — the flip-decision evidence leg.
#[tokio::test]
async fn scope_guard_log_records_without_refusing() {
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_scope_guard".to_string(),
            value: "log".to_string(),
        }],
        vec![],
    )
    .await;
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");

    pdt::service::scope_guard::enforce_scope_guard(
        Some(&leaf),
        &pool,
        Some(&leaf_id),
        SUB,
        "create_group",
        &["idm_all_accounts@idp.tanbal.ir".to_string()],
    )
    .await
    .expect("log mode refuses nothing");

    // The audit row is the evidence (action=scope_guard_refusal).
    let (rows, _) = leaf
        .audit()
        .list(
            Some("authz_scope_guard"),
            Some(&leaf_id),
            None,
            Some("scope_guard_refusal"),
            50,
            None,
        )
        .await
        .expect("audit list");
    assert_eq!(
        rows.len(),
        1,
        "the log-mode event lands exactly one audit row"
    );
    let changes = &rows[0].changes;
    assert_eq!(changes["surface"], "create_group");
    assert_eq!(changes["verdict"], "logged-not-refused");
    assert_eq!(changes["entry"], "idm_all_accounts@idp.tanbal.ir");
}

/// The guard posture inherits nearest-tag-wins too: the workspace pinned
/// `off` keeps the leaf inert even when the deployment default is log.
#[tokio::test]
async fn scope_guard_off_is_inert() {
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_scope_guard".to_string(),
            value: "off".to_string(),
        }],
        vec![],
    )
    .await;
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");

    pdt::service::scope_guard::enforce_scope_guard(
        Some(&leaf),
        &pool,
        Some(&leaf_id),
        SUB,
        "create_group",
        &["plt-agents@idp.tanbal.ir".to_string()],
    )
    .await
    .expect("off is inert");

    // And no audit row (the guard never evaluated).
    let (rows, _) = leaf
        .audit()
        .list(Some("authz_scope_guard"), None, None, None, 50, None)
        .await
        .expect("audit list");
    assert!(rows.is_empty(), "off writes no guard audit rows");
}

/// The idp_group_scope tag on the workspace asset grants the named
/// platform-wide forms to THAT workspace only.
#[tokio::test]
async fn idp_group_scope_tag_grants_ownership() {
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_scope_guard".to_string(),
            value: "enforce".to_string(),
        }],
        vec![AddTagRequest {
            category: "idp_group_scope".to_string(),
            value: "plt-agents@idp.tanbal.ir".to_string(),
        }],
    )
    .await;
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");

    // The scoped form passes FROM THIS workspace...
    pdt::service::scope_guard::enforce_scope_guard(
        Some(&leaf),
        &pool,
        Some(&leaf_id),
        SUB,
        "create_group",
        &["plt-agents@idp.tanbal.ir".to_string()],
    )
    .await
    .expect("the idp_group_scope tag grants ownership");

    // ...but a DIFFERENT platform-wide form still refuses.
    let err = pdt::service::scope_guard::enforce_scope_guard(
        Some(&leaf),
        &pool,
        Some(&leaf_id),
        SUB,
        "create_group",
        &["idm_all_accounts@idp.tanbal.ir".to_string()],
    )
    .await;
    assert!(matches!(
        err,
        Err(pdt::error::ApiError::ScopeGuardRefusal(_))
    ));
}

// ───────────────────────── unit-adjacent pins ─────────────────────────

/// The platform-wide detection + the mode vocabulary (the wire contract).
#[test]
fn platform_wide_forms_and_mode_vocabulary() {
    assert!(entry_is_platform_wide("plt-agents@idp.tanbal.ir"));
    assert!(entry_is_platform_wide("mem-a860941e@idp.tanbal.ir"));
    assert!(!entry_is_platform_wide("tarrah-team"));
    assert!(!entry_is_platform_wide("ws-4b31ec2d-editors"));
    assert_eq!(AuthzMode::parse("idp").map(|m| m.as_str()), Some("idp"));
    assert_eq!(AuthzMode::parse("pdt").map(|m| m.as_str()), Some("pdt"));
    assert_eq!(AuthzMode::parse("merge").map(|m| m.as_str()), Some("merge"));
    assert_eq!(AuthzMode::parse("Merge"), None, "case-sensitive wire form");
}

/// The birth-band machinery is UNCHANGED by the mode work: a bandless
/// request births honest-private (the ca989667 birth cure), an explicit
/// band stamps verbatim.
#[tokio::test]
async fn birth_band_shapes_unchanged() {
    let (_temp, pool, _ws, leaf_id) = setup_topology(
        vec![AddTagRequest {
            category: "authz_mode".to_string(),
            value: "pdt".to_string(),
        }],
        vec![],
    )
    .await;
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let created = AssetService::create(
        &leaf,
        CreateAssetRequest {
            title: "bandless doc".to_string(),
            content: Some("body".to_string()),
            tags: vec![AddTagRequest {
                category: "asset_type".to_string(),
                value: "document".to_string(),
            }],
            metadata: HashMap::new(),
            auth_context: None,
        },
        SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("bandless create");
    assert_eq!(
        created.auth_context.as_ref().map(|a| a.visibility.as_str()),
        Some("private"),
        "the bandless birth stamps honest-private (the ca989667 birth cure — unchanged)"
    );
    // An explicit band stamps verbatim (AuthContext shape unchanged).
    let banded = AssetService::create(
        &leaf,
        CreateAssetRequest {
            title: "banded doc".to_string(),
            content: Some("body".to_string()),
            tags: vec![AddTagRequest {
                category: "asset_type".to_string(),
                value: "document".to_string(),
            }],
            metadata: HashMap::new(),
            auth_context: Some(AuthContext {
                visibility: "private".to_string(),
                owner_groups: vec!["tarrah-team".to_string()],
                confidentiality: String::new(),
            }),
        },
        SUB,
        &[],
        None,
        None,
    )
    .await
    .expect("banded create");
    assert_eq!(
        banded.auth_context.as_ref().map(|a| a.visibility.as_str()),
        Some("private")
    );
    assert_eq!(
        banded.auth_context.as_ref().map(|a| a.owner_groups.clone()),
        Some(vec!["tarrah-team".to_string()])
    );
}
