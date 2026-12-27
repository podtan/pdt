//! THE ACCESS EXPLAINER's COVERAGE (pdt v0.3.87 — nghr a7f909b5, Kavosh
//! #551: the #671/4e121dd1 class's THIRD face — the directory walk was
//! request-store-bound and the floor caveat fired only when a band entry
//! happened to be `token_only`).
//!
//! THE SPECIMEN (live, 08:02:52Z, first-hand at the finder's leaf): PDT
//! record #38 (org/[]/internal) answered `viewer_count 1 · caveats []`
//! while the CALLER — admitted by the explainer's own View gate — read
//! the row 200: a viewer the instrument PROVES and omits, silently. The
//! leaf's directory is EMPTY (0 rows); the population lives at the
//! PARENT. v0.3.83 chained the BAND GROUPS up the tree; the directory
//! never was.
//!
//! THE CURE, TWO LEGS:
//!   (a) THE DIRECTORY WALK IS CHAINED — `build_candidate_universe` walks
//!       the request store AND every ancestor store (the same
//!       `tree_ancestor_chain` oracle; never a sibling);
//!   (b) THE FLOOR CAVEAT IS UNCONDITIONAL FOR team/org — the disclosure
//!       follows the row's own visibility, never the band's shape; a
//!       capped walk names its cap.
//!
//! Run: cargo test --features sqlite-backend --test access_explainer_coverage_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::collections::HashMap;
use std::path::PathBuf;

use pdt::models::{
    AdoptAssetRequest, AuthContext, CreateAssetRequest, CreateRelationRequest, RelationType,
};
use pdt::repository::traits::AssetRepository;
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::service::{AssetService, DirectoryService, RelationService, Services};
use pdt::tenant::TenantPoolManager;
use pep::cedar::{CedarAuthorizer, CedarConfig};

const CREATOR: &str = "coverage-creator-sub";
/// A directory row that lives ONLY at the PARENT — the walk's positive
/// discriminator (a candidate the store-bound walk could never see).
const PARENT_ONLY: &str = "parent-only-directory-sub";
/// A directory row that lives ONLY at the SIBLING — the negative one.
const SIBLING_ONLY: &str = "sibling-only-directory-sub";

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
        include_str!("../migrations/sqlite/005_asset_last_activity_at.sql"),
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

struct Topology {
    dir: PathBuf,
    pool: TenantPoolManager,
    parent_id: String,
    leaf_id: String,
    sibling_id: String,
    /// The ORG record at the LEAF, created by CREATOR — the specimen's
    /// shape (visibility org, no band entries).
    record_id: String,
    /// The PUBLIC · GRANDFATHERED (unbanded) · PRIVATE records at the same
    /// leaf — f2d26464's fixture (the FOURTH face): the open classes the
    /// v0.3.87 word list never named, and the one complete universe.
    public_id: String,
    grandfathered_id: String,
    private_id: String,
}

/// ROOT (global) store: the instance assets + the has_instance edges.
/// PARENT store: ONE directory row (PARENT_ONLY). SIBLING store: ONE
/// directory row (SIBLING_ONLY). LEAF store: NO directory rows + the org
/// record by CREATOR — the live estate's mailbox-leaf shape (the leaf's
/// own directory is empty; the population lives at the parent).
async fn topology() -> Topology {
    let dir = std::env::temp_dir().join(format!(
        "pdt_explainer_coverage_it_{}",
        uuid::Uuid::new_v4()
    ));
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
                provenance: "explainer coverage fixture".to_string(),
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

    // The two directory rows, each in ONE non-leaf store.
    for (store, sub) in [
        (Some(&parent_id), PARENT_ONLY),
        (Some(&sibling_id), SIBLING_ONLY),
    ] {
        let svcs = pool
            .get_services(store.map(String::as_str))
            .await
            .expect("store services");
        DirectoryService::upsert(
            &svcs,
            sub,
            pdt::models::UpsertDirectoryRequest {
                name: Some(format!("{sub} person")),
                email: None,
                kind: Some("human".to_string()),
                role: None,
            },
            "system",
        )
        .await
        .expect("directory row");
    }

    // The org record at the LEAF — NO band entries (the specimen's shape:
    // the caveat's pre-cure trigger never fires).
    let leaf = pool
        .get_services(Some(&leaf_id))
        .await
        .expect("leaf services");
    let record = AssetService::create(
        &leaf,
        CreateAssetRequest {
            title: "the org record".to_string(),
            content: Some("body".to_string()),
            tags: vec![pdt::models::AddTagRequest {
                category: "type".to_string(),
                value: "issue".to_string(),
            }],
            metadata: HashMap::new(),
            auth_context: Some(AuthContext {
                visibility: "org".to_string(),
                owner_groups: Vec::new(),
                confidentiality: "internal".to_string(),
            }),
        },
        CREATOR,
        &[],
        None,
        None,
    )
    .await
    .expect("the org record at the leaf");
    let mk = |title: &str, band: Option<AuthContext>| CreateAssetRequest {
        title: title.to_string(),
        content: Some("body".to_string()),
        tags: vec![pdt::models::AddTagRequest {
            category: "type".to_string(),
            value: "issue".to_string(),
        }],
        metadata: HashMap::new(),
        auth_context: band,
    };
    let band = |visibility: &str| AuthContext {
        visibility: visibility.to_string(),
        owner_groups: Vec::new(),
        confidentiality: "internal".to_string(),
    };
    let public = AssetService::create(
        &leaf,
        mk("the public record", Some(band("public"))),
        CREATOR,
        &[],
        None,
        None,
    )
    .await
    .expect("the public record at the leaf");
    // The grandfathered state is LEGACY-only: a band-less API create composes
    // the ruled default on the wire (the 0e583f06 guard), and even the
    // repository binds a None band to '' (the born-empty `invalid` form).
    // The legacy row is INSERTED with NULL band columns — the shape the
    // pre-Cedar estate actually holds (kavosh: "legacy-only").
    let grandfathered_id = uuid::Uuid::new_v4().to_string();
    {
        let leaf_db = sqlx::sqlite::SqlitePool::connect(&format!(
            "sqlite://{}",
            dir.join(&parent_id).join(&leaf_id).join("pdt.db").display()
        ))
        .await
        .expect("leaf db");
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, last_activity_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, 'body', ?, ?, NULL, ?, ?, NULL, NULL, NULL, NULL)",
        )
        .bind(&grandfathered_id)
        .bind("the grandfathered record")
        .bind(&now)
        .bind(&now)
        .bind(CREATOR)
        .bind(CREATOR)
        .execute(&leaf_db)
        .await
        .expect("the legacy unbanded row");
        leaf_db.close().await;
    }
    let grandfathered = leaf
        .assets()
        .get_by_id(&grandfathered_id)
        .await
        .expect("the grandfathered record at the leaf");
    assert!(
        grandfathered.auth_context.is_none(),
        "the fixture's precondition: an unbanded row (the legacy shape)"
    );
    let private = AssetService::create(
        &leaf,
        mk("the private record", Some(band("private"))),
        CREATOR,
        &[],
        None,
        None,
    )
    .await
    .expect("the private record at the leaf");

    Topology {
        dir,
        pool,
        parent_id,
        leaf_id,
        sibling_id,
        record_id: record.id,
        public_id: public.id,
        grandfathered_id: grandfathered.id,
        private_id: private.id,
    }
}

/// (a) THE DIRECTORY WALK IS CHAINED: the PARENT's directory row is a
/// candidate at the leaf (its own directory is EMPTY — the population
/// lives at the parent); the SIBLING's never is.
#[tokio::test]
async fn the_directory_walk_chains_to_the_ancestors_and_never_to_a_sibling() {
    let t = topology().await;
    let leaf = t
        .pool
        .get_services(Some(&t.leaf_id))
        .await
        .expect("leaf services");

    // The fixture's own precondition — the leaf's directory is EMPTY and
    // the parent's is not (the live estate's shape).
    let (leaf_rows, _) = DirectoryService::list(&leaf, 10, None)
        .await
        .expect("leaf directory");
    assert!(
        leaf_rows.is_empty(),
        "the leaf's directory is EMPTY: {leaf_rows:?}"
    );
    let parent = t
        .pool
        .get_services(Some(&t.parent_id))
        .await
        .expect("parent services");
    let (parent_rows, _) = DirectoryService::list(&parent, 10, None)
        .await
        .expect("parent directory");
    assert_eq!(
        parent_rows.len(),
        1,
        "the parent holds the population: {parent_rows:?}"
    );

    let (ancestor_ids, known) = pdt::cedar::enforcement::tree_ancestor_chain(&t.pool, &t.leaf_id);
    assert!(known, "the leaf is in the provisioning tree");
    let mut ancestors = Vec::new();
    for id in &ancestor_ids {
        ancestors.push(
            t.pool
                .get_services(Some(id))
                .await
                .expect("ancestor services"),
        );
    }
    let record = leaf.assets().get_by_id(&t.record_id).await.expect("record");
    let (candidates, truncated) =
        pdt::handlers::assets::build_candidate_universe(&leaf, &record, &ancestors)
            .await
            .expect("universe");
    assert!(!truncated, "a two-row walk never truncates");
    let subs: Vec<&str> = candidates.iter().map(|(s, _, _)| s.as_str()).collect();
    eprintln!("UNIVERSE at the empty-directory leaf: {subs:?}");
    assert!(
        subs.contains(&PARENT_ONLY),
        "the PARENT's directory row is a candidate at the leaf (the chained walk): {subs:?}"
    );
    assert!(
        !subs.contains(&SIBLING_ONLY),
        "the SIBLING's directory row is NEVER a candidate: {subs:?}"
    );
    assert!(
        subs.contains(&CREATOR),
        "the creator is always a candidate: {subs:?}"
    );
    let _ = std::fs::remove_dir_all(&t.dir);
}

/// (b) THE FLOOR CAVEAT IS UNCONDITIONAL FOR team/org: the org record —
/// with NO band entries at all (the pre-cure trigger never fires) —
/// carries the floor caveat on the wire, and a capped walk names its cap.
/// The pre-cure wire answered `caveats: []` here (Kavosh's specimen).
#[tokio::test]
async fn the_floor_caveat_is_unconditional_for_team_and_org() {
    let t = topology().await;
    let leaf = t
        .pool
        .get_services(Some(&t.leaf_id))
        .await
        .expect("leaf services");
    let tx = pdt::cedar::enforcement::TenantState {
        services: leaf,
        authorizer: Some(std::sync::Arc::new(test_authorizer())),
        instance_id: Some(t.leaf_id.clone()),
        pool: t.pool.clone(),
    };
    let json = pdt::handlers::assets::get_asset_access(
        tx,
        pdt::auth::AuthenticatedUser {
            user_id: CREATOR.to_string(),
            username: None,
            email: None,
            claims_extra: None,
        },
        axum::extract::Path(t.record_id.clone()),
    )
    .await
    .expect("the explainer answers its own creator");
    let report = json.0;
    eprintln!(
        "REPORT: {}",
        serde_json::to_string_pretty(&report).expect("serializes")
    );
    assert!(
        !report.caveats.is_empty(),
        "an org row ALWAYS carries the floor caveat — the pre-cure `caveats: []` is the defect: {:?}",
        report.caveats
    );
    assert!(
        report
            .caveats
            .iter()
            .any(|c| c.contains("team/org visibility admits viewers")),
        "the caveat names the base arms (the disclosure follows the row's own visibility): {:?}",
        report.caveats
    );
    assert!(
        report.unenumerable.is_empty(),
        "the fixture carries NO token_only band entry — the pre-cure trigger never fires: {:?}",
        report.unenumerable
    );
    let _ = std::fs::remove_dir_all(&t.dir);
}

/// ★ THE DISCLOSURE FOLLOWS THE UNIVERSE'S COVERAGE (nghr f2d26464 — the
/// FOURTH face; the PM's draft ruling, the CPO's ratification): the floor
/// caveat fires for EVERY mode except `private` — a PUBLIC record and an
/// unbanded GRANDFATHERED record at the same empty-directory leaf (rbac.cedar's
/// every-authenticated-principal arms) carry it, each naming its own
/// admitting class; the PRIVATE record (the creator-only universe — the one
/// complete case) carries NO floor caveat. The v0.3.87 wire answered
/// `viewer_count 2 · caveats: []` for the public record (Kavosh's from-tag
/// probe, 12:15:52Z).
#[tokio::test]
async fn the_floor_caveat_follows_the_universe_coverage_for_every_mode_except_private() {
    let t = topology().await;
    let leaf = t
        .pool
        .get_services(Some(&t.leaf_id))
        .await
        .expect("leaf services");
    for (id, mode, marker) in [
        (
            &t.public_id,
            "public",
            "public visibility admits EVERY authenticated principal",
        ),
        (
            &t.grandfathered_id,
            "grandfathered",
            "unbanded (grandfathered) row is open to EVERY authenticated principal",
        ),
    ] {
        let tx = pdt::cedar::enforcement::TenantState {
            services: leaf.clone(),
            authorizer: Some(std::sync::Arc::new(test_authorizer())),
            instance_id: Some(t.leaf_id.clone()),
            pool: t.pool.clone(),
        };
        let json = pdt::handlers::assets::get_asset_access(
            tx,
            pdt::auth::AuthenticatedUser {
                user_id: CREATOR.to_string(),
                username: None,
                email: None,
                claims_extra: None,
            },
            axum::extract::Path(id.clone()),
        )
        .await
        .expect("the explainer answers its own creator");
        let report = json.0;
        eprintln!(
            "REPORT[{mode}]: {}",
            serde_json::to_string_pretty(&report).expect("serializes")
        );
        assert_eq!(report.mode, mode, "the report names its own mode");
        assert!(
            report.caveats.iter().any(|c| c.contains(marker)),
            "a {mode} record at the empty leaf carries the floor caveat naming its admitting class — the v0.3.87 `caveats: []` is the defect: {:?}",
            report.caveats
        );
        assert!(
            report
                .caveats
                .iter()
                .any(|c| c.contains("treat viewer_count as a lower bound")),
            "the floor is stated in the instrument's own words: {:?}",
            report.caveats
        );
    }
    // THE ONE COMPLETE UNIVERSE: the creator-only PRIVATE record carries no
    // floor caveat (the instance-admins bypass its named, bounded residual).
    let tx = pdt::cedar::enforcement::TenantState {
        services: leaf.clone(),
        authorizer: Some(std::sync::Arc::new(test_authorizer())),
        instance_id: Some(t.leaf_id.clone()),
        pool: t.pool.clone(),
    };
    let json = pdt::handlers::assets::get_asset_access(
        tx,
        pdt::auth::AuthenticatedUser {
            user_id: CREATOR.to_string(),
            username: None,
            email: None,
            claims_extra: None,
        },
        axum::extract::Path(t.private_id.clone()),
    )
    .await
    .expect("the explainer answers its own creator");
    let report = json.0;
    assert_eq!(report.mode, "private");
    assert!(
        !report
            .caveats
            .iter()
            .any(|c| c.contains("treat viewer_count as a lower bound")),
        "the creator-only universe is complete — NO floor caveat: {:?}",
        report.caveats
    );
    let _ = std::fs::remove_dir_all(&t.dir);
}
