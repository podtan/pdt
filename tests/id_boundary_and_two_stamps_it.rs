//! THE ID BOUNDARY + THE SECOND STAMP (pdt v0.3.72 — ADD576 (a)'s companion
//! + ratified (c)), on a real in-memory sqlite store through the REAL
//! services: no mock can answer for the store.
//!
//! (1) RFC 4122 case normalization: an UPPERCASE UUID is the SAME asset on
//!     every id lane — reads, mutation getters, relation endpoints — and the
//!     stored rows carry the canonical lowercase form.
//! (2) Two stamps: a relation CREATE moves the parent's `last_activity_at`
//!     and NOTHING else; a pre-cut parent reads None before its first child
//!     (readers coalesce to updated_at); the bump is non-fatal when it has
//!     nothing to bump.

use std::collections::HashMap;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use pdt::models::{
    AdoptAssetRequest, CreateAssetRequest, CreateRelationRequest, RelationType, UpdateAssetRequest,
};
use pdt::repository::traits::AssetRepository;
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::service::{AssetService, RelationService, Services};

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
        .expect("in-memory sqlite");
    sqlx::raw_sql(include_str!("../migrations/sqlite/001_initial.sql"))
        .execute(&pool)
        .await
        .expect("001");
    sqlx::raw_sql(include_str!(
        "../migrations/sqlite/004_asset_owner_groups_side_table.sql"
    ))
    .execute(&pool)
    .await
    .expect("failed to run owner-groups side-table migration (004)");
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("failed to run activity-column migration (005)");
    sqlx::raw_sql(include_str!("../migrations/sqlite/002_groups.sql"))
        .execute(&pool)
        .await
        .expect("002");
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

fn asset_req(title: &str) -> CreateAssetRequest {
    CreateAssetRequest {
        title: title.to_string(),
        content: Some("body".to_string()),
        tags: Vec::new(),
        metadata: HashMap::new(),
        auth_context: None,
    }
}

/// The migration is idempotent by construction: a second apply is a no-op
/// (every pool site calls it on every boot).
#[tokio::test]
async fn the_activity_column_migration_is_idempotent() {
    let pool = setup_sqlite().await;
    for _ in 0..2 {
        pdt::repository::ensure_last_activity_at_column(&pool)
            .await
            .expect("re-apply is a no-op");
    }
    let cols: Vec<(String,)> = sqlx::query_as("SELECT name FROM pragma_table_info('assets')")
        .fetch_all(&pool)
        .await
        .expect("pragma");
    assert_eq!(
        cols.iter().filter(|c| c.0 == "last_activity_at").count(),
        1,
        "exactly one activity column"
    );
}

#[tokio::test]
async fn an_uppercase_uuid_is_the_same_asset_on_every_id_lane() {
    let services = setup_services().await;
    let parent = AssetService::create(&services, asset_req("parent"), "tester", &[], None, None)
        .await
        .expect("create");
    let upper = parent.id.to_uppercase();
    assert_ne!(upper, parent.id, "the fixture must actually differ in case");

    // READ lane (resolve) and the STRICT getter (the mutations' path).
    let by_resolve = AssetService::resolve(&services, &upper)
        .await
        .expect("resolve");
    assert_eq!(by_resolve.id, parent.id, "resolve canonicalizes");
    let by_get = AssetService::get(&services, &upper)
        .await
        .expect("strict get");
    assert_eq!(by_get.id, parent.id, "the strict getter canonicalizes");

    // The MUTATION writes to the SAME row: the title read back by the
    // lowercase id is the one written through the uppercase id.
    let updated = AssetService::update(
        &services,
        &upper,
        UpdateAssetRequest {
            title: Some("parent (written uppercase)".to_string()),
            content: None,
            metadata: None,
        },
        "tester",
    )
    .await
    .expect("update through the uppercase id");
    assert_eq!(updated.id, parent.id);
    let reread = AssetService::get(&services, &parent.id)
        .await
        .expect("re-read");
    assert_eq!(reread.title, "parent (written uppercase)");

    // A non-UUID passes through UNCHANGED — the honest answers are unmoved.
    let err = AssetService::get(&services, "not-a-uuid")
        .await
        .expect_err("strict stays strict");
    assert!(matches!(err, pdt::error::ApiError::NotFound(_)), "{err:?}");
    let err = AssetService::resolve(&services, "not-a-uuid")
        .await
        .expect_err("422 stays 422");
    assert!(
        matches!(err, pdt::error::ApiError::MalformedId(_)),
        "{err:?}"
    );
}

/// KAVOSH 5dca7a0b (v0.3.85): adopt is the ONE id-carrying write — the lane
/// the v0.3.72 normalization missed. It stored its caller's id VERBATIM, so
/// an UPPERCASE-adopted row was reachable by the v0.3.83 LIKE prefix and
/// silently 404'd by v0.3.84's BINARY range while staying listed +
/// searchable (a 404 that reads as honest absence; the ambiguity verdict
/// itself moved with it). The cure is the same canonicalization every other
/// lane takes, at the service boundary: "every stored id is the canonical
/// form" holds by construction at the write.
#[tokio::test]
async fn an_uppercase_adopt_is_stored_canonical_and_stays_prefix_reachable() {
    let services = setup_services().await;
    let upper = "863CBAFF-1111-2222-3333-444444444444";
    let canonical = "863cbaff-1111-2222-3333-444444444444";
    let adopted = AssetService::adopt(
        &services,
        upper,
        AdoptAssetRequest {
            title: "k549 upper-adopt".to_string(),
            content: None,
            tags: Vec::new(),
            metadata: HashMap::new(),
            auth_context: None,
            provenance: "kavosh 5dca7a0b — the case-twin fixture".to_string(),
        },
        "tester",
    )
    .await
    .expect("adopt");
    assert_eq!(adopted.id, canonical, "the stored id is the canonical form");

    // No verbatim twin: the RAW getter (no service normalization) finds the
    // row ONLY under the canonical spelling.
    let err = services
        .assets()
        .get_by_id(upper)
        .await
        .expect_err("no uppercase-stored twin");
    assert!(matches!(err, pdt::error::ApiError::NotFound(_)), "{err:?}");
    let stored = services
        .assets()
        .get_by_id(canonical)
        .await
        .expect("the canonical row");
    assert_eq!(stored.id, canonical);

    // THE REGRESSION'S OWN HOLE, CLOSED: the hex-prefix lane reaches the row
    // (v0.3.84's BINARY range is correct now that the stored form is
    // canonical — the probe-side normalization was never the defect).
    let by_prefix = AssetService::resolve(&services, "863cbaff")
        .await
        .expect("the 8-hex prefix reaches the adopted row");
    assert_eq!(by_prefix.id, canonical);
    let matches = services
        .assets()
        .get_by_id_prefix("863cbaff")
        .await
        .expect("prefix scan");
    assert_eq!(matches.len(), 1, "exactly the canonical row: {matches:?}");

    // The duplicate bar sees through case: the same uuid in any spelling is
    // ONE row (before the cure a lowercase re-adopt created a case-twin —
    // the verdict itself moved).
    let err = AssetService::adopt(
        &services,
        canonical,
        AdoptAssetRequest {
            title: "the case twin".to_string(),
            content: None,
            tags: Vec::new(),
            metadata: HashMap::new(),
            auth_context: None,
            provenance: "kavosh 5dca7a0b — the duplicate-bar probe".to_string(),
        },
        "tester",
    )
    .await
    .expect_err("the duplicate bar refuses the case twin");
    assert!(matches!(err, pdt::error::ApiError::Conflict(_)), "{err:?}");
}

/// KAVOSH'S COLLECTIONS DATUM (2026-12-24, via rahnama): the collection's
/// OWN id lane was the last one the v0.3.72 normalization missed —
/// `CollectionService::get` called `collections().get_by_id` on the RAW
/// path string, so an UPPERCASE collection id 404'd while the asset lane's
/// uppercase GET resolved to the same row. The cure is at the SERVICE
/// boundary (the layer every collection handler crosses), so `get`,
/// `update` and `delete` all address one row through either case spelling.
#[tokio::test]
async fn an_uppercase_collection_id_is_the_same_collection_on_every_lane() {
    use pdt::models::{CreateCollectionRequest, UpdateCollectionRequest};
    use pdt::service::CollectionService;

    let services = setup_services().await;
    let created = CollectionService::create(
        &services,
        CreateCollectionRequest {
            name: "the collection".to_string(),
            description: Some("born lowercase".to_string()),
            tags: Vec::new(),
        },
        "tester",
    )
    .await
    .expect("create");
    let upper = created.id.to_uppercase();
    assert_ne!(
        upper, created.id,
        "the fixture must actually differ in case"
    );

    // GET — the lane the datum named.
    let by_upper = CollectionService::get(&services, &upper)
        .await
        .expect("the uppercase collection id resolves");
    assert_eq!(
        by_upper.id, created.id,
        "get canonicalizes the collection's own id"
    );

    // UPDATE — the same row is written through the uppercase id, and the
    // lowercase read sees the write.
    let updated = CollectionService::update(
        &services,
        &upper,
        UpdateCollectionRequest {
            name: Some("the collection (written uppercase)".to_string()),
            description: None,
        },
        "tester",
    )
    .await
    .expect("update through the uppercase id");
    assert_eq!(updated.id, created.id);
    let reread = CollectionService::get(&services, &created.id)
        .await
        .expect("re-read by the canonical id");
    assert_eq!(reread.name, "the collection (written uppercase)");

    // ADD ASSET / REMOVE ASSET (eb3f9b11) — the row's LAST two raw id lanes:
    // both took the collection id verbatim to the repository, so an
    // UPPERCASE id 404'd here while get/update/delete resolved. Through the
    // uppercase id the membership lands on the SAME row (the lowercase
    // read sees it) and leaves the same way. The row's id lanes are whole.
    let member = AssetService::create(&services, asset_req("member"), "tester", &[], None, None)
        .await
        .expect("member asset");
    CollectionService::add_asset(&services, &upper, &member.id, "tester")
        .await
        .expect("add through the uppercase collection id");
    let with_member = CollectionService::get(&services, &created.id)
        .await
        .expect("re-read by the canonical id");
    assert_eq!(
        with_member.asset_ids,
        vec![member.id.clone()],
        "the membership landed on the SAME row the lowercase id reads"
    );
    CollectionService::remove_asset(&services, &upper, &member.id, "tester")
        .await
        .expect("remove through the uppercase collection id");
    let without_member = CollectionService::get(&services, &created.id)
        .await
        .expect("re-read by the canonical id");
    assert!(
        without_member.asset_ids.is_empty(),
        "the membership left the SAME row: {:?}",
        without_member.asset_ids
    );
    // The UPPERCASE asset id on a LOWERCASE collection id — the other half
    // of the same lane — addresses the same membership.
    CollectionService::add_asset(&services, &created.id, &member.id.to_uppercase(), "tester")
        .await
        .expect("add through the uppercase asset id");
    let canonical_member = CollectionService::get(&services, &created.id)
        .await
        .expect("re-read by the canonical id");
    assert_eq!(
        canonical_member.asset_ids,
        vec![member.id.clone()],
        "the stored asset id is the CANONICAL one"
    );
    CollectionService::remove_asset(&services, &upper, &member.id.to_uppercase(), "tester")
        .await
        .expect("remove through both uppercase ids");

    // DELETE — through the uppercase id; the row is gone for BOTH spellings.
    CollectionService::delete(&services, &upper, "tester")
        .await
        .expect("delete through the uppercase id");
    for id in [&created.id, upper.as_str()] {
        let err = CollectionService::get(&services, id)
            .await
            .expect_err("deleted is absent under either spelling");
        assert!(matches!(err, pdt::error::ApiError::NotFound(_)), "{err:?}");
    }

    // A non-UUID passes through UNCHANGED — the honest answer is unmoved.
    let err = CollectionService::get(&services, "not-a-uuid")
        .await
        .expect_err("a non-uuid stays absent");
    assert!(matches!(err, pdt::error::ApiError::NotFound(_)), "{err:?}");
}

#[tokio::test]
async fn relation_endpoints_are_stored_canonical_and_the_parent_gets_the_second_stamp() {
    let services = setup_services().await;
    let parent = AssetService::create(&services, asset_req("parent"), "tester", &[], None, None)
        .await
        .expect("parent");
    let child = AssetService::create(&services, asset_req("child"), "tester", &[], None, None)
        .await
        .expect("child");

    // Pre-cut shape: no child activity yet → the stamp is ABSENT, never a
    // fabricated copy of updated_at (readers coalesce).
    let before = AssetService::get(&services, &parent.id)
        .await
        .expect("parent");
    assert!(
        before.last_activity_at.is_none(),
        "no activity before the first child"
    );

    // UPPERCASE endpoints on the write: the row lands canonical.
    let rel = RelationService::create(
        &services,
        CreateRelationRequest {
            from_asset_id: parent.id.to_uppercase(),
            to_asset_id: child.id.to_uppercase(),
            relation_type: RelationType::Contains,
            metadata: HashMap::new(),
        },
        "tester",
    )
    .await
    .expect("relation create");
    assert_eq!(rel.from_asset_id, parent.id, "from-asset stored canonical");
    assert_eq!(rel.to_asset_id, child.id, "to-asset stored canonical");

    // THE SECOND STAMP: the parent's activity clock moved, its content
    // clock did not; the child's clocks did not move at all.
    let after = AssetService::get(&services, &parent.id)
        .await
        .expect("parent after");
    assert!(
        after.last_activity_at.is_some(),
        "the parent's activity clock moved"
    );
    assert_eq!(
        after.updated_at, before.updated_at,
        "the parent's CONTENT clock is untouched by a child landing"
    );
    let kid = AssetService::get(&services, &child.id)
        .await
        .expect("child after");
    assert!(
        kid.last_activity_at.is_none(),
        "the to-asset is not the parent"
    );
    assert_eq!(kid.updated_at, child.updated_at);

    // The graph reads the canonical row through either spelling.
    let rels = RelationService::get_asset_relations(&services, &parent.id.to_uppercase())
        .await
        .expect("relations");
    assert_eq!(rels.len(), 1);
    assert_eq!(rels[0].to_asset_id, child.id);

    // A SECOND child moves the stamp forward (never backwards).
    let second = AssetService::create(&services, asset_req("second"), "tester", &[], None, None)
        .await
        .expect("second");
    RelationService::create(
        &services,
        CreateRelationRequest {
            from_asset_id: parent.id.clone(),
            to_asset_id: second.id.clone(),
            relation_type: RelationType::References,
            metadata: HashMap::new(),
        },
        "tester",
    )
    .await
    .expect("second relation");
    let later = AssetService::get(&services, &parent.id)
        .await
        .expect("parent later");
    let t1 = after.last_activity_at.expect("t1");
    let t2 = later.last_activity_at.expect("t2");
    assert!(
        t2 >= t1,
        "the activity clock never moves backwards: {t1} -> {t2}"
    );
    assert_eq!(
        later.updated_at, before.updated_at,
        "content clock still untouched"
    );
}

/// The bump is an ordering hint, not the dangerous artifact: when it has
/// nothing to bump (a soft-deleted parent still "exists" for the relation
/// lane's check), the relation create still succeeds and the miss is logged.
#[tokio::test]
async fn a_bump_with_no_live_parent_does_not_fail_the_relation_create() {
    let services = setup_services().await;
    let parent = AssetService::create(&services, asset_req("gone"), "tester", &[], None, None)
        .await
        .expect("parent");
    let child = AssetService::create(&services, asset_req("child"), "tester", &[], None, None)
        .await
        .expect("child");
    AssetService::delete(&services, &parent.id, "tester")
        .await
        .expect("soft delete");
    let rel = RelationService::create(
        &services,
        CreateRelationRequest {
            from_asset_id: parent.id.clone(),
            to_asset_id: child.id.clone(),
            relation_type: RelationType::RelatedTo,
            metadata: HashMap::new(),
        },
        "tester",
    )
    .await
    .expect("the create survives a bump with no live row");
    assert_eq!(rel.from_asset_id, parent.id);
}

/// The touch method's own contract on the repository: moves ONLY the
/// activity column; NotFound when no live row carries the id.
#[tokio::test]
async fn touch_last_activity_moves_only_the_activity_column() {
    let pool = setup_sqlite().await;
    let repo = SqliteAssetRepository::new(pool.clone());
    let created = repo
        .create(asset_req("touch"), "tester")
        .await
        .expect("create");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    repo.touch_last_activity(&created.id).await.expect("touch");
    let row = repo.get_by_id(&created.id).await.expect("read back");
    assert!(row.last_activity_at.is_some());
    assert_eq!(
        row.updated_at, created.updated_at,
        "content clock untouched"
    );
    assert_eq!(row.updated_by, created.updated_by, "updater untouched");
    let absent = uuid::Uuid::new_v4().to_string();
    let err = repo.touch_last_activity(&absent).await.expect_err("absent");
    assert!(matches!(err, pdt::error::ApiError::NotFound(_)), "{err:?}");
}
