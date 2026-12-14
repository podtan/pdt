//! Shared generic conformance tests for repository trait implementations.
//!
//! These functions are generic over the repository traits and can be
//! invoked from any backend's test file (sqlite, postgres, mongo, etc.).
//!
//! Usage from a test file:
//!   mod common;
//!   #[tokio::test]
//!   async fn sqlite_asset_crud() {
//!       let repos = common::setup_sqlite().await;
//!       common::asset_create_and_get(&repos).await;
//!   }

#![allow(dead_code)]

use std::collections::HashMap;

use pdt::models::{
    AddTagRequest, Asset, AuditAction, AuthContext, CreateAssetRequest, CreateCollectionRequest,
    CreateRelationRequest, RelationType, UpdateAssetRequest, UpdateAuthContextRequest,
    UpdateCollectionRequest,
};
use pdt::repository::{AssetRepository, AuditRepository, CollectionRepository, RelationRepository};

// ============================================================================
// TEST FIXTURE: A bundle of all 4 repositories for integration testing.
// ============================================================================

pub struct TestRepos<A, R, C, U>
where
    A: AssetRepository,
    R: RelationRepository,
    C: CollectionRepository,
    U: AuditRepository,
{
    pub assets: A,
    pub relations: R,
    pub collections: C,
    pub audit: U,
}

// ============================================================================
// HELPER: Build a CreateAssetRequest with sensible defaults.
// ============================================================================

pub fn make_asset_request(title: &str, content: &str) -> CreateAssetRequest {
    CreateAssetRequest {
        title: title.to_string(),
        content: Some(content.to_string()),
        tags: vec![],
        metadata: HashMap::new(),
        auth_context: None,
    }
}

pub fn make_asset_request_with_tags(
    title: &str,
    content: &str,
    tags: Vec<(&str, &str)>,
) -> CreateAssetRequest {
    CreateAssetRequest {
        title: title.to_string(),
        content: Some(content.to_string()),
        tags: tags
            .iter()
            .map(|(c, v)| AddTagRequest {
                category: c.to_string(),
                value: v.to_string(),
            })
            .collect(),
        metadata: HashMap::new(),
        auth_context: None,
    }
}

// ============================================================================
// ASSET REPOSITORY CONFORMANCE TESTS
// ============================================================================

pub async fn asset_create_and_get<A: AssetRepository>(assets: &A) {
    let req = make_asset_request("Test Asset", "Some content");
    let created = assets
        .create(req, "user1")
        .await
        .expect("create should succeed");

    assert!(!created.id.is_empty());
    assert_eq!(created.title, "Test Asset");
    assert_eq!(created.content.as_deref(), Some("Some content"));
    assert_eq!(created.created_by, "user1");
    assert_eq!(created.updated_by, "user1");
    assert!(created.deleted_at.is_none());

    let fetched = assets
        .get_by_id(&created.id)
        .await
        .expect("get_by_id should succeed");

    assert_eq!(fetched.id, created.id);
    assert_eq!(fetched.title, "Test Asset");
    assert_eq!(fetched.content.as_deref(), Some("Some content"));
}

pub async fn asset_get_by_id_not_found<A: AssetRepository>(assets: &A) {
    let result = assets.get_by_id("nonexistent-id-12345").await;
    assert!(result.is_err(), "should return error for missing asset");
}

pub async fn asset_get_by_id_prefix_resolves_unique<A: AssetRepository>(assets: &A) {
    let created = assets
        .create(make_asset_request("Prefix specimen", "content"), "user1")
        .await
        .unwrap();
    // A unique 8-char prefix of the created asset's UUID resolves to it
    // (issue e9478d91: git-style short-id resolution on READ paths).
    let prefix = &created.id[..8];
    let matches = assets.get_by_id_prefix(prefix).await.unwrap();
    assert_eq!(
        matches.len(),
        1,
        "a unique prefix matches exactly one live asset"
    );
    assert_eq!(matches[0].id, created.id);
}

pub async fn asset_get_by_id_prefix_absent<A: AssetRepository>(assets: &A) {
    let matches = assets.get_by_id_prefix("zzzzzzzz").await.unwrap();
    assert!(
        matches.is_empty(),
        "a non-matching prefix returns zero rows"
    );
}

pub async fn asset_get_by_id_prefix_wildcards_stay_literal<A: AssetRepository>(assets: &A) {
    let _ = assets
        .create(make_asset_request("Wildcard specimen", "content"), "user1")
        .await
        .unwrap();
    // A bare % or _ must stay LITERAL (escaped), never a wildcard — a bare
    // "%" must never become a full-table scan.
    let matches = assets.get_by_id_prefix("%").await.unwrap();
    assert!(matches.is_empty(), "a bare % is literal, never a wildcard");
    let matches = assets.get_by_id_prefix("_").await.unwrap();
    assert!(matches.is_empty(), "a bare _ is literal, never a wildcard");
}

pub async fn asset_update<A: AssetRepository>(assets: &A) {
    let created = assets
        .create(make_asset_request("Original", "Original content"), "user1")
        .await
        .unwrap();

    let update_req = UpdateAssetRequest {
        title: Some("Updated Title".to_string()),
        content: Some("Updated content".to_string()),
        metadata: None,
    };

    let updated = assets
        .update(&created.id, update_req, "user2")
        .await
        .expect("update should succeed");

    assert_eq!(updated.title, "Updated Title");
    assert_eq!(updated.content.as_deref(), Some("Updated content"));
    assert_eq!(updated.updated_by, "user2");
    assert!(updated.updated_at > created.updated_at);
}

pub async fn asset_soft_delete<A: AssetRepository>(assets: &A) {
    let created = assets
        .create(make_asset_request("To Delete", "Content"), "user1")
        .await
        .unwrap();

    assets
        .soft_delete(&created.id)
        .await
        .expect("soft_delete should succeed");

    // Should not be findable by get_by_id
    let result = assets.get_by_id(&created.id).await;
    assert!(
        result.is_err(),
        "soft-deleted asset should not be returned by get_by_id"
    );
}

pub async fn asset_exists_including_deleted<A: AssetRepository>(assets: &A) {
    let created = assets
        .create(make_asset_request("Exists Test", "Content"), "user1")
        .await
        .unwrap();

    assert!(
        assets.exists(&created.id).await.unwrap(),
        "asset should exist before delete"
    );

    assets.soft_delete(&created.id).await.unwrap();

    assert!(
        assets.exists(&created.id).await.unwrap(),
        "asset should still exist after soft delete (exists includes deleted)"
    );

    assert!(
        !assets.exists("totally-nonexistent").await.unwrap(),
        "nonexistent asset should not exist"
    );
}

pub async fn asset_list_with_pagination<A: AssetRepository>(assets: &A) {
    // Create 5 assets
    for i in 0..5 {
        assets
            .create(
                make_asset_request(&format!("Page Asset {}", i), &format!("Content {}", i)),
                "user1",
            )
            .await
            .unwrap();
    }

    // Request limit=2
    let (page1, next_cursor) = assets
        .list(2, None, None, "created_at", "desc")
        .await
        .expect("list should succeed");

    assert_eq!(page1.len(), 2, "first page should have 2 assets");
    assert!(next_cursor.is_some(), "should have a next cursor");

    // Fetch second page
    let (page2, next_cursor2) = assets
        .list(2, next_cursor.as_deref(), None, "created_at", "desc")
        .await
        .expect("list page 2 should succeed");

    assert_eq!(page2.len(), 2, "second page should have 2 assets");
    assert!(next_cursor2.is_some(), "should have another cursor");

    // Fetch third page
    let (page3, next_cursor3) = assets
        .list(2, next_cursor2.as_deref(), None, "created_at", "desc")
        .await
        .expect("list page 3 should succeed");

    assert_eq!(page3.len(), 1, "third page should have 1 asset");
    assert!(next_cursor3.is_none(), "no more pages");
}

pub async fn asset_list_filter_by_tag<A: AssetRepository>(assets: &A) {
    // Create assets with specific tags
    assets
        .create(
            make_asset_request_with_tags(
                "Doc Asset",
                "Document content",
                vec![("asset_type", "document")],
            ),
            "user1",
        )
        .await
        .unwrap();

    assets
        .create(
            make_asset_request_with_tags(
                "Idea Asset",
                "Idea content",
                vec![("asset_type", "idea")],
            ),
            "user1",
        )
        .await
        .unwrap();

    // Filter by asset_type=document
    let (results, _) = assets
        .list(10, None, Some("document"), "created_at", "desc")
        .await
        .expect("list with tag filter should succeed");

    assert!(
        results.iter().all(|a| a.title == "Doc Asset"),
        "should only return assets with asset_type=document"
    );
}

pub async fn asset_search_by_text<A: AssetRepository>(assets: &A) {
    assets
        .create(
            make_asset_request("SQLite Guide", "Learn SQLite FTS5 search"),
            "user1",
        )
        .await
        .unwrap();

    assets
        .create(
            make_asset_request("Postgres Guide", "Learn PostgreSQL search"),
            "user1",
        )
        .await
        .unwrap();

    let (results, _) = assets
        .search(Some("sqlite"), vec![], 10, None)
        .await
        .expect("search should succeed");

    assert!(
        !results.is_empty(),
        "search for 'sqlite' should find at least one result"
    );
    assert!(
        results.iter().any(|a| a.title.contains("SQLite")),
        "should find the SQLite Guide asset"
    );
}

pub async fn asset_search_no_results<A: AssetRepository>(assets: &A) {
    let (results, _) = assets
        .search(Some("zzzznonexistentzzzz"), vec![], 10, None)
        .await
        .expect("search should succeed");

    assert!(results.is_empty(), "should find no results");
}

pub async fn asset_search_no_query<A: AssetRepository>(assets: &A) {
    // Create at least one asset
    assets
        .create(make_asset_request("List All", "Some content"), "user1")
        .await
        .unwrap();

    let (results, _) = assets
        .search(None, vec![], 10, None)
        .await
        .expect("search with no query should succeed");

    assert!(
        !results.is_empty(),
        "search with no query should return all assets"
    );
}

pub async fn asset_search_with_tag_filter<A: AssetRepository>(assets: &A) {
    assets
        .create(
            make_asset_request_with_tags(
                "Tagged Search Doc",
                "Searchable content here",
                vec![("type", "document"), ("status", "published")],
            ),
            "user1",
        )
        .await
        .unwrap();

    let (results, _) = assets
        .search(
            None,
            vec![("type".to_string(), "document".to_string())],
            10,
            None,
        )
        .await
        .expect("search with tag filter should succeed");

    assert!(
        !results.is_empty(),
        "tag-filtered search should find results"
    );
    assert!(
        results.iter().any(|a| a.title == "Tagged Search Doc"),
        "should find the tagged asset"
    );
}

/// Search cursor pagination + created_at presence (fame b3209637/bbb4882c
/// backend contract): search pages follow the keyset cursor until the store
/// is exhausted, no record repeats across pages, and every result carries
/// the true birth-stamp (v0.3.10: compact search results expose created_at —
/// downstream list projections read it instead of fabricating updated_at).
pub async fn asset_search_cursor_pagination_and_created_at<A: AssetRepository>(assets: &A) {
    for i in 0..3 {
        assets
            .create(
                make_asset_request_with_tags(
                    &format!("Cursor Page Doc {i}"),
                    "cursor pagination body",
                    vec![("type", "cursor-doc")],
                ),
                "user1",
            )
            .await
            .unwrap();
    }

    let tag_filter = vec![("type".to_string(), "cursor-doc".to_string())];

    // Page 1: limit 2 over 3 matching docs → 2 results + a next cursor.
    let (page1, cursor1) = assets
        .search(None, tag_filter.clone(), 2, None)
        .await
        .expect("page 1 should succeed");
    assert_eq!(page1.len(), 2, "page 1 carries exactly the page size");
    assert!(
        cursor1.is_some(),
        "3 matching docs at page size 2 must yield a next cursor"
    );
    for a in &page1 {
        assert!(
            !a.created_at.to_rfc3339().is_empty(),
            "search result must carry created_at (v0.3.10)"
        );
    }

    // Page 2: the cursor resumes where page 1 stopped.
    let (page2, cursor2) = assets
        .search(None, tag_filter, 2, cursor1.as_deref())
        .await
        .expect("page 2 should succeed");
    assert_eq!(page2.len(), 1, "page 2 carries the remainder");
    assert!(cursor2.is_none(), "store exhausted — no further cursor");

    // Keyset cursor advances strictly — no record repeats across pages.
    let ids1: std::collections::HashSet<&str> = page1.iter().map(|a| a.id.as_str()).collect();
    for a in &page2 {
        assert!(
            !ids1.contains(a.id.as_str()),
            "cursor pagination must not repeat records across pages"
        );
    }
}

pub async fn asset_add_and_remove_tag<A: AssetRepository>(assets: &A) {
    let created = assets
        .create(make_asset_request("Tag Test", "Content"), "user1")
        .await
        .unwrap();

    assert!(created.tags.is_empty(), "asset should start with no tags");

    let tag = assets
        .add_tag(
            &created.id,
            AddTagRequest {
                category: "domain".to_string(),
                value: "backend".to_string(),
            },
            "user2",
        )
        .await
        .expect("add_tag should succeed");

    assert_eq!(tag.category, "domain");
    assert_eq!(tag.value, "backend");
    assert_eq!(tag.added_by, "user2");

    // Verify tag is persisted
    let fetched = assets.get_by_id(&created.id).await.unwrap();
    assert_eq!(fetched.tags.len(), 1);
    assert_eq!(fetched.tags[0].category, "domain");
    assert_eq!(fetched.tags[0].value, "backend");

    // Remove the tag
    assets
        .remove_tag(&created.id, &tag.id)
        .await
        .expect("remove_tag should succeed");

    let fetched = assets.get_by_id(&created.id).await.unwrap();
    assert!(
        fetched.tags.is_empty(),
        "asset should have no tags after removal"
    );
}

pub async fn asset_update_auth_context<A: AssetRepository>(assets: &A) {
    let created = assets
        .create(make_asset_request("Auth Ctx Test", "Content"), "user1")
        .await
        .unwrap();

    let ctx = AuthContext {
        visibility: "private".to_string(),
        owner_groups: vec!["admins".to_string()],
        confidentiality: "confidential".to_string(),
    };

    let updated = assets
        .update_auth_context(&created.id, &ctx)
        .await
        .expect("update_auth_context should succeed");

    let fetched_ctx = updated.auth_context.expect("should have auth_context");
    assert_eq!(fetched_ctx.visibility, "private");
    assert_eq!(fetched_ctx.confidentiality, "confidential");
    assert!(fetched_ctx.owner_groups.contains(&"admins".to_string()));
}

// ============================================================================
// RELATION REPOSITORY CONFORMANCE TESTS
// ============================================================================

pub async fn relation_create_and_get<A: AssetRepository, R: RelationRepository>(
    assets: &A,
    relations: &R,
) {
    let a1 = assets
        .create(make_asset_request("Asset A", "Content A"), "user1")
        .await
        .unwrap();
    let a2 = assets
        .create(make_asset_request("Asset B", "Content B"), "user1")
        .await
        .unwrap();

    let req = CreateRelationRequest {
        from_asset_id: a1.id.clone(),
        to_asset_id: a2.id.clone(),
        relation_type: RelationType::RelatedTo,
        metadata: HashMap::new(),
    };

    let created = relations
        .create(req, "user1")
        .await
        .expect("create relation should succeed");

    assert!(!created.id.is_empty());
    assert_eq!(created.from_asset_id, a1.id);
    assert_eq!(created.to_asset_id, a2.id);
    assert_eq!(created.relation_type, RelationType::RelatedTo);

    let fetched = relations
        .get_by_id(&created.id)
        .await
        .expect("get_by_id should succeed");

    assert_eq!(fetched.id, created.id);
    assert_eq!(fetched.from_asset_id, a1.id);
}

pub async fn relation_get_by_id_not_found<R: RelationRepository>(relations: &R) {
    let result = relations.get_by_id("nonexistent-rel-id").await;
    assert!(result.is_err(), "should error for missing relation");
}

pub async fn relation_delete<R: RelationRepository>(relations: &R) {
    // This test needs assets to exist — caller should pre-seed
    // We test delete on a nonexistent ID
    let result = relations.delete("nonexistent-rel-id").await;
    assert!(result.is_err(), "should error deleting missing relation");
}

pub async fn relation_get_asset_relations<A: AssetRepository, R: RelationRepository>(
    assets: &A,
    relations: &R,
) {
    let a1 = assets
        .create(make_asset_request("Hub Asset", "Hub content"), "user1")
        .await
        .unwrap();
    let a2 = assets
        .create(make_asset_request("Connected Asset", "Connected"), "user1")
        .await
        .unwrap();

    relations
        .create(
            CreateRelationRequest {
                from_asset_id: a1.id.clone(),
                to_asset_id: a2.id.clone(),
                relation_type: RelationType::RelatedTo,
                metadata: HashMap::new(),
            },
            "user1",
        )
        .await
        .unwrap();

    let asset1_relations = relations
        .get_asset_relations(&a1.id)
        .await
        .expect("get_asset_relations for a1 should succeed");

    assert_eq!(asset1_relations.len(), 1, "a1 should have 1 relation");

    let asset2_relations = relations
        .get_asset_relations(&a2.id)
        .await
        .expect("get_asset_relations for a2 should succeed");

    assert_eq!(
        asset2_relations.len(),
        1,
        "a2 should see the relation from its side too"
    );
}

pub async fn relation_delete_by_asset<A: AssetRepository, R: RelationRepository>(
    assets: &A,
    relations: &R,
) {
    let a1 = assets
        .create(make_asset_request("Delete By Asset 1", "Content"), "user1")
        .await
        .unwrap();
    let a2 = assets
        .create(make_asset_request("Delete By Asset 2", "Content"), "user1")
        .await
        .unwrap();
    let a3 = assets
        .create(make_asset_request("Delete By Asset 3", "Content"), "user1")
        .await
        .unwrap();

    relations
        .create(
            CreateRelationRequest {
                from_asset_id: a1.id.clone(),
                to_asset_id: a2.id.clone(),
                relation_type: RelationType::RelatedTo,
                metadata: HashMap::new(),
            },
            "user1",
        )
        .await
        .unwrap();

    relations
        .create(
            CreateRelationRequest {
                from_asset_id: a1.id.clone(),
                to_asset_id: a3.id.clone(),
                relation_type: RelationType::DependsOn,
                metadata: HashMap::new(),
            },
            "user1",
        )
        .await
        .unwrap();

    let count = relations
        .delete_by_asset(&a1.id)
        .await
        .expect("delete_by_asset should succeed");

    assert_eq!(count, 2, "should have deleted 2 relations");

    let remaining = relations.get_asset_relations(&a1.id).await.unwrap();
    assert!(remaining.is_empty(), "no relations should remain");
}

pub async fn relation_traverse_graph<A: AssetRepository, R: RelationRepository>(
    assets: &A,
    relations: &R,
) {
    // Build: A -> B -> C (all RelatedTo)
    let a = assets
        .create(make_asset_request("Graph Root", "Root"), "user1")
        .await
        .unwrap();
    let b = assets
        .create(make_asset_request("Graph Middle", "Middle"), "user1")
        .await
        .unwrap();
    let c = assets
        .create(make_asset_request("Graph Leaf", "Leaf"), "user1")
        .await
        .unwrap();

    relations
        .create(
            CreateRelationRequest {
                from_asset_id: a.id.clone(),
                to_asset_id: b.id.clone(),
                relation_type: RelationType::RelatedTo,
                metadata: HashMap::new(),
            },
            "user1",
        )
        .await
        .unwrap();

    relations
        .create(
            CreateRelationRequest {
                from_asset_id: b.id.clone(),
                to_asset_id: c.id.clone(),
                relation_type: RelationType::RelatedTo,
                metadata: HashMap::new(),
            },
            "user1",
        )
        .await
        .unwrap();

    let traversal = relations
        .traverse_graph(&a.id, 3)
        .await
        .expect("traverse_graph should succeed");

    assert_eq!(traversal.len(), 3, "should visit 3 nodes: a, b, c");

    // Root should be at depth 0
    let root = traversal.iter().find(|(id, _, _)| id == &a.id);
    assert!(root.is_some(), "root should be in traversal");
    assert_eq!(root.unwrap().1, 0, "root should be at depth 0");

    // Leaf should be at depth 2 (A->B is 1, B->C is 2)
    let leaf = traversal.iter().find(|(id, _, _)| id == &c.id);
    assert!(leaf.is_some(), "leaf should be in traversal");
    assert_eq!(leaf.unwrap().1, 2, "leaf should be at depth 2");
}

pub async fn relation_get_descendants<A: AssetRepository, R: RelationRepository>(
    assets: &A,
    relations: &R,
) {
    // Build: Root -> Child1, Root -> Child2, Child1 -> Grandchild
    let root = assets
        .create(make_asset_request("Desc Root", "Root"), "user1")
        .await
        .unwrap();
    let child1 = assets
        .create(make_asset_request("Desc Child 1", "Child"), "user1")
        .await
        .unwrap();
    let child2 = assets
        .create(make_asset_request("Desc Child 2", "Child"), "user1")
        .await
        .unwrap();
    let grandchild = assets
        .create(make_asset_request("Desc Grandchild", "Grand"), "user1")
        .await
        .unwrap();

    for (from, to) in [
        (root.id.clone(), child1.id.clone()),
        (root.id.clone(), child2.id.clone()),
        (child1.id.clone(), grandchild.id.clone()),
    ] {
        relations
            .create(
                CreateRelationRequest {
                    from_asset_id: from,
                    to_asset_id: to,
                    relation_type: RelationType::Contains,
                    metadata: HashMap::new(),
                },
                "user1",
            )
            .await
            .unwrap();
    }

    let descendants = relations
        .get_descendants(&root.id)
        .await
        .expect("get_descendants should succeed");

    assert_eq!(
        descendants.len(),
        3,
        "should have 3 descendants: child1, child2, grandchild"
    );
}

pub async fn relation_would_create_cycle<A: AssetRepository, R: RelationRepository>(
    assets: &A,
    relations: &R,
) {
    // Build: A -> B -> C
    let a = assets
        .create(make_asset_request("Cycle A", "A"), "user1")
        .await
        .unwrap();
    let b = assets
        .create(make_asset_request("Cycle B", "B"), "user1")
        .await
        .unwrap();
    let c = assets
        .create(make_asset_request("Cycle C", "C"), "user1")
        .await
        .unwrap();

    relations
        .create(
            CreateRelationRequest {
                from_asset_id: a.id.clone(),
                to_asset_id: b.id.clone(),
                relation_type: RelationType::DependsOn,
                metadata: HashMap::new(),
            },
            "user1",
        )
        .await
        .unwrap();

    relations
        .create(
            CreateRelationRequest {
                from_asset_id: b.id.clone(),
                to_asset_id: c.id.clone(),
                relation_type: RelationType::DependsOn,
                metadata: HashMap::new(),
            },
            "user1",
        )
        .await
        .unwrap();

    // Adding C -> A would create a cycle (A->B->C->A)
    let creates_cycle = relations
        .would_create_cycle(&c.id, &a.id)
        .await
        .expect("would_create_cycle should succeed");

    assert!(
        creates_cycle,
        "C -> A should be detected as creating a cycle"
    );

    // Adding A -> C should NOT create a cycle
    let no_cycle = relations
        .would_create_cycle(&a.id, &c.id)
        .await
        .expect("would_create_cycle should succeed");

    assert!(
        !no_cycle,
        "A -> C should not be detected as creating a cycle"
    );
}

// ============================================================================
// COLLECTION REPOSITORY CONFORMANCE TESTS
// ============================================================================

pub async fn collection_create_and_get<C: CollectionRepository>(collections: &C) {
    let req = CreateCollectionRequest {
        name: "Test Collection".to_string(),
        description: Some("A test collection".to_string()),
        tags: vec![],
    };

    let created = collections
        .create(req, "user1")
        .await
        .expect("create collection should succeed");

    assert!(!created.id.is_empty());
    assert_eq!(created.name, "Test Collection");
    assert_eq!(created.description.as_deref(), Some("A test collection"));
    assert_eq!(created.created_by, "user1");
    assert!(created.asset_ids.is_empty());

    let fetched = collections
        .get_by_id(&created.id)
        .await
        .expect("get_by_id should succeed");

    assert_eq!(fetched.id, created.id);
    assert_eq!(fetched.name, "Test Collection");
}

pub async fn collection_get_by_id_not_found<C: CollectionRepository>(collections: &C) {
    let result = collections.get_by_id("nonexistent-coll-id").await;
    assert!(result.is_err(), "should error for missing collection");
}

pub async fn collection_update<C: CollectionRepository>(collections: &C) {
    let created = collections
        .create(
            CreateCollectionRequest {
                name: "Original Coll".to_string(),
                description: Some("Original desc".to_string()),
                tags: vec![],
            },
            "user1",
        )
        .await
        .unwrap();

    let updated = collections
        .update(
            &created.id,
            UpdateCollectionRequest {
                name: Some("Updated Coll".to_string()),
                description: Some("Updated desc".to_string()),
            },
            "user2",
        )
        .await
        .expect("update should succeed");

    assert_eq!(updated.name, "Updated Coll");
    assert_eq!(updated.description.as_deref(), Some("Updated desc"));
    assert_eq!(updated.updated_by, "user2");
}

pub async fn collection_delete<C: CollectionRepository>(collections: &C) {
    let created = collections
        .create(
            CreateCollectionRequest {
                name: "To Delete Coll".to_string(),
                description: None,
                tags: vec![],
            },
            "user1",
        )
        .await
        .unwrap();

    collections
        .delete(&created.id)
        .await
        .expect("delete should succeed");

    let result = collections.get_by_id(&created.id).await;
    assert!(result.is_err(), "deleted collection should not be found");
}

pub async fn collection_list_with_pagination<C: CollectionRepository>(collections: &C) {
    for i in 0..5 {
        collections
            .create(
                CreateCollectionRequest {
                    name: format!("Coll {}", i),
                    description: None,
                    tags: vec![],
                },
                "user1",
            )
            .await
            .unwrap();
    }

    let (page1, next_cursor) = collections
        .list(2, None)
        .await
        .expect("list should succeed");

    assert_eq!(page1.len(), 2, "first page should have 2 collections");
    assert!(next_cursor.is_some(), "should have a next cursor");

    let (page2, _) = collections
        .list(2, next_cursor.as_deref())
        .await
        .expect("list page 2 should succeed");

    assert_eq!(page2.len(), 2, "second page should have 2 collections");
}

pub async fn collection_add_and_remove_asset<A: AssetRepository, C: CollectionRepository>(
    assets: &A,
    collections: &C,
) {
    let asset = assets
        .create(make_asset_request("Coll Asset", "Content"), "user1")
        .await
        .unwrap();

    let coll = collections
        .create(
            CreateCollectionRequest {
                name: "Asset Coll".to_string(),
                description: None,
                tags: vec![],
            },
            "user1",
        )
        .await
        .unwrap();

    // Add asset
    collections
        .add_asset(&coll.id, &asset.id)
        .await
        .expect("add_asset should succeed");

    let fetched = collections.get_by_id(&coll.id).await.unwrap();
    assert!(
        fetched.asset_ids.contains(&asset.id),
        "collection should contain the asset"
    );

    // Remove asset
    collections
        .remove_asset(&coll.id, &asset.id)
        .await
        .expect("remove_asset should succeed");

    let fetched = collections.get_by_id(&coll.id).await.unwrap();
    assert!(
        !fetched.asset_ids.contains(&asset.id),
        "collection should not contain the asset after removal"
    );
}

pub async fn collection_remove_asset_from_all<A: AssetRepository, C: CollectionRepository>(
    assets: &A,
    collections: &C,
) {
    let asset = assets
        .create(make_asset_request("Shared Asset", "Content"), "user1")
        .await
        .unwrap();

    let coll1 = collections
        .create(
            CreateCollectionRequest {
                name: "Coll 1".to_string(),
                description: None,
                tags: vec![],
            },
            "user1",
        )
        .await
        .unwrap();

    let coll2 = collections
        .create(
            CreateCollectionRequest {
                name: "Coll 2".to_string(),
                description: None,
                tags: vec![],
            },
            "user1",
        )
        .await
        .unwrap();

    collections.add_asset(&coll1.id, &asset.id).await.unwrap();
    collections.add_asset(&coll2.id, &asset.id).await.unwrap();

    // Verify it's in both
    assert!(collections
        .get_by_id(&coll1.id)
        .await
        .unwrap()
        .asset_ids
        .contains(&asset.id));
    assert!(collections
        .get_by_id(&coll2.id)
        .await
        .unwrap()
        .asset_ids
        .contains(&asset.id));

    // Remove from all
    collections
        .remove_asset_from_all(&asset.id)
        .await
        .expect("remove_asset_from_all should succeed");

    // Verify it's gone from both
    assert!(!collections
        .get_by_id(&coll1.id)
        .await
        .unwrap()
        .asset_ids
        .contains(&asset.id));
    assert!(!collections
        .get_by_id(&coll2.id)
        .await
        .unwrap()
        .asset_ids
        .contains(&asset.id));
}

// ============================================================================
// AUDIT REPOSITORY CONFORMANCE TESTS
// ============================================================================

pub async fn audit_create_and_list<U: AuditRepository>(audit: &U) {
    audit
        .create(
            "asset",
            "asset-123",
            AuditAction::Create,
            serde_json::json!({"title": "Test"}),
            "user1",
        )
        .await
        .expect("audit create should succeed");

    audit
        .create(
            "asset",
            "asset-123",
            AuditAction::Update,
            serde_json::json!({"field": "title"}),
            "user2",
        )
        .await
        .expect("audit create should succeed");

    let (entries, next_cursor) = audit
        .list(None, None, None, None, 10, None)
        .await
        .expect("audit list should succeed");

    assert!(entries.len() >= 2, "should have at least 2 audit entries");
    assert!(next_cursor.is_none(), "should not need pagination");

    // Entries should be sorted newest-first
    assert!(
        entries[0].timestamp >= entries[1].timestamp,
        "entries should be sorted by timestamp descending"
    );
}

pub async fn audit_list_with_filters<U: AuditRepository>(audit: &U) {
    audit
        .create(
            "asset",
            "filter-test-1",
            AuditAction::Create,
            serde_json::json!({}),
            "user_a",
        )
        .await
        .unwrap();

    audit
        .create(
            "collection",
            "filter-test-2",
            AuditAction::Create,
            serde_json::json!({}),
            "user_b",
        )
        .await
        .unwrap();

    // Filter by entity_type
    let (asset_entries, _) = audit
        .list(Some("asset"), None, None, None, 10, None)
        .await
        .expect("filter by entity_type should succeed");

    assert!(
        asset_entries.iter().all(|e| e.entity_type == "asset"),
        "all entries should be entity_type=asset"
    );

    // Filter by user_id
    let (user_entries, _) = audit
        .list(None, None, Some("user_a"), None, 10, None)
        .await
        .expect("filter by user_id should succeed");

    assert!(
        user_entries.iter().all(|e| e.user_id == "user_a"),
        "all entries should be from user_a"
    );
}

pub async fn audit_get_entity_history<U: AuditRepository>(audit: &U) {
    audit
        .create(
            "asset",
            "history-test",
            AuditAction::Create,
            serde_json::json!({"v": 1}),
            "user1",
        )
        .await
        .unwrap();

    audit
        .create(
            "asset",
            "history-test",
            AuditAction::Update,
            serde_json::json!({"v": 2}),
            "user1",
        )
        .await
        .unwrap();

    audit
        .create(
            "asset",
            "history-test",
            AuditAction::Delete,
            serde_json::json!({}),
            "user1",
        )
        .await
        .unwrap();

    let history = audit
        .get_entity_history("asset", "history-test", 10)
        .await
        .expect("get_entity_history should succeed");

    assert_eq!(
        history.len(),
        3,
        "should have 3 history entries for the entity"
    );

    // Should be sorted newest-first
    assert_eq!(history[0].action, AuditAction::Delete);
    assert_eq!(history[1].action, AuditAction::Update);
    assert_eq!(history[2].action, AuditAction::Create);
}

// ============================================================================
// CROSS-REPOSITORY INTEGRATION: Asset delete cascade
// ============================================================================

pub async fn asset_delete_cascades<
    A: AssetRepository,
    R: RelationRepository,
    C: CollectionRepository,
    U: AuditRepository,
>(
    assets: &A,
    relations: &R,
    collections: &C,
    audit: &U,
) {
    // Create asset, add to collection, create relation
    let a1 = assets
        .create(make_asset_request("Cascade Root", "Content"), "user1")
        .await
        .unwrap();
    let a2 = assets
        .create(make_asset_request("Cascade Target", "Content"), "user1")
        .await
        .unwrap();

    let coll = collections
        .create(
            CreateCollectionRequest {
                name: "Cascade Coll".to_string(),
                description: None,
                tags: vec![],
            },
            "user1",
        )
        .await
        .unwrap();

    collections.add_asset(&coll.id, &a1.id).await.unwrap();

    relations
        .create(
            CreateRelationRequest {
                from_asset_id: a1.id.clone(),
                to_asset_id: a2.id.clone(),
                relation_type: RelationType::RelatedTo,
                metadata: HashMap::new(),
            },
            "user1",
        )
        .await
        .unwrap();

    // Delete a1
    assets.soft_delete(&a1.id).await.unwrap();
    relations.delete_by_asset(&a1.id).await.unwrap();
    collections.remove_asset_from_all(&a1.id).await.unwrap();
    audit
        .create(
            "asset",
            &a1.id,
            AuditAction::Delete,
            serde_json::json!({}),
            "user1",
        )
        .await
        .unwrap();

    // Verify cascades
    assert!(
        relations
            .get_asset_relations(&a1.id)
            .await
            .unwrap()
            .is_empty(),
        "relations should be cleaned up"
    );

    let fetched_coll = collections.get_by_id(&coll.id).await.unwrap();
    assert!(
        !fetched_coll.asset_ids.contains(&a1.id),
        "asset should be removed from collection"
    );

    // Verify audit entry
    let history = audit.get_entity_history("asset", &a1.id, 10).await.unwrap();
    assert!(
        history.iter().any(|e| e.action == AuditAction::Delete),
        "audit should contain delete action"
    );
}

/// Compact search (issue eea5bcff): page rows must carry NO content — the
/// caller fetches bodies for the visible page via `get_contents` in a
/// second phase.
pub async fn asset_search_compact_omits_content<A: AssetRepository>(assets: &A) {
    let created = assets
        .create(
            make_asset_request(
                "Compact Guide",
                "Compact search body text for the snippet phase",
            ),
            "user1",
        )
        .await
        .unwrap();

    let (results, _) = assets
        .search_compact(Some("compact"), vec![], 10, None)
        .await
        .expect("compact search should succeed");

    assert!(
        results.iter().any(|a| a.id == created.id),
        "compact search must find the created asset"
    );
    assert!(
        results.iter().all(|a| a.content.is_none()),
        "compact page rows must carry NO content (second phase fetches bodies)"
    );
}

/// Batch content fetch (compact-path second phase): existing ids return
/// their bodies; absent ids are simply missing from the map.
pub async fn asset_get_contents_batch<A: AssetRepository>(assets: &A) {
    let a = assets
        .create(make_asset_request("Content A", "body A"), "user1")
        .await
        .unwrap();
    let b = assets
        .create(make_asset_request("Content B", "body B"), "user1")
        .await
        .unwrap();

    let ids = vec![a.id.clone(), b.id.clone(), "absent-id".to_string()];
    let contents = assets
        .get_contents(&ids)
        .await
        .expect("get_contents should succeed");

    assert_eq!(contents.get(&a.id).map(|s| s.as_str()), Some("body A"));
    assert_eq!(contents.get(&b.id).map(|s| s.as_str()), Some("body B"));
    assert!(
        !contents.contains_key("absent-id"),
        "absent ids must be missing from the map"
    );
}

// ============================================================================
// COUNT / TRUE-TOTAL TESTS (issue b040d645)
// ============================================================================

pub async fn asset_count_search_matches_filter<A: AssetRepository>(assets: &A) {
    // Issue b040d645 (b): the true total — cursor-independent, matches the
    // filter, not the page.
    assets
        .create(
            make_asset_request_with_tags(
                "Count Doc 1",
                "countable body",
                vec![("type", "countprobe")],
            ),
            "user1",
        )
        .await
        .unwrap();
    assets
        .create(
            make_asset_request_with_tags(
                "Count Doc 2",
                "countable body",
                vec![("type", "countprobe")],
            ),
            "user1",
        )
        .await
        .unwrap();
    assets
        .create(
            make_asset_request_with_tags("Count Other", "other body", vec![("type", "other")]),
            "user1",
        )
        .await
        .unwrap();

    let total = assets.count_search(None, &[]).await.expect("count all");
    assert!(
        total >= 3,
        "count_search with no filter counts all live assets, got {total}"
    );

    let filtered = assets
        .count_search(None, &[("type".to_string(), "countprobe".to_string())])
        .await
        .expect("count by tag filter");
    assert_eq!(
        filtered, 2,
        "count_search with a tag filter counts only the matching assets"
    );

    let text = assets
        .count_search(Some("Count Doc"), &[])
        .await
        .expect("count by text query");
    assert_eq!(
        text, 2,
        "count_search with a text query counts only the matching assets (FTS implicit AND)"
    );

    let combined = assets
        .count_search(
            Some("countable"),
            &[("type".to_string(), "other".to_string())],
        )
        .await
        .expect("count combined filters");
    assert_eq!(
        combined, 0,
        "count_search combines text + tag filters (AND) — no asset matches both"
    );
}

/// Drift guard for `search_authz_rows` (issue 00318672): the full-set pass
/// must select EXACTLY the id-set an unlimited `search` selects — same WHERE
/// shape (FTS + tag EXISTS), or the post-filter total silently counts a
/// different population than the page walks.
pub async fn search_authz_rows_matches_search_idset<A: AssetRepository>(assets: &A) {
    for i in 0..3 {
        assets
            .create(
                make_asset_request_with_tags(
                    &format!("DriftGuard Doc {i}"),
                    "driftguard body unique-token-qzx",
                    vec![("type", "driftguard")],
                ),
                "user1",
            )
            .await
            .unwrap();
    }
    assets
        .create(
            make_asset_request_with_tags("DriftGuard Other", "other body", vec![("type", "other")]),
            "user1",
        )
        .await
        .unwrap();

    // Text query + tag filter, both shapes: id-sets must be equal.
    let from_search = assets
        .search(
            Some("driftguard"),
            vec![("type".to_string(), "driftguard".to_string())],
            10_000,
            None,
        )
        .await
        .expect("search page")
        .0;
    let from_authz_rows = assets
        .search_authz_rows(
            Some("driftguard"),
            vec![("type".to_string(), "driftguard".to_string())],
        )
        .await
        .expect("authz rows");
    let mut ids_search: Vec<&str> = from_search.iter().map(|a| a.id.as_str()).collect();
    let mut ids_authz: Vec<&str> = from_authz_rows.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(
        ids_search.len(),
        3,
        "search page (unlimited) must match the 3 driftguard assets"
    );
    ids_search.sort();
    ids_authz.sort();
    assert_eq!(
        ids_search, ids_authz,
        "search_authz_rows must select the SAME id-set as search — a divergent \
         WHERE shape makes the post-filter total count a different population \
         than the page walks (00318672 drift guard)"
    );

    // No-filter shape too (the q-less total pass walks the whole store).
    let all_search = assets
        .search(None, vec![], 10_000, None)
        .await
        .expect("all")
        .0;
    let all_authz = assets
        .search_authz_rows(None, vec![])
        .await
        .expect("all rows");
    assert_eq!(
        all_search.len(),
        all_authz.len(),
        "q-less: search_authz_rows must match search's full live set"
    );

    // Ordering contract: search order (updated_at DESC, id DESC) — the total
    // pass preserves it so callers may reuse the rows for page slicing.
    let mut expected = all_authz.clone();
    expected.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then(b.id.cmp(&a.id)));
    let sorted_ok = all_authz
        .iter()
        .zip(expected.iter())
        .all(|(got, want)| got.id == want.id);
    assert!(
        sorted_ok,
        "search_authz_rows must return rows in search order (updated_at DESC, id DESC)"
    );
}

pub async fn asset_count_list_matches_filter<A: AssetRepository>(assets: &A) {
    assets
        .create(
            make_asset_request_with_tags(
                "List Count Doc",
                "content",
                vec![("asset_type", "countdoc")],
            ),
            "user1",
        )
        .await
        .unwrap();
    assets
        .create(
            make_asset_request_with_tags(
                "List Count Idea",
                "content",
                vec![("asset_type", "countidea")],
            ),
            "user1",
        )
        .await
        .unwrap();

    let total = assets.count_list(None).await.expect("count list all");
    assert!(
        total >= 2,
        "count_list with no filter counts all live assets, got {total}"
    );

    let filtered = assets
        .count_list(Some("countdoc"))
        .await
        .expect("count list filtered");
    assert_eq!(
        filtered, 1,
        "count_list with asset_type counts only the matching assets"
    );
}

/// Drift guard for `list_authz_rows` (issue eac81884): the full-set pass
/// must select EXACTLY the id-set an unlimited `list` selects — same WHERE
/// shape (deleted_at IS NULL + asset_type EXISTS), or the post-filter total
/// silently counts a different population than the page walks.
pub async fn list_authz_rows_matches_list_idset<A: AssetRepository>(assets: &A) {
    for i in 0..3 {
        assets
            .create(
                make_asset_request_with_tags(
                    &format!("ListDriftGuard Doc {i}"),
                    "listdriftguard body",
                    vec![("asset_type", "listdriftguard")],
                ),
                "user1",
            )
            .await
            .unwrap();
    }
    assets
        .create(
            make_asset_request_with_tags(
                "ListDriftGuard Other",
                "other body",
                vec![("asset_type", "listother")],
            ),
            "user1",
        )
        .await
        .unwrap();

    // Filtered shape: id-sets must be equal.
    let from_list = assets
        .list(10_000, None, Some("listdriftguard"), "updated_at", "desc")
        .await
        .expect("list page")
        .0;
    let from_authz_rows = assets
        .list_authz_rows(Some("listdriftguard"))
        .await
        .expect("authz rows");
    let mut ids_list: Vec<&str> = from_list.iter().map(|a| a.id.as_str()).collect();
    let mut ids_authz: Vec<&str> = from_authz_rows.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(
        ids_list.len(),
        3,
        "list page (unlimited) must match the 3 listdriftguard assets"
    );
    ids_list.sort();
    ids_authz.sort();
    assert_eq!(
        ids_list, ids_authz,
        "list_authz_rows must select the SAME id-set as list — a divergent \
         WHERE shape makes the post-filter total count a different population \
         than the page walks (eac81884 drift guard)"
    );

    // No-filter shape too (the unfiltered total pass walks the whole store).
    let all_list = assets
        .list(10_000, None, None, "updated_at", "desc")
        .await
        .expect("all")
        .0;
    let all_authz = assets.list_authz_rows(None).await.expect("all rows");
    assert_eq!(
        all_list.len(),
        all_authz.len(),
        "unfiltered: list_authz_rows must match list's full live set"
    );

    // Ordering contract: list order (updated_at DESC, id DESC) — the total
    // pass preserves it so callers may reuse the rows for page slicing.
    let mut expected = all_authz.clone();
    expected.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then(b.id.cmp(&a.id)));
    let sorted_ok = all_authz
        .iter()
        .zip(expected.iter())
        .all(|(got, want)| got.id == want.id);
    assert!(
        sorted_ok,
        "list_authz_rows must return rows in list order (updated_at DESC, id DESC)"
    );
}
