//! Collection service

use serde_json::json;

use crate::error::{ApiError, Result};
use crate::models::{AuditAction, Collection, CreateCollectionRequest, UpdateCollectionRequest};
use crate::service::Services;

/// Service for collection business logic
pub struct CollectionService;

impl CollectionService {
    /// Create a new collection with validation
    pub async fn create(
        services: &Services,
        request: CreateCollectionRequest,
        user_id: &str,
    ) -> Result<Collection> {
        // Validate request
        if request.name.trim().is_empty() {
            return Err(ApiError::Validation("Name cannot be empty".to_string()));
        }

        // Create collection
        let collection = services
            .collections()
            .create(request.clone(), user_id)
            .await?;

        // Create audit entry
        services
            .audit()
            .create(
                "collection",
                &collection.id,
                AuditAction::Create,
                json!({ "name": collection.name }),
                user_id,
            )
            .await?;

        Ok(collection)
    }

    /// Get collection by ID
    ///
    /// The collection's OWN id is normalized at this boundary (RFC 4122
    /// case, kavosh's 2026-12-24 datum): v0.3.72's normalization reached
    /// AssetService, RelationService and the collection ASSET ids but not
    /// this lane — an UPPERCASE collection id 404'd here while the asset
    /// lane's uppercase GET resolved. A non-UUID passes through UNCHANGED
    /// so the honest answers (404 absence) are byte-identical.
    pub async fn get(services: &Services, id: &str) -> Result<Collection> {
        let id = crate::service::canonical_uuid_input(id);
        services.collections().get_by_id(&id).await
    }

    /// Update a collection
    pub async fn update(
        services: &Services,
        id: &str,
        request: UpdateCollectionRequest,
        user_id: &str,
    ) -> Result<Collection> {
        // Validate request
        if let Some(ref name) = request.name {
            if name.trim().is_empty() {
                return Err(ApiError::Validation("Name cannot be empty".to_string()));
            }
        }

        // The collection's OWN id, canonicalized at the boundary — the same
        // row is addressed through either case spelling, and the audit entry
        // names the row the substrate resolved (never the caller's raw text).
        let id = crate::service::canonical_uuid_input(id);
        let id: &str = &id;

        // Get current state for audit
        let old_collection = services.collections().get_by_id(id).await?;

        // Update collection
        let collection = services
            .collections()
            .update(id, request.clone(), user_id)
            .await?;

        // Create audit entry
        services
            .audit()
            .create(
                "collection",
                id,
                AuditAction::Update,
                json!({
                    "old": {
                        "name": old_collection.name,
                        "description": old_collection.description,
                    },
                    "new": {
                        "name": request.name,
                        "description": request.description,
                    }
                }),
                user_id,
            )
            .await?;

        Ok(collection)
    }

    /// Delete a collection
    pub async fn delete(services: &Services, id: &str, user_id: &str) -> Result<()> {
        // The collection's OWN id, canonicalized at the boundary (kavosh's
        // 2026-12-24 datum — the last lane the v0.3.72 normalization missed).
        let id = crate::service::canonical_uuid_input(id);
        let id: &str = &id;

        // Verify collection exists
        services.collections().get_by_id(id).await?;

        // Delete collection
        services.collections().delete(id).await?;

        // Create audit entry
        services
            .audit()
            .create("collection", id, AuditAction::Delete, json!({}), user_id)
            .await?;

        Ok(())
    }

    /// List collections with pagination
    pub async fn list(
        services: &Services,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<Collection>, Option<String>)> {
        services.collections().list(limit, cursor).await
    }

    /// Add an asset to a collection. The collection's OWN id is canonicalized
    /// at the boundary like get/update/delete (eb3f9b11 — the row's last two
    /// raw lanes; the collection row's id lanes are now whole, 5 of 5). The
    /// audit entry carries the CANONICAL id (a field carried into another
    /// system is a guard site too).
    pub async fn add_asset(
        services: &Services,
        collection_id: &str,
        asset_id: &str,
        user_id: &str,
    ) -> Result<()> {
        let collection_id = crate::service::canonical_uuid_input(collection_id);
        let collection_id: &str = &collection_id;
        let asset_id = crate::service::canonical_uuid_input(asset_id);
        let asset_id: &str = &asset_id;
        // Verify asset exists
        services.assets().get_by_id(asset_id).await?;

        // Add asset to collection
        services
            .collections()
            .add_asset(collection_id, asset_id)
            .await?;

        // Create audit entry
        services
            .audit()
            .create(
                "collection",
                collection_id,
                AuditAction::AddToCollection,
                json!({ "asset_id": asset_id }),
                user_id,
            )
            .await?;

        Ok(())
    }

    /// Remove an asset from a collection — the collection's OWN id
    /// canonicalized at the boundary, the same law as add_asset.
    pub async fn remove_asset(
        services: &Services,
        collection_id: &str,
        asset_id: &str,
        user_id: &str,
    ) -> Result<()> {
        let collection_id = crate::service::canonical_uuid_input(collection_id);
        let collection_id: &str = &collection_id;
        let asset_id = crate::service::canonical_uuid_input(asset_id);
        let asset_id: &str = &asset_id;
        // Remove asset from collection
        services
            .collections()
            .remove_asset(collection_id, asset_id)
            .await?;

        // Create audit entry
        services
            .audit()
            .create(
                "collection",
                collection_id,
                AuditAction::RemoveFromCollection,
                json!({ "asset_id": asset_id }),
                user_id,
            )
            .await?;

        Ok(())
    }
}
