//! Relation service

use serde_json::json;

use crate::error::{ApiError, Result};
use crate::models::{AuditAction, CreateRelationRequest, Relation};
use crate::service::AssetService;
use crate::service::Services;

/// Service for relation business logic
pub struct RelationService;

impl RelationService {
    /// Create a new relation with validation
    pub async fn create(
        services: &Services,
        request: CreateRelationRequest,
        user_id: &str,
    ) -> Result<Relation> {
        // RFC 4122 at the id boundary: the endpoints are canonicalized BEFORE
        // the existence check and BEFORE the row is stored — a relation row
        // carries the canonical lowercase form, so every later `==` filter
        // (nghr's boards, the graph walkers) matches it (the 55198181 class).
        let mut request = request;
        request.from_asset_id =
            crate::service::canonical_uuid_input(&request.from_asset_id).into_owned();
        request.to_asset_id =
            crate::service::canonical_uuid_input(&request.to_asset_id).into_owned();
        // Validate source asset exists
        if !services.assets().exists(&request.from_asset_id).await? {
            return Err(ApiError::NotFound(format!(
                "Source asset not found: {}",
                request.from_asset_id
            )));
        }

        // Validate target asset exists
        if !services.assets().exists(&request.to_asset_id).await? {
            return Err(ApiError::NotFound(format!(
                "Target asset not found: {}",
                request.to_asset_id
            )));
        }

        // Prevent self-referential relations
        if request.from_asset_id == request.to_asset_id {
            return Err(ApiError::Validation(
                "Cannot create relation from asset to itself".to_string(),
            ));
        }

        // Check for cycles (for directional relation types)
        if services
            .relations()
            .would_create_cycle(&request.from_asset_id, &request.to_asset_id)
            .await?
        {
            return Err(ApiError::Validation(
                "Creating this relation would create a cycle".to_string(),
            ));
        }

        // Create relation
        let relation = services
            .relations()
            .create(request.clone(), user_id)
            .await?;

        // THE SECOND STAMP (draft ruling (c), ADD576 - "two stamps"): the
        // parent's ACTIVITY clock moves when a child lands under it; the
        // CONTENT clock (`updated_at`) does not. Scope = every relation
        // CREATE whose from-asset is the parent. The relation row is the
        // dangerous artifact and is already committed — a failed bump is
        // logged loud and NEVER fails the create (a 5xx here would invite a
        // retry that duplicates the edge); the stamp is an ordering hint,
        // and its absence on a pre-cut row reads as NULL (readers coalesce
        // to updated_at). A soft-deleted parent is "not found" by the bump
        // and is the same non-fatal class.
        if let Err(e) = services
            .assets()
            .touch_last_activity(&relation.from_asset_id)
            .await
        {
            tracing::warn!(
                "last_activity_at bump failed for parent {} after relation {}: {e}",
                relation.from_asset_id,
                relation.id
            );
        }

        // Create audit entry
        services
            .audit()
            .create(
                "relation",
                &relation.id,
                AuditAction::Create,
                json!({
                    "from_asset_id": relation.from_asset_id,
                    "to_asset_id": relation.to_asset_id,
                    "relation_type": format!("{}", relation.relation_type),
                }),
                user_id,
            )
            .await?;

        Ok(relation)
    }

    /// Get relation by ID
    pub async fn get(services: &Services, id: &str) -> Result<Relation> {
        let id = crate::service::canonical_uuid_input(id);
        services.relations().get_by_id(&id).await
    }

    /// Delete a relation
    pub async fn delete(services: &Services, id: &str, user_id: &str) -> Result<()> {
        let id = crate::service::canonical_uuid_input(id);
        let id: &str = &id;
        // Get relation for audit
        let relation = services.relations().get_by_id(id).await?;

        // Delete relation
        services.relations().delete(id).await?;

        // Create audit entry
        services
            .audit()
            .create(
                "relation",
                id,
                AuditAction::RemoveRelation,
                json!({
                    "from_asset_id": relation.from_asset_id,
                    "to_asset_id": relation.to_asset_id,
                    "relation_type": format!("{}", relation.relation_type),
                }),
                user_id,
            )
            .await?;

        Ok(())
    }

    /// Get all relations for an asset
    pub async fn get_asset_relations(services: &Services, asset_id: &str) -> Result<Vec<Relation>> {
        // Prefix-resolving read (issue e9478d91): a unique short id resolves
        // to the asset; the relations query uses the RESOLVED id.
        let asset = AssetService::resolve(services, asset_id).await?;

        services.relations().get_asset_relations(&asset.id).await
    }

    /// Traverse the relationship graph
    pub async fn traverse_graph(
        services: &Services,
        asset_id: &str,
        max_depth: u32,
    ) -> Result<Vec<GraphNode>> {
        // Prefix-resolving read (issue e9478d91): a unique short id resolves
        // to the asset; the traversal uses the RESOLVED id.
        let asset = AssetService::resolve(services, asset_id).await?;

        let traversal = services
            .relations()
            .traverse_graph(&asset.id, max_depth)
            .await?;

        let nodes = traversal
            .into_iter()
            .map(|(id, depth, relations)| GraphNode {
                asset_id: id,
                depth,
                relations,
            })
            .collect();

        Ok(nodes)
    }
}

/// Node in the relationship graph
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct GraphNode {
    pub asset_id: String,
    pub depth: u32,
    pub relations: Vec<Relation>,
}
