//! MongoDB implementation of AssetRepository

use bson::doc;
use chrono::Utc;
use futures::TryStreamExt;
use std::collections::HashMap;
use uuid::Uuid;

use crate::db::Database;
use crate::error::{ApiError, Result};
use crate::models::{
    AddTagRequest, Asset, AuditAction, AuditEntry, AuthContext, CreateAssetRequest,
    SearchIndexDrift, Tag, UpdateAssetRequest,
};
use crate::repository::traits::AssetRepository;

/// MongoDB-backed asset repository
pub struct MongoAssetRepository {
    db: Database,
}

impl MongoAssetRepository {
    pub fn new(db: Database) -> Self {
        Self { db }
    }
}

#[async_trait::async_trait]
impl AssetRepository for MongoAssetRepository {
    async fn create(&self, request: CreateAssetRequest, user_id: &str) -> Result<Asset> {
        let now = Utc::now();
        let id = Uuid::new_v4().to_string();

        let tags: Vec<Tag> = request
            .tags
            .into_iter()
            .map(|t| Tag {
                id: Uuid::new_v4().to_string(),
                category: t.category,
                value: t.value,
                added_by: user_id.to_string(),
                added_at: now,
            })
            .collect();

        let asset = Asset {
            id: id.clone(),
            title: request.title,
            content: request.content,
            tags,
            metadata: request.metadata,
            created_at: now,
            updated_at: now,
            created_by: user_id.to_string(),
            updated_by: user_id.to_string(),
            // The activity clock starts unset — readers coalesce to updated_at.
            last_activity_at: None,
            deleted_at: None,
            auth_context: request
                .auth_context
                .or_else(|| Some(AuthContext::default())),
        };

        self.db.assets().insert_one(&asset).await?;

        Ok(asset)
    }

    /// ADOPT (CPO ruling 6d86ee70): materialize an asset with a SPECIFIED
    /// id. Duplicate-barred; audited with a compensating rollback — a
    /// failed audit write DELETES the adopted asset and denies the adopt
    /// (unaudited materialization = silent widening, fail-loud).
    async fn adopt(
        &self,
        id: &str,
        request: CreateAssetRequest,
        user_id: &str,
        provenance: &str,
    ) -> Result<Asset> {
        // Duplicate bar: ANY row with this id (live or soft-deleted).
        let exists = self.db.assets().find_one(doc! { "_id": id }).await?;
        if exists.is_some() {
            return Err(ApiError::Conflict(format!(
                "adopt refused: asset {} already exists in this store (duplicate-barred, ruling 6d86ee70)",
                id
            )));
        }

        let now = Utc::now();
        let tags: Vec<Tag> = request
            .tags
            .iter()
            .map(|t| Tag {
                id: Uuid::new_v4().to_string(),
                category: t.category.clone(),
                value: t.value.clone(),
                added_by: user_id.to_string(),
                added_at: now,
            })
            .collect();

        let asset = Asset {
            id: id.to_string(),
            title: request.title.clone(),
            content: request.content.clone(),
            tags,
            metadata: request.metadata.clone(),
            created_at: now,
            updated_at: now,
            created_by: user_id.to_string(),
            updated_by: user_id.to_string(),
            // The activity clock starts unset — readers coalesce to updated_at.
            last_activity_at: None,
            deleted_at: None,
            auth_context: request
                .auth_context
                .clone()
                .or_else(|| Some(AuthContext::default())),
        };

        self.db.assets().insert_one(&asset).await?;

        // The audit entry — a failure rolls the adopt back (compensating
        // delete + deny; DocumentDB multi-document transactions are
        // limited, the compensate is the honest path with a loud error).
        let entry = AuditEntry {
            id: Uuid::new_v4().to_string(),
            entity_type: "asset".to_string(),
            entity_id: id.to_string(),
            action: AuditAction::Adopt,
            changes: serde_json::json!({
                "title": request.title,
                "provenance": provenance,
                "tags": request.tags.len(),
            }),
            user_id: user_id.to_string(),
            timestamp: now,
        };
        if let Err(e) = self.db.audit().insert_one(&entry).await {
            tracing::error!(
                "ADOPT AUDIT WRITE FAILED for asset {} (rolling the adopt back — an unaudited materialization is a silent widening): {}",
                id,
                e
            );
            self.db.assets().delete_one(doc! { "_id": id }).await?;
            return Err(ApiError::Internal(format!(
                "adopt denied: the audit write failed ({}); the materialization was rolled back",
                e
            )));
        }

        Ok(asset)
    }

    async fn get_by_id(&self, id: &str) -> Result<Asset> {
        let filter = doc! {
            "_id": id,
            "deleted_at": { "$exists": false }
        };

        self.db
            .assets()
            .find_one(filter)
            .await?
            .ok_or_else(|| ApiError::NotFound(format!("Asset not found: {}", id)))
    }

    async fn get_by_id_prefix(&self, prefix: &str) -> Result<Vec<Asset>> {
        // Escape regex metacharacters so a caller-supplied .* or $ stays
        // literal — a bare "." must never match the whole collection.
        // Case-insensitive (agents uppercase ids); the response id is the
        // canonical stored form either way.
        let escaped = regex::escape(prefix);
        let filter = doc! {
            "_id": { "$regex": format!("^{}", escaped), "$options": "i" },
            "deleted_at": { "$exists": false }
        };

        let options = mongodb::options::FindOptions::builder().limit(51).build();

        let mut cursor = self.db.assets().find(filter).with_options(options).await?;
        let mut assets = Vec::new();
        while let Some(asset) = cursor.try_next().await? {
            assets.push(asset);
        }
        Ok(assets)
    }

    async fn update(&self, id: &str, request: UpdateAssetRequest, user_id: &str) -> Result<Asset> {
        let mut update_doc = doc! {
            "$set": {
                "updated_at": Utc::now(),
                "updated_by": user_id
            }
        };

        if let Some(title) = request.title {
            update_doc
                .get_document_mut("$set")
                .unwrap()
                .insert("title", title);
        }

        if let Some(content) = request.content {
            update_doc
                .get_document_mut("$set")
                .unwrap()
                .insert("content", content);
        }

        if let Some(metadata) = request.metadata {
            let bson_metadata = bson::to_bson(&metadata)?;
            update_doc
                .get_document_mut("$set")
                .unwrap()
                .insert("metadata", bson_metadata);
        }

        let filter = doc! {
            "_id": id,
            "deleted_at": { "$exists": false }
        };

        self.db.assets().update_one(filter, update_doc).await?;

        self.get_by_id(id).await
    }

    /// Merge metadata keys — `$set` per dotted key (issue a5daf31d). Never a
    /// full-map replace: `metadata.{k}` upserts each key in place, the keys
    /// the caller does not send are untouched.
    async fn merge_metadata(
        &self,
        id: &str,
        metadata: &HashMap<String, serde_json::Value>,
        user_id: &str,
    ) -> Result<Asset> {
        let mut update_doc = doc! {
            "$set": {
                "updated_at": Utc::now(),
                "updated_by": user_id
            }
        };
        let set = update_doc.get_document_mut("$set").unwrap();
        for (key, value) in metadata {
            let value_bson = bson::to_bson(value)?;
            set.insert(format!("metadata.{key}"), value_bson);
        }

        let filter = doc! {
            "_id": id,
            "deleted_at": { "$exists": false }
        };

        self.db.assets().update_one(filter, update_doc).await?;

        self.get_by_id(id).await
    }

    async fn soft_delete(&self, id: &str) -> Result<()> {
        let filter = doc! {
            "_id": id,
            "deleted_at": { "$exists": false }
        };

        let update = doc! {
            "$set": {
                "deleted_at": Utc::now()
            }
        };

        let result = self.db.assets().update_one(filter, update).await?;

        if result.matched_count == 0 {
            return Err(ApiError::NotFound(format!("Asset not found: {}", id)));
        }

        Ok(())
    }

    async fn list(
        &self,
        limit: i64,
        cursor: Option<&str>,
        asset_type_tag: Option<&str>,
        sort_by: &str,
        order: &str,
    ) -> Result<(Vec<Asset>, Option<String>)> {
        let mut filter = doc! { "deleted_at": { "$exists": false } };

        // Filter by asset type tag if specified
        if let Some(at) = asset_type_tag {
            filter.insert(
                "tags",
                doc! {
                    "$elemMatch": {
                        "category": "asset_type",
                        "value": at
                    }
                },
            );
        }

        // Build sort document
        let sort_order = match order.to_lowercase().as_str() {
            "asc" | "ascending" => 1,
            _ => -1, // Default to descending
        };

        let sort_field = match sort_by {
            "created_at" => "created_at",
            _ => "updated_at", // Default to updated_at
        };

        // Parse cursor and apply proper seek-based pagination.
        if let Some(c) = cursor {
            if let Some((date_str, id)) = c.split_once('|') {
                use chrono::DateTime;
                if let Ok(dt) = date_str.parse::<DateTime<Utc>>() {
                    let bson_dt = mongodb::bson::DateTime::from_millis(dt.timestamp_millis());
                    let comparator = if sort_order == -1 { "$lt" } else { "$gt" };
                    filter.insert(
                        "$or",
                        bson::bson!([
                            { sort_field: { comparator: bson_dt } },
                            { sort_field: bson_dt, "_id": { comparator: id } }
                        ]),
                    );
                } else {
                    let comparator = if sort_order == -1 { "$lt" } else { "$gt" };
                    filter.insert("_id", doc! { comparator: c });
                }
            } else {
                let comparator = if sort_order == -1 { "$lt" } else { "$gt" };
                filter.insert("_id", doc! { comparator: c });
            }
        }

        let options = mongodb::options::FindOptions::builder()
            .sort(doc! { sort_field: sort_order, "_id": sort_order })
            .limit(limit + 1)
            .build();

        let mut cursor = self.db.assets().find(filter).with_options(options).await?;
        let mut assets = Vec::new();

        while let Some(asset) = cursor.try_next().await? {
            assets.push(asset);
        }

        let next_cursor = if assets.len() > limit as usize {
            assets.pop();
            assets.last().map(|a| {
                let date_val = match sort_field {
                    "created_at" => a.created_at.to_rfc3339(),
                    _ => a.updated_at.to_rfc3339(),
                };
                format!("{}|{}", date_val, a.id)
            })
        } else {
            None
        };

        Ok((assets, next_cursor))
    }

    async fn search(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<Asset>, Option<String>)> {
        let mut filter = doc! { "deleted_at": { "$exists": false } };

        if let Some(q) = query {
            if !q.is_empty() {
                let search_query = if q.contains(' ') && !q.starts_with('"') {
                    q.split_whitespace()
                        .map(|w| {
                            if w.starts_with('+') || w.starts_with('-') {
                                w.to_string()
                            } else {
                                format!("+{}", w)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    q.to_string()
                };
                filter.insert("$text", doc! { "$search": search_query });
            }
        }

        if !tag_filters.is_empty() {
            let mut tag_conditions = Vec::new();
            for (category, value) in tag_filters {
                tag_conditions.push(doc! {
                    "tags": {
                        "$elemMatch": {
                            "category": category,
                            "value": value
                        }
                    }
                });
            }
            filter.insert("$and", tag_conditions);
        }

        if let Some(c) = cursor {
            if let Some((date_str, id)) = c.split_once('|') {
                use chrono::DateTime;
                if let Ok(dt) = date_str.parse::<DateTime<Utc>>() {
                    let bson_dt = mongodb::bson::DateTime::from_millis(dt.timestamp_millis());
                    filter.insert(
                        "$or",
                        bson::bson!([
                            { "updated_at": { "$lt": bson_dt } },
                            { "updated_at": bson_dt, "_id": { "$lt": id } }
                        ]),
                    );
                } else {
                    filter.insert("_id", doc! { "$lt": c });
                }
            } else {
                filter.insert("_id", doc! { "$lt": c });
            }
        }

        let options = if query.is_some() {
            mongodb::options::FindOptions::builder()
                .sort(doc! { "score": { "$meta": "textScore" } })
                .limit(limit + 1)
                .build()
        } else {
            mongodb::options::FindOptions::builder()
                .sort(doc! { "updated_at": -1 })
                .limit(limit + 1)
                .build()
        };

        let mut cursor = self.db.assets().find(filter).with_options(options).await?;
        let mut assets = Vec::new();

        while let Some(asset) = cursor.try_next().await? {
            assets.push(asset);
        }

        let next_cursor = if assets.len() > limit as usize {
            assets.pop();
            assets
                .last()
                .map(|a| format!("{}|{}", a.updated_at.to_rfc3339(), a.id))
        } else {
            None
        };

        Ok((assets, next_cursor))
    }

    /// Count assets matching the search filter — the true total for
    /// PaginatedResponse (issue b040d645). Same filter shape as `search`
    /// ($text + tag $elemMatch), cursor-independent.
    /// Full match set for the search plane's POST-FILTER total (issue
    /// 00318672) — mongo twin of the sqlite implementation. Same filter
    /// shape as `search` ($text + tag $elemMatch), no cursor, no limit.
    /// Mongo documents embed tags inline, so no second fetch is needed.
    /// Sort mirrors `search` (textScore when a query is present, else
    /// updated_at desc); ordering is irrelevant to the count contract but
    /// keeps the method's "in search order" shape honest.
    async fn search_authz_rows(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
    ) -> Result<Vec<Asset>> {
        let mut filter = doc! { "deleted_at": { "$exists": false } };

        if let Some(q) = query {
            if !q.is_empty() {
                let search_query = if q.contains(' ') && !q.starts_with('"') {
                    q.split_whitespace()
                        .map(|w| {
                            if w.starts_with('+') || w.starts_with('-') {
                                w.to_string()
                            } else {
                                format!("+{}", w)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    q.to_string()
                };
                filter.insert("$text", doc! { "$search": search_query });
            }
        }

        if !tag_filters.is_empty() {
            let mut tag_conditions = Vec::new();
            for (category, value) in tag_filters {
                tag_conditions.push(doc! {
                    "tags": {
                        "$elemMatch": {
                            "category": category,
                            "value": value
                        }
                    }
                });
            }
            filter.insert("$and", tag_conditions);
        }

        let options = if query.is_some() {
            mongodb::options::FindOptions::builder()
                .sort(doc! { "score": { "$meta": "textScore" } })
                .build()
        } else {
            mongodb::options::FindOptions::builder()
                .sort(doc! { "updated_at": -1 })
                .build()
        };

        let mut cursor = self.db.assets().find(filter).with_options(options).await?;
        let mut assets = Vec::new();
        while let Some(asset) = cursor.try_next().await? {
            assets.push(asset);
        }
        Ok(assets)
    }

    async fn count_search(
        &self,
        query: Option<&str>,
        tag_filters: &[(String, String)],
    ) -> Result<u64> {
        let mut filter = doc! { "deleted_at": { "$exists": false } };

        if let Some(q) = query {
            if !q.is_empty() {
                let search_query = if q.contains(' ') && !q.starts_with('"') {
                    q.split_whitespace()
                        .map(|w| {
                            if w.starts_with('+') || w.starts_with('-') {
                                w.to_string()
                            } else {
                                format!("+{}", w)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    q.to_string()
                };
                filter.insert("$text", doc! { "$search": search_query });
            }
        }

        if !tag_filters.is_empty() {
            let mut tag_conditions = Vec::new();
            for (category, value) in tag_filters {
                tag_conditions.push(doc! {
                    "tags": {
                        "$elemMatch": {
                            "category": category,
                            "value": value
                        }
                    }
                });
            }
            filter.insert("$and", tag_conditions);
        }

        let count = self.db.assets().count_documents(filter).await?;
        Ok(count)
    }

    /// One-query staleness aggregate (LEG 2 rider — payam contract §C.2).
    /// Mongo twin: one aggregation ($match → $group) over the caller-
    /// visible conservative superset. The prefilter narrows the $match to
    /// the same superset the sqlite clause draws (NULL visibility /
    /// public / org / creator / owner_groups-overlap); the prefiltered
    /// authz-rows passes ride the trait defaults (fetch-then-filter —
    /// mongo keeps the honest unoptimized form).
    async fn staleness_probe(
        &self,
        query: Option<&str>,
        tag_filters: &[(String, String)],
        prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
    ) -> Result<crate::models::StalenessProbe> {
        let mut filter = doc! { "deleted_at": { "$exists": false } };

        if let Some(q) = query {
            if !q.is_empty() {
                let search_query = if q.contains(' ') && !q.starts_with('"') {
                    q.split_whitespace()
                        .map(|w| {
                            if w.starts_with('+') || w.starts_with('-') {
                                w.to_string()
                            } else {
                                format!("+{}", w)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    q.to_string()
                };
                filter.insert("$text", doc! { "$search": search_query });
            }
        }

        if !tag_filters.is_empty() {
            let mut tag_conditions = Vec::new();
            for (category, value) in tag_filters {
                tag_conditions.push(doc! {
                    "tags": {
                        "$elemMatch": {
                            "category": category,
                            "value": value
                        }
                    }
                });
            }
            filter.insert("$and", tag_conditions);
        }

        if let Some(pf) = prefilter {
            // Mongo docs ALWAYS carry auth_context (create defaults it) —
            // the grandfathered arm is the EMPTY visibility string here
            // (sqlite's NULL). The prefilter may keep extra rows, never
            // drop a Cedar-visible one.
            let mut arms = vec![
                doc! { "auth_context.visibility": { "$in": ["", "public", "org"] } },
                doc! { "created_by": &pf.sub },
            ];
            if !pf.keys.is_empty() {
                arms.push(doc! {
                    "auth_context.visibility": "team",
                    "auth_context.owner_groups": { "$in": pf.keys.clone() }
                });
            }
            filter.insert("$or", arms);
        }

        let pipeline = vec![
            doc! { "$match": filter },
            doc! {
                "$group": {
                    "_id": null,
                    "count": { "$sum": 1 },
                    "max_updated_at": { "$max": "$updated_at" }
                }
            },
        ];
        let mut cursor = self.db.assets().aggregate(pipeline).await?;
        if let Some(doc) = cursor.try_next().await? {
            let count = doc.get_i64("count").unwrap_or(0).max(0) as u64;
            // updated_at serializes as a BSON datetime — $max returns it
            // verbatim; normalize to RFC3339 (the sqlite twin's string form).
            let max = doc.get("max_updated_at").and_then(|v| {
                v.as_datetime()
                    .map(|dt| dt.to_chrono().to_rfc3339())
                    .or_else(|| v.as_str().map(|s| s.to_string()))
            });
            Ok(crate::models::StalenessProbe {
                count,
                max_updated_at: max,
            })
        } else {
            Ok(crate::models::StalenessProbe {
                count: 0,
                max_updated_at: None,
            })
        }
    }

    /// Count assets matching the list filter — the true total for
    /// /api/assets PaginatedResponse (issue b040d645). Same filter shape as
    /// `list` (asset_type $elemMatch), cursor-independent.
    async fn count_list(&self, asset_type_tag: Option<&str>) -> Result<u64> {
        let mut filter = doc! { "deleted_at": { "$exists": false } };

        if let Some(at) = asset_type_tag {
            filter.insert(
                "tags",
                doc! {
                    "$elemMatch": {
                        "category": "asset_type",
                        "value": at
                    }
                },
            );
        }

        let count = self.db.assets().count_documents(filter).await?;
        Ok(count)
    }

    /// Full match set for the /api/assets listing's POST-FILTER total (issue
    /// eac81884 — the 00318672 pattern ported from search) — mongo twin of
    /// the sqlite implementation. Same filter shape as `list` (asset_type
    /// $elemMatch), no cursor, no limit. Mongo documents embed tags inline,
    /// so no second fetch is needed. Sort mirrors `list`'s default
    /// (updated_at desc, _id desc); ordering is irrelevant to the count
    /// contract but keeps the method's "in list order" shape honest.
    async fn list_authz_rows(&self, asset_type_tag: Option<&str>) -> Result<Vec<Asset>> {
        let mut filter = doc! { "deleted_at": { "$exists": false } };

        if let Some(at) = asset_type_tag {
            filter.insert(
                "tags",
                doc! {
                    "$elemMatch": {
                        "category": "asset_type",
                        "value": at
                    }
                },
            );
        }

        let options = mongodb::options::FindOptions::builder()
            .sort(doc! { "updated_at": -1, "_id": -1 })
            .build();

        let mut cursor = self.db.assets().find(filter).with_options(options).await?;
        let mut assets = Vec::new();
        while let Some(asset) = cursor.try_next().await? {
            assets.push(asset);
        }
        Ok(assets)
    }

    async fn add_tag(&self, asset_id: &str, request: AddTagRequest, user_id: &str) -> Result<Tag> {
        // Verify asset exists
        self.get_by_id(asset_id).await?;

        let tag = Tag {
            id: Uuid::new_v4().to_string(),
            category: request.category,
            value: request.value,
            added_by: user_id.to_string(),
            added_at: Utc::now(),
        };

        let filter = doc! { "_id": asset_id };
        let update = doc! {
            "$push": { "tags": bson::to_bson(&tag)? },
            "$set": { "updated_at": Utc::now() }
        };

        self.db.assets().update_one(filter, update).await?;

        Ok(tag)
    }

    async fn remove_tag(&self, asset_id: &str, tag_id: &str) -> Result<()> {
        let filter = doc! { "_id": asset_id };
        let update = doc! {
            "$pull": { "tags": { "id": tag_id } },
            "$set": { "updated_at": Utc::now() }
        };

        let result = self.db.assets().update_one(filter, update).await?;

        if result.matched_count == 0 {
            return Err(ApiError::NotFound(format!("Asset not found: {}", asset_id)));
        }

        Ok(())
    }

    /// THE SECOND STAMP's writer (ruling (c)): move the parent's ACTIVITY
    /// clock only — `updated_at` (the content clock) is untouched. No-op on
    /// an absent/deleted id (the bump reports nothing to bump; the caller
    /// logs it).
    async fn touch_last_activity(&self, id: &str) -> Result<()> {
        let result = self
            .db
            .assets()
            .update_one(
                doc! { "_id": id, "deleted_at": { "$exists": false } },
                doc! { "$set": { "last_activity_at": bson::DateTime::from_chrono(Utc::now()) } },
            )
            .await?;
        if result.matched_count == 0 {
            return Err(ApiError::NotFound(format!("Asset not found: {}", id)));
        }
        Ok(())
    }

    async fn exists(&self, id: &str) -> Result<bool> {
        let filter = doc! { "_id": id };
        let count = self.db.assets().count_documents(filter).await?;
        Ok(count > 0)
    }

    async fn update_auth_context(&self, id: &str, auth_context: &AuthContext) -> Result<Asset> {
        let filter = doc! {
            "_id": id,
            "deleted_at": { "$exists": false }
        };

        let update = doc! {
            "$set": {
                "auth_context": bson::to_bson(auth_context)?,
                "updated_at": Utc::now()
            }
        };

        let result = self.db.assets().update_one(filter, update).await?;
        if result.matched_count == 0 {
            return Err(ApiError::NotFound(format!("Asset not found: {}", id)));
        }

        self.get_by_id(id).await
    }

    /// Batch content fetch for the compact-path second phase. Mongo has no
    /// content-less compact projection (the trait default delegates to the
    /// full `search`), so this re-reads only the visible page's docs —
    /// ≤limit point reads instead of one per matched row. Absent and
    /// soft-deleted ids are simply missing from the map.
    async fn get_contents(&self, ids: &[String]) -> Result<HashMap<String, String>> {
        let mut out = HashMap::new();
        for id in ids {
            if let Ok(asset) = self.get_by_id(id).await {
                if let Some(c) = asset.content {
                    out.insert(asset.id, c);
                }
            }
        }
        Ok(out)
    }

    async fn reconcile_search_index(
        &self,
        _repair: bool,
        _sample_limit: u32,
    ) -> Result<SearchIndexDrift> {
        // Mongo has NO derived text index — every search queries the
        // documents live, so the index-vs-store drift class cannot exist
        // here. The contract holds by construction; the report is the
        // zeroed shape (repaired=false — nothing was repaired because
        // nothing can drift).
        Ok(SearchIndexDrift {
            indexed_rowids: 0,
            live_assets: 0,
            orphan_count: 0,
            unindexed_count: 0,
            soft_deleted_indexed: 0,
            orphan_samples: Vec::new(),
            unindexed_samples: Vec::new(),
            repaired: false,
        })
    }
}
