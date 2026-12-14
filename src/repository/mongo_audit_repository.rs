//! MongoDB implementation of AuditRepository

use bson::doc;
use chrono::Utc;
use futures::TryStreamExt;
use uuid::Uuid;

use crate::db::Database;
use crate::error::Result;
use crate::models::{AuditAction, AuditEntry};
use crate::repository::traits::AuditRepository;

/// MongoDB-backed audit repository
pub struct MongoAuditRepository {
    db: Database,
}

impl MongoAuditRepository {
    pub fn new(db: Database) -> Self {
        Self { db }
    }
}

#[async_trait::async_trait]
impl AuditRepository for MongoAuditRepository {
    async fn create(
        &self,
        entity_type: &str,
        entity_id: &str,
        action: AuditAction,
        changes: serde_json::Value,
        user_id: &str,
    ) -> Result<AuditEntry> {
        let entry = AuditEntry {
            id: Uuid::new_v4().to_string(),
            entity_type: entity_type.to_string(),
            entity_id: entity_id.to_string(),
            action,
            changes,
            user_id: user_id.to_string(),
            timestamp: Utc::now(),
        };

        self.db.audit().insert_one(&entry).await?;

        Ok(entry)
    }

    async fn list(
        &self,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
        user_id: Option<&str>,
        action: Option<&str>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<AuditEntry>, Option<String>)> {
        let mut filter = doc! {};

        if let Some(et) = entity_type {
            filter.insert("entity_type", et);
        }

        if let Some(ei) = entity_id {
            filter.insert("entity_id", ei);
        }

        if let Some(ui) = user_id {
            filter.insert("user_id", ui);
        }

        if let Some(a) = action {
            filter.insert("action", a);
        }

        // Keyset pagination on the SORT KEY (timestamp DESC, _id DESC) — the
        // same `timestamp|id` compound-cursor form the asset list uses (and
        // the sqlite audit repository now mirrors). The previous cursor
        // filtered `_id < cursor` against a timestamp-ordered walk: random
        // ids made each page an arbitrary subset (duplicate rows, gaps,
        // spurious early exhaustion). Bare-id cursors (pre-fix form) keep
        // the legacy filter for in-flight paginations across a deploy; an
        // unparseable timestamp in a compound cursor degrades to the same
        // legacy filter rather than failing the walk.
        if let Some(c) = cursor {
            match c.split_once('|').and_then(|(ts, id)| {
                chrono::DateTime::parse_from_rfc3339(ts)
                    .ok()
                    .map(|dt| (dt.with_timezone(&Utc), id.to_string()))
            }) {
                Some((ts, id)) => {
                    let ts_bson = bson::DateTime::from(ts);
                    filter.insert(
                        "$or",
                        vec![
                            doc! { "timestamp": { "$lt": ts_bson } },
                            doc! { "timestamp": ts_bson, "_id": { "$lt": id } },
                        ],
                    );
                }
                None => {
                    filter.insert("_id", doc! { "$lt": c });
                }
            }
        }

        let options = mongodb::options::FindOptions::builder()
            .sort(doc! { "timestamp": -1, "_id": -1 })
            .limit(limit + 1)
            .build();

        let mut cursor = self.db.audit().find(filter).with_options(options).await?;
        let mut entries = Vec::new();

        while let Some(entry) = cursor.try_next().await? {
            entries.push(entry);
        }

        let next_cursor = if entries.len() > limit as usize {
            entries.pop();
            entries
                .last()
                .map(|e| format!("{}|{}", e.timestamp.to_rfc3339(), e.id))
        } else {
            None
        };

        Ok((entries, next_cursor))
    }

    async fn get_entity_history(
        &self,
        entity_type: &str,
        entity_id: &str,
        limit: i64,
    ) -> Result<Vec<AuditEntry>> {
        let filter = doc! {
            "entity_type": entity_type,
            "entity_id": entity_id
        };

        let options = mongodb::options::FindOptions::builder()
            .sort(doc! { "timestamp": -1 })
            .limit(limit)
            .build();

        let mut cursor = self.db.audit().find(filter).with_options(options).await?;
        let mut entries = Vec::new();

        while let Some(entry) = cursor.try_next().await? {
            entries.push(entry);
        }

        Ok(entries)
    }

    async fn count_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> Result<i64> {
        let filter = doc! { "timestamp": { "$lt": bson::DateTime::from(cutoff) } };
        let count = self.db.audit().count_documents(filter).await?;
        Ok(count as i64)
    }

    async fn ids_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> Result<Vec<String>> {
        // ONE index-driven pass (the timestamp index serves the filter; no
        // sort) — the candidate id set for the archive walk (see the trait
        // doc). Projection onto _id only: the walk's heavy rows
        // (changes_json) are fetched per explicit-id chunk by list_by_ids,
        // not here.
        let filter = doc! { "timestamp": { "$lt": bson::DateTime::from(cutoff) } };
        let options = mongodb::options::FindOptions::builder()
            .projection(doc! { "_id": 1 })
            .build();
        let mut cur = self
            .db
            .audit()
            .clone_with_type::<bson::Document>()
            .find(filter)
            .with_options(options)
            .await?;
        let mut ids = Vec::new();
        while let Some(row) = cur.try_next().await? {
            if let Some(bson::Bson::String(id)) = row.get("_id") {
                ids.push(id.clone());
            }
        }
        Ok(ids)
    }

    async fn list_by_ids(&self, ids: &[String]) -> Result<Vec<AuditEntry>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        // PK-driven $in — exact, no re-scan (see the trait doc); sorted by
        // _id for a deterministic archive order.
        let in_list: Vec<bson::Bson> = ids.iter().map(|s| bson::Bson::String(s.clone())).collect();
        let filter = doc! { "_id": { "$in": in_list } };
        let options = mongodb::options::FindOptions::builder()
            .sort(doc! { "_id": 1 })
            .build();
        let mut cur = self.db.audit().find(filter).with_options(options).await?;
        let mut entries = Vec::new();
        while let Some(entry) = cur.try_next().await? {
            entries.push(entry);
        }
        Ok(entries)
    }

    async fn sample_before(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        limit: i64,
    ) -> Result<Vec<AuditEntry>> {
        // Newest-first sample for the dry-run report (see the trait doc):
        // timestamp-DESC, bounded by LIMIT — the id-ordered shape full-scans
        // when the cutoff matches few/zero rows.
        let filter = doc! { "timestamp": { "$lt": bson::DateTime::from(cutoff) } };
        let options = mongodb::options::FindOptions::builder()
            .sort(doc! { "timestamp": -1, "_id": -1 })
            .limit(limit)
            .build();

        let mut cur = self.db.audit().find(filter).with_options(options).await?;
        let mut entries = Vec::new();

        while let Some(entry) = cur.try_next().await? {
            entries.push(entry);
        }

        Ok(entries)
    }

    async fn delete_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> Result<u64> {
        let filter = doc! { "timestamp": { "$lt": bson::DateTime::from(cutoff) } };
        let result = self.db.audit().delete_many(filter).await?;
        Ok(result.deleted_count)
    }
}
