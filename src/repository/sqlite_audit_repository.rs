//! SQLite implementation of AuditRepository

use chrono::Utc;
use sqlx::sqlite::SqlitePool;
use uuid::Uuid;

use crate::error::Result;
use crate::models::{AuditAction, AuditEntry};
use crate::repository::traits::AuditRepository;

pub struct SqliteAuditRepository {
    pool: SqlitePool,
}

impl SqliteAuditRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    fn parse_action(s: &str) -> AuditAction {
        match s {
            "create" => AuditAction::Create,
            "update" => AuditAction::Update,
            "delete" => AuditAction::Delete,
            "add_tag" => AuditAction::AddTag,
            "remove_tag" => AuditAction::RemoveTag,
            "add_relation" => AuditAction::AddRelation,
            "remove_relation" => AuditAction::RemoveRelation,
            "add_to_collection" => AuditAction::AddToCollection,
            "remove_from_collection" => AuditAction::RemoveFromCollection,
            "add_member" => AuditAction::AddMember,
            "remove_member" => AuditAction::RemoveMember,
            "admin_bypass" => AuditAction::AdminBypass,
            "adopt" => AuditAction::Adopt,
            _ => AuditAction::Update,
        }
    }
}

#[async_trait::async_trait]
impl AuditRepository for SqliteAuditRepository {
    async fn create(
        &self,
        entity_type: &str,
        entity_id: &str,
        action: AuditAction,
        changes: serde_json::Value,
        user_id: &str,
    ) -> Result<AuditEntry> {
        let id = Uuid::new_v4().to_string();
        let timestamp = Utc::now();
        let changes_json = serde_json::to_string(&changes).unwrap_or_else(|_| "{}".to_string());
        let action_str = action.to_string();

        sqlx::query(
            "INSERT INTO audit_entries (id, entity_type, entity_id, action, changes_json, user_id, timestamp)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(entity_type)
        .bind(entity_id)
        .bind(&action_str)
        .bind(&changes_json)
        .bind(user_id)
        .bind(timestamp.to_rfc3339())
        .execute(&self.pool)
        .await?;

        Ok(AuditEntry {
            id,
            entity_type: entity_type.to_string(),
            entity_id: entity_id.to_string(),
            action,
            changes,
            user_id: user_id.to_string(),
            timestamp,
        })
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
        let mut query_str = String::from(
            "SELECT id, entity_type, entity_id, action, changes_json, user_id, timestamp
             FROM audit_entries WHERE 1=1",
        );

        if entity_type.is_some() {
            query_str.push_str(" AND entity_type = ?");
        }
        if entity_id.is_some() {
            query_str.push_str(" AND entity_id = ?");
        }
        if user_id.is_some() {
            query_str.push_str(" AND user_id = ?");
        }
        if action.is_some() {
            query_str.push_str(" AND action = ?");
        }
        // Keyset pagination on the SORT KEY (timestamp DESC, id DESC) — the
        // same `timestamp|id` compound-cursor form the asset list uses. The
        // previous cursor filtered `id < ?` (a lexicographic UUID compare)
        // against a timestamp-ordered walk: random ids made each page an
        // arbitrary subset (duplicate rows across pages, gaps, and spurious
        // early exhaustion when the cursor id sorted low) — an unfiltered
        // audit walk silently truncated + duplicated (the measurement
        // artifact behind the false "fame write-path coverage gap" premise,
        // issue 3efb7982). Bare-id cursors (pre-fix form) keep the legacy
        // filter for in-flight paginations across a deploy.
        if let Some(c) = cursor {
            if c.contains('|') {
                query_str.push_str(" AND (timestamp < ? OR (timestamp = ? AND id < ?))");
            } else {
                query_str.push_str(" AND id < ?");
            }
        }

        query_str.push_str(" ORDER BY timestamp DESC, id DESC LIMIT ?");

        let mut q = sqlx::query_as::<_, AuditRow>(&query_str);

        if let Some(et) = entity_type {
            q = q.bind(et);
        }
        if let Some(ei) = entity_id {
            q = q.bind(ei);
        }
        if let Some(ui) = user_id {
            q = q.bind(ui);
        }
        if let Some(a) = action {
            q = q.bind(a);
        }
        if let Some(c) = cursor {
            if let Some((ts, id)) = c.split_once('|') {
                q = q.bind(ts).bind(ts).bind(id);
            } else {
                q = q.bind(c);
            }
        }

        let rows = q.bind(limit + 1).fetch_all(&self.pool).await?;

        let mut entries: Vec<AuditEntry> = rows
            .into_iter()
            .map(|r| AuditEntry {
                id: r.id,
                entity_type: r.entity_type,
                entity_id: r.entity_id,
                action: SqliteAuditRepository::parse_action(&r.action),
                changes: serde_json::from_str(&r.changes_json).unwrap_or_default(),
                user_id: r.user_id,
                timestamp: chrono::DateTime::parse_from_rfc3339(&r.timestamp)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
            .collect();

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
        let rows = sqlx::query_as::<_, AuditRow>(
            "SELECT id, entity_type, entity_id, action, changes_json, user_id, timestamp
             FROM audit_entries WHERE entity_type = ? AND entity_id = ?
             ORDER BY timestamp DESC LIMIT ?",
        )
        .bind(entity_type)
        .bind(entity_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let entries = rows
            .into_iter()
            .map(|r| AuditEntry {
                id: r.id,
                entity_type: r.entity_type,
                entity_id: r.entity_id,
                action: SqliteAuditRepository::parse_action(&r.action),
                changes: serde_json::from_str(&r.changes_json).unwrap_or_default(),
                user_id: r.user_id,
                timestamp: chrono::DateTime::parse_from_rfc3339(&r.timestamp)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
            .collect();

        Ok(entries)
    }

    async fn count_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> Result<i64> {
        // The timestamp column stores RFC3339 strings written by `create`
        // via Utc::now().to_rfc3339() — uniform +00:00 offset, so lexical
        // comparison IS chronological comparison (the same ordering
        // assumption the list/get_entity_history ORDER BY already makes).
        let cutoff_str = cutoff.to_rfc3339();
        let (count,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM audit_entries WHERE timestamp < ?")
                .bind(&cutoff_str)
                .fetch_one(&self.pool)
                .await?;
        Ok(count)
    }

    async fn ids_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> Result<Vec<String>> {
        // ONE index-driven pass: idx_audit_timestamp serves the filter; no
        // ORDER BY — the id-ordered shape re-scans forward through the table
        // per page on band-class volume (the >120s hang, issue 2c71e4e6).
        // The uniform +00:00 offset makes lexical comparison chronological
        // (the same assumption count_before makes).
        let cutoff_str = cutoff.to_rfc3339();
        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT id FROM audit_entries WHERE timestamp < ?")
                .bind(&cutoff_str)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    async fn list_by_ids(&self, ids: &[String]) -> Result<Vec<AuditEntry>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        // PK-driven IN-list — exact, no re-scan, no cursor (see the trait
        // doc). ORDER BY id ASC keeps the archive deterministic (the PK
        // index serves the sort on a 500-row chunk).
        let placeholders = vec!["?"; ids.len()].join(", ");
        let sql = format!(
            "SELECT id, entity_type, entity_id, action, changes_json, user_id, timestamp
             FROM audit_entries WHERE id IN ({placeholders})
             ORDER BY id ASC"
        );
        let mut query = sqlx::query_as::<_, AuditRow>(&sql);
        for id in ids {
            query = query.bind(id);
        }
        let rows = query.fetch_all(&self.pool).await?;

        let entries: Vec<AuditEntry> = rows
            .into_iter()
            .map(|r| AuditEntry {
                id: r.id,
                entity_type: r.entity_type,
                entity_id: r.entity_id,
                action: SqliteAuditRepository::parse_action(&r.action),
                changes: serde_json::from_str(&r.changes_json).unwrap_or_default(),
                user_id: r.user_id,
                timestamp: chrono::DateTime::parse_from_rfc3339(&r.timestamp)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
            .collect();

        Ok(entries)
    }

    async fn sample_before(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        limit: i64,
    ) -> Result<Vec<AuditEntry>> {
        // Timestamp-DESC, index-driven: idx_audit_timestamp serves the range
        // scan, so the read is bounded by LIMIT for ANY match count — the
        // id-ordered shape (ORDER BY id) full-scans the table when the cutoff
        // matches few/zero rows (the >120s band-class hang, issue 2c71e4e6).
        // The uniform +00:00 offset makes lexical comparison chronological
        // (the same assumption count_before makes).
        let cutoff_str = cutoff.to_rfc3339();
        let rows = sqlx::query_as::<_, AuditRow>(
            "SELECT id, entity_type, entity_id, action, changes_json, user_id, timestamp
             FROM audit_entries WHERE timestamp < ?
             ORDER BY timestamp DESC LIMIT ?",
        )
        .bind(&cutoff_str)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let entries = rows
            .into_iter()
            .map(|r| AuditEntry {
                id: r.id,
                entity_type: r.entity_type,
                entity_id: r.entity_id,
                action: SqliteAuditRepository::parse_action(&r.action),
                changes: serde_json::from_str(&r.changes_json).unwrap_or_default(),
                user_id: r.user_id,
                timestamp: chrono::DateTime::parse_from_rfc3339(&r.timestamp)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
            .collect();

        Ok(entries)
    }

    async fn delete_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> Result<u64> {
        // CHUNKED DELETE (P1 incident 2026-11-22, issue 57bab0a9): the
        // single-statement form ("DELETE ... WHERE timestamp < ?") held the
        // leaf's SQLite WRITE LOCK for the whole delete — duration
        // proportional to candidate volume × disk speed — and the
        // per-instance 3-connection pool saturated behind it: blocked
        // writers (every audit-riding write, the THQ reconciler's state
        // reports) hold a connection for the 5s busy_timeout before failing
        // SQLITE_BUSY, and readers starve behind them (the THQ console
        // blackout until a PDT restart). This form re-selects a bounded
        // chunk per iteration (the timestamp index serves the range; PK
        // IN-list deletes) and COMMITS per chunk — the write lock is
        // released between chunks, the WAL auto-checkpoint drains
        // incrementally, and no reader or writer ever faces a long-held
        // lock at any volume or disk speed. Rows created mid-prune are
        // newer than the cutoff and never candidates, so per-chunk
        // re-selection cannot drift off the archived set.
        const DELETE_CHUNK: i64 = 500; // = the archive walk's ARCHIVE_PAGE
        let cutoff_str = cutoff.to_rfc3339();
        let mut total: u64 = 0;
        loop {
            let ids: Vec<(String,)> =
                sqlx::query_as("SELECT id FROM audit_entries WHERE timestamp < ? LIMIT ?")
                    .bind(&cutoff_str)
                    .bind(DELETE_CHUNK)
                    .fetch_all(&self.pool)
                    .await?;
            if ids.is_empty() {
                break;
            }
            let placeholders = vec!["?"; ids.len()].join(", ");
            let sql = format!("DELETE FROM audit_entries WHERE id IN ({placeholders})");
            let mut query = sqlx::query(&sql);
            for (id,) in &ids {
                query = query.bind(id);
            }
            let result = query.execute(&self.pool).await?;
            total += result.rows_affected();
            if ids.len() < DELETE_CHUNK as usize {
                break;
            }
            // Yield between chunks: the per-chunk commit already released
            // the write lock; the sleep also lets a pending WAL checkpoint
            // drain before the next chunk takes the lock again.
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Ok(total)
    }
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    id: String,
    entity_type: String,
    entity_id: String,
    action: String,
    changes_json: String,
    user_id: String,
    timestamp: String,
}
