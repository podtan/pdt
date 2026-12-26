//! Repository trait abstractions for database-agnostic data access.
//!
//! Each trait defines the contract for a repository that can be backed
//! by any database (MongoDB, SQLite, PostgreSQL, etc.).

use crate::error::Result;
use crate::models::{
    AddTagRequest, Asset, AuditAction, AuditEntry, AuthContext, Collection, CreateAssetRequest,
    CreateCollectionRequest, CreateRelationRequest, Relation, SearchBandGroup, SearchIndexDrift,
    StalenessProbe, UpdateAssetRequest, UpdateCollectionRequest,
};
use async_trait::async_trait;
use std::collections::HashMap;

/// Conservative caller-narrowing prefilter for the authz-rows passes
/// (LEG 2, workstream da08eead / issue 787505b7 — the "conservative band
/// prefilter into SQL" move the eac81884/00318672 comments name as the
/// next train).
///
/// The SQL fetch narrows to a SUPERSET of the caller's Cedar-visible rows
/// BEFORE the batch-Cedar filter runs: rows that cannot possibly match any
/// View permit arm (another principal's private rows; team rows whose
/// owner_groups share no key with the caller) never leave the store. The
/// Cedar filter stays the AUTHORITY — the prefilter may only keep extra
/// rows (never drop a visible one), so correctness is independent of the
/// SQL form. A backend that cannot narrow simply ignores the prefilter
/// (the trait defaults delegate to the unfiltered forms).
#[derive(Debug, Clone)]
pub struct VisibilityPrefilter {
    /// The caller's sub — the creator arm (`created_by = sub`) is visible
    /// under EVERY visibility value (the ownership permit has no
    /// visibility condition).
    pub sub: String,
    /// The team-match keys: effective_groups ∪ {sub, spn} — the SAME key
    /// set the Cedar team permits consult (entity.rs
    /// user_to_cedar_principal_with_groups: groups ∪ sub ∪ spn).
    pub keys: Vec<String>,
    /// LEG 3 (workstream da08eead): the caller is a WORKSPACE MEMBER of
    /// the asset's instance chain (resolved at read time) — the
    /// team-visibility BASE arm makes every `visibility='team'` row
    /// potentially visible, so the SQL pass must keep team rows WITHOUT
    /// the owner_groups overlap (Cedar stays the authority; the prefilter
    /// may keep extra rows, never drop a visible one).
    pub team_pass_all: bool,
    /// ADD556 member arm (the workspace-share law): the workspace ids the
    /// caller holds a SEAT on (the tocpi member-management form, resolved
    /// on every evaluation). Rows TAGGED `workspace=<one of these>` are
    /// potentially visible through the member arm (a member of W Views
    /// W's OWN children) — the SQL pass must keep them or the lying-empty
    /// survives in listings for band-carrying children (born-empty rows
    /// ride the grandfathered arm only when visibility IS NULL — the
    /// born-empty '' form does NOT). Cedar stays the authority.
    pub member_workspaces: Vec<String>,
}

/// Repository for asset operations.
#[async_trait]
pub trait AssetRepository: Send + Sync {
    /// Create a new asset.
    async fn create(&self, request: CreateAssetRequest, user_id: &str) -> Result<Asset>;

    /// Get asset by ID (excludes soft-deleted).
    async fn get_by_id(&self, id: &str) -> Result<Asset>;

    /// Get live assets whose id starts with `prefix` — the git-style
    /// short-id resolution probe (issue e9478d91). Bounded at 2 rows: the
    /// caller only needs zero (absent), one (unique — resolvable), or
    /// many (ambiguous) to decide. Excludes soft-deleted.
    async fn get_by_id_prefix(&self, prefix: &str) -> Result<Vec<Asset>>;

    /// Update an asset's mutable fields.
    async fn update(&self, id: &str, request: UpdateAssetRequest, user_id: &str) -> Result<Asset>;

    /// Merge metadata keys into an asset — UPSERT per key, never a full-map
    /// replace (issue a5daf31d). The delta-write surface: a writer that owns
    /// a FEW keys (the runtime state report owns observed_state +
    /// last_synced_at) must never delete the keys it does not own. The full
    /// replace stays `update`'s contract.
    async fn merge_metadata(
        &self,
        id: &str,
        metadata: &HashMap<String, serde_json::Value>,
        user_id: &str,
    ) -> Result<Asset>;

    /// Soft delete an asset.
    async fn soft_delete(&self, id: &str) -> Result<()>;

    /// List assets with cursor-based pagination, filtering, and sorting.
    async fn list(
        &self,
        limit: i64,
        cursor: Option<&str>,
        asset_type_tag: Option<&str>,
        sort_by: &str,
        order: &str,
    ) -> Result<(Vec<Asset>, Option<String>)>;

    /// Search assets by text query and/or tag filters.
    async fn search(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<Asset>, Option<String>)>;

    /// Compact search: same matching, ordering, and pagination as `search`,
    /// but the page rows carry NO content. The compact response path only
    /// needs a snippet, which the caller fetches for the visible page via
    /// `get_contents` in a second phase (issue eea5bcff — the full-body
    /// SELECT read every content blob off disk per search, then the response
    /// discarded it).
    ///
    /// Default: delegate to `search` (backends without a content-less
    /// projection return full rows; the second-phase fetch is then a no-op
    /// overwrite with identical values).
    async fn search_compact(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<Asset>, Option<String>)> {
        self.search(query, tag_filters, limit, cursor).await
    }

    /// Full match set for the search plane's POST-FILTER total (issue
    /// 00318672): every live asset matching the text/tag filter, in search
    /// order, NO limit, NO cursor, compact projection (no content — the
    /// total pass never renders bodies), tags loaded batched where the
    /// backend stores them out-of-line. The caller batch-Cedar-filters the
    /// result; the visible count is the honest, caller-scoped total.
    async fn search_authz_rows(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
    ) -> Result<Vec<Asset>>;

    /// `search_authz_rows` with the conservative visibility prefilter
    /// (LEG 2, 787505b7): the same match set narrowed in SQL to a superset
    /// of the caller's Cedar-visible rows. `prefilter: None` = no narrowing
    /// (admin arms) — byte-identical to `search_authz_rows`. Default:
    /// delegate UNNARROWED (backends without a pushdown keep the honest
    /// fetch-then-filter behavior; the SQLite override implements the
    /// narrowing).
    async fn search_authz_rows_prefiltered(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        prefilter: Option<&VisibilityPrefilter>,
    ) -> Result<Vec<Asset>> {
        let _ = prefilter;
        self.search_authz_rows(query, tag_filters).await
    }

    /// THE SEARCH TOTAL PASS'S COUNT FORM (pdt v0.3.81): the same match
    /// set as `search_authz_rows_prefiltered` (the same filter + the same
    /// visibility prefilter) returned as ONE band-group aggregate — per
    /// distinct Cedar-entity input tuple, the row count — so the caller
    /// evaluates Cedar once per band and sums, instead of materializing
    /// the whole match set (the O(store) read-path class on the message
    /// store). `seat_workspaces` folds the per-asset seat OR into the
    /// group key. `None` = this backend has no band-count lane; the caller
    /// falls back to the materialized pass (byte-identical total — the
    /// two forms are pinned equivalent on the SQLite backend). Default:
    /// `None` (the SQLite override implements the aggregate).
    async fn search_band_groups_prefiltered(
        &self,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        prefilter: Option<&VisibilityPrefilter>,
        seat_workspaces: &[String],
    ) -> Result<Option<Vec<SearchBandGroup>>> {
        let _ = (query, tag_filters, prefilter, seat_workspaces);
        Ok(None)
    }

    /// Count assets matching the search filter (text query + tag filters) —
    /// the true total for PaginatedResponse (issue b040d645: the field
    /// existed but was never populated; boards rendered page-local counts
    /// as if they were the whole set). Cursor-independent: counts ALL
    /// matches in the store, not just this page. Pre-visibility: the count
    /// reflects the filter, not the caller's Cedar view. SUPERSEDED as the
    /// search response's total by `search_authz_rows` + post-filter eval
    /// (00318672 — a pre-visibility total lies under any narrowed seat);
    /// retained as a repository primitive (conformance-covered).
    async fn count_search(
        &self,
        query: Option<&str>,
        tag_filters: &[(String, String)],
    ) -> Result<u64>;

    /// Count assets matching the list filter (asset_type tag) — the true
    /// total for /api/assets PaginatedResponse (issue b040d645).
    /// Cursor-independent, pre-visibility — same semantics as count_search.
    async fn count_list(&self, asset_type_tag: Option<&str>) -> Result<u64>;

    /// Full match set for the /api/assets listing's POST-FILTER total (issue
    /// eac81884 — the 00318672 pattern ported from search to the assets
    /// listing): every live asset matching the list filter (asset_type tag),
    /// in list order, NO limit, NO cursor, compact projection (no content —
    /// the total pass never renders bodies), tags loaded batched where the
    /// backend stores them out-of-line. The caller batch-Cedar-filters the
    /// result; the visible count is the honest, caller-scoped total. WHERE
    /// shape kept in lockstep with `list` — the conformance drift guard
    /// asserts id-set equality.
    async fn list_authz_rows(&self, asset_type_tag: Option<&str>) -> Result<Vec<Asset>>;

    /// `list_authz_rows` with the conservative visibility prefilter
    /// (LEG 2, 787505b7) — same contract as
    /// `search_authz_rows_prefiltered`, list filter shape. Default:
    /// delegate UNNARROWED.
    async fn list_authz_rows_prefiltered(
        &self,
        asset_type_tag: Option<&str>,
        prefilter: Option<&VisibilityPrefilter>,
    ) -> Result<Vec<Asset>> {
        let _ = prefilter;
        self.list_authz_rows(asset_type_tag).await
    }

    /// One-query staleness aggregate (LEG 2 rider — payam store-access
    /// contract v1 §C.2, word b0ef60fb 2026-12-08): MAX(updated_at) +
    /// COUNT over the caller-visible conservative superset matching the
    /// search filter — ONE aggregate query, no walk, no row hydration, no
    /// content reads. The freshen-gate second input + step-1 cross-check:
    /// a mailbox/index can compare its high-water mark against the store's
    /// max(updated_at) without walking the set (the block-350 specimen —
    /// a word landing AFTER the index reconcile was invisible to both
    /// sweep and serve). Same prefilter contract as the authz-rows
    /// passes: the probe answers over what the CALLER could see, never
    /// the raw store.
    async fn staleness_probe(
        &self,
        query: Option<&str>,
        tag_filters: &[(String, String)],
        prefilter: Option<&VisibilityPrefilter>,
    ) -> Result<StalenessProbe>;

    /// Batch content fetch for a set of asset ids (compact-path second
    /// phase). Absent and soft-deleted ids are simply missing from the map.
    async fn get_contents(&self, ids: &[String]) -> Result<HashMap<String, String>>;

    /// Add a tag to an asset.
    async fn add_tag(
        &self,
        asset_id: &str,
        request: AddTagRequest,
        user_id: &str,
    ) -> Result<crate::models::Tag>;

    /// Remove a tag from an asset.
    async fn remove_tag(&self, asset_id: &str, tag_id: &str) -> Result<()>;

    /// Check if an asset exists (including soft-deleted).
    async fn exists(&self, id: &str) -> Result<bool>;

    /// THE SECOND STAMP's writer (draft ruling (c), ADD576): move the
    /// asset's ACTIVITY clock (`last_activity_at`) — and ONLY that: the
    /// content clock `updated_at` is untouched. NotFound when no live row
    /// carries the id (the caller decides whether that is loud).
    async fn touch_last_activity(&self, id: &str) -> Result<()>;

    /// Update the auth_context of an asset.
    async fn update_auth_context(&self, id: &str, auth_context: &AuthContext) -> Result<Asset>;

    /// ADOPT: materialize an asset with a SPECIFIED id (same-uuid adopt —
    /// CPO ruling 6d86ee70, the Path A adopt's first-class path; replaces
    /// the barred direct-sqlite restore).
    ///
    /// - duplicate-barred: refuses loudly if the id exists live OR
    ///   soft-deleted (the PK is the hard bar — an adopt over a
    ///   soft-deleted row would be a resurrection, a different operation).
    /// - audited ATOMICALLY: the audit entry (action=adopt, provenance in
    ///   changes) and the asset land in ONE transaction — a failed audit
    ///   write DENIES the adopt (unaudited materialization = silent
    ///   widening, fail-loud).
    /// - additive: plain create keeps minting new uuids; birth semantics
    ///   untouched.
    async fn adopt(
        &self,
        id: &str,
        request: CreateAssetRequest,
        user_id: &str,
        provenance: &str,
    ) -> Result<Asset>;

    /// Search-index reconcile — the refresh contract for the derived FTS
    /// index (the list-shows/GET-404 family: e410455a stale rows,
    /// 92b7a94e dangling entry, 49fe8037 transient GET-404).
    ///
    /// Reports drift between the index and the live asset rows
    /// (orphaned index rowids / unindexed live rows). With `repair=true`
    /// the index is rebuilt from the assets table (the truth) and the
    /// returned numbers are the POST-repair state — the contract: the
    /// index must not serve rows the asset store cannot resolve, and must
    /// know every live row.
    ///
    /// Backends without a derived text index (mongo) return a zeroed
    /// report — the contract holds by construction there.
    async fn reconcile_search_index(
        &self,
        repair: bool,
        sample_limit: u32,
    ) -> Result<SearchIndexDrift>;
}

/// Repository for relation operations.
#[async_trait]
pub trait RelationRepository: Send + Sync {
    /// Create a new relation.
    async fn create(&self, request: CreateRelationRequest, user_id: &str) -> Result<Relation>;

    /// Get relation by ID.
    async fn get_by_id(&self, id: &str) -> Result<Relation>;

    /// Delete a relation.
    async fn delete(&self, id: &str) -> Result<()>;

    /// Get all relations for an asset (both directions).
    async fn get_asset_relations(&self, asset_id: &str) -> Result<Vec<Relation>>;

    /// List all relations of a given type (backfill scans — 1552c098).
    async fn list_by_type(&self, relation_type: &str) -> Result<Vec<Relation>>;

    /// Delete all relations involving an asset.
    async fn delete_by_asset(&self, asset_id: &str) -> Result<u64>;

    /// Traverse the relationship graph from an asset.
    /// Returns (asset_id, depth, relations) tuples.
    async fn traverse_graph(
        &self,
        start_asset_id: &str,
        max_depth: u32,
    ) -> Result<Vec<(String, u32, Vec<Relation>)>>;

    /// Get all descendant asset IDs reachable from a root via outgoing relations.
    async fn get_descendants(&self, root_id: &str) -> Result<Vec<String>>;

    /// Check if adding a relation would create a cycle.
    async fn would_create_cycle(&self, from_id: &str, to_id: &str) -> Result<bool>;
}

/// Repository for collection operations.
#[async_trait]
pub trait CollectionRepository: Send + Sync {
    /// Create a new collection.
    async fn create(&self, request: CreateCollectionRequest, user_id: &str) -> Result<Collection>;

    /// Get collection by ID.
    async fn get_by_id(&self, id: &str) -> Result<Collection>;

    /// Update a collection.
    async fn update(
        &self,
        id: &str,
        request: UpdateCollectionRequest,
        user_id: &str,
    ) -> Result<Collection>;

    /// Delete a collection.
    async fn delete(&self, id: &str) -> Result<()>;

    /// List collections with cursor-based pagination.
    async fn list(
        &self,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<Collection>, Option<String>)>;

    /// Add an asset to a collection.
    async fn add_asset(&self, collection_id: &str, asset_id: &str) -> Result<()>;

    /// Remove an asset from a collection.
    async fn remove_asset(&self, collection_id: &str, asset_id: &str) -> Result<()>;

    /// Remove an asset from all collections.
    async fn remove_asset_from_all(&self, asset_id: &str) -> Result<()>;
}

/// Repository for group operations (workstream 69b4bb4c, task a9f91cfb —
/// PDT-native per-instance groups). Groups live per-instance by
/// construction: the store IS the instance.
#[async_trait]
pub trait GroupRepository: Send + Sync {
    /// Create a group. Name is unique per instance store.
    async fn create_group(
        &self,
        name: &str,
        description: &str,
        user_id: &str,
    ) -> Result<crate::models::Group>;

    /// Get a group by id.
    async fn get_group(&self, id: &str) -> Result<crate::models::Group>;

    /// Find a group by its canonical name.
    async fn get_group_by_name(&self, name: &str) -> Result<Option<crate::models::Group>>;

    /// List all groups in this instance store.
    async fn list_groups(&self) -> Result<Vec<crate::models::Group>>;

    /// Delete a group (its memberships cascade).
    async fn delete_group(&self, id: &str) -> Result<()>;

    /// Add a member (principal id) to a group.
    async fn add_member(
        &self,
        group_id: &str,
        member_id: &str,
        user_id: &str,
    ) -> Result<crate::models::GroupMember>;

    /// Remove a member from a group.
    async fn remove_member(&self, group_id: &str, member_id: &str) -> Result<()>;

    /// List a group's members.
    async fn list_members(&self, group_id: &str) -> Result<Vec<crate::models::GroupMember>>;

    /// Resolve a principal's group NAMES at read time (Phase 1b: the
    /// cedar evaluator merges these into effective_groups per request).
    async fn memberships_for(&self, member_id: &str) -> Result<Vec<String>>;

    /// Is the principal a member of the distinguished instance-admins
    /// group (the admin bypass gate)? Fail-closed on absence.
    async fn is_instance_admin(&self, member_id: &str) -> Result<bool>;
}

/// Repository for audit operations.
// clippy::double_must_use fires on the async_trait expansion (the macro
// adds #[must_use] to the returned Box<dyn Future>, already must_use) —
// repo-wide class on this toolchain (45 instances on HEAD across all five
// traits); scoped here so the audit-prune additions (2c71e4e6) add no new
// instances.
#[async_trait]
#[allow(clippy::double_must_use)]
pub trait AuditRepository: Send + Sync {
    /// Create a new audit entry.
    async fn create(
        &self,
        entity_type: &str,
        entity_id: &str,
        action: AuditAction,
        changes: serde_json::Value,
        user_id: &str,
    ) -> Result<AuditEntry>;

    /// List audit entries with filters and cursor-based pagination.
    /// `action` filters on the canonical stored action string (snake_case,
    /// the AuditAction serde form) — the caller (handler) validates and
    /// normalizes; the repository matches exactly (issue 1aac2ff7).
    async fn list(
        &self,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
        user_id: Option<&str>,
        action: Option<&str>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<AuditEntry>, Option<String>)>;

    /// Get history for a specific entity.
    async fn get_entity_history(
        &self,
        entity_type: &str,
        entity_id: &str,
        limit: i64,
    ) -> Result<Vec<AuditEntry>>;

    /// Count audit entries older than the cutoff — the audit-prune candidate
    /// count (issue 2c71e4e6: the audit-entries retention verb).
    async fn count_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> Result<i64>;

    /// Sample of the newest audit entries older than the cutoff — the
    /// audit-prune DRY-RUN report's sample (issue 2c71e4e6). Timestamp-DESC
    /// order ON PURPOSE: the sample rides the timestamp index (a plain
    /// index-ordered read, bounded by LIMIT for ANY match count), where the
    /// id-ordered shape full-scans the table when the cutoff matches few or
    /// zero rows (the >120s band-class hang). This is a REPORT, not the
    /// archive walk — the exactness contract belongs to the materialized-id
    /// walk (`ids_before` + `list_by_ids`) alone.
    async fn sample_before(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        limit: i64,
    ) -> Result<Vec<AuditEntry>>;

    /// The candidate id set for the audit-prune archive walk — ONE
    /// index-driven pass (`WHERE timestamp < ?`, served by
    /// idx_audit_timestamp; no ORDER BY, so the planner never falls back to
    /// a sort or a rowid scan). The candidate set is STABLE during the
    /// walk: rows created mid-walk carry timestamps newer than the cutoff,
    /// so they are never candidates (issue 2c71e4e6).
    async fn ids_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> Result<Vec<String>>;

    /// Full rows for an EXPLICIT id set — the archive walk's fetch phase.
    /// PK-driven (`id IN (...)`): exact, no re-scan, no cursor. The
    /// per-chunk id-ASC re-scan shape it replaces (`WHERE timestamp < ? AND
    /// id > ? ORDER BY id`) made every 500-row page re-scan forward through
    /// the table on band-class volume — 238,958 candidates ≈ 160 pages ≈
    /// 25–40 min on prod (paydar's 2026-11-07 decode; the materialized-id
    /// shape did the same volume in ~90s manually). The CALLER chunks the
    /// id set and archives every returned row; the row-count verify refuses
    /// a partial archive (issue 2c71e4e6).
    async fn list_by_ids(&self, ids: &[String]) -> Result<Vec<AuditEntry>>;

    /// Delete audit entries older than the cutoff — the audit-prune delete
    /// verb. Returns the rows affected. The CALLER archives + verifies the
    /// archive FIRST (archive-then-delete; the archive is the record — no
    /// silent deletes, issue 2c71e4e6).
    ///
    /// LOCK-HOLD BOUND (P1 incident 2026-11-22, issue 57bab0a9):
    /// implementations MUST bound the write-lock hold — chunk the delete
    /// and commit per chunk (the sqlite implementation deletes in 500-row
    /// PK chunks with a yield between chunks). A single-statement bulk
    /// delete holds the store's write lock for a volume × disk-speed
    /// duration, saturates the per-instance pool behind it (blocked
    /// writers hold connections for the busy_timeout), and starves the
    /// read path — the THQ console blackout class. The archive-then-delete
    /// caller's verify (deleted == archived, post-count 0) is chunk-safe:
    /// rows created mid-prune are newer than the cutoff and never
    /// candidates.
    async fn delete_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> Result<u64>;
}
