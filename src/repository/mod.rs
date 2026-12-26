//! Repository layer for database operations
//!
//! This module defines trait abstractions for all repositories and provides
//! concrete implementations for different database backends.

pub mod traits;

mod mongo_asset_repository;
mod mongo_audit_repository;
mod mongo_collection_repository;
mod mongo_group_repository;
mod mongo_relation_repository;

pub use mongo_asset_repository::MongoAssetRepository;
pub use mongo_audit_repository::MongoAuditRepository;
pub use mongo_collection_repository::MongoCollectionRepository;
pub use mongo_group_repository::MongoGroupRepository;
pub use mongo_relation_repository::MongoRelationRepository;
pub use traits::{
    AssetRepository, AuditRepository, CollectionRepository, GroupRepository, RelationRepository,
};

// SQLite repositories are UNCONDITIONALLY compiled: sqlx is non-optional and
// tenant.rs instantiates these for every instance leaf regardless of which
// backend backs the ROOT database. The `sqlite-backend` feature gates only
// the ROOT-database SELECTION (config.rs DatabaseBackend + main.rs wiring).
mod sqlite_asset_repository;
mod sqlite_audit_repository;
mod sqlite_collection_repository;
mod sqlite_group_repository;
mod sqlite_relation_repository;

/// Migration 005 idempotent column add (ruling (c), the second stamp) - called
/// at every sqlite pool site right after the 004 block.
pub use sqlite_asset_repository::ensure_last_activity_at_column;
pub use sqlite_asset_repository::SqliteAssetRepository;
pub use sqlite_asset_repository::{
    build_prefix_range_sql, build_search_band_groups_sql, build_search_filter_sql,
    build_search_where, build_staleness_probe_sql, finish_search_order, prefix_range_upper_bound,
    SearchCursorKind,
};
pub use sqlite_audit_repository::SqliteAuditRepository;
pub use sqlite_collection_repository::SqliteCollectionRepository;
pub use sqlite_group_repository::SqliteGroupRepository;
pub use sqlite_relation_repository::SqliteRelationRepository;
