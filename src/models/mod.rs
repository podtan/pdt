//! Data models for PDT

mod access;
mod asset;
mod audit;
mod auth_context;
mod collection;
pub mod directory;
pub mod group;
mod relation;
pub mod roles;
mod tag;

pub use access::{AccessGrant, AccessViewer, AssetAccessReport, UnenumerableGrant};
pub use asset::{
    generate_snippet, AdoptAssetRequest, Asset, CreateAssetRequest, MergeMetadataRequest,
    SearchIndexDrift, SearchResult, StalenessProbe, TagSummary, UpdateAssetRequest,
    UpdateAuthContextRequest,
};
pub use audit::{AuditAction, AuditEntry};
pub use auth_context::{AuthContext, WorkspaceDefaultBand};
pub use collection::{
    AddAssetRequest, Collection, CreateCollectionRequest, UpdateCollectionRequest,
};
pub use directory::{DirectoryEntry, UpsertDirectoryRequest};
pub use group::{
    AddGroupMemberRequest, CreateGroupRequest, Group, GroupMember, GroupMembersResponse,
    MemberGroupsResponse, INSTANCE_ADMINS_GROUP, INSTANCE_ADMINS_GROUP_ID,
};
pub use relation::{CreateRelationRequest, Relation, RelationType};
pub use roles::{MembershipRoleRow, RoleAnswer};
pub use tag::{validate_category, validate_value, AddTagRequest, Tag};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Custom datetime serialization that writes:
/// - **JSON** (human-readable): RFC3339 strings for API responses
/// - **BSON** (non-human-readable): native BSON datetimes for MongoDB storage
///
/// Deserialization handles both native BSON datetimes, RFC3339 strings (legacy data),
/// and extended JSON `{"$date": ...}` format for full backward compatibility.
pub mod datetime_format {
    use chrono::{DateTime, Utc};
    use serde::{self, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(date: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            // JSON API responses: RFC3339 string
            serializer.serialize_str(&date.to_rfc3339())
        } else {
            // BSON/MongoDB storage: native BSON datetime
            let bson_dt = bson::DateTime::from_chrono(*date);
            bson_dt.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error;

        // Support native BSON datetime, RFC3339 strings (legacy), and extended JSON
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum DateTimeFormat {
            BsonNative(bson::DateTime),
            Rfc3339(String),
            BsonExtJson(BsonDateTimeExtJson),
        }

        #[derive(Deserialize)]
        struct BsonDateTimeExtJson {
            #[serde(rename = "$date")]
            date: BsonDateInner,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum BsonDateInner {
            NumberLong {
                #[serde(rename = "$numberLong")]
                number_long: String,
            },
            Millis(i64),
        }

        match DateTimeFormat::deserialize(deserializer)? {
            DateTimeFormat::BsonNative(bson_dt) => Ok(bson_dt.to_chrono()),
            DateTimeFormat::Rfc3339(s) => DateTime::parse_from_rfc3339(&s)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| D::Error::custom(format!("Invalid datetime format: {}", e))),
            DateTimeFormat::BsonExtJson(ext) => {
                let millis = match ext.date {
                    BsonDateInner::NumberLong { number_long } => number_long
                        .parse::<i64>()
                        .map_err(|e| D::Error::custom(format!("Invalid numberLong: {}", e)))?,
                    BsonDateInner::Millis(m) => m,
                };
                DateTime::from_timestamp_millis(millis)
                    .ok_or_else(|| D::Error::custom("Invalid timestamp"))
            }
        }
    }
}

/// Pagination parameters
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct PaginationParams {
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub cursor: Option<String>,
}

fn default_limit() -> i64 {
    20
}

/// Paginated response wrapper
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PaginatedResponse<T> {
    pub data: Vec<T>,
    pub next_cursor: Option<String>,
    /// Absent (never null) when the caller opted out of the total pass via
    /// `total=false` (issue 114616ac) — the count is never a guess, and a
    /// missing field cannot be misread as zero. Every caller that does not
    /// opt out keeps today's byte-identical `total: n`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
}
