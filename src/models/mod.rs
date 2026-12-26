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
    auth_context_from_band_columns, generate_snippet, AdoptAssetRequest, Asset, CreateAssetRequest,
    MergeMetadataRequest, SearchBandGroup, SearchIndexDrift, SearchResult, StalenessProbe,
    TagSummary, UpdateAssetRequest, UpdateAuthContextRequest,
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

/// `Option<DateTime<Utc>>` form of [`datetime_format`] — a present value
/// serializes exactly as `datetime_format` does (so a wire consumer cannot
/// tell the two lanes apart); an absent value is OMITTED from the object,
/// never serialized as `null` (a reader must distinguish "no activity
/// recorded" from "activity at the epoch"). BSON's native form is used
/// when the serializer is not human-readable, exactly as the required
/// field does, so the two lanes stay one storage shape.
pub mod opt_datetime_format {
    use chrono::{DateTime, Utc};
    use serde::{self, Deserializer, Serializer};

    pub fn serialize<S>(date: &Option<DateTime<Utc>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match date {
            Some(dt) => super::datetime_format::serialize(dt, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        // A dedicated option visitor (never a serde_json::Value round trip):
        // the same deserializer must accept BSON's NATIVE datetime when the
        // store is Mongo, exactly as the required field does.
        struct OptVisitor;
        impl<'de> serde::de::Visitor<'de> for OptVisitor {
            type Value = Option<DateTime<Utc>>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an RFC3339 datetime or null")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(None)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(None)
            }

            fn visit_some<D>(self, d: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                super::datetime_format::deserialize(d).map(Some)
            }
        }
        deserializer.deserialize_option(OptVisitor)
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
