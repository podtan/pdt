//! Audit model

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::datetime_format;

/// Types of audited actions
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    Create,
    Update,
    Delete,
    AddTag,
    RemoveTag,
    AddRelation,
    RemoveRelation,
    AddToCollection,
    RemoveFromCollection,
    AddMember,
    RemoveMember,
    AdminBypass,
    Adopt,
    /// The scope-guard LOG-mode event (c8ad40e3 spec §4): a platform-wide
    /// grant attempt from a non-owning context, recorded — not refused
    /// (the evidence leg for the flip decision).
    ScopeGuardRefusal,
}

impl std::fmt::Display for AuditAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditAction::Create => write!(f, "create"),
            AuditAction::Update => write!(f, "update"),
            AuditAction::Delete => write!(f, "delete"),
            AuditAction::AddTag => write!(f, "add_tag"),
            AuditAction::RemoveTag => write!(f, "remove_tag"),
            AuditAction::AddRelation => write!(f, "add_relation"),
            AuditAction::RemoveRelation => write!(f, "remove_relation"),
            AuditAction::AddToCollection => write!(f, "add_to_collection"),
            AuditAction::RemoveFromCollection => write!(f, "remove_from_collection"),
            AuditAction::AddMember => write!(f, "add_member"),
            AuditAction::RemoveMember => write!(f, "remove_member"),
            AuditAction::AdminBypass => write!(f, "admin_bypass"),
            AuditAction::Adopt => write!(f, "adopt"),
            AuditAction::ScopeGuardRefusal => write!(f, "scope_guard_refusal"),
        }
    }
}

/// Audit log entry
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditEntry {
    #[serde(rename = "_id")]
    pub id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub action: AuditAction,
    pub changes: serde_json::Value,
    pub user_id: String,
    #[serde(with = "datetime_format")]
    pub timestamp: DateTime<Utc>,
}
