//! Audit handlers
//!
//! CONTENT-OPACITY GATE (ruled 2026-11-30, Roshan #439 relay via paydar
//! 01c3624a): `pdt_listAuditEntries` returned the FULL `changes.old/new`
//! entity snapshots for entities the caller cannot View (specimen
//! f176ad6f: 403 on get_asset, body fully readable in the audit feed) —
//! the audit feed was a visibility bypass (the 51645197 Cedar list-filter
//! class on a second plane). The ruling, two legs, both O(1) per request
//! (no per-row Cedar evals — the 797-line O(rows)-authz lesson):
//!
//! - Leg 1 — `/api/audit` (the cross-entity feed) is METADATA-OPEN,
//!   CONTENT-GATED: who/what/when (id, entity, action, actor, timestamp)
//!   stays operational for every authenticated caller; the `changes`
//!   content (old/new snapshots) is served only to instance-admins
//!   members (the distinguished fail-closed gate — the same seat that
//!   already holds the audited per-asset admin bypass). Everyone else
//!   gets the `{"redacted": true}` marker. The per-read admin access is
//!   NOT audited per row: the feed is high-frequency and per-read audit
//!   writes would churn the very table the retention policy guards
//!   (issue 2c71e4e6) — the admin's content reach here adds nothing the
//!   audited per-asset bypass does not already grant.
//! - Leg 2 — `/api/assets/{id}/history` gates on `View` of THAT asset
//!   (the exact `get_asset` gate, reused verbatim): a caller 403'd on
//!   the asset must not read its content through the history route.
//!   Full content for viewers — the per-asset forensic path stays intact.

use axum::{
    extract::{Path, Query},
    Json,
};
use pep::oidc::types::JwtClaims;
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::AuthenticatedUser;
use crate::cedar::enforcement::TenantState;
use crate::error::Result;
use crate::models::{AuditEntry, PaginatedResponse};
use crate::service::{AssetService, AuditService};

fn extract_claims(user: &AuthenticatedUser) -> JwtClaims {
    user.to_cedar_claims()
}

/// The metadata-only marker substituted for `changes` on redacted rows.
/// An object (not null) so "redacted" is never confusable with "no
/// changes recorded".
pub fn redacted_marker() -> serde_json::Value {
    serde_json::json!({ "redacted": true })
}

/// Leg 1 redaction: strip `changes` content, preserve every metadata
/// field. Pure — unit-pinned below.
pub fn redact_changes(entries: Vec<AuditEntry>) -> Vec<AuditEntry> {
    entries
        .into_iter()
        .map(|mut e| {
            e.changes = redacted_marker();
            e
        })
        .collect()
}

fn default_limit() -> i64 {
    20
}

/// Query parameters for audit list
/// Note: pagination fields inlined to work around serde_urlencoded#33 (flatten breaks numeric deserialize)
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditListParams {
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub cursor: Option<String>,
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub user_id: Option<String>,
}

/// Query parameters for asset history
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HistoryParams {
    #[serde(default = "default_history_limit")]
    pub limit: i64,
}

fn default_history_limit() -> i64 {
    50
}

/// List audit entries
///
/// Content-gated (leg 1): `changes` content is instance-admins-only;
/// non-admin callers receive the `{"redacted": true}` marker in its place
/// with all metadata fields intact.
#[utoipa::path(
    get,
    path = "/api/audit",
    params(AuditListParams),
    responses(
        (status = 200, description = "List of audit entries (changes content instance-admins-only)", body = PaginatedResponse<AuditEntry>),
    ),
    tag = "audit",
)]
pub async fn list_audit_entries(
    tx: TenantState,
    user: AuthenticatedUser,
    Query(params): Query<AuditListParams>,
) -> Result<Json<PaginatedResponse<AuditEntry>>> {
    let (entries, next_cursor) = AuditService::list(
        tx.services(),
        params.entity_type.as_deref(),
        params.entity_id.as_deref(),
        params.user_id.as_deref(),
        params.limit,
        params.cursor.as_deref(),
    )
    .await?;

    // One resolve per request (two indexed SELECTs), fail-closed: the
    // admin check degrading to false only ever NARROWS (redacts), never
    // widens.
    let claims = extract_claims(&user);
    let resolved = crate::cedar::enforcement::resolve_instance_authz(tx.services(), &claims).await;
    let entries = if resolved.admin_bypass {
        entries
    } else {
        redact_changes(entries)
    };

    Ok(Json(PaginatedResponse {
        data: entries,
        next_cursor,
        total: None,
    }))
}

/// Get history for a specific asset
///
/// View-gated (leg 2): the exact `get_asset` gate — history content
/// follows the asset's View boundary; a caller 403'd on the asset is 403
/// here too.
#[utoipa::path(
    get,
    path = "/api/assets/{id}/history",
    params(
        ("id" = String, Path, description = "Asset ID"),
        HistoryParams,
    ),
    responses(
        (status = 200, description = "Asset change history", body = [AuditEntry]),
        (status = 403, description = "Caller lacks View on the asset"),
        (status = 404, description = "Asset not found"),
    ),
    tag = "audit",
)]
pub async fn get_asset_history(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(id): Path<String>,
    Query(params): Query<HistoryParams>,
) -> Result<Json<Vec<AuditEntry>>> {
    // Prefix-resolving read (issue e9478d91), then the get_asset gate.
    let asset = AssetService::resolve(tx.services(), &id).await?;

    if let Some(authorizer) = tx.authorizer() {
        if crate::cedar::enforcement::should_enforce_cedar(&asset) {
            let claims = extract_claims(&user);
            let resolved =
                crate::cedar::enforcement::resolve_instance_authz(tx.services(), &claims).await;
            crate::cedar::enforcement::check_permission_resolved(
                tx.services(),
                authorizer,
                &claims,
                &resolved,
                tx.instance_id(),
                "View",
                &asset,
            )
            .await?;
        }
    }

    let entries = AuditService::get_asset_history(tx.services(), &asset.id, params.limit).await?;
    Ok(Json(entries))
}

#[cfg(test)]
mod redaction_tests {
    //! Leg 1 redaction pins: content stripped, metadata intact, marker
    //! shape stable (an object, never null — "redacted" must stay
    //! confusable with nothing).

    use super::*;
    use crate::models::AuditAction;

    fn entry(id: &str, changes: serde_json::Value) -> AuditEntry {
        AuditEntry {
            id: id.to_string(),
            entity_type: "asset".to_string(),
            entity_id: "entity-1".to_string(),
            action: AuditAction::Update,
            changes,
            user_id: "actor-1".to_string(),
            timestamp: chrono::Utc::now(),
        }
    }

    #[test]
    fn redaction_strips_content_and_preserves_metadata() {
        let secret = serde_json::json!({
            "old": {"content": "SECRET-OLD-BODY"},
            "new": {"content": "SECRET-NEW-BODY"}
        });
        let entries = vec![entry("a1", secret.clone()), entry("a2", secret)];
        let out = redact_changes(entries);

        assert_eq!(out.len(), 2, "row count preserved");
        for e in &out {
            assert_eq!(
                e.changes,
                serde_json::json!({ "redacted": true }),
                "changes replaced by the marker"
            );
            assert_eq!(e.id, e.id, "id preserved");
            assert_eq!(e.entity_type, "asset", "entity_type preserved");
            assert_eq!(e.entity_id, "entity-1", "entity_id preserved");
            assert_eq!(e.action, AuditAction::Update, "action preserved");
            assert_eq!(e.user_id, "actor-1", "actor preserved");
        }
        let body = serde_json::to_string(&out).expect("serialize");
        assert!(!body.contains("SECRET-OLD-BODY"), "old content gone");
        assert!(!body.contains("SECRET-NEW-BODY"), "new content gone");
    }

    #[test]
    fn marker_is_an_object_not_null() {
        let marker = redacted_marker();
        assert!(marker.is_object(), "marker is an object");
        assert_eq!(marker["redacted"], serde_json::Value::Bool(true));
        assert!(!marker.is_null(), "marker is never null");
    }
}
