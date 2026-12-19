//! Directory name-map handlers (4474a038)
//!
//! uuid → {name, kind, email/role} as PDT data, resolved for all surfaces
//! (payamui/torpi/tocpi display tasks). Decoupled from Kanidm (WS-A).
//! Unknown id → LOUD unresolved marker (404, uuid echoed) — never fake names.

use axum::{
    extract::{Path, Query},
    Json,
};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::AuthenticatedUser;
use crate::cedar::enforcement::TenantState;
use crate::error::{ApiError, Result};
use crate::models::directory::{DirectoryEntry, DirectoryResolveAnswer, UpsertDirectoryRequest};
use crate::models::roles::{MEMBERSHIP_ROLE_OWNER, MEMBERSHIP_ROLE_WS_ADMIN};
use crate::service::directory_service::DirectoryService;
use crate::service::roles_service::RolesService;

/// Query parameters for listing directory entries.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListDirectoryParams {
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub cursor: Option<String>,
}

fn default_limit() -> i64 {
    100
}

/// Query parameters for the administer-gated resolve endpoint.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ResolveParams {
    /// Free query: an email, a username/display name, or a principal uuid.
    pub q: String,
}

/// The resolve-gate decision, pure for testability (e6aaacf0 cure, ADD549
/// ruling): token admin role claim, OR registry global_role admin, OR any
/// owner/ws_admin membership row from the roles wire. Fail-closed: a plain
/// member (or an unknown sub) is 403 — the endpoint exists so workspace
/// administrators can resolve members they administer, not so the world
/// can enumerate the directory.
fn resolve_allowed(
    token_roles: &[String],
    global_role: Option<&str>,
    membership_roles: &[&str],
) -> bool {
    token_roles.iter().any(|r| r == "admin")
        || global_role == Some("admin")
        || membership_roles
            .iter()
            .any(|r| *r == MEMBERSHIP_ROLE_OWNER || *r == MEMBERSHIP_ROLE_WS_ADMIN)
}

/// The administer gate for the resolve endpoint (the maintenance admin_gate
/// shape, widened by the ADD549 ruling with the owner/ws_admin membership
/// arm from the roles wire). Fail-closed end to end.
async fn resolve_gate(tx: &TenantState, user: &AuthenticatedUser) -> Result<()> {
    let token_roles = role_strings(user);
    let answer = RolesService::resolve(tx.services(), &user.user_id).await?;
    let membership_roles: Vec<&str> = answer.membership.iter().map(|r| r.role.as_str()).collect();
    if resolve_allowed(
        &token_roles,
        Some(answer.global_role.as_str()),
        &membership_roles,
    ) {
        return Ok(());
    }
    Err(ApiError::Forbidden(
        "directory resolve requires admin, owner, or ws_admin (token role claim or the roles wire)"
            .to_string(),
    ))
}

/// Extract role strings from the caller's claims — the maintenance handler's
/// extraction (Kanidm returns `role` as a JSON array; some IdPs a string).
fn role_strings(user: &AuthenticatedUser) -> Vec<String> {
    user.claims_extra
        .as_ref()
        .and_then(|extra| extra.get("role"))
        .map(|v| match v {
            serde_json::Value::String(s) => vec![s.clone()],
            serde_json::Value::Array(arr) => arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod resolve_gate_tests {
    use super::resolve_allowed;

    /// The gate matrix (ADD549): admin (token claim or registry) / owner
    /// row / ws_admin row → allowed; member row / unknown sub → DENIED
    /// fail-closed.
    #[test]
    fn gate_matrix() {
        // Token role claim admin → allowed (the exchanged-token path).
        assert!(resolve_allowed(&["admin".to_string()], None, &[]));
        // Registry global_role admin → allowed.
        assert!(resolve_allowed(&[], Some("admin"), &[]));
        // Owner membership row → allowed.
        assert!(resolve_allowed(&[], Some("user"), &["owner"]));
        // ws_admin membership row → allowed.
        assert!(resolve_allowed(&[], Some("user"), &["ws_admin"]));
        // Legacy "admin" membership string normalizes to ws_admin at
        // resolution — the raw row never reaches this gate; a literal
        // unknown role string must NOT widen (fail-closed normalization).
        assert!(!resolve_allowed(&[], Some("user"), &["admin"]));
        // Plain member → DENIED (the ruling's binding acceptance).
        assert!(!resolve_allowed(&[], Some("user"), &["member"]));
        // No roles at all (the bare-user class) → DENIED.
        assert!(!resolve_allowed(&[], Some("user"), &[]));
        assert!(!resolve_allowed(&[], None, &[]));
        // Agent global role is NOT admin (least privilege).
        assert!(!resolve_allowed(&[], Some("agent"), &[]));
    }
}

/// Resolve a directory entry by free query — ADMINISTER-GATED (e6aaacf0
/// cure, ADD549 ruling). Returns identifiers ONLY ({principal_uuid,
/// display_name?, asset_id?}) — never content. The gate: global admin OR
/// any owner/ws_admin seat from the roles wire; a plain member 403s.
#[utoipa::path(
    get,
    path = "/api/directory/resolve",
    params(ResolveParams),
    responses(
        (status = 200, description = "Resolved — identifiers only (principal_uuid, display_name?, asset_id?)", body = DirectoryResolveAnswer),
        (status = 400, description = "Empty q"),
        (status = 403, description = "Caller is not admin/owner/ws_admin (fail-closed)"),
        (status = 404, description = "Loud unresolved marker — no directory entry matches q (never a guess)"),
    ),
    tag = "directory",
)]
pub async fn resolve_directory(
    tx: TenantState,
    user: AuthenticatedUser,
    Query(params): Query<ResolveParams>,
) -> Result<Json<DirectoryResolveAnswer>> {
    resolve_gate(&tx, &user).await?;
    let answer = DirectoryService::resolve_by_query(tx.services(), &params.q).await?;
    Ok(Json(answer))
}

/// Resolve a principal uuid to its directory entry.
#[utoipa::path(
    get,
    path = "/api/directory/{uuid}",
    params(
        ("uuid" = String, Path, description = "Principal uuid to resolve"),
    ),
    responses(
        (status = 200, description = "Directory entry resolved", body = DirectoryEntry),
        (status = 404, description = "Loud unresolved marker — no directory entry for this uuid (never fake names)"),
    ),
    tag = "directory",
)]
pub async fn get_directory_entry(
    tx: TenantState,
    Path(uuid): Path<String>,
) -> Result<Json<DirectoryEntry>> {
    let entry = DirectoryService::resolve(tx.services(), &uuid).await?;
    Ok(Json(entry))
}

/// Upsert a directory entry (import path for nghr employees, thq directory
/// rows, tocpi user records). Idempotent by uuid.
#[utoipa::path(
    put,
    path = "/api/directory/{uuid}",
    params(
        ("uuid" = String, Path, description = "Principal uuid to upsert"),
    ),
    request_body = UpsertDirectoryRequest,
    responses(
        (status = 200, description = "Directory entry upserted", body = DirectoryEntry),
        (status = 400, description = "Empty uuid"),
    ),
    tag = "directory",
)]
pub async fn upsert_directory_entry(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(uuid): Path<String>,
    Json(request): Json<UpsertDirectoryRequest>,
) -> Result<Json<DirectoryEntry>> {
    let entry = DirectoryService::upsert(tx.services(), &uuid, request, &user.user_id).await?;
    Ok(Json(entry))
}

/// List directory entries (paginated).
#[utoipa::path(
    get,
    path = "/api/directory",
    params(ListDirectoryParams),
    responses(
        (status = 200, description = "Directory entries (paginated)"),
    ),
    tag = "directory",
)]
pub async fn list_directory(
    tx: TenantState,
    Query(params): Query<ListDirectoryParams>,
) -> Result<Json<serde_json::Value>> {
    use crate::models::PaginatedResponse;
    let (entries, next_cursor) =
        DirectoryService::list(tx.services(), params.limit, params.cursor.as_deref()).await?;
    Ok(Json(serde_json::to_value(PaginatedResponse {
        data: entries,
        next_cursor,
        total: None,
    })?))
}
