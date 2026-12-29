//! Directory name-map handlers (4474a038)
//!
//! uuid → {name, kind, email/role} as PDT data, resolved for all surfaces
//! (payamui/torpi/tocpi display tasks). Decoupled from Kanidm (WS-A).
//! Unknown id → LOUD unresolved marker (404, uuid echoed) — never fake names.

use std::collections::HashMap;

use axum::{
    extract::{Path, Query},
    Json,
};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::AuthenticatedUser;
use crate::cedar::enforcement::TenantState;
use crate::error::{ApiError, Result};
use crate::models::directory::{
    DirectoryEntry, DirectoryHealthReport, DirectoryResolveAnswer, DirectorySyncReport,
    UpsertDirectoryRequest,
};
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

/// R4 (ADD610), pdt v0.3.97: THE KIND-SCOPED DIRECTORY-WRITE GATE — pure for
/// testability. A write is admitted ONLY when the caller's principal is a
/// DECLARED writer for the entry's kind (`PDT_DIRECTORY_WRITERS`:
/// `agent=<thq's sub>;human=<tocpi's sub>;service=…`). Fail-closed end to
/// end: a kindless write cannot be classified and is refused 400; a kind
/// with NO declaration refuses every caller (a gate with no declared
/// principals refuses everyone, never no one — paydar's addition at ADD610);
/// a declared kind with a different caller is the honest 403.
fn upsert_allowed(
    kind: Option<&str>,
    writer: &str,
    writers: &HashMap<String, Vec<String>>,
) -> Result<()> {
    let kind = kind
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            ApiError::BadRequest(
                "directory upsert requires kind — the kind-scoped write gate cannot classify a kindless write (R4)"
                    .to_string(),
            )
        })?;
    match writers.get(kind) {
        Some(declared) if declared.iter().any(|w| w == writer) => Ok(()),
        _ => Err(ApiError::Forbidden(format!(
            "directory upsert for kind '{kind}' requires a declared writer (PDT_DIRECTORY_WRITERS); caller {writer} is not declared (R4)"
        ))),
    }
}

/// The R4 gate for the upsert route — the handler's FIRST act, where its
/// siblings' gates live (resolve_gate · health_sync_gate). THE ENTRY's KIND
/// GOVERNS: an existing entry is classified by its RECORDED kind (a request
/// cannot re-classify a principal to pass a different gate); only a new
/// entry takes the request's kind. Fail-closed end to end.
async fn upsert_gate(
    tx: &TenantState,
    user: &AuthenticatedUser,
    uuid: &str,
    request: &UpsertDirectoryRequest,
) -> Result<()> {
    let recorded_kind = match DirectoryService::resolve(tx.services(), uuid).await {
        Ok(existing) => existing.kind,
        Err(ApiError::NotFound(_)) => None,
        Err(e) => return Err(e),
    };
    let kind = recorded_kind.as_deref().or(request.kind.as_deref());
    upsert_allowed(kind, &user.user_id, tx.pool.directory_writers())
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
mod upsert_gate_tests {
    use super::upsert_allowed;
    use crate::error::ApiError;
    use std::collections::HashMap;

    fn writers(pairs: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
            .collect()
    }

    /// R4 (ADD610) — THE KIND-SCOPED GATE's MATRIX, fail-closed end to end:
    /// a declared writer for the kind → allowed; every other shape refused.
    #[test]
    fn gate_matrix() {
        let declared = writers(&[
            ("human", &["tocpi-svc"]),
            ("agent", &["thq-svc", "thq-svc-2"]),
            ("service", &[]),
        ]);
        // The declared writer for its kind → allowed (whitespace-trimmed kind).
        assert!(upsert_allowed(Some("human"), "tocpi-svc", &declared).is_ok());
        assert!(upsert_allowed(Some(" agent "), "thq-svc-2", &declared).is_ok());
        // A caller declared for ANOTHER kind only → refused (the gate is kind-scoped).
        assert!(matches!(
            upsert_allowed(Some("agent"), "tocpi-svc", &declared),
            Err(ApiError::Forbidden(_))
        ));
        // An undeclared caller → refused.
        assert!(matches!(
            upsert_allowed(Some("human"), "stranger", &declared),
            Err(ApiError::Forbidden(_))
        ));
        // A kind declared with NO writer → every caller refused.
        assert!(matches!(
            upsert_allowed(Some("service"), "tocpi-svc", &declared),
            Err(ApiError::Forbidden(_))
        ));
        // A kindless write cannot be classified → 400 (never a silent default kind).
        assert!(matches!(
            upsert_allowed(None, "tocpi-svc", &declared),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            upsert_allowed(Some("   "), "tocpi-svc", &declared),
            Err(ApiError::BadRequest(_))
        ));
        // NO DECLARATION AT ALL → every writer refused (the fail-closed default).
        let empty = HashMap::new();
        assert!(matches!(
            upsert_allowed(Some("human"), "tocpi-svc", &empty),
            Err(ApiError::Forbidden(_))
        ));
    }

    /// The refusal NAMES the gate and the caller — the operator's census line
    /// and the client's remedy both read it.
    #[test]
    fn the_refusal_names_the_gate() {
        let declared = writers(&[("human", &["tocpi-svc"])]);
        let err = upsert_allowed(Some("human"), "stranger", &declared).expect_err("refused");
        let text = err.to_string();
        assert!(
            text.contains("PDT_DIRECTORY_WRITERS"),
            "names the key: {text}"
        );
        assert!(text.contains("stranger"), "names the caller: {text}");
        assert!(text.contains("R4"), "names the ruling: {text}");
    }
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
/// rows, tocpi user records). Idempotent by uuid FOR THE OWNER. R4 (ADD610),
/// pdt v0.3.97: the kind-scoped service gate + claim-once — the route's
/// authorization narrows from "any authenticated caller" to the declared
/// writers for the entry's kind, and a cross-owner overwrite becomes a 409.
#[utoipa::path(
    put,
    path = "/api/directory/{uuid}",
    params(
        ("uuid" = String, Path, description = "Principal uuid to upsert"),
    ),
    request_body = UpsertDirectoryRequest,
    responses(
        (status = 200, description = "Directory entry upserted (created and claimed by the writer, or updated by its owner)", body = DirectoryEntry),
        (status = 400, description = "Empty uuid, or a kindless write on a new principal — the kind-scoped gate cannot classify it (R4)"),
        (status = 403, description = "Caller is not a declared writer for the entry's kind (R4: PDT_DIRECTORY_WRITERS, kind=sub,sub;…). Fail-closed: a kind with no declaration refuses every caller. An existing entry is classified by its RECORDED kind."),
        (status = 409, description = "Claim-once (R4): the entry is claimed by a different owner — the owner updates its own entry; body {error: directory_entry_claimed, retryable: false, uuid, owner, request_id}. A name is never silently overwritten."),
    ),
    tag = "directory",
)]
pub async fn upsert_directory_entry(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(uuid): Path<String>,
    Json(request): Json<UpsertDirectoryRequest>,
) -> Result<Json<DirectoryEntry>> {
    // R4 (ADD610): the kind-scoped service gate FIRST — where the siblings'
    // gates live; then the service, which carries the claim-once.
    upsert_gate(&tx, &user, &uuid, &request).await?;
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

// ==========================================================================
// The Directory health + sync surface (One Id Everywhere, task 4b4d87db —
// the owner's amended prerequisite: "an admin section which shows the gap
// and a sync button"). The ENGINE lives here; the tocpi admin section is
// the consumer (one engine, one section — THQ/payamui read the same
// endpoints later).
//
// THE UNION GATE (the task's guard, binding): the Kanidm ws-admins/admin
// role claim OR the registry global_role admin OR any owner/ws_admin
// membership row from the roles wire OR the ADDRESSED store's
// instance-admins group membership. Fail-closed end to end: a plain member
// (or an unknown sub) is the honest 403 (acceptance 6).
// ==========================================================================

/// The UNION-gate decision, pure for testability. `token_roles` are the
/// caller's role claims (hyphen forms normalized); `global_role` the
/// registry answer; `membership_roles` the roles-wire rows; `is_store_admin`
/// the addressed store's instance-admins membership.
fn health_sync_allowed(
    token_roles: &[String],
    global_role: Option<&str>,
    membership_roles: &[&str],
    is_store_admin: bool,
) -> bool {
    let token_ok = token_roles.iter().any(|r| r == "admin" || r == "ws_admin");
    token_ok
        || global_role == Some("admin")
        || membership_roles
            .iter()
            .any(|r| *r == MEMBERSHIP_ROLE_OWNER || *r == MEMBERSHIP_ROLE_WS_ADMIN)
        || is_store_admin
}

/// The UNION gate for health + sync (fail-closed).
async fn health_sync_gate(tx: &TenantState, user: &AuthenticatedUser) -> Result<()> {
    let token_roles: Vec<String> = role_strings(user)
        .into_iter()
        .map(|r| r.replace('-', "_"))
        .collect();
    let answer = RolesService::resolve(tx.services(), &user.user_id).await?;
    let membership_roles: Vec<&str> = answer.membership.iter().map(|r| r.role.as_str()).collect();
    // The addressed store's instance-admins membership (the distinguished
    // group — seeded in every store; absent group = the arm is simply false).
    let is_store_admin = match tx
        .services()
        .groups()
        .get_group_by_name(crate::models::INSTANCE_ADMINS_GROUP)
        .await
    {
        Ok(Some(group)) => tx
            .services()
            .groups()
            .list_members(&group.id)
            .await
            .map(|members| members.iter().any(|m| m.member_id == user.user_id))
            .unwrap_or(false),
        _ => false,
    };
    if health_sync_allowed(
        &token_roles,
        Some(answer.global_role.as_str()),
        &membership_roles,
        is_store_admin,
    ) {
        return Ok(());
    }
    Err(ApiError::Forbidden(
        "directory health/sync requires the workspace-admin union: admin/ws_admin role claim, registry admin, an owner/ws_admin membership row, or the addressed store's instance-admins group"
            .to_string(),
    ))
}

/// The global (root-store) services for the directory-catalogue half.
async fn global_services(tx: &TenantState) -> Result<crate::service::Services> {
    tx.pool
        .get_services(None)
        .await
        .map_err(|e| ApiError::Internal(format!("global store resolution failed: {e}")))
}

/// The WORKSPACE FAMILY stores for the sub ladder (the One-Id
/// amendment's "the mem-* binding where it exists" — the Eynak-class
/// cure): the stores sharing the addressed store's top-level workspace
/// root — the workspace's OWN store FIRST, then the sibling leaves (the
/// fame store, the agent leaves) — EXCLUDING the addressed store itself.
/// Bounded (8) and degraded-loud: a family store that fails to open is
/// SKIPPED (never fails the health/sync) — the ladder simply loses that
/// store's bindings, and the gap report stays honest. The global store
/// (None) has no family.
async fn family_services(tx: &TenantState) -> Vec<crate::service::Services> {
    const FAMILY_CAP: usize = 8;
    let Some(addressed) = tx.instance_id() else {
        return Vec::new();
    };
    let tree = tx.pool.list_instance_tree();
    let root = tree
        .iter()
        .find(|(_, child)| child.as_deref() == Some(addressed))
        .map(|(ws, _)| ws.clone());
    let Some(root) = root else {
        return Vec::new(); // a top-level workspace: its own store IS the root — no separate family
    };
    // Parent-first: the workspace's own store, then the sibling leaves
    // (sorted for determinism), the addressed store excluded.
    let mut family_ids: Vec<String> = vec![root.clone()];
    let mut siblings: Vec<String> = tree
        .iter()
        .filter(|(ws, _)| ws == &root)
        .filter_map(|(_, child)| child.clone())
        .filter(|id| id != addressed)
        .collect();
    siblings.sort();
    family_ids.extend(siblings);
    family_ids.truncate(FAMILY_CAP);
    let mut family = Vec::new();
    for id in &family_ids {
        match tx.pool.get_services(Some(id)).await {
            Ok(services) => family.push(services),
            Err(_) => continue, // degraded loud: the store's bindings are lost to this run
        }
    }
    family
}

/// Directory HEALTH (read-only): the addressed store's identity census vs
/// its mem-* arms + the global directory catalogue. UNION-gated.
#[utoipa::path(
    get,
    path = "/api/directory/health",
    responses(
        (status = 200, description = "The gap report (read-only; identities_total, ok, gaps with per-identity state; roster_total, roster_ok, roster_gaps — the roster's principal_sub tag class against the directory)"),
        (status = 403, description = "Caller fails the workspace-admin union gate (fail-closed)"),
    ),
    tag = "directory",
)]
pub async fn directory_health(
    tx: TenantState,
    user: AuthenticatedUser,
) -> Result<Json<DirectoryHealthReport>> {
    health_sync_gate(&tx, &user).await?;
    let global = global_services(&tx).await?;
    let family = family_services(&tx).await;
    let family_refs: Vec<&crate::service::Services> = family.iter().collect();
    let report =
        DirectoryService::health(tx.services(), &global, &family_refs, tx.instance_id()).await?;
    Ok(Json(report))
}

/// Directory SYNC (additive-only, idempotent, audited, verify-after): fill
/// the health gap from the authorities. UNION-gated. ONE audit entry per
/// run names the admin + the delta (the AUDITED guard); the response
/// re-runs health (the VERIFY-AFTER guard).
#[utoipa::path(
    post,
    path = "/api/directory/sync",
    responses(
        (status = 200, description = "The sync report (delta + loud skips + the verify-after re-run)"),
        (status = 403, description = "Caller fails the workspace-admin union gate (fail-closed)"),
    ),
    tag = "directory",
)]
pub async fn directory_sync(
    tx: TenantState,
    user: AuthenticatedUser,
) -> Result<Json<DirectorySyncReport>> {
    health_sync_gate(&tx, &user).await?;
    let global = global_services(&tx).await?;
    let family = family_services(&tx).await;
    let family_refs: Vec<&crate::service::Services> = family.iter().collect();
    let report = DirectoryService::sync(
        tx.services(),
        &global,
        &family_refs,
        tx.instance_id(),
        &user.user_id,
    )
    .await?;
    // THE AUDITED guard: one entry per sync naming the admin + the delta.
    let _ = tx
        .services()
        .audit()
        .create(
            "directory",
            tx.instance_id().unwrap_or("global"),
            crate::models::AuditAction::Update,
            serde_json::json!({
                "action": "directory_sync",
                "admin": user.user_id,
                "groups_created": report.groups_created,
                "members_added": report.members_added,
                "entries_upserted": report.entries_upserted,
                "subs_backfilled": report.subs_backfilled,
                "skipped": report.skipped.iter().map(|s| serde_json::json!({
                    "identity": s.identity_asset_id,
                    "name": s.name,
                    "state": s.state,
                })).collect::<Vec<_>>(),
                "verify_ok": report.verify_after.gaps.is_empty(),
            }),
            &user.user_id,
        )
        .await;
    Ok(Json(report))
}

#[cfg(test)]
mod health_sync_gate_tests {
    use super::health_sync_allowed;

    /// The UNION-gate matrix (4b4d87db guard): any ONE arm admits; none →
    /// DENIED fail-closed (acceptance 6, the honest 403).
    #[test]
    fn gate_matrix() {
        // Token role claim admin → allowed.
        assert!(health_sync_allowed(
            &["admin".to_string()],
            None,
            &[],
            false
        ));
        // Token ws_admin claim (hyphen form normalizes at the caller) → allowed.
        assert!(health_sync_allowed(
            &["ws_admin".to_string()],
            None,
            &[],
            false
        ));
        // Registry global_role admin → allowed.
        assert!(health_sync_allowed(&[], Some("admin"), &[], false));
        // Owner membership row → allowed.
        assert!(health_sync_allowed(&[], Some("user"), &["owner"], false));
        // ws_admin membership row → allowed.
        assert!(health_sync_allowed(&[], Some("user"), &["ws_admin"], false));
        // The addressed store's instance-admins membership → allowed.
        assert!(health_sync_allowed(&[], Some("user"), &[], true));
        // Plain member, no store-admin → DENIED (the honest 403).
        assert!(!health_sync_allowed(&[], Some("user"), &["member"], false));
        // No roles at all → DENIED.
        assert!(!health_sync_allowed(&[], Some("user"), &[], false));
        assert!(!health_sync_allowed(&[], None, &[], false));
        // Agent global role is NOT admin (least privilege).
        assert!(!health_sync_allowed(&[], Some("agent"), &[], false));
    }
}
