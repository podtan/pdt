//! Role resolution handlers (1552c098)
//!
//! GET /api/roles/{sub} — the sub-keyed single-lookup role answer for the
//! PEP authz path (Bonyan rider, spec of record 2fea489c). One wire call
//! returns BOTH role families; a sub with zero roles answers 200 with the
//! least-privilege defaults (authorize-nothing deny) — only transport/5xx is
//! a hard error. No Cedar enforcement on this route: it IS the authz data
//! source the PEP consumes (enforcing authz on it would be circular); the
//! auth layer (valid token) still applies.
//!
//! ADD488 (CPO ruling 2026-12-10): the membership[] family serves the
//! CHAIN-RESOLVED form — the wire reuses the ENFORCEMENT resolver's
//! membership assembly (`resolve_roles_wire`, one walk, two call sites).
//! Direct seat rows resolve from the GLOBAL store (the seat store — the
//! same store the enforcement seat-leg reads); an instance-scoped request
//! additionally carries the INHERITED leaf row when a seat sits anywhere on
//! the request instance's chain (the PARITY leg: enforcement and the wire
//! answer identically for the same (sub, workspace)).

use axum::{extract::Path, Json};

use crate::cedar::enforcement::{resolve_roles_wire, TenantState};
use crate::error::Result;
use crate::models::roles::RoleAnswer;

/// Resolve roles for a sub — one lookup, both families (chain-resolved
/// membership per ADD488).
#[utoipa::path(
    get,
    path = "/api/roles/{sub}",
    params(
        ("sub" = String, Path, description = "The token's stable subject (sub) to resolve"),
    ),
    responses(
        (status = 200, description = "Role answer (both families; membership is CHAIN-RESOLVED incl. inherited leaf rows — not direct edges alone; empty membership + default global_role = authorize-nothing deny)", body = RoleAnswer),
        (status = 400, description = "Empty sub"),
        (status = 500, description = "Transport/DB failure — consumers fail closed"),
    ),
    tag = "roles",
)]
pub async fn get_roles(tx: TenantState, Path(sub): Path<String>) -> Result<Json<RoleAnswer>> {
    let answer = resolve_roles_wire(&tx, &sub).await?;
    Ok(Json(answer))
}
