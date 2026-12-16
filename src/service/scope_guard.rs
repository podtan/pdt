//! THE PLATFORM-WIDE-GROUP SCOPE GUARD (c8ad40e3, spec of record
//! e93272a6 §4) — the ONE shared guard every grant write surface
//! inherits.
//!
//! THE RULE: a grant entry matching a platform-wide IdP group NAME form
//! (`idm_all_accounts@…`, `pdt-api-agents@…`, `plt-agents@…`,
//! `thq-services@…`, the `mem-*` prefix family) is grantable ONLY from
//! the workspace that owns it — its own `ws-<workspace-id>-…` namespace,
//! or the workspace asset's `idp_group_scope` tag. Otherwise the guard
//! verdict is per the workspace's `authz_scope_guard` posture:
//! `enforce` → loud 422 naming the group + the owning-scope rule;
//! `log` → the refused-class attempt recorded (log + audit), nothing
//! refused (the evidence leg for the flip decision); `off` → inert.
//!
//! SURFACES (the grant write paths — nghr share-with-team and tocpi team
//! membership land on these underneath): `create_group` +
//! `add_group_member` (the GROUP name is the grant surface on both),
//! `update_auth_context` owner_groups writes, `put_instance_default_band`.
//! Bare-UUID entries and raw subs pass untouched (the guard keys on name
//! forms; the bare-UUID boundary is DISCLOSED out of scope v1).

use crate::cedar::authz_mode::{evaluate_scope_guard, ScopeGuardVerdict};
use crate::cedar::enforcement::{
    chain_memberships, leaf_idp_group_scope, resolve_scope_guard_from_walk,
};
use crate::error::ApiError;
use crate::service::Services;
use crate::tenant::TenantPoolManager;

/// Evaluate the guard over a grant's ENTRIES.
///
/// `workspace`: the request's workspace context (`tx.instance_id()`, or
/// the band's target instance, or the workspace-asset id when a ROOT-plane
/// write targets a workspace asset) — None when the write has no
/// workspace context (the ROOT-plane admin surface: nothing is owned
/// there; the deployment-default posture governs).
///
/// `surface`: a stable name for the write path (the audit record's
/// `changes.surface`).
/// `services`: the store the guard's LOG-mode audit row lands in — None
/// when the caller has no store handle (the band handler resolves the
/// target instance best-effort; a failed resolve degrades to warn-only,
/// never a refusal: log mode refuses nothing).
pub async fn enforce_scope_guard(
    services: Option<&Services>,
    pool: &TenantPoolManager,
    workspace: Option<&str>,
    caller_sub: &str,
    surface: &str,
    entries: &[String],
) -> crate::error::Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    // Fast path: no entry is even a platform-wide form — the walk (a
    // store read) is never spent on grants that cannot trip the guard.
    if !entries
        .iter()
        .any(|e| crate::cedar::authz_mode::entry_is_platform_wide(e))
    {
        return Ok(());
    }

    // The workspace posture + ownership claim ride the ONE cached walk
    // (the memberships walk — never a second walk implementation).
    let (guard, idp_scope): (crate::cedar::authz_mode::ScopeGuardMode, Option<String>) =
        match workspace {
            Some(ws) => {
                let walk = chain_memberships(pool, ws, caller_sub).await;
                (
                    resolve_scope_guard_from_walk(&walk),
                    leaf_idp_group_scope(&walk),
                )
            }
            None => (crate::cedar::authz_mode::config().scope_guard_default, None),
        };
    if guard == crate::cedar::authz_mode::ScopeGuardMode::Off {
        return Ok(());
    }

    let owning = workspace.map(|ws| (ws, idp_group_scope_str(idp_scope.as_deref())));
    for entry in entries {
        match evaluate_scope_guard(entry, owning, guard) {
            ScopeGuardVerdict::Allowed => {}
            ScopeGuardVerdict::Refuse(reason) => {
                tracing::warn!(
                    "scope-guard ENFORCE: surface {} workspace {:?} caller {} — REFUSING grant entry '{}': {}",
                    surface,
                    workspace,
                    caller_sub,
                    entry,
                    reason
                );
                return Err(ApiError::ScopeGuardRefusal(format!(
                    "grant entry '{}' refused: {}",
                    entry, reason
                )));
            }
            ScopeGuardVerdict::Log(reason) => {
                tracing::warn!(
                    "scope-guard LOG: surface {} workspace {:?} caller {} — platform-wide grant entry '{}' recorded, NOT refused (the flip-decision evidence leg): {}",
                    surface,
                    workspace,
                    caller_sub,
                    entry,
                    reason
                );
                // The audit leg — best-effort: a failed audit write never
                // blocks a log-mode grant (log mode refuses nothing).
                if let Some(services) = services {
                    if let Err(e) = services
                        .audit()
                        .create(
                            "authz_scope_guard",
                            workspace.unwrap_or("root-plane"),
                            crate::models::AuditAction::ScopeGuardRefusal,
                            serde_json::json!({
                                "surface": surface,
                                "entry": entry,
                                "workspace": workspace,
                                "caller": caller_sub,
                                "verdict": "logged-not-refused",
                                "reason": reason,
                            }),
                            caller_sub,
                        )
                        .await
                    {
                        tracing::error!(
                            "scope-guard LOG: the audit record failed (the warn line above is the surviving record): {}",
                            e
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn idp_group_scope_str(scope: Option<&str>) -> Option<&str> {
    scope.filter(|s| !s.trim().is_empty())
}
