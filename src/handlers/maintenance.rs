//! Maintenance handlers — admin-gated, idempotent backfills (1552c098 + 4474a038).
//!
//! POST /api/maintenance/backfill — runs BOTH backfills (roles + directory)
//! against the live registry. Idempotent: re-runs clean (every step skips
//! work already done). Admin-gated on the caller's role claim — fail-closed:
//! anything but role=admin is 403.
//!
//! POST /api/maintenance/prune — retention prune (CPO ruling 8d591e85,
//! retention policy b78efcd): class filter (tag category+value) + age window
//! + dry-run mode. BINDING GATES, mechanically enforced where the wire can:
//! - dry_run=true → the numbers only, zero writes (always available);
//! - dry_run=false → 403 unless PDT_PRUNE_ENABLED is set — FIRST EXECUTION
//!   is gated on the CPO's sight of the dry-run numbers, and the gate is a
//!   wire guarantee, not a promise;
//! - dry_run=false → 403 unless the class is policy-cleared (CPO
//!   precondition 2, routing 0ae73f46): archive-only classes refused
//!   (messages of record, audit trail), windows below the policy window
//!   refused, classes absent from the policy refused — the policy table
//!   loads from PDT_PRUNE_POLICY_PATH at invocation (data, not code);
//! - removal is soft-delete-only (archive-over-delete hard line — never a
//!   hard delete; recoverable at the store);
//! - scheduled+announced windows with pre-prune snapshots are procedural
//!   (the dry-run report exists to be sighted and announced).
//!
//! POST /api/maintenance/audit-prune — the AUDIT-ENTRIES retention verb
//! (issue 2c71e4e6, the THQ band's 1.88M-row audit_entries churn):
//! ARCHIVE-THEN-DELETE, not soft-delete — the audit_entries table is the
//! record of record, so rows are exported to a dated JSONL archive with
//! row-count verify FIRST, then deleted; the archive IS the record and the
//! delete rides one audit entry. Same fail-closed gates as the asset prune
//! (admin / PDT_PRUNE_ENABLED / policy-cleared window via
//! PDT_PRUNE_POLICY_PATH — the audit-entries class is a dedicated policy
//! section, disposition archive_then_delete, absent = refused).
//! BACKUP-FIRST is procedural (the band-db backup is asserted in the
//! runbook — a 2G in-request copy would be its own outage); the archive +
//! verify + post-count are the mechanical no-silent-delete guarantees.
//! POST-RUN GUIDANCE (ruling 129f3707's acceptance addition): the report's
//! row counts are necessary but NOT sufficient — a row-count-only
//! acceptance hides a no-reclamation prune (VACUUM delta-0 on scattered
//! deletes; the real disk reclaim comes from a restart's recovery
//! consolidation after long-lived reader transactions block WAL
//! checkpoints). Every prune acceptance carries the DISK datum
//! (bytes-before/after) alongside the row counts.
//!
//! ADMIN GATE (both endpoints) — token role claim first, then the registry
//! fallback (CPO precondition 1, routing 0ae73f46): exchanged tokens (RFC
//! 8693, the 6c8efe55 no-claims class) carry NO role/groups, so the
//! token-claim gate alone 403s real admins. Fallback: RolesService resolves
//! the caller's global_role from the PDT registry (the data-backed source
//! the backfill syncs). Fail-closed preserved: no token role AND no registry
//! admin role = 403.

use axum::extract::{FromRef, State};
use axum::Json;
use serde::Deserialize;

use crate::auth::AuthenticatedUser;
use crate::cedar::enforcement::{AppRawState, TenantState};
use crate::error::{ApiError, Result};
use crate::models::roles::GLOBAL_ROLE_ADMIN;
use crate::service::directory_service::DirectoryService;
use crate::service::prune_policy::{Disposition, PrunePolicy, PruneVerdict};
use crate::service::roles_service::RolesService;
use crate::service::AssetService;
use crate::service::AuditService;
use crate::service::SearchService;
use crate::tenant::TenantPoolManager;

/// Extract role strings from the caller's claims — Kanidm returns `role` as
/// a JSON array; some IdPs return a single string (cedar/entity.rs nuance).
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

/// The admin decision, pure for testability: token role claim first, then
/// the registry global_role (CPO precondition 1). Fail-closed: anything
/// else is deny.
fn admin_allowed(token_roles: &[String], registry_global_role: Option<&str>) -> bool {
    token_roles.iter().any(|r| r == "admin") || registry_global_role == Some(GLOBAL_ROLE_ADMIN)
}

/// Admin gate with registry fallback (CPO precondition 1, routing 0ae73f46):
/// exchanged tokens (RFC 8693, the 6c8efe55 no-claims class) carry NO
/// role/groups claims — the token-claim gate alone 403s real admins. When
/// the token carries no admin role, resolve the caller's global_role from
/// the PDT registry (RolesService — the data-backed source the backfill
/// syncs). Fail-closed preserved: no token role AND no registry admin role
/// = 403.
async fn admin_gate(tx: &TenantState, user: &AuthenticatedUser) -> Result<()> {
    let token_roles = role_strings(user);
    if token_roles.iter().any(|r| r == "admin") {
        return Ok(());
    }
    let answer = RolesService::resolve(tx.services(), &user.user_id).await?;
    if admin_allowed(&token_roles, Some(&answer.global_role)) {
        return Ok(());
    }
    Err(ApiError::Forbidden(
        "maintenance requires role=admin (token role claim or registry global_role)".to_string(),
    ))
}

/// Run the idempotent backfills (roles + directory) against the live registry.
#[utoipa::path(
    post,
    path = "/api/maintenance/backfill",
    responses(
        (status = 200, description = "Backfill summary (idempotent — re-runs clean)"),
        (status = 403, description = "Requires role=admin (fail-closed)"),
    ),
    tag = "maintenance",
)]
pub async fn backfill(tx: TenantState, user: AuthenticatedUser) -> Result<Json<serde_json::Value>> {
    // Admin gate — fail-closed, with the registry fallback for claim-less
    // exchanged tokens (CPO precondition 1).
    admin_gate(&tx, &user).await?;

    let roles = RolesService::backfill(tx.services(), &user.user_id).await?;
    let directory = DirectoryService::backfill(tx.services(), &user.user_id).await?;

    // Explicit Map construction — the json! macro with non-literal values
    // trips the never-type-fallback future-compat error on this toolchain.
    let mut summary = serde_json::Map::new();
    summary.insert("roles".to_string(), roles);
    summary.insert("directory".to_string(), directory);
    Ok(Json(serde_json::Value::Object(summary)))
}

/// Retention prune request — the policy lives in DATA (the retention policy
/// asset supplies these values at invocation time); the endpoint encodes
/// only the mechanics (data must not leak into code).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PruneRequest {
    /// Tag CATEGORY to match (e.g. "type").
    pub tag_category: String,
    /// Tag VALUE to match (e.g. "report").
    pub tag_value: String,
    /// Age window in days — assets whose created_at is older are candidates.
    pub older_than_days: u32,
    /// true = report the numbers only (zero writes). false = execute the
    /// soft-delete prune — REFUSED unless PDT_PRUNE_ENABLED is set AND the
    /// class is policy-cleared (PDT_PRUNE_POLICY_PATH).
    pub dry_run: bool,
}

/// Mechanical execution gate (CPO ruling 8d591e85 — "build only, no deletion
/// moves until then"): prune execution is REFUSED at the wire unless
/// PDT_PRUNE_ENABLED is explicitly set. Default OFF — a fresh deploy cannot
/// prune until the flag is a deliberate act.
fn prune_execution_enabled() -> bool {
    prune_execution_enabled_from(std::env::var_os("PDT_PRUNE_ENABLED"))
}

/// The gate logic, env-injected for testability (env is process-global —
/// parallel tests must not race it).
fn prune_execution_enabled_from(env: Option<std::ffi::OsString>) -> bool {
    env.map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Retention prune — class filter + age window + dry-run mode.
#[utoipa::path(
    post,
    path = "/api/maintenance/prune",
    request_body = PruneRequest,
    responses(
        (status = 200, description = "Prune report (dry-run numbers or execution summary)"),
        (status = 403, description = "Requires role=admin (token claim or registry global_role); execution refused when PDT_PRUNE_ENABLED unset, or the class is not policy-cleared (archive-only class, window below policy, or class absent from PDT_PRUNE_POLICY_PATH)"),
    ),
    tag = "maintenance",
)]
pub async fn prune(
    tx: TenantState,
    user: AuthenticatedUser,
    Json(req): Json<PruneRequest>,
) -> Result<Json<serde_json::Value>> {
    // Admin gate — fail-closed, with the registry fallback for claim-less
    // exchanged tokens (CPO precondition 1).
    admin_gate(&tx, &user).await?;

    // Policy gate (CPO precondition 2, routing 0ae73f46): the retention
    // policy loads from PDT_PRUNE_POLICY_PATH at invocation — data, not
    // code. No policy = execution refused for every class (fail-closed);
    // dry-run still answers — the numbers are the gate's input.
    let policy = PrunePolicy::load_from_env();

    // Wire gate: execution (dry_run=false) refused unless PDT_PRUNE_ENABLED.
    // Dry-run is ALWAYS available — the numbers are the gate's input.
    let execution_enabled = prune_execution_enabled();
    if !req.dry_run && !execution_enabled {
        return Err(ApiError::Forbidden(
            "prune execution disabled — set PDT_PRUNE_ENABLED after the CPO sights the dry-run numbers (ruling 8d591e85)".to_string(),
        ));
    }

    // Class gate: execution requires the class to be policy-cleared —
    // archive-only classes refused (messages of record, audit trail),
    // windows below the policy window refused, classes absent from the
    // policy refused. A raw (type,message,14d) call cannot soft-delete
    // messages of record (the paydar dry-run finding).
    if !req.dry_run {
        let verdict = match &policy {
            Some(p) => p.evaluate(&req.tag_category, &req.tag_value, req.older_than_days),
            None => PruneVerdict::Refused(
                "no retention policy loaded (PDT_PRUNE_POLICY_PATH unset or unreadable) — execution refused (fail-closed)".to_string(),
            ),
        };
        if let PruneVerdict::Refused(reason) = verdict {
            return Err(ApiError::Forbidden(reason));
        }
    }

    let report = AssetService::prune(
        tx.services(),
        &req.tag_category,
        &req.tag_value,
        req.older_than_days,
        req.dry_run,
        &user.user_id,
    )
    .await?;

    // Envelope: report + the gate states, so every response is self-describing.
    let mut body = match report {
        serde_json::Value::Object(map) => map,
        other => return Ok(Json(other)),
    };
    body.insert(
        "execution_enabled".to_string(),
        serde_json::Value::Bool(execution_enabled),
    );
    body.insert(
        "policy_loaded".to_string(),
        serde_json::Value::Bool(policy.is_some()),
    );
    // Dry-run carries the policy verdict — the CPO sight reads whether
    // execution WOULD be allowed for this class/window, not just the counts.
    if req.dry_run {
        let verdict = match &policy {
            Some(p) => match p.evaluate(&req.tag_category, &req.tag_value, req.older_than_days) {
                PruneVerdict::Allowed => "allowed".to_string(),
                PruneVerdict::Refused(reason) => format!("refused: {reason}"),
            },
            None => "refused: no retention policy loaded (fail-closed)".to_string(),
        };
        body.insert(
            "policy_verdict".to_string(),
            serde_json::Value::String(verdict),
        );
    }
    Ok(Json(serde_json::Value::Object(body)))
}

/// Audit-entries retention prune request (issue 2c71e4e6) — the policy
/// lives in DATA (the audit_entries section of PDT_PRUNE_POLICY_PATH); the
/// endpoint encodes only the mechanics.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AuditPruneRequest {
    /// Age window in days — audit entries older than this are candidates.
    pub older_than_days: u32,
    /// true = report the numbers only (zero writes). false = execute the
    /// archive-then-delete prune — REFUSED unless PDT_PRUNE_ENABLED is set
    /// AND the audit-entries class is policy-cleared (section present,
    /// disposition archive_then_delete, window at/above the policy window).
    pub dry_run: bool,
}

/// Resolve the audit-archive directory: the PDT_AUDIT_ARCHIVE_DIR override
/// wins (the operator may direct archives off-store); else the band
/// directory that hosts the instance's pdt.db — the archive lives next to
/// the store it documents.
async fn resolve_archive_dir(tx: &TenantState, state: &AppRawState) -> Result<std::path::PathBuf> {
    if let Some(dir) = std::env::var_os("PDT_AUDIT_ARCHIVE_DIR") {
        if !dir.is_empty() {
            return Ok(std::path::PathBuf::from(dir));
        }
    }
    let manager = TenantPoolManager::from_ref(state);
    manager
        .audit_archive_dir(tx.instance_id())
        .await
        .map_err(|e| ApiError::Internal(format!("audit archive directory unresolved: {e}")))
}

/// Audit-entries retention prune — ARCHIVE-THEN-DELETE (issue 2c71e4e6).
/// The audit_entries table is the record of record: rows older than the
/// window are exported to a dated JSONL archive with row-count verify
/// FIRST, then deleted — no silent deletes. Same fail-closed gates as the
/// asset prune.
#[utoipa::path(
    post,
    path = "/api/maintenance/audit-prune",
    request_body = AuditPruneRequest,
    responses(
        (status = 200, description = "Audit-prune report (dry-run numbers or archive-then-delete summary). v0.3.90: the archive-FILE sweep rides the same verb — archive_files_before/expired/deleted/after, archive_window_days from the policy's audit_archive section (a file's archive_then_delete = delete at the window; only the verb's own audit-archive-<ts>.jsonl files are ever touched)"),
        (status = 403, description = "Requires role=admin (token claim or registry global_role); execution refused when PDT_PRUNE_ENABLED unset, or the audit-entries class is not policy-cleared (absent policy, absent section, disposition not archive_then_delete, or window below policy), or (v0.3.90) the audit-archive class is not policy-cleared (the audit_archive section absent or its disposition not archive_then_delete)"),
    ),
    tag = "maintenance",
)]
pub async fn audit_prune(
    tx: TenantState,
    user: AuthenticatedUser,
    State(state): State<AppRawState>,
    Json(req): Json<AuditPruneRequest>,
) -> Result<Json<serde_json::Value>> {
    // Admin gate — fail-closed, with the registry fallback for claim-less
    // exchanged tokens (CPO precondition 1).
    admin_gate(&tx, &user).await?;

    // Policy gate: the audit-entries class loads from PDT_PRUNE_POLICY_PATH
    // at invocation — data, not code. No policy = execution refused
    // (fail-closed); dry-run still answers — the numbers are the gate's
    // input.
    let policy = PrunePolicy::load_from_env();

    // Wire gate: execution (dry_run=false) refused unless PDT_PRUNE_ENABLED.
    // Dry-run is ALWAYS available — the numbers are the gate's input.
    let execution_enabled = prune_execution_enabled();
    if !req.dry_run && !execution_enabled {
        return Err(ApiError::Forbidden(
            "audit-prune execution disabled — set PDT_PRUNE_ENABLED after the CPO sights the dry-run numbers (ruling 8d591e85)".to_string(),
        ));
    }

    // Class gate: execution requires the audit-entries class to be
    // policy-cleared — section present, disposition archive_then_delete,
    // window at/above the policy window.
    if !req.dry_run {
        let verdict = match &policy {
            Some(p) => p.evaluate_audit_entries(req.older_than_days),
            None => PruneVerdict::Refused(
                "no retention policy loaded (PDT_PRUNE_POLICY_PATH unset or unreadable) — execution refused (fail-closed)".to_string(),
            ),
        };
        if let PruneVerdict::Refused(reason) = verdict {
            return Err(ApiError::Forbidden(reason));
        }
        // v0.3.90 (Ruling ADD598 (e)(2)): the ARCHIVE-FILE class gate — the
        // sweep this verb runs needs the policy's audit_archive section
        // (disposition archive_then_delete). A staged line the verb does not
        // read is inert; this verb reads it, and its absence refuses execution
        // (fail-closed — the same gate, the same verb, no new surface).
        if let Some(p) = &policy {
            if let PruneVerdict::Refused(reason) = p.evaluate_audit_archive() {
                return Err(ApiError::Forbidden(reason));
            }
        }
    }

    // Archive dir: dry-run resolves best-effort (the report shows the
    // planned home; an unresolved dir never fails a dry-run); execution
    // REQUIRES it (the archive is the record — no archive, no delete).
    let archive_dir = if req.dry_run {
        resolve_archive_dir(&tx, &state).await.ok()
    } else {
        Some(resolve_archive_dir(&tx, &state).await?)
    };

    let report = AuditService::audit_prune(
        tx.services(),
        req.older_than_days,
        req.dry_run,
        &user.user_id,
        archive_dir.clone(),
    )
    .await?;

    // Envelope: report + the gate states, so every response is self-describing.
    let mut body = match report {
        serde_json::Value::Object(map) => map,
        other => return Ok(Json(other)),
    };
    body.insert(
        "execution_enabled".to_string(),
        serde_json::Value::Bool(execution_enabled),
    );
    body.insert(
        "policy_loaded".to_string(),
        serde_json::Value::Bool(policy.is_some()),
    );
    // v0.3.90 (Ruling ADD598 (e)(2)): THE ARCHIVE SWEEP rides the same verb —
    // the dated JSONL archives this prune writes have a retention of their own
    // (the policy's audit_archive section, read HERE). The sweep is independent
    // of the row candidates (a zero-candidate window still sweeps). Dry-run
    // classifies and reports only; the window is the policy's, never the
    // request's row window.
    let sweep = AuditService::audit_archive_sweep(
        archive_dir.as_deref(),
        policy.as_ref().and_then(|p| p.audit_archive_window_days()),
        !req.dry_run,
    )?;
    for (k, v) in sweep {
        body.insert(k, v);
    }
    if req.dry_run {
        let archive_verdict = match &policy {
            Some(p) => match p.evaluate_audit_archive() {
                PruneVerdict::Allowed => "allowed".to_string(),
                PruneVerdict::Refused(reason) => format!("refused: {reason}"),
            },
            None => "refused: no retention policy loaded (fail-closed)".to_string(),
        };
        body.insert(
            "archive_policy_verdict".to_string(),
            serde_json::Value::String(archive_verdict),
        );
    }
    // Dry-run carries the policy verdict — the CPO sight reads whether
    // execution WOULD be allowed for this window, not just the counts.
    if req.dry_run {
        let verdict = match &policy {
            Some(p) => match p.evaluate_audit_entries(req.older_than_days) {
                PruneVerdict::Allowed => "allowed".to_string(),
                PruneVerdict::Refused(reason) => format!("refused: {reason}"),
            },
            None => "refused: no retention policy loaded (fail-closed)".to_string(),
        };
        body.insert(
            "policy_verdict".to_string(),
            serde_json::Value::String(verdict),
        );
        // v0.3.32 (issue 2240beac): the STAGED audit-entries window rides the
        // dry-run — the console modal's prefill source (the honest-surface
        // law: the modal prefills the policy of record, never a spec-era
        // default). Absent section = the fields stay absent (the UI keeps
        // its labeled fallback).
        insert_policy_window_fields(&mut body, &policy);
    }
    Ok(Json(serde_json::Value::Object(body)))
}

/// Search-index reconcile request — the refresh contract for the derived
/// FTS index (the list-shows/GET-404 family: e410455a, 92b7a94e,
/// 49fe8037).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ReconcileRequest {
    /// true = report the drift only (zero writes). false = execute the
    /// full FTS rebuild — derived data re-derived from the assets table
    /// (the truth); NO asset row is touched — then the post-repair state
    /// is reported (both drift classes must read 0).
    pub dry_run: bool,
}

/// Search-index reconcile — drift report (dry-run) or repair (execute).
///
/// The FTS index is DERIVED data keyed by assets.rowid; the assets table
/// is the truth. This operation reports where the two disagree (orphaned
/// index rowids / unindexed live rows) and repairs by the full rebuild —
/// the same command the boot path runs. Admin-gated like every
/// maintenance route; the rebuild is safe (derived data only) but heavy,
/// so dry_run defaults the caller to read-only.
#[utoipa::path(
    post,
    path = "/api/maintenance/reconcile",
    request_body = ReconcileRequest,
    responses(
        (status = 200, description = "Drift report (dry-run) or post-repair report (execute)"),
        (status = 403, description = "Requires role=admin (token claim or registry global_role)"),
    ),
    tag = "maintenance"
)]
pub async fn reconcile(
    tx: TenantState,
    user: AuthenticatedUser,
    Json(req): Json<ReconcileRequest>,
) -> Result<Json<serde_json::Value>> {
    // Admin gate — fail-closed, with the registry fallback for claim-less
    // exchanged tokens (CPO precondition 1). Same gate as backfill/prune.
    admin_gate(&tx, &user).await?;

    let drift = SearchService::reconcile(tx.services(), !req.dry_run, 50).await?;

    // Explicit Map construction — the json! macro with non-literal values
    // trips the never-type-fallback future-compat error on this toolchain.
    let mut body = serde_json::Map::new();
    body.insert(
        "indexed_rowids".to_string(),
        serde_json::Value::from(drift.indexed_rowids),
    );
    body.insert(
        "live_assets".to_string(),
        serde_json::Value::from(drift.live_assets),
    );
    body.insert(
        "orphan_count".to_string(),
        serde_json::Value::from(drift.orphan_count),
    );
    body.insert(
        "unindexed_count".to_string(),
        serde_json::Value::from(drift.unindexed_count),
    );
    body.insert(
        "soft_deleted_indexed".to_string(),
        serde_json::Value::from(drift.soft_deleted_indexed),
    );
    body.insert(
        "orphan_samples".to_string(),
        serde_json::Value::from(drift.orphan_samples),
    );
    body.insert(
        "unindexed_samples".to_string(),
        serde_json::Value::from(drift.unindexed_samples),
    );
    body.insert(
        "repaired".to_string(),
        serde_json::Value::Bool(drift.repaired),
    );
    body.insert(
        "drift_free".to_string(),
        serde_json::Value::Bool(drift.orphan_count == 0 && drift.unindexed_count == 0),
    );
    Ok(Json(serde_json::Value::Object(body)))
}

/// v0.3.32 (issue 2240beac): the staged audit-entries window + disposition —
/// the dry-run response fields the console modal prefills from. Absent
/// section = the fields stay absent (the UI keeps its labeled fallback).
fn insert_policy_window_fields(
    body: &mut serde_json::Map<String, serde_json::Value>,
    policy: &Option<PrunePolicy>,
) {
    if let Some((window_days, disposition)) = policy.as_ref().and_then(|p| p.audit_entries_class())
    {
        body.insert(
            "policy_window_days".to_string(),
            serde_json::Value::from(window_days),
        );
        body.insert(
            "policy_disposition".to_string(),
            serde_json::Value::String(
                match disposition {
                    Disposition::Archive => "archive",
                    Disposition::SoftDelete => "soft_delete",
                    Disposition::ArchiveThenDelete => "archive_then_delete",
                }
                .to_string(),
            ),
        );
    }
}

#[cfg(test)]
mod prune_gate_tests {
    use super::{admin_allowed, prune_execution_enabled_from};

    /// Regression pin (CPO ruling 8d591e85 — "build only, no deletion moves
    /// until then"): the prune execution gate is DEFAULT-OFF. A fresh deploy
    /// without PDT_PRUNE_ENABLED refuses execution at the wire; dry-run is
    /// always available. Only an explicit "1"/"true" opens the gate.
    #[test]
    fn prune_execution_gate_is_default_off() {
        assert!(!prune_execution_enabled_from(None), "unset flag must gate");
        assert!(!prune_execution_enabled_from(Some("0".into())));
        assert!(!prune_execution_enabled_from(Some("false".into())));
        assert!(!prune_execution_enabled_from(Some("".into())));
        assert!(!prune_execution_enabled_from(Some("yes".into())));
    }

    #[test]
    fn prune_execution_gate_opens_on_explicit_flag() {
        assert!(prune_execution_enabled_from(Some("1".into())));
        assert!(prune_execution_enabled_from(Some("true".into())));
        assert!(prune_execution_enabled_from(Some("TRUE".into())));
    }

    /// Regression pins (CPO precondition 1, routing 0ae73f46): the admin
    /// decision is token role claim FIRST, then the registry global_role
    /// fallback — fail-closed (no token role AND no registry admin = deny).
    #[test]
    fn admin_gate_token_role_admin_allows() {
        assert!(admin_allowed(&["admin".to_string()], None));
        assert!(admin_allowed(
            &["member".to_string(), "admin".to_string()],
            Some("user")
        ));
    }

    #[test]
    fn admin_gate_registry_fallback_allows_claimless_admin() {
        // The 6c8efe55 exchanged-token shape: NO token role, registry says
        // admin → allowed (the fix the CPO precondition demands).
        assert!(admin_allowed(&[], Some("admin")));
    }

    #[test]
    fn admin_gate_fail_closed_without_either() {
        // No token role AND no registry admin role = deny, always.
        assert!(!admin_allowed(&[], None));
        assert!(!admin_allowed(&[], Some("user")));
        assert!(!admin_allowed(&[], Some("agent")));
        assert!(!admin_allowed(&["member".to_string()], Some("user")));
        // A lookalike role string never widens access.
        assert!(!admin_allowed(&["Admin".to_string()], Some("user")));
        assert!(!admin_allowed(&["administrator".to_string()], None));
    }

    /// Regression pin (issue 2240beac): the dry-run response carries the
    /// STAGED audit-entries window — the console modal's prefill source (the
    /// honest-surface law: the modal prefills the policy of record, never a
    /// spec-era default). Absent section = the fields stay absent (the UI
    /// keeps its labeled fallback).
    #[test]
    fn dry_run_response_carries_the_staged_policy_window() {
        use super::insert_policy_window_fields;
        use crate::service::prune_policy::PrunePolicy;

        let endorsed =
            r#"{"audit_entries": {"window_days": 30, "disposition": "archive_then_delete"}}"#;
        let policy: Option<PrunePolicy> = Some(serde_json::from_str(endorsed).expect("parses"));
        let mut body = serde_json::Map::new();
        insert_policy_window_fields(&mut body, &policy);
        assert_eq!(
            body.get("policy_window_days"),
            Some(&serde_json::Value::from(30)),
            "the staged window must ride the dry-run — the modal prefills the policy \
             of record (issue 2240beac)"
        );
        assert_eq!(
            body.get("policy_disposition"),
            Some(&serde_json::Value::String("archive_then_delete".into())),
        );

        // Absent section → the fields stay absent (the labeled fallback case).
        let no_section: Option<PrunePolicy> = Some(serde_json::from_str("{}").expect("parses"));
        let mut body2 = serde_json::Map::new();
        insert_policy_window_fields(&mut body2, &no_section);
        assert!(
            body2.get("policy_window_days").is_none() && body2.get("policy_disposition").is_none(),
            "no policy section = no window fields — the UI keeps its labeled fallback"
        );

        // No policy at all → the fields stay absent.
        let mut body3 = serde_json::Map::new();
        insert_policy_window_fields(&mut body3, &None);
        assert!(body3.get("policy_window_days").is_none());
    }
}
