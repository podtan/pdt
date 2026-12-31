//! Instance (multi-tenant) management handlers
//!
//! These endpoints allow TOCPI (or other control-plane services) to:
//! - Provision a new instance SQLite database (workspace or nested child)
//! - Delete an instance and its children recursively
//! - List active instances (flat and tree views)

use axum::{
    extract::{Path, Query, State},
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::tenant::TenantPoolManager;

/// Response after provisioning an instance.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProvisionResponse {
    pub instance_id: String,
    pub status: String,
    pub message: String,
}

/// Optional parent workspace for provisioning.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct ProvisionQuery {
    /// Parent workspace UUID. When present, the instance is provisioned as a
    /// nested child at `{instances_dir}/{parent}/{instance_id}/pdt.db`.
    /// When absent, the instance is a top-level workspace.
    pub parent: Option<String>,
}

/// RULING BN (ADD615), pdt v0.3.100: THE DECLARED-PROVISIONER GATE — pure
/// for testability (the R4 `upsert_allowed` form). A provision is admitted
/// ONLY when the caller's principal is DECLARED (`PDT_INSTANCE_PROVISIONERS`,
/// a FLAT list — a provisioner is a principal, not a directory kind).
/// Fail-closed by construction: an EMPTY declaration contains no caller and
/// refuses everyone. The refusal names the CALLER, never the declared list.
pub(crate) fn require_declared_provisioner(
    user: &crate::auth::AuthenticatedUser,
    provisioners: &[String],
) -> crate::error::Result<()> {
    if provisioners.iter().any(|p| p == &user.user_id) {
        return Ok(());
    }
    Err(crate::error::ApiError::InstanceProvisionerNotDeclared {
        caller: user.user_id.clone(),
    })
}

/// RULING BN (B) → (α) (nghr 2c2a2c28, ADD616/ADD617), pdt v0.3.102: THE
/// DECLARED-DELETER GATE — the provision gate's TWIN, pure for testability.
/// A delete is admitted when the caller is a PLATFORM ADMIN (the path that
/// stood beside the list from the ruling's first letter — ADD616 (α)·1,
/// restored at v0.3.103 after the v0.3.102 list-only cut refused it) OR the
/// caller's principal is DECLARED (`PDT_INSTANCE_DELETERS`, a FLAT list —
/// its OWN variable: a declared provisioner is not thereby a deleter).
/// Fail-closed by construction: an EMPTY declaration contains no caller and
/// refuses every non-admin. The refusal names the CALLER, never the list.
pub(crate) fn require_declared_deleter(
    user: &crate::auth::AuthenticatedUser,
    deleters: &[String],
) -> crate::error::Result<()> {
    if is_platform_admin(user) || deleters.iter().any(|d| d == &user.user_id) {
        return Ok(());
    }
    Err(crate::error::ApiError::InstanceDeleterNotDeclared {
        caller: user.user_id.clone(),
    })
}

/// Provision a new instance database.
///
/// Without `?parent=`: creates a top-level workspace at
/// `{instances_dir}/{instance_id}/pdt.db`.
///
/// With `?parent={workspace-uuid}`: creates a child instance at
/// `{instances_dir}/{parent}/{instance_id}/pdt.db`. The parent must already
/// be provisioned.
#[utoipa::path(
    post,
    path = "/api/instances/{instance_id}/provision",
    params(
        ("instance_id" = String, Path, description = "Instance ID (UUID) to provision"),
        ("parent" = Option<String>, Query, description = "Parent workspace UUID for nested instances"),
    ),
    request_body = (),
    responses(
        (status = 200, description = "Instance provisioned successfully", body = ProvisionResponse),
        (status = 400, description = "Invalid instance ID or missing parent"),
        (status = 403, description = "RULING BN (ADD615): a DECLARED-PROVISIONER admission — the caller's principal is not named in PDT_INSTANCE_PROVISIONERS (an empty declaration refuses every caller, fail-closed); body {error: instance_provisioner_not_declared, retryable: false, caller, request_id}. Nothing is read of the tree."),
        (status = 409, description = "ONE UUID, ONE STORE (ccbced13): the id is already provisioned at ANOTHER position (a parent-less provision of a nested id, or a `?parent=` of a top-level one) — refused, naming the existing path; body {error: instance_exists_elsewhere, retryable: false, instance_id, existing, request_id}. Nothing is created."),
        (status = 500, description = "Provisioning failed — or the id already resolves at two or more positions (a twin): refused, naming every position; body {error: instance_store_ambiguous, retryable: false, instance_id, paths, request_id}. Never a third store."),
    ),
    tag = "instances",
)]
pub async fn provision_instance(
    State(manager): State<TenantPoolManager>,
    user: crate::auth::AuthenticatedUser,
    Path(instance_id): Path<String>,
    Query(query): Query<ProvisionQuery>,
) -> Result<Json<ProvisionResponse>, axum::response::Response> {
    // RULING BN (nghr 2c2a2c28, ADD615), pdt v0.3.100: THE DECLARED-
    // PROVISIONER ADMISSION — the handler's FIRST act, before any tree
    // walk: an undeclared caller is refused with nothing of the store read
    // for it. Behind the gate the v0.3.99 arms stand UNMOVED (the
    // idempotent 200 · the 409 · the 500 ambiguous).
    require_declared_provisioner(&user, manager.instance_provisioners())
        .map_err(axum::response::IntoResponse::into_response)?;
    let provisioned = manager
        .provision_instance(&instance_id, query.parent.as_deref())
        .await
        .map_err(|e| {
            // ONE UUID, ONE STORE (ccbced13, pdt v0.3.99): the boundary's two
            // refusals carry the contract body — the 409 names the EXISTING
            // position (the CPO's ADD613 letter), the 500 names every position
            // of a twin. The tenant layer wrote the census line for each.
            match e.downcast_ref::<crate::tenant::TenantError>() {
                Some(crate::tenant::TenantError::StoreExistsElsewhere {
                    instance_id,
                    existing,
                }) => {
                    return crate::error::ApiError::InstanceExistsElsewhere {
                        instance_id: instance_id.clone(),
                        existing: existing.clone(),
                    }
                    .into_response()
                }
                Some(crate::tenant::TenantError::AmbiguousStore { instance_id, paths }) => {
                    return crate::error::ApiError::InstanceStoreAmbiguous {
                        instance_id: instance_id.clone(),
                        paths: paths.clone(),
                    }
                    .into_response()
                }
                _ => {}
            }
            let status = if e.to_string().contains("invalid instance id")
                || e.to_string().contains("not provisioned")
            {
                axum::http::StatusCode::BAD_REQUEST
            } else {
                axum::http::StatusCode::INTERNAL_SERVER_ERROR
            };
            if status == axum::http::StatusCode::BAD_REQUEST {
                // A CLIENT's invalid input (the nil · a non-UUID spelling · an
                // unprovisioned parent) at WARN — the answer is the document's
                // 400 by construction, not a server defect (pdt v0.3.105: the
                // client's 400-at-ERROR, called WARN at #692 — the WARN-vs-
                // ERROR call's first member, rahnama s309's queue).
                tracing::warn!(
                    "Provision refused (400) for instance {}: {}",
                    instance_id,
                    e
                );
            } else {
                tracing::error!("Failed to provision instance {}: {}", instance_id, e);
            }
            (status, e.to_string()).into_response()
        })?;

    let nested = query.parent.is_some();
    // THE BODY IS THE RECORD OF WHAT HAPPENED (nghr 6c1cd715, legs B + C):
    // the id is the CANONICAL one whatever spelling the caller used (one
    // UUID, one workspace — the caller learns the key every consumer keys
    // on), and an idempotent re-provision is still a 200 that says so,
    // never a claim of work it did not do.
    let message = match provisioned.outcome {
        crate::tenant::ProvisionOutcome::AlreadyProvisioned => {
            "Instance already provisioned".to_string()
        }
        crate::tenant::ProvisionOutcome::Created if nested => {
            "Nested instance database created and migrated".to_string()
        }
        crate::tenant::ProvisionOutcome::Created => {
            "Instance database created and migrated".to_string()
        }
    };
    Ok(Json(ProvisionResponse {
        instance_id: provisioned.instance_id,
        status: "provisioned".to_string(),
        message,
    }))
}

/// Delete an instance and all of its nested children (recursive).
///
/// Deleting a workspace removes `{instances_dir}/{workspace}/` including all
/// child databases. Deleting a child removes only that child's subtree.
#[utoipa::path(
    delete,
    path = "/api/instances/{instance_id}",
    params(
        ("instance_id" = String, Path, description = "Instance ID (UUID) to delete"),
    ),
    responses(
        (status = 200, description = "Instance deleted"),
        (status = 400, description = "Invalid instance ID"),
        (status = 403, description = "RULING BN (B) → (α) (ADD616/ADD617): a DECLARED-DELETER admission — the route admits a PLATFORM ADMIN or a principal named in PDT_INSTANCE_DELETERS; every other caller is refused (an empty declaration refuses every non-admin, fail-closed; a declared provisioner is not thereby a deleter); body {error: instance_deleter_not_declared, retryable: false, caller, request_id}. The gate precedes the tree walk: nothing of the store is read or removed for a refused caller, whatever the id's state."),
        (status = 404, description = "Instance not found"),
        (status = 500, description = "ONE UUID, ONE POSITION (ccbced13): the id sits at two or more positions (a twin) — the destructive verb REFUSES, naming every position; body {error: instance_store_ambiguous, retryable: false, instance_id, paths, request_id}. Nothing is deleted; the disposition is the operator's, by hand."),
    ),
    tag = "instances",
)]
pub async fn delete_instance(
    State(manager): State<TenantPoolManager>,
    user: crate::auth::AuthenticatedUser,
    Path(instance_id): Path<String>,
) -> Result<Json<serde_json::Value>, axum::response::Response> {
    // RULING BN (B) → (α) (nghr 2c2a2c28, ADD616/ADD617), pdt v0.3.102: THE
    // DECLARED-DELETER ADMISSION — the handler's FIRST act, before any tree
    // walk: a caller that is neither a platform admin nor declared is
    // refused with nothing of the store read or removed for it. The live
    // specimen this closes: `DELETE /api/instances/00000000-… → 200` under
    // any authenticated token. Behind the gate the arms stand UNMOVED (the
    // 404 · the 500 ambiguous).
    require_declared_deleter(&user, manager.instance_deleters())
        .map_err(axum::response::IntoResponse::into_response)?;
    manager.delete_instance(&instance_id).await.map_err(|e| {
        // The destructive verb never picks (ccbced13, pdt v0.3.99): a twin
        // is refused with the contract body naming every position — the
        // pre-v0.3.99 form preferred the top-level directory, which would
        // have evicted the live nested pool along with a stray.
        if let Some(crate::tenant::TenantError::AmbiguousStore { instance_id, paths }) =
            e.downcast_ref::<crate::tenant::TenantError>()
        {
            return crate::error::ApiError::InstanceStoreAmbiguous {
                instance_id: instance_id.clone(),
                paths: paths.clone(),
            }
            .into_response();
        }
        let status = if e.to_string().contains("invalid instance id") {
            axum::http::StatusCode::BAD_REQUEST
        } else if e.to_string().contains("not found") {
            axum::http::StatusCode::NOT_FOUND
        } else {
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        };
        tracing::error!("Failed to delete instance {}: {}", instance_id, e);
        (status, e.to_string()).into_response()
    })?;

    Ok(Json(
        serde_json::json!({ "deleted": true, "instance_id": instance_id }),
    ))
}

/// Simple response for instance list.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstanceInfo {
    pub instance_id: String,
    /// The id sits at two or more positions on disk (a twin — nghr
    /// ccbced13): the flat list is keyed by id and would otherwise show it
    /// once; the tree endpoint names the positions. A twinned id is
    /// refused on every plane until the operator disambiguates it by hand.
    pub twinned: bool,
}

/// List all active instances (workspaces and children, flattened).
#[utoipa::path(
    get,
    path = "/api/instances",
    responses(
        (status = 200, description = "List of active instances", body = [InstanceInfo]),
    ),
    tag = "instances",
)]
pub async fn list_instances(State(manager): State<TenantPoolManager>) -> Json<Vec<InstanceInfo>> {
    let instances = manager
        .list_instances()
        .into_iter()
        .map(|(instance_id, twinned)| InstanceInfo {
            instance_id,
            twinned,
        })
        .collect();
    Json(instances)
}

/// A node in the instance tree.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstanceTreeNode {
    pub workspace_id: String,
    /// Child instance IDs nested under this workspace (companies, agents).
    pub children: Vec<String>,
}

/// A per-instance store-size row (the inventory-guard's growth watch —
/// the store owner reports its own sizes; paydar's dc33b060 ask).
#[derive(Debug, Serialize, ToSchema)]
pub struct InstanceStoreSize {
    pub instance_id: String,
    /// Parent workspace id when the instance is nested (companies, agents).
    pub parent_id: Option<String>,
    /// The pdt.db file size in bytes.
    pub store_bytes: u64,
    /// The SQLite write-ahead log (pdt.db-wal) size in bytes.
    pub wal_bytes: u64,
}

/// List all provisioned instances as a workspace tree.
#[utoipa::path(
    get,
    path = "/api/instances/tree",
    responses(
        (status = 200, description = "Workspace tree of instances", body = [InstanceTreeNode]),
    ),
    tag = "instances",
)]
pub async fn list_instance_tree(
    State(manager): State<TenantPoolManager>,
) -> Json<Vec<InstanceTreeNode>> {
    let mut nodes: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();

    for (ws, child) in manager.list_instance_tree() {
        let entry = nodes.entry(ws).or_default();
        if let Some(c) = child {
            entry.push(c);
        }
    }

    Json(
        nodes
            .into_iter()
            .map(|(workspace_id, mut children)| {
                children.sort();
                InstanceTreeNode {
                    workspace_id,
                    children,
                }
            })
            .collect::<Vec<_>>()
            .into_iter()
            .collect(),
    )
}

/// Per-instance store sizes — the FILESYSTEM inventory (read-only stat
/// walk), not the lazy pool state: idle nested leaves are invisible to
/// /api/instances (d2a4e0ca) but their bands still hold data the
/// inventory-guard must watch (the b19929a4 hot-store class). Read-only
/// by construction — performs zero writes, opens zero pools.
#[utoipa::path(
    get,
    path = "/api/instances/sizes",
    responses(
        (status = 200, description = "Per-instance store sizes, sorted by total bytes descending", body = [InstanceStoreSize]),
    ),
    tag = "instances",
)]
pub async fn list_instance_sizes(
    State(manager): State<TenantPoolManager>,
) -> Json<Vec<InstanceStoreSize>> {
    Json(
        manager
            .store_sizes()
            .into_iter()
            .map(|r| InstanceStoreSize {
                instance_id: r.instance_id,
                parent_id: r.parent_id,
                store_bytes: r.store_bytes,
                wal_bytes: r.wal_bytes,
            })
            .collect(),
    )
}

// ============================================================================
// WORKSPACE DEFAULT BAND (ca989667 — the pdt-side create cohort grant)
// ============================================================================
//
// The EXPLICIT per-workspace admin surface (CPO guard 3): the default band
// exists only because an admin put it there — never a global default, never
// implicit, never inherited from a parent workspace. The config lives NEXT
// TO the instance's own pdt.db (default_band.json in the band directory),
// so a child store reads only its own policy. All three verbs are
// platform-admin gated: the config changes birth authz semantics for every
// future band-less collaboration create in the store.

/// The workspace default band payload (write body / read response).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct WorkspaceDefaultBandBody {
    /// Default visibility for band-less collaboration creates. "team" only.
    pub visibility: String,
    /// Default cohort groups (group-membership forms only).
    pub owner_groups: Vec<String>,
}

/// THE PLATFORM-ADMIN READ (one home — the default-band custody gate and
/// the declared-deleter admission read the SAME claim, never two copies):
/// the token's `role` claim (string or array, verbatim from the userinfo
/// merge) equals `admin`. Pure — the gates over it stay testable.
pub(crate) fn is_platform_admin(user: &crate::auth::AuthenticatedUser) -> bool {
    let claims = crate::handlers::assets::extract_claims(user);
    claims
        .extra
        .get("role")
        .map(|r| match r {
            serde_json::Value::String(s) => s == "admin",
            serde_json::Value::Array(arr) => {
                arr.iter().filter_map(|v| v.as_str()).any(|s| s == "admin")
            }
            _ => false,
        })
        .unwrap_or(false)
}

/// Admin check shared by the default-band surface (same custody rule as
/// the adopt handler: platform-admin only).
fn require_platform_admin(user: &crate::auth::AuthenticatedUser) -> crate::error::Result<()> {
    if !is_platform_admin(user) {
        return Err(crate::error::ApiError::Forbidden(
            "Access denied: the workspace default band is platform-admin only (ca989667 guard 3)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Configure the workspace default band for an instance (ca989667 guard 3 —
/// the EXPLICIT per-workspace admin action). Validates the band shape
/// (team + non-empty cohort), requires the instance to be provisioned, and
/// writes the store-side config atomically. Takes effect on the NEXT
/// band-less collaboration create; existing rows are never touched.
#[utoipa::path(
    put,
    path = "/api/instances/{instance_id}/default-band",
    params(
        ("instance_id" = String, Path, description = "Instance ID (UUID) to configure"),
    ),
    request_body = WorkspaceDefaultBandBody,
    responses(
        (status = 200, description = "Default band configured", body = WorkspaceDefaultBandBody),
        (status = 400, description = "Invalid instance id or invalid band shape"),
        (status = 403, description = "Platform-admin only"),
        (status = 404, description = "Instance not provisioned"),
    ),
    tag = "instances",
)]
pub async fn put_instance_default_band(
    State(manager): State<TenantPoolManager>,
    user: crate::auth::AuthenticatedUser,
    Path(instance_id): Path<String>,
    Json(body): Json<WorkspaceDefaultBandBody>,
) -> crate::error::Result<Json<WorkspaceDefaultBandBody>> {
    require_platform_admin(&user)?;
    // The scope guard (c8ad40e3 §4): the default band's owner_groups are
    // grant surfaces for EVERY birth in the instance — the owning context
    // is the band's target instance itself. The store handle for the LOG
    // audit row resolves best-effort (a failed resolve degrades to
    // warn-only; log mode refuses nothing).
    let guard_services = manager.get_services(Some(&instance_id)).await.ok();
    crate::service::scope_guard::enforce_scope_guard(
        guard_services.as_ref(),
        &manager,
        Some(&instance_id),
        &user.user_id,
        "put_instance_default_band",
        &body.owner_groups,
    )
    .await?;
    let band = crate::models::WorkspaceDefaultBand {
        visibility: body.visibility,
        owner_groups: body.owner_groups,
    };
    manager
        .write_default_band(&instance_id, &band)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("not a UUID")
                || msg.contains("visibility must be")
                || msg.contains("owner_groups must")
                || msg.contains("entries must be")
            {
                crate::error::ApiError::BadRequest(msg)
            } else if msg.contains("not provisioned") {
                crate::error::ApiError::NotFound(msg)
            } else {
                crate::error::ApiError::Internal(format!("default band write failed: {msg}"))
            }
        })?;
    Ok(Json(WorkspaceDefaultBandBody {
        visibility: band.visibility,
        owner_groups: band.owner_groups,
    }))
}

/// Read the workspace default band for an instance (admin-gated read-back
/// for verify flows). 404 when unconfigured — an absent config IS the
/// unconfigured state (the ruled honest-private semantics stand).
#[utoipa::path(
    get,
    path = "/api/instances/{instance_id}/default-band",
    params(
        ("instance_id" = String, Path, description = "Instance ID (UUID) to read"),
    ),
    responses(
        (status = 200, description = "The configured default band", body = WorkspaceDefaultBandBody),
        (status = 403, description = "Platform-admin only"),
        (status = 404, description = "Not configured (or instance not provisioned)"),
    ),
    tag = "instances",
)]
pub async fn get_instance_default_band(
    State(manager): State<TenantPoolManager>,
    user: crate::auth::AuthenticatedUser,
    Path(instance_id): Path<String>,
) -> crate::error::Result<Json<WorkspaceDefaultBandBody>> {
    require_platform_admin(&user)?;
    match manager.read_default_band(&instance_id).await {
        Ok(Some(band)) => Ok(Json(WorkspaceDefaultBandBody {
            visibility: band.visibility,
            owner_groups: band.owner_groups,
        })),
        Ok(None) => Err(crate::error::ApiError::NotFound(format!(
            "No default band configured for instance {instance_id} (born-empty honest-private stands)"
        ))),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("not a UUID") {
                Err(crate::error::ApiError::BadRequest(msg))
            } else if msg.contains("not provisioned") {
                Err(crate::error::ApiError::NotFound(msg))
            } else {
                Err(crate::error::ApiError::Internal(format!(
                    "default band read failed: {msg}"
                )))
            }
        }
    }
}

/// Remove the workspace default band (back to the ruled honest-private
/// semantics for future band-less collaboration creates). Idempotent.
#[utoipa::path(
    delete,
    path = "/api/instances/{instance_id}/default-band",
    params(
        ("instance_id" = String, Path, description = "Instance ID (UUID) to unconfigure"),
    ),
    responses(
        (status = 200, description = "Whether a config was removed", body = serde_json::Value),
        (status = 403, description = "Platform-admin only"),
        (status = 404, description = "Instance not provisioned"),
    ),
    tag = "instances",
)]
pub async fn delete_instance_default_band(
    State(manager): State<TenantPoolManager>,
    user: crate::auth::AuthenticatedUser,
    Path(instance_id): Path<String>,
) -> crate::error::Result<Json<serde_json::Value>> {
    require_platform_admin(&user)?;
    let removed = manager
        .delete_default_band(&instance_id)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("not a UUID") {
                crate::error::ApiError::BadRequest(msg)
            } else if msg.contains("not provisioned") {
                crate::error::ApiError::NotFound(msg)
            } else {
                crate::error::ApiError::Internal(format!("default band delete failed: {msg}"))
            }
        })?;
    Ok(Json(serde_json::json!({
        "removed": removed,
        "instance_id": instance_id,
    })))
}

#[cfg(test)]
mod provision_gate_tests {
    //! RULING BN (ADD615), pdt v0.3.100 — the declared-provisioner gate,
    //! pure pins (the wire pins live in tests/instance_gate_it.rs on the
    //! real binary against the mock IdP).
    use super::*;

    fn user(sub: &str) -> crate::auth::AuthenticatedUser {
        crate::auth::AuthenticatedUser {
            user_id: sub.to_string(),
            username: None,
            email: None,
            claims_extra: None,
        }
    }

    fn subs(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_declared_principal_is_admitted() {
        assert!(require_declared_provisioner(&user("tocpi-svc"), &subs(&["tocpi-svc"])).is_ok());
        assert!(
            require_declared_provisioner(&user("tocpi-svc"), &subs(&["thq-svc", "tocpi-svc"]))
                .is_ok(),
            "the list is a set — order is not authority"
        );
    }

    #[test]
    fn an_undeclared_principal_is_refused_naming_the_caller() {
        let err = require_declared_provisioner(&user("plain-user"), &subs(&["tocpi-svc"]))
            .expect_err("an undeclared caller is refused");
        match err {
            crate::error::ApiError::InstanceProvisionerNotDeclared { caller } => {
                assert_eq!(caller, "plain-user", "the refusal NAMES the caller");
            }
            other => panic!("the typed BN refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_declaration_refuses_every_caller() {
        // Fail-closed by construction: no declared principal, no admission —
        // the honest provisioner included (the empty-declaration leg's unit
        // form; the wire leg is the IT's phase 4).
        assert!(
            require_declared_provisioner(&user("tocpi-svc"), &subs(&[])).is_err(),
            "an empty declaration admits nobody"
        );
        assert!(require_declared_provisioner(&user("dev-user-id"), &subs(&[])).is_err());
    }

    #[test]
    fn the_match_is_exact_never_a_prefix_or_a_substring() {
        // A declared "tocpi-svc" admits neither "tocpi" nor "tocpi-svc-2":
        // the resolved-id law's write-side twin — a principal is a whole id.
        assert!(require_declared_provisioner(&user("tocpi"), &subs(&["tocpi-svc"])).is_err());
        assert!(require_declared_provisioner(&user("tocpi-svc-2"), &subs(&["tocpi-svc"])).is_err());
    }

    // RULING BN (B) → (α) (ADD616/ADD617), pdt v0.3.102 — the deleter gate's
    // pure pins, the provision pins' twin; the wire pins live in
    // tests/instance_gate_it.rs legs 5–8 on the real binary.
    #[test]
    fn a_declared_deleter_is_admitted() {
        assert!(require_declared_deleter(&user("thq-svc"), &subs(&["thq-svc"])).is_ok());
        assert!(
            require_declared_deleter(&user("tocpi-svc"), &subs(&["thq-svc", "tocpi-svc"])).is_ok(),
            "the list is a set — order is not authority"
        );
    }

    #[test]
    fn an_undeclared_deleter_is_refused_naming_the_caller() {
        let err = require_declared_deleter(&user("plain-user"), &subs(&["thq-svc"]))
            .expect_err("an undeclared caller is refused");
        match err {
            crate::error::ApiError::InstanceDeleterNotDeclared { caller } => {
                assert_eq!(caller, "plain-user", "the refusal NAMES the caller");
            }
            other => panic!("the typed (B) refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_deleter_declaration_refuses_every_non_admin_caller() {
        // Fail-closed by construction: no declared principal, no admission —
        // the honest deleter included. (The platform-admin arm is the one
        // path that stands beside the list — its own pin below.)
        assert!(
            require_declared_deleter(&user("thq-svc"), &subs(&[])).is_err(),
            "an empty declaration admits nobody but an admin"
        );
        assert!(require_declared_deleter(&user("dev-user-id"), &subs(&[])).is_err());
    }

    /// RULING BN (B) → (α)·1 (ADD616/ADD617; pdt v0.3.103): the PLATFORM-
    /// ADMIN path stands BESIDE the list — an admin is admitted undeclared
    /// (both claim forms), and the sibling custody gate reads the SAME
    /// predicate (one home for the role read). A non-admin stays refused.
    #[test]
    fn the_platform_admin_path_stands_beside_the_list() {
        fn admin_user(role: serde_json::Value) -> crate::auth::AuthenticatedUser {
            let mut extra = std::collections::HashMap::new();
            extra.insert("role".to_string(), role);
            crate::auth::AuthenticatedUser {
                user_id: "some-admin".to_string(),
                username: None,
                email: None,
                claims_extra: Some(extra),
            }
        }
        assert!(
            require_declared_deleter(
                &admin_user(serde_json::Value::String("admin".into())),
                &subs(&["thq-svc"])
            )
            .is_ok(),
            "an admin is admitted undeclared (the string claim)"
        );
        assert!(
            require_declared_deleter(
                &admin_user(serde_json::json!(["member", "admin"])),
                &subs(&[])
            )
            .is_ok(),
            "an admin is admitted under an EMPTY declaration (the array claim)"
        );
        assert!(
            require_declared_deleter(&admin_user(serde_json::json!("user")), &subs(&[])).is_err(),
            "a non-admin role is not the admin path"
        );
        // One home: the sibling custody gate reads the same predicate.
        assert!(require_platform_admin(&admin_user(serde_json::json!("admin"))).is_ok());
        assert!(require_platform_admin(&admin_user(serde_json::json!("viewer"))).is_err());
        assert!(
            require_platform_admin(&user("dev-user-id")).is_err(),
            "no claims = least privilege (viewer)"
        );
    }

    #[test]
    fn the_two_lists_are_different_authorities() {
        // BN (i)'s twin: a DECLARED PROVISIONER is not thereby a deleter —
        // the two variables never discharge each other (the unit form of
        // the wire leg's second refusal).
        let provisioners = subs(&["tocpi-svc"]);
        let deleters = subs(&["thq-svc"]);
        assert!(require_declared_provisioner(&user("tocpi-svc"), &provisioners).is_ok());
        assert!(require_declared_deleter(&user("tocpi-svc"), &deleters).is_err());
        assert!(require_declared_deleter(&user("thq-svc"), &deleters).is_ok());
        assert!(require_declared_provisioner(&user("thq-svc"), &provisioners).is_err());
    }

    #[test]
    fn the_deleter_match_is_exact_never_a_prefix_or_a_substring() {
        assert!(require_declared_deleter(&user("thq"), &subs(&["thq-svc"])).is_err());
        assert!(require_declared_deleter(&user("thq-svc-2"), &subs(&["thq-svc"])).is_err());
    }
}
