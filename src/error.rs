//! Error types for PDT API

use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

/// API error type
#[derive(Error, Debug)]
pub enum ApiError {
    #[error("Resource not found: {0}")]
    NotFound(String),

    #[error("Bad request: {0}")]
    BadRequest(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    /// Git-style prefix resolution (issue e9478d91): a non-UUID id that
    /// matches ≥2 live assets — the caller must lengthen the prefix. The
    /// body carries the match count + the minimum sufficient length hint.
    #[error("Ambiguous id prefix: {0}")]
    AmbiguousPrefix(String),

    /// A non-UUID, non-hex-prefix id on a by-id READ path — a caller
    /// transcription error is never masked as absent (the 91ef0f8b
    /// honesty law).
    #[error("Malformed id: {0}")]
    MalformedId(String),

    #[error("Internal server error: {0}")]
    Internal(String),

    #[error("Database error: {0}")]
    Database(#[from] mongodb::error::Error),

    #[error("BSON OID error: {0}")]
    BsonOid(#[from] bson::oid::Error),

    #[error("BSON serialization error: {0}")]
    BsonSer(#[from] bson::ser::Error),

    #[error("JSON serialization error: {0}")]
    JsonSer(#[from] serde_json::Error),

    #[error("Database error: {0}")]
    GenericDatabase(String),

    #[error("SQLx error: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("Validation error: {0}")]
    Validation(String),

    /// Authorization material could not be verified for this request (token
    /// claims enrichment failed). Visibility-filtered reads answer this
    /// instead of 200-with-empty — zero-rows must mean zero-rows (365be03f).
    #[error("Auth degraded: token claims could not be verified")]
    AuthDegraded,

    /// The platform-wide-group scope guard REFUSAL (c8ad40e3 spec §4):
    /// a grant entry matching a platform-wide IdP group name form from a
    /// non-owning workspace, guard=enforce — 422 loud, naming the group
    /// + the owning-scope rule.
    #[error("Scope guard refusal: {0}")]
    ScopeGuardRefusal(String),

    /// The band-value REFUSAL at the write surface (issue daeab94d, Kavosh
    /// #526): a visibility/confidentiality outside the vocabulary the Cedar
    /// arms match by exact literal — 422 loud, naming the value; nothing
    /// is stored (a stored unknown value strips access silently under a
    /// 200; a stored empty visibility is present-but-unmatched while the
    /// explainer would have labelled it open).
    #[error("Band refusal: {0}")]
    BandRefusal(String),

    /// THE STATEMENT BUDGET'S ANSWER (ADD596 — the CPO's ruling on the
    /// orphan class, shape (a) ONLY): the staleness route's COUNT/MAX
    /// statement was interrupted at the route's configured budget. The
    /// answer is the TIMEOUT class WITH a body naming the budget, the
    /// elapsed time and the statement class — never a 200-with-empty (the
    /// lying empty), never a body-less 5xx (the silent class). A quiet/
    /// fast store never produces it: an uncut serve answers byte-
    /// identically to the pre-cut wire (the disclosure IFF the cut).
    #[error("Statement budget exhausted: {statement} ran {elapsed_ms} ms against a {budget_ms} ms budget")]
    StatementBudget {
        statement: &'static str,
        budget_ms: u64,
        elapsed_ms: u64,
    },

    /// THE COLD-START CLASS's OWN-STORE FACE (pdt v0.3.94 — nghr 8ea72a5c,
    /// design 07d0724d piece (3)): the request's own tenant store could
    /// not be opened because a writer held it past the busy_timeout — a
    /// TRANSIENT contention state, retryable by construction (a failed
    /// lazy open is not cached; the next request re-pays it and succeeds
    /// once the lock clears). 503 + Retry-After so the client classifies
    /// retryable from the STATUS — never the 500 that said "I broke" for
    /// "busy, try again". Every OTHER resolution error stays 500 (the
    /// honesty of the split is the point).
    #[error("Tenant store busy: instance {instance} — {detail}")]
    TenantStoreBusy { instance: String, detail: String },

    /// THE ANCESTOR-UNOPENABLE FACE (ADD603 — the cold-start class's
    /// SECOND face): the chain-walk's ancestor store could not be opened
    /// within the wait, and an authorization decision computed WITHOUT the
    /// ancestor's native groups is not a decision — a narrower one served
    /// as if complete (a lying absence on a read, a false deny on a write).
    /// The rider's degrade-to-200 is RETIRED for this face: the request
    /// answers 503 retryable:true and the decision is NOT served; the WARN
    /// stays as the operator's instrument.
    #[error("Ancestor store unopenable: {ancestor}")]
    AncestorStoreUnopenable { ancestor: String },

    /// R4 (ADD610), pdt v0.3.97: CLAIM-ONCE — a directory entry is its
    /// owner's to update. A declared writer for the kind whose principal is
    /// NOT the entry's recorded owner is refused 409: the census reports the
    /// conflict and a name is never silently overwritten (last-writer-wins
    /// retired). `retryable:false` by construction — another owner's write
    /// is not a wait-and-retry answer.
    #[error("Directory entry claimed: {uuid} by {owner}")]
    DirectoryEntryClaimed { uuid: String, owner: String },

    /// ONE UUID, ONE STORE (ccbced13, pdt v0.3.99) — the provisioning
    /// boundary's refusal: the id already lives at another position and
    /// this request would birth a second store (a parent-less provision of
    /// a nested id, or a `?parent=` of a top-level one). 409 — the request
    /// conflicts with the tree's state — naming the existing position;
    /// `retryable:false` by construction (the position does not move).
    #[error("Instance exists elsewhere: {instance_id} at {existing}")]
    InstanceExistsElsewhere {
        instance_id: String,
        existing: String,
    },

    /// A TWINS (ccbced13, pdt v0.3.99): the id resolves at two or more
    /// positions and NO plane may pick between the stores — the read plane
    /// fails instead of serving the wrong store; the destructive verb
    /// refuses instead of picking by directory preference. 500 with the
    /// contract body naming every position: a server whose tree is
    /// inconsistent is an unexpected condition, not a transient one —
    /// `retryable:false`; the disposition is the operator's, by hand. The
    /// tenant layer's WARN line is the census (the refusal is designed; the
    /// tree's inconsistency is the defect it names — v0.3.105: WARN, not
    /// ERROR, so a per-request refusal does not pollute the `-p err` census).
    #[error("Instance store ambiguous: {instance_id} at {paths:?}")]
    InstanceStoreAmbiguous {
        instance_id: String,
        paths: Vec<String>,
    },

    /// RULING BN (nghr 2c2a2c28, ADD615), pdt v0.3.100: THE DECLARED-
    /// PROVISIONER ADMISSION — a provision from a principal NOT named in
    /// PDT_INSTANCE_PROVISIONERS is refused 403, naming the CALLER (the
    /// declared list is config, never wire: a declared-principal refusal
    /// that does not name the caller cannot be repaired by the operator who
    /// receives it). `retryable:false` by construction — the declaration
    /// does not move under a retry. An EMPTY declaration refuses every
    /// caller (fail-closed).
    #[error("Instance provisioner not declared: {caller}")]
    InstanceProvisionerNotDeclared { caller: String },

    /// RULING BN (B) → (α) (nghr 2c2a2c28, ADD616/ADD617), pdt v0.3.102:
    /// THE DECLARED-INSTANCE-DELETER ADMISSION — a delete from a principal
    /// that is neither a PLATFORM ADMIN nor named in PDT_INSTANCE_DELETERS is
    /// refused 403, naming the CALLER (the provision refusal's twin: the
    /// declared list is config, never wire). `retryable:false` by construction.
    /// An EMPTY declaration refuses every non-admin (fail-closed; the admin
    /// path beside the list is the ruling's own letter — v0.3.103). The live
    /// specimen this closes: `DELETE /api/instances/00000000-… → 200` under
    /// any authenticated token (2026-12-30 10:44:35Z).
    #[error("Instance deleter not declared: {caller}")]
    InstanceDeleterNotDeclared { caller: String },
}

/// Error response format
#[derive(Serialize)]
pub struct ErrorResponse {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
    pub request_id: String,
}

/// THE ONE-CODE RULING's response (pdt v0.3.105, RULING ADD619): every face
/// of the busy class answers the SAME contract body — 503 + `retryable:true`
/// by the FIELD and by the STATUS + Retry-After: 1, so a client's one
/// bounded retry is timed by the server, never guessed. The lazy-open face
/// names the instance it could not open; the statement-level face has no
/// instance to name (the handler's error carries none) and omits the field
/// — never a guess.
fn tenant_store_busy_response(request_id: &str, instance: Option<&str>) -> Response {
    let mut body = serde_json::json!({
        "error": "tenant_store_busy",
        "retryable": true,
    });
    if let Some(instance) = instance {
        body["instance"] = serde_json::Value::String(instance.to_string());
    }
    body["request_id"] = serde_json::Value::String(request_id.to_string());
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::RETRY_AFTER, "1")],
        Json(body),
    )
        .into_response()
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let request_id = Uuid::new_v4().to_string();

        let (status, code, message) = match &self {
            ApiError::NotFound(msg) => (StatusCode::NOT_FOUND, "NOT_FOUND", msg.clone()),
            ApiError::BadRequest(msg) => (StatusCode::BAD_REQUEST, "BAD_REQUEST", msg.clone()),
            ApiError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED", msg.clone()),
            ApiError::Forbidden(msg) => (StatusCode::FORBIDDEN, "FORBIDDEN", msg.clone()),
            ApiError::Conflict(msg) => (StatusCode::CONFLICT, "CONFLICT", msg.clone()),
            ApiError::AmbiguousPrefix(msg) => {
                (StatusCode::CONFLICT, "AMBIGUOUS_PREFIX", msg.clone())
            }
            ApiError::MalformedId(msg) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "MALFORMED_ID",
                msg.clone(),
            ),
            ApiError::Internal(msg) => {
                tracing::error!("Internal error: {}", msg);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR",
                    "An internal error occurred".to_string(),
                )
            }
            ApiError::Database(e) => {
                tracing::error!("Database error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "DATABASE_ERROR",
                    "A database error occurred".to_string(),
                )
            }
            ApiError::BsonOid(e) => {
                tracing::error!("BSON OID error: {}", e);
                (
                    StatusCode::BAD_REQUEST,
                    "INVALID_ID",
                    format!("Invalid ID format: {}", e),
                )
            }
            ApiError::BsonSer(e) => {
                tracing::error!("BSON serialization error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "SERIALIZATION_ERROR",
                    "A serialization error occurred".to_string(),
                )
            }
            ApiError::Validation(msg) => (StatusCode::BAD_REQUEST, "VALIDATION_ERROR", msg.clone()),
            ApiError::GenericDatabase(msg) => {
                // RULING ADD619 arm (A), pdt v0.3.105 — THE ONE-CODE RULING's
                // write-time face: a statement-level SQLITE_BUSY (the FTS
                // rebuild holding the store's write lock past the
                // busy_timeout) is RETRYABLE by construction and answers the
                // SAME code the lazy-open face does — never the 500 that read
                // "I broke" to a consumer whose letter treats 500 as
                // fail-closed. The WARN (not ERROR) is the operator's census
                // line; the message is read by the SAME primary-code test as
                // the typed tier (the repository sites carry a sqlx Display).
                if crate::tenant::generic_database_is_busy(msg) {
                    tracing::warn!(
                        detail = %msg,
                        "tenant store busy — a statement waited out the busy_timeout (503 retryable; the write-time face)"
                    );
                    return tenant_store_busy_response(&request_id, None);
                }
                tracing::error!("Database error: {}", msg);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "DATABASE_ERROR",
                    "A database error occurred".to_string(),
                )
            }
            ApiError::Sqlx(e) => {
                // RULING ADD619 arm (A), pdt v0.3.105 — the typed tier of the
                // write-time busy face (the GenericDatabase arm's twin): the
                // predicate is ONE definition with the lazy-open face's; the
                // constraint class (19 · 1555 · 2067) is NOT widened — it
                // stays the 500 below, `retryable:false` by construction.
                if crate::tenant::is_sqlx_busy(e) {
                    tracing::warn!(
                        detail = %e,
                        "tenant store busy — a statement waited out the busy_timeout (503 retryable; the write-time face)"
                    );
                    return tenant_store_busy_response(&request_id, None);
                }
                tracing::error!("SQLx error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "DATABASE_ERROR",
                    "A database error occurred".to_string(),
                )
            }
            ApiError::JsonSer(e) => {
                tracing::error!("JSON serialization error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "SERIALIZATION_ERROR",
                    "A serialization error occurred".to_string(),
                )
            }
            ApiError::ScopeGuardRefusal(msg) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "SCOPE_GUARD_REFUSAL",
                msg.clone(),
            ),
            ApiError::BandRefusal(msg) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "BAND_REFUSAL",
                msg.clone(),
            ),
            ApiError::StatementBudget {
                statement,
                budget_ms,
                elapsed_ms,
            } => {
                // THE CONTRACT BODY, not the generic ErrorResponse envelope
                // (the auth_degraded form): payam's probe and every other
                // consumer key on the named fields — budget_ms is the
                // configured route budget, elapsed_ms the statement's own
                // wall-clock at the abort, `statement` the class the
                // journal's slow-statement WARN already names. The 504
                // (Gateway Timeout) is the TIMEOUT class — the server
                // waited on its own store and cut the wait at the budget;
                // never a 503 (that is auth_degraded's code) and never a
                // bare 500 (the silent class the ruling forbids).
                tracing::warn!(
                    statement,
                    budget_ms,
                    elapsed_ms,
                    "route statement budget exhausted — the statement was interrupted at the budget"
                );
                return (
                    StatusCode::GATEWAY_TIMEOUT,
                    Json(serde_json::json!({
                        "error": "statement_budget_exhausted",
                        "retryable": true,
                        "statement": statement,
                        "budget_ms": budget_ms,
                        "elapsed_ms": elapsed_ms,
                        "request_id": request_id,
                    })),
                )
                    .into_response();
            }
            ApiError::AuthDegraded => {
                // Contract body, not the generic ErrorResponse envelope:
                // callers (payam directory resolution et al.) key on
                // {"error":"auth_degraded","retryable":true} — issue 365be03f.
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "error": "auth_degraded",
                        "retryable": true,
                        "request_id": request_id,
                    })),
                )
                    .into_response();
            }
            ApiError::TenantStoreBusy { instance, detail } => {
                // THE COLD-START CLASS's OWN-STORE FACE (pdt v0.3.94): the
                // contract-body form (the auth_degraded / budget form) —
                // `retryable:true` by the FIELD and by the STATUS, plus
                // Retry-After so a client's one bounded retry is timed by
                // the server, never guessed. The WARN (not ERROR) is the
                // operator's census line: a designed retryable answer is
                // not a defect.
                tracing::warn!(
                    instance,
                    detail,
                    "tenant store busy — the lazy open waited out the busy_timeout (503 retryable)"
                );
                return tenant_store_busy_response(&request_id, Some(instance));
            }
            ApiError::AncestorStoreUnopenable { ancestor } => {
                // THE ANCESTOR-UNOPENABLE FACE (ADD603): the decision is NOT
                // served without the ancestor's native groups — the same
                // contract-body form; the chain-walk's own WARN line is the
                // operator's census (the rider's instrument stays).
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, "1")],
                    Json(serde_json::json!({
                        "error": "ancestor_store_unopenable",
                        "retryable": true,
                        "ancestor": ancestor,
                        "request_id": request_id,
                    })),
                )
                    .into_response();
            }
            ApiError::DirectoryEntryClaimed { uuid, owner } => {
                // CLAIM-ONCE (R4, ADD610): the contract-body form — the
                // census keys on `error` and reads `owner`; 409 is the
                // conflict class, `retryable:false` the honest answer. The
                // WARN (not ERROR) is the operator's census line: a refused
                // cross-owner write is the gate WORKING, never a defect.
                tracing::warn!(
                    uuid,
                    owner,
                    "directory entry claimed by another owner — the write is refused (409)"
                );
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "error": "directory_entry_claimed",
                        "retryable": false,
                        "uuid": uuid,
                        "owner": owner,
                        "request_id": request_id,
                    })),
                )
                    .into_response();
            }
            ApiError::InstanceExistsElsewhere {
                instance_id,
                existing,
            } => {
                // ONE UUID, ONE STORE (ccbced13): the contract-body form —
                // 409 names the EXISTING position so the caller (and the
                // operator) learns where the id lives; the INFO line is
                // the boundary's own census (tenant.rs). The gate WORKING:
                // a second store was refused, not born.
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "error": "instance_exists_elsewhere",
                        "retryable": false,
                        "instance_id": instance_id,
                        "existing": existing,
                        "request_id": request_id,
                    })),
                )
                    .into_response();
            }
            ApiError::InstanceProvisionerNotDeclared { caller } => {
                // RULING BN (ADD615): the contract-body form — the refusal
                // NAMES THE CALLER (the R4 403's spirit: a declared-principal
                // refusal the operator can act on), the declared list stays
                // config. 403 FORBIDDEN, `retryable:false`. The WARN (not
                // ERROR) is the operator's census line: the gate WORKING —
                // a refused undeclared provision is the ruling, never a
                // defect (the twin's birth was the defect this closes).
                tracing::warn!(
                    caller,
                    "instance provision refused — the caller is not a declared provisioner (403, RULING BN)"
                );
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "instance_provisioner_not_declared",
                        "retryable": false,
                        "caller": caller,
                        "request_id": request_id,
                    })),
                )
                    .into_response();
            }
            ApiError::InstanceDeleterNotDeclared { caller } => {
                // RULING BN (B) → (α): the provision refusal's twin — the
                // contract-body form, the refusal NAMES THE CALLER, the
                // declared list stays config. 403 FORBIDDEN, `retryable:false`.
                // The WARN (not ERROR) is the operator's census line: the
                // gate WORKING — a refused undeclared delete is the ruling,
                // never a defect (the ungated route was the defect this
                // closes).
                tracing::warn!(
                    caller,
                    "instance delete refused — the caller is not a declared instance deleter (403, RULING BN (B))"
                );
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "instance_deleter_not_declared",
                        "retryable": false,
                        "caller": caller,
                        "request_id": request_id,
                    })),
                )
                    .into_response();
            }
            ApiError::InstanceStoreAmbiguous { instance_id, paths } => {
                // A TWINS (ccbced13): the contract-body form naming EVERY
                // position; 500 — the tree is inconsistent and no plane may
                // pick. The tenant layer already wrote the ERROR census
                // line; nothing further is logged here.
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "instance_store_ambiguous",
                        "retryable": false,
                        "instance_id": instance_id,
                        "paths": paths,
                        "request_id": request_id,
                    })),
                )
                    .into_response();
            }
        };

        let body = ErrorResponse {
            code: code.to_string(),
            message,
            details: None,
            request_id,
        };

        (status, Json(body)).into_response()
    }
}

/// Result type alias for API operations
pub type Result<T> = std::result::Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;

    /// pdt v0.3.106 — THE STRING TIER's WIRING (the CPO's ADD622 blind spot
    /// (1), at his seat: the busy branch in the `ApiError::GenericDatabase`
    /// arm removed → the full suite stayed 503/0/1). The unit pin on the
    /// PREDICATE covers the MATCH (`tenant::tests::the_busy_predicate_…`);
    /// nothing covered the ARM that serves reconcile_search_index (×7 sites)
    /// · get_by_id · get_by_id_prefix. THE PIN drives the arm itself — no
    /// held lock, no router: a busy sqlx Display through the arm answers
    /// the SAME contract body the lazy-open face does (503 + the one code +
    /// retryable + Retry-After: 1); a constraint message (code 19) through
    /// the SAME arm stays the 500 envelope (the class NOT widened).
    #[tokio::test]
    async fn the_generic_database_arm_wires_the_busy_class_to_the_one_code() {
        let busy = ApiError::GenericDatabase(
            "error returned from database: (code: 5) database is locked".to_string(),
        );
        let response = busy.into_response();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "the string tier's busy answers 503, never 500"
        );
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1"),
            "Retry-After times the client's bounded retry"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(body["error"], "tenant_store_busy", "{body}");
        assert_eq!(body["retryable"], serde_json::Value::Bool(true), "{body}");
        assert!(
            body["request_id"].as_str().is_some_and(|s| !s.is_empty()),
            "{body}"
        );
        assert!(
            body.get("instance").is_none(),
            "the statement-level face omits the field it does not know: {body}"
        );

        let constraint = ApiError::GenericDatabase(
            "error returned from database: (code: 19) FOREIGN KEY constraint failed".to_string(),
        );
        let response = constraint.into_response();
        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "the constraint class is NOT widened — it stays the 500"
        );
        assert!(
            response.headers().get(header::RETRY_AFTER).is_none(),
            "no Retry-After on a non-retryable 500"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(body["code"], "DATABASE_ERROR", "{body}");
    }
}
