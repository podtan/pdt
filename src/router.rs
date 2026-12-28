//! Router assembly — shared by the binary entry point and the gate tests.
//!
//! GATE SHAPE (ruled contract bbc5b79f — authenticated-by-default fleet
//! policy-store contract, CPO ruling 2026-10-25 recorded in issue e0db0993
//! response 3de69cb8):
//! - `/health` stays public — load-bearing for health checks.
//! - EVERYTHING else sits behind the auth layer, including
//!   `/api/cedar/policies` (the authorization model must not be readable by
//!   unauthenticated callers — consumers carry `policy_store_token` via
//!   `CedarConfig`) and `/swagger-ui` + `/api-docs/openapi.json`
//!   (documentation UIs expose the full API surface; they serve
//!   operators/agents, not the public).
//! - The explicit-public design intent these routes carried before the
//!   ruling is corrected here; an undocumented gate is a silent 401, so the
//!   comments state the gate (fail-loud posture).

use std::sync::Arc;

use axum::{
    http::{Method, Request, Response, StatusCode},
    routing::{delete, get, patch, post, put},
    Router,
};
use tower_http::{
    classify::{ClassifiedResponse, MakeClassifier, NeverClassifyEos, ServerErrorsFailureClass},
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::auth::middleware::AuthLayer;
use crate::handlers;
use crate::openapi::ApiDoc;
use crate::tenant::TenantPoolManager;
use pep::cedar::CedarAuthorizer;

/// Request-duration logging (LEG 2, issue 787505b7 — the observability
/// tooth): every request logs method, path, status, and duration_ms.
/// INFO for the normal band; WARN at ≥1s — the slow-request line that
/// makes an O(store) read path VISIBLE per request instead of discoverable
/// by inference (the Cedar-wave datum was reconstructed from load graphs;
/// the next one names itself in the journal).
///
/// The line carries the CALLER (paydar's read-storm ask, block 451): the
/// authenticated principal's `sub` from the claims the auth layer already
/// inserted — the crest's source names itself in one journal read instead
/// of a cross-service inference hunt. `-` = no claims reached the logger
/// (honest absence, never a guess; with auth on, the logger sits INSIDE the
/// auth layer, so `-` here is reachable only when auth is off). Requests the
/// auth layer REJECTS never reach this logger — the auth layer emits its
/// own line in this same grammar, with `reason=` and the caller it could
/// verify, at WARN (issue 25af7c4e): one journal read counts every request.
/// No behaviour change: a read of extensions, not a gate.
async fn request_duration_logger(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let caller = req
        .extensions()
        .get::<pep::oidc::types::JwtClaims>()
        .map(|c| c.sub.clone())
        .unwrap_or_else(|| "-".to_string());
    let start = std::time::Instant::now();
    let resp = next.run(req).await;
    let elapsed = start.elapsed();
    let ms = elapsed.as_millis();
    let status = resp.status().as_u16();
    if elapsed >= std::time::Duration::from_millis(1000) {
        tracing::warn!(
            "{method} {path} → {status} {ms}ms caller={caller} (SLOW — the O(store) read-path tell, 787505b7)"
        );
    } else {
        tracing::info!("{method} {path} → {status} {ms}ms caller={caller}");
    }
    resp
}

// ─────────── THE LOG CLASS of the statement budget's answer (nghr c494f29e) ───────────
//
// `TraceLayer::new_for_http()` is tower-http's DEFAULT classifier
// (`ServerErrorsAsFailures`): EVERY 5xx is a failure, and `DefaultOnFailure` logs it at
// ERROR — one line per DESIGNED answer, so an operator's `-p err` census read non-zero
// BY DESIGN wherever the walker polled a hot store (43 lines at kavosh's census; 24 by
// 03:50Z after the 02:15Z boot). A LOG LEVEL IS A CLAIM ABOUT AN EVENT'S MEANING
// (ADD598's W331 law): the budget's in-contract 504 on the staleness route is the
// route's ANSWER by construction (the route has no upstream — nothing timed out
// except the route's own wait on its store), so it is not a failure. The cure is the
// classification at the SERVICE, keyed on the ROUTE + the STATUS — never on a body a
// classifier cannot read, never on a new header the document would have to carry. The
// WARN + BUDGET lines (paydar's pairing instrument) come from `ApiError::StatementBudget`,
// not from this layer, and are untouched. The default layer on every OTHER route keeps
// the stock behaviour byte for byte (pinned against `ServerErrorsAsFailures` itself).

/// The one route that installs the statement budget (RULING AO, ADD596): its GET's 504
/// is the budget's answer. An exact path — a sub-path is not the route.
pub const STALENESS_PATH: &str = "/api/search/staleness";

/// THE CLASSIFIER AS A PURE FUNCTION: `(status, is_budget_route) → class`. A 504 ON the
/// budget route is `Ok(())` — the in-contract answer; every other 5xx there, and a 504
/// anywhere else, keeps the default class (`Err` = ERROR). Pinned in `classify_tests`;
/// the wire leg in `tests/statement_budget_it.rs` (a cut leaves no `on_failure` event).
pub(crate) fn classify_budget_response(
    status: StatusCode,
    budget_route: bool,
) -> Result<(), ServerErrorsFailureClass> {
    if status.is_server_error() && !(budget_route && status == StatusCode::GATEWAY_TIMEOUT) {
        Err(ServerErrorsFailureClass::StatusCode(status))
    } else {
        Ok(())
    }
}

/// The route key: exactly the GET on the staleness path.
pub(crate) fn is_statement_budget_route(method: &Method, path: &str) -> bool {
    *method == Method::GET && path == STALENESS_PATH
}

/// The response classifier for ONE request (its route key fixed at the request).
#[derive(Clone, Copy, Debug)]
pub(crate) struct BudgetRouteClassifier {
    budget_route: bool,
}

impl tower_http::classify::ClassifyResponse for BudgetRouteClassifier {
    type FailureClass = ServerErrorsFailureClass;
    type ClassifyEos = NeverClassifyEos<ServerErrorsFailureClass>;

    fn classify_response<B>(
        self,
        res: &Response<B>,
    ) -> ClassifiedResponse<Self::FailureClass, Self::ClassifyEos> {
        ClassifiedResponse::Ready(classify_budget_response(res.status(), self.budget_route))
    }

    fn classify_error<E>(self, error: &E) -> Self::FailureClass
    where
        E: std::fmt::Display + 'static,
    {
        ServerErrorsFailureClass::Error(error.to_string())
    }
}

/// The make-classifier: the stock `ServerErrorsAsFailures` on every route, the budget
/// route's in-contract 504 excepted — the ONLY difference from `new_for_http()`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BudgetRouteMakeClassifier;

impl MakeClassifier for BudgetRouteMakeClassifier {
    type Classifier = BudgetRouteClassifier;
    type FailureClass = ServerErrorsFailureClass;
    type ClassifyEos = NeverClassifyEos<ServerErrorsFailureClass>;

    fn make_classifier<B>(&self, req: &Request<B>) -> Self::Classifier {
        BudgetRouteClassifier {
            budget_route: is_statement_budget_route(req.method(), req.uri().path()),
        }
    }
}

/// Build the PDT router: public health route + authenticated-by-default
/// API surface (ruled contract bbc5b79f).
pub fn build_router(
    tenant_manager: TenantPoolManager,
    auth_layer: AuthLayer,
    authorizer: Option<CedarAuthorizer>,
) -> Router {
    // Public routes (no auth) — load-bearing unauthenticated flows ONLY
    // (health checks). Ruled contract bbc5b79f: no other unauthenticated
    // endpoint.
    let public_routes = Router::new().route("/health", get(handlers::health::health_check));

    // Protected routes (auth + Cedar)
    let protected_routes = Router::new()
        // Cedar policy store endpoint — GATED (ruled contract bbc5b79f):
        // the authorization model must not be readable by unauthenticated
        // callers. The previous explicit-public design intent ("public so
        // other services can fetch policies") is corrected by ruling;
        // authenticated policy fetches work today via CedarConfig's
        // policy_store_token.
        .route(
            "/api/cedar/policies",
            get(handlers::cedar::get_cedar_policies),
        )
        // Asset routes
        .route("/api/assets", post(handlers::assets::create_asset))
        .route("/api/assets", get(handlers::assets::list_assets))
        .route("/api/assets/{id}", get(handlers::assets::get_asset))
        .route("/api/assets/{id}", put(handlers::assets::update_asset))
        .route("/api/assets/{id}", delete(handlers::assets::delete_asset))
        // Metadata merge route (issue a5daf31d) — the delta-write surface:
        // upsert per key, never a full-map replace.
        .route(
            "/api/assets/{id}/metadata",
            patch(handlers::assets::merge_asset_metadata),
        )
        .route("/api/assets/{id}/tags", post(handlers::assets::add_tag))
        .route(
            "/api/assets/{id}/tags/{tag_id}",
            delete(handlers::assets::remove_tag),
        )
        // Auth context route (Cedar visibility/ownership management)
        .route(
            "/api/assets/{id}/auth-context",
            put(handlers::assets::update_auth_context),
        )
        // Access explainer (D5 slice 1, task 638274c2) — "who can see
        // this?" computed by the same Cedar evaluator; read-only, the
        // caller's own View gate runs first.
        .route(
            "/api/assets/{id}/access",
            get(handlers::assets::get_asset_access),
        )
        // Adopt route (same-uuid materialization — CPO ruling 6d86ee70,
        // the Path A adopt's first-class path; platform-admin custody,
        // duplicate-barred, audited atomically)
        .route(
            "/api/assets/{id}/adopt",
            post(handlers::assets::adopt_asset),
        )
        // Relation routes
        .route("/api/relations", post(handlers::relations::create_relation))
        .route(
            "/api/relations/{id}",
            get(handlers::relations::get_relation),
        )
        .route(
            "/api/relations/{id}",
            delete(handlers::relations::delete_relation),
        )
        .route(
            "/api/assets/{id}/relations",
            get(handlers::relations::get_asset_relations),
        )
        .route(
            "/api/assets/{id}/graph",
            get(handlers::relations::traverse_graph),
        )
        // Collection routes (no Cedar — use Services directly)
        .route(
            "/api/collections",
            post(handlers::collections::create_collection),
        )
        .route(
            "/api/collections",
            get(handlers::collections::list_collections),
        )
        .route(
            "/api/collections/{id}",
            get(handlers::collections::get_collection),
        )
        .route(
            "/api/collections/{id}",
            put(handlers::collections::update_collection),
        )
        .route(
            "/api/collections/{id}",
            delete(handlers::collections::delete_collection),
        )
        .route(
            "/api/collections/{id}/assets",
            post(handlers::collections::add_asset),
        )
        .route(
            "/api/collections/{id}/assets/{asset_id}",
            delete(handlers::collections::remove_asset),
        )
        // Search routes (with Cedar filtering)
        .route("/api/search", get(handlers::search::search))
        // Staleness probe (LEG 2 rider — payam contract §C.2): ONE
        // indexed aggregate (max updated_at + count) over the
        // caller-visible match set. Authenticated like every read plane.
        .route(STALENESS_PATH, get(handlers::search::staleness))
        // Role model (1552c098) — sub-keyed resolution for the PEP authz path
        .route("/api/roles/{sub}", get(handlers::roles::get_roles))
        // Groups (PDT-native per-instance groups, a9f91cfb — the authz
        // decoupling from Kanidm; management surface for REST + MCP tools)
        .route("/api/groups", post(handlers::group::create_group))
        .route("/api/groups", get(handlers::group::list_groups))
        .route("/api/groups/{id}", get(handlers::group::get_group))
        .route("/api/groups/{id}", delete(handlers::group::delete_group))
        .route(
            "/api/groups/{id}/members",
            post(handlers::group::add_group_member),
        )
        .route(
            "/api/groups/{id}/members",
            get(handlers::group::list_group_members),
        )
        .route(
            "/api/groups/{id}/members/{member_id}",
            delete(handlers::group::remove_group_member),
        )
        .route(
            "/api/groups/member/{member_id}",
            get(handlers::group::resolve_member_groups),
        )
        // Directory name-map (4474a038) — uuid → {name, kind, email/role}
        .route("/api/directory", get(handlers::directory::list_directory))
        // The administer-gated resolve (e6aaacf0 cure, ADD549) — the STATIC
        // segment outranks the {uuid} param in matchit, so `resolve` never
        // shadows a uuid lookup and vice versa.
        .route(
            "/api/directory/resolve",
            get(handlers::directory::resolve_directory),
        )
        // The Directory health + sync surface (One Id Everywhere, 4b4d87db)
        // — static segments, same matchit law as `resolve`.
        .route(
            "/api/directory/health",
            get(handlers::directory::directory_health),
        )
        .route(
            "/api/directory/sync",
            post(handlers::directory::directory_sync),
        )
        .route(
            "/api/directory/{uuid}",
            get(handlers::directory::get_directory_entry),
        )
        .route(
            "/api/directory/{uuid}",
            put(handlers::directory::upsert_directory_entry),
        )
        // Maintenance (admin-gated, idempotent backfills)
        .route(
            "/api/maintenance/backfill",
            post(handlers::maintenance::backfill),
        )
        // Retention prune (admin-gated; dry-run default, execution wire-gated
        // on PDT_PRUNE_ENABLED — CPO ruling 8d591e85)
        .route("/api/maintenance/prune", post(handlers::maintenance::prune))
        // Audit-entries retention prune (archive-then-delete — issue 2c71e4e6)
        .route(
            "/api/maintenance/audit-prune",
            post(handlers::maintenance::audit_prune),
        )
        // Search-index reconcile — the refresh contract for the derived FTS
        // index (the list-shows/GET-404 family: e410455a, 92b7a94e, 49fe8037)
        .route(
            "/api/maintenance/reconcile",
            post(handlers::maintenance::reconcile),
        )
        // Audit routes
        .route("/api/audit", get(handlers::audit::list_audit_entries))
        .route(
            "/api/assets/{id}/history",
            get(handlers::audit::get_asset_history),
        )
        // Tenant management endpoints
        .route(
            "/api/instances/{instance_id}/provision",
            post(handlers::instances::provision_instance),
        )
        .route(
            "/api/instances/{instance_id}",
            axum::routing::delete(handlers::instances::delete_instance),
        )
        .route("/api/instances", get(handlers::instances::list_instances))
        .route(
            "/api/instances/tree",
            get(handlers::instances::list_instance_tree),
        )
        // Store sizes — the filesystem inventory (read-only stat walk; the
        // inventory-guard's growth watch, paydar's dc33b060 ask)
        .route(
            "/api/instances/sizes",
            get(handlers::instances::list_instance_sizes),
        )
        // Workspace default band (ca989667 — the pdt-side create cohort
        // grant): the EXPLICIT per-workspace admin surface. Platform-admin
        // gated; config lives next to the instance's own pdt.db.
        .route(
            "/api/instances/{instance_id}/default-band",
            axum::routing::put(handlers::instances::put_instance_default_band),
        )
        .route(
            "/api/instances/{instance_id}/default-band",
            get(handlers::instances::get_instance_default_band),
        )
        .route(
            "/api/instances/{instance_id}/default-band",
            axum::routing::delete(handlers::instances::delete_instance_default_band),
        )
        // Middleware (auth + tracing + CORS + the duration logger)
        .layer(axum::middleware::from_fn(request_duration_logger))
        .layer(TraceLayer::new(BudgetRouteMakeClassifier))
        .layer(auth_layer.clone())
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        );

    // OpenAPI spec + Swagger UI — GATED (ruled contract bbc5b79f):
    // documentation UIs expose the full API surface; they serve
    // operators/agents, not the public. The previous "public, no auth"
    // design intent is corrected by ruling.
    let swagger_routes = Router::new()
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .layer(axum::middleware::from_fn(request_duration_logger))
        .layer(TraceLayer::new_for_http())
        .layer(auth_layer)
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        );

    Router::new()
        .merge(public_routes)
        .merge(protected_routes)
        .merge(swagger_routes)
        .with_state((tenant_manager, authorizer.map(Arc::new)))
}

#[cfg(test)]
mod classify_tests {
    use super::*;
    use tower_http::classify::{ClassifyResponse, ServerErrorsAsFailures};

    fn is_failure(status: StatusCode, budget_route: bool) -> bool {
        classify_budget_response(status, budget_route).is_err()
    }

    fn stock_is_failure(status: StatusCode) -> bool {
        let res: Response<()> = Response::builder()
            .status(status)
            .body(())
            .expect("response");
        matches!(
            ServerErrorsAsFailures::default().classify_response(&res),
            ClassifiedResponse::Ready(Err(_))
        )
    }

    /// THE PIN (1): the budget route's own 504 is NOT a failure — the in-contract answer.
    #[test]
    fn the_budget_route_s_own_504_is_not_a_failure() {
        assert!(!is_failure(StatusCode::GATEWAY_TIMEOUT, true));
        assert!(matches!(
            classify_budget_response(StatusCode::GATEWAY_TIMEOUT, true),
            Ok(())
        ));
    }

    /// THE PIN (2): a 500 on the same route is STILL a failure — the exception is one status.
    #[test]
    fn a_500_on_the_budget_route_is_still_a_failure() {
        assert!(is_failure(StatusCode::INTERNAL_SERVER_ERROR, true));
        assert!(matches!(
            classify_budget_response(StatusCode::INTERNAL_SERVER_ERROR, true),
            Err(ServerErrorsFailureClass::StatusCode(
                StatusCode::INTERNAL_SERVER_ERROR
            ))
        ));
    }

    /// THE PIN (3): a 504 on ANY other route is still a failure (rahnama's re-open line keeps its teeth).
    #[test]
    fn a_504_on_any_other_route_is_still_a_failure() {
        assert!(is_failure(StatusCode::GATEWAY_TIMEOUT, false));
        assert!(matches!(
            classify_budget_response(StatusCode::GATEWAY_TIMEOUT, false),
            Err(ServerErrorsFailureClass::StatusCode(
                StatusCode::GATEWAY_TIMEOUT
            ))
        ));
    }

    /// Every OTHER 5xx on the budget route stays a failure — 503 included (the cold-set lane's
    /// future retryable answer is its own class, never this exception's).
    #[test]
    fn every_other_5xx_on_the_budget_route_stays_a_failure() {
        for s in [
            StatusCode::NOT_IMPLEMENTED,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            StatusCode::INSUFFICIENT_STORAGE,
        ] {
            assert!(is_failure(s, true), "{s} on the budget route");
        }
    }

    /// Non-5xx is never a failure on either route (the stock class's other half).
    #[test]
    fn non_5xx_is_never_a_failure_on_either_route() {
        for s in [
            StatusCode::OK,
            StatusCode::CREATED,
            StatusCode::NOT_FOUND,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::CONFLICT,
            StatusCode::UNPROCESSABLE_ENTITY,
        ] {
            assert!(!is_failure(s, true), "{s} on the budget route");
            assert!(!is_failure(s, false), "{s} elsewhere");
        }
    }

    /// THE DEFAULT LAYER ON EVERY OTHER ROUTE IS THE STOCK CLASSIFIER, status for status.
    #[test]
    fn off_the_budget_route_the_class_is_the_stock_class_status_for_status() {
        for code in 100..=599 {
            let s = StatusCode::from_u16(code).expect("status");
            assert_eq!(is_failure(s, false), stock_is_failure(s), "{s}");
        }
    }

    /// THE ROUTE KEY is exactly the GET on the staleness path — never a sub-path, a sibling,
    /// the query-string form, or another method.
    #[test]
    fn the_route_key_is_exactly_the_get_on_the_staleness_path() {
        assert!(is_statement_budget_route(
            &Method::GET,
            "/api/search/staleness"
        ));
        assert!(!is_statement_budget_route(
            &Method::POST,
            "/api/search/staleness"
        ));
        assert!(!is_statement_budget_route(&Method::GET, "/api/search"));
        assert!(!is_statement_budget_route(
            &Method::GET,
            "/api/search/staleness/extra"
        ));
        assert!(!is_statement_budget_route(
            &Method::GET,
            "/api/search/stalenessx"
        ));
        assert!(!is_statement_budget_route(&Method::GET, "/api/assets"));
    }

    /// The make-classifier fixes the key from the REQUEST: the budget route's request gets the
    /// keyed classifier; the registry's own route table names the path by the const (one definition).
    #[test]
    fn the_make_classifier_reads_the_key_from_the_request() {
        let budget_req = Request::builder()
            .method(Method::GET)
            .uri("/api/search/staleness?tag=type%3Amessage")
            .body(())
            .expect("request");
        assert!(
            BudgetRouteMakeClassifier
                .make_classifier(&budget_req)
                .budget_route
        );
        let other_req = Request::builder()
            .method(Method::GET)
            .uri("/api/search?q=x")
            .body(())
            .expect("request");
        assert!(
            !BudgetRouteMakeClassifier
                .make_classifier(&other_req)
                .budget_route
        );
    }
}
