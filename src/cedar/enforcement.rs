//! Cedar enforcement logic for PDT
//!
//! This module provides the core enforcement functions that decide whether
//! Cedar authorization should be applied to a given asset, and evaluates
//! authorization requests against Cedar policies.
//!
//! ## Grandfathering Strategy
//!
//! Assets without `auth_context` (400+ existing docs) bypass Cedar enforcement
//! and default to open access. Only assets with `auth_context` go through Cedar.

use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use cedar_policy::{Context, Entities, Request, RestrictedExpression};
use pep::cedar::CedarAuthorizer;
use pep::oidc::types::JwtClaims;

use crate::auth::AuthenticatedUser;
use crate::error::ApiError;
use crate::models::roles::{normalize_membership_role, MembershipRoleRow, RoleAnswer};
use crate::models::{Asset, RelationType, INSTANCE_ADMINS_GROUP};
use crate::service::roles_service::RolesService;
use crate::service::Services;
use crate::tenant::TenantPoolManager;

use super::authz_mode::{AuthzMode, ScopeGuardMode};

/// The raw application state type passed to `Router::with_state()`.
/// This is a tuple so axum can extract different parts via `FromRef`.
pub type AppRawState = (TenantPoolManager, Option<Arc<CedarAuthorizer>>);

/// Application state shared across all handlers.
/// Implements `FromRef` so axum can extract it from the tuple state.
///
/// NOTE: This resolves to the GLOBAL services. For tenant-aware services,
/// use the `TenantState` extractor instead.
#[derive(Clone)]
pub struct AppState {
    pub services: Services,
    pub authorizer: Option<Arc<CedarAuthorizer>>,
}

impl AppState {
    /// Get a reference to the services
    pub fn services(&self) -> &Services {
        &self.services
    }

    /// Get a reference to the Cedar authorizer (if enabled)
    pub fn authorizer(&self) -> Option<&CedarAuthorizer> {
        self.authorizer.as_ref().map(|v| v.as_ref())
    }
}

/// Tenant-aware state extractor.
///
/// Reads the `X-Instance-Id` header from the request and resolves the correct
/// `Services` (per-instance SQLite or global). Use this in handlers that need
/// tenant routing:
///
/// ```rust,ignore
/// pub async fn create_asset(
///     tx: TenantState,
///     user: AuthenticatedUser,
///     Json(request): Json<CreateAssetRequest>,
/// ) -> Result<Json<Asset>> {
///     let services = &tx.services;
///     // ...
/// }
/// ```
#[derive(Clone)]
pub struct TenantState {
    pub services: Services,
    pub authorizer: Option<Arc<CedarAuthorizer>>,
    pub instance_id: Option<String>,
    /// The pool manager — the chain-walk's transport (LEG 2): the ROOT
    /// store (parent-edge relations) + ancestor instance stores live
    /// behind it. Cheap clone (Arc-backed internals).
    pub pool: crate::tenant::TenantPoolManager,
}

impl TenantState {
    pub fn services(&self) -> &Services {
        &self.services
    }

    pub fn authorizer(&self) -> Option<&CedarAuthorizer> {
        self.authorizer.as_ref().map(|v| v.as_ref())
    }

    pub fn instance_id(&self) -> Option<&str> {
        self.instance_id.as_deref()
    }
}

/// Implement FromRequestParts on the concrete AppRawState type.
impl<S> FromRequestParts<S> for TenantState
where
    S: Send + Sync,
    TenantPoolManager: FromRef<S>,
    AuthorizerRef: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        use axum::http::StatusCode;

        // Extract X-Instance-Id header
        let instance_id = parts
            .headers
            .get("X-Instance-Id")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());

        let manager = TenantPoolManager::from_ref(state);
        let auth_ref = AuthorizerRef::from_ref(state);

        let services = manager
            .get_services(instance_id.as_deref())
            .await
            .map_err(|e| {
                // Issue 44b13a5f: tenant resolution failures are request-class
                // errors, never a 500 and never a silent database creation:
                // - NotProvisioned (unknown-but-valid UUID) → 404 naming the id
                // - InvalidId (malformed header) → 400
                    // - anything else (pool/migration/I/O) → 500
                    //   EXCEPT the BUSY class (pdt v0.3.94, design 07d0724d
                    //   piece (3)): a lazy open that waited out the
                    //   busy_timeout is a transient contention state → 503
                    //   retryable + Retry-After, never the 500 that read
                    //   "I broke" for "busy, try again".
                    match e.downcast_ref::<crate::tenant::TenantError>() {
                        Some(crate::tenant::TenantError::NotProvisioned(id)) => {
                            tracing::warn!(
                                "Tenant resolution: instance {} not provisioned (request path never creates — 44b13a5f)",
                                id
                            );
                            crate::error::ApiError::NotFound(format!(
                                "Instance {} is not provisioned (no database found on disk)",
                                id
                            ))
                            .into_response()
                        }
                        Some(crate::tenant::TenantError::InvalidId(id)) => {
                            tracing::warn!("Tenant resolution: invalid instance id {}", id);
                            crate::error::ApiError::BadRequest(format!(
                                "invalid instance id (not a UUID): {}",
                                id
                            ))
                            .into_response()
                        }
                        // A TWINS (ccbced13, pdt v0.3.99): the read plane
                        // REFUSES — never a 200 from the wrong store. The
                        // pre-v0.3.99 resolution returned the top-level
                        // store first; after a process start a stray twin
                        // hijacked the id (kavosh 2dadecf5). The tenant
                        // layer wrote the ERROR census line.
                        Some(crate::tenant::TenantError::AmbiguousStore { instance_id, paths }) => {
                            crate::error::ApiError::InstanceStoreAmbiguous {
                                instance_id: instance_id.clone(),
                                paths: paths.clone(),
                            }
                            .into_response()
                        }
                        _ => {
                            if crate::tenant::is_sqlite_busy(&e) {
                                tracing::warn!(
                                    "Failed to resolve tenant services (busy — 503 retryable): {}",
                                    e
                                );
                                crate::error::ApiError::TenantStoreBusy {
                                    instance: instance_id
                                        .clone()
                                        .unwrap_or_else(|| "global".to_string()),
                                    detail: format!("{:#}", e),
                                }
                                .into_response()
                            } else {
                                tracing::error!("Failed to resolve tenant services: {}", e);
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    format!("Failed to resolve tenant: {}", e),
                                )
                                    .into_response()
                            }
                        }
                    }
            })?;

        Ok(TenantState {
            services,
            authorizer: auth_ref.0,
            instance_id,
            pool: manager,
        })
    }
}

/// Wrapper for the optional Cedar authorizer so we can implement `FromRef`.
#[derive(Clone)]
pub struct AuthorizerRef(pub Option<Arc<CedarAuthorizer>>);

impl AuthorizerRef {
    pub fn as_ref(&self) -> Option<&CedarAuthorizer> {
        self.0.as_ref().map(|v| v.as_ref())
    }
}

/// Implement FromRef for backward-compatible AppState (global services).
impl FromRef<AppRawState> for AppState {
    fn from_ref(state: &AppRawState) -> Self {
        AppState {
            services: state.0.global().clone(),
            authorizer: state.1.clone(),
        }
    }
}

impl FromRef<AppRawState> for TenantPoolManager {
    fn from_ref(state: &AppRawState) -> Self {
        state.0.clone()
    }
}

impl FromRef<AppRawState> for AuthorizerRef {
    fn from_ref(state: &AppRawState) -> Self {
        AuthorizerRef(state.1.clone())
    }
}

/// Build JwtClaims from AuthenticatedUser for Cedar evaluation.
/// This is used by handlers that need claims for Cedar enforcement
/// (e.g., search, list filtering) but use AuthenticatedUser for extraction.
///
/// Propagates the original `extra` map (role, groups, etc.) from the real JWT.
pub fn extract_claims_for_cedar(user: &AuthenticatedUser) -> JwtClaims {
    user.to_cedar_claims()
}

/// Per-request authorization inputs resolved ONCE per request
/// (workstream 69b4bb4c, task 147a17fc — Phase 1b).
///
/// - `effective_groups`: the UNION of the pep-fetched Kanidm groups (the
///   token's groups claim) and the PDT-native group names resolved at
///   read time from the instance's group_members tables (by principal
///   id). UNION SEMANTICS: a failure in either source degrades to the
///   other, never to zero — the token-claim transport (mint staleness /
///   mint gaps / enrichment failures / SPN-vs-UUID form mismatch) becomes
///   harmless the moment the PDT-native tables carry real memberships.
/// - `admin_bypass`: the principal is a member of the distinguished
///   instance-admins group — sees ALL assets within this instance.
///   AUDITED WHEN IT WIDENS (Ruling ADD598, pdt v0.3.88): the ordinary
///   arms are evaluated first; an ordinary read serves unaudited, only an
///   ordinary DENY writes the audit row. Fail-closed: the bypass is a
///   widening, so its source failing means NO bypass (never degrade-open).
/// - `workspace_member` (LEG 3, workstream da08eead): the principal holds
///   a membership row in THIS instance's membership surfaces — a team
///   (group_members) row in this store, or (chained resolver only) any
///   membership up the instance chain: team rows in ancestor stores, or a
///   has_access/has_instance SEAT in the ROOT store scoped to the chain.
///   Feeds the team-visibility BASE arm (visibility=team = the workspace
///   member set resolved AT READ TIME). Fail-closed: resolution failure
///   resolves FALSE — the base arm goes inert, the band arms still apply.
#[derive(Debug, Clone, Default)]
pub struct ResolvedAuthz {
    pub effective_groups: Vec<String>,
    pub admin_bypass: bool,
    pub workspace_member: bool,
    /// 80bf2bf1 scope extension (CPO, 2026-12-15): the caller's seat
    /// workspace ids (RolesService::resolve membership rows). The per-asset
    /// evaluation ORs `asset.id ∈ seat_workspaces` into the member flag —
    /// a seat ON workspace W admits the member when evaluating asset W
    /// itself (the ROOT-store case where the walk starts at ROOT and can
    /// never reach W by traversal).
    pub seat_workspaces: Vec<String>,
    /// c8ad40e3 spec §2: the TOKEN half of the group union (the IdP
    /// groups claim) — the mode surgery's IdpOnly source. Sorted + deduped.
    pub token_groups: Vec<String>,
    /// c8ad40e3 spec §2: the NATIVE half (the PDT group tables, leaf
    /// store) — the mode surgery's PdtOnly source. Sorted + deduped. The
    /// CHAIN-aggregated ancestor groups extend this half in the chained
    /// resolver (they are PDT-native rows by construction).
    pub native_groups: Vec<String>,
}

/// Resolve the per-request authorization inputs (Phase 1b).
///
/// Reads the PDT-native group memberships for the principal (by id — the
/// token sub) from THIS request's instance store and merges them with the
/// token's groups claim. The DB read failing degrades to the JWT groups
/// (never to zero — union semantics); the admin-bypass check failing
/// degrades to NO bypass (fail-closed — it is a widening).
pub async fn resolve_instance_authz(services: &Services, claims: &JwtClaims) -> ResolvedAuthz {
    // PDT-native groups (read-time, by principal id). Failure → empty —
    // the JWT groups (if any) still apply; never zero while either
    // source has material.
    let pdt_groups = match services.groups().memberships_for(&claims.sub).await {
        Ok(groups) => groups,
        Err(e) => {
            tracing::warn!(
                "PDT-native group resolution failed for sub {} (degrading to token groups — union semantics, 147a17fc): {}",
                claims.sub,
                e
            );
            Vec::new()
        }
    };

    // Admin bypass: member of the distinguished instance-admins group.
    // Fail-closed (a widening must never degrade-open). AUDITED ONLY WHEN
    // IT WIDENS — the ordinary arms decide (ADD598, check_permission_resolved).
    let admin_bypass = match services.groups().is_instance_admin(&claims.sub).await {
        Ok(is_admin) => is_admin,
        Err(e) => {
            tracing::warn!(
                "instance-admins membership check failed for sub {} (failing closed — no bypass): {}",
                claims.sub,
                e
            );
            false
        }
    };

    // The two halves, captured SEPARATELY for the mode surgery (c8ad40e3
    // spec §2) — the UNION below is byte-identical to the pre-mode bytes.
    let mut token_groups: Vec<String> = Vec::new();
    if let Some(serde_json::Value::Array(groups)) = claims.extra.get("groups") {
        for g in groups {
            if let serde_json::Value::String(s) = g {
                token_groups.push(s.clone());
            }
        }
    }
    token_groups.sort();
    token_groups.dedup();
    // Leaf-local half of the LEG 3 base arm, captured BEFORE the move: a
    // team row in THIS store is workspace membership by definition (the
    // store IS the instance). The chained resolver ORs in the chain half.
    let leaf_team_member = !pdt_groups.is_empty();
    let mut native_groups = pdt_groups;
    native_groups.sort();
    native_groups.dedup();
    let mut effective_groups = token_groups.clone();
    effective_groups.extend(native_groups.iter().cloned());
    effective_groups.sort();
    effective_groups.dedup();

    ResolvedAuthz {
        effective_groups,
        admin_bypass,
        workspace_member: leaf_team_member,
        seat_workspaces: Vec::new(),
        token_groups,
        native_groups,
    }
}

/// ─── LEG 2: chain-resolved memberships (workstream da08eead) ───
///
/// THE GAP (store-level proof, semantic 4c63ee70): the visibility
/// evaluator reads only the caller's token + THIS instance's group
/// tables — a workspace-seat holder (a Team member in the workspace
/// store) sees nothing in the leaf stores under that workspace. THE
/// DESIGN (owner-ratified 2026-12-07): at evaluation, caller identity =
/// sub ∪ token groups (AGGREGATED — plt-agents untouched, nothing
/// retires) ∪ CHAIN-resolved memberships, walking leaf → workspace →
/// root. Parent link = the STRUCTURAL provisioning tree (Ruling AK —
/// `tree_ancestor_chain`; the has_instance edges were the pre-v0.3.83
/// oracle and their both-way read DESCENDED INTO SIBLINGS — pdt v0.3.83
/// cures the descent; the edges now ride only the tree-unknown fallback,
/// direction-safe). Scope: membership tables
/// only (groups/group_members) — never content. Cache per
/// (sub, workspace), short TTL. FAIL-LOUD rider: a leaf without a
/// resolvable parent edge degrades to leaf-local visibility + a LOUD
/// warning — never silently parentless.

/// The walk's depth cap. The tenancy structure is two levels
/// (workspace/child); the cap admits deeper trees without admitting an
/// unbounded crawl (a cycle is separately guarded by the visited set).
const CHAIN_WALK_MAX_DEPTH: usize = 4;

/// The chain cache TTL (the design's "short TTL"). Bounds the staleness
/// window of an ancestor-membership change: a membership edit lands in
/// the walk within this window, never later.
const CHAIN_CACHE_TTL_SECS: u64 = 30;

/// The chain cache's entry cap. Entries expire in 30s; the cap is the
/// abuse bound (a store hammered by distinct subs cannot grow the map
/// unboundedly between expiries).
const CHAIN_CACHE_MAX_ENTRIES: usize = 4096;

/// The WARN-ONCE TTL — deliberately NOT the chain-cache TTL. The 30s
/// chain-cache constant exists for CACHE FRESHNESS (a tag/membership
/// edit lands within 30s); a warn dedupe on that scale is per-request
/// noise: the 2026-12-16 soak datum measured the 'pdt governs' line at
/// 22,105 firings / 7h23m (68% of the journal) with the 30s TTL — every
/// untagged workspace re-warned twice a minute. One HOUR keeps the
/// operator signal (an untagged workspace reminds hourly; a NEW untagged
/// workspace warns immediately) without burying the journal.
const WARN_ONCE_TTL_SECS: u64 = 3600;

/// THE CACHE EPOCH (c8ad40e3 spec §1): the ChainWalk value shape now
/// carries the per-workspace authz tags — a pre-deploy cache entry is
/// STRUCTURALLY untrustable post-deploy (it would answer the mode
/// question from a shape that never resolved one). The epoch rides the
/// cache KEY tuple: a new binary's epoch never matches an old entry's.
/// (Within one process the map is born empty — the epoch is the
/// structural belt for the shape change, cheap and permanent.)
pub(crate) const MODE_CACHE_EPOCH: u32 = 1;

type ChainCacheKey = (u32, String, String);

static CHAIN_CACHE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<ChainCacheKey, (std::time::Instant, ChainWalk)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// The authz-relevant tags read off ONE chain-node asset at fetch time
/// (c8ad40e3 spec §1 — zero extra store reads: the walk already fetches
/// every traversed node for the type cross-check).
#[derive(Debug, Clone, Default)]
pub(crate) struct NodeAuthzTags {
    /// `authz_mode` tag value (`idp|pdt|merge`), verbatim; None = absent.
    pub authz_mode: Option<String>,
    /// `authz_scope_guard` tag value (`enforce|log|off`), verbatim.
    pub scope_guard: Option<String>,
    /// `idp_group_scope` tag value (the workspace's owned IdP-group
    /// name-forms, comma-separated) — the LEAF's own tag only.
    pub idp_group_scope: Option<String>,
}

/// The chain walk's result (LEG 3): the aggregated group NAMES plus the
/// VISITED node set (the instance chain) — the nodes scope the seat leg of
/// the workspace-member resolution (a seat on an UNRELATED workspace must
/// never widen this chain's team visibility).
///
/// c8ad40e3 spec §1 WALK CARRY: `authz_chain` is the BFS VISIT ORDER
/// (leaf first, then ancestors outward) paired with each node's
/// authz-relevant tags — the nearest-tag-wins scan order for the
/// per-workspace mode/guard resolution.
#[derive(Debug, Clone, Default)]
pub(crate) struct ChainWalk {
    /// The aggregated ancestor group NAMES — `pub(crate)`: the resolve
    /// surface (`resolve_member_groups`, Ruling AK (a)) serves the SAME
    /// walk's groups, never a second derivation.
    pub(crate) groups: Vec<String>,
    nodes: Vec<String>,
    authz_chain: Vec<(String, NodeAuthzTags)>,
    /// THE ANCESTOR-UNOPENABLE FACE (ADD603 — pdt v0.3.94): the ancestor
    /// whose STORE could not be opened within the wait. `Some` = this
    /// walk is a REFUSAL, not a result: the decision consumers (the
    /// enforcement resolver, the roles wire, the resolve surface) answer
    /// 503 retryable:true instead of serving a narrower answer as if
    /// complete; the walk is never cached in this state (a retry must
    /// re-attempt the open). The WARN stays as the operator's census.
    pub(crate) unopenable_ancestor: Option<String>,
}

/// THE DIRECTION ORACLE's tree read (Ruling AK, ADD592 — pdt v0.3.83):
/// the ancestor chain of `start` per the STRUCTURAL provisioning tree —
/// `[parent, grandparent, …]` NEAREST FIRST (the walk order the mode scan
/// and the seat leg consume) — plus whether the tree KNOWS `start` at all.
/// The two empty cases must never be conflated: a tree-known ROOT (parent
/// `None`) has an empty chain and is legitimate; an UNKNOWN store has an
/// empty chain and is the fallback's to NAME (`chain_memberships`).
///
/// THE TREE IS THE ONLY DIRECTION AUTHORITY (both edge conventions exist
/// in the data — see `chain_memberships`); `TenantPoolManager::
/// list_instance_tree` derives it from the provisioning record itself
/// (`{instances_dir}/{parent}/{id}/pdt.db`). Cycle-guarded and
/// depth-capped defensively (the structure is two levels; the cap admits
/// deeper trees without an unbounded crawl). Every caller rides this ONE
/// derivation — the walk, the resolve surface, the explainer's universe;
/// `pub` because the cure's pins pin the oracle itself (`chain_band_it`).
pub fn tree_ancestor_chain(pool: &TenantPoolManager, start: &str) -> (Vec<String>, bool) {
    let tree = pool.list_instance_tree();
    let mut parent_of: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::with_capacity(tree.len());
    // Children first (the deeper truth wins a nested workspace's root
    // entry), then the workspace roots — `or_insert` keeps a child entry.
    for (ws, child) in &tree {
        if let Some(c) = child {
            parent_of.insert(c.clone(), Some(ws.clone()));
        }
    }
    for (ws, child) in &tree {
        if child.is_none() {
            parent_of.entry(ws.clone()).or_insert(None);
        }
    }
    let known = parent_of.contains_key(start);
    let mut chain: Vec<String> = Vec::new();
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(start.to_string());
    let mut current = start.to_string();
    while chain.len() < CHAIN_WALK_MAX_DEPTH {
        match parent_of.get(&current) {
            Some(Some(p)) if !visited.contains(p) => {
                visited.insert(p.clone());
                chain.push(p.clone());
                current = p.clone();
            }
            _ => break,
        }
    }
    (chain, known)
}

/// Walk the instance tree UP from `start_instance` (leaf → workspace →
/// root) along the STRUCTURAL provisioning tree (`tree_ancestor_chain` —
/// Ruling AK's direction oracle; never the edges: a both-way edge read at
/// a shared parent DESCENDS INTO SIBLINGS), aggregating the caller's group
/// NAMES from each ANCESTOR's store. A store the tree does not know is the
/// direction-safe fallback: no traversal, NAMED for the census. Fail-loud:
/// any unresolvable ancestor/store WARNs and degrades to what was resolved
/// so far — the walk never silently pretends a parent doesn't exist.
///
/// THE ONE WALK (ADD488): TWO call sites — the enforcement resolver
/// (`resolve_instance_authz_chained`) and the roles wire
/// (`resolve_roles_wire`). Never a second walk implementation.
pub(crate) async fn chain_memberships(
    pool: &TenantPoolManager,
    start_instance: &str,
    sub: &str,
) -> ChainWalk {
    // Cache check — per (epoch, sub, workspace), short TTL.
    let cache_key: ChainCacheKey = (
        MODE_CACHE_EPOCH,
        sub.to_string(),
        start_instance.to_string(),
    );
    if let Ok(cache) = CHAIN_CACHE.lock() {
        if let Some((born, walk)) = cache.get(&cache_key) {
            if born.elapsed() < std::time::Duration::from_secs(CHAIN_CACHE_TTL_SECS) {
                return walk.clone();
            }
        }
    }

    let global = pool.global();
    let mut aggregated: Vec<String> = Vec::new();
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(start_instance.to_string());
    let mut degraded = false;
    let mut unopenable_ancestor: Option<String> = None;
    // The BFS visit order (leaf first) + each visited node's authz tags
    // (c8ad40e3 §1) — the nearest-tag-wins scan input.
    let mut visit_order: Vec<String> = Vec::new();
    let mut authz_tags: std::collections::HashMap<String, NodeAuthzTags> =
        std::collections::HashMap::new();

    // The START node's own tags — fetched explicitly (the walk's neighbor
    // fetches cover every ANCESTOR; the leaf's asset is only touched by
    // the zero-parent warn branch otherwise). One get_by_id per cold walk.
    let mut start_is_real = false;
    match global.assets().get_by_id(start_instance).await {
        Ok(a) => {
            start_is_real = true;
            visit_order.push(start_instance.to_string());
            authz_tags.insert(start_instance.to_string(), extract_authz_tags(&a));
        }
        Err(e) => {
            // The ROOT pseudo-instance has no asset row — legitimate
            // (root-plane walks are edgeless); anything else is the
            // fail-loud degradation class.
            tracing::debug!(
                "chain-walk: start instance {} asset unfetchable (root pseudo-instance is legitimate): {}",
                start_instance,
                e
            );
        }
    }

    // ★ THE DIRECTION ORACLE (Ruling AK, ADD592 — pdt v0.3.83): the
    // STRUCTURAL PROVISIONING TREE decides ancestor vs sibling — never the
    // has_instance edges. THE HISTORY: the 80bf2bf1 direction law
    // (2026-12-15) made this walk a CONNECTIVITY walk over the edges read
    // BOTH ways, because the production edges are tocpi's PARENT→CHILD form
    // and the original outgoing-only read never left the leaf. The
    // both-ways read cured that — and OVERREACHED: at a SHARED PARENT every
    // child is a neighbour, so the walk DESCENDED INTO THE SIBLINGS (live
    // since 2026-12-15 on every tocpi-written topology — 25 children under
    // the payam namespace 4b31ec2d, the org leaf + every mailbox store,
    // siblings of one another: a native membership row at ONE child
    // resolved workspace_member at EVERY OTHER child, and the team base arm
    // made their team rows readable). Ruling AK: the narrowing is INTENDED
    // — a defect, not a preference. THE TREE IS THE ONLY DIRECTION
    // AUTHORITY: both edge conventions exist in the data (tocpi
    // PARENT→CHILD · the IT fixtures' CHILD→PARENT) and a convention cannot
    // discriminate what the provisioning record already states —
    // provision_instance(id, parent) writes the child at
    // {instances_dir}/{parent}/{id}/pdt.db and `list_instance_tree`
    // derives exactly that record.
    let (ancestors, known) = tree_ancestor_chain(pool, start_instance);
    if known {
        // THE PRIMARY: the parent chain, nearest first — never an edge
        // read. Memberships aggregate from each ANCESTOR's store only; the
        // authz tags ride the same fetches (c8ad40e3 §1 — the
        // nearest-tag-wins scan input, leaf first then ancestors outward).
        for parent in &ancestors {
            visited.insert(parent.clone());
            match global.assets().get_by_id(parent).await {
                Ok(a) => {
                    visit_order.push(parent.clone());
                    authz_tags.insert(parent.clone(), extract_authz_tags(&a));
                }
                Err(e) => {
                    // FAIL-LOUD rider: an ancestor whose asset is
                    // unfetchable still contributes its memberships; its
                    // authz tags stay unresolved and the mode scan reads
                    // what it has — never a silent parent.
                    degraded = true;
                    tracing::warn!(
                        "chain-walk: ancestor {} of instance {} unfetchable (authz tags unresolved — FAIL-LOUD rider): {}",
                        parent,
                        start_instance,
                        e
                    );
                }
            }
            match pool.get_services(Some(parent)).await {
                Ok(ancestor) => match ancestor.groups().memberships_for(sub).await {
                    Ok(names) => aggregated.extend(names),
                    Err(e) => {
                        degraded = true;
                        tracing::warn!(
                            "chain-walk: ancestor-membership resolution failed in {} for sub {} (degrading — FAIL-LOUD rider): {}",
                            parent,
                            sub,
                            e
                        );
                    }
                },
                Err(e) => {
                    degraded = true;
                    unopenable_ancestor = Some(parent.clone());
                    tracing::warn!(
                        "chain-walk: ancestor store {} unopenable for sub {} (REFUSING 503 retryable — the cold-start class's second face, ADD603): {}",
                        parent,
                        sub,
                        e
                    );
                }
            }
        }
    } else {
        // ★ THE FALLBACK — DIRECTION-SAFE BY CONSTRUCTION (Ruling AK's one
        // condition): the tree does not know this store, and an edge alone
        // cannot give a direction (both conventions exist in the data), so
        // the fallback does NOT traverse — a both-ways read here IS the
        // sibling descent's mechanism. The store is NAMED (warn-once) for
        // the census: an unknown direction is an inability to look, never a
        // guess both ways. The ROOT pseudo-instance (no asset row) stays
        // silent — a root walk is legitimately edgeless; a tree-known root
        // (parent None) never reaches this branch at all.
        if start_is_real {
            let family_edges = match global.relations().get_asset_relations(start_instance).await {
                Ok(rels) => rels
                    .iter()
                    .filter(|r| r.relation_type == RelationType::HasInstance)
                    .count(),
                Err(_) => 0,
            };
            warn_once(
                start_instance,
                "chain-walk-fallback-ambiguous",
                format!(
                    "chain-walk: instance {} (sub {}) is NOT in the provisioning tree — its {} has_instance edge(s) cannot give a direction (both conventions exist in the data: tocpi PARENT→CHILD · the fixture CHILD→PARENT); the chain is leaf-local for it — NAMED for the census, never guessed both ways",
                    start_instance, sub, family_edges
                ),
            );
        }
    }

    aggregated.sort();
    aggregated.dedup();

    // The authz chain in BFS visit order (leaf first, ancestors outward).
    let authz_chain: Vec<(String, NodeAuthzTags)> = visit_order
        .iter()
        .filter_map(|n| authz_tags.get(n).map(|t| (n.clone(), t.clone())))
        .collect();

    let walk = ChainWalk {
        groups: aggregated,
        nodes: visited.into_iter().collect(),
        authz_chain,
        unopenable_ancestor,
    };

    // Cache store — bounded: prune expired first, then drop everything if
    // still over the cap (a 30s cold-restart of the cache is cheaper than
    // unbounded growth). ★ AN UNOPENABLE WALK IS NEVER CACHED (pdt v0.3.94):
    // the refusal is retryable by construction and a retry must re-attempt
    // the ancestor's open — a cached refusal would answer 503 for the whole
    // TTL after the lock cleared. The other degraded faces (an unfetchable
    // asset row, a failed membership read) keep the pre-cut cache: their
    // results carry every resolvable ancestor and are not refusals.
    if walk.unopenable_ancestor.is_none() {
        if let Ok(mut cache) = CHAIN_CACHE.lock() {
            if cache.len() >= CHAIN_CACHE_MAX_ENTRIES {
                let ttl = std::time::Duration::from_secs(CHAIN_CACHE_TTL_SECS);
                cache.retain(|_, (born, _)| born.elapsed() < ttl);
                if cache.len() >= CHAIN_CACHE_MAX_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(cache_key, (std::time::Instant::now(), walk.clone()));
        }
    }

    if degraded {
        tracing::debug!(
            "chain-walk: degraded walk for instance {} (sub {}) — result carries leaf-local + every resolvable ancestor",
            start_instance,
            sub
        );
    }

    walk
}

/// Extract the authz-relevant tags from ONE asset (c8ad40e3 §1).
pub(crate) fn extract_authz_tags(a: &crate::models::Asset) -> NodeAuthzTags {
    let find = |cat: &str| {
        a.tags
            .iter()
            .find(|t| t.category == cat)
            .map(|t| t.value.clone())
    };
    NodeAuthzTags {
        authz_mode: find("authz_mode"),
        scope_guard: find("authz_scope_guard"),
        idp_group_scope: find("idp_group_scope"),
    }
}

/// The warn-once cache for the default-mode fallthrough and the
/// zero-parent walk — ONE warn per (subject, kind) per the WARN-ONCE TTL
/// (1h; never the 30s chain-cache TTL — see WARN_ONCE_TTL_SECS).
type WarnOnceKey = (String, &'static str);
static MODE_WARN_CACHE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<WarnOnceKey, std::time::Instant>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn warn_once(subject: &str, kind: &'static str, detail: String) -> bool {
    let ttl = std::time::Duration::from_secs(WARN_ONCE_TTL_SECS);
    let now = std::time::Instant::now();
    if let Ok(mut cache) = MODE_WARN_CACHE.lock() {
        cache.retain(|_, born| now.duration_since(*born) < ttl);
        if cache.insert((subject.to_string(), kind), now).is_some() {
            return false; // already warned inside this TTL
        }
    }
    tracing::warn!("{}", detail);
    true
}

/// Resolve the per-workspace AUTHZ MODE from the walk's authz chain
/// (c8ad40e3 spec §1 — NEAREST-TAG-WINS): the leaf's own `authz_mode` tag
/// governs; untagged → the nearest ancestor carrying a valid tag; no tag
/// anywhere (or an UNKNOWN value anywhere) → the deployment default + ONE
/// WARN per (workspace, TTL). Returns (mode, provenance).
pub(crate) fn resolve_mode_from_walk(walk: &ChainWalk, workspace_id: &str) -> (AuthzMode, String) {
    let mut unknown: Option<(String, String)> = None;
    for (node, tags) in &walk.authz_chain {
        if let Some(value) = &tags.authz_mode {
            match AuthzMode::parse(value) {
                Some(m) => {
                    return (m, format!("authz_mode={} on asset {}", value, node));
                }
                None => {
                    // Unknown value → same as missing (default + warn,
                    // the value named) — remembered, the scan continues
                    // only to keep the FIRST unknown for the warn.
                    if unknown.is_none() {
                        unknown = Some((node.clone(), value.clone()));
                    }
                }
            }
        }
    }
    let default = super::authz_mode::config().default_mode;
    let detail = match &unknown {
        Some((node, value)) => format!(
            "authz-mode: workspace {} carries an UNKNOWN authz_mode value '{}' on asset {} — falling back to the deployment default '{}' (valid forms: idp|pdt|merge; fix the tag)",
            workspace_id, value, node, default.as_str()
        ),
        None => format!(
            "authz-mode: workspace {} carries NO authz_mode tag on its chain — the deployment default '{}' governs (tag the workspace asset to pin the mode)",
            workspace_id,
            default.as_str()
        ),
    };
    warn_once(workspace_id, "authz-mode-default", detail);
    (
        default,
        match &unknown {
            Some((node, value)) => format!(
                "deployment default (unknown authz_mode '{}' on asset {})",
                value, node
            ),
            None => "deployment default (no authz_mode tag on the chain)".to_string(),
        },
    )
}

/// Resolve the per-workspace SCOPE-GUARD posture from the walk's authz
/// chain (same nearest-tag-wins; the deployment default when untagged —
/// NO warn: the guard default is the quiet observe posture, spec §4).
pub(crate) fn resolve_scope_guard_from_walk(walk: &ChainWalk) -> ScopeGuardMode {
    for (_node, tags) in &walk.authz_chain {
        if let Some(value) = &tags.scope_guard {
            if let Some(m) = ScopeGuardMode::parse(value) {
                return m;
            }
        }
    }
    super::authz_mode::config().scope_guard_default
}

/// The workspace's OWN idp_group_scope tag (the LEAF node only — the
/// ownership claim is not inherited, spec §4).
pub(crate) fn leaf_idp_group_scope(walk: &ChainWalk) -> Option<String> {
    walk.authz_chain
        .first()
        .and_then(|(_, t)| t.idp_group_scope.clone())
}

/// Resolve the per-request authorization inputs WITH the chain walk
/// (LEG 2 + the LEG 3 workspace-member leg). Leaf-local memberships +
/// admin bypass resolve exactly as `resolve_instance_authz`; the
/// chain-resolved ancestor memberships are AGGREGATED in (union
/// semantics — nothing retires, plt-agents untouched). The admin bypass
/// stays LEAF-LOCAL by design (the instance-admins audited bypass is not
/// widened up the chain).
///
/// LEG 3 workspace-member resolution (the team-visibility base arm):
/// TRUE when the caller holds ANY membership row in the asset's instance
/// chain —
///   (a) a team row in THIS store (leaf-local pdt_groups non-empty),
///   (b) a team row in an ANCESTOR store (the walk's aggregated groups),
/// (c) a SEAT (has_access/has_instance) in the ROOT store scoped to the
///       chain nodes — seat rows live in the ROOT store next to the
///       workspace assets (tocpi's member management writes them
///       unscoped; the roles service resolves them sub-keyed).
/// Fail-closed: the seat lookup failing resolves FALSE (the base arm goes
/// inert; the band arms still apply) — a widening never degrades open.
///
/// c262f978: the SEAT leg (c) resolves on EVERY evaluation — headerless
/// included. tocpi fetches the workspace asset with its unscoped client
/// (no X-Instance-Id → the global pool, instance_id=None); with the seat
/// leg inside the instance gate, seat_workspaces stayed empty on exactly
/// the production path that evaluates the workspace asset itself and the
/// per-asset OR went inert (plain members 403'd on View of their own
/// workspace though the roles wire resolved their seat). The walk + mode
/// surgery stay gated: a headerless evaluation has no chain — the
/// deployment default governs (the existing warn-once), and the seat
/// admits through the per-asset OR alone.
pub async fn resolve_instance_authz_chained(
    tx: &TenantState,
    claims: &JwtClaims,
) -> crate::error::Result<ResolvedAuthz> {
    let mut resolved = resolve_instance_authz(tx.services(), claims).await;

    // (c) seats in the ROOT store — resolved on EVERY evaluation, NOT
    // gated on the instance context (c262f978). tocpi fetches the
    // workspace asset HEADERLESS (no X-Instance-Id → the global pool,
    // instance_id=None) and the seat leg used to live inside the gate —
    // the seat fix was structurally inert on the ONE path it was built
    // for (workspace assets live in the ROOT store; tocpi reads them
    // unscoped). Seat rows live next to the workspace assets — one
    // sub-keyed roles resolve; the per-asset evaluation ORs
    // `asset.id ∈ seat_workspaces` (a seat ON workspace W admits the
    // member when evaluating asset W itself). Fail-closed on any error.
    let global = tx.pool.global();
    let seat_membership = match crate::service::RolesService::resolve(global, &claims.sub).await {
        Ok(answer) => {
            // 80bf2bf1 scope extension (CPO): the seat-workspace set
            // rides the ResolvedAuthz — the per-asset evaluation ORs
            // asset.id ∈ seat_workspaces.
            resolved.seat_workspaces = answer
                .membership
                .iter()
                .map(|m| m.workspace_id.clone())
                .collect();
            Some(answer.membership)
        }
        Err(e) => {
            tracing::warn!(
                    "chain-walk: seat resolution failed for sub {} (failing closed — no workspace-member base arm): {}",
                    claims.sub,
                    e
                );
            None
        }
    };

    if let Some(instance_id) = tx.instance_id() {
        let walk = chain_memberships(&tx.pool, instance_id, &claims.sub).await;
        // ★ THE ANCESTOR-UNOPENABLE FACE (ADD603 — pdt v0.3.94): the
        // decision is NOT served without the ancestor's native groups — a
        // narrower answer served as if complete is a lying absence on a
        // read and a false deny on a write. 503 retryable:true; the walk's
        // WARN is the operator's census. The `Result` signature is the
        // completeness proof: no caller can consume a resolved value
        // without passing this point.
        if let Some(ancestor) = &walk.unopenable_ancestor {
            return Err(crate::error::ApiError::AncestorStoreUnopenable {
                ancestor: ancestor.clone(),
            });
        }

        // ─── THE MODE SURGERY (c8ad40e3 spec §2) ───
        // The per-workspace mode decides which group SOURCE feeds authz.
        // The native total = leaf-native ∪ chain-aggregated (the walk's
        // groups are PDT-native rows by construction). workspace_member /
        // seat_workspaces stay NATIVE-keyed — unchanged by the mode (the
        // token groups never fed them).
        let (mode, provenance) = resolve_mode_from_walk(&walk, instance_id);
        let mut native_total = resolved.native_groups.clone();
        native_total.extend(walk.groups.iter().cloned());
        native_total.sort();
        native_total.dedup();
        resolved.effective_groups = match mode {
            AuthzMode::IdpOnly => resolved.token_groups.clone(),
            AuthzMode::PdtOnly => native_total.clone(),
            AuthzMode::Merge => {
                let mut union = resolved.token_groups.clone();
                union.extend(native_total.iter().cloned());
                union.sort();
                union.dedup();
                union
            }
        };
        tracing::debug!(
            "authz-mode: workspace {} mode {} ({}) — effective_groups {} entr{} (token {} / native {})",
            instance_id,
            mode.as_str(),
            provenance,
            resolved.effective_groups.len(),
            if resolved.effective_groups.len() == 1 { "y" } else { "ies" },
            resolved.token_groups.len(),
            native_total.len()
        );

        // (b) team rows anywhere up the chain.
        resolved.workspace_member = resolved.workspace_member || !walk.groups.is_empty();

        // (c-cont) seat rows matched against the visited chain — the base
        // arm fires when a seat sits on ANY chain node (headered paths).
        // Headerless evaluations have no chain; there the per-asset OR
        // carries the seat alone (the seat_workspaces set above).
        if let Some(membership) = &seat_membership {
            if membership
                .iter()
                .any(|m| walk.nodes.iter().any(|n| n == &m.workspace_id))
            {
                resolved.workspace_member = true;
            }
        }
    }
    Ok(resolved)
}

/// ─── ADD488: the ROLES-WIRE assembly (the chain-resolved membership form) ───
///
/// THE RULING (CPO ADD488, 2026-12-10): GET /api/roles/{sub} membership[]
/// as built (direct outgoing edges ONLY, roles_service.rs:55–87 @ 9bd0ece)
/// is a DEFECT against the ADD486 gate-time contract — the wire must serve
/// the CHAIN-RESOLVED form. THE FIX: the wire reuses the ENFORCEMENT
/// resolver's membership assembly — THIS function + `chain_memberships`
/// (ONE walk, two call sites: enforcement + this wire; never a second walk
/// implementation in roles_service).
///
/// THE ASSEMBLY:
/// 1. DIRECT rows from the GLOBAL store (`RolesService::resolve` over
///    `pool.global()`) — the seat store, the SAME store the enforcement
///    seat-leg reads (resolve_instance_authz_chained leg (c)). The wire
///    previously resolved against the REQUEST's instance store, where
///    seats do not live — the store-mismatch half of the same defect.
/// 2. THE INHERITED LEAF ROW (the PARITY leg): when the request carries an
///    instance context L and one of the direct seat rows sits on ANY node
///    of L's chain (the walk's visited set — the leaf included), the wire
///    emits ONE row for L carrying the STRONGEST matched seat's role
///    (owner > ws_admin > member; unknown → member, fail-closed). This is
///    the wire half of "enforcement and the wire must answer IDENTICALLY
///    for the same (sub, workspace)": enforcement's seat-leg resolves
///    workspace_member=true for exactly these (sub, L) pairs.
/// 3. The ADD486 cache (per (sub, workspace), short TTL) + the FAIL-LOUD
///    rider hold at the wire: the walk is the shared cached walk; a
///    degraded walk contributes only what resolved (the DIRECT rows always
///    serve — a walk failure never fabricates or drops a seat row).
///
/// WIRE CONTRACT (documented on RoleAnswer.membership): membership[] is
/// CHAIN-RESOLVED — direct seat rows PLUS inherited leaf rows — not direct
/// edges alone.
pub async fn resolve_roles_wire(tx: &TenantState, sub: &str) -> crate::error::Result<RoleAnswer> {
    // Direct rows from the GLOBAL store — the seat store (parity with the
    // enforcement seat-leg's data source).
    let global = tx.pool.global();
    let mut answer = RolesService::resolve(global, sub).await?;

    // The per-workspace authz mode rides the wire (c8ad40e3 spec §3 — the
    // contract string Bonyan's resolver consumes). ROOT-plane requests
    // (no workspace context) serve the deployment default + provenance.
    let (mode, mode_provenance) = if let Some(instance_id) = tx.instance_id() {
        // Call site 2 of the ONE walk (enforcement is call site 1).
        let walk = chain_memberships(&tx.pool, instance_id, sub).await;
        // ★ THE ANCESTOR-UNOPENABLE FACE (ADD603 — pdt v0.3.94): a roles
        // answer assembled without an ancestor's groups is a lying absence
        // on a read — refused, never served partial.
        if let Some(ancestor) = &walk.unopenable_ancestor {
            return Err(crate::error::ApiError::AncestorStoreUnopenable {
                ancestor: ancestor.clone(),
            });
        }
        let resolved_mode = resolve_mode_from_walk(&walk, instance_id);

        // The inherited leaf row — only when the leaf is not already
        // claimed by a direct row (a seat ON the leaf is direct; a seat on
        // an ancestor is the inherited form).
        let leaf_already_direct = answer
            .membership
            .iter()
            .any(|m| m.workspace_id == instance_id);
        if !leaf_already_direct {
            if let Some(role) = strongest_chain_seat_role(&answer.membership, &walk.nodes) {
                answer.membership.push(MembershipRoleRow {
                    workspace_id: instance_id.to_string(),
                    role,
                });
            }
        }
        resolved_mode
    } else {
        (
            super::authz_mode::config().default_mode,
            "root-plane deployment default".to_string(),
        )
    };
    answer.authz_mode = mode.as_str().to_string();
    let _ = mode_provenance; // the mode line is carried by the walk's own debug log

    Ok(answer)
}

/// The strongest seat role among the direct membership rows whose
/// workspace sits on the resolved chain (`nodes`). Fail-closed ordering:
/// member < ws_admin < owner; an unrecognized role string ranks weakest.
fn strongest_chain_seat_role(membership: &[MembershipRoleRow], nodes: &[String]) -> Option<String> {
    const ORDER: [&str; 3] = [
        crate::models::roles::MEMBERSHIP_ROLE_MEMBER,
        crate::models::roles::MEMBERSHIP_ROLE_WS_ADMIN,
        crate::models::roles::MEMBERSHIP_ROLE_OWNER,
    ];
    membership
        .iter()
        .filter(|m| nodes.iter().any(|n| n == &m.workspace_id))
        .max_by_key(|m| ORDER.iter().position(|r| *r == m.role).unwrap_or(0))
        .map(|m| m.role.clone())
}

/// The conservative SQL-prefilter inputs for the caller (LEG 2,
/// 787505b7). `None` = the caller must NOT be narrowed in SQL: the admin
/// bypass (instance-admins) or the role==admin claim arm — Cedar's first
/// permit allows everything for those arms, so a SQL narrowing would
/// under-fetch and lie by absence. Otherwise the keys are the SAME set
/// the Cedar team permits consult (effective_groups ∪ {sub, spn}).
pub fn visibility_prefilter(
    claims: &JwtClaims,
    resolved: &ResolvedAuthz,
) -> Option<crate::repository::traits::VisibilityPrefilter> {
    if resolved.admin_bypass {
        return None;
    }
    // The role claim arm — same extraction as the entity builder
    // (string or array-of-strings, first string wins).
    let role_admin = match claims.extra.get("role") {
        Some(serde_json::Value::String(s)) => s == "admin",
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().filter_map(|v| v.as_str()).any(|s| s == "admin")
        }
        _ => false,
    };
    if role_admin {
        return None;
    }

    let mut keys = resolved.effective_groups.clone();
    keys.push(claims.sub.clone());
    // The spn arm — same derivation as entity.rs
    // user_to_cedar_principal_with_groups (preferred_username@issuer-domain).
    if let Some(ref username) = claims.preferred_username {
        let domain = claims
            .iss
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or_default()
            .to_string();
        if !domain.is_empty() {
            keys.push(format!("{}@{}", username, domain));
        }
    }
    keys.sort();
    keys.dedup();
    Some(crate::repository::traits::VisibilityPrefilter {
        sub: claims.sub.clone(),
        keys,
        // LEG 3: a workspace member's base arm makes every team row
        // potentially visible — the SQL pass keeps team rows unconditionally
        // (Cedar still decides per row).
        team_pass_all: resolved.workspace_member,
        // ADD556: the seat set — rows tagged workspace=<seat> are
        // potentially visible through the member arm; the SQL pass keeps
        // them (Cedar still decides per row).
        member_workspaces: resolved.seat_workspaces.clone(),
    })
}

/// RULING ADD598 (pdt v0.3.88) — AUDIT THE WIDENING, NOT THE READING.
///
/// AN AUDIT ROW IS A CLAIM ABOUT WHAT WOULD HAVE BEEN DENIED. An
/// instance-admins bypass is audited WHEN IT WIDENS — when the ORDINARY
/// arms (the ones every caller has: the band arms, the LEG 3 base arm,
/// the seat arm, the creator arm, the role arm) would DENY. An
/// ordinary-arm allow is an ordinary read: it serves UNAUDITED like every
/// read (the router journal is its record). A row that records no
/// widening is not a weaker record — it is a FALSE one ("this read needed
/// the bypass" when the ordinary arms admitted it); at the live estate's
/// seeded-admin shape it was also 18,720 fsync'd writes an hour that
/// widened nothing (the #678 weigh).
///
/// THE ORDINARY VERDICT for one asset — the SAME evaluator the non-bypass
/// path runs (`check_permission_member`'s inputs, verbatim). `false` =
/// the ordinary arms DENY, or cannot be evaluated: an unprovable ordinary
/// read is recorded as a widening (fail-closed for the audit's MEANING —
/// the access itself is still the bypass's).
fn ordinary_arms_allow(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    resolved: &ResolvedAuthz,
    action: &str,
    asset: &Asset,
) -> bool {
    let member_flag =
        resolved.workspace_member || resolved.seat_workspaces.iter().any(|w| w == &asset.id);
    match evaluate_permission_member(
        authorizer,
        claims,
        &resolved.effective_groups,
        member_flag,
        &resolved.seat_workspaces,
        action,
        asset,
    ) {
        Ok(allowed) => allowed,
        Err(e) => {
            tracing::warn!(
                "Cedar evaluation error on the ordinary arms for asset {} (sub {}): {}, recording the bypass as a widening",
                asset.id,
                claims.sub,
                e
            );
            false
        }
    }
}

/// THE WIDENING SET of a list-class read under the bypass (ADD598): the
/// enforced rows the ORDINARY arms would drop — evaluated through the
/// shared [`band_verdict`] (ONE evaluation per distinct (band,
/// member-flag), the batched filter's own dedup law; an evaluation error
/// denies the band exactly as the filter does), page order preserved,
/// never consuming the page. Grandfathered rows are never widened (they
/// are open to everyone by rule).
fn widened_ids_under_ordinary_arms(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    resolved: &ResolvedAuthz,
    action: &str,
    assets: &[Asset],
) -> Vec<String> {
    let mut verdicts = std::collections::HashMap::new();
    assets
        .iter()
        .filter(|asset| should_enforce_cedar(asset))
        .filter(|asset| {
            let member_flag = resolved.workspace_member
                || resolved.seat_workspaces.iter().any(|w| w == &asset.id);
            !band_verdict(
                &mut verdicts,
                authorizer,
                claims,
                &resolved.effective_groups,
                &resolved.seat_workspaces,
                action,
                asset,
                member_flag,
            )
        })
        .map(|asset| asset.id.clone())
        .collect()
}

/// Audit an admin-bypass WIDENING (147a17fc: the bypass is audited —
/// ADD598: audited when it widens, never for an ordinary read).
/// Propagates failures — an unaudited widening is a silent widening
/// (fail-loud doctrine): the caller denies when the audit write fails.
async fn audit_admin_bypass(
    services: &Services,
    user_id: &str,
    instance_id: Option<&str>,
    action: &str,
    detail: serde_json::Value,
) -> Result<(), ApiError> {
    services
        .audit()
        .create(
            "instance",
            instance_id.unwrap_or("global"),
            crate::models::AuditAction::AdminBypass,
            serde_json::json!({ "action": action, "detail": detail }),
            user_id,
        )
        .await
        .map(|_| ())
        .map_err(|e| {
            tracing::error!(
                "Admin-bypass AUDIT WRITE FAILED for sub {} (denying — an unaudited bypass is a silent widening): {}",
                user_id,
                e
            );
            e
        })
}

/// Check whether Cedar authorization should be enforced for this asset.
///
/// Assets with `auth_context` present are Cedar-enforced.
/// Assets without `auth_context` (grandfathered) bypass enforcement entirely.
pub fn should_enforce_cedar(asset: &Asset) -> bool {
    asset.auth_context.is_some()
}

/// Check Cedar permission — returns 403 if denied.
///
/// This is the main enforcement function used by handlers.
/// For grandfathered assets (no auth_context), always allows.
/// For Cedar-enforced assets, evaluates the policy.
///
/// `pdt_groups` = the effective groups (token ∪ PDT-native, Phase 1b) —
/// pass `resolved.effective_groups` from `resolve_instance_authz`; the
/// resolved wrappers below add the admin bypass + audit.
pub fn check_permission(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    pdt_groups: &[String],
    action: &str,
    asset: &Asset,
) -> Result<(), ApiError> {
    check_permission_member(authorizer, claims, pdt_groups, false, &[], action, asset)
}

/// `check_permission` with the LEG 3 workspace-member flag — the resolved
/// production paths pass `resolved.workspace_member` here; the bare
/// wrapper above pins the pre-LEG 3 semantics (false) for compat callers.
/// `member_workspaces` = the ADD556 seat set (empty for the bare wrapper).
pub fn check_permission_member(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    pdt_groups: &[String],
    workspace_member: bool,
    member_workspaces: &[String],
    action: &str,
    asset: &Asset,
) -> Result<(), ApiError> {
    if !should_enforce_cedar(asset) {
        return Ok(()); // Grandfathered — open access
    }

    let allowed = evaluate_permission_member(
        authorizer,
        claims,
        pdt_groups,
        workspace_member,
        member_workspaces,
        action,
        asset,
    )?;
    if !allowed {
        tracing::warn!(
            "Cedar denied {} on asset {} for user {}",
            action,
            asset.id,
            claims.sub
        );
        return Err(ApiError::Forbidden(format!(
            "Access denied: you do not have '{}' permission on asset '{}'",
            action, asset.id
        )));
    }
    Ok(())
}

/// Async wrapper (Phase 1b): the admin bypass + audit + merged groups.
///
/// A principal in the distinguished instance-admins group sees ALL assets
/// within this instance. AUDIT-WHEN-WIDENS (Ruling ADD598, pdt v0.3.88):
/// the ORDINARY arms are evaluated FIRST — ALLOWED → an ordinary read,
/// served unaudited like every read (the router journal is its record);
/// DENIED → the bypass IS a widening → ONE audit row + serve; a failed
/// audit write DENIES the widening (an unaudited widening is a silent
/// widening — the fail-loud property, byte-identical where it matters).
pub async fn check_permission_resolved(
    services: &Services,
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    resolved: &ResolvedAuthz,
    instance_id: Option<&str>,
    action: &str,
    asset: &Asset,
) -> Result<(), ApiError> {
    if !should_enforce_cedar(asset) {
        return Ok(()); // Grandfathered — open access
    }
    if resolved.admin_bypass {
        if ordinary_arms_allow(authorizer, claims, resolved, action, asset) {
            tracing::debug!(
                "instance-admins bypass: {} on asset {} for user {} is an ORDINARY read — served unaudited (ADD598)",
                action,
                asset.id,
                claims.sub
            );
            return Ok(());
        }
        audit_admin_bypass(
            services,
            &claims.sub,
            instance_id,
            action,
            serde_json::json!({ "asset_id": asset.id, "widening": true }),
        )
        .await?;
        return Ok(());
    }
    // 80bf2bf1 per-asset seat OR: a seat ON this asset's workspace admits
    // the member when the asset IS that workspace (the ROOT-store case —
    // the walk starts at ROOT and cannot reach W by traversal).
    // ADD556: the seat set ALSO rides the principal entity
    // (member_workspaces) — a seat on W admits View on W's OWN children
    // (assets tagged workspace=W), the workspace-share law.
    let member_flag =
        resolved.workspace_member || resolved.seat_workspaces.iter().any(|w| w == &asset.id);
    check_permission_member(
        authorizer,
        claims,
        &resolved.effective_groups,
        member_flag,
        &resolved.seat_workspaces,
        action,
        asset,
    )
}

/// The access-explainer's per-candidate evaluation (D5 slice 1, task
/// 638274c2) — the SAME resolution + evaluator as
/// `check_permission_resolved`, WITHOUT the admin-bypass audit write:
/// the explainer enumerates N candidates per click and the audited twin
/// would write N admin-bypass journal rows per render (the warn-once
/// flood class in reverse — a UI element must not own the audit
/// journal). The CALLER's own View gate above still runs the audited
/// path; only the per-candidate enumeration is silent, and it grants
/// nothing — it reads.
pub fn evaluate_view_noaudit(
    authorizer: &CedarAuthorizer,
    resolved: &ResolvedAuthz,
    claims: &JwtClaims,
    asset: &Asset,
) -> Result<bool, ApiError> {
    if !should_enforce_cedar(asset) {
        return Ok(true); // Grandfathered — open access
    }
    if resolved.admin_bypass {
        return Ok(true);
    }
    let member_flag =
        resolved.workspace_member || resolved.seat_workspaces.iter().any(|w| w == &asset.id);
    evaluate_permission_member(
        authorizer,
        claims,
        &resolved.effective_groups,
        member_flag,
        &resolved.seat_workspaces,
        "View",
        asset,
    )
}

/// Evaluate a Cedar authorization request for a specific asset.
///
/// Returns `Ok(true)` if the action is allowed, `Ok(false)` if denied.
/// Returns `Err` only if there is an entity-building error.
///
/// `pdt_groups` = the effective groups (token ∪ PDT-native, Phase 1b) —
/// the principal entity's `groups` attribute carries the union.
pub fn evaluate_permission(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    pdt_groups: &[String],
    action: &str,
    asset: &Asset,
) -> Result<bool, ApiError> {
    evaluate_permission_member(authorizer, claims, pdt_groups, false, &[], action, asset)
}

/// `evaluate_permission` with the LEG 3 workspace-member flag — the
/// resolved production paths pass `resolved.workspace_member`; the bare
/// wrapper pins the pre-LEG 3 semantics (false). `member_workspaces` =
/// the ADD556 seat set (the bare wrapper pins empty).
pub fn evaluate_permission_member(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    pdt_groups: &[String],
    workspace_member: bool,
    member_workspaces: &[String],
    action: &str,
    asset: &Asset,
) -> Result<bool, ApiError> {
    let principal = pep::cedar::build_principal_uid(claims).map_err(|e| {
        tracing::warn!("Cedar principal build failed: {}", e);
        ApiError::Forbidden(format!("Authorization error: {}", e))
    })?;

    let action_uid = pep::cedar::build_action_uid(action).map_err(|e| {
        tracing::warn!("Cedar action build failed: {}", e);
        ApiError::Forbidden(format!("Authorization error: {}", e))
    })?;

    let resource = crate::cedar::entity::build_asset_resource_uid(asset).map_err(|e| {
        tracing::warn!("Cedar resource build failed for asset {}: {}", asset.id, e);
        ApiError::Forbidden(format!("Authorization error: {}", e))
    })?;

    // Build entities so Cedar can evaluate attributes
    let asset_entity = crate::cedar::entity::asset_to_cedar_entity(asset);
    let principal_entity = crate::cedar::entity::user_to_cedar_principal_with_membership(
        claims,
        pdt_groups,
        workspace_member,
        member_workspaces,
    );

    let entities =
        Entities::from_entities([asset_entity, principal_entity], None).map_err(|e| {
            tracing::warn!("Cedar entities build failed: {}", e);
            ApiError::Forbidden(format!("Authorization error: {}", e))
        })?;

    let request =
        Request::new(principal, action_uid, resource, Context::empty(), None).map_err(|e| {
            tracing::warn!("Cedar request build failed: {}", e);
            ApiError::Forbidden(format!("Authorization error: {}", e))
        })?;

    let response = authorizer.is_allowed_with_entities(&request, &entities);

    Ok(response.allowed())
}

/// Check if the current user can perform an action on an asset (by ID, fetching from DB).
///
/// Used by relation handlers that need to verify permission on related assets
/// but don't already have the full asset loaded.
///
/// Phase 1b: resolves the effective groups + admin bypass internally (one
/// resolve per call — relation writes are low-frequency, the resolve is
/// one indexed SELECT).
pub async fn check_asset_permission_by_id(
    tx: &TenantState,
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    action: &str,
    asset_id: &str,
) -> Result<(), ApiError> {
    let asset = tx.services().assets().get_by_id(asset_id).await?;
    // 80bf2bf1 (the work-order leg, f2f4adb6): the CHAINED resolver — the
    // walk + the seat-workspace OR ride the relation-write gates too (the
    // non-chained resolve left the base arm inert on this path).
    let resolved = resolve_instance_authz_chained(tx, claims).await?;
    let member_flag =
        resolved.workspace_member || resolved.seat_workspaces.iter().any(|w| w == &asset.id);
    if let Some(authz) = check_permission_member(
        authorizer,
        claims,
        &resolved.effective_groups,
        member_flag,
        &resolved.seat_workspaces,
        action,
        &asset,
    )
    .err()
    {
        return Err(authz);
    }
    Ok(())
}

/// Check if user can perform an action involving two assets (e.g., creating a relation).
///
/// Both the source and target assets must be readable by the user.
pub async fn check_relation_permission(
    tx: &TenantState,
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    action: &str,
    from_asset_id: &str,
    to_asset_id: &str,
) -> Result<(), ApiError> {
    check_asset_permission_by_id(tx, authorizer, claims, "View", from_asset_id).await?;
    check_asset_permission_by_id(tx, authorizer, claims, action, to_asset_id).await?;
    Ok(())
}

/// Resolve a principal's membership seat on a workspace, keyed by the
/// principal's PDT asset id (the TARGET side of a membership write carries
/// an asset id, not a sub — the caller side resolves via the sub-keyed
/// roles service). has_instance → owner; has_access metadata role →
/// normalized (legacy "admin" → ws_admin); no row → "none".
async fn resolve_seat_role_by_asset(
    services: &Services,
    user_asset_id: &str,
    workspace_id: &str,
) -> String {
    let relations = match services
        .relations()
        .get_asset_relations(user_asset_id)
        .await
    {
        Ok(r) => r,
        // Resolve failure → "none" — the policies deny (fail-closed).
        Err(_) => return "none".to_string(),
    };
    if relations.iter().any(|r| {
        r.from_asset_id == user_asset_id
            && r.relation_type == RelationType::HasInstance
            && r.to_asset_id == workspace_id
    }) {
        return "owner".to_string();
    }
    if let Some(rel) = relations.iter().find(|r| {
        r.from_asset_id == user_asset_id
            && r.relation_type == RelationType::HasAccess
            && r.to_asset_id == workspace_id
    }) {
        return normalize_membership_role(rel.metadata.get("role").and_then(|v| v.as_str()))
            .to_string();
    }
    "none".to_string()
}

/// Membership/agent-link write enforcement (WS-B 99035dee).
///
/// has_access (membership) and has_agent (workspace agents) relation writes
/// enforce the dedicated `ManageMembers` / `ManageWorkspaceAgents` actions —
/// the generic `Relate` permit must never cover the role ladder (any
/// authenticated user could otherwise self-escalate via a direct has_access
/// write).
///
/// The caller's seat role is PDT DATA (has_access relation metadata), never
/// a principal attribute — a JWT is workspace-agnostic; per-workspace roles
/// live in relation data. It reaches Cedar via the CONTEXT (Cedar's native
/// per-request channel), resolved BEFORE the sync evaluate (pre-resolved
/// pass-in — evaluate_permission is sync).
///
/// The caller's role resolves FOR the target workspace (sub-keyed, the WS-A
/// roles service): a seat on workspace A grants nothing on workspace B —
/// the cross-workspace negative is the default deny, a uniform 403 with no
/// existence leak. Resolve failures deny (fail-closed).
pub async fn check_membership_permission(
    services: &Services,
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    action: &str,
    workspace_id: &str,
    target_user_asset_id: &str,
    requested_role: Option<&str>,
) -> Result<(), ApiError> {
    // Caller's seat on the TARGET workspace (sub-keyed, WS-A spec of record).
    let caller_role = match RolesService::resolve(services, &claims.sub).await {
        Ok(answer) => answer
            .membership
            .iter()
            .find(|m| m.workspace_id == workspace_id)
            .map(|m| m.role.clone())
            .unwrap_or_else(|| "none".to_string()),
        // Resolve failure → "none" — the policies deny (fail-closed);
        // the warn keeps the 5xx-class cause on the record.
        Err(e) => {
            tracing::warn!(
                "Membership role resolve failed for sub {} (denying fail-closed): {}",
                claims.sub,
                e
            );
            "none".to_string()
        }
    };
    // Target's CURRENT seat on the workspace (asset-id-keyed).
    let target_seat_role =
        resolve_seat_role_by_asset(services, target_user_asset_id, workspace_id).await;

    let principal = pep::cedar::build_principal_uid(claims).map_err(|e| {
        tracing::warn!("Cedar principal build failed: {}", e);
        ApiError::Forbidden(format!("Authorization error: {}", e))
    })?;
    let action_uid = pep::cedar::build_action_uid(action).map_err(|e| {
        tracing::warn!("Cedar action build failed: {}", e);
        ApiError::Forbidden(format!("Authorization error: {}", e))
    })?;
    let resource = pep::cedar::entity::ResourceInfo::new("Asset", workspace_id)
        .to_cedar_uid()
        .map_err(|e| {
            tracing::warn!(
                "Cedar resource build failed for workspace {}: {}",
                workspace_id,
                e
            );
            ApiError::Forbidden(format!("Authorization error: {}", e))
        })?;

    // Context carries the resolved seats (per-request, per-workspace data).
    let mut pairs: Vec<(String, RestrictedExpression)> = vec![
        (
            "caller_role".to_string(),
            RestrictedExpression::new_string(caller_role.clone()),
        ),
        (
            "target_seat_role".to_string(),
            RestrictedExpression::new_string(target_seat_role.clone()),
        ),
    ];
    if let Some(req_role) = requested_role {
        pairs.push((
            "requested_role".to_string(),
            RestrictedExpression::new_string(req_role.to_string()),
        ));
    }
    let context = Context::from_pairs(pairs).map_err(|e| {
        tracing::warn!("Cedar context build failed: {}", e);
        ApiError::Forbidden(format!("Authorization error: {}", e))
    })?;

    let request = Request::new(principal, action_uid, resource, context, None).map_err(|e| {
        tracing::warn!("Cedar request build failed: {}", e);
        ApiError::Forbidden(format!("Authorization error: {}", e))
    })?;

    let response = authorizer.is_allowed(&request);
    if !response.allowed() {
        tracing::warn!(
            "Cedar denied {} on workspace {} for user {} (caller_role={}, target_seat_role={})",
            action,
            workspace_id,
            claims.sub,
            caller_role,
            target_seat_role
        );
        return Err(ApiError::Forbidden(
            "Access denied: workspace membership management requires the owner seat".to_string(),
        ));
    }
    Ok(())
}

/// Per-request filter summary (issue 51645197): a filtered list must leave
/// a server-side trace — a silent drop is indistinguishable from an empty
/// store (the 40ccddef mehrdad/Eynak diagnosis class: the server saw
/// nothing while the filter dropped every list call). Logged only when drops
/// occurred; zero-drop lists stay quiet (less is more). Level is INFO (was
/// WARN until 2026-11-30): routine cross-service reads (payam board walks)
/// trip this line dozens of times per minute and WARN-grade noise drowned
/// the journal's real signal (paydar datum febb4a4e, live 0.3.46: 26 WARN
/// lines in 2 min) — the trace itself is preserved, since the default
/// filter is `info` (main.rs fallback + Dockerfile RUST_LOG=info).
fn log_filter_summary(
    action: &str,
    sub: &str,
    instance_id: Option<&str>,
    total: usize,
    kept: usize,
) {
    if kept < total {
        tracing::info!(
            "Cedar list filter: kept {} of {} assets for user {} on instance {} (action {})",
            kept,
            total,
            sub,
            instance_id.unwrap_or("-"),
            action
        );
    }
}

/// Evaluate Cedar authorization for a list of assets, filtering out denied ones.
///
/// Returns only the assets that the given user is allowed to perform the action on.
/// Grandfathered assets (no `auth_context`) are always included.
///
/// `pdt_groups` = the effective groups (token ∪ PDT-native, Phase 1b).
pub fn filter_by_permission(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    pdt_groups: &[String],
    action: &str,
    assets: Vec<Asset>,
) -> Vec<Asset> {
    filter_by_permission_member(authorizer, claims, pdt_groups, false, &[], action, assets)
}

/// `filter_by_permission` with the LEG 3 workspace-member flag — the
/// resolved production paths pass `resolved.workspace_member`; the bare
/// wrapper pins the pre-LEG 3 semantics (false).
pub fn filter_by_permission_member(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    pdt_groups: &[String],
    workspace_member: bool,
    seat_workspaces: &[String],
    action: &str,
    assets: Vec<Asset>,
) -> Vec<Asset> {
    assets
        .into_iter()
        .filter(|asset| {
            if !should_enforce_cedar(asset) {
                return true; // Grandfathered — always include
            }
            // 80bf2bf1 per-asset seat OR: a seat ON this asset's workspace
            // admits the member when the asset IS that workspace. ADD556:
            // the seat set rides the principal entity too — a seat on W
            // admits View on W's OWN children (the workspace-share law).
            let member_flag = workspace_member || seat_workspaces.iter().any(|w| w == &asset.id);
            match evaluate_permission_member(
                authorizer,
                claims,
                pdt_groups,
                member_flag,
                seat_workspaces,
                action,
                asset,
            ) {
                Ok(allowed) => {
                    if !allowed {
                        tracing::debug!(
                            "Cedar filtered asset {} for user {} on action {}: denied",
                            asset.id,
                            claims.sub,
                            action
                        );
                    }
                    allowed
                }
                Err(e) => {
                    tracing::warn!(
                        "Cedar evaluation error for asset {}: {}, denying access",
                        asset.id,
                        e
                    );
                    false
                }
            }
        })
        .collect()
}

/// The per-row list-class filter under the resolved inputs (Phase 1b):
/// the bypass serves the whole set; otherwise the member filter + the
/// filter summary line. AUDIT (ADD598): this function NEVER writes — a
/// list request's ONE widening entry is the handler's, over the page it
/// SERVES ([`audit_bypass_widening_once`]); a total pass or a walk's
/// intermediate page is not a served page.
pub fn filter_by_permission_resolved(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    resolved: &ResolvedAuthz,
    instance_id: Option<&str>,
    action: &str,
    assets: Vec<Asset>,
) -> Vec<Asset> {
    if resolved.admin_bypass {
        return assets;
    }
    let total = assets.len();
    let kept = filter_by_permission_member(
        authorizer,
        claims,
        &resolved.effective_groups,
        resolved.workspace_member,
        &resolved.seat_workspaces,
        action,
        assets,
    );
    log_filter_summary(action, &claims.sub, instance_id, total, kept.len());
    kept
}

/// THE LIST REQUEST'S ONE WRITE (Ruling ADD598): after a list handler has
/// assembled the page it will SERVE, the bypass arm records the widening
/// ONCE — naming the served rows the ORDINARY arms would deny (the page's
/// rows, in page order) — or writes NOTHING when the page widened nothing.
/// The handler's total pass and the walk's intermediate pages never write
/// (they are not served pages): one request, one entry. A failed write
/// DENIES the request — an unaudited widening is a silent widening. A
/// non-bypass caller is a no-op.
pub async fn audit_bypass_widening_once(
    services: &Services,
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    resolved: &ResolvedAuthz,
    instance_id: Option<&str>,
    action: &str,
    served: &[Asset],
) -> Result<(), ApiError> {
    if !resolved.admin_bypass {
        return Ok(());
    }
    let widened = widened_ids_under_ordinary_arms(authorizer, claims, resolved, action, served);
    if widened.is_empty() {
        tracing::debug!(
            "instance-admins bypass: {} served {} rows, NONE widened — unaudited (ADD598)",
            action,
            served.len()
        );
        return Ok(());
    }
    audit_admin_bypass(
        services,
        &claims.sub,
        instance_id,
        action,
        serde_json::json!({
            "assets_visible": served.len(),
            "assets_widened": widened.len(),
            "widened_asset_ids": widened,
        }),
    )
    .await
}

/// Band key: the full Cedar-entity input tuple for one asset.
///
/// `asset_to_cedar_entity` builds the entity from created_by, the
/// auth_context band fields (visibility, confidentiality, owner_groups),
/// the status/asset_type tag values, and (ADD556) the `workspace` tag
/// value. Assets sharing all of those build IDENTICAL Cedar entities —
/// the only per-asset variant left is the resource uid, which no policy
/// references (pinned by the `batch_vs_per_row_equivalence` test).
fn cedar_band_key(asset: &Asset) -> String {
    let (vis, conf, groups) = match &asset.auth_context {
        Some(ctx) => {
            let mut g = ctx.owner_groups.clone();
            g.sort();
            (
                format!("{}", ctx.visibility),
                format!("{}", ctx.confidentiality),
                g.join(","),
            )
        }
        None => (String::new(), String::new(), String::new()),
    };
    let status = asset
        .tags
        .iter()
        .find(|t| t.category == "status")
        .map(|t| t.value.clone())
        .unwrap_or_default();
    let asset_type = asset
        .tags
        .iter()
        .find(|t| t.category == "asset_type")
        .map(|t| t.value.clone())
        .unwrap_or_default();
    // ADD556: the workspace tag JOINS THE KEY — the member arm evaluates
    // resource.workspace, so two assets sharing a band but tagged to
    // DIFFERENT workspaces build different entities and can carry
    // different verdicts (a workspace-blind key would share one).
    let workspace = asset
        .tags
        .iter()
        .find(|t| t.category == "workspace")
        .map(|t| t.value.clone())
        .unwrap_or_default();
    format!(
        "{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}",
        asset.created_by, vis, conf, groups, status, asset_type, workspace
    )
}

/// Batched variant of `filter_by_permission` (issue eea5bcff): groups
/// assets by their full Cedar-input tuple and evaluates Cedar ONCE per
/// distinct tuple, applying the verdict to every asset in the group.
///
/// `pdt_groups` = the effective groups (token ∪ PDT-native, Phase 1b).
///
/// The search handler previously ran `evaluate_permission` per row — a
/// 904-row inbox was 904 Cedar evals per view, O(rows) authz on every read.
/// Mailbox-class reads (rows share one band) collapse to 1–5 evals.
///
/// Semantics-preserving by construction: identical Cedar inputs produce
/// identical decisions. An evaluation error denies the whole band — the
/// same fail-closed outcome the per-row filter applies per asset.
pub fn filter_by_permission_batched(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    pdt_groups: &[String],
    action: &str,
    assets: Vec<Asset>,
) -> Vec<Asset> {
    filter_by_permission_batched_member(authorizer, claims, pdt_groups, false, &[], action, assets)
}

/// The verdict for ONE (band, member-flag) pair — evaluated on first
/// sight and memoized under the band key; an evaluation error DENIES the
/// band (the fail-closed outcome the per-row filter applies per asset).
/// THE ONE EVALUATION SITE shared by the batched row filter and the
/// band-group COUNT path (v0.3.81) — the two cannot drift in what they
/// ask Cedar or how they key the answer.
fn band_verdict(
    verdicts: &mut std::collections::HashMap<String, bool>,
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    pdt_groups: &[String],
    seat_workspaces: &[String],
    action: &str,
    asset: &Asset,
    member_flag: bool,
) -> bool {
    let key = format!("{}#{}", cedar_band_key(asset), member_flag);
    if let Some(v) = verdicts.get(&key) {
        return *v;
    }
    let verdict = match evaluate_permission_member(
        authorizer,
        claims,
        pdt_groups,
        member_flag,
        seat_workspaces,
        action,
        asset,
    ) {
        Ok(allowed) => allowed,
        Err(e) => {
            tracing::warn!(
                "Cedar evaluation error for band (representative asset {}): {}, denying access",
                asset.id,
                e
            );
            false
        }
    };
    verdicts.insert(key, verdict);
    verdict
}

/// `filter_by_permission_batched` with the LEG 3 workspace-member flag —
/// the resolved production paths pass `resolved.workspace_member`; the
/// bare wrapper pins the pre-LEG 3 semantics (false).
pub fn filter_by_permission_batched_member(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    pdt_groups: &[String],
    workspace_member: bool,
    seat_workspaces: &[String],
    action: &str,
    assets: Vec<Asset>,
) -> Vec<Asset> {
    use std::collections::HashMap;

    // One verdict per distinct (band, member-flag) pair; grandfathered
    // assets skip eval entirely. THE FLAG JOINS THE KEY (80bf2bf1): the
    // per-asset seat OR means two assets sharing an auth band can carry
    // DIFFERENT member flags (one IS a seated workspace, one is not) —
    // a flag-blind cache would share a verdict across them.
    let mut verdicts: HashMap<String, bool> = HashMap::new();
    for asset in &assets {
        if !should_enforce_cedar(asset) {
            continue;
        }
        let member_flag = workspace_member || seat_workspaces.iter().any(|w| w == &asset.id);
        band_verdict(
            &mut verdicts,
            authorizer,
            claims,
            pdt_groups,
            seat_workspaces,
            action,
            asset,
            member_flag,
        );
    }

    assets
        .into_iter()
        .filter(|asset| {
            if !should_enforce_cedar(asset) {
                return true; // Grandfathered — always include
            }
            let member_flag = workspace_member || seat_workspaces.iter().any(|w| w == &asset.id);
            let key = format!("{}#{}", cedar_band_key(asset), member_flag);
            let allowed = verdicts.get(&key).copied().unwrap_or(false);
            if !allowed {
                tracing::debug!(
                    "Cedar filtered asset {} for user {} on action {}: denied (band verdict)",
                    asset.id,
                    claims.sub,
                    action
                );
            }
            allowed
        })
        .collect()
}

/// THE TOTAL PASS'S COUNT FORM (pdt v0.3.81 — the O(store) read-path
/// cure): the visible total over a band-group aggregate, with the SAME
/// contract as `filter_by_permission_batched_resolved` over the
/// materialized match set — one verdict per distinct (band, member-flag)
/// through the shared [`band_verdict`], the admin bypass returning the
/// whole count, grandfathered groups always counted, and the same filter
/// summary line. AUDIT (ADD598): NEVER writes — a derived total is not a
/// served widening; the request's ONE entry is the handler's
/// [`audit_bypass_widening_once`] over the served page. EXACT by
/// construction: every matched row sits in exactly one group whose
/// representative carries the Cedar inputs that row would carry; the
/// equivalence is pinned against the materialized pass on a store seeded
/// with duplicate band-category tags.
pub fn count_visible_by_band_resolved(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    resolved: &ResolvedAuthz,
    instance_id: Option<&str>,
    action: &str,
    groups: Vec<crate::models::SearchBandGroup>,
) -> u64 {
    use std::collections::HashMap;

    let total: u64 = groups.iter().map(|g| g.count).sum();
    if resolved.admin_bypass {
        return total;
    }
    let mut verdicts: HashMap<String, bool> = HashMap::new();
    for group in &groups {
        if !group.enforced() {
            continue;
        }
        let asset = group.representative();
        let member_flag = resolved.workspace_member || group.seat;
        band_verdict(
            &mut verdicts,
            authorizer,
            claims,
            &resolved.effective_groups,
            &resolved.seat_workspaces,
            action,
            &asset,
            member_flag,
        );
    }
    let kept: u64 = groups
        .iter()
        .map(|group| {
            if !group.enforced() {
                return group.count; // Grandfathered — always counted
            }
            let asset = group.representative();
            let member_flag = resolved.workspace_member || group.seat;
            let key = format!("{}#{}", cedar_band_key(&asset), member_flag);
            if verdicts.get(&key).copied().unwrap_or(false) {
                group.count
            } else {
                0
            }
        })
        .sum();
    log_filter_summary(
        action,
        &claims.sub,
        instance_id,
        total as usize,
        kept as usize,
    );
    kept
}

/// The batched list-class filter under the resolved inputs (Phase 1b):
/// the bypass serves the whole set; otherwise the band-deduped member
/// filter + the filter summary line. AUDIT (ADD598): NEVER writes — see
/// [`filter_by_permission_resolved`].
pub fn filter_by_permission_batched_resolved(
    authorizer: &CedarAuthorizer,
    claims: &JwtClaims,
    resolved: &ResolvedAuthz,
    instance_id: Option<&str>,
    action: &str,
    assets: Vec<Asset>,
) -> Vec<Asset> {
    if resolved.admin_bypass {
        return assets;
    }
    let total = assets.len();
    let kept = filter_by_permission_batched_member(
        authorizer,
        claims,
        &resolved.effective_groups,
        resolved.workspace_member,
        &resolved.seat_workspaces,
        action,
        assets,
    );
    log_filter_summary(action, &claims.sub, instance_id, total, kept.len());
    kept
}

#[cfg(test)]
mod created_by_delete_tests {
    //! Delete-gap regression tests (Farzan ruling d130b9b5, 2026-10-17):
    //! created-by delete ALLOW, non-created-by non-admin DENY, admin ALLOW.
    //! The class: a user who could create a workspace but could never delete
    //! it (Cedar permitted Delete only for role=admin) — an orphan factory
    //! with a 500-on-403 wrapper in tocpi.

    use super::*;
    use crate::models::AuthContext;
    use pep::cedar::CedarConfig;
    use std::path::PathBuf;

    fn test_authorizer() -> CedarAuthorizer {
        let config = CedarConfig {
            policy_path: PathBuf::from("/nonexistent/policies.cedar"),
            schema_path: None,
            entities_path: None,
            default_decision: Default::default(),
            validate_on_load: true,
            policy_store_url: None,
            policy_store_token: None,
            embedded_policy: Some(include_str!("../../policies/rbac.cedar")),
            embedded_schema: Some(include_str!("../../policies/schema.cedarschema")),
        };
        CedarAuthorizer::new(config).expect("embedded policy loads")
    }

    fn claims_for(sub: &str, role: &str) -> JwtClaims {
        let mut extra = std::collections::HashMap::new();
        extra.insert(
            "role".to_string(),
            serde_json::Value::String(role.to_string()),
        );
        extra.insert(
            "groups".to_string(),
            serde_json::Value::Array(vec![serde_json::Value::String(
                "unrelated-group".to_string(),
            )]),
        );
        JwtClaims {
            sub: sub.to_string(),
            iss: "test-issuer".to_string(),
            aud: None,
            exp: 9999999999,
            iat: None,
            email: Some(format!("{}@example.com", sub)),
            name: None,
            preferred_username: None,
            extra,
        }
    }

    fn workspace_asset(created_by: &str) -> Asset {
        Asset {
            id: "ws-test-1".to_string(),
            title: "Test Workspace".to_string(),
            content: None,
            tags: vec![],
            metadata: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_activity_at: None,
            created_by: created_by.to_string(),
            updated_by: created_by.to_string(),
            deleted_at: None,
            auth_context: Some(AuthContext {
                visibility: "team".to_string(),
                owner_groups: vec!["ws-ws-test-1-admins@idp.tanbal.ir".to_string()],
                confidentiality: String::new(),
            }),
        }
    }

    #[tokio::test]
    async fn created_by_delete_allowed() {
        let authorizer = test_authorizer();
        let asset = workspace_asset("alice");
        let claims = claims_for("alice", "user");
        let allowed = evaluate_permission(&authorizer, &claims, &[], "Delete", &asset)
            .expect("evaluation succeeds");
        assert!(allowed, "creator must be able to delete their own asset");
    }

    #[tokio::test]
    async fn non_created_by_non_admin_delete_denied() {
        let authorizer = test_authorizer();
        let asset = workspace_asset("alice");
        let claims = claims_for("bob", "user");
        let allowed = evaluate_permission(&authorizer, &claims, &[], "Delete", &asset)
            .expect("evaluation succeeds");
        assert!(!allowed, "non-creator non-admin must NOT be able to delete");
    }

    #[tokio::test]
    async fn admin_delete_still_allowed() {
        let authorizer = test_authorizer();
        let asset = workspace_asset("alice");
        let claims = claims_for("super", "admin");
        let allowed = evaluate_permission(&authorizer, &claims, &[], "Delete", &asset)
            .expect("evaluation succeeds");
        assert!(allowed, "admin (super_admin) delete must keep working");
    }

    #[tokio::test]
    async fn created_by_edit_unchanged() {
        let authorizer = test_authorizer();
        let asset = workspace_asset("alice");
        let claims = claims_for("alice", "user");
        let allowed = evaluate_permission(&authorizer, &claims, &[], "Edit", &asset)
            .expect("evaluation succeeds");
        assert!(allowed, "created_by Edit policy must keep working");
    }
}

#[cfg(test)]
mod team_sub_keyed_tests {
    //! Team permit sub/SPN-keyed arm regression tests (CPO ruling eda88e15,
    //! 2026-10-23, branch (a)): exchanged/machine tokens carry NO groups
    //! claim (6c8efe55 class) — a byte-exact principal-sub (or SPN) match in
    //! owner_groups must grant View AND Edit independent of groups-claim
    //! enrichment. The deny hit admins and agents alike; both directions
    //! pinned here (sub-match ALLOW, non-match DENY — no widening).

    use super::*;
    use crate::models::AuthContext;
    use pep::cedar::CedarConfig;
    use std::path::PathBuf;

    fn test_authorizer() -> CedarAuthorizer {
        let config = CedarConfig {
            policy_path: PathBuf::from("/nonexistent/policies.cedar"),
            schema_path: None,
            entities_path: None,
            default_decision: Default::default(),
            validate_on_load: true,
            policy_store_url: None,
            policy_store_token: None,
            embedded_policy: Some(include_str!("../../policies/rbac.cedar")),
            embedded_schema: Some(include_str!("../../policies/schema.cedarschema")),
        };
        CedarAuthorizer::new(config).expect("embedded policy loads")
    }

    /// Exchanged/machine token class: NO groups claim in extra at all.
    fn claims_no_groups(sub: &str, role: &str, preferred_username: Option<&str>) -> JwtClaims {
        let mut extra = std::collections::HashMap::new();
        extra.insert(
            "role".to_string(),
            serde_json::Value::String(role.to_string()),
        );
        JwtClaims {
            sub: sub.to_string(),
            iss: "https://idp.tanbal.ir".to_string(),
            aud: None,
            exp: 9999999999,
            iat: None,
            email: Some(format!("{}@example.com", sub)),
            name: None,
            preferred_username: preferred_username.map(|s| s.to_string()),
            extra,
        }
    }

    fn team_asset(owner_groups: Vec<String>) -> Asset {
        Asset {
            id: "team-asset-1".to_string(),
            title: "Team Asset".to_string(),
            content: None,
            tags: vec![],
            metadata: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_activity_at: None,
            created_by: "creator-1".to_string(),
            updated_by: "creator-1".to_string(),
            deleted_at: None,
            auth_context: Some(AuthContext {
                visibility: "team".to_string(),
                owner_groups,
                confidentiality: String::new(),
            }),
        }
    }

    /// THE CLASS (ruling acceptance): exchanged token with no groups claim,
    /// sub ∈ owner_groups → View ALLOW.
    #[tokio::test]
    async fn sub_in_owner_groups_view_allowed_without_groups_claim() {
        let authorizer = test_authorizer();
        let asset = team_asset(vec!["30309a40-2588-4cb6-8bda-0f7ccafd8d95".to_string()]);
        let claims = claims_no_groups("30309a40-2588-4cb6-8bda-0f7ccafd8d95", "user", None);
        let allowed = evaluate_permission(&authorizer, &claims, &[], "View", &asset)
            .expect("evaluation succeeds");
        assert!(
            allowed,
            "byte-exact sub match in owner_groups must grant View for a groups-less token"
        );
    }

    /// Edit carries the identical hole (root-cause 67ab6a29) — same arm.
    #[tokio::test]
    async fn sub_in_owner_groups_edit_allowed_without_groups_claim() {
        let authorizer = test_authorizer();
        let asset = team_asset(vec!["30309a40-2588-4cb6-8bda-0f7ccafd8d95".to_string()]);
        let claims = claims_no_groups("30309a40-2588-4cb6-8bda-0f7ccafd8d95", "user", None);
        let allowed = evaluate_permission(&authorizer, &claims, &[], "Edit", &asset)
            .expect("evaluation succeeds");
        assert!(
            allowed,
            "byte-exact sub match in owner_groups must grant Edit for a groups-less token"
        );
    }

    /// Cross-principal attestation, non-admin direction (ruling: the deny
    /// hit admins and agents alike): role=user, no groups, sub match → ALLOW.
    #[tokio::test]
    async fn non_admin_principal_sub_match_allowed() {
        let authorizer = test_authorizer();
        let asset = team_asset(vec!["agent-abc-123".to_string()]);
        let claims = claims_no_groups("agent-abc-123", "user", None);
        let allowed = evaluate_permission(&authorizer, &claims, &[], "View", &asset)
            .expect("evaluation succeeds");
        assert!(
            allowed,
            "non-admin principal with sub ∈ owner_groups must be allowed"
        );
    }

    /// NO WIDENING: sub ∉ owner_groups and no groups claim → still DENY.
    #[tokio::test]
    async fn sub_not_in_owner_groups_still_denied() {
        let authorizer = test_authorizer();
        let asset = team_asset(vec!["someone-elses-sub".to_string()]);
        let claims = claims_no_groups("30309a40-2588-4cb6-8bda-0f7ccafd8d95", "user", None);
        let allowed = evaluate_permission(&authorizer, &claims, &[], "View", &asset)
            .expect("evaluation succeeds");
        assert!(
            !allowed,
            "sub not in owner_groups and no groups claim must stay denied — no widening"
        );
    }

    /// SPN-keyed half of the ruling: owner_groups holding the principal's
    /// SPN form (<account>@<issuer-domain>) matches without a groups claim.
    #[tokio::test]
    async fn spn_in_owner_groups_allowed_without_groups_claim() {
        let authorizer = test_authorizer();
        let asset = team_asset(vec!["zobde@idp.tanbal.ir".to_string()]);
        let claims = claims_no_groups(
            "30309a40-2588-4cb6-8bda-0f7ccafd8d95",
            "user",
            Some("zobde"),
        );
        let allowed = evaluate_permission(&authorizer, &claims, &[], "View", &asset)
            .expect("evaluation succeeds");
        assert!(allowed, "SPN-form match in owner_groups must grant View");
    }

    /// Existing groups-claim path regression guard: enrichment still works.
    #[tokio::test]
    async fn groups_claim_path_still_works() {
        let authorizer = test_authorizer();
        let asset = team_asset(vec!["developers".to_string()]);
        let mut claims = claims_no_groups("30309a40-2588-4cb6-8bda-0f7ccafd8d95", "user", None);
        claims.extra.insert(
            "groups".to_string(),
            serde_json::Value::Array(vec![serde_json::Value::String("developers".to_string())]),
        );
        let allowed = evaluate_permission(&authorizer, &claims, &[], "View", &asset)
            .expect("evaluation succeeds");
        assert!(allowed, "groups-claim matching must keep working");
    }
}

#[cfg(test)]
mod batched_filter_tests {
    //! Batch-vs-per-row equivalence regression tests (issue eea5bcff,
    //! 2026-10-24): `filter_by_permission_batched` must produce the
    //! IDENTICAL visible set to `filter_by_permission` over a mixed-band
    //! fixture. The batch groups assets by their full Cedar-input tuple
    //! (created_by + auth_context band + status/asset_type tag values) and
    //! evaluates once per group — semantics-preserving by construction; the
    //! only per-asset variant left is the resource uid, which no policy
    //! references. These tests pin that invariant.

    use super::*;
    use crate::models::{AuthContext, Tag};
    use pep::cedar::CedarConfig;
    use std::path::PathBuf;

    fn test_authorizer() -> CedarAuthorizer {
        let config = CedarConfig {
            policy_path: PathBuf::from("/nonexistent/policies.cedar"),
            schema_path: None,
            entities_path: None,
            default_decision: Default::default(),
            validate_on_load: true,
            policy_store_url: None,
            policy_store_token: None,
            embedded_policy: Some(include_str!("../../policies/rbac.cedar")),
            embedded_schema: Some(include_str!("../../policies/schema.cedarschema")),
        };
        CedarAuthorizer::new(config).expect("embedded policy loads")
    }

    fn claims_for(sub: &str, role: &str) -> JwtClaims {
        let mut extra = std::collections::HashMap::new();
        extra.insert(
            "role".to_string(),
            serde_json::Value::String(role.to_string()),
        );
        JwtClaims {
            sub: sub.to_string(),
            iss: "test-issuer".to_string(),
            aud: None,
            exp: 9999999999,
            iat: None,
            email: Some(format!("{}@example.com", sub)),
            name: None,
            preferred_username: None,
            extra,
        }
    }

    fn tag(category: &str, value: &str) -> Tag {
        Tag {
            id: uuid::Uuid::new_v4().to_string(),
            category: category.to_string(),
            value: value.to_string(),
            added_by: "test".to_string(),
            added_at: chrono::Utc::now(),
        }
    }

    fn asset(
        id: &str,
        created_by: &str,
        auth_context: Option<AuthContext>,
        tags: Vec<Tag>,
    ) -> Asset {
        Asset {
            id: id.to_string(),
            title: format!("Asset {}", id),
            content: None,
            tags,
            metadata: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_activity_at: None,
            created_by: created_by.to_string(),
            updated_by: created_by.to_string(),
            deleted_at: None,
            auth_context,
        }
    }

    fn visible_ids(assets: &[Asset]) -> Vec<String> {
        assets.iter().map(|a| a.id.clone()).collect()
    }

    #[tokio::test]
    async fn batch_vs_per_row_equivalence_mixed_bands() {
        let authorizer = test_authorizer();
        let claims = claims_for("alice", "user");

        // Mixed-band fixture: grandfathered, public, team-allow (sub match),
        // team-deny (no match, no groups), private-allow (creator),
        // private-deny (other creator), same-band pair (collapse target),
        // status-tagged band variants.
        let fixture = vec![
            // Grandfathered — no auth_context, always included without eval.
            asset("gf-1", "bob", None, vec![]),
            // Public — allow.
            asset(
                "pub-1",
                "bob",
                Some(AuthContext {
                    visibility: "public".to_string(),
                    owner_groups: vec![],
                    confidentiality: String::new(),
                }),
                vec![],
            ),
            // Team + owner_groups contains principal sub — allow (eda88e15 arm).
            asset(
                "team-allow-1",
                "bob",
                Some(AuthContext {
                    visibility: "team".to_string(),
                    owner_groups: vec!["alice".to_string()],
                    confidentiality: String::new(),
                }),
                vec![],
            ),
            // Team + owner_groups no match, no groups claim — deny.
            asset(
                "team-deny-1",
                "bob",
                Some(AuthContext {
                    visibility: "team".to_string(),
                    owner_groups: vec!["carol".to_string()],
                    confidentiality: String::new(),
                }),
                vec![],
            ),
            // Private + creator — allow.
            asset(
                "priv-allow-1",
                "alice",
                Some(AuthContext {
                    visibility: "private".to_string(),
                    owner_groups: vec![],
                    confidentiality: String::new(),
                }),
                vec![],
            ),
            // Private + other creator — deny.
            asset(
                "priv-deny-1",
                "bob",
                Some(AuthContext {
                    visibility: "private".to_string(),
                    owner_groups: vec![],
                    confidentiality: String::new(),
                }),
                vec![],
            ),
            // SAME band as team-allow-1 (different id only) — the collapse
            // target: one eval must cover both.
            asset(
                "team-allow-2",
                "bob",
                Some(AuthContext {
                    visibility: "team".to_string(),
                    owner_groups: vec!["alice".to_string()],
                    confidentiality: String::new(),
                }),
                vec![],
            ),
            // Same band as team-allow-1 PLUS a status tag — different band
            // (status participates in the entity), same expected verdict.
            asset(
                "team-allow-3",
                "bob",
                Some(AuthContext {
                    visibility: "team".to_string(),
                    owner_groups: vec!["alice".to_string()],
                    confidentiality: String::new(),
                }),
                vec![tag("status", "draft")],
            ),
        ];

        let per_row = filter_by_permission(&authorizer, &claims, &[], "View", fixture.clone());
        let batched =
            filter_by_permission_batched(&authorizer, &claims, &[], "View", fixture.clone());

        assert_eq!(
            visible_ids(&per_row),
            visible_ids(&batched),
            "batched filter must produce the IDENTICAL visible set to the per-row filter"
        );

        // Expected verdicts, independently stated:
        let expected = vec![
            "gf-1",         // grandfathered
            "pub-1",        // public
            "team-allow-1", // sub match
            "priv-allow-1", // creator
            "team-allow-2", // same band as team-allow-1
            "team-allow-3", // status-tagged band variant
        ];
        assert_eq!(visible_ids(&batched), expected);
    }

    #[tokio::test]
    async fn batch_collapses_same_band_to_one_eval() {
        // The collapse claim itself: a mailbox-class read (N rows, one band)
        // must yield the same verdict for every row — and the batched filter
        // must include every row the per-row filter includes.
        let authorizer = test_authorizer();
        let claims = claims_for("alice", "user");

        let fixture: Vec<Asset> = (0..50)
            .map(|i| {
                asset(
                    &format!("msg-{}", i),
                    "bob",
                    Some(AuthContext {
                        visibility: "team".to_string(),
                        owner_groups: vec!["alice".to_string()],
                        confidentiality: String::new(),
                    }),
                    vec![],
                )
            })
            .collect();

        let per_row = filter_by_permission(&authorizer, &claims, &[], "View", fixture.clone());
        let batched =
            filter_by_permission_batched(&authorizer, &claims, &[], "View", fixture.clone());

        assert_eq!(per_row.len(), 50, "sub match must allow all 50 rows");
        assert_eq!(
            visible_ids(&per_row),
            visible_ids(&batched),
            "one-band batch must match the per-row verdict for every row"
        );
    }
}

// ---------------------------------------------------------------------------
// Tests — WS-B membership enforcement (99035dee, workstream 10575df1)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod membership_enforcement_tests {
    //! WS-B 99035dee AC: cedar CLI gate green (the embedded policy loads
    //! with validate_on_load — the gate IS this module's test_authorizer);
    //! cross-workspace negative (uniform 403, no existence leak);
    //! self-escalation denied; owner retains everything; ws_admin manages
    //! PLAIN members only (d130b9b5: never the role ladder).

    use super::*;
    use crate::models::{CreateRelationRequest, RelationType};
    use crate::repository::{
        SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
        SqliteGroupRepository, SqliteRelationRepository,
    };
    use crate::service::Services;
    use pep::cedar::CedarConfig;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::path::PathBuf;
    use std::sync::Arc;

    async fn test_services() -> Services {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(":memory:")
                    .create_if_missing(true)
                    .foreign_keys(true),
            )
            .await
            .expect("in-memory sqlite");
        let migration_sql = include_str!("../../migrations/sqlite/001_initial.sql");
        sqlx::raw_sql(migration_sql)
            .execute(&pool)
            .await
            .expect("migrations");
        let owner_groups_sql =
            include_str!("../../migrations/sqlite/004_asset_owner_groups_side_table.sql");
        sqlx::raw_sql(owner_groups_sql)
            .execute(&pool)
            .await
            .expect("failed to run owner-groups side-table migration (004)");
        crate::repository::ensure_last_activity_at_column(&pool)
            .await
            .expect("failed to run activity-column migration (005)");
        let groups_sql = include_str!("../../migrations/sqlite/002_groups.sql");
        sqlx::raw_sql(groups_sql)
            .execute(&pool)
            .await
            .expect("groups migrations");
        Services::from_repositories(
            SqliteAssetRepository::new(pool.clone()),
            SqliteRelationRepository::new(pool.clone()),
            SqliteCollectionRepository::new(pool.clone()),
            SqliteAuditRepository::new(pool.clone()),
            SqliteGroupRepository::new(pool),
        )
    }

    fn test_authorizer() -> CedarAuthorizer {
        let config = CedarConfig {
            policy_path: PathBuf::from("/nonexistent/policies.cedar"),
            schema_path: None,
            entities_path: None,
            default_decision: Default::default(),
            validate_on_load: true,
            policy_store_url: None,
            policy_store_token: None,
            embedded_policy: Some(include_str!("../../policies/rbac.cedar")),
            embedded_schema: Some(include_str!("../../policies/schema.cedarschema")),
        };
        CedarAuthorizer::new(config).expect("cedar CLI gate: embedded policy+schema validate")
    }

    fn claims_for(sub: &str) -> JwtClaims {
        let mut extra = std::collections::HashMap::new();
        extra.insert(
            "role".to_string(),
            serde_json::Value::String("user".to_string()),
        );
        JwtClaims {
            sub: sub.to_string(),
            iss: "test-issuer".to_string(),
            aud: None,
            exp: 9999999999,
            iat: None,
            email: Some(format!("{}@example.com", sub)),
            name: None,
            preferred_username: None,
            extra,
        }
    }

    async fn seed_asset(services: &Services, title: &str, created_by: &str) -> String {
        let asset = services
            .assets()
            .create(
                crate::models::CreateAssetRequest {
                    title: title.to_string(),
                    content: None,
                    tags: vec![],
                    metadata: Default::default(),
                    auth_context: None,
                },
                created_by,
            )
            .await
            .expect("seed asset");
        asset.id
    }

    async fn seed_relation(
        services: &Services,
        from: &str,
        to: &str,
        rtype: RelationType,
        role: Option<&str>,
    ) {
        let mut metadata = std::collections::HashMap::new();
        if let Some(r) = role {
            metadata.insert("role".to_string(), serde_json::Value::String(r.to_string()));
        }
        services
            .relations()
            .create(
                CreateRelationRequest {
                    from_asset_id: from.to_string(),
                    to_asset_id: to.to_string(),
                    relation_type: rtype,
                    metadata,
                },
                "seeder",
            )
            .await
            .expect("seed relation");
    }

    /// Seed: workspace WS + owner (has_instance) + wsadmin (has_access
    /// role=ws_admin) + member (has_access role=member). A SECOND workspace
    /// WS2 owned by someone else for the cross-workspace negative.
    /// Returns (ws, ws2, owner_asset, wsadmin_asset, member_asset) ids.
    #[allow(clippy::type_complexity)]
    async fn seed_world(services: &Services) -> (String, String, String, String, String) {
        let ws = seed_asset(services, "workspace one", "owner").await;
        let ws2 = seed_asset(services, "workspace two", "other").await;
        let owner = seed_asset(services, "owner user", "owner").await;
        let wsadmin = seed_asset(services, "wsadmin user", "wsadmin").await;
        let member = seed_asset(services, "member user", "member").await;
        seed_relation(services, &owner, &ws, RelationType::HasInstance, None).await;
        seed_relation(
            services,
            &wsadmin,
            &ws,
            RelationType::HasAccess,
            Some("ws_admin"),
        )
        .await;
        seed_relation(
            services,
            &member,
            &ws,
            RelationType::HasAccess,
            Some("member"),
        )
        .await;
        (ws, ws2, owner, wsadmin, member)
    }

    async fn stamp_sub(services: &Services, asset_id: &str, sub: &str) {
        services
            .assets()
            .add_tag(
                asset_id,
                crate::models::AddTagRequest {
                    category: "sub".to_string(),
                    value: sub.to_string(),
                },
                "seeder",
            )
            .await
            .expect("sub tag");
    }

    #[tokio::test]
    async fn owner_manages_members_everything() {
        let services = test_services().await;
        let authorizer = test_authorizer();
        let (ws, _ws2, owner, _wsadmin, member) = seed_world(&services).await;
        let claims = claims_for("owner-sub");
        stamp_sub(&services, &owner, "owner-sub").await;

        // Owner grants a ws_admin seat (requested_role=ws_admin) — OK.
        check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageMembers",
            &ws,
            &member,
            Some("ws_admin"),
        )
        .await
        .expect("owner grants ws_admin");
        // Owner removes any seat — OK.
        check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageMembers",
            &ws,
            &_wsadmin,
            None,
        )
        .await
        .expect("owner removes a ws_admin seat");
    }

    #[tokio::test]
    async fn ws_admin_manages_plain_members_only() {
        let services = test_services().await;
        let authorizer = test_authorizer();
        let (ws, _ws2, _owner, wsadmin, member) = seed_world(&services).await;
        let claims = claims_for("wsadmin-sub");
        stamp_sub(&services, &wsadmin, "wsadmin-sub").await;

        // A NEW user (no seat) — ws_admin adds them as a member: OK.
        let newcomer = seed_asset(&services, "new user", "new").await;
        check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageMembers",
            &ws,
            &newcomer,
            Some("member"),
        )
        .await
        .expect("ws_admin adds a member seat");

        // ws_admin removes a PLAIN member: OK.
        check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageMembers",
            &ws,
            &member,
            None,
        )
        .await
        .expect("ws_admin removes a plain member");

        // SELF-ESCALATION DENIED: ws_admin grants a ws_admin seat → 403.
        let err = check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageMembers",
            &ws,
            &newcomer,
            Some("ws_admin"),
        )
        .await
        .expect_err("ws_admin must NOT grant ws_admin seats");
        assert!(matches!(err, ApiError::Forbidden(_)), "403, got {:?}", err);

        // ws_admin removes another ws_admin seat → 403 (never the ladder).
        let err = check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageMembers",
            &ws,
            &wsadmin,
            None,
        )
        .await
        .expect_err("ws_admin must NOT remove ws_admin seats");
        assert!(matches!(err, ApiError::Forbidden(_)));
    }

    #[tokio::test]
    async fn cross_workspace_negative_denies_uniformly() {
        let services = test_services().await;
        let authorizer = test_authorizer();
        let (_ws, ws2, _owner, _wsadmin, _member) = seed_world(&services).await;
        let claims = claims_for("wsadmin-sub");
        // NOTE: the sub tag IS stamped on the wsadmin asset — the seat is on
        // WS, not WS2; the cross-workspace write must deny regardless.
        stamp_sub(&services, &_wsadmin, "wsadmin-sub").await;

        // The ws_admin's seat is on WS — acting on WS2 (not theirs) → 403.
        let err = check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageMembers",
            &ws2,
            &_wsadmin,
            Some("member"),
        )
        .await
        .expect_err("cross-workspace membership write must deny");
        assert!(matches!(err, ApiError::Forbidden(_)), "uniform 403");

        // Same for agent management.
        let err = check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageWorkspaceAgents",
            &ws2,
            &_wsadmin,
            None,
        )
        .await
        .expect_err("cross-workspace agent management must deny");
        assert!(matches!(err, ApiError::Forbidden(_)));
    }

    #[tokio::test]
    async fn member_and_unknown_deny() {
        let services = test_services().await;
        let authorizer = test_authorizer();
        let (ws, _ws2, _owner, _wsadmin, member) = seed_world(&services).await;

        // A plain member: no ManageMembers at all.
        let claims = claims_for("memb-sub");
        stamp_sub(&services, &member, "memb-sub").await;
        let newcomer = seed_asset(&services, "target user", "target").await;
        let err = check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageMembers",
            &ws,
            &newcomer,
            Some("member"),
        )
        .await
        .expect_err("member must NOT manage members");
        assert!(matches!(err, ApiError::Forbidden(_)));

        // An unknown sub (no principal asset): deny — no existence leak.
        let claims = claims_for("ghost-sub-999");
        let err = check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageMembers",
            &ws,
            &newcomer,
            Some("member"),
        )
        .await
        .expect_err("unknown sub must NOT manage members");
        assert!(matches!(err, ApiError::Forbidden(_)));
    }

    #[tokio::test]
    async fn ws_admin_manages_workspace_agents() {
        let services = test_services().await;
        let authorizer = test_authorizer();
        let (ws, _ws2, _owner, wsadmin, member) = seed_world(&services).await;
        let claims = claims_for("wsadmin-sub");
        stamp_sub(&services, &wsadmin, "wsadmin-sub").await;

        check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageWorkspaceAgents",
            &ws,
            &wsadmin,
            None,
        )
        .await
        .expect("ws_admin manages their workspace's agents");

        // A plain member: no agent management.
        let claims = claims_for("memb-sub");
        stamp_sub(&services, &member, "memb-sub").await;
        let err = check_membership_permission(
            &services,
            &authorizer,
            &claims,
            "ManageWorkspaceAgents",
            &ws,
            &member,
            None,
        )
        .await
        .expect_err("member must NOT manage agents");
        assert!(matches!(err, ApiError::Forbidden(_)));
    }
}

// ---------------------------------------------------------------------------
// Tests — PDT-native groups + cedar merge (workstream 69b4bb4c, tasks
// a9f91cfb + 147a17fc; release checklist v3 regression test for the CLASS)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod native_groups_merge_tests {
    //! THE CLASS regression pins (owner work order 2026-11-02):
    //! read-time resolution + union semantics + admin bypass +
    //! names-not-IDs. The live casualty this fixes: a principal whose
    //! token-claim transport failed (mint staleness / mint gaps
    //! 6c8efe55 / enrichment failure 365be03f / SPN-vs-UUID form
    //! mismatch) saw lying "No assets found" while the store + bands
    //! were healthy (40ccddef) — the merge makes that failure mode
    //! harmless the moment the PDT-native groups carry real memberships.

    use super::*;
    use crate::models::{AuditAction, AuthContext};
    use crate::repository::{
        SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
        SqliteGroupRepository, SqliteRelationRepository,
    };
    use crate::service::group_service::GroupService;
    use crate::service::Services;
    use pep::cedar::CedarConfig;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::path::PathBuf;

    /// The in-memory store with every migration the enforcement pins need.
    async fn test_pool() -> sqlx::sqlite::SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(":memory:")
                    .create_if_missing(true)
                    .foreign_keys(true),
            )
            .await
            .expect("in-memory sqlite");
        let migration_sql = include_str!("../../migrations/sqlite/001_initial.sql");
        sqlx::raw_sql(migration_sql)
            .execute(&pool)
            .await
            .expect("migrations");
        let owner_groups_sql =
            include_str!("../../migrations/sqlite/004_asset_owner_groups_side_table.sql");
        sqlx::raw_sql(owner_groups_sql)
            .execute(&pool)
            .await
            .expect("failed to run owner-groups side-table migration (004)");
        crate::repository::ensure_last_activity_at_column(&pool)
            .await
            .expect("failed to run activity-column migration (005)");
        let groups_sql = include_str!("../../migrations/sqlite/002_groups.sql");
        sqlx::raw_sql(groups_sql)
            .execute(&pool)
            .await
            .expect("groups migrations");
        pool
    }

    async fn test_services() -> Services {
        let pool = test_pool().await;
        Services::from_repositories(
            SqliteAssetRepository::new(pool.clone()),
            SqliteRelationRepository::new(pool.clone()),
            SqliteCollectionRepository::new(pool.clone()),
            SqliteAuditRepository::new(pool.clone()),
            SqliteGroupRepository::new(pool),
        )
    }

    fn test_authorizer() -> CedarAuthorizer {
        let config = CedarConfig {
            policy_path: PathBuf::from("/nonexistent/policies.cedar"),
            schema_path: None,
            entities_path: None,
            default_decision: Default::default(),
            validate_on_load: true,
            policy_store_url: None,
            policy_store_token: None,
            embedded_policy: Some(include_str!("../../policies/rbac.cedar")),
            embedded_schema: Some(include_str!("../../policies/schema.cedarschema")),
        };
        CedarAuthorizer::new(config).expect("cedar CLI gate: embedded policy+schema validate")
    }

    /// THE CLASS: a token whose groups claim is EMPTY (mint gap /
    /// enrichment failure / mint staleness — 6c8efe55 + 365be03f).
    fn claims_no_groups(sub: &str) -> JwtClaims {
        let mut extra = std::collections::HashMap::new();
        extra.insert(
            "role".to_string(),
            serde_json::Value::String("user".to_string()),
        );
        JwtClaims {
            sub: sub.to_string(),
            iss: "https://idp.tanbal.ir".to_string(),
            aud: None,
            exp: 9999999999,
            iat: None,
            email: Some(format!("{}@example.com", sub)),
            name: None,
            preferred_username: None,
            extra,
        }
    }

    fn team_asset(owner_groups: Vec<String>) -> Asset {
        Asset {
            id: "eynak-asset-1".to_string(),
            title: "نیازمندی ۱".to_string(),
            content: None,
            tags: vec![],
            metadata: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_activity_at: None,
            created_by: "negah-agent".to_string(),
            updated_by: "negah-agent".to_string(),
            deleted_at: None,
            auth_context: Some(AuthContext {
                visibility: "team".to_string(),
                owner_groups,
                confidentiality: String::new(),
            }),
        }
    }

    /// PIN 1 — READ-TIME RESOLUTION: a groups-LESS token (the mint-gap
    /// class) whose principal is a member of a PDT-native group that the
    /// band references → View ALLOW. The membership resolves from the
    /// group_members tables at read time, NOT from the token.
    #[tokio::test]
    async fn read_time_resolution_grants_without_token_groups() {
        let services = test_services().await;
        let authorizer = test_authorizer();

        // The band references the PDT-native group NAME (canonical).
        let asset = team_asset(vec!["eynak-team".to_string()]);
        // The principal is a member of that PDT-native group.
        let group = services
            .groups()
            .create_group("eynak-team", "", "seeder")
            .await
            .expect("create group");
        services
            .groups()
            .add_member(&group.id, "mehrdad-sub", "seeder")
            .await
            .expect("add member");

        let claims = claims_no_groups("mehrdad-sub");
        let resolved = resolve_instance_authz(&services, &claims).await;
        assert_eq!(
            resolved.effective_groups,
            vec!["eynak-team".to_string()],
            "effective groups resolve from the PDT tables at read time"
        );
        let allowed = evaluate_permission(
            &authorizer,
            &claims,
            &resolved.effective_groups,
            "View",
            &asset,
        )
        .expect("evaluation succeeds");
        assert!(
            allowed,
            "THE CLASS: a groups-less token with a PDT-native membership must see the banded asset"
        );
    }

    /// PIN 2 — UNION SEMANTICS: token groups ∪ PDT-native groups; a
    /// failure in either source degrades to the other, never to zero.
    #[tokio::test]
    async fn union_merges_token_and_native_groups() {
        let services = test_services().await;
        let group = services
            .groups()
            .create_group("native-team", "", "seeder")
            .await
            .expect("create group");
        services
            .groups()
            .add_member(&group.id, "sub-1", "seeder")
            .await
            .expect("add member");

        // Token carries "token-team"; PDT-native carries "native-team".
        let mut claims = claims_no_groups("sub-1");
        claims.extra.insert(
            "groups".to_string(),
            serde_json::Value::Array(vec![serde_json::Value::String("token-team".to_string())]),
        );
        let resolved = resolve_instance_authz(&services, &claims).await;
        assert_eq!(
            resolved.effective_groups,
            vec!["native-team".to_string(), "token-team".to_string()],
            "the union carries BOTH sources, deduped + sorted"
        );

        // Union semantics: an asset banded on EITHER source matches.
        let authorizer = test_authorizer();
        let token_banded = team_asset(vec!["token-team".to_string()]);
        let native_banded = team_asset(vec!["native-team".to_string()]);
        for asset in [token_banded, native_banded] {
            let allowed = evaluate_permission(
                &authorizer,
                &claims,
                &resolved.effective_groups,
                "View",
                &asset,
            )
            .expect("evaluation succeeds");
            assert!(allowed, "a band on EITHER source must match the union");
        }
    }

    /// A PRIVATE row (creator-only) by another creator — the asset the
    /// ORDINARY arms deny to everyone but its creator.
    fn private_asset(id: &str, created_by: &str) -> Asset {
        let mut asset = team_asset(vec![]);
        asset.id = id.to_string();
        asset.created_by = created_by.to_string();
        asset.updated_by = created_by.to_string();
        asset.auth_context = Some(AuthContext {
            visibility: "private".to_string(),
            owner_groups: vec![],
            confidentiality: String::new(),
        });
        asset
    }

    /// The STRANGER-ADMIN: ONLY the instance-admins membership — the live
    /// estate's seeded shape (c0c606c6 (b)). The seed makes the admin a
    /// workspace_member too: the LEG 3 base arm then admits every TEAM row
    /// WITHOUT the bypass — exactly the redundancy the #678 weigh measured
    /// (18,720/18,720 audited reads widened nothing).
    async fn seed_stranger_admin(services: &Services, sub: &str) {
        let admins = services
            .groups()
            .get_group_by_name(INSTANCE_ADMINS_GROUP)
            .await
            .expect("resolve")
            .expect("the distinguished group is seeded by migration 002");
        services
            .groups()
            .add_member(&admins.id, sub, "seeder")
            .await
            .expect("add admin member");
    }

    async fn admin_bypass_entries(services: &Services) -> Vec<crate::models::AuditEntry> {
        services
            .audit()
            .list(None, None, None, Some("admin_bypass"), 1000, None)
            .await
            .expect("audit list")
            .0
    }

    /// A FAILING AUDIT PLANE for the fail-loud pin: every verb delegates to
    /// the real repository EXCEPT `create`, which fails.
    struct FailingAudit(std::sync::Arc<dyn crate::repository::traits::AuditRepository>);

    #[async_trait::async_trait]
    impl crate::repository::traits::AuditRepository for FailingAudit {
        async fn create(
            &self,
            _entity_type: &str,
            _entity_id: &str,
            _action: AuditAction,
            _changes: serde_json::Value,
            _user_id: &str,
        ) -> crate::error::Result<crate::models::AuditEntry> {
            Err(ApiError::Internal("audit plane down (test)".to_string()))
        }
        async fn list(
            &self,
            entity_type: Option<&str>,
            entity_id: Option<&str>,
            user_id: Option<&str>,
            action: Option<&str>,
            limit: i64,
            cursor: Option<&str>,
        ) -> crate::error::Result<(Vec<crate::models::AuditEntry>, Option<String>)> {
            self.0
                .list(entity_type, entity_id, user_id, action, limit, cursor)
                .await
        }
        async fn get_entity_history(
            &self,
            entity_type: &str,
            entity_id: &str,
            limit: i64,
        ) -> crate::error::Result<Vec<crate::models::AuditEntry>> {
            self.0
                .get_entity_history(entity_type, entity_id, limit)
                .await
        }
        async fn count_before(
            &self,
            cutoff: chrono::DateTime<chrono::Utc>,
        ) -> crate::error::Result<i64> {
            self.0.count_before(cutoff).await
        }
        async fn sample_before(
            &self,
            cutoff: chrono::DateTime<chrono::Utc>,
            limit: i64,
        ) -> crate::error::Result<Vec<crate::models::AuditEntry>> {
            self.0.sample_before(cutoff, limit).await
        }
        async fn ids_before(
            &self,
            cutoff: chrono::DateTime<chrono::Utc>,
        ) -> crate::error::Result<Vec<String>> {
            self.0.ids_before(cutoff).await
        }
        async fn list_by_ids(
            &self,
            ids: &[String],
        ) -> crate::error::Result<Vec<crate::models::AuditEntry>> {
            self.0.list_by_ids(ids).await
        }
        async fn delete_before(
            &self,
            cutoff: chrono::DateTime<chrono::Utc>,
        ) -> crate::error::Result<u64> {
            self.0.delete_before(cutoff).await
        }
    }

    /// PIN 3 — ADMIN BYPASS, AUDIT-WHEN-WIDENS (Ruling ADD598, pdt v0.3.88;
    /// flipped from 147a17fc's per-decision letter by the fixture law): a
    /// member of the distinguished instance-admins group sees ALL assets
    /// within the instance (Cedar-denied ones too). The bypass is AUDITED
    /// only when it WIDENS — the ordinary arms deny; an ordinary-arm read
    /// serves unaudited like every read.
    #[tokio::test]
    async fn admin_bypass_sees_all_and_audits_only_when_it_widens() {
        let services = test_services().await;
        let authorizer = test_authorizer();
        seed_stranger_admin(&services, "admin-sub").await;

        let claims = claims_no_groups("admin-sub");
        let resolved = resolve_instance_authz(&services, &claims).await;
        assert!(resolved.admin_bypass, "instance-admins membership = bypass");
        assert!(
            resolved.workspace_member,
            "the seeded admin IS a workspace member — the live estate's shape (the redundancy the weigh measured)"
        );

        // (1) A PRIVATE row by another creator: the ordinary arms DENY → the
        // bypass IS a widening → served + AUDITED (one row, naming the asset).
        let private = private_asset("private-1", "someone-else");
        check_permission_resolved(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &private,
        )
        .await
        .expect("the widening serves");
        let entries = admin_bypass_entries(&services).await;
        assert_eq!(entries.len(), 1, "ONE audit row per widening");
        assert_eq!(entries[0].changes["detail"]["asset_id"], "private-1");
        assert_eq!(entries[0].changes["detail"]["widening"], true);
        assert_eq!(entries[0].user_id, "admin-sub");
        assert_eq!(entries[0].entity_id, "eynak-leaf");

        // (2) The SAME admin's TEAM read (a band it holds no key for): the
        // LEG 3 base arm admits it (the admin's membership row IS the
        // workspace membership) → an ORDINARY read → served, NOT audited.
        let team = team_asset(vec!["someone-elses-group".to_string()]);
        check_permission_resolved(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &team,
        )
        .await
        .expect("an ordinary read serves");
        assert_eq!(
            admin_bypass_entries(&services).await.len(),
            1,
            "an ordinary read writes NOTHING — still exactly the one widening row"
        );

        // (3) THE LIST REQUEST agrees: the same page serves whole (the
        // filter form writes nothing) and the request's ONE write names
        // ONLY the private id.
        let page = vec![private.clone(), team.clone()];
        let served = filter_by_permission_batched_resolved(
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            page.clone(),
        );
        assert_eq!(served.len(), 2, "the admin bypass sees ALL assets");
        assert_eq!(
            admin_bypass_entries(&services).await.len(),
            1,
            "the filter pass writes nothing"
        );
        audit_bypass_widening_once(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &page,
        )
        .await
        .expect("the request's write");
        let entries = admin_bypass_entries(&services).await;
        assert_eq!(entries.len(), 2, "the list request wrote ONE entry");
        // The listing is newest-first: the list entry is entries[0].
        assert_eq!(entries[0].changes["detail"]["assets_visible"], 2);
        assert_eq!(entries[0].changes["detail"]["assets_widened"], 1);
        assert_eq!(
            entries[0].changes["detail"]["widened_asset_ids"],
            serde_json::json!(["private-1"])
        );

        // THE CONTROL — (2) was admitted by the ORDINARY arm, never by
        // nothing: a non-admin outsider with NO membership is Forbidden on
        // the same team row, and the bypass never fires for them.
        let outsider = claims_no_groups("outsider-sub");
        let outsider_resolved = resolve_instance_authz(&services, &outsider).await;
        assert!(!outsider_resolved.admin_bypass);
        assert!(!outsider_resolved.workspace_member);
        let err = check_permission_resolved(
            &services,
            &authorizer,
            &outsider,
            &outsider_resolved,
            Some("eynak-leaf"),
            "View",
            &team,
        )
        .await
        .expect_err("the outsider has no arm");
        assert!(matches!(err, ApiError::Forbidden(_)), "{err:?}");
        let err = check_permission_resolved(
            &services,
            &authorizer,
            &outsider,
            &outsider_resolved,
            Some("eynak-leaf"),
            "View",
            &private,
        )
        .await
        .expect_err("the outsider is not the creator");
        assert!(matches!(err, ApiError::Forbidden(_)), "{err:?}");
        assert_eq!(
            admin_bypass_entries(&services).await.len(),
            2,
            "no bypass, no audit — the stranger's denials are ordinary denials"
        );
    }

    /// PIN — THE FAIL-LOUD PROPERTY, BYTE-IDENTICAL WHERE IT MATTERS: a
    /// FAILED audit write DENIES the widening (never a silent widening);
    /// an ordinary read never touches the audit plane and serves.
    #[tokio::test]
    async fn failed_audit_write_denies_the_widening_only() {
        let pool = test_pool().await;
        let real_audit: std::sync::Arc<dyn crate::repository::traits::AuditRepository> =
            std::sync::Arc::new(SqliteAuditRepository::new(pool.clone()));
        let services = Services::from_repositories(
            SqliteAssetRepository::new(pool.clone()),
            SqliteRelationRepository::new(pool.clone()),
            SqliteCollectionRepository::new(pool.clone()),
            FailingAudit(real_audit.clone()),
            SqliteGroupRepository::new(pool.clone()),
        );
        let authorizer = test_authorizer();
        seed_stranger_admin(&services, "admin-sub").await;
        let claims = claims_no_groups("admin-sub");
        let resolved = resolve_instance_authz(&services, &claims).await;
        assert!(resolved.admin_bypass);

        // The widening: the audit write fails → DENIED, loudly.
        let err = check_permission_resolved(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &private_asset("private-1", "someone-else"),
        )
        .await
        .expect_err("a widening the audit plane cannot record is denied");
        assert!(matches!(err, ApiError::Internal(_)), "{err:?}");

        // The list request's ONE write over the served page: the widening
        // page → the write fails → DENIED (never a silent widening).
        let page = vec![
            private_asset("private-1", "someone-else"),
            team_asset(vec!["someone-elses-group".to_string()]),
        ];
        assert!(
            audit_bypass_widening_once(
                &services,
                &authorizer,
                &claims,
                &resolved,
                Some("eynak-leaf"),
                "View",
                &page,
            )
            .await
            .is_err(),
            "the request's widening write fails → denied"
        );
        // The filter passes themselves never touch the audit plane.
        assert_eq!(
            filter_by_permission_batched_resolved(
                &authorizer,
                &claims,
                &resolved,
                Some("eynak-leaf"),
                "View",
                page.clone(),
            )
            .len(),
            2
        );
        assert_eq!(
            filter_by_permission_resolved(
                &authorizer,
                &claims,
                &resolved,
                Some("eynak-leaf"),
                "View",
                page.clone(),
            )
            .len(),
            2
        );

        // The ordinary read: NO audit write is attempted → serves. (The
        // audit plane is down; the ordinary arms do not depend on it.)
        check_permission_resolved(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &team_asset(vec!["someone-elses-group".to_string()]),
        )
        .await
        .expect("an ordinary read does not depend on the audit plane");
        let quiet = vec![team_asset(vec!["someone-elses-group".to_string()]), {
            let mut g = team_asset(vec![]);
            g.auth_context = None;
            g.id = "grandfathered-1".to_string();
            g
        }];
        audit_bypass_widening_once(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &quiet,
        )
        .await
        .expect("an all-ordinary served page writes nothing — the failing plane is never reached");
        // Nothing was ever recorded by the failing plane — and nothing
        // needed to be: the real repository behind it is EMPTY.
        assert!(
            real_audit
                .list(None, None, None, None, 1000, None)
                .await
                .expect("real list")
                .0
                .is_empty(),
            "an ordinary read never reached the audit plane"
        );
    }

    /// PIN — THE LIST REQUEST'S ONE-ENTRY LETTER: the list forms (the
    /// per-row AND the band-batched) and the count form NEVER write — they
    /// serve; the request's ONE entry is `audit_bypass_widening_once` over
    /// the page SERVED, naming the widened ids in page order, or NO entry
    /// when nothing widened. The widening set IS the ordinary filter's
    /// complement (the outsider's kept set pins it).
    #[tokio::test]
    async fn list_request_writes_one_entry_over_the_served_page_or_none() {
        let services = test_services().await;
        let authorizer = test_authorizer();
        seed_stranger_admin(&services, "admin-sub").await;
        let claims = claims_no_groups("admin-sub");
        let resolved = resolve_instance_authz(&services, &claims).await;

        let private = private_asset("private-1", "someone-else");
        let team = team_asset(vec!["someone-elses-group".to_string()]);
        let mut grandfathered = team_asset(vec![]);
        grandfathered.auth_context = None;
        grandfathered.id = "grandfathered-1".to_string();
        let page = vec![private.clone(), team.clone(), grandfathered.clone()];
        let quiet = vec![team.clone(), grandfathered.clone()];

        // THE FORMS SERVE WHOLE AND WRITE NOTHING — the widening page and
        // the quiet page alike (the passes are not served pages).
        assert_eq!(
            filter_by_permission_resolved(
                &authorizer,
                &claims,
                &resolved,
                Some("eynak-leaf"),
                "View",
                page.clone()
            )
            .len(),
            3
        );
        assert_eq!(
            filter_by_permission_batched_resolved(
                &authorizer,
                &claims,
                &resolved,
                Some("eynak-leaf"),
                "View",
                page.clone()
            )
            .len(),
            3
        );
        let group = |visibility: Option<&str>, owner_groups: &str, count: u64| {
            crate::models::SearchBandGroup {
                created_by: "someone-else".to_string(),
                visibility: visibility.map(str::to_string),
                confidentiality: visibility.map(|_| String::new()),
                // A NULL column is None on the wire (the repository's own
                // row shape) — Some("NULL") would parse as the born-empty
                // "" band, an ENFORCED row, not a grandfathered one.
                owner_groups: if owner_groups == "NULL" {
                    None
                } else {
                    Some(owner_groups.to_string())
                },
                status: None,
                asset_type: None,
                workspace: None,
                seat: false,
                count,
            }
        };
        assert_eq!(
            count_visible_by_band_resolved(
                &authorizer,
                &claims,
                &resolved,
                Some("eynak-leaf"),
                "View",
                vec![
                    group(Some("private"), "[]", 1),
                    group(Some("team"), "[\"someone-elses-group\"]", 1),
                    group(None, "NULL", 1),
                ],
            ),
            3,
            "the bypass counts every live row"
        );
        assert!(
            admin_bypass_entries(&services).await.is_empty(),
            "the list forms and the count form NEVER write"
        );

        // THE REQUEST'S ONE WRITE: over the served page — ONE entry naming
        // ONLY the private id, in page order, with the page's size.
        audit_bypass_widening_once(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &page,
        )
        .await
        .expect("the request's write");
        let entries = admin_bypass_entries(&services).await;
        assert_eq!(entries.len(), 1, "ONE entry per request");
        assert_eq!(entries[0].changes["action"], "View");
        assert_eq!(entries[0].changes["detail"]["assets_visible"], 3);
        assert_eq!(entries[0].changes["detail"]["assets_widened"], 1);
        assert_eq!(
            entries[0].changes["detail"]["widened_asset_ids"],
            serde_json::json!(["private-1"])
        );
        assert_eq!(entries[0].user_id, "admin-sub");
        assert_eq!(entries[0].entity_id, "eynak-leaf");

        // TWO WIDENED ROWS keep page order (private first, then a second
        // private by yet another creator).
        let mut page2 = page.clone();
        page2.push(private_asset("private-2", "a-third-creator"));
        audit_bypass_widening_once(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &page2,
        )
        .await
        .expect("the request's write");
        let entries = admin_bypass_entries(&services).await;
        assert_eq!(
            entries[0].changes["detail"]["widened_asset_ids"],
            serde_json::json!(["private-1", "private-2"]),
            "the widened ids in page order"
        );

        // THE QUIET PAGE (team + grandfathered — nothing widens): ZERO new
        // entries; a grandfathered-only page too.
        audit_bypass_widening_once(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &quiet,
        )
        .await
        .expect("quiet page");
        audit_bypass_widening_once(
            &services,
            &authorizer,
            &claims,
            &resolved,
            Some("eynak-leaf"),
            "View",
            &[grandfathered.clone()],
        )
        .await
        .expect("grandfathered page");
        assert_eq!(
            admin_bypass_entries(&services).await.len(),
            2,
            "an all-ordinary page writes NOTHING"
        );

        // A NON-BYPASS caller is a no-op (the ordinary filter already
        // dropped what it dropped — nothing to record).
        let outsider = claims_no_groups("outsider-sub");
        let outsider_resolved = resolve_instance_authz(&services, &outsider).await;
        audit_bypass_widening_once(
            &services,
            &authorizer,
            &outsider,
            &outsider_resolved,
            Some("eynak-leaf"),
            "View",
            &page,
        )
        .await
        .expect("no-op");
        assert_eq!(admin_bypass_entries(&services).await.len(), 2);

        // THE CONTROL: the widening set is the ordinary filter's complement —
        // the outsider's per-row filter keeps exactly the grandfathered row
        // (the private AND the team row are denied to a stranger).
        let kept = filter_by_permission_resolved(
            &authorizer,
            &outsider,
            &outsider_resolved,
            Some("eynak-leaf"),
            "View",
            page.clone(),
        );
        assert_eq!(
            kept.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
            vec!["grandfathered-1"],
            "the ordinary arms drop the private AND the team row for a stranger"
        );
    }

    /// PIN 4 — NAMES-NOT-IDS: the band references the PDT group NAME and
    /// the membership resolves by principal id — the SPN-vs-UUID form
    /// mismatch class dies. A UUID-form member id matches a name-form
    /// band; an SPN-form band member matches the same way.
    #[tokio::test]
    async fn band_matching_resolves_membership_not_string_forms() {
        let services = test_services().await;
        let authorizer = test_authorizer();

        // Band stores the canonical group NAME.
        let asset = team_asset(vec!["plt-agents".to_string()]);
        // Members added by UUID AND by SPN-shaped ids — both resolve.
        let group = services
            .groups()
            .create_group("plt-agents", "", "seeder")
            .await
            .expect("create group");
        services
            .groups()
            .add_member(&group.id, "9f2a3bed-d1fc-40ee-a886-2b68a9954bd4", "seeder")
            .await
            .expect("uuid-form member");
        services
            .groups()
            .add_member(&group.id, "agent-a860941e@idp.example.com", "seeder")
            .await
            .expect("spn-form member");

        for sub in [
            "9f2a3bed-d1fc-40ee-a886-2b68a9954bd4",
            "agent-a860941e@idp.example.com",
        ] {
            let claims = claims_no_groups(sub);
            let resolved = resolve_instance_authz(&services, &claims).await;
            let allowed = evaluate_permission(
                &authorizer,
                &claims,
                &resolved.effective_groups,
                "View",
                &asset,
            )
            .expect("evaluation succeeds");
            assert!(
                allowed,
                "membership resolves by principal id — the band references the NAME, not a string form ({})",
                sub
            );
        }
    }

    /// NO WIDENING: no membership in any banded group + no token groups →
    /// still DENY (the merge grants nothing the principal does not
    /// verifiably hold).
    #[tokio::test]
    async fn no_membership_still_denied() {
        let services = test_services().await;
        let authorizer = test_authorizer();
        let asset = team_asset(vec!["eynak-team".to_string()]);
        let claims = claims_no_groups("outsider-sub");
        let resolved = resolve_instance_authz(&services, &claims).await;
        assert!(resolved.effective_groups.is_empty());
        assert!(!resolved.admin_bypass);
        let allowed = evaluate_permission(
            &authorizer,
            &claims,
            &resolved.effective_groups,
            "View",
            &asset,
        )
        .expect("evaluation succeeds");
        assert!(!allowed, "no membership + no token groups must stay denied");
    }

    /// The distinguished instance-admins group is SEEDED in every store
    /// (migration 002) and PROTECTED (cannot be deleted; the name is
    /// reserved at create).
    #[tokio::test]
    async fn distinguished_group_seeded_and_protected() {
        let services = test_services().await;
        let seeded = services
            .groups()
            .get_group_by_name(INSTANCE_ADMINS_GROUP)
            .await
            .expect("resolve");
        assert!(seeded.is_some(), "migration 002 seeds instance-admins");
        let group = seeded.unwrap();
        assert_eq!(group.id, crate::models::INSTANCE_ADMINS_GROUP_ID);

        // Deletion refused.
        let err = services.groups().delete_group(&group.id).await.unwrap_err();
        assert!(matches!(err, ApiError::BadRequest(_)));

        // Create-by-that-name refused (ONE home).
        let err = GroupService::create(&services, INSTANCE_ADMINS_GROUP, "", "x")
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Conflict(_)));
    }

    /// Group management authorization: instance admins manage; plain
    /// members do not (the service-level pin; the handler wraps this).
    #[tokio::test]
    async fn instance_admin_manages_groups() {
        let services = test_services().await;
        let admins = services
            .groups()
            .get_group_by_name(INSTANCE_ADMINS_GROUP)
            .await
            .expect("resolve")
            .expect("seeded");
        services
            .groups()
            .add_member(&admins.id, "boss-sub", "seeder")
            .await
            .expect("add admin");

        let is_admin = services
            .groups()
            .is_instance_admin("boss-sub")
            .await
            .expect("check");
        assert!(is_admin, "instance-admins member manages groups");
        let is_plain = services
            .groups()
            .is_instance_admin("random-sub")
            .await
            .expect("check");
        assert!(!is_plain, "a non-member does not manage groups");
    }

    /// THE SEED MECHANISM (CPO ruling on defect c0c606c6, option (b)):
    /// bootstrap principals land in instance-admins, audited with the
    /// seed marker, and the seeded member's admin bypass RESOLVES at
    /// read time (the seed heals the manage gate — the prod gap that
    /// blocked the tocpi propagate-admins backfill).
    #[tokio::test]
    async fn seed_lands_audits_and_heals_the_bypass() {
        let services = test_services().await;

        GroupService::seed_instance_admins(
            &services,
            &["owner-sub".to_string(), "cpo-sub".to_string()],
            "system",
        )
        .await
        .expect("seed");

        assert!(
            services
                .groups()
                .is_instance_admin("owner-sub")
                .await
                .expect("check"),
            "seeded sub is an instance-admin"
        );
        assert!(
            services
                .groups()
                .is_instance_admin("cpo-sub")
                .await
                .expect("check"),
            "second seeded sub is an instance-admin"
        );

        // Audited: the seed entries carry the marker + the actor.
        let (entries, _) = services
            .audit()
            .list(Some("group"), None, Some("system"), None, 100, None)
            .await
            .expect("audit list");
        let seed_entries: Vec<_> = entries
            .iter()
            .filter(|e| {
                e.action == AuditAction::AddMember
                    && e.changes.get("seed").and_then(|s| s.as_bool()) == Some(true)
            })
            .collect();
        assert_eq!(
            seed_entries.len(),
            2,
            "one audited seed entry per landing, actor=system"
        );

        // The heal: the seeded member's admin bypass resolves at read
        // time from the group_members tables (no token claim needed).
        let claims = claims_no_groups("owner-sub");
        let resolved = resolve_instance_authz(&services, &claims).await;
        assert!(
            resolved.admin_bypass,
            "the seed heals the manage gate: bypass resolves from the seeded membership"
        );
    }

    /// The seed is IDEMPOTENT: a re-boot (second call) adds no duplicate
    /// membership rows and no duplicate audit entries.
    #[tokio::test]
    async fn seed_is_idempotent() {
        let services = test_services().await;
        let subs = vec!["owner-sub".to_string(), "cpo-sub".to_string()];

        GroupService::seed_instance_admins(&services, &subs, "system")
            .await
            .expect("first seed");
        GroupService::seed_instance_admins(&services, &subs, "system")
            .await
            .expect("second seed (re-boot)");

        let admins = services
            .groups()
            .get_group_by_name(INSTANCE_ADMINS_GROUP)
            .await
            .expect("resolve")
            .expect("seeded");
        let members = services
            .groups()
            .list_members(&admins.id)
            .await
            .expect("members");
        assert_eq!(members.len(), 2, "no duplicate membership rows");

        let (entries, _) = services
            .audit()
            .list(Some("group"), None, Some("system"), None, 100, None)
            .await
            .expect("audit list");
        let seed_entries: Vec<_> = entries
            .iter()
            .filter(|e| {
                e.action == AuditAction::AddMember
                    && e.changes.get("seed").and_then(|s| s.as_bool()) == Some(true)
            })
            .collect();
        assert_eq!(
            seed_entries.len(),
            2,
            "no duplicate audit entries on re-seed"
        );
    }

    /// An empty seed list is a no-op (no env, no seed, zero behavior
    /// change) and a whitespace-only sub is skipped.
    #[tokio::test]
    async fn seed_empty_and_whitespace_noop() {
        let services = test_services().await;

        GroupService::seed_instance_admins(&services, &[], "system")
            .await
            .expect("empty list no-op");
        GroupService::seed_instance_admins(&services, &["   ".to_string()], "system")
            .await
            .expect("whitespace-only skipped");

        let admins = services
            .groups()
            .get_group_by_name(INSTANCE_ADMINS_GROUP)
            .await
            .expect("resolve")
            .expect("seeded");
        let members = services
            .groups()
            .list_members(&admins.id)
            .await
            .expect("members");
        assert!(members.is_empty(), "nothing seeded");
    }
}

#[cfg(test)]
mod filter_logging_tests {
    //! Filter-trace regression tests (issue 51645197, 2026-11-02): a
    //! filtered list must leave a server-side trace — the silent-drop class
    //! (`Ok(false)` → filtered, no log; only evaluation ERRORS logged) made
    //! the mehrdad/Eynak diagnosis (40ccddef) blind: the server saw nothing
    //! while the filter dropped every list call, so an empty list was
    //! indistinguishable from an empty store. Pins: (a) the per-asset drop
    //! logs at debug naming asset + user; (b) the per-request summary warns
    //! ONLY when drops occurred (zero-drop lists stay quiet).

    use super::*;
    use crate::models::{AuthContext, Tag};
    use pep::cedar::CedarConfig;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl SharedBuf {
        fn new() -> (Self, Arc<Mutex<Vec<u8>>>) {
            let arc = Arc::new(Mutex::new(Vec::new()));
            (SharedBuf(arc.clone()), arc)
        }
    }

    impl std::io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("log buffer lock")
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture_logs() -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<u8>>>) {
        let (writer, buffer) = SharedBuf::new();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        (tracing::subscriber::set_default(subscriber), buffer)
    }

    fn test_authorizer() -> CedarAuthorizer {
        let config = CedarConfig {
            policy_path: PathBuf::from("/nonexistent/policies.cedar"),
            schema_path: None,
            entities_path: None,
            default_decision: Default::default(),
            validate_on_load: true,
            policy_store_url: None,
            policy_store_token: None,
            embedded_policy: Some(include_str!("../../policies/rbac.cedar")),
            embedded_schema: Some(include_str!("../../policies/schema.cedarschema")),
        };
        CedarAuthorizer::new(config).expect("embedded policy loads")
    }

    fn claims_no_groups(sub: &str) -> JwtClaims {
        let mut extra = std::collections::HashMap::new();
        extra.insert(
            "role".to_string(),
            serde_json::Value::String("user".to_string()),
        );
        JwtClaims {
            sub: sub.to_string(),
            iss: "test-issuer".to_string(),
            aud: None,
            exp: 9999999999,
            iat: None,
            email: Some(format!("{}@example.com", sub)),
            name: None,
            preferred_username: None,
            extra,
        }
    }

    fn team_asset_denied(id: &str) -> Asset {
        Asset {
            id: id.to_string(),
            title: format!("Asset {}", id),
            content: None,
            tags: vec![Tag {
                id: uuid::Uuid::new_v4().to_string(),
                category: "status".to_string(),
                value: "draft".to_string(),
                added_by: "test".to_string(),
                added_at: chrono::Utc::now(),
            }],
            metadata: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_activity_at: None,
            created_by: "bob".to_string(),
            updated_by: "bob".to_string(),
            deleted_at: None,
            auth_context: Some(AuthContext {
                visibility: "team".to_string(),
                owner_groups: vec!["carol".to_string()],
                confidentiality: String::new(),
            }),
        }
    }

    #[test]
    fn filtered_drops_leave_a_server_side_trace() {
        let (_guard, buffer) = capture_logs();
        let authorizer = test_authorizer();
        let claims = claims_no_groups("viewer-sub");
        let kept = filter_by_permission(
            &authorizer,
            &claims,
            &[],
            "View",
            vec![team_asset_denied("dropped-1")],
        );
        assert!(kept.is_empty(), "the denied asset is filtered");
        let log = String::from_utf8(buffer.lock().expect("log buffer lock").clone())
            .expect("log is utf8");
        assert!(
            log.contains("Cedar filtered asset dropped-1 for user viewer-sub"),
            "the per-asset drop must be logged with the asset id + user; got: {}",
            log
        );
    }

    #[test]
    fn batched_filtered_drops_leave_a_server_side_trace() {
        let (_guard, buffer) = capture_logs();
        let authorizer = test_authorizer();
        let claims = claims_no_groups("viewer-sub");
        let kept = filter_by_permission_batched(
            &authorizer,
            &claims,
            &[],
            "View",
            vec![
                team_asset_denied("dropped-b-1"),
                team_asset_denied("dropped-b-2"),
            ],
        );
        assert_eq!(kept.len(), 0, "both denied assets are filtered");
        let log = String::from_utf8(buffer.lock().expect("log buffer lock").clone())
            .expect("log is utf8");
        assert!(
            log.contains("Cedar filtered asset dropped-b-1 for user viewer-sub")
                && log.contains("Cedar filtered asset dropped-b-2 for user viewer-sub"),
            "the batched per-asset drops must be logged; got: {}",
            log
        );
    }

    #[test]
    fn filter_summary_warns_only_on_drops() {
        let (_guard, buffer) = capture_logs();
        log_filter_summary("View", "viewer-sub", Some("inst-1"), 5, 0);
        log_filter_summary("View", "admin-sub", Some("inst-1"), 5, 5);
        let log = String::from_utf8(buffer.lock().expect("log buffer lock").clone())
            .expect("log is utf8");
        assert!(
            log.contains("kept 0 of 5 assets for user viewer-sub on instance inst-1"),
            "the summary must warn with counts + user + instance; got: {}",
            log
        );
        assert!(
            !log.contains("kept 5 of 5"),
            "a zero-drop filter must NOT emit the summary; got: {}",
            log
        );
    }
}

#[cfg(test)]
mod instance_type_create_tests {
    //! Instance-type Create fail-open regression tests (kavosh #222, CPO
    //! ruling ENFORCE, Rahnama patch-class acceptance): the create path was
    //! the ONLY write handler without a Cedar consult — the instance-type
    //! forbid (rbac.cedar) evaluates resource.asset_type, which only exists
    //! on stored assets, so it dead-lettered on create and a non-admin could
    //! POST an instance-type asset directly. The fix consults on a
    //! REQUEST-DERIVED resource (asset_type from the payload tags) so the
    //! forbid fires PRE-WRITE. Ordinary-asset Create stays any-authenticated
    //! (the unconditional Create permit; ruling 9e32f9ba untouched).

    use super::*;
    use crate::models::{AddTagRequest, AuthContext};
    use pep::cedar::CedarConfig;
    use std::path::PathBuf;

    fn test_authorizer() -> CedarAuthorizer {
        let config = CedarConfig {
            policy_path: PathBuf::from("/nonexistent/policies.cedar"),
            schema_path: None,
            entities_path: None,
            default_decision: Default::default(),
            validate_on_load: true,
            policy_store_url: None,
            policy_store_token: None,
            embedded_policy: Some(include_str!("../../policies/rbac.cedar")),
            embedded_schema: Some(include_str!("../../policies/schema.cedarschema")),
        };
        CedarAuthorizer::new(config).expect("embedded policy loads")
    }

    fn claims_for(sub: &str, role: &str) -> JwtClaims {
        let mut extra = std::collections::HashMap::new();
        extra.insert(
            "role".to_string(),
            serde_json::Value::String(role.to_string()),
        );
        extra.insert(
            "groups".to_string(),
            serde_json::Value::Array(vec![serde_json::Value::String("plt-agents".to_string())]),
        );
        JwtClaims {
            sub: sub.to_string(),
            iss: "test-issuer".to_string(),
            aud: None,
            exp: 9999999999,
            iat: None,
            email: Some(format!("{}@example.com", sub)),
            name: None,
            preferred_username: None,
            extra,
        }
    }

    /// The REQUEST-DERIVED probe shape the create handler builds: asset_type
    /// from the payload tags, the guarded birth auth_context the store will
    /// persist (the guard always lands Some — the consult must fire on every
    /// create, not only on explicit-auth_context payloads).
    fn create_probe(asset_type: &str) -> Asset {
        Asset {
            id: "create-probe-1".to_string(),
            title: "Probe".to_string(),
            content: None,
            tags: vec![crate::models::Tag {
                id: "tag-1".to_string(),
                category: "asset_type".to_string(),
                value: asset_type.to_string(),
                added_by: "probe".to_string(),
                added_at: chrono::Utc::now(),
            }],
            metadata: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_activity_at: None,
            created_by: "probe".to_string(),
            updated_by: "probe".to_string(),
            deleted_at: None,
            auth_context: Some(AuthContext {
                visibility: "team".to_string(),
                owner_groups: vec!["plt-agents".to_string()],
                confidentiality: String::new(),
            }),
        }
    }

    #[tokio::test]
    async fn non_admin_instance_type_create_denied_pre_write() {
        let authorizer = test_authorizer();
        let probe = create_probe("instance-type");
        let claims = claims_for("bob", "member");
        let allowed = evaluate_permission(&authorizer, &claims, &[], "Create", &probe)
            .expect("evaluation succeeds");
        assert!(
            !allowed,
            "non-admin instance-type Create must be DENIED pre-write (the forbid fires on the request-derived resource)"
        );
    }

    #[tokio::test]
    async fn ordinary_asset_create_stays_any_authenticated() {
        let authorizer = test_authorizer();
        let probe = create_probe("document");
        let claims = claims_for("bob", "member");
        let allowed = evaluate_permission(&authorizer, &claims, &[], "Create", &probe)
            .expect("evaluation succeeds");
        assert!(
            allowed,
            "ordinary-asset Create stays any-authenticated (ruling 9e32f9ba untouched)"
        );
    }

    #[tokio::test]
    async fn admin_instance_type_create_allowed() {
        let authorizer = test_authorizer();
        let probe = create_probe("instance-type");
        let claims = claims_for("super", "admin");
        let allowed = evaluate_permission(&authorizer, &claims, &[], "Create", &probe)
            .expect("evaluation succeeds");
        assert!(
            allowed,
            "admin instance-type Create must keep working (the admin permit)"
        );
    }

    #[tokio::test]
    async fn non_admin_instance_type_edit_denied_control() {
        // Control: the forbid was already live on Edit (stored assets carry
        // asset_type) — the create fix must not disturb it.
        let authorizer = test_authorizer();
        let probe = create_probe("instance-type");
        let claims = claims_for("bob", "member");
        let allowed = evaluate_permission(&authorizer, &claims, &[], "Edit", &probe)
            .expect("evaluation succeeds");
        assert!(!allowed, "non-admin instance-type Edit stays denied");
    }

    // Silence the unused-import lint when AddTagRequest is not referenced
    // directly (kept for parity with the IT-gate request shape).
    #[allow(dead_code)]
    fn _shape_parity(_r: AddTagRequest) {}
}

#[cfg(test)]
mod authz_mode_tests {
    //! The warn-once-per-TTL pin (c8ad40e3 spec §9): the default-mode
    //! fallthrough warns ONCE per (workspace, TTL) — two in-TTL requests
    /// produce exactly one warn; the mode resolution itself is stable.
    use super::*;

    #[test]
    fn default_mode_warn_fires_once_per_ttl_window() {
        // The 2026-12-16 soak cure pin: the warn TTL is its OWN constant
        // (1h) — sharing the 30s chain-cache TTL re-warned every untagged
        // workspace twice a minute (22,105 firings / 7h23m, paydar's
        // datum). The relationship is the cure: warn cadence must be
        // operator-scale, never cache-freshness-scale.
        assert_eq!(
            WARN_ONCE_TTL_SECS, 3600,
            "the warn-once TTL is the 1h operator-scale constant"
        );
        assert!(
            WARN_ONCE_TTL_SECS > CHAIN_CACHE_TTL_SECS,
            "the warn TTL must NEVER share the chain-cache freshness TTL"
        );

        let ws = format!("warn-once-{}", uuid::Uuid::new_v4());
        let walk = ChainWalk::default();
        let (m1, p1) = resolve_mode_from_walk(&walk, &ws);
        let first = warn_once(&ws, "authz-mode-test", format!("test warn {ws}"));
        let (m2, p2) = resolve_mode_from_walk(&walk, &ws);
        let second = warn_once(&ws, "authz-mode-test", format!("test warn {ws}"));

        assert!(first, "the first in-TTL warn fires");
        assert!(!second, "the second in-TTL warn is suppressed (count==1)");
        assert_eq!(m1, m2, "the resolution is stable across the window");
        assert_eq!(p1, p2);
        assert!(
            p1.contains("deployment default"),
            "the untagged provenance names the deployment default: {p1}"
        );
        assert_eq!(
            m1,
            super::super::authz_mode::config().default_mode,
            "the untagged resolution IS the deployment default"
        );
    }

    #[test]
    fn unknown_value_warn_names_the_value() {
        let ws = format!("warn-unknown-{}", uuid::Uuid::new_v4());
        let mut walk = ChainWalk::default();
        walk.authz_chain.push((
            "asset-x".to_string(),
            NodeAuthzTags {
                authz_mode: Some("pdt-only".to_string()),
                ..Default::default()
            },
        ));
        let (mode, provenance) = resolve_mode_from_walk(&walk, &ws);
        assert_eq!(
            mode,
            super::super::authz_mode::config().default_mode,
            "an unknown value falls to the deployment default"
        );
        assert!(
            provenance.contains("unknown authz_mode 'pdt-only'"),
            "the provenance names the offending value: {provenance}"
        );
    }

    #[test]
    fn nearest_tag_wins_scan_order() {
        let ws = format!("nearest-{}", uuid::Uuid::new_v4());
        let mut walk = ChainWalk::default();
        // Leaf first (no tag), then the ancestor (tagged pdt).
        walk.authz_chain
            .push(("leaf".to_string(), NodeAuthzTags::default()));
        walk.authz_chain.push((
            "ancestor".to_string(),
            NodeAuthzTags {
                authz_mode: Some("pdt".to_string()),
                ..Default::default()
            },
        ));
        let (mode, provenance) = resolve_mode_from_walk(&walk, &ws);
        assert_eq!(mode, AuthzMode::PdtOnly);
        assert!(provenance.contains("ancestor"), "{provenance}");
    }
}
