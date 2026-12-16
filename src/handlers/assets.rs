//! Asset handlers

use axum::{
    extract::{Path, Query, State},
    Json,
};
use pep::oidc::types::JwtClaims;
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::{AuthenticatedUser, Enrichment};
use crate::cedar::enforcement::TenantState;
use crate::error::{ApiError, Result};
use crate::models::{
    AddTagRequest, AdoptAssetRequest, Asset, CreateAssetRequest, MergeMetadataRequest,
    PaginatedResponse, Tag, UpdateAssetRequest, UpdateAuthContextRequest,
};
use crate::service::AssetService;
use crate::tenant::TenantPoolManager;

/// The server-side page ceiling (LEG 2, 787505b7 — BOUNDED PAGES): the
/// maximum `limit` any caller may name on the paged read surfaces
/// (/api/assets, /api/search). Above it the server clamps — a request can
/// never drag more than this many rows through the page walk per call.
/// The default (20) is untouched; the spec documents the ceiling.
pub const MAX_PAGE_LIMIT: i64 = 200;

fn default_limit() -> i64 {
    20
}

fn default_sort_by() -> String {
    "updated_at".to_string()
}

fn default_order() -> String {
    "desc".to_string()
}

/// Query parameters for listing assets
/// Note: pagination fields inlined to work around serde_urlencoded#33 (flatten breaks numeric deserialize)
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListAssetsParams {
    /// Page size — server-side default: 20 (page 1 = the 20 newest by
    /// sort order; follow next_cursor for more). Server-side maximum:
    /// 200 (MAX_PAGE_LIMIT — larger values clamp; LEG 2 bounded pages,
    /// issue 787505b7). Documented in the spec (issue b040d645 (d)).
    #[param(default = 20)]
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub cursor: Option<String>,
    /// Filter by asset type tag value (e.g., "document", "concept", "idea")
    pub asset_type: Option<String>,
    /// Sort field: "created_at" or "updated_at" (default: "updated_at")
    #[serde(default = "default_sort_by")]
    pub sort_by: String,
    /// Sort order: "asc" or "desc" (default: "desc")
    #[serde(default = "default_order")]
    pub order: String,
}

/// Create a new asset
#[utoipa::path(
    post,
    path = "/api/assets",
    request_body = CreateAssetRequest,
    responses(
        (status = 200, description = "Asset created successfully", body = Asset),
        (status = 400, description = "Validation error"),
    ),
    tag = "assets",
)]
pub async fn create_asset(
    State(manager): State<TenantPoolManager>,
    tx: TenantState,
    user: AuthenticatedUser,
    Json(request): Json<CreateAssetRequest>,
) -> Result<Json<Asset>> {
    let user_id = &user.user_id;
    let caller_groups = extract_caller_groups(&user);
    let asset_type = request
        .tags
        .iter()
        .find(|t| t.category == "type")
        .map(|t| t.value.clone());

    // WORKSPACE DEFAULT BAND (ca989667 — the pdt-side create cohort grant,
    // CPO GO 2026-11-23): resolve the store-side config ONLY for band-less
    // collaboration creates (the predicate is pure; the config read is
    // I/O and gated on it). Unconfigured workspaces pass None — the ruled
    // born-empty honest-private semantics stand untouched. The global
    // store (no X-Instance-Id) is never configured: the grant is a
    // per-workspace, explicitly-administered policy, never global.
    let ws_default = if crate::service::workspace_default_applies(
        request.auth_context.as_ref(),
        asset_type.as_deref(),
    ) && tx.instance_id().is_some()
    {
        match manager.read_default_band(tx.instance_id().unwrap()).await {
            Ok(band) => band,
            Err(e) => {
                // Config read failure must never fail the create — fail
                // toward unconfigured (the ruled semantics), warn loud.
                tracing::warn!(
                    "WORKSPACE DEFAULT BAND (ca989667): config read failed for instance \
                     {} ({e}) — treating as unconfigured",
                    tx.instance_id().unwrap()
                );
                None
            }
        }
    } else {
        None
    };

    // PRE-WRITE CEDAR CONSULT (instance-type Create fail-open fix — kavosh
    // #222, CPO ruling ENFORCE, Rahnama patch-class acceptance): create was
    // the ONLY write handler without a consult — the instance-type forbid
    // (rbac.cedar) evaluates resource.asset_type, which only exists on
    // stored assets, so it dead-lettered on create and a non-admin could
    // POST an instance-type asset directly (wire proof: 200 created,
    // rollback DELETE 403). The consult runs on a REQUEST-DERIVED resource
    // (asset_type from the payload tags, the FULLY-RESOLVED birth
    // auth_context the store will persist — guard ladder + workspace
    // default, the same composition the service applies). Ordinary-asset
    // Create stays any-authenticated (the unconditional Create permit;
    // ruling 9e32f9ba untouched).
    if let Some(authorizer) = tx.authorizer() {
        let (guarded_ctx, _) = crate::service::resolve_birth_auth_context(
            request.auth_context.clone(),
            &caller_groups,
            asset_type.as_deref(),
            ws_default.as_ref(),
            user_id,
        );
        let probe = Asset {
            id: uuid::Uuid::new_v4().to_string(),
            title: request.title.clone(),
            content: request.content.clone(),
            tags: request
                .tags
                .iter()
                .map(|t| Tag {
                    id: uuid::Uuid::new_v4().to_string(),
                    category: t.category.clone(),
                    value: t.value.clone(),
                    added_by: user_id.clone(),
                    added_at: chrono::Utc::now(),
                })
                .collect(),
            metadata: request.metadata.clone(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            created_by: user_id.clone(),
            updated_by: user_id.clone(),
            deleted_at: None,
            auth_context: Some(guarded_ctx),
        };
        let claims = extract_claims(&user);
        let resolved =
            crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await;
        crate::cedar::enforcement::check_permission_resolved(
            tx.services(),
            authorizer,
            &claims,
            &resolved,
            tx.instance_id(),
            "Create",
            &probe,
        )
        .await?;
    }

    let asset = AssetService::create(
        tx.services(),
        request,
        user_id,
        &caller_groups,
        ws_default.as_ref(),
        tx.instance_id(),
    )
    .await?;
    Ok(Json(asset))
}

/// ADOPT an asset with a SPECIFIED id (same-uuid materialization — CPO
/// ruling 6d86ee70, the Path A adopt's first-class path).
///
/// Custody: PLATFORM-ADMIN only (role=admin) — an adopt is a
/// restore-with-custody, not a birth. Duplicate-barred (409 if the uuid
/// exists live or soft-deleted). Provenance REQUIRED (400 if absent) —
/// the call names the banked source. Audited ATOMICALLY with the
/// materialization: a failed audit write denies the adopt.
#[utoipa::path(
    post,
    path = "/api/assets/{id}/adopt",
    params(
        ("id" = String, Path, description = "The SPECIFIED uuid to materialize (the locked row's original id)"),
    ),
    request_body = AdoptAssetRequest,
    responses(
        (status = 200, description = "Asset adopted", body = Asset),
        (status = 400, description = "Validation error (empty title / missing provenance)"),
        (status = 403, description = "Custody: platform-admin only"),
        (status = 409, description = "Duplicate-barred: the uuid already exists in this store"),
    ),
    tag = "assets",
)]
pub async fn adopt_asset(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(id): Path<String>,
    Json(request): Json<AdoptAssetRequest>,
) -> Result<Json<Asset>> {
    // CUSTODY (ruling 6d86ee70): platform-admin only.
    let claims = extract_claims(&user);
    let is_platform_admin = claims
        .extra
        .get("role")
        .map(|r| match r {
            serde_json::Value::String(s) => s == "admin",
            serde_json::Value::Array(arr) => {
                arr.iter().filter_map(|v| v.as_str()).any(|s| s == "admin")
            }
            _ => false,
        })
        .unwrap_or(false);
    if !is_platform_admin {
        return Err(ApiError::Forbidden(
            "Access denied: adopt custody is platform-admin only (ruling 6d86ee70)".to_string(),
        ));
    }

    let asset = AssetService::adopt(tx.services(), &id, request, &user.user_id).await?;
    Ok(Json(asset))
}

/// Extract the caller's `groups` claim for the born-empty guard (0e583f06).
/// Group-less principals (agent svcacct tokens, test construction) yield an
/// empty vec — the guard then defaults to an honest private band instead of
/// the born-mask black hole.
fn extract_caller_groups(user: &AuthenticatedUser) -> Vec<String> {
    user.claims_extra
        .as_ref()
        .and_then(|extra| extra.get("groups"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|g| g.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Get asset by ID
#[utoipa::path(
    get,
    path = "/api/assets/{id}",
    params(
        ("id" = String, Path, description = "Asset ID"),
    ),
    responses(
        (status = 200, description = "Asset found", body = Asset),
        (status = 404, description = "Asset not found"),
    ),
    tag = "assets",
)]
pub async fn get_asset(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<Json<Asset>> {
    // Prefix-resolving read (issue e9478d91): a unique short id resolves to
    // the asset; mutations keep the strict full-uuid path.
    let asset = AssetService::resolve(tx.services(), &id).await?;

    // Cedar enforcement: skip if no authorizer or asset has no auth_context
    if let Some(authorizer) = tx.authorizer() {
        if crate::cedar::enforcement::should_enforce_cedar(&asset) {
            let claims = extract_claims(&user);
            let resolved =
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await;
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

    Ok(Json(asset))
}

/// Update an asset
#[utoipa::path(
    put,
    path = "/api/assets/{id}",
    params(
        ("id" = String, Path, description = "Asset ID"),
    ),
    request_body = UpdateAssetRequest,
    responses(
        (status = 200, description = "Asset updated successfully", body = Asset),
        (status = 404, description = "Asset not found"),
    ),
    tag = "assets",
)]
pub async fn update_asset(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(id): Path<String>,
    Json(request): Json<UpdateAssetRequest>,
) -> Result<Json<Asset>> {
    let user_id = &user.user_id;

    // Cedar enforcement on the current state of the asset
    if let Some(authorizer) = tx.authorizer() {
        let asset = AssetService::get(tx.services(), &id).await?;
        if crate::cedar::enforcement::should_enforce_cedar(&asset) {
            let claims = extract_claims(&user);
            let resolved =
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await;
            crate::cedar::enforcement::check_permission_resolved(
                tx.services(),
                authorizer,
                &claims,
                &resolved,
                tx.instance_id(),
                "Edit",
                &asset,
            )
            .await?;
        }
    }

    let asset = AssetService::update(tx.services(), &id, request, user_id).await?;
    Ok(Json(asset))
}

/// Merge metadata keys into an asset — the delta-write surface (issue
/// a5daf31d). UPSERT per key, never a full-map replace: the keys the caller
/// does not send are untouched, so a concurrent writer's keys survive. The
/// runtime state report (observed_state + last_synced_at) is the first
/// consumer — its heartbeat must never clobber a concurrent profile edit.
#[utoipa::path(
    patch,
    path = "/api/assets/{id}/metadata",
    params(
        ("id" = String, Path, description = "Asset ID"),
    ),
    request_body = MergeMetadataRequest,
    responses(
        (status = 200, description = "Metadata keys merged successfully", body = Asset),
        (status = 404, description = "Asset not found"),
    ),
    tag = "assets",
)]
pub async fn merge_asset_metadata(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(id): Path<String>,
    Json(request): Json<MergeMetadataRequest>,
) -> Result<Json<Asset>> {
    let user_id = &user.user_id;

    // Cedar enforcement on the current state of the asset — the merge IS an
    // edit (same gate as update_asset).
    if let Some(authorizer) = tx.authorizer() {
        let asset = AssetService::get(tx.services(), &id).await?;
        if crate::cedar::enforcement::should_enforce_cedar(&asset) {
            let claims = extract_claims(&user);
            let resolved =
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await;
            crate::cedar::enforcement::check_permission_resolved(
                tx.services(),
                authorizer,
                &claims,
                &resolved,
                tx.instance_id(),
                "Edit",
                &asset,
            )
            .await?;
        }
    }

    let asset = AssetService::merge_metadata(tx.services(), &id, request, user_id).await?;
    Ok(Json(asset))
}

/// Delete an asset (soft delete)
#[utoipa::path(
    delete,
    path = "/api/assets/{id}",
    params(
        ("id" = String, Path, description = "Asset ID"),
    ),
    responses(
        (status = 200, description = "Asset deleted successfully"),
        (status = 404, description = "Asset not found"),
    ),
    tag = "assets",
)]
pub async fn delete_asset(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>> {
    let user_id = &user.user_id;

    // Cedar enforcement
    if let Some(authorizer) = tx.authorizer() {
        let asset = AssetService::get(tx.services(), &id).await?;
        if crate::cedar::enforcement::should_enforce_cedar(&asset) {
            let claims = extract_claims(&user);
            let resolved =
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await;
            crate::cedar::enforcement::check_permission_resolved(
                tx.services(),
                authorizer,
                &claims,
                &resolved,
                tx.instance_id(),
                "Delete",
                &asset,
            )
            .await?;
        }
    }

    AssetService::delete(tx.services(), &id, user_id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// List assets with pagination
/// Auth-degraded requests (enrichment failed → zero-attribute principal) answer
/// 503 auth_degraded instead of a lying 200-with-empty (issue 365be03f).
#[utoipa::path(
    get,
    path = "/api/assets",
    params(ListAssetsParams),
    responses(
        (status = 200, description = "List of assets", body = PaginatedResponse<Asset>),
        (status = 503, description = "Auth degraded — token claims could not be verified; body {error: auth_degraded, retryable: true}. Retry after re-authentication."),
    ),
    tag = "assets",
)]
pub async fn list_assets(
    tx: TenantState,
    user: AuthenticatedUser,
    Enrichment(enrichment): Enrichment,
    Query(mut params): Query<ListAssetsParams>,
) -> Result<Json<PaginatedResponse<Asset>>> {
    // ── BOUNDED PAGES (LEG 2, 787505b7): the server-side page ceiling ──
    // The limit was "caller-controlled: no server-side maximum" — a single
    // request could name limit=1_000_000 and drag the whole store through
    // the page walk. Clamped to MAX_PAGE_LIMIT; the spec documents the
    // ceiling. The default (20) is untouched.
    params.limit = params.limit.clamp(1, MAX_PAGE_LIMIT);
    let claims = extract_claims(&user);
    let resolved = crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await;

    // 365be03f: refuse lying absence — same contract as search. Phase 1b
    // (147a17fc): the merge makes the transport failure harmless — a
    // degraded TOKEN still carries PDT-native memberships, so Degraded
    // only refuses when BOTH sources are empty (zero = zero, honestly).
    if enrichment == crate::auth::AuthEnrichment::Degraded && resolved.effective_groups.is_empty() {
        return Err(ApiError::AuthDegraded);
    }

    // Batched Cedar filter (eea5bcff): one eval per distinct band tuple
    // instead of one per row — the same shape search rides.
    async fn filter_visible(
        tx: &TenantState,
        claims: &JwtClaims,
        resolved: &crate::cedar::enforcement::ResolvedAuthz,
        assets: Vec<Asset>,
    ) -> crate::error::Result<Vec<Asset>> {
        if let Some(authorizer) = tx.authorizer() {
            crate::cedar::enforcement::filter_by_permission_batched_resolved(
                tx.services(),
                authorizer,
                claims,
                resolved,
                tx.instance_id(),
                "View",
                assets,
            )
            .await
        } else {
            Ok(assets)
        }
    }

    // ── eac81884: FILTER-THEN-PAGE (the 00318672 pattern ported from
    // search to the assets listing) ──
    // The page query used to run BEFORE the Cedar visibility filter (SQL
    // window first, filter after), so a small limit could land entirely
    // inside denied rows: an under-filled page (limit=1 → 0 rows) with a
    // PRE-FILTER total (constant 31) while visible assets existed further
    // down — the lying pair (paydar's first-hand datum, 2026-11-29; the
    // audit-listing class's sibling). Two changes, mirroring search:
    //
    // 1. TOTAL — post-filter. The full match set is fetched once (compact
    //    projection, batched tags — list_authz_rows), batch-Cedar-filtered
    //    (band-deduped: the eval count is bounded by distinct bands, not
    //    rows), and the visible count is the total. A pre-visibility total
    //    lies under any narrowed seat: it advertises rows the caller cannot
    //    open. Known scaling edge (same as search): the pass is O(matched)
    //    per listing — at current store sizes that is a handful of chunked
    //    queries; if a store grows an order of magnitude, the next train
    //    moves a conservative band prefilter into SQL. Correctness first.
    //
    // 2. PAGE — a bounded catch-up walk: fetch a SQL page, filter it,
    //    accumulate, and keep walking until the caller's page is full or
    //    the match set is exhausted. next_cursor is the LAST VISIBLE row's
    //    keyset (or None at exhaustion) — never a row the caller cannot
    //    see. The walk is capped at max(20×limit, 400) SQL rows per
    //    request; at the cap the cursor is the walk's resumable position
    //    (the SQL window end — following it continues the walk without
    //    gaps or duplicates; a denied-row stretch longer than the cap
    //    simply spans requests).
    let all_matched = AssetService::list_authz_rows_prefiltered(
        tx.services(),
        params.asset_type.as_deref(),
        crate::cedar::enforcement::visibility_prefilter(&claims, &resolved).as_ref(),
    )
    .await?;
    let total = filter_visible(&tx, &claims, &resolved, all_matched)
        .await?
        .len() as u64;

    let walk_cap = params.limit.saturating_mul(20).max(400);
    let mut page_cursor = params.cursor.clone();
    let mut visible: Vec<Asset> = Vec::new();
    let mut walked: i64 = 0;
    let next_cursor: Option<String> = loop {
        let (assets, sql_next) = AssetService::list(
            tx.services(),
            params.limit,
            page_cursor.as_deref(),
            params.asset_type.as_deref(),
            &params.sort_by,
            &params.order,
        )
        .await?;
        walked += assets.len() as i64;
        let vis = filter_visible(&tx, &claims, &resolved, assets).await?;
        let need = (params.limit as usize).saturating_sub(visible.len());
        let page_fills = vis.len() >= need;
        let exact_fit_at_exhaustion = sql_next.is_none() && vis.len() == need;
        if page_fills {
            visible.extend(vis.into_iter().take(need));
            // Page full: the cursor is the LAST VISIBLE row's keyset — a row
            // the caller can actually see (the old code emitted the
            // pre-filter window's end row, frequently invisible). Exception:
            // the SQL set is exhausted AND this page exactly filled the
            // caller's limit → nothing remains → None (no trailing empty
            // page). The keyset uses the ACTIVE SORT FIELD's value — the
            // cursor form must match the sort the SQL walk pages on.
            break if exact_fit_at_exhaustion {
                None
            } else {
                visible.last().map(|a| {
                    let date_val = if params.sort_by == "created_at" {
                        a.created_at.to_rfc3339()
                    } else {
                        a.updated_at.to_rfc3339()
                    };
                    format!("{}|{}", date_val, a.id)
                })
            };
        }
        visible.extend(vis);
        match sql_next {
            None => {
                // Match set exhausted — everything visible is in hand.
                break None;
            }
            Some(nc) if walked < walk_cap => page_cursor = Some(nc),
            Some(nc) => {
                // Walk cap hit with the page still unfilled: resume from the
                // SQL window end on the next request (may be a row the
                // caller cannot see — it is a keyset position, not a row
                // promise; the walk continues from there without gaps).
                break Some(nc);
            }
        }
    };

    Ok(Json(PaginatedResponse {
        data: visible,
        next_cursor,
        total: Some(total),
    }))
}

/// Add a tag to an asset
#[utoipa::path(
    post,
    path = "/api/assets/{id}/tags",
    params(
        ("id" = String, Path, description = "Asset ID"),
    ),
    request_body = AddTagRequest,
    responses(
        (status = 200, description = "Tag added successfully", body = Tag),
        (status = 404, description = "Asset not found"),
    ),
    tag = "assets",
)]
pub async fn add_tag(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(id): Path<String>,
    Json(request): Json<AddTagRequest>,
) -> Result<Json<Tag>> {
    let user_id = &user.user_id;

    // Cedar enforcement for Tag action
    if let Some(authorizer) = tx.authorizer() {
        let asset = AssetService::get(tx.services(), &id).await?;
        if crate::cedar::enforcement::should_enforce_cedar(&asset) {
            let claims = extract_claims(&user);
            let resolved =
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await;
            crate::cedar::enforcement::check_permission_resolved(
                tx.services(),
                authorizer,
                &claims,
                &resolved,
                tx.instance_id(),
                "Tag",
                &asset,
            )
            .await?;
        }
    }

    let tag = AssetService::add_tag(tx.services(), &id, request, user_id).await?;
    Ok(Json(tag))
}

/// Remove a tag from an asset
#[utoipa::path(
    delete,
    path = "/api/assets/{id}/tags/{tag_id}",
    params(
        ("id" = String, Path, description = "Asset ID"),
        ("tag_id" = String, Path, description = "Tag ID to remove"),
    ),
    responses(
        (status = 200, description = "Tag removed successfully"),
        (status = 404, description = "Asset or tag not found"),
    ),
    tag = "assets",
)]
pub async fn remove_tag(
    tx: TenantState,
    user: AuthenticatedUser,
    Path((id, tag_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>> {
    let user_id = &user.user_id;

    // Cedar enforcement for Tag action
    if let Some(authorizer) = tx.authorizer() {
        let asset = AssetService::get(tx.services(), &id).await?;
        if crate::cedar::enforcement::should_enforce_cedar(&asset) {
            let claims = extract_claims(&user);
            let resolved =
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await;
            crate::cedar::enforcement::check_permission_resolved(
                tx.services(),
                authorizer,
                &claims,
                &resolved,
                tx.instance_id(),
                "Tag",
                &asset,
            )
            .await?;
        }
    }

    AssetService::remove_tag(tx.services(), &id, &tag_id, user_id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// Update the authorization context of an asset (Cedar visibility/ownership management)
#[utoipa::path(
    put,
    path = "/api/assets/{id}/auth-context",
    params(
        ("id" = String, Path, description = "Asset ID"),
    ),
    request_body = UpdateAuthContextRequest,
    responses(
        (status = 200, description = "Auth context updated successfully", body = Asset),
        (status = 404, description = "Asset not found"),
    ),
    tag = "assets",
)]
pub async fn update_auth_context(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(id): Path<String>,
    Json(request): Json<UpdateAuthContextRequest>,
) -> Result<Json<Asset>> {
    let user_id = &user.user_id;

    // Cedar enforcement on the current state of the asset (9310c872 — the
    // dedicated band-write endpoint was the ONE asset write without a
    // gate: the band IS the authorization surface, so an ungated band
    // write was a silent-widening hole — any authenticated principal
    // could re-band any asset). Mirrors update_asset's block verbatim.
    // The first-stamp vs reband discrimination falls out of
    // should_enforce_cedar: a BANDLESS (grandfathered) asset — e.g. an
    // adopted instance/workspace asset before tocpi's born-band
    // materialization stamps it — skips enforcement, so the born-visible
    // cure proceeds ungated exactly as on every other path; every REBAND
    // of a STAMPED asset requires Edit (creator arm / team-edit band arm
    // / admin bypass).
    if let Some(authorizer) = tx.authorizer() {
        let asset = AssetService::get(tx.services(), &id).await?;
        if crate::cedar::enforcement::should_enforce_cedar(&asset) {
            let claims = extract_claims(&user);
            let resolved =
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await;
            crate::cedar::enforcement::check_permission_resolved(
                tx.services(),
                authorizer,
                &claims,
                &resolved,
                tx.instance_id(),
                "Edit",
                &asset,
            )
            .await?;
        }
    }

    // The scope guard (c8ad40e3 §4): the band's owner_groups ENTRIES are
    // grant surfaces. Workspace context = the request's instance; on the
    // ROOT-plane (no instance header) a type=workspace target owns its own
    // ws-<id>-* namespace (stamping a workspace's own band stays legal).
    if let Some(entries) = &request.owner_groups {
        if !entries.is_empty() {
            let ws_ctx: Option<String> = match tx.instance_id() {
                Some(ws) => Some(ws.to_string()),
                None => {
                    let asset = AssetService::get(tx.services(), &id).await?;
                    let is_workspace = asset
                        .tags
                        .iter()
                        .any(|t| t.category == "type" && t.value == "workspace");
                    if is_workspace {
                        Some(id.clone())
                    } else {
                        None
                    }
                }
            };
            crate::service::scope_guard::enforce_scope_guard(
                Some(tx.services()),
                &tx.pool,
                ws_ctx.as_deref(),
                &user.user_id,
                "update_auth_context",
                entries,
            )
            .await?;
        }
    }

    let asset = AssetService::update_auth_context(tx.services(), &id, request, user_id).await?;
    Ok(Json(asset))
}

/// Extract JwtClaims from the AuthenticatedUser.
///
/// Reconstructs JwtClaims preserving the original `extra` map (role, groups, etc.)
/// that was extracted from the real JWT by the auth middleware.
pub(crate) fn extract_claims(user: &AuthenticatedUser) -> JwtClaims {
    user.to_cedar_claims()
}
