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
    AccessGrant, AccessViewer, AddTagRequest, AdoptAssetRequest, Asset, AssetAccessReport,
    CreateAssetRequest, MergeMetadataRequest, PaginatedResponse, Tag, UnenumerableGrant,
    UpdateAssetRequest, UpdateAuthContextRequest,
};
use crate::service::{AssetService, DirectoryService};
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
        (status = 422, description = "Band refusal (BAND_REFUSAL): an inline auth_context carrying a non-empty visibility outside public|org|team|private, or a non-empty confidentiality outside internal|confidential|restricted — nothing stored. An EMPTY visibility is accepted on create (the ruled default ladder composes the band); the same value is refused on PUT /api/assets/{id}/auth-context."),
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
    // An INLINE band's non-empty words are validated at the write surface
    // (issue daeab94d): an unknown visibility/confidentiality is a 422 —
    // never a stored value that matches no arm. The EMPTY band keeps the
    // ruled 0e583f06 semantics (the ladder composes the caller-cohort
    // default).
    if let Some(ctx) = &request.auth_context {
        if let Err(msg) = crate::models::AuthContext::check_inline(ctx) {
            return Err(ApiError::BandRefusal(msg));
        }
    }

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
            last_activity_at: None,
            created_by: user_id.clone(),
            updated_by: user_id.clone(),
            deleted_at: None,
            auth_context: Some(guarded_ctx),
        };
        let claims = extract_claims(&user);
        let resolved =
            crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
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
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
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

/// The directory-walk cap for the access explainer's candidate universe
/// (D5 slice 1, task 638274c2). The directory is small by design (the
/// same bound family the picker's 500-cap walks); hitting the cap sets
/// `truncated` — the report reads as the floor it is, never silently
/// partial.
const ACCESS_WALK_CAP: usize = 1000;

/// The directory page size for the explainer's candidate walk.
const ACCESS_WALK_PAGE: i64 = 200;

/// Classify ONE band entry by how its membership resolves server-side.
/// Order matters: a native group row wins (its members are enumerable
/// even when the name is an IdP SPN form — the band mirrors); a bare
/// principal-sub entry IS the viewer (the eda88e15 arm); the rest ride
/// tokens and are named unenumerable rather than undercounted silently.
pub async fn classify_band_entry(
    services: &crate::service::Services,
    entry: &str,
    ancestor_services: &[crate::service::Services],
) -> Result<(AccessGrant, Option<UnenumerableGrant>)> {
    // A bare principal-sub entry (uuid form) — the eda88e15 byte-exact
    // sub arm matches it directly against the principal's sub attribute.
    if uuid::Uuid::parse_str(entry).is_ok() {
        return Ok((
            AccessGrant {
                entry: entry.to_string(),
                kind: "sub".to_string(),
                members: None,
            },
            None,
        ));
    }
    // A PDT-native group row — members enumerable from the store.
    // ★ THE CHAIN (Ruling AK (b), pdt v0.3.83): the row may live at an
    // ANCESTOR store — a name that resolves there is a native-group grant
    // (enumerable), never a token-only entry (pre-cure: an ancestor-only
    // cohort read `token_only` at the leaf — the classification lying the
    // same lie the universe told).
    for store in std::iter::once(services).chain(ancestor_services.iter()) {
        if let Some(group) = store.groups().get_group_by_name(entry).await? {
            let members = store.groups().list_members(&group.id).await?.len();
            return Ok((
                AccessGrant {
                    entry: entry.to_string(),
                    kind: "group".to_string(),
                    members: Some(members),
                },
                None,
            ));
        }
    }
    // Platform-wide IdP form with no native row (idm_all_accounts@… is
    // the 52c212e0 specimen): membership rides the token claim — every
    // authenticated account for the all-accounts form. Named, never
    // undercounted.
    if crate::cedar::authz_mode::entry_is_platform_wide(entry) {
        let reason = "platform-wide IdP group form with no PDT-native row — membership rides the token claim and is not enumerable server-side (for the all-accounts form: every authenticated account)".to_string();
        return Ok((
            AccessGrant {
                entry: entry.to_string(),
                kind: "platform_wide".to_string(),
                members: None,
            },
            Some(UnenumerableGrant {
                entry: entry.to_string(),
                reason,
            }),
        ));
    }
    // Any other group name with no native row — token-side membership.
    let reason =
        "no PDT-native group row — membership rides the token claim and is not enumerable server-side"
            .to_string();
    Ok((
        AccessGrant {
            entry: entry.to_string(),
            kind: "token_only".to_string(),
            members: None,
        },
        Some(UnenumerableGrant {
            entry: entry.to_string(),
            reason,
        }),
    ))
}

/// The strongest named grant for an evaluator-allowed candidate, by
/// precedence: admin > creator > band:<entry> > member > mode. The
/// evaluator may admit through arms this classifier does not name (a
/// future policy) — the honest "policy" fallback keeps the viewer listed
/// rather than dropped.
pub fn viewer_via(
    resolved_admin_bypass: bool,
    sub: &str,
    asset: &Asset,
    effective_groups: &[String],
    member_flag: bool,
    mode: &str,
) -> String {
    if resolved_admin_bypass {
        return "admin".to_string();
    }
    if asset.created_by == sub {
        return "creator".to_string();
    }
    if let Some(ctx) = &asset.auth_context {
        if ctx.owner_groups.contains(&sub.to_string()) {
            return format!("band:{}", sub);
        }
        let mut matched: Vec<&String> = effective_groups
            .iter()
            .filter(|g| ctx.owner_groups.contains(g))
            .collect();
        matched.sort();
        matched.dedup();
        if let Some(first) = matched.first() {
            return format!("band:{}", first);
        }
    }
    if member_flag {
        return "member".to_string();
    }
    if mode == "grandfathered" || mode == "public" || mode == "org" {
        return mode.to_string();
    }
    "policy".to_string()
}

/// The report's `(visibility, mode)`: the stored visibility verbatim; the
/// unbanded (grandfathered) state is NAMED, never normalized into a band
/// word. A STORED empty visibility is NOT grandfathered (issue daeab94d,
/// Kavosh #526): the Cedar entity carries `visibility = ""` — present, so
/// the `!(resource has visibility)` open arm does NOT match and
/// enforcement denies every non-creator — the label must say so. Such a
/// row is unstoreable since the write-surface cure; this branch serves the
/// legacy rows honestly.
pub fn report_mode(asset: &Asset) -> (Option<String>, String) {
    match &asset.auth_context {
        None => (None, "grandfathered".to_string()),
        Some(ctx) if ctx.visibility.is_empty() => (None, "invalid".to_string()),
        Some(ctx) => (Some(ctx.visibility.clone()), ctx.visibility.clone()),
    }
}

/// The explainer's candidate universe: the directory walk (bounded) ∪ the
/// band's sub-form entries ∪ the MEMBERS of every banded PDT-native group
/// ∪ the creator — the last three even when the directory has no row for
/// them (honest name-absence, never a dropped viewer). Issue 4e121dd1
/// (Kavosh #526): a native group grant is classified `kind:"group"` with
/// `members:N` — "enumerated from it" per the model doc — yet its members
/// were never candidates, so viewer_count omitted every one of them with
/// no caveat (prod: plt-agents@idp.tanbal.ir, 18 members). Each member now
/// rides the same evaluator as every other candidate; the member's
/// server-resolved groups let the band arm name it (`via band:<group>`).
/// Bounded by the same cap — a group past the remaining budget truncates
/// LOUD (`truncated`), never silently.
pub async fn build_candidate_universe(
    services: &crate::service::Services,
    asset: &Asset,
    ancestor_services: &[crate::service::Services],
) -> Result<(Vec<(String, Option<String>, String)>, bool)> {
    let owner_groups: Vec<String> = asset
        .auth_context
        .as_ref()
        .map(|ctx| ctx.owner_groups.clone())
        .unwrap_or_default();
    let mut candidates: Vec<(String, Option<String>, String)> = Vec::new(); // (sub, name, kind)
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut truncated = false;
    // ★ THE DIRECTORY WALK IS CHAINED TOO (nghr a7f909b5 — Kavosh #551;
    // the #671/4e121dd1 class's THIRD face): pre-cure the walk was the
    // REQUEST store's only, so at a mailbox leaf whose own directory is
    // EMPTY (the live estate's shape: the population lives at the
    // PARENT) a team/org row's universe was band ∪ creator alone — every
    // base-arm viewer omitted, and with no token_only band entry the
    // wire presented `viewer_count` with `caveats: []`: a viewer the
    // instrument PROVES (its own gate admits the caller) and omits,
    // silently. The band groups were chained in v0.3.83; the directory
    // never was. ONE store at a time, the tree's ancestors nearest-first
    // (never a sibling — `tree_ancestor_chain` is the direction oracle).
    for store in std::iter::once(services).chain(ancestor_services.iter()) {
        let mut cursor: Option<String> = None;
        loop {
            if candidates.len() >= ACCESS_WALK_CAP {
                truncated = true;
                break;
            }
            let page_cap = std::cmp::min(
                ACCESS_WALK_PAGE,
                (ACCESS_WALK_CAP - candidates.len()) as i64,
            );
            let (entries, next) =
                DirectoryService::list(store, page_cap, cursor.as_deref()).await?;
            for e in entries {
                if seen.insert(e.uuid.clone()) {
                    candidates.push((
                        e.uuid,
                        e.name,
                        e.kind.unwrap_or_else(|| "unknown".to_string()),
                    ));
                }
            }
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
    }
    if candidates.len() >= ACCESS_WALK_CAP {
        truncated = true;
    }
    for entry in &owner_groups {
        if uuid::Uuid::parse_str(entry).is_ok() && seen.insert(entry.clone()) {
            candidates.push((entry.clone(), None, "unknown".to_string()));
        }
    }
    // The banded native groups' members (4e121dd1) — the directory may
    // hold no row for them; the group row is the authority for its own.
    // ★ THE CHAIN (Ruling AK (b), ADD592 — pdt v0.3.83): a band name is
    // resolved at the request store AND every ANCESTOR store (the
    // structural provisioning tree — `tree_ancestor_chain`); pre-cure the
    // lookup was store-bound, so a group that exists only at an ancestor
    // contributed NO candidates and the explainer's viewer_count
    // undercounted exactly the members the evaluator admits (the PM's
    // viewer_count 1 datum, #671 — the universe lying, not the evaluator
    // denying). NEVER a sibling: the ancestor list is the tree's, not the
    // edges'. The directory walk stays the request store's (the named gap
    // is the band's groups).
    for entry in &owner_groups {
        for store in std::iter::once(services).chain(ancestor_services.iter()) {
            let Some(group) = store.groups().get_group_by_name(entry).await? else {
                continue;
            };
            for member in store.groups().list_members(&group.id).await? {
                if candidates.len() >= ACCESS_WALK_CAP {
                    truncated = true;
                    break;
                }
                if seen.insert(member.member_id.clone()) {
                    candidates.push((member.member_id, None, "unknown".to_string()));
                }
            }
        }
    }
    if seen.insert(asset.created_by.clone()) {
        candidates.push((asset.created_by.clone(), None, "unknown".to_string()));
    }
    Ok((candidates, truncated))
}

/// The access explainer (D5 slice 1 — "who can see this?", task 638274c2).
///
/// Computed by the SAME Cedar evaluator the read path enforces with:
/// every listed viewer's View request was run through the production
/// evaluator with the candidate's server-resolvable authorization inputs
/// (native groups ∪ chain-resolved memberships ∪ seats — the
/// `resolve_instance_authz_chained` path; the token-claims half is not
/// server-resolvable for other principals, so token-side memberships are
/// NAMED in `unenumerable` instead of undercounted silently). Read-only:
/// the caller must already hold View on the asset (the same gate
/// `get_asset` runs, admin bypass included and audited there).
#[utoipa::path(
    get,
    path = "/api/assets/{id}/access",
    params(
        ("id" = String, Path, description = "Asset ID (uuid or unique hex prefix)"),
    ),
    responses(
        (status = 200, description = "Access report", body = AssetAccessReport),
        (status = 403, description = "Caller cannot view the asset"),
        (status = 404, description = "Asset not found"),
    ),
    tag = "assets",
)]
pub async fn get_asset_access(
    tx: TenantState,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<Json<AssetAccessReport>> {
    // Prefix-resolving read — the same resolution get_asset serves.
    let asset = AssetService::resolve(tx.services(), &id).await?;

    // The caller's own gate: the SAME View check get_asset runs (audited
    // admin bypass included). A caller who cannot see the asset gets the
    // same 403 the asset surface gives — no new existence leak.
    if let Some(authorizer) = tx.authorizer() {
        if crate::cedar::enforcement::should_enforce_cedar(&asset) {
            let claims = extract_claims(&user);
            let resolved =
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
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

    // Mode: the stored visibility verbatim (report_mode — IT-pinned).
    let (visibility, mode) = report_mode(&asset);

    // ★ THE CHAIN (Ruling AK (b), pdt v0.3.83): the tree's ANCESTOR stores
    // — built ONCE, consumed by the band classification AND the candidate
    // universe (the two surfaces the #671 datum named store-bound). An
    // unopenable ancestor is NAMED, never silently dropped — the report
    // undercounts its bands loud.
    let mut ancestor_services: Vec<crate::service::Services> = Vec::new();
    if let Some(instance_id) = tx.instance_id() {
        let (ancestor_ids, _known) =
            crate::cedar::enforcement::tree_ancestor_chain(&tx.pool, instance_id);
        for id in ancestor_ids {
            match tx.pool.get_services(Some(&id)).await {
                Ok(s) => ancestor_services.push(s),
                Err(e) => tracing::warn!(
                    "access-explainer: ancestor store {} unopenable — the report undercounts its bands (FAIL-LOUD rider): {}",
                    id,
                    e
                ),
            }
        }
    }

    // Band classification.
    let owner_groups: Vec<String> = asset
        .auth_context
        .as_ref()
        .map(|ctx| ctx.owner_groups.clone())
        .unwrap_or_default();
    let mut grants = Vec::new();
    let mut unenumerable = Vec::new();
    for entry in &owner_groups {
        let (grant, unenum) = classify_band_entry(tx.services(), entry, &ancestor_services).await?;
        grants.push(grant);
        if let Some(u) = unenum {
            unenumerable.push(u);
        }
    }

    // Candidate universe: directory ∪ sub-form band entries ∪ banded native
    // groups' members ∪ creator (build_candidate_universe — IT-pinned).
    let (candidates, truncated) =
        build_candidate_universe(tx.services(), &asset, &ancestor_services).await?;

    // Per-candidate evaluation — the production evaluator with the
    // candidate's server-resolvable inputs (no token-claims half; the
    // residual class is named in `unenumerable`, not hidden).
    let authorizer = match tx.authorizer() {
        Some(a) => a,
        None => {
            return Err(ApiError::Internal(
                "authorizer unavailable — cannot compute the access report".to_string(),
            ))
        }
    };
    let mut viewers: Vec<AccessViewer> = Vec::new();
    for (sub, name, kind) in &candidates {
        let claims = JwtClaims {
            sub: sub.clone(),
            ..JwtClaims::default()
        };
        let resolved =
            crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
        let allowed = crate::cedar::enforcement::evaluate_view_noaudit(
            authorizer, &resolved, &claims, &asset,
        )?;
        if !allowed {
            continue;
        }
        let member_flag =
            resolved.workspace_member || resolved.seat_workspaces.iter().any(|w| w == &asset.id);
        let via = viewer_via(
            resolved.admin_bypass,
            sub,
            &asset,
            &resolved.effective_groups,
            member_flag,
            &mode,
        );
        viewers.push(AccessViewer {
            sub: sub.clone(),
            name: name.clone(),
            kind: kind.clone(),
            via,
        });
    }
    viewers.sort_by(|a, b| {
        a.name
            .as_deref()
            .unwrap_or("~")
            .cmp(b.name.as_deref().unwrap_or("~"))
            .then_with(|| a.sub.cmp(&b.sub))
    });

    // Standing caveats: the token-side membership class, named once.
    let mut caveats = Vec::new();
    if grants
        .iter()
        .any(|g| g.kind == "group" && g.entry.contains('@'))
    {
        caveats.push(
            "IdP-mirror group rows enumerate their PDT-native members; humans whose membership \
             rides only the IdP token claim (no native row) are not enumerable server-side"
                .to_string(),
        );
    }
    if mode == "invalid" {
        caveats.push(
            "the stored visibility is an EMPTY string — present on the Cedar entity and matched \
             by NO authorization arm: enforcement denies every non-creator/non-admin while this \
             label once read 'grandfathered' (open); re-band the asset (PUT /auth-context with a \
             vocabulary word) to restore access"
                .to_string(),
        );
    }
    if !unenumerable.is_empty() {
        caveats.push(
            "the viewer list is the evaluator-verified FLOOR over the directory + band entries; \
             the token-side grants named in `unenumerable` admit more — treat viewer_count as a \
             lower bound while any unenumerable grant is present"
                .to_string(),
        );
    }
    // ★ THE DISCLOSURE FOLLOWS THE UNIVERSE'S COVERAGE, NEVER A LIST OF
    // WORDS (nghr f2d26464 — Kavosh #552's FOURTH face of the instrument-
    // honesty class; the PM's draft ruling, the CPO's ratification — rahnama
    // s292). v0.3.87 keyed the floor caveat on `team || org` — a list of
    // words — and the class produced its fourth face the same day:
    // rbac.cedar's `public` arm (:41–47) and its no-visibility arm (:33–39,
    // the legacy grandfathered rows) admit EVERY authenticated principal,
    // so a public row at the same empty leaf answered `viewer_count 2 ·
    // caveats []`. THE FORM: the caveat fires whenever the candidate
    // universe cannot be complete by construction — for EVERY mode except
    // `private` (the creator-only universe is the one complete case; the
    // instance-admins bypass is its named, bounded residual). The admitting
    // CLASS is named by the mode in the text; whether the disclosure FIRES
    // never keys on a word list — a future visibility word never re-opens it.
    if mode != "private" {
        let admitting = match mode.as_str() {
            "team" | "org" => {
                "team/org visibility admits viewers through the base membership arms (workspace/org \
                 member) that no directory row may name"
            }
            "public" => {
                "public visibility admits EVERY authenticated principal — no directory walk can \
                 name them all"
            }
            "grandfathered" => {
                "this unbanded (grandfathered) row is open to EVERY authenticated principal — no \
                 directory walk can name them all"
            }
            _ => {
                "the stored visibility is outside the vocabulary — which principals it admits is \
                 the policy's to decide, and no directory walk can vouch for the set"
            }
        };
        caveats.push(format!(
            "{admitting} — the list is the evaluator-verified FLOOR over the chained directory + \
             band entries + banded groups' members + creator; treat viewer_count as a lower bound"
        ));
    }
    // The walk's own coverage is part of the answer: a capped walk names
    // its cap (the `truncated` flag is the machine leg; this is the human
    // one on the same wire).
    if truncated {
        caveats.push(format!(
            "the candidate walk hit its cap ({ACCESS_WALK_CAP}) — viewers beyond it are not evaluated"
        ));
    }

    Ok(Json(AssetAccessReport {
        id: asset.id.clone(),
        mode,
        visibility,
        grants,
        viewer_count: viewers.len(),
        viewers,
        unenumerable,
        candidates_evaluated: candidates.len(),
        truncated,
        caveats,
        computed_at: chrono::Utc::now().to_rfc3339(),
    }))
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
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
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
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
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
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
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
    let resolved = crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;

    // 365be03f: refuse lying absence — same contract as search. Phase 1b
    // (147a17fc): the merge makes the transport failure harmless — a
    // degraded TOKEN still carries PDT-native memberships, so Degraded
    // only refuses when BOTH sources are empty (zero = zero, honestly).
    if enrichment == crate::auth::AuthEnrichment::Degraded && resolved.effective_groups.is_empty() {
        return Err(ApiError::AuthDegraded);
    }

    // Batched Cedar filter (eea5bcff): one eval per distinct band tuple
    // instead of one per row — the same shape search rides. AUDIT (Ruling
    // ADD598): this pass NEVER writes — the request's ONE widening entry is
    // `audit_bypass_widening_once` over the page SERVED, below (the total
    // pass and the walk's intermediate pages are not served pages).
    fn filter_visible(
        tx: &TenantState,
        claims: &JwtClaims,
        resolved: &crate::cedar::enforcement::ResolvedAuthz,
        assets: Vec<Asset>,
    ) -> Vec<Asset> {
        match tx.authorizer() {
            Some(authorizer) => crate::cedar::enforcement::filter_by_permission_batched_resolved(
                authorizer,
                claims,
                resolved,
                tx.instance_id(),
                "View",
                assets,
            ),
            None => assets,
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
    let total = filter_visible(&tx, &claims, &resolved, all_matched).len() as u64;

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
        let vis = filter_visible(&tx, &claims, &resolved, assets);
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

    // AUDIT-WHEN-WIDENS (Ruling ADD598): the request's ONE entry — over
    // the page SERVED, naming the rows the ordinary arms would deny (or
    // nothing when the page widened nothing). A failed write denies.
    if let Some(authorizer) = tx.authorizer() {
        crate::cedar::enforcement::audit_bypass_widening_once(
            tx.services(),
            authorizer,
            &claims,
            &resolved,
            tx.instance_id(),
            "View",
            &visible,
        )
        .await?;
    }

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
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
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
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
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
        (status = 403, description = "Edit denied by Cedar (a reband of a stamped asset requires the creator arm / team-edit band arm / admin bypass)"),
        (status = 422, description = "Band refusal (BAND_REFUSAL): an explicit visibility of \"\" or outside public|org|team|private, or a confidentiality outside internal|confidential|restricted (empty allowed) — nothing stored. ASYMMETRY: create accepts an empty visibility (the default ladder composes the band); this PUT has no ladder and refuses it."),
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
                crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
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

    // Band VALUES are validated at the write surface (issue daeab94d,
    // Kavosh #526): the Cedar arms match exact literals, so an unknown or
    // empty visibility stored with a 200 silently strips every
    // non-creator's access while the explainer labels it — and the slice-2
    // selector writes through this exact PUT. 422 naming the value, loud;
    // nothing is stored.
    if let Err(msg) = crate::models::AuthContext::check_write(
        request.visibility.as_deref(),
        request.confidentiality.as_deref(),
    ) {
        return Err(ApiError::BandRefusal(msg));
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
