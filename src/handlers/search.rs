//! Search handlers

use axum::{extract::Query, Json};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::{AuthenticatedUser, Enrichment};
use crate::cedar::enforcement::TenantState;
use crate::error::{ApiError, Result};
use crate::models::{
    generate_snippet, PaginatedResponse, SearchResult, StalenessProbe, TagSummary,
};
use crate::service::SearchService;

fn default_limit() -> i64 {
    20
}

fn default_snippet() -> bool {
    true
}

fn default_total() -> bool {
    true
}

/// Query parameters for search
/// Note: pagination fields inlined to work around serde_urlencoded#33 (flat breaks numeric deserialize)
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SearchParams {
    /// Page size — server-side default: 20 (page 1 = the 20 newest by
    /// updated_at DESC; follow next_cursor for more). Server-side maximum:
    /// 200 (MAX_PAGE_LIMIT — larger values clamp; LEG 2 bounded pages,
    /// issue 787505b7). Documented in the spec (issue b040d645 (d): the
    /// default was integrator-invisible).
    #[param(default = 20)]
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub cursor: Option<String>,
    pub q: Option<String>,
    /// Single tag filter (comma-separated for multiple: "type:document,status:draft")
    #[serde(default)]
    pub tag: Option<String>,
    /// Multiple tag filters. Every wire form is accepted (issues 12d3cb6a +
    /// b040d645 (c): serde_urlencoded has no sequence support — each value
    /// arrives as ONE string, so `Vec<String>` 400'd on every form the
    /// bridge emitted): a JSON-array string (the bridge's lossless form,
    /// `tags=%5B%22a%22%2C%22b%22%5D`), a comma-separated string (the `tag`
    /// param's documented convention, `tags=a,b`), or a true sequence.
    #[serde(default, deserialize_with = "deserialize_tags")]
    pub tags: Vec<String>,
    /// When true, return full Asset objects with complete content.
    /// Default: false (returns compact SearchResult with snippet)
    #[serde(default)]
    pub full_content: bool,
    /// When false, SKIP the content-fetch phase entirely — compact results
    /// carry no snippet field (issue 3fd2d848: callers that never render
    /// snippets — payam's channel walks — were paying one content-blob read
    /// per visible row on every search). Default: true (snippets fetched
    /// for the visible page).
    #[serde(default = "default_snippet")]
    pub snippet: bool,
    /// When false, SKIP the O(matched) total pass — the response OMITS the
    /// `total` field entirely (honest absence: the count is never a guess,
    /// never null-as-zero). For bounded-page callers that never read
    /// `total` (payam's walk branch, the fast-path enumerate, the census
    /// counter read, the console's page-1): the pass fetched and
    /// batch-Cedar-filtered the FULL match set on EVERY search (issue
    /// 114616ac — paydar's page-1 measured 9,166 ms upstream on a 7,708-row
    /// box; the >2 s slow-statement journal line was this pass hydrating
    /// the match set). Default: true — the flag's absence keeps today's
    /// behavior byte-identical (additive, wire-safe; payam adopts the flag
    /// on the train after this ships).
    #[serde(default = "default_total")]
    pub total: bool,
}

/// Split a comma-separated tag list (the `tag` param's documented
/// convention); empty segments are dropped.
fn split_tag_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

/// The `tags` visitor — module level (an impl inside a generic fn cannot
/// use the fn's lifetime, E0401). Handles every wire form: sequences
/// (visit_seq) and strings (visit_str — JSON-array string or
/// comma-separated).
struct TagsVisitor;

impl<'de> serde::de::Visitor<'de> for TagsVisitor {
    type Value = Vec<String>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a tag list: JSON array string, comma-separated tags, or a sequence")
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut out = Vec::new();
        while let Some(s) = seq.next_element::<String>()? {
            out.push(s);
        }
        Ok(out)
    }

    fn visit_str<E>(self, s: &str) -> std::result::Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        let trimmed = s.trim();
        if trimmed.starts_with('[') {
            return serde_json::from_str::<Vec<String>>(trimmed).map_err(E::custom);
        }
        Ok(split_tag_list(trimmed))
    }
}

/// Deserialize the `tags` query param across every wire form (issues
/// 12d3cb6a + b040d645 (c)). serde_urlencoded (axum's Query backend) has no
/// sequence support: each field value arrives as ONE string (first
/// occurrence wins for repeated params), so `Vec<String>` 400'd on every
/// form — "invalid type: string, expected a sequence". Accepted forms:
/// JSON-array string (the bridge's lossless form), comma-separated string
/// (the `tag` param's documented convention), or a true sequence.
/// std::result::Result is explicit — crate::error::Result shadows it.
fn deserialize_tags<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer.deserialize_any(TagsVisitor)
}

/// Internal helper to build the common tag_filters from the wire tag
/// forms (the `tag` scalar + the `tags` multi-form). Shared by /api/search
/// and the staleness probe (same filter grammar, LEG 2).
fn parse_tag_filters_from(tag: &Option<String>, tags: &[String]) -> Vec<(String, String)> {
    let mut all_tags = tags.to_vec();
    if let Some(tag) = tag {
        all_tags.push(tag.clone());
    }

    all_tags
        .iter()
        .flat_map(|t| t.split(','))
        .filter_map(|t| {
            let parts: Vec<&str> = t.splitn(2, ':').collect();
            if parts.len() == 2 {
                Some((parts[0].to_string(), parts[1].to_string()))
            } else {
                None
            }
        })
        .collect()
}

fn parse_tag_filters(params: &SearchParams) -> Vec<(String, String)> {
    parse_tag_filters_from(&params.tag, &params.tags)
}

/// Search assets — returns compact SearchResult by default, full Asset when full_content=true
/// Cedar filtering: assets the user cannot View are excluded from results.
/// Auth-degraded requests (enrichment failed → zero-attribute principal) answer
/// 503 auth_degraded instead of a lying 200-with-empty (issue 365be03f).
#[utoipa::path(
    get,
    path = "/api/search",
    params(SearchParams),
    responses(
        (status = 200, description = "Search results (compact SearchResult by default, full Asset when full_content=true)"),
        (status = 503, description = "Auth degraded — token claims could not be verified; body {error: auth_degraded, retryable: true}. Retry after re-authentication."),
    ),
    tag = "search",
)]
pub async fn search(
    tx: TenantState,
    user: AuthenticatedUser,
    Enrichment(enrichment): Enrichment,
    Query(mut params): Query<SearchParams>,
) -> Result<Json<serde_json::Value>> {
    // ── BOUNDED PAGES (LEG 2, 787505b7): the server-side page ceiling —
    // same contract as /api/assets (MAX_PAGE_LIMIT; the default 20 is
    // untouched; larger values clamp).
    params.limit = params
        .limit
        .clamp(1, crate::handlers::assets::MAX_PAGE_LIMIT);
    // 365be03f: a degraded principal carries no TOKEN authorization material;
    // the Cedar visibility filter would drop every row and answer
    // 200-with-empty — indistinguishable from genuine absence. Refuse
    // before any query. Phase 1b (147a17fc): the merge makes the transport
    // failure harmless — a degraded TOKEN still carries PDT-native
    // memberships, so Degraded only refuses when BOTH sources are empty
    // (zero = zero, honestly).
    let claims = crate::cedar::enforcement::extract_claims_for_cedar(&user);
    let resolved = crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
    if enrichment == crate::auth::AuthEnrichment::Degraded && resolved.effective_groups.is_empty() {
        return Err(ApiError::AuthDegraded);
    }
    let tag_filters = parse_tag_filters(&params);

    // Batched Cedar filter (eea5bcff): one eval per distinct band tuple
    // instead of one per row — a 904-row inbox was 904 Cedar evals per view.
    // Phase 1b: the resolved inputs (merged groups + admin bypass) ride the
    // wrapper. AUDIT (Ruling ADD598): this pass NEVER writes — the
    // request's ONE widening entry is `audit_bypass_widening_once` over the
    // page SERVED, below (the total pass and the walk's intermediate pages
    // are not served pages).
    fn filter_visible(
        tx: &TenantState,
        claims: &pep::oidc::types::JwtClaims,
        resolved: &crate::cedar::enforcement::ResolvedAuthz,
        assets: Vec<crate::models::Asset>,
    ) -> Vec<crate::models::Asset> {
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

    // ── 00318672: FILTER-THEN-PAGE ──
    // The page query used to run BEFORE the Cedar visibility filter (SQL
    // window first, filter after), so a small limit could land entirely
    // inside denied rows: an empty page-1 with a valid cursor and a
    // PRE-FILTER total while visible matches existed further down — a
    // lying absence indistinguishable from genuine no-data (paydar's
    // limit=1 specimen + ×6 repros, 2026-11-22). Two changes:
    //
    // 1. TOTAL — post-filter, and SKIPPABLE (114616ac). The full match set
    //    is fetched once (compact projection, batched tags —
    //    search_authz_rows), batch-Cedar-filtered (band-deduped: the eval
    //    count is bounded by distinct bands, not rows), and the visible
    //    count is the total. A pre-visibility total lies under any
    //    narrowed seat: it advertises rows the caller cannot open.
    //    SCALING EDGE CLOSED (114616ac): the pass is O(matched) per
    //    search — the store HAS grown an order of magnitude (paydar's box
    //    7,708 rows; page-1 measured 9,166 ms upstream), so the pass is
    //    now opt-OUT via `total=false` for bounded-page callers that never
    //    read it; when skipped the response omits `total` (honest absence)
    //    and the visibility prefilter (LEG 2) keeps narrowing in SQL for
    //    the callers that still want the count. Correctness first, then
    //    the bounded-page floor.
    //
    // 2. PAGE — a bounded catch-up walk: fetch a SQL page, filter it,
    //    accumulate, and keep walking until the caller's page is full or
    //    the match set is exhausted. next_cursor is the LAST VISIBLE
    //    row's keyset (or None at exhaustion) — never a row the caller
    //    cannot see. The walk is capped at max(20×limit, 400) SQL rows
    //    per request; at the cap the cursor is the walk's resumable
    //    position (the SQL window end — following it continues the walk
    //    without gaps or duplicates; a denied-row stretch longer than the
    //    cap simply spans requests).
    // v0.3.81 — THE TOTAL PASS'S COUNT FORM: the band-group aggregate
    // first (ONE query over the match set grouped by the Cedar-entity
    // inputs, one verdict per band, the allowed groups summed — no
    // match-set materialization, no tag hydration; the #670 read-path
    // analysis: the materialized pass WAS the O(store) slow-statement
    // family on the 48k-row message store). A backend without the
    // lane answers None → the materialized pass (today's shape) — the
    // two forms are pinned EQUIVALENT on the sqlite backend.
    let total: Option<u64> = if params.total {
        let prefilter = crate::cedar::enforcement::visibility_prefilter(&claims, &resolved);
        let groups = SearchService::search_band_groups_prefiltered(
            tx.services(),
            params.q.as_deref(),
            tag_filters.clone(),
            prefilter.as_ref(),
            &resolved.seat_workspaces,
        )
        .await?;
        match groups {
            Some(groups) => {
                if let Some(authorizer) = tx.authorizer() {
                    Some(crate::cedar::enforcement::count_visible_by_band_resolved(
                        authorizer,
                        &claims,
                        &resolved,
                        tx.instance_id(),
                        "View",
                        groups,
                    ))
                } else {
                    Some(groups.iter().map(|g| g.count).sum())
                }
            }
            None => {
                let all_matched = SearchService::search_authz_rows_prefiltered(
                    tx.services(),
                    params.q.as_deref(),
                    tag_filters.clone(),
                    prefilter.as_ref(),
                )
                .await?;
                Some(filter_visible(&tx, &claims, &resolved, all_matched).len() as u64)
            }
        }
    } else {
        // total=false (114616ac): the O(matched) pass does not run at all.
        None
    };

    let walk_cap = params.limit.saturating_mul(20).max(400);
    let mut page_cursor = params.cursor.clone();
    let mut visible: Vec<crate::models::Asset> = Vec::new();
    let mut next_cursor: Option<String> = None;
    let mut walked: i64 = 0;
    loop {
        let (assets, sql_next) = if params.full_content {
            SearchService::search(
                tx.services(),
                params.q.as_deref(),
                tag_filters.clone(),
                params.limit,
                page_cursor.as_deref(),
            )
            .await?
        } else {
            SearchService::search_compact(
                tx.services(),
                params.q.as_deref(),
                tag_filters.clone(),
                params.limit,
                page_cursor.as_deref(),
            )
            .await?
        };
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
            // page).
            next_cursor = if exact_fit_at_exhaustion {
                None
            } else {
                visible
                    .last()
                    .map(|a| format!("{}|{}", a.updated_at.to_rfc3339(), a.id))
            };
            break;
        }
        visible.extend(vis);
        match sql_next {
            None => {
                // Match set exhausted — everything visible is in hand.
                next_cursor = None;
                break;
            }
            Some(nc) if walked < walk_cap => page_cursor = Some(nc),
            Some(nc) => {
                // Walk cap hit with the page still unfilled: resume from the
                // SQL window end on the next request (may be a row the
                // caller cannot see — it is a keyset position, not a row
                // promise; the walk continues from there without gaps).
                next_cursor = Some(nc);
                break;
            }
        }
    }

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

    if params.full_content {
        // Legacy behavior: full assets, content included in the page query.
        Ok(Json(serde_json::to_value(PaginatedResponse {
            data: visible,
            next_cursor,
            total,
        })?))
    } else {
        // Compact path (default): the page rows carry NO content blobs —
        // one content fetch for the visible page (≤limit rows) → snippets
        // from those bodies (eea5bcff). The page itself came from the
        // filter-then-page walk above.
        //
        // 3fd2d848: snippet=false skips the content fetch entirely —
        // callers that never render snippets stop paying one blob read per
        // visible row. SearchResult.snippet is Option — None serializes as
        // an absent field.
        let contents = if params.snippet {
            let ids: Vec<String> = visible.iter().map(|a| a.id.clone()).collect();
            SearchService::get_contents(tx.services(), &ids).await?
        } else {
            std::collections::HashMap::new()
        };

        let results: Vec<SearchResult> = visible
            .into_iter()
            .map(|a| {
                let content = contents.get(&a.id).cloned().unwrap_or_default();
                SearchResult {
                    id: a.id,
                    title: a.title,
                    snippet: generate_snippet(&content, 200),
                    tags: a
                        .tags
                        .into_iter()
                        .map(|t| TagSummary {
                            category: t.category,
                            value: t.value,
                        })
                        .collect(),
                    updated_at: a.updated_at,
                    created_at: a.created_at,
                    // The activity clock rides the compact lane (paydar's
                    // 2026-12-24 nghr datum): a board sorting on activity
                    // needs it WITHOUT a per-row read — the N+1 fan-out
                    // class (787505b7). `None` for an asset with no
                    // recorded activity; readers coalesce to updated_at.
                    last_activity_at: a.last_activity_at,
                }
            })
            .collect();

        Ok(Json(serde_json::to_value(PaginatedResponse {
            data: results,
            next_cursor,
            total,
        })?))
    }
}

/// Query parameters for the staleness probe (LEG 2 rider — payam
/// store-access contract v1 §C.2). Same filter forms as /api/search
/// (q + the tag wire forms) minus pagination — the probe is ONE aggregate
/// over the whole match set by design ("one query, no walk").
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StalenessParams {
    pub q: Option<String>,
    /// Single tag filter (comma-separated for multiple: "type:document,status:draft")
    #[serde(default)]
    pub tag: Option<String>,
    /// Multiple tag filters — the same three wire forms as /api/search.
    #[serde(default, deserialize_with = "deserialize_tags")]
    pub tags: Vec<String>,
}

/// Staleness probe — ONE indexed aggregate: MAX(updated_at) + COUNT over
/// the caller-visible conservative superset matching the filter (LEG 2
/// rider, payam store-access contract v1 §C.2, word b0ef60fb
/// 2026-12-08). The freshen-gate second input + step-1 cross-check: an
/// index compares its high-water mark against the store's
/// max(updated_at) without walking the set — the block-350 specimen (a
/// word landing AFTER the index reconcile, invisible to both sweep and
/// serve) is caught by exactly this comparison. Same visibility contract
/// as the read planes: the probe answers over what the CALLER could see
/// (the conservative prefilter — never the raw store), Degraded+empty
/// refuses 503 (the 365be03f contract), and an empty match set is the
/// HONEST empty (count 0, max null) — never a lying absence.
#[utoipa::path(
    get,
    path = "/api/search/staleness",
    params(StalenessParams),
    responses(
        (status = 200, description = "Staleness aggregate over the caller-visible match set", body = StalenessProbe),
        (status = 503, description = "Auth degraded — token claims could not be verified; body {error: auth_degraded, retryable: true}. Retry after re-authentication."),
        (status = 504, description = "Statement budget exhausted (ADD596) — the COUNT/MAX statement was interrupted at the route's configured budget (PDT_STALENESS_STATEMENT_BUDGET_MS, default 6000 ms); body {error: statement_budget_exhausted, retryable: true, statement, budget_ms, elapsed_ms, request_id}. A quiet/fast store never produces it — an uncut serve answers 200 byte-identically to the pre-budget wire (the disclosure IFF the cut)."),
    ),
    tag = "search",
)]
pub async fn staleness(
    tx: TenantState,
    user: AuthenticatedUser,
    Enrichment(enrichment): Enrichment,
    Query(params): Query<StalenessParams>,
) -> Result<Json<StalenessProbe>> {
    let claims = crate::cedar::enforcement::extract_claims_for_cedar(&user);
    let resolved = crate::cedar::enforcement::resolve_instance_authz_chained(&tx, &claims).await?;
    if enrichment == crate::auth::AuthEnrichment::Degraded && resolved.effective_groups.is_empty() {
        return Err(ApiError::AuthDegraded);
    }
    let tag_filters = parse_tag_filters_from(&params.tag, &params.tags);
    let probe = SearchService::staleness_probe(
        tx.services(),
        params.q.as_deref(),
        &tag_filters,
        crate::cedar::enforcement::visibility_prefilter(&claims, &resolved).as_ref(),
    )
    .await?;
    Ok(Json(probe))
}

#[cfg(test)]
mod tags_wire_tests {
    use super::*;

    /// The wire forms the bridge and humans emit (issues 12d3cb6a +
    /// b040d645 (c)). serde_json drives the same visitor the query
    /// deserializer uses: arrays → visit_seq, strings → visit_str.
    #[derive(Debug, Deserialize)]
    struct Wire {
        #[serde(default, deserialize_with = "deserialize_tags")]
        tags: Vec<String>,
    }

    #[test]
    fn tags_json_array_string_parses_losslessly() {
        // The bridge's lossless form: tags=%5B%22type%3Adoc%22%2C%22scope%3Ax%22%5D
        let w: Wire = serde_json::from_str(r#"{"tags": "[\"type:doc\",\"scope:x\"]"}"#)
            .expect("JSON-array string parses");
        assert_eq!(w.tags, vec!["type:doc".to_string(), "scope:x".to_string()]);
    }

    #[test]
    fn tags_comma_separated_string_parses() {
        // The `tag` param's documented convention, on the `tags` key.
        let w: Wire = serde_json::from_str(r#"{"tags": "type:doc, scope:x"}"#)
            .expect("comma-separated parses");
        assert_eq!(w.tags, vec!["type:doc".to_string(), "scope:x".to_string()]);
    }

    #[test]
    fn tags_single_string_parses() {
        let w: Wire =
            serde_json::from_str(r#"{"tags": "status:pending"}"#).expect("single tag parses");
        assert_eq!(w.tags, vec!["status:pending".to_string()]);
    }

    #[test]
    fn tags_true_sequence_parses() {
        let w: Wire =
            serde_json::from_str(r#"{"tags": ["type:doc","scope:x"]}"#).expect("sequence parses");
        assert_eq!(w.tags, vec!["type:doc".to_string(), "scope:x".to_string()]);
    }

    #[test]
    fn tags_absent_defaults_empty() {
        let w: Wire = serde_json::from_str(r#"{}"#).expect("absent defaults");
        assert!(w.tags.is_empty());
    }

    #[test]
    fn tags_empty_string_is_empty_list() {
        let w: Wire = serde_json::from_str(r#"{"tags": ""}"#).expect("empty string parses");
        assert!(w.tags.is_empty());
    }

    #[test]
    fn tags_json_array_string_preserves_commas_in_values() {
        // The JSON form is lossless where comma-split would break: a tag
        // VALUE containing a comma survives.
        let w: Wire = serde_json::from_str(r#"{"tags": "[\"a,b\",\"c\"]"}"#)
            .expect("JSON array with embedded comma parses");
        assert_eq!(w.tags, vec!["a,b".to_string(), "c".to_string()]);
    }

    #[test]
    fn tags_malformed_json_array_is_an_error_not_garbage() {
        // A value that LOOKS like a JSON array but isn't must fail loud —
        // never silently become a garbage filter that matches nothing
        // (the lying-empty class).
        let result = serde_json::from_str::<Wire>(r#"{"tags": "[not json"}"#);
        assert!(result.is_err(), "malformed JSON array must error");
    }
}
