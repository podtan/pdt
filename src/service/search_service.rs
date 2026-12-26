//! Search service

use crate::error::Result;
use crate::models::{Asset, SearchIndexDrift};
use crate::service::Services;
use std::collections::HashMap;

/// Service for search business logic
pub struct SearchService;

impl SearchService {
    /// Search assets by text and tags
    pub async fn search(
        services: &Services,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<Asset>, Option<String>)> {
        services
            .assets()
            .search(query, tag_filters, limit, cursor)
            .await
    }

    /// Compact search: page rows carry NO content — the caller fetches
    /// bodies for the visible page via `get_contents` after the Cedar
    /// filter (issue eea5bcff).
    pub async fn search_compact(
        services: &Services,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<Asset>, Option<String>)> {
        services
            .assets()
            .search_compact(query, tag_filters, limit, cursor)
            .await
    }

    /// Batch content fetch for the visible page (compact-path second phase).
    pub async fn get_contents(
        services: &Services,
        ids: &[String],
    ) -> Result<HashMap<String, String>> {
        services.assets().get_contents(ids).await
    }

    /// Full match set for the search plane's POST-FILTER total (issue
    /// 00318672): every live asset matching the filter, compact projection,
    /// batched tags. The handler batch-Cedar-filters the result — the
    /// visible count is the honest, caller-scoped total (a pre-visibility
    /// count lies under any narrowed seat: it advertises rows the caller
    /// cannot open).
    pub async fn search_authz_rows(
        services: &Services,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
    ) -> Result<Vec<Asset>> {
        services
            .assets()
            .search_authz_rows(query, tag_filters)
            .await
    }

    /// `search_authz_rows` with the conservative visibility prefilter
    /// (LEG 2, 787505b7) — the total pass narrows in SQL to a superset of
    /// the caller's Cedar-visible rows before the batch-Cedar filter.
    /// `prefilter: None` = byte-identical to `search_authz_rows`.
    pub async fn search_authz_rows_prefiltered(
        services: &Services,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
    ) -> Result<Vec<Asset>> {
        services
            .assets()
            .search_authz_rows_prefiltered(query, tag_filters, prefilter)
            .await
    }

    /// `search_authz_rows_prefiltered`'s COUNT form (pdt v0.3.81): the
    /// same match set as ONE band-group aggregate — the handler evaluates
    /// Cedar once per band and sums (no match-set materialization).
    /// `None` = no band-count lane on this backend → the materialized pass.
    pub async fn search_band_groups_prefiltered(
        services: &Services,
        query: Option<&str>,
        tag_filters: Vec<(String, String)>,
        prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
        seat_workspaces: &[String],
    ) -> Result<Option<Vec<crate::models::SearchBandGroup>>> {
        services
            .assets()
            .search_band_groups_prefiltered(query, tag_filters, prefilter, seat_workspaces)
            .await
    }

    /// One-query staleness aggregate (LEG 2 rider — payam contract §C.2):
    /// MAX(updated_at) + COUNT over the caller-visible conservative
    /// superset matching the filter. One aggregate query — no walk, no
    /// hydration, no content reads.
    pub async fn staleness_probe(
        services: &Services,
        query: Option<&str>,
        tag_filters: &[(String, String)],
        prefilter: Option<&crate::repository::traits::VisibilityPrefilter>,
    ) -> Result<crate::models::StalenessProbe> {
        services
            .assets()
            .staleness_probe(query, tag_filters, prefilter)
            .await
    }

    /// Search-index reconcile — the refresh contract for the derived FTS
    /// index (the list-shows/GET-404 family: e410455a, 92b7a94e,
    /// 49fe8037). Dry-run reports the drift; repair=true rebuilds the
    /// index from the assets table (the truth) and returns the
    /// post-repair state.
    pub async fn reconcile(
        services: &Services,
        repair: bool,
        sample_limit: u32,
    ) -> Result<SearchIndexDrift> {
        services
            .assets()
            .reconcile_search_index(repair, sample_limit)
            .await
    }
}
