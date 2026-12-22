//! The access-explainer report models (D5 slice 1 — task 638274c2).
//!
//! GET /api/assets/{id}/access answers "who can see this?" with the SAME
//! Cedar evaluator the read path enforces with — never a parallel
//! band-shape guess (the explainer that disagrees with enforcement is a
//! lie with a UI). Read-only: the caller must already hold View on the
//! asset (the same gate `get_asset` runs); the report discloses only
//! viewer identities relevant to an asset the caller can already see.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// One viewer of the asset — evaluator-verified (the candidate's View
/// request was run through the production evaluator, not inferred).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AccessViewer {
    /// The principal sub (the token identity the evaluator saw).
    pub sub: String,
    /// Directory display name — None when the principal has no directory
    /// row (the 4474a038 law: never a fabricated name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Directory kind: human | agent | service — "unknown" when absent.
    pub kind: String,
    /// The strongest grant that admits this viewer, by precedence:
    /// admin > creator > band:<entry> > member > public | org |
    /// grandfathered.
    pub via: String,
}

/// One `owner_groups` band entry, classified by how its membership
/// resolves server-side.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AccessGrant {
    /// The band entry verbatim.
    pub entry: String,
    /// group        — a PDT-native group row; members enumerated from it.
    /// sub          — a byte-exact principal-sub entry (eda88e15 arm);
    ///                the sub IS the viewer.
    /// platform_wide— a platform-wide IdP group name form with NO native
    ///                row (scope-guard list); membership rides the token
    ///                claim — NOT enumerable server-side.
    /// token_only   — a group name with no native row and no platform-wide
    ///                form; membership rides tokens — NOT enumerable.
    pub kind: String,
    /// For kind=group: the native member count. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<usize>,
}

/// A band entry whose full membership cannot be enumerated from
/// server-side data — named LOUD so the count reads as the floor it is
/// (the 52c212e0 specimen: idm_all_accounts@… means every account, and
/// the explainer must say so, not undercount silently).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UnenumerableGrant {
    pub entry: String,
    pub reason: String,
}

/// The access report.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AssetAccessReport {
    /// The asset id (echoed; `_id`-form parity with the asset surface).
    #[serde(rename = "_id")]
    pub id: String,
    /// The effective visibility mode: grandfathered (no auth_context —
    /// open access) | public | org | team | private | <verbatim unknown
    /// value> (honest passthrough, never normalized away).
    pub mode: String,
    /// The stored visibility field verbatim (None when unbanded).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    /// The stored band entries, classified (see AccessGrant.kind).
    pub grants: Vec<AccessGrant>,
    /// Evaluator-verified viewers (the floor — see unenumerable).
    pub viewers: Vec<AccessViewer>,
    /// viewers.len() — the count the chip renders.
    pub viewer_count: usize,
    /// Band entries whose membership rides tokens — the named residual
    /// between this floor and the true viewer set.
    pub unenumerable: Vec<UnenumerableGrant>,
    /// How many candidates the evaluator ran (the walk's cost, disclosed).
    pub candidates_evaluated: usize,
    /// True when the directory walk hit its cap — the viewer list is a
    /// truncated floor, never silently partial.
    pub truncated: bool,
    /// Standing caveats (the token-side membership class).
    pub caveats: Vec<String>,
    pub computed_at: String,
}
