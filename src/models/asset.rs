//! Asset model

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use utoipa::ToSchema;

use super::auth_context::AuthContext;
use super::datetime_format;
use super::opt_datetime_format;
use super::Tag;

// Note: Asset types are handled through the tagging system using TagCategory::AssetType
// rather than a separate enum. This provides more flexibility and consistency.
// Common asset type tag values: document, concept, idea, data_entity, reference

/// Knowledge asset document
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Asset {
    #[serde(rename = "_id")]
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default)]
    pub tags: Vec<Tag>, // Asset type is determined by tags with category AssetType
    #[serde(default)]
    pub metadata: HashMap<String, serde_json::Value>,
    #[serde(with = "datetime_format")]
    pub created_at: DateTime<Utc>,
    #[serde(with = "datetime_format")]
    pub updated_at: DateTime<Utc>,
    /// THE SECOND STAMP (draft ruling (c), ADD576 — "two stamps"): the
    /// parent's ACTIVITY clock. `updated_at` stays the CONTENT clock (a
    /// write to the asset itself); `last_activity_at` moves when a child
    /// lands under this asset through a relation CREATE whose from-asset
    /// is this asset (RelationService::create) — a board orders by it, a
    /// staleness probe turns conservative on it, never lying. Absent
    /// (None) on every asset created before the cut and on every asset
    /// with no child activity yet: readers COALESCE to `updated_at` — no
    /// backfill, no fabricated stamp.
    //
    // THE STORAGE FACE (record #18's required leg — kavosh's fde06024
    // latent; a plain comment, NOT a doc comment: utoipa derives the
    // schema description from `///` and the API surface must not move for
    // a storage cure — the committed-artifact pin named exactly that):
    // the Mongo repository `$set`s this field as a NATIVE bson::DateTime
    // on every relation touch, and the Mongo read path is serde
    // end-to-end — so the FULL lane must read that form through the same
    // helper the compact lane (SearchResult) already carries. Without it a
    // relation-touched parent failed to hydrate on a Mongo-served store
    // ("invalid type: map, expected an RFC 3339 … string"); the helper
    // also keeps the legacy RFC3339-string form readable.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_datetime_format"
    )]
    pub last_activity_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub updated_by: String,
    // The same class on the same row (plain comment — see above):
    // `soft_delete` writes a chrono `Utc::now()` into a `doc!`, which lands
    // as a NATIVE bson::DateTime on Mongo — the field reads it through the
    // same helper (the row's datetime class is cured whole, not 1-of-2).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_datetime_format"
    )]
    pub deleted_at: Option<DateTime<Utc>>,
    /// Cedar authorization context — when present, Cedar policies are enforced.
    /// When absent (grandfathered assets), access is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_context: Option<AuthContext>,
}

/// Request to create a new asset
/// Note: Asset type should be specified via tags with category "asset_type"
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateAssetRequest {
    pub title: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub tags: Vec<super::AddTagRequest>, // Should include at least one AssetType tag
    #[serde(default)]
    pub metadata: HashMap<String, serde_json::Value>,
    /// Optional auth_context to set at creation time.
    /// GUARD (0e583f06): an omitted or empty band never stores — creates
    /// default to the caller's cohort band (visibility="team" + caller's
    /// groups), or "private" (creator-only, loud WARN) when the caller has
    /// no groups claim. Explicit non-empty visibility is honored as-is.
    ///
    /// THE CREATE/PUT ASYMMETRY (by design, 0e583f06 + daeab94d; documented
    /// at the API surface per rahnama's lean): on CREATE an EMPTY
    /// visibility (`""`) is ACCEPTED — it is the ladder's input, never a
    /// stored word — and a non-empty value outside
    /// `public|org|team|private` is a 422 BAND_REFUSAL (nothing stored).
    /// `confidentiality` is `internal|confidential|restricted` or empty.
    /// The same `""` visibility on `PUT /api/assets/{id}/auth-context` is
    /// REFUSED (422): a PUT stores what it is given and has no ladder to
    /// compose a default from. Clients that mean "the default" OMIT the
    /// band on create and never send `""` on a PUT.
    #[serde(default)]
    pub auth_context: Option<super::AuthContext>,
}

/// Request body: ADOPT an asset with a SPECIFIED id (same-uuid
/// materialization — CPO ruling 6d86ee70, the Path A adopt's first-class
/// path; replaces the barred direct-sqlite restore).
///
/// Additive: plain create keeps minting new uuids — this operation exists
/// ONLY for restoring a record whose uuid is locked elsewhere (the live
/// store holds zero copies; the row survives in a banked backup).
/// Duplicate-barred at the repository layer (refuses loudly if the uuid
/// exists live or soft-deleted). Provenance is REQUIRED — the call names
/// the banked source; it lands in the audit entry.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AdoptAssetRequest {
    pub title: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub tags: Vec<super::AddTagRequest>,
    #[serde(default)]
    pub metadata: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub auth_context: Option<super::AuthContext>,
    /// REQUIRED: the banked source the row is materialized from (e.g. the
    /// frozen pre-dirauth leaf backup / the pre-mutation full-store
    /// backup). Materialization needs custody + path, not recovery.
    pub provenance: String,
}

/// Request to update an existing asset
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateAssetRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<HashMap<String, serde_json::Value>>,
}

/// Request to MERGE metadata keys into an asset (issue a5daf31d) — upsert
/// per key, never a full-map replace. The delta-write surface for writers
/// that own a few keys (the runtime state report owns observed_state +
/// last_synced_at); keys not in the request are untouched.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct MergeMetadataRequest {
    pub metadata: HashMap<String, serde_json::Value>,
}

/// Request to update the authorization context of an asset
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateAuthContextRequest {
    /// One of `public|org|team|private`. An EXPLICIT empty string is
    /// REFUSED with 422 BAND_REFUSAL — unlike create, where `""` means
    /// "compose the ruled default": a PUT stores what it is given and has
    /// no ladder to fall back on; a stored `""` matches no authorization
    /// arm. Omit the field to leave it unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    /// Native group NAMES the band grants (an empty list CLEARS the band).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_groups: Option<Vec<String>>,
    /// One of `internal|confidential|restricted`, or empty (unclassified).
    /// Any other non-empty word is a 422 BAND_REFUSAL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidentiality: Option<String>,
    /// When true, cascade auth_context to all descendant assets via relation graph
    #[serde(default)]
    pub cascade: bool,
}

/// Search-index reconcile report — drift between the FTS index and the
/// live asset rows (the list-shows/GET-404 family: issues e410455a,
/// 92b7a94e, 49fe8037). The FTS index is DERIVED data keyed by
/// `assets.rowid`; the assets table is the truth. Drift classes:
/// - `orphan` — an indexed rowid with NO assets row at all (the asset was
///   hard-removed outside the trigger contract; a query matching it serves
///   nothing while the index still advertises it).
/// - `unindexed` — a live (non-deleted) assets row the FTS index does not
///   know: text search can never surface it.
/// `soft_deleted_indexed` is EXPECTED state (soft-delete keeps the index
/// entry; the read path filters `deleted_at IS NULL`) — informational, not
/// drift.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SearchIndexDrift {
    /// Rowids the FTS index knows (external-content index scan).
    pub indexed_rowids: u64,
    /// Live (non-deleted) asset rows — the truth the index must mirror.
    pub live_assets: u64,
    /// Indexed rowids with no assets row (drift).
    pub orphan_count: u64,
    /// Live assets missing from the index (drift).
    pub unindexed_count: u64,
    /// Soft-deleted rows still indexed — expected, informational.
    pub soft_deleted_indexed: u64,
    /// Bounded specimen of orphan ROWIDS (the asset ids are gone with the
    /// rows — rowids are the only handle that survives).
    pub orphan_samples: Vec<String>,
    /// Bounded specimen of unindexed ASSET ids.
    pub unindexed_samples: Vec<String>,
    /// true = the repair ran (full FTS rebuild) and these numbers are the
    /// POST-repair state (both drift classes must be 0).
    pub repaired: bool,
}

/// One-query staleness aggregate (LEG 2 rider — payam store-access
/// contract v1 §C.2): MAX(updated_at) + COUNT over the caller-visible
/// conservative superset matching the filter. `max_updated_at: None` with
/// `count: 0` is the HONEST empty (an empty mailbox/probe scope is a real
/// answer, never a lying absence).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StalenessProbe {
    /// Live, caller-visible rows matching the filter.
    pub count: u64,
    /// The newest updated_at in the match set (RFC3339), or null when the
    /// set is empty — the index high-water mark's comparison input.
    pub max_updated_at: Option<String>,
}

/// The auth_context reconstruction from the flattened band columns — the
/// ONE place the compact projection and the band-group representative
/// (v0.3.81) build it, so the two cannot drift: PRESENT iff any of the
/// three columns is `Some`; an absent member reads as the empty form.
pub fn auth_context_from_band_columns(
    visibility: Option<String>,
    confidentiality: Option<String>,
    owner_groups: Option<String>,
) -> Option<AuthContext> {
    if visibility.is_some() || confidentiality.is_some() || owner_groups.is_some() {
        Some(AuthContext {
            visibility: visibility.unwrap_or_default(),
            owner_groups: owner_groups
                .as_ref()
                .and_then(|g| serde_json::from_str(g).ok())
                .unwrap_or_default(),
            confidentiality: confidentiality.unwrap_or_default(),
        })
    } else {
        None
    }
}

/// One band-group row of the search total pass's COUNT form (pdt v0.3.81
/// — the O(store) read-path cure; the #670 analysis). The repository
/// aggregates the match set in SQL by the FULL Cedar-entity input tuple
/// (`created_by` · the auth_context band columns · the first-stored
/// `status`/`asset_type`/`workspace` tag values · the per-asset SEAT
/// flag) and returns one row per distinct tuple with its row count; the
/// caller evaluates Cedar ONCE per distinct (band, member-flag) — the
/// batched row filter's own dedup law — and the visible total is the sum
/// of the allowed groups. EXACT by the honest-total law (00318672): every
/// matched row belongs to exactly one group, and its group's
/// representative builds the same Cedar entity the row itself would (the
/// resource uid — the only per-row variant left — is referenced by no
/// policy). INTERNAL — never serialized to the wire.
#[derive(Debug, Clone)]
pub struct SearchBandGroup {
    pub created_by: String,
    /// The auth_context band columns verbatim from the row — the same
    /// `Option`s the compact projection reads.
    pub visibility: Option<String>,
    pub confidentiality: Option<String>,
    pub owner_groups: Option<String>,
    /// The FIRST-STORED tag value of each band category (the lowest rowid
    /// — the hydrator's storage order, pinned on both paths), `None` when
    /// the row carries no tag of that category.
    pub status: Option<String>,
    pub asset_type: Option<String>,
    pub workspace: Option<String>,
    /// The group's rows ARE the caller's seat workspaces (the 80bf2bf1
    /// per-asset seat OR — folded into the group key so one group carries
    /// ONE member flag).
    pub seat: bool,
    pub count: u64,
}

impl SearchBandGroup {
    /// Cedar-enforced iff the auth_context is present (the grandfathered
    /// rule, `should_enforce_cedar`).
    pub fn enforced(&self) -> bool {
        self.auth_context().is_some()
    }

    /// The auth_context this group's rows carry (the compact row's rule).
    pub fn auth_context(&self) -> Option<AuthContext> {
        auth_context_from_band_columns(
            self.visibility.clone(),
            self.confidentiality.clone(),
            self.owner_groups.clone(),
        )
    }

    /// The representative `Asset` — the Cedar-entity inputs every row of
    /// the group shares. The id is a sentinel: no policy references the
    /// resource uid, and the member flag is carried by `seat`, never
    /// derived from the id here.
    pub fn representative(&self) -> Asset {
        let now = Utc::now();
        let tags: Vec<Tag> = [
            ("status", &self.status),
            ("asset_type", &self.asset_type),
            ("workspace", &self.workspace),
        ]
        .into_iter()
        .filter_map(|(category, value)| {
            value.as_ref().map(|v| Tag {
                id: String::new(),
                category: category.to_string(),
                value: v.clone(),
                added_by: String::new(),
                added_at: now,
            })
        })
        .collect();
        Asset {
            id: "band-group".to_string(),
            title: String::new(),
            content: None,
            tags,
            metadata: HashMap::new(),
            created_at: now,
            updated_at: now,
            last_activity_at: None,
            created_by: self.created_by.clone(),
            updated_by: self.created_by.clone(),
            deleted_at: None,
            auth_context: self.auth_context(),
        }
    }
}

/// Compact search result — returned by /api/search by default
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SearchResult {
    #[serde(rename = "_id")]
    pub id: String,
    pub title: String,
    /// Auto-generated snippet (first 200 chars, markdown-stripped)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// Compact tags without noise fields (id, added_by, added_at)
    pub tags: Vec<TagSummary>,
    #[serde(with = "datetime_format")]
    pub updated_at: DateTime<Utc>,
    /// Birth-stamp — added v0.3.10 (fame bbb4882c): list consumers project
    /// created_at from search results; the compact shape previously dropped
    /// it, forcing downstream projections to fabricate updated_at into the
    /// created_at field.
    #[serde(with = "datetime_format")]
    pub created_at: DateTime<Utc>,
    /// The ACTIVITY clock (ratified (c), v0.3.72): the stamp a relation
    /// CREATE moves on its from-asset (the parent), while `updated_at`
    /// stays the CONTENT clock. Carried on the compact lane so list
    /// consumers (boards) can sort on activity without a per-row read —
    /// ABSENT from the object (never serialized as `null`) for an asset
    /// with no recorded activity: every pre-cut asset, and any asset never
    /// referenced. Readers COALESCE to `updated_at` rather than
    /// substituting it (the bbb4882c projection-fabrication class: never
    /// map two field names to one value).
    #[schema(nullable = false)]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_datetime_format"
    )]
    pub last_activity_at: Option<DateTime<Utc>>,
}

/// Tag without internal metadata — suitable for list/search views
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TagSummary {
    pub category: String,
    pub value: String,
}

/// Generate a compact snippet from markdown content.
///
/// Strips markdown syntax, collapses whitespace, and truncates at word boundary.
pub fn generate_snippet(content: &str, max_length: usize) -> Option<String> {
    if content.is_empty() {
        return None;
    }

    // Strip markdown syntax
    let text: String = content
        .lines()
        .map(|l| l.trim_start_matches('#').trim_start())
        .collect::<Vec<_>>()
        .join(" ")
        .replace("**", "")
        .replace("*", "")
        .replace("`", "")
        .replace("```", "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    if text.is_empty() {
        return None;
    }

    if text.len() <= max_length {
        return Some(text);
    }

    // Find a safe char boundary at or before max_length
    let mut end = max_length;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    if end == 0 {
        return Some(text);
    }

    // Truncate at word boundary within the safe range
    let truncated = &text[..end];
    Some(format!(
        "{}...",
        truncated
            .rsplit_once(' ')
            .map(|(w, _)| w)
            .unwrap_or(truncated)
    ))
}
