//! Directory name-map — uuid → {name, kind, email/role} (4474a038).
//!
//! Directory entries are PDT data (assets tagged `type=directory_entry` with
//! a unique `principal={uuid}` tag), populated from nghr employees, thq
//! directory rows, and tocpi user records via the upsert API or the
//! idempotent backfill. Resolution is decoupled from Kanidm (WS-A ruling).
//!
//! AC (4474a038): every known principal resolves; unknown id → LOUD
//! unresolved marker (never fake names); backfill idempotent.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Asset-type tag value for directory entries.
pub const DIRECTORY_ENTRY_TYPE: &str = "directory_entry";
/// Tag category carrying the principal uuid (unique lookup key).
pub const PRINCIPAL_TAG: &str = "principal";

/// A resolved directory entry: display data for a principal uuid.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryEntry {
    /// The principal uuid this entry resolves.
    pub uuid: String,
    /// Display name. `None` when no honest name is known — NEVER a fake name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Principal kind: "human" | "agent" | "service".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Email (or the raw identifier when no email exists).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Role string (opaque; e.g. "developer", "platform-services").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// R4 (ADD610), pdt v0.3.97: THE OWNER — the declared service principal
    /// that claimed this entry (claim-once). Absent on entries born before
    /// R4 (unclaimed: the first declared writer claims). The owner updates
    /// its own entry; a different declared writer is refused 409 — a name
    /// is never silently overwritten. Omitted on the wire when absent
    /// (`nullable = false`: the document never advertises a null the wire
    /// does not send — LAW 6).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub owner: Option<String>,
}

/// Asset-type tag value for THQ identity records (the health/sync census —
/// the One-Id workstream 4b4d87db; the entity config's `default_tags`).
pub const IDENTITY_TYPE_TAG: &str = "agent-identity";
/// The mem-* arm suffix (the runbook §1 pin: `mem-<channel8>@idp.tanbal.ir`).
pub const MEM_ARM_SUFFIX: &str = "@idp.tanbal.ir";
/// Metadata key carrying the principal sub on identity assets (the ONE-ID
/// Phase-1 ADD field — thq entities/agent_identity.toml `principal_sub`).
pub const PRINCIPAL_SUB_KEY: &str = "principal_sub";
/// Tag CATEGORY carrying the principal sub on ROSTER rows (`type=entity` —
/// the org catalogue, the nghr employee rows): Ruling Z's ONE STORED
/// ADDRESS FORM (nghr v0.3.56). The identity assets carry the sub as
/// METADATA (`principal_sub`); the roster carries it as a TAG. The roster
/// drift report reads THIS form (e517da0a acceptance (d), the roster class).
pub const PRINCIPAL_SUB_TAG: &str = "principal_sub";
/// Asset-type tag value for ROSTER rows (the org catalogue — the roster
/// arm's own wire form, `tag=type:entity`).
pub const ROSTER_TYPE_TAG: &str = "entity";
/// Metadata key carrying the fame leaf id (the entity config's `agent_id`).
pub const AGENT_ID_KEY: &str = "agent_id";
/// Metadata key carrying the payam channel address (the CHANNEL KEY — the
/// pin's authority when present; falls back to agent_id where the two
/// coincide, the Tanbal-cohort born form).
pub const CHANNEL_ADDRESS_KEY: &str = "channel_address";
/// Metadata key carrying the LEGACY memory-group name (the deprecated
/// fame-instance-id-derived form — the stale-key class the health reports).
pub const MEMORY_GROUP_KEY: &str = "memory_group";

/// One identity's directory-health row (4b4d87db): the gap line for a THQ
/// identity — the pin it SHOULD have, the sub it resolves to, and the state.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DirectoryHealthRow {
    /// The identity asset's id (the censused row).
    pub identity_asset_id: String,
    /// The identity's display name (the title, never a fabricated name).
    pub name: Option<String>,
    /// The fame leaf id (metadata.agent_id) — the memory-facade address.
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// The CHANNEL KEY (metadata.channel_address, else agent_id) — the pin's
    /// authority. First 8 hex = the mem-* name fragment.
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_key: Option<String>,
    /// The pin this identity SHOULD carry: `mem-<channel8>@idp.tanbal.ir`.
    pub pin: String,
    /// The principal sub — resolved from the ladder (metadata → arm member →
    /// legacy arm member → global directory name match). `None` = sub unknown
    /// (the loud skip class — never guessed).
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// The sub RECORDED on the identity (`metadata.principal_sub` — the
    /// Phase-1 ADD fill), verbatim. The drift report's discriminator
    /// (e517da0a): `None` while `sub` is `Some` = the recorded sub is
    /// MISSING (backfillable); `Some(x)` while `sub` is `Some(y)` and x ≠ y =
    /// the recorded sub DISAGREES with the mem-* binding (`state =
    /// "sub_drift"`). Never substituted with the resolved value.
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_sub: Option<String>,
    /// `ok` | `missing_arm` | `stale_key` | `missing_row` | `sub_unknown` |
    /// `sub_drift` (the recorded `principal_sub` disagrees with the mem-*
    /// binding — the sync SKIPS it loud, never adds a second member).
    pub state: String,
    /// Human-readable detail (what the sync would do, or why it skipped).
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The directory-health report (GET /api/directory/health — read-only): the
/// addressed store's identity census against its mem-* arms and the global
/// directory catalogue.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DirectoryHealthReport {
    /// The addressed store (None = the global store itself).
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    /// Identities censused in the store.
    pub identities_total: usize,
    /// Identities fully ok (arm + member + directory row all exact).
    pub ok: usize,
    /// The gap rows (every non-ok identity, state named).
    pub gaps: Vec<DirectoryHealthRow>,
    /// ★ THE DRIFT REPORT (e517da0a acceptance (d) — read-only): every
    /// identity whose RECORDED `principal_sub` DISAGREES with its mem-*
    /// binding. Served as its own section so a consumer never has to
    /// re-derive it by filtering `gaps` — the drift class is the one the
    /// sync must refuse to propagate, so it is named on its own. Empty
    /// when the recorded subs agree with the bindings.
    pub drift: Vec<DirectoryHealthRow>,
    /// Identities whose recorded `principal_sub` is MISSING (backfillable
    /// by the sync — the "missing" half of the drift report; the row is
    /// otherwise healthy, so it is counted here rather than filed as a gap).
    pub sub_unrecorded: usize,
    /// ★ THE ROSTER DRIFT REPORT (e517da0a acceptance (d), the roster class
    /// — Ruling Z's stored address form): the org catalogue's `type=entity`
    /// rows censused (the roster arm's own wire form, `tag=type:entity`).
    pub roster_total: usize,
    /// Roster rows whose `principal_sub` tag resolves to a directory entry
    /// whose name agrees with the row's.
    pub roster_ok: usize,
    /// Every non-ok roster row, state named (`sub_unrecorded` |
    /// `sub_malformed` | `no_directory_entry` | `name_drift`) — "rows whose
    /// principal_sub is missing or disagrees with the directory" (the
    /// directive's sentence), served as its own section. The identity census
    /// above never sees these rows: a roster row is not a THQ identity and
    /// carries no mem-* arm.
    pub roster_gaps: Vec<RosterHealthRow>,
    /// Report generation instant (RFC 3339).
    pub generated_at: String,
}

/// One ROSTER row's directory-health row (e517da0a acceptance (d), the
/// roster class): the org catalogue row's `principal_sub` TAG (Ruling Z's
/// stored address form) checked against the DIRECTORY at the addressed
/// store — the nghr backfill's own authority (it verifies the same lookup
/// before it writes a mapping row). Read-only; nothing is written.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RosterHealthRow {
    /// The roster (employee) asset's id — the censused row.
    pub employee_asset_id: String,
    /// The row's `name` tag (verbatim; the title's display name when the
    /// row carries no name tag; `None` when neither is known).
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The row's `entity_type` tag (e.g. "ai_agent", "human").
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    /// The sub RECORDED on the row (`principal_sub` tag value, verbatim).
    /// `None` = the address form is UNRECORDED (the backfill's class).
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_sub: Option<String>,
    /// `ok` | `sub_unrecorded` | `sub_malformed` | `no_directory_entry` |
    /// `name_drift` (the directory entry for the recorded sub carries a
    /// name that disagrees with the row's — the tag likely addresses the
    /// WRONG principal, a hand-reviewed mapping's own failure mode).
    pub state: String,
    /// The directory entry's name for the recorded sub, served verbatim so
    /// a `name_drift` row shows both sides (`None` when no entry resolved).
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory_name: Option<String>,
    /// Human-readable detail (the class, and what the backfill would do).
    #[schema(nullable = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The directory-sync report (POST /api/directory/sync): what changed
/// (additive-only), what was skipped loud, and the verify-after re-run.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DirectorySyncReport {
    /// The addressed store (None = the global store itself).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    /// mem-* groups CREATED (the pin names).
    pub groups_created: Vec<String>,
    /// Members ADDED to existing groups (`group:member` lines).
    pub members_added: Vec<String>,
    /// Directory entries UPSERTED (principal uuids, the global catalogue).
    pub entries_upserted: Vec<String>,
    /// Identity assets whose principal_sub metadata was backfilled (asset ids).
    pub subs_backfilled: Vec<String>,
    /// Identities SKIPPED loud (sub unresolvable — never guessed).
    pub skipped: Vec<DirectoryHealthRow>,
    /// The verify-after re-run of health (the response's own proof).
    pub verify_after: DirectoryHealthReport,
}

/// Request to upsert a directory entry (import path for nghr employees,
/// thq directory rows, tocpi user records).
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpsertDirectoryRequest {
    #[serde(default)]
    pub name: Option<String>,
    /// Principal kind: "human" | "agent" | "service".
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

/// The administer-gated resolve answer (e6aaacf0 cure, ADD549 ruling) —
/// identifiers ONLY, never content. `asset_id` is the membership-write
/// bridge: the user/agent asset carrying the entry's principal uuid as its
/// `sub` tag. `None` when the principal is known to the directory but has
/// no user/agent asset yet (the not-yet-logged-in stub case — the caller
/// decides, with the principal uuid already honest).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DirectoryResolveAnswer {
    /// The principal uuid the query resolved to.
    pub principal_uuid: String,
    /// Display name (the entry's honest name; absent when none is known —
    /// never a fake name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The user/agent asset id bridged via the `sub` tag — the target a
    /// membership relation writes to. Absent when no such asset exists yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
}

#[cfg(test)]
mod directory_tests {
    use super::*;

    #[test]
    fn entry_serializes_without_fake_names() {
        // A known principal with no display name serializes name-absent —
        // honest absence, never a fabricated name (4474a038 AC).
        let entry = DirectoryEntry {
            uuid: "9f2a3bed-0000".to_string(),
            name: None,
            kind: Some("agent".to_string()),
            email: None,
            role: None,
            owner: None,
        };
        let json = serde_json::to_value(&entry).unwrap();
        assert!(json.get("name").is_none());
        assert_eq!(json["kind"], "agent");
        // R4 (ADD610): an UNCLAIMED entry (pre-R4) omits `owner` on the wire —
        // never a null (LAW 6: the document's nullable = false is honest).
        assert!(json.get("owner").is_none());
    }

    #[test]
    fn entry_serializes_full_shape() {
        let entry = DirectoryEntry {
            uuid: "u-1".to_string(),
            name: Some("Saman".to_string()),
            kind: Some("agent".to_string()),
            email: Some("saman@tanbal.ir".to_string()),
            role: Some("platform-services".to_string()),
            owner: Some("thq-service".to_string()),
        };
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["name"], "Saman");
        assert_eq!(json["uuid"], "u-1");
        // R4 (ADD610): a CLAIMED entry carries its owner — the census reads it.
        assert_eq!(json["owner"], "thq-service");
    }
}
