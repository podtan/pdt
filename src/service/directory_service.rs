//! Directory service — uuid → {name, kind, email/role} name-map (4474a038).
//!
//! Directory entries are PDT data: assets tagged `type=directory_entry` with
//! a unique `principal={uuid}` tag, metadata {principal_uuid, kind, email,
//! role}, title = display name. Populated from nghr employees, thq directory
//! rows, and tocpi user records via the upsert API or the idempotent
//! backfill. Resolution is decoupled from Kanidm (WS-A ruling).
//!
//! AC (4474a038): every known principal resolves; unknown id → LOUD
//! unresolved marker (never fake names); backfill idempotent.

use std::collections::HashMap;

use crate::error::{ApiError, Result};
use crate::models::directory::{
    DirectoryEntry, DirectoryHealthReport, DirectoryHealthRow, DirectoryResolveAnswer,
    DirectorySyncReport, RosterHealthRow, UpsertDirectoryRequest, AGENT_ID_KEY,
    CHANNEL_ADDRESS_KEY, DIRECTORY_ENTRY_TYPE, IDENTITY_TYPE_TAG, MEMORY_GROUP_KEY, MEM_ARM_SUFFIX,
    PRINCIPAL_SUB_KEY, PRINCIPAL_SUB_TAG, PRINCIPAL_TAG, ROSTER_TYPE_TAG,
};
use crate::models::{AddTagRequest, CreateAssetRequest, UpdateAssetRequest};
use crate::service::Services;

/// Page size for backfill scans.
const BACKFILL_PAGE: i64 = 200;

/// Page size for the resolve-by-query scan (the directory is small by
/// design; the cursor loop covers larger directories honestly).
const LIST_PAGE: i64 = 200;

/// Directory service — uuid → {name, kind, email/role} name-map (4474a038).
pub struct DirectoryService;

impl DirectoryService {
    /// Resolve a principal uuid to its directory entry.
    ///
    /// Unknown id → LOUD unresolved marker (404 with the uuid echoed) — never a
    /// fake name (4474a038 AC).
    pub async fn resolve(services: &Services, uuid: &str) -> Result<DirectoryEntry> {
        if uuid.is_empty() {
            return Err(ApiError::BadRequest("uuid must be non-empty".to_string()));
        }
        match find_entry(services, uuid).await? {
            Some(entry) => Ok(entry),
            None => Err(ApiError::NotFound(format!(
                "unresolved_principal: no directory entry for uuid {}",
                uuid
            ))),
        }
    }

    /// Upsert a directory entry (import path for nghr employees, thq directory
    /// rows, tocpi user records). Idempotent by uuid for the OWNER: an
    /// existing entry is updated in place BY ITS OWNER; otherwise one is
    /// created, claimed by the writer. R4 (ADD610), pdt v0.3.97 — CLAIM-ONCE:
    /// a DIFFERENT declared writer on a claimed entry is refused 409 (the
    /// census reports the conflict; a name is never silently overwritten —
    /// the last-writer-wins this branch used to do is retired). The
    /// kind-scoped gate lives in the handler, beside its siblings' gates.
    pub async fn upsert(
        services: &Services,
        uuid: &str,
        request: UpsertDirectoryRequest,
        writer: &str,
    ) -> Result<DirectoryEntry> {
        if uuid.is_empty() {
            return Err(ApiError::BadRequest("uuid must be non-empty".to_string()));
        }

        let title = request
            .name
            .clone()
            .unwrap_or_else(|| format!("directory:{}", uuid));
        let mut metadata: HashMap<String, serde_json::Value> = HashMap::new();
        metadata.insert(
            "principal_uuid".to_string(),
            serde_json::Value::String(uuid.to_string()),
        );
        if let Some(kind) = &request.kind {
            metadata.insert("kind".to_string(), serde_json::Value::String(kind.clone()));
        }
        if let Some(email) = &request.email {
            metadata.insert(
                "email".to_string(),
                serde_json::Value::String(email.clone()),
            );
        }
        if let Some(role) = &request.role {
            metadata.insert("role".to_string(), serde_json::Value::String(role.clone()));
        }

        match find_entry(services, uuid).await? {
            Some(existing) => {
                // R4 (ADD610): CLAIM-ONCE — the entry is its owner's to update.
                // A pre-R4 entry (no owner recorded) is UNCLAIMED: the first
                // declared writer to reach this branch claims it (the handler's
                // gate has already proved the writer is declared for the kind).
                // A DIFFERENT owner is refused 409 — the name is never
                // silently overwritten.
                if let Some(owner) = existing.owner.as_deref() {
                    if owner != writer {
                        return Err(ApiError::DirectoryEntryClaimed {
                            uuid: uuid.to_string(),
                            owner: owner.to_string(),
                        });
                    }
                }
                // THE KIND IS THE GATE's KEY (R4): an owner updates its
                // entry's name — never its classification. A kind that moved
                // on an update would re-key the gate for every later write;
                // refused loud (400), never ignored silently.
                if let (Some(recorded), Some(sent)) = (
                    existing.kind.as_deref(),
                    request.kind.as_deref().map(str::trim),
                ) {
                    if !sent.is_empty() && sent != recorded {
                        return Err(ApiError::BadRequest(format!(
                            "directory entry {uuid} is recorded as kind '{recorded}' — the kind is the write gate's key and does not move on an update (R4)"
                        )));
                    }
                }
                // …AND IT NEVER DROPS: the metadata write is a replace, so an
                // update that OMITS the kind must carry the RECORDED kind
                // forward — a de-classified entry would re-key the gate
                // through omission (caught by the wire pin, not by reading).
                if request
                    .kind
                    .as_deref()
                    .map(str::trim)
                    .filter(|k| !k.is_empty())
                    .is_none()
                {
                    if let Some(recorded) = existing.kind.as_deref() {
                        metadata.insert(
                            "kind".to_string(),
                            serde_json::Value::String(recorded.to_string()),
                        );
                    }
                }
                metadata.insert(
                    "owner".to_string(),
                    serde_json::Value::String(writer.to_string()),
                );
                // Update in place — resolve the backing asset id from the entry.
                let backing = find_backing_asset(services, uuid).await?.ok_or_else(|| {
                    ApiError::Internal("directory entry vanished mid-upsert".to_string())
                })?;
                services
                    .assets()
                    .update(
                        &backing.id,
                        crate::models::UpdateAssetRequest {
                            title: Some(title),
                            content: None,
                            metadata: Some(metadata),
                        },
                        writer,
                    )
                    .await?;
            }
            None => {
                metadata.insert(
                    "owner".to_string(),
                    serde_json::Value::String(writer.to_string()),
                );
                let request = CreateAssetRequest {
                    title,
                    content: None,
                    tags: vec![
                        AddTagRequest {
                            category: "type".to_string(),
                            value: DIRECTORY_ENTRY_TYPE.to_string(),
                        },
                        AddTagRequest {
                            category: PRINCIPAL_TAG.to_string(),
                            value: uuid.to_string(),
                        },
                    ],
                    metadata,
                    auth_context: None,
                };
                services.assets().create(request, writer).await?;
            }
        }

        Self::resolve(services, uuid).await
    }

    /// List directory entries (paginated).
    pub async fn list(
        services: &Services,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<DirectoryEntry>, Option<String>)> {
        let (assets, next) = services
            .assets()
            .search(
                None,
                vec![("type".to_string(), DIRECTORY_ENTRY_TYPE.to_string())],
                limit,
                cursor,
            )
            .await?;
        let entries = assets
            .into_iter()
            .filter_map(|a| asset_to_entry(&a))
            .collect();
        Ok((entries, next))
    }

    /// Resolve a directory entry by free query (e6aaacf0 cure, ADD549
    /// ruling) — the administer-gated `GET /api/directory/resolve?q=`
    /// backend. Match order: exact principal uuid → email (case-insensitive)
    /// → display name (case-insensitive). Returns IDENTIFIERS ONLY (never
    /// content): the principal uuid, the honest display name, and the
    /// membership-write bridge — the user/agent asset id carrying the
    /// principal uuid as its `sub` tag (absent when the principal has no
    /// user/agent asset yet). Unknown q → LOUD 404, never a guess.
    pub async fn resolve_by_query(services: &Services, q: &str) -> Result<DirectoryResolveAnswer> {
        let q = q.trim();
        if q.is_empty() {
            return Err(ApiError::BadRequest(
                "q must be non-empty (email, username, or principal uuid)".to_string(),
            ));
        }
        let q_lower = q.to_lowercase();

        // Exact principal-uuid form first (the agent path's sub-ref input).
        let entry = if uuid::Uuid::parse_str(q).is_ok() {
            find_entry(services, q).await?
        } else {
            None
        };

        // Email / display-name scan over the directory (small by design —
        // the same bounded scan `list` serves; exact ci match, first hit).
        let entry = if entry.is_none() {
            let mut matched: Option<DirectoryEntry> = None;
            let mut cursor: Option<String> = None;
            loop {
                let (assets, next) = services
                    .assets()
                    .search(
                        None,
                        vec![("type".to_string(), DIRECTORY_ENTRY_TYPE.to_string())],
                        LIST_PAGE,
                        cursor.as_deref(),
                    )
                    .await?;
                for asset in &assets {
                    let candidate = match asset_to_entry(asset) {
                        Some(c) => c,
                        None => continue,
                    };
                    let email_hit = candidate
                        .email
                        .as_deref()
                        .map(|e| e.to_lowercase() == q_lower)
                        .unwrap_or(false);
                    let name_hit = candidate
                        .name
                        .as_deref()
                        .map(|n| n.to_lowercase() == q_lower)
                        .unwrap_or(false);
                    if email_hit || name_hit {
                        matched = Some(candidate);
                        break;
                    }
                }
                if matched.is_some() {
                    break;
                }
                match next {
                    Some(c) => cursor = Some(c),
                    None => break,
                }
            }
            matched
        } else {
            entry
        };

        let entry = entry.ok_or_else(|| {
            ApiError::NotFound(format!(
                "unresolved_query: no directory entry matches q '{q}'"
            ))
        })?;

        // The membership-write bridge: the user/agent asset carrying the
        // principal uuid as its `sub` tag (the backfill's own uuid
        // derivation — the same key the first-login link path matches).
        let (user_assets, _) = services
            .assets()
            .search(None, vec![("sub".to_string(), entry.uuid.clone())], 1, None)
            .await?;

        Ok(DirectoryResolveAnswer {
            principal_uuid: entry.uuid.clone(),
            display_name: entry.name.clone(),
            asset_id: user_assets.first().map(|a| a.id.clone()),
        })
    }

    /// Backfill directory entries from registry user/agent assets (4474a038) —
    /// IDEMPOTENT. Derives uuid → {name, kind, email} from what PDT already
    /// holds: sub-tagged user assets (tocpi user records; agent users with raw
    /// UUID emails get display names from their username tag) and agent assets
    /// (agent directory rows). Re-runs clean: existing entries are refreshed,
    /// absent ones created.
    pub async fn backfill(services: &Services, user_id: &str) -> Result<serde_json::Value> {
        let mut entries_upserted = 0usize;

        for asset_type in ["user", "agent"] {
            let mut cursor: Option<String> = None;
            loop {
                let (assets, next) = services
                    .assets()
                    .search(
                        None,
                        vec![("type".to_string(), asset_type.to_string())],
                        BACKFILL_PAGE,
                        cursor.as_deref(),
                    )
                    .await?;

                for asset in &assets {
                    let uuid = asset
                        .tags
                        .iter()
                        .find(|t| t.category == "sub")
                        .map(|t| t.value.clone())
                        .unwrap_or_else(|| asset.id.clone());
                    let kind = if asset_type == "agent" {
                        "agent"
                    } else {
                        "human"
                    };
                    let email = asset
                        .tags
                        .iter()
                        .find(|t| t.category == "email")
                        .map(|t| t.value.clone());
                    // Display name: username tag first; the title only when it is
                    // not the raw uuid/uuid-email form (agent users show raw UUID
                    // emails today — never surface one as a "name").
                    let name = asset
                        .tags
                        .iter()
                        .find(|t| t.category == "username")
                        .map(|t| t.value.clone())
                        .or_else(|| {
                            let title = asset.title.as_str();
                            let raw_uuid_title = title == uuid || email.as_deref() == Some(title);
                            if raw_uuid_title {
                                None
                            } else {
                                Some(title.to_string())
                            }
                        });

                    // Idempotent: an existing entry for this uuid is left
                    // as-is (the upsert API is the explicit import/refresh
                    // path) — re-runs clean, count reports true changes only.
                    if Self::resolve(services, &uuid).await.is_ok() {
                        continue;
                    }
                    let request = UpsertDirectoryRequest {
                        name,
                        kind: Some(kind.to_string()),
                        email,
                        role: None,
                    };
                    Self::upsert(services, &uuid, request, user_id).await?;
                    entries_upserted += 1;
                }

                match next {
                    Some(c) => cursor = Some(c),
                    None => break,
                }
            }
        }

        let summary: serde_json::Value =
            serde_json::json!({ "directory_entries_upserted": entries_upserted });
        Ok(summary)
    }

    // ========================================================================
    // The Directory health + sync surface (One Id Everywhere, task 4b4d87db —
    // the owner's amended prerequisite). Per-store identity census vs the
    // mem-* arms + the global directory catalogue. Guards live in the
    // handler (the UNION gate); the service is the pure engine.
    // ========================================================================

    /// HEALTH (read-only): census the addressed store's THQ identities
    /// (`type=agent-identity`), resolve each one's channel key and sub, and
    /// classify the gap against (a) the store's mem-* arms and (b) the
    /// global directory catalogue. Never writes.
    ///
    /// `store` = the addressed store's services (identities + arms live
    /// here); `global` = the root-store services (the directory catalogue).
    /// When the request is itself global the two are the same bundle and
    /// both halves read it.
    pub async fn health(
        store: &Services,
        global: &Services,
        family: &[&Services],
        store_id: Option<&str>,
    ) -> Result<DirectoryHealthReport> {
        let identities = census_identities(store).await?;
        let mut rows = Vec::new();
        for asset in &identities {
            rows.push(health_row(store, global, family, asset).await?);
        }
        let ok = rows.iter().filter(|r| r.state == "ok").count();
        // ★ THE DRIFT REPORT (e517da0a acceptance (d)): the disagreeing rows
        // served as their own section — never re-derived by a consumer.
        let drift = rows
            .iter()
            .filter(|r| r.state == "sub_drift")
            .cloned()
            .collect::<Vec<_>>();
        let sub_unrecorded = rows
            .iter()
            .filter(|r| r.recorded_sub.is_none() && r.sub.is_some())
            .count();
        let gaps = rows
            .into_iter()
            .filter(|r| r.state != "ok")
            .collect::<Vec<_>>();
        // ★ THE ROSTER DRIFT REPORT (e517da0a acceptance (d), the roster class —
        // Ruling Z's stored address form): the org catalogue's `type=entity`
        // rows, each one's `principal_sub` TAG checked against the DIRECTORY
        // at this store (the nghr backfill's own authority). A SEPARATE
        // census: a roster row is not a THQ identity (no channel key, no
        // mem-* arm), so the identity walk above never sees it — without
        // this leg "every disagreeing row" was answered for ONE of the two
        // row classes only. Read-only; nothing is written.
        let roster = census_by_type(store, ROSTER_TYPE_TAG).await?;
        let mut roster_rows = Vec::with_capacity(roster.len());
        for asset in &roster {
            roster_rows.push(roster_health_row(store, asset).await?);
        }
        // ★ THE AMBIGUOUS ROW IS A GAP ON THE WIRE WHATEVER ITS STATE (kavosh
        // c54e49aa, the PM's interim shape fb869705): a row carrying more than
        // one `principal_sub` tag resolves on the first value and may land
        // `ok` — a disclosure that lives only at the row level while the wire
        // serves gaps only is a LYING ABSENCE by another name (the reviewer
        // reads a clean ok count for a row the code itself flags ambiguous).
        // The row lands in `roster_gaps` with its existing state + the
        // AMBIGUOUS detail, and never counts a clean ok; the served surface
        // already exists — no new field (patch-class; the named
        // `sub_ambiguous` state + the separately-served count ride the next
        // document-changing cut).
        let roster_ok = roster_rows
            .iter()
            .filter(|(r, duplicates)| r.state == "ok" && *duplicates <= 1)
            .count();
        let roster_gaps = roster_rows
            .into_iter()
            .filter(|(r, duplicates)| r.state != "ok" || *duplicates > 1)
            .map(|(row, _)| row)
            .collect::<Vec<_>>();
        Ok(DirectoryHealthReport {
            store: store_id.map(|s| s.to_string()),
            identities_total: identities.len(),
            ok,
            gaps,
            drift,
            sub_unrecorded,
            roster_total: roster.len(),
            roster_ok,
            roster_gaps,
            generated_at: chrono::Utc::now().to_rfc3339(),
        })
    }

    /// SYNC (additive-only, idempotent, audited by the caller): fill the
    /// health gap from the authorities. Per identity, in order:
    /// 1. resolve the sub (ladder: metadata → pin-arm member → legacy-arm
    ///    member → global directory name match); unresolvable → LOUD skip
    ///    (never guessed — the task's "sub unknown" class);
    /// 2. the pin arm `mem-<channel8>@idp.tanbal.ir` missing → CREATE the
    ///    group + ADD the sub as member (Amendment #2: the arm must exist
    ///    before any stamp or team can reference it);
    /// 3. the pin arm exists but lacks the sub → ADD the member (additive;
    ///    a wrong member is never removed — that is the drain's decision);
    /// 4. the global directory entry missing → UPSERT it (name-form law:
    ///    the honest display name, kind=agent);
    /// 5. `principal_sub` metadata absent on the identity → backfill it
    ///    (read-modify-write preserving every other metadata key — the
    ///    identity's service_token is never touched or echoed).
    /// A stale legacy arm is REPORTED (health) but never removed here —
    /// additive-only; legacy removal is the drain phase.
    ///
    /// Idempotent: a second run performs zero actions (every step skips
    /// work already done). The caller writes ONE audit entry naming the
    /// admin + the delta (the AUDITED guard), then verify-after re-runs
    /// health (the response's own proof).
    pub async fn sync(
        store: &Services,
        global: &Services,
        family: &[&Services],
        store_id: Option<&str>,
        user_id: &str,
    ) -> Result<DirectorySyncReport> {
        let identities = census_identities(store).await?;
        let mut groups_created: Vec<String> = Vec::new();
        let mut members_added: Vec<String> = Vec::new();
        let mut entries_upserted: Vec<String> = Vec::new();
        let mut subs_backfilled: Vec<String> = Vec::new();
        let mut skipped: Vec<DirectoryHealthRow> = Vec::new();

        for asset in &identities {
            let meta = |key: &str| -> Option<String> {
                asset
                    .metadata
                    .get(key)
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            };
            let channel_key = meta(CHANNEL_ADDRESS_KEY).or_else(|| meta(AGENT_ID_KEY));
            let Some(channel_key) = channel_key else {
                skipped.push(DirectoryHealthRow {
                    identity_asset_id: asset.id.clone(),
                    name: Some(asset.title.clone()),
                    agent_id: meta(AGENT_ID_KEY),
                    channel_key: None,
                    pin: "(no channel key)".to_string(),
                    sub: None,
                    recorded_sub: None,
                    state: "sub_unknown".to_string(),
                    detail: Some(
                        "identity carries neither channel_address nor agent_id — cannot derive the pin"
                            .to_string(),
                    ),
                });
                continue;
            };
            let pin = pin_name(&channel_key);

            // ★ THE DRIFT GUARD (e517da0a) — BEFORE anything is written: a
            // recorded `principal_sub` that DISAGREES with the mem-*
            // binding is the drift class. Resolving through the ladder
            // would hand the RECORDED (stale) value to every write below
            // and add it as a SECOND member of the pin arm — corrupting the
            // key→sub binding the evaluator string-matches (one arm, two
            // subs = an authorization fork). The drift row is SKIPPED LOUD
            // and named; the drain re-keys it. Never propagated.
            let recorded = recorded_sub(asset);
            if let Some(binding) = binding_sub(store, global, family, asset, &pin).await? {
                if let Some(recorded) = recorded.as_deref() {
                    if recorded != binding {
                        skipped.push(DirectoryHealthRow {
                            identity_asset_id: asset.id.clone(),
                            name: Some(asset.title.clone()),
                            agent_id: meta(AGENT_ID_KEY),
                            channel_key: Some(channel_key.clone()),
                            pin: pin.clone(),
                            sub: Some(binding.clone()),
                            recorded_sub: Some(recorded.to_string()),
                            state: "sub_drift".to_string(),
                            detail: Some(format!(
                                "recorded principal_sub {recorded} DISAGREES with the mem-* binding {binding} — SKIPPED loud, nothing written (the binding is the authority; the drain re-keys the recorded value)"
                            )),
                        });
                        continue;
                    }
                }
            }

            // Sub ladder (1).
            let sub = match resolve_identity_sub(store, global, family, asset, &pin).await? {
                Some(s) => s,
                None => {
                    skipped.push(DirectoryHealthRow {
                        identity_asset_id: asset.id.clone(),
                        name: Some(asset.title.clone()),
                        agent_id: meta(AGENT_ID_KEY),
                        channel_key: Some(channel_key.clone()),
                        pin: pin.clone(),
                        sub: None,
                        recorded_sub: meta(PRINCIPAL_SUB_KEY),
                        state: "sub_unknown".to_string(),
                        detail: Some(
                            "sub unresolvable from metadata, arms, and the global directory — SKIPPED loud, never guessed (sync it after the IdP-edge mint lands)"
                                .to_string(),
                        ),
                    });
                    continue;
                }
            };

            // Pin arm (2) + member (3) — additive only.
            let existing = store.groups().get_group_by_name(&pin).await?;
            match existing {
                None => {
                    let group = store
                        .groups()
                        .create_group(
                            &pin,
                            &format!(
                                "mem-* arm for identity '{}' (One-Id sync 4b4d87db): the key→sub binding the evaluator's band arm string-matches; member = the principal sub",
                                asset.title
                            ),
                            user_id,
                        )
                        .await?;
                    store.groups().add_member(&group.id, &sub, user_id).await?;
                    groups_created.push(pin.clone());
                    members_added.push(format!("{pin}:{sub}"));
                }
                Some(group) => {
                    let members = store.groups().list_members(&group.id).await?;
                    if !members.iter().any(|m| m.member_id == sub) {
                        store.groups().add_member(&group.id, &sub, user_id).await?;
                        members_added.push(format!("{pin}:{sub}"));
                    }
                }
            }

            // Global directory entry (4).
            if find_entry(global, &sub).await?.is_none() {
                let request = UpsertDirectoryRequest {
                    name: Some(display_name(&asset.title)),
                    kind: Some("agent".to_string()),
                    email: None,
                    role: None,
                };
                Self::upsert(global, &sub, request, user_id).await?;
                entries_upserted.push(sub.clone());
            }

            // principal_sub metadata backfill (5) — read-modify-write so
            // every other metadata key (agent_id, channel_address,
            // service_token) survives byte-identical.
            if meta(PRINCIPAL_SUB_KEY).is_none() {
                let mut metadata = asset.metadata.clone();
                metadata.insert(
                    PRINCIPAL_SUB_KEY.to_string(),
                    serde_json::Value::String(sub.clone()),
                );
                store
                    .assets()
                    .update(
                        &asset.id,
                        UpdateAssetRequest {
                            title: None,
                            content: None,
                            metadata: Some(metadata),
                        },
                        user_id,
                    )
                    .await?;
                subs_backfilled.push(asset.id.clone());
            }
        }

        // Verify-after: the response re-runs health — the proof rides the
        // report (acceptance 3: re-run health = zero gaps, modulo the loud
        // skips which are named, never hidden).
        let verify_after = Self::health(store, global, family, store_id).await?;
        Ok(DirectorySyncReport {
            store: store_id.map(|s| s.to_string()),
            groups_created,
            members_added,
            entries_upserted,
            subs_backfilled,
            skipped,
            verify_after,
        })
    }
}

/// The mem-* pin name for a channel key: `mem-<first8>@idp.tanbal.ir`
/// (runbook §1 byte-form; the first 8 HEX of the CHANNEL KEY — never the
/// identity id, never the profile id, never derived from the sub).
pub fn pin_name(channel_key: &str) -> String {
    let key8: String = channel_key.chars().take(8).collect();
    format!("mem-{key8}{MEM_ARM_SUFFIX}")
}

/// The honest display name from a title: strip the entity-config prefixes
/// ("Identity: ", "Agent: ", and the org catalogue's "Entity: ") repeatedly
/// — never fabricate.
pub fn display_name(title: &str) -> String {
    let mut name = title.trim().to_string();
    loop {
        if let Some(rest) = name.strip_prefix("Identity: ") {
            name = rest.trim().to_string();
        } else if let Some(rest) = name.strip_prefix("Agent: ") {
            name = rest.trim().to_string();
        } else if let Some(rest) = name.strip_prefix("Entity: ") {
            name = rest.trim().to_string();
        } else {
            break;
        }
    }
    name
}

/// Census the addressed store's THQ identities (`type=agent-identity`
/// assets), cursor-paginated.
async fn census_identities(services: &Services) -> Result<Vec<crate::models::Asset>> {
    census_by_type(services, IDENTITY_TYPE_TAG).await
}

/// Census the addressed store's ROSTER rows (`type=entity` — the org
/// catalogue, the roster arm's own wire form), cursor-paginated. The same
/// walk the identity census takes, over the other row class.
async fn census_by_type(services: &Services, type_tag: &str) -> Result<Vec<crate::models::Asset>> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let (assets, next) = services
            .assets()
            .search(
                None,
                vec![("type".to_string(), type_tag.to_string())],
                LIST_PAGE,
                cursor.as_deref(),
            )
            .await?;
        out.extend(assets);
        match next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    Ok(out)
}

/// One ROSTER row's health row (e517da0a acceptance (d), the roster class —
/// Ruling Z's stored address form): the row's `principal_sub` TAG is the
/// RECORDED address; the DIRECTORY at the addressed store is the authority
/// (the nghr backfill verifies the same `GET /api/directory/{sub}` lookup
/// before it writes a mapping row). Pure read. The state machine, in order:
/// `sub_unrecorded` (no tag — the backfill's class) → `sub_malformed` (a tag
/// that is not a uuid — it can address nobody) → `no_directory_entry` (the
/// directory knows no such principal here — the sync's population step
/// precedes the backfill) → `name_drift` (a PROVABLE mismatch: the entry's
/// name and the row's `name` TAG are in the SAME naming convention and
/// disagree — the tag likely addresses the WRONG principal, a
/// hand-reviewed mapping's own failure mode) → `ok`.
///
/// ★ THE COMPARE INPUT IS THE `name` TAG ONLY (the PM's bar, s280/e63dce81
/// on kavosh a0a4aae9): a name GUESSED from a title is never a compare
/// input — a resolving `principal_sub` is correctly addressed by definition
/// (the sub IS the identity; the directory IS the authority — Ruling Z), and
/// a name mismatch between two stores can only mean the stores spell names
/// differently. The served `name` still falls back to the title's display
/// name (the document's promise); the compare does not.
/// ★ A CROSS-CONVENTION DIFFERENCE IS A DATUM, NEVER A DRIFT: a handle-form
/// name tag ("amir") against a display-form directory name ("Amir
/// Aghajanzadeh Gheshlaghi") reads `ok` with the difference disclosed in the
/// detail — never a gap in which a REAL drift could hide (the fleet-scale
/// noise risk once the backfill runs). ★ A ONE-TOKEN NAME ON EITHER SIDE
/// ESTABLISHES NO CONVENTION (kavosh f8e71ac6, the PM's bar 102e341b): the
/// provable `name_drift` needs multi-word names on BOTH sides; a mononym
/// directory entry vs a differing handle reads a datum. The
/// separately-counted datum rides the next document-changing cut.
/// ★ THE DUPLICATE DATUM (kavosh a0a4aae9 (iii) + c54e49aa): two
/// `principal_sub` tags resolve as the first value — the read is DISCLOSED
/// on every state the row lands in, never silent, and the AMBIGUOUS row is a
/// GAP ON THE WIRE whatever its state (the caller filters on the returned
/// duplicate count; a disclosure that lives only at the row level while the
/// wire serves gaps only is a lying absence). The named `sub_ambiguous`
/// state rides the next document-changing cut (the state enumeration belongs
/// to the document; this cut is patch-class — the document does not move).
async fn roster_health_row(
    store: &Services,
    asset: &crate::models::Asset,
) -> Result<(RosterHealthRow, usize)> {
    let tag = |category: &str| -> Option<String> {
        asset
            .tags
            .iter()
            .find(|t| t.category == category)
            .map(|t| t.value.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let sub_values: Vec<String> = asset
        .tags
        .iter()
        .filter(|t| t.category == PRINCIPAL_SUB_TAG)
        .map(|t| t.value.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let duplicates = sub_values.len();
    // ★ THE COMPARE INPUT: the `name` TAG only. The served name falls back
    // to the title's display name (the document promises it); the compare
    // below reads `name_tag`, never the served fallback.
    let name_tag = tag("name");
    let mut row = RosterHealthRow {
        employee_asset_id: asset.id.clone(),
        name: name_tag
            .clone()
            .or_else(|| Some(display_name(&asset.title)).filter(|s| !s.is_empty())),
        entity_type: tag("entity_type"),
        recorded_sub: sub_values.first().cloned(),
        state: String::new(),
        directory_name: None,
        detail: None,
    };
    let class =
        |row: RosterHealthRow, state: &str, detail: String| roster_class(row, state, detail);
    let Some(sub) = row.recorded_sub.clone() else {
        return Ok((disclose_duplicates(
            class(
                row.clone(),
                "sub_unrecorded",
                "the roster row carries NO principal_sub tag — the One-Id address form is UNRECORDED (the backfill's class; nothing to check against the directory)".to_string(),
            ),
            duplicates,
        ), duplicates));
    };
    if uuid::Uuid::parse_str(&sub).is_err() {
        return Ok((disclose_duplicates(
            class(
                row.clone(),
                "sub_malformed",
                format!("the principal_sub tag {sub:?} is not a uuid — it can address no principal (fix the tag before the backfill reads it)"),
            ),
            duplicates,
        ), duplicates));
    }
    let entry = find_entry(store, &sub).await?;
    let Some(entry) = entry else {
        return Ok((disclose_duplicates(
            class(
                row.clone(),
                "no_directory_entry",
                format!("the principal_sub tag {sub} has NO directory entry at this store — the directory is the authority (the backfill refuses this row; the sync's population step precedes it)"),
            ),
            duplicates,
        ), duplicates));
    };
    row.directory_name = entry.name.clone();
    let (state, detail) = match (name_tag.as_deref(), entry.name.as_deref()) {
        (Some(row_name), Some(entry_name)) if name_key(row_name) != name_key(entry_name) => {
            if same_name_form(row_name, entry_name) {
                // PROVABLE: both names in the SAME convention, disagreeing.
                (
                    "name_drift",
                    format!(
                        "the principal_sub tag {sub} resolves to a directory entry named {entry_name:?} but the roster row's name tag is {row_name:?} — the tag likely addresses the WRONG principal (the mapping is the backfill's authority; re-review the row)"
                    ),
                )
            } else {
                // A DATUM, NEVER A DRIFT: the sub resolves — the address is
                // correct by definition; the names differ across conventions
                // OR a one-token name on either side establishes no
                // convention to differ within (f8e71ac6).
                (
                    "ok",
                    format!(
                        "the principal_sub tag {sub} resolves to a directory entry at this store; the names differ but the mismatch is NOT provable (the row's name tag {row_name:?} vs the directory's {entry_name:?} — a cross-convention difference, or a one-token name on either side establishes no convention) — a DATUM, not a drift: a resolving sub is correctly addressed by definition (the separately-counted datum rides the next document cut)"
                    ),
                )
            }
        }
        (Some(_), Some(_)) => (
            "ok",
            format!("the principal_sub tag {sub} resolves to a directory entry at this store whose name agrees with the row's name tag"),
        ),
        (None, _) => (
            "ok",
            format!("the principal_sub tag {sub} resolves to a directory entry at this store; the row carries NO name tag — the name compare is SKIPPED (a name guessed from a title is never a compare input)"),
        ),
        (Some(_), None) => (
            "ok",
            format!("the principal_sub tag {sub} resolves to a directory entry at this store; the entry carries no honest name — the compare is skipped, never invented"),
        ),
    };
    Ok((
        disclose_duplicates(class(row, state, detail), duplicates),
        duplicates,
    ))
}

/// Stamp a roster row's state + detail (the row's facts ride along verbatim).
fn roster_class(mut row: RosterHealthRow, state: &str, detail: String) -> RosterHealthRow {
    row.state = state.to_string();
    row.detail = Some(detail);
    row
}

/// The duplicate-principal_sub disclosure (kavosh a0a4aae9 (iii)): two
/// `principal_sub` tags resolve as the first value — the read is disclosed
/// on every state the row lands in, never silent. The named `sub_ambiguous`
/// state is the next document-changing cut's (the state enumeration belongs
/// to the document; this cut is patch-class — the document does not move).
fn disclose_duplicates(mut row: RosterHealthRow, count: usize) -> RosterHealthRow {
    if count > 1 {
        row.detail = Some(format!(
            "{} ⚠ AMBIGUOUS: {count} principal_sub tags on this row — the first was read; fix the row before the backfill (the named sub_ambiguous state rides the next document cut)",
            row.detail.take().unwrap_or_default()
        ));
    }
    row
}

/// The naming-convention test for the roster drift class: a display-form
/// name carries whitespace ("Amir Aghajanzadeh Gheshlaghi"); a handle is one
/// token ("amir"). A mismatch ACROSS conventions is a datum, never a drift —
/// the stores spell names differently; a mismatch WITHIN one convention is
/// provable (the PM's bar, e63dce81).
/// ★ A CONVENTION IS ESTABLISHED ONLY BY MULTI-WORD NAMES ON BOTH SIDES
/// (the PM's bar on kavosh f8e71ac6, 102e341b): two ONE-token names cannot
/// establish a convention at all ("amir" vs "Am" — a mononym directory
/// display name reads as a handle), so a one-token-vs-one-token difference is
/// NOT provable and reads a datum; `name_drift` is reserved for a mismatch
/// where BOTH sides are multi-word (≥2 tokens each) — the provable form.
fn same_name_form(a: &str, b: &str) -> bool {
    let multi_word = |n: &str| n.split_whitespace().count() >= 2;
    multi_word(a) && multi_word(b)
}

/// The name-compare key for the roster drift class: case-folded, trimmed,
/// whitespace-collapsed. The directory's name and the roster's `name` tag
/// are the SAME name in two stores, so a difference that survives this
/// normalization is a real disagreement, never a formatting artifact.
fn name_key(name: &str) -> String {
    name.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Resolve one identity's principal sub — the ladder, in order:
/// 1. the identity's own `principal_sub` metadata (the Phase-1 ADD fill);
/// 2. the pin arm's member in this store (the key→sub binding where the
///    arm already exists);
/// 3. the LEGACY arm's member (the memory_group name, suffixed or bare —
///    the deprecated fame-id-derived form still carries the binding);
/// 4. the global directory by display-name match (the name-form law).
/// `None` = sub unknown — the caller SKIPS loud, never guesses.
///
/// ★ THE DRIFT CAVEAT (e517da0a): step 1 makes the RECORDED sub win, which
/// is correct for resolution but means a stale recorded sub silently
/// overrides the arm's binding. `binding_sub` is the same ladder WITHOUT
/// step 1 — the authority the recorded value is checked AGAINST by
/// `health_row` (the `sub_drift` state) and by `sync` (which refuses to
/// propagate a disagreeing sub into the pin arm).
async fn resolve_identity_sub(
    store: &Services,
    global: &Services,
    family: &[&Services],
    asset: &crate::models::Asset,
    pin: &str,
) -> Result<Option<String>> {
    if let Some(sub) = recorded_sub(asset) {
        return Ok(Some(sub));
    }
    binding_sub(store, global, family, asset, pin).await
}

/// The RECORDED `principal_sub` metadata (the Phase-1 ADD fill) — the
/// identity's own claim, never the resolved value. `None` when absent or
/// blank (the backfillable case).
fn recorded_sub(asset: &crate::models::Asset) -> Option<String> {
    asset
        .metadata
        .get(PRINCIPAL_SUB_KEY)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// The mem-* BINDING for one identity — the authority the recorded
/// `principal_sub` is drift-checked against. The resolution ladder WITHOUT
/// its metadata step: the pin arm's member, the legacy arm's member, the
/// family arms' member, the global directory by display-name match.
/// `None` = no binding exists to disagree with.
async fn binding_sub(
    store: &Services,
    global: &Services,
    family: &[&Services],
    asset: &crate::models::Asset,
    pin: &str,
) -> Result<Option<String>> {
    let meta = |key: &str| -> Option<String> {
        asset
            .metadata
            .get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };
    // 2. the pin arm's member.
    if let Some(group) = store.groups().get_group_by_name(pin).await? {
        let members = store.groups().list_members(&group.id).await?;
        if let Some(m) = members.first() {
            return Ok(Some(m.member_id.clone()));
        }
    }
    // 3. the legacy arm (memory_group metadata; suffixed then bare form).
    if let Some(legacy) = meta(MEMORY_GROUP_KEY) {
        for candidate in [format!("{legacy}{MEM_ARM_SUFFIX}"), legacy.clone()] {
            if candidate == pin {
                continue; // already tried as the pin arm
            }
            if let Some(group) = store.groups().get_group_by_name(&candidate).await? {
                let members = store.groups().list_members(&group.id).await?;
                if let Some(m) = members.first() {
                    return Ok(Some(m.member_id.clone()));
                }
            }
        }
    }
    // 3.5 the FAMILY arms (the One-Id amendment's "the mem-* binding
    // where it exists" — the Eynak-class cure): pre-runbook identities
    // whose legacy arms live in a SIBLING store of the same workspace
    // family (the fame store, an agent leaf). The binding is data that
    // already exists; the engine reads it across the family the union
    // gate already covers. Each sibling read degrades to absent — a dead
    // sibling store never fails the resolution.
    for family_store in family {
        if let Some(group) = family_store.groups().get_group_by_name(pin).await? {
            let members = family_store.groups().list_members(&group.id).await?;
            if let Some(m) = members.first() {
                return Ok(Some(m.member_id.clone()));
            }
        }
        if let Some(legacy) = meta(MEMORY_GROUP_KEY) {
            for candidate in [format!("{legacy}{MEM_ARM_SUFFIX}"), legacy.clone()] {
                if candidate == pin {
                    continue;
                }
                if let Some(group) = family_store.groups().get_group_by_name(&candidate).await? {
                    let members = family_store.groups().list_members(&group.id).await?;
                    if let Some(m) = members.first() {
                        return Ok(Some(m.member_id.clone()));
                    }
                }
            }
        }
    }
    // 4. the global directory by display-name match (exact ci).
    let want = display_name(&asset.title).to_lowercase();
    if !want.is_empty() {
        let mut cursor: Option<String> = None;
        loop {
            let (entries, next) =
                DirectoryService::list(global, LIST_PAGE, cursor.as_deref()).await?;
            for entry in entries {
                if entry
                    .name
                    .as_deref()
                    .map(|n| n.to_lowercase() == want)
                    .unwrap_or(false)
                {
                    return Ok(Some(entry.uuid));
                }
            }
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
    }
    Ok(None)
}

/// One identity's health row: resolve + classify (pure read; the state
/// machine the gap report and the sync's verify-after both serve).
async fn health_row(
    store: &Services,
    global: &Services,
    family: &[&Services],
    asset: &crate::models::Asset,
) -> Result<DirectoryHealthRow> {
    let meta = |key: &str| -> Option<String> {
        asset
            .metadata
            .get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };
    let agent_id = meta(AGENT_ID_KEY);
    let channel_address = meta(CHANNEL_ADDRESS_KEY);
    let channel_key = channel_address.clone().or_else(|| agent_id.clone());
    let Some(channel_key) = channel_key else {
        return Ok(DirectoryHealthRow {
            identity_asset_id: asset.id.clone(),
            name: Some(asset.title.clone()),
            agent_id,
            channel_key: None,
            pin: "(no channel key)".to_string(),
            sub: None,
            recorded_sub: None,
            state: "sub_unknown".to_string(),
            detail: Some(
                "identity carries neither channel_address nor agent_id — cannot derive the pin"
                    .to_string(),
            ),
        });
    };
    let pin = pin_name(&channel_key);
    let recorded = recorded_sub(asset);
    let binding = binding_sub(store, global, family, asset, &pin).await?;

    // ★ THE DRIFT LEG (e517da0a acceptance (d) — the drift report): the
    // RECORDED `principal_sub` is checked AGAINST the mem-* binding. A
    // disagreement is the drift class — the recorded value is stale (a
    // re-key at the IdP, a hand-edit, a bad backfill) and the binding is
    // the authority the evaluator string-matches. It must be NAMED, never
    // silently resolved away — and the sync must never propagate it.
    if let (Some(recorded), Some(binding)) = (recorded.as_deref(), binding.as_deref()) {
        if recorded != binding {
            return Ok(DirectoryHealthRow {
                identity_asset_id: asset.id.clone(),
                name: Some(asset.title.clone()),
                agent_id,
                channel_key: Some(channel_key),
                pin,
                sub: Some(binding.to_string()),
                recorded_sub: Some(recorded.to_string()),
                state: "sub_drift".to_string(),
                detail: Some(format!(
                    "recorded principal_sub {recorded} DISAGREES with the mem-* binding {binding} — the binding is the authority; the recorded value is stale (the drain re-keys it, the sync never propagates it)"
                )),
            });
        }
    }

    let sub = match binding.clone().or(recorded.clone()) {
        Some(sub) => sub,
        None => {
            return Ok(DirectoryHealthRow {
                identity_asset_id: asset.id.clone(),
                name: Some(asset.title.clone()),
                agent_id,
                channel_key: Some(channel_key),
                pin,
                sub: None,
                recorded_sub: None,
                state: "sub_unknown".to_string(),
                detail: Some(
                    "sub unresolvable from metadata, arms, and the global directory".to_string(),
                ),
            });
        }
    };

    // Stale legacy arm: the recorded memory_group's key fragment differs
    // from the live channel8 (the Amin-class row — re-keyed at the IdP, the
    // recorded name left behind).
    let stale_legacy = meta(MEMORY_GROUP_KEY)
        .map(|legacy| {
            let frag = legacy
                .trim()
                .trim_start_matches("mem-")
                .trim_end_matches(MEM_ARM_SUFFIX);
            let chan8: String = channel_key.chars().take(8).collect();
            frag != chan8
        })
        .unwrap_or(false);

    let arm = store.groups().get_group_by_name(&pin).await?;
    let arm_has_sub = match &arm {
        Some(g) => store
            .groups()
            .list_members(&g.id)
            .await?
            .iter()
            .any(|m| m.member_id == sub),
        None => false,
    };
    let row_present = find_entry(global, &sub).await?.is_some();

    let (state, detail) = if !arm_has_sub {
        (
            "missing_arm",
            match &arm {
                None => "pin arm absent — sync creates it + adds the sub".to_string(),
                Some(_) => "pin arm exists but the sub is not a member — sync adds it".to_string(),
            },
        )
    } else if stale_legacy {
        (
            "stale_key",
            "a legacy mem-* arm recorded under an older key still exists — the DRAIN removes it, never the sync (additive-only)"
                .to_string(),
        )
    } else if !row_present {
        (
            "missing_row",
            "global directory entry missing for the sub — sync upserts it".to_string(),
        )
    } else {
        ("ok", String::new())
    };

    Ok(DirectoryHealthRow {
        identity_asset_id: asset.id.clone(),
        name: Some(asset.title.clone()),
        agent_id,
        channel_key: Some(channel_key),
        pin,
        sub: Some(sub),
        recorded_sub: recorded,
        state: state.to_string(),
        detail: (!detail.is_empty()).then_some(detail),
    })
}

/// Find a directory entry asset by its principal tag and map it.
async fn find_entry(services: &Services, uuid: &str) -> Result<Option<DirectoryEntry>> {
    let backing = find_backing_asset(services, uuid).await?;
    Ok(backing.as_ref().and_then(asset_to_entry))
}

/// Find the backing asset for a principal uuid (principal tag lookup).
///
/// ★ A UUID'S HEX CASE IS NOT IDENTITY (RFC 4122) — the tag match is not
/// case-folded by the store (`t.value = ?`, BINARY collation), so the probe
/// is a short ladder: the canonical lowercase-hyphenated form first (the
/// hot path — one exact search on a canonical store), then the caller's
/// verbatim form, then the uppercase form (kavosh e8f72feb: an exact-case
/// probe answered a CORRECT principal `no_directory_entry`). A non-uuid
/// input passes through as the single verbatim probe — the lane's error
/// semantics never move.
async fn find_backing_asset(
    services: &Services,
    uuid: &str,
) -> Result<Option<crate::models::Asset>> {
    for probe in principal_probes(uuid) {
        let (assets, _) = services
            .assets()
            .search(None, vec![(PRINCIPAL_TAG.to_string(), probe)], 1, None)
            .await?;
        if let Some(asset) = assets.into_iter().next() {
            return Ok(Some(asset));
        }
    }
    Ok(None)
}

/// The principal-tag probe ladder for one uuid address (see
/// `find_backing_asset`): canonical → verbatim → uppercase, deduplicated.
fn principal_probes(uuid: &str) -> Vec<String> {
    let Ok(parsed) = uuid::Uuid::parse_str(uuid) else {
        return vec![uuid.to_string()];
    };
    let canonical = parsed.hyphenated().to_string();
    let upper = canonical.to_uppercase();
    let mut probes = vec![canonical.clone()];
    if uuid != canonical && uuid != upper {
        probes.push(uuid.to_string());
    }
    if upper != canonical {
        probes.push(upper);
    }
    probes
}

/// Map a backing asset to its directory entry (None when the asset is not a
/// directory entry).
fn asset_to_entry(asset: &crate::models::Asset) -> Option<DirectoryEntry> {
    let is_entry = asset
        .tags
        .iter()
        .any(|t| t.category == "type" && t.value == DIRECTORY_ENTRY_TYPE);
    if !is_entry {
        return None;
    }
    let meta_str = |key: &str| -> Option<String> {
        asset
            .metadata
            .get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };
    Some(DirectoryEntry {
        uuid: meta_str("principal_uuid").unwrap_or_else(|| asset.id.clone()),
        name: Some(asset.title.clone()).filter(|t| !t.is_empty() && !t.starts_with("directory:")),
        kind: meta_str("kind"),
        email: meta_str("email"),
        role: meta_str("role"),
        // R4 (ADD610): the claiming writer — absent on pre-R4 entries (unclaimed).
        owner: meta_str("owner"),
    })
}
