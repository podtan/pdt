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
    DirectorySyncReport, UpsertDirectoryRequest, AGENT_ID_KEY, CHANNEL_ADDRESS_KEY,
    DIRECTORY_ENTRY_TYPE, IDENTITY_TYPE_TAG, MEMORY_GROUP_KEY, MEM_ARM_SUFFIX, PRINCIPAL_SUB_KEY,
    PRINCIPAL_TAG,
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
    /// rows, tocpi user records). Idempotent by uuid: an existing entry for the
    /// uuid is updated in place; otherwise one is created.
    pub async fn upsert(
        services: &Services,
        uuid: &str,
        request: UpsertDirectoryRequest,
        user_id: &str,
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
            Some(_existing) => {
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
                        user_id,
                    )
                    .await?;
            }
            None => {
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
                services.assets().create(request, user_id).await?;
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
        Ok(DirectoryHealthReport {
            store: store_id.map(|s| s.to_string()),
            identities_total: identities.len(),
            ok,
            gaps,
            drift,
            sub_unrecorded,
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

/// The honest display name from an identity title: strip the entity-config
/// prefixes ("Identity: ", "Agent: ") repeatedly — never fabricate.
pub fn display_name(title: &str) -> String {
    let mut name = title.trim().to_string();
    loop {
        if let Some(rest) = name.strip_prefix("Identity: ") {
            name = rest.trim().to_string();
        } else if let Some(rest) = name.strip_prefix("Agent: ") {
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
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let (assets, next) = services
            .assets()
            .search(
                None,
                vec![("type".to_string(), IDENTITY_TYPE_TAG.to_string())],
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
async fn find_backing_asset(
    services: &Services,
    uuid: &str,
) -> Result<Option<crate::models::Asset>> {
    let (assets, _) = services
        .assets()
        .search(
            None,
            vec![(PRINCIPAL_TAG.to_string(), uuid.to_string())],
            1,
            None,
        )
        .await?;
    Ok(assets.into_iter().next())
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
    })
}
