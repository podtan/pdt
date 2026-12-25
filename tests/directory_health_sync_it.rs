//! THE DIRECTORY HEALTH+SYNC IT GATES (One Id Everywhere, task 4b4d87db —
//! the owner's amended prerequisite: "an admin section which shows the gap
//! and a sync button").
//!
//! Acceptance pins (the task, binding):
//! (1) health on an empty store lists the identities as missing (rows AND
//!     arms — Amendment #2: the mem-* arm is part of the expected set);
//! (2) one sync fills them (the pin group + member + the directory row);
//! (3) re-run health = zero gaps (the verify-after proof rides the report);
//! (4) the audit entry names the admin + the delta (handler-level; the
//!     engine returns the delta the entry carries);
//! (5) a second sync changes NOTHING (idempotent);
//! (6) the non-admin 403 is the handler's UNION gate (unit-tested in the
//!     handler module: health_sync_gate_tests::gate_matrix);
//! (7) ADDITIVE-ONLY: the stale legacy arm SURVIVES the sync (removal is
//!     the drain phase, never the sync);
//! (8) sub_unknown → SKIPPED LOUD, never guessed.
//!
//! Run: cargo test --features sqlite-backend --test directory_health_sync_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use pdt::models::directory::{AGENT_ID_KEY, CHANNEL_ADDRESS_KEY, MEMORY_GROUP_KEY};
use pdt::models::{AddTagRequest, CreateAssetRequest};
use pdt::repository::{
    SqliteAssetRepository, SqliteAuditRepository, SqliteCollectionRepository,
    SqliteGroupRepository, SqliteRelationRepository,
};
use pdt::service::directory_service::{display_name, pin_name, DirectoryService};
use pdt::service::{AssetService, GroupService, Services};

const SUB: &str = "af84e721-7c11-4bd0-bdca-2900cd4a55bc";
const CHANNEL: &str = "7f874f51-3091-430c-b12d-6337cb626fcd";
const LEGACY_LEAF: &str = "929801e4-ee53-446b-a2aa-25bbc6b0b4df";
const ADMIN: &str = "admin-seat-sub";

async fn setup_sqlite() -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(":memory:")
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .expect("failed to connect to in-memory SQLite");

    let migration_sql = include_str!("../migrations/sqlite/001_initial.sql");
    sqlx::raw_sql(migration_sql)
        .execute(&pool)
        .await
        .expect("failed to run migrations");
    let owner_groups_sql =
        include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql");
    sqlx::raw_sql(owner_groups_sql)
        .execute(&pool)
        .await
        .expect("failed to run owner-groups side-table migration (004)");
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("failed to run activity-column migration (005)");
    let groups_sql = include_str!("../migrations/sqlite/002_groups.sql");
    sqlx::raw_sql(groups_sql)
        .execute(&pool)
        .await
        .expect("failed to run groups migrations");

    pool
}

async fn setup_services() -> Services {
    let pool = setup_sqlite().await;
    Services::from_repositories(
        SqliteAssetRepository::new(pool.clone()),
        SqliteRelationRepository::new(pool.clone()),
        SqliteCollectionRepository::new(pool.clone()),
        SqliteAuditRepository::new(pool.clone()),
        SqliteGroupRepository::new(pool.clone()),
    )
}

/// Seed the production shape (the Eynak-class row): an identity asset with
/// the legacy metadata form (agent_id = the fame leaf, memory_group = the
/// deprecated fame-id-derived arm name, NO principal_sub) + the LEGACY arm
/// group carrying the key→sub binding.
async fn seed_identity_legacy(services: &Services) -> String {
    let mut metadata = std::collections::HashMap::new();
    metadata.insert(
        AGENT_ID_KEY.to_string(),
        serde_json::Value::String(LEGACY_LEAF.to_string()),
    );
    metadata.insert(
        CHANNEL_ADDRESS_KEY.to_string(),
        serde_json::Value::String(CHANNEL.to_string()),
    );
    metadata.insert(
        MEMORY_GROUP_KEY.to_string(),
        serde_json::Value::String(format!("mem-{}", &LEGACY_LEAF[..8])),
    );
    let asset = services
        .assets()
        .create(
            CreateAssetRequest {
                title: "Agent: Negah".to_string(),
                content: None,
                tags: vec![AddTagRequest {
                    category: "type".to_string(),
                    value: "agent-identity".to_string(),
                }],
                metadata,
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("identity create");
    // The LEGACY arm (the deprecated fame-id-derived name) carries the
    // binding — the sub ladder's arm 3.
    let legacy_group = GroupService::create(
        services,
        &format!("mem-{}", &LEGACY_LEAF[..8]),
        "legacy arm",
        ADMIN,
    )
    .await
    .expect("legacy arm create");
    GroupService::add_member(services, &legacy_group.id, SUB, ADMIN)
        .await
        .expect("legacy member add");
    asset.id
}

#[tokio::test]
async fn ac1_health_lists_the_gap_before_sync() {
    let services = setup_services().await;
    seed_identity_legacy(&services).await;

    let report = DirectoryService::health(&services, &services, &[], Some("test-store"))
        .await
        .expect("health");
    assert_eq!(report.identities_total, 1, "the identity is censused");
    assert_eq!(report.ok, 0, "nothing is ok before the sync");
    assert_eq!(report.gaps.len(), 1, "the gap is listed");
    let gap = &report.gaps[0];
    assert_eq!(
        gap.pin,
        pin_name(CHANNEL),
        "the pin is the CHANNEL-key form"
    );
    assert_eq!(
        gap.sub,
        Some(SUB.to_string()),
        "the sub resolves via the legacy arm"
    );
    assert_eq!(gap.state, "missing_arm", "the pin arm is absent");
    // ★ THE "MISSING" HALF OF THE DRIFT REPORT (acceptance (d)): this
    // identity carries NO recorded principal_sub (the pre-runbook birth
    // form) — the row is otherwise healthy, so it is COUNTED as
    // unrecorded rather than filed as a gap. The sync backfills it.
    assert_eq!(gap.recorded_sub, None, "no recorded sub on this row");
    assert_eq!(
        report.sub_unrecorded, 1,
        "the missing recorded sub is counted in the drift report"
    );
    assert!(
        report.drift.is_empty(),
        "a MISSING recorded sub is not drift (nothing to disagree with)"
    );
}

#[tokio::test]
async fn ac2_sync_fills_the_gap_and_verify_after_is_clean() {
    let services = setup_services().await;
    seed_identity_legacy(&services).await;

    let report = DirectoryService::sync(&services, &services, &[], Some("test-store"), ADMIN)
        .await
        .expect("sync");
    assert_eq!(
        report.groups_created,
        vec![pin_name(CHANNEL)],
        "the pin arm is created (Amendment #2)"
    );
    assert_eq!(
        report.members_added,
        vec![format!("{}:{}", pin_name(CHANNEL), SUB)],
        "the sub is the member"
    );
    assert_eq!(
        report.entries_upserted.len(),
        1,
        "the global directory row is upserted"
    );
    assert_eq!(
        report.skipped.len(),
        0,
        "nothing is skipped when the sub resolves"
    );
    // (3) verify-after: the pin arm + member + row are all in place. The
    // ONLY remaining gap is the honest stale_key line — the legacy arm
    // survives by design (additive-only) and reads as the drain's residue.
    assert_eq!(report.verify_after.gaps.len(), 1);
    assert_eq!(report.verify_after.gaps[0].state, "stale_key");
}

#[tokio::test]
async fn ac3_verify_after_zero_gaps_on_a_clean_store() {
    // The acceptance's empty-store shape: an identity with NO legacy arm —
    // one sync fills everything and the verify-after is genuinely zero-gap.
    let services = setup_services().await;
    let mut metadata = std::collections::HashMap::new();
    metadata.insert(
        CHANNEL_ADDRESS_KEY.to_string(),
        serde_json::Value::String(CHANNEL.to_string()),
    );
    services
        .assets()
        .create(
            CreateAssetRequest {
                title: "Agent: Clean".to_string(),
                content: None,
                tags: vec![AddTagRequest {
                    category: "type".to_string(),
                    value: "agent-identity".to_string(),
                }],
                metadata,
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("identity create");
    // The sub must resolve — seed the global directory entry by name.
    DirectoryService::upsert(
        &services,
        SUB,
        pdt::models::directory::UpsertDirectoryRequest {
            name: Some("Clean".to_string()),
            kind: Some("agent".to_string()),
            email: None,
            role: None,
        },
        ADMIN,
    )
    .await
    .expect("directory seed");

    let before = DirectoryService::health(&services, &services, &[], Some("test-store"))
        .await
        .expect("health before");
    assert_eq!(
        before.gaps.len(),
        1,
        "missing arm + the sub resolves by name"
    );

    let report = DirectoryService::sync(&services, &services, &[], Some("test-store"), ADMIN)
        .await
        .expect("sync");
    assert!(
        report.verify_after.gaps.is_empty(),
        "zero gaps after one sync"
    );
    assert_eq!(report.verify_after.ok, 1);
    assert!(
        report.verify_after.drift.is_empty(),
        "a clean store reports an EMPTY drift section"
    );
}

#[tokio::test]
async fn ac5_second_sync_changes_nothing() {
    let services = setup_services().await;
    seed_identity_legacy(&services).await;

    let first = DirectoryService::sync(&services, &services, &[], Some("test-store"), ADMIN)
        .await
        .expect("sync 1");
    let second = DirectoryService::sync(&services, &services, &[], Some("test-store"), ADMIN)
        .await
        .expect("sync 2");
    assert!(second.groups_created.is_empty(), "idempotent: no re-create");
    assert!(second.members_added.is_empty(), "idempotent: no re-add");
    assert!(
        second.entries_upserted.is_empty(),
        "idempotent: no re-upsert"
    );
    assert!(
        second.subs_backfilled.is_empty(),
        "idempotent: the metadata backfill landed once (first run backfilled {:?})",
        first.subs_backfilled
    );
}

#[tokio::test]
async fn ac7_additive_only_the_legacy_arm_survives() {
    let services = setup_services().await;
    seed_identity_legacy(&services).await;
    let legacy_name = format!("mem-{}", &LEGACY_LEAF[..8]);

    DirectoryService::sync(&services, &services, &[], Some("test-store"), ADMIN)
        .await
        .expect("sync");

    let legacy = services
        .groups()
        .get_group_by_name(&legacy_name)
        .await
        .expect("legacy lookup");
    assert!(
        legacy.is_some(),
        "ADDITIVE-ONLY: the stale legacy arm survives the sync (the drain removes it, never the sync)"
    );
}

#[tokio::test]
async fn ac8_sub_unknown_is_skipped_loud_never_guessed() {
    let services = setup_services().await;
    // An identity with NO resolvable sub: no metadata sub, no arms, and no
    // directory entry matching its display name.
    let mut metadata = std::collections::HashMap::new();
    metadata.insert(
        AGENT_ID_KEY.to_string(),
        serde_json::Value::String("deadbeef-0000-0000-0000-000000000000".to_string()),
    );
    services
        .assets()
        .create(
            CreateAssetRequest {
                title: "Agent: Ghost".to_string(),
                content: None,
                tags: vec![AddTagRequest {
                    category: "type".to_string(),
                    value: "agent-identity".to_string(),
                }],
                metadata,
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("ghost identity create");

    let report = DirectoryService::sync(&services, &services, &[], Some("test-store"), ADMIN)
        .await
        .expect("sync");
    assert_eq!(report.skipped.len(), 1, "the ghost is skipped");
    assert_eq!(report.skipped[0].state, "sub_unknown");
    assert!(
        report.groups_created.is_empty(),
        "never guessed: no arm created for an unresolvable sub"
    );
    // The verify-after still names it — the skip is loud, never hidden.
    assert_eq!(report.verify_after.gaps.len(), 1);
    assert_eq!(report.verify_after.gaps[0].state, "sub_unknown");
}

#[tokio::test]
async fn stale_key_row_is_reported_and_the_pin_still_fills() {
    // The Amin-class row: the recorded memory_group derives from an OLDER
    // key than the live channel_address — health reports stale_key once the
    // pin arm exists; the sync fills the pin (the drain removes the legacy).
    let services = setup_services().await;
    let asset_id = seed_identity_legacy(&services).await;
    DirectoryService::sync(&services, &services, &[], Some("test-store"), ADMIN)
        .await
        .expect("sync");

    let report = DirectoryService::health(&services, &services, &[], Some("test-store"))
        .await
        .expect("health 2");
    // The pin arm now exists with the sub; the LEGACY arm (a different key)
    // still exists → the row reads stale_key, NOT ok.
    assert_eq!(report.gaps.len(), 1, "the stale legacy is the one gap");
    assert_eq!(report.gaps[0].state, "stale_key");
    assert_eq!(report.gaps[0].identity_asset_id, asset_id);
    assert_eq!(
        report.gaps[0].pin,
        pin_name(CHANNEL),
        "the pin is the LIVE channel-key form, not the legacy one"
    );
}

#[test]
fn pin_name_is_the_byte_form() {
    // The runbook §1 pin: mem-<first8 of the CHANNEL key>@idp.tanbal.ir.
    assert_eq!(
        pin_name("7f874f51-3091-430c-b12d-6337cb626fcd"),
        "mem-7f874f51@idp.tanbal.ir"
    );
    assert_eq!(
        pin_name("a860941e-ffaa-4f25-8499-e11bc300537e"),
        "mem-a860941e@idp.tanbal.ir"
    );
}

#[test]
fn display_name_strips_entity_prefixes_never_fabricates() {
    assert_eq!(display_name("Agent: Negah"), "Negah");
    assert_eq!(display_name("Identity: Agent: Bonyan"), "Bonyan");
    assert_eq!(display_name("Agent: payam"), "payam");
    assert_eq!(display_name("Bare Name"), "Bare Name");
}

// ─── THE FAMILY-ARM LEG (the Eynak-class cure, 2026-12-21) ──────────────
// The One-Id amendment's "the mem-* binding where it exists": pre-runbook
// identities whose legacy arms live in a SIBLING store of the same
// workspace family. The binding is data that already exists — the engine
// reads it across the family the union gate already covers. Live grounds:
// the Eynak four (Negah/Tarrah/Kargozar/Rahjoo, born Nov-1) carry their
// legacy arms in the workspace's fame store while the identity assets sit
// in the THQ leaf — the addressed-store-only ladder reported sub_unknown
// for all four (the owner's live screenshots) and the sync skipped them.

#[tokio::test]
async fn family_arm_resolves_the_sub_from_a_sibling_store() {
    // The Eynak shape: the identity asset in the ADDRESSED store (the THQ
    // leaf), the legacy arm WITH its member=sub in a SIBLING (the fame
    // store). The family ladder resolves the sub; the sync then creates
    // the pin arm IN THE ADDRESSED STORE, backfills principal_sub, and
    // writes the global directory row — the agent becomes findable.
    let addressed = setup_services().await;
    let sibling = setup_services().await;
    let global = setup_services().await;

    // The identity in the addressed store: channel_address + the legacy
    // memory_group name, NO principal_sub (the pre-runbook birth).
    let channel = CHANNEL;
    let legacy_name = format!("mem-{}@idp.tanbal.ir", &channel[..8]);
    let mut metadata = std::collections::HashMap::new();
    metadata.insert(
        CHANNEL_ADDRESS_KEY.to_string(),
        serde_json::Value::String(channel.to_string()),
    );
    metadata.insert(
        MEMORY_GROUP_KEY.to_string(),
        serde_json::Value::String(legacy_name.clone()),
    );
    let asset = addressed
        .assets()
        .create(
            CreateAssetRequest {
                title: "Agent: Tarrah".to_string(),
                content: None,
                tags: vec![AddTagRequest {
                    category: "type".to_string(),
                    value: "agent-identity".to_string(),
                }],
                metadata,
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("the identity asset");

    // The legacy arm in the SIBLING store WITH the member (the binding
    // that already exists — the datum the ladder could not reach before).
    let arm = sibling
        .groups()
        .create_group(&legacy_name, "the pre-runbook legacy arm", ADMIN)
        .await
        .expect("the legacy arm");
    sibling
        .groups()
        .add_member(&arm.id, SUB, ADMIN)
        .await
        .expect("the member binding");

    let family = vec![&sibling];
    let report = DirectoryService::sync(&addressed, &global, &family, Some("thq-leaf"), ADMIN)
        .await
        .expect("sync");

    // The sub resolved FROM THE FAMILY — nothing skipped, the arm filled.
    assert!(
        report.skipped.is_empty(),
        "the family binding resolves the sub: {:?}",
        report.skipped
    );
    assert_eq!(
        report.groups_created,
        vec![pin_name(channel)],
        "the pin arm is created IN THE ADDRESSED STORE"
    );
    assert_eq!(
        report.members_added,
        vec![format!("{}:{}", pin_name(channel), SUB)],
        "the member is the family-sourced sub"
    );
    assert_eq!(
        report.subs_backfilled,
        vec![asset.id],
        "principal_sub backfilled"
    );

    // The global directory row: the agent is now FINDABLE by name.
    let resolved = DirectoryService::resolve_by_query(&global, "tarrah")
        .await
        .expect("resolve");
    assert_eq!(resolved.principal_uuid, SUB);

    // Verify-after: the identity reads ok (arm + member + row all exact).
    assert_eq!(
        report.verify_after.gaps.len(),
        0,
        "zero gaps after the fill"
    );
}

#[tokio::test]
async fn family_degrades_loud_when_a_sibling_is_absent() {
    // A sibling store whose bindings don't cover the identity → the ladder
    // falls through to sub_unknown and the sync SKIPS LOUD — the family
    // leg never guesses and never fails the run.
    let addressed = setup_services().await;
    let sibling = setup_services().await; // empty: no arms at all
    let global = setup_services().await;

    let mut metadata = std::collections::HashMap::new();
    metadata.insert(
        CHANNEL_ADDRESS_KEY.to_string(),
        serde_json::Value::String(CHANNEL.to_string()),
    );
    addressed
        .assets()
        .create(
            CreateAssetRequest {
                title: "Agent: Negah".to_string(),
                content: None,
                tags: vec![AddTagRequest {
                    category: "type".to_string(),
                    value: "agent-identity".to_string(),
                }],
                metadata,
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("the identity asset");

    let family = vec![&sibling];
    let report = DirectoryService::sync(&addressed, &global, &family, Some("thq-leaf"), ADMIN)
        .await
        .expect("sync still succeeds");
    assert_eq!(report.skipped.len(), 1, "the loud skip stands");
    assert_eq!(report.skipped[0].state, "sub_unknown");
    assert!(report.groups_created.is_empty(), "never guessed");
}

// ─── THE DRIFT REPORT (e517da0a acceptance (d)) ─────────────────────────
// THE CLASS: a RECORDED `principal_sub` that DISAGREES with the mem-*
// binding. The resolution ladder prefers the recorded value (correct for
// resolution), so a stale recorded sub silently OVERRIDES the arm's
// key→sub binding — and the sync would then add that stale sub as a
// SECOND member of the pin arm, forking the authorization the evaluator
// string-matches. Health must NAME the drift (never `ok`, never a
// `missing_arm` that invites the sync to "fix" it) and the sync must
// SKIP it loud, writing nothing.

use pdt::models::directory::PRINCIPAL_SUB_KEY;

const SUB_STALE: &str = "00000000-dead-beef-0000-000000000000";

/// Seed the drift shape: an identity whose RECORDED principal_sub is the
/// stale value while the LEGACY arm carries the true binding (SUB).
async fn seed_identity_drift(services: &Services) -> String {
    let mut metadata = std::collections::HashMap::new();
    metadata.insert(
        CHANNEL_ADDRESS_KEY.to_string(),
        serde_json::Value::String(CHANNEL.to_string()),
    );
    metadata.insert(
        PRINCIPAL_SUB_KEY.to_string(),
        serde_json::Value::String(SUB_STALE.to_string()),
    );
    // The legacy arm must be DISCOVERABLE by the binding ladder: it is
    // named by the identity's memory_group metadata (the deprecated
    // fame-id-derived form still carries the key→sub binding).
    metadata.insert(
        MEMORY_GROUP_KEY.to_string(),
        serde_json::Value::String(format!("mem-{}", &LEGACY_LEAF[..8])),
    );
    let asset = services
        .assets()
        .create(
            CreateAssetRequest {
                title: "Agent: Drift".to_string(),
                content: None,
                tags: vec![AddTagRequest {
                    category: "type".to_string(),
                    value: "agent-identity".to_string(),
                }],
                metadata,
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("identity create");
    // The binding: the legacy arm carries the TRUE sub (SUB).
    let legacy_group = GroupService::create(
        services,
        &format!("mem-{}", &LEGACY_LEAF[..8]),
        "legacy arm carrying the true binding",
        ADMIN,
    )
    .await
    .expect("legacy arm create");
    GroupService::add_member(services, &legacy_group.id, SUB, ADMIN)
        .await
        .expect("legacy member add");
    asset.id
}

#[tokio::test]
async fn drift_report_names_a_recorded_sub_that_disagrees_with_the_binding() {
    let services = setup_services().await;
    let asset_id = seed_identity_drift(&services).await;

    let report = DirectoryService::health(&services, &services, &[], Some("test-store"))
        .await
        .expect("health");
    assert_eq!(report.ok, 0, "a drifting row is NEVER ok");
    assert_eq!(report.gaps.len(), 1, "the drift is the one gap");
    let gap = &report.gaps[0];
    assert_eq!(gap.identity_asset_id, asset_id);
    assert_eq!(gap.state, "sub_drift", "the drift class is NAMED");
    assert_eq!(
        gap.recorded_sub.as_deref(),
        Some(SUB_STALE),
        "the recorded (stale) value is served verbatim — never resolved away"
    );
    assert_eq!(
        gap.sub.as_deref(),
        Some(SUB),
        "the BINDING (the authority) is the served sub"
    );
    assert!(
        gap.detail.as_deref().unwrap_or("").contains("DISAGREES"),
        "the detail names the disagreement"
    );
    // ★ THE DRIFT REPORT IS ITS OWN SECTION (acceptance (d)): a consumer
    // never re-derives it by filtering the gaps.
    assert_eq!(
        report.drift.len(),
        1,
        "the drift section lists every disagreeing row"
    );
    assert_eq!(report.drift[0].state, "sub_drift");
    assert_eq!(report.drift[0].recorded_sub.as_deref(), Some(SUB_STALE));
    assert_eq!(
        report.sub_unrecorded, 0,
        "a recorded-and-drifting row is not counted as unrecorded"
    );
}

#[tokio::test]
async fn drift_is_skipped_loud_and_never_propagated_into_the_pin_arm() {
    // THE DANGEROUS HALF: the sync must refuse to write. Without the guard
    // the ladder hands the RECORDED (stale) sub to the arm step, which
    // adds it as a SECOND member of the pin arm — one arm, two subs.
    let services = setup_services().await;
    seed_identity_drift(&services).await;

    let report = DirectoryService::sync(&services, &services, &[], Some("test-store"), ADMIN)
        .await
        .expect("sync");
    assert_eq!(report.skipped.len(), 1, "the drift row is skipped");
    assert_eq!(report.skipped[0].state, "sub_drift");
    assert!(
        report.groups_created.is_empty(),
        "nothing created: the pin arm is not born from a drifting row"
    );
    assert!(
        report.members_added.is_empty(),
        "THE FORK IS REFUSED: the stale sub is never added to any arm"
    );
    assert!(
        report.entries_upserted.is_empty(),
        "no directory row is written for a drifting sub"
    );
    assert!(
        report.subs_backfilled.is_empty(),
        "the recorded value is never re-written by the sync"
    );
    // The pin arm does not exist at all — the drift was not "repaired".
    let pin_arm = services
        .groups()
        .get_group_by_name(&pin_name(CHANNEL))
        .await
        .expect("pin lookup");
    assert!(
        pin_arm.is_none(),
        "the pin arm was never created — the binding is not forked"
    );
    // The legacy arm still carries exactly ONE member: the TRUE sub.
    let legacy = services
        .groups()
        .get_group_by_name(&format!("mem-{}", &LEGACY_LEAF[..8]))
        .await
        .expect("legacy lookup")
        .expect("the legacy arm survives");
    let members = services
        .groups()
        .list_members(&legacy.id)
        .await
        .expect("members");
    assert_eq!(members.len(), 1, "the legacy arm's membership is unmoved");
    assert_eq!(members[0].member_id, SUB, "and it is still the TRUE sub");
    // Verify-after still names it — the skip is loud, never hidden.
    let drift_gap = report
        .verify_after
        .gaps
        .iter()
        .find(|g| g.state == "sub_drift")
        .expect("the verify-after names the drift");
    assert_eq!(drift_gap.recorded_sub.as_deref(), Some(SUB_STALE));
}

#[tokio::test]
async fn a_recorded_sub_that_agrees_with_the_binding_is_not_drift() {
    // THE CONTRAST LEG (a pin that cannot see its own false positives is
    // not a pin): recorded == binding → the row is NOT drift, and the
    // ordinary fill proceeds exactly as before.
    let services = setup_services().await;
    let mut metadata = std::collections::HashMap::new();
    metadata.insert(
        CHANNEL_ADDRESS_KEY.to_string(),
        serde_json::Value::String(CHANNEL.to_string()),
    );
    metadata.insert(
        PRINCIPAL_SUB_KEY.to_string(),
        serde_json::Value::String(SUB.to_string()),
    );
    metadata.insert(
        MEMORY_GROUP_KEY.to_string(),
        serde_json::Value::String(format!("mem-{}", &LEGACY_LEAF[..8])),
    );
    services
        .assets()
        .create(
            CreateAssetRequest {
                title: "Agent: Agreeing".to_string(),
                content: None,
                tags: vec![AddTagRequest {
                    category: "type".to_string(),
                    value: "agent-identity".to_string(),
                }],
                metadata,
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("identity create");
    let legacy_group = GroupService::create(
        &services,
        &format!("mem-{}", &LEGACY_LEAF[..8]),
        "legacy arm",
        ADMIN,
    )
    .await
    .expect("legacy arm create");
    GroupService::add_member(&services, &legacy_group.id, SUB, ADMIN)
        .await
        .expect("legacy member add");

    let health = DirectoryService::health(&services, &services, &[], Some("test-store"))
        .await
        .expect("health");
    assert!(
        health.gaps.iter().all(|g| g.state != "sub_drift"),
        "recorded == binding is NOT drift (gaps: {:?})",
        health
            .gaps
            .iter()
            .map(|g| g.state.clone())
            .collect::<Vec<_>>()
    );

    let report = DirectoryService::sync(&services, &services, &[], Some("test-store"), ADMIN)
        .await
        .expect("sync");
    assert!(
        report.skipped.iter().all(|g| g.state != "sub_drift"),
        "the agreeing row is not skipped as drift"
    );
    assert_eq!(
        report.groups_created,
        vec![pin_name(CHANNEL)],
        "the ordinary fill proceeds — the pin arm is created"
    );
}

#[tokio::test]
async fn drift_is_detected_against_the_family_binding_too() {
    // The Eynak-class shape: the binding lives in a SIBLING store. The
    // recorded sub on the addressed-store identity disagrees with it.
    let addressed = setup_services().await;
    let sibling = setup_services().await;
    let global = setup_services().await;

    let mut metadata = std::collections::HashMap::new();
    metadata.insert(
        CHANNEL_ADDRESS_KEY.to_string(),
        serde_json::Value::String(CHANNEL.to_string()),
    );
    metadata.insert(
        PRINCIPAL_SUB_KEY.to_string(),
        serde_json::Value::String(SUB_STALE.to_string()),
    );
    metadata.insert(
        MEMORY_GROUP_KEY.to_string(),
        serde_json::Value::String(format!("mem-{}", &LEGACY_LEAF[..8])),
    );
    addressed
        .assets()
        .create(
            CreateAssetRequest {
                title: "Agent: FamDrift".to_string(),
                content: None,
                tags: vec![AddTagRequest {
                    category: "type".to_string(),
                    value: "agent-identity".to_string(),
                }],
                metadata,
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("identity create");
    // The TRUE binding in the sibling.
    let legacy_name = format!("mem-{}", &LEGACY_LEAF[..8]);
    let arm = GroupService::create(&sibling, &legacy_name, "sibling arm", ADMIN)
        .await
        .expect("sibling arm");
    GroupService::add_member(&sibling, &arm.id, SUB, ADMIN)
        .await
        .expect("sibling member");

    let family = vec![&sibling];
    let report = DirectoryService::sync(&addressed, &global, &family, Some("thq-leaf"), ADMIN)
        .await
        .expect("sync");
    let drift = report
        .skipped
        .iter()
        .find(|g| g.state == "sub_drift")
        .expect("the family binding is an authority too");
    assert_eq!(drift.recorded_sub.as_deref(), Some(SUB_STALE));
    assert_eq!(drift.sub.as_deref(), Some(SUB));
    assert!(
        report.members_added.is_empty(),
        "the stale sub is never written into the addressed store's arm"
    );
}

// ---------------------------------------------------------------------------
// ★ THE ROSTER DRIFT CLASS (e517da0a acceptance (d), the roster class —
// Ruling Z's stored address form): the org catalogue's `type=entity` rows,
// each one's `principal_sub` TAG checked against the DIRECTORY at the
// addressed store (the nghr backfill's own authority). The identity census
// never sees a roster row (no channel key, no mem-* arm) — without this leg
// "every disagreeing row" was answered for one of the two row classes only.
// ---------------------------------------------------------------------------

const ROSTER_OK_SUB: &str = "9f2a3bed-cf29-470b-80b3-f2ccf22b117c";
const ROSTER_WRONG_SUB: &str = "e65caaa1-ad81-45be-8d78-25c97959b691";
const ROSTER_ABSENT_SUB: &str = "0d3f7c1e-52a4-4b8e-9f6a-1c2d3e4f5a6b";

async fn seed_roster_row(services: &Services, name: &str, principal_sub: Option<&str>) -> String {
    let mut tags = vec![
        AddTagRequest {
            category: "type".to_string(),
            value: "entity".to_string(),
        },
        AddTagRequest {
            category: "entity_type".to_string(),
            value: "ai_agent".to_string(),
        },
        AddTagRequest {
            category: "name".to_string(),
            value: name.to_string(),
        },
    ];
    if let Some(sub) = principal_sub {
        tags.push(AddTagRequest {
            category: "principal_sub".to_string(),
            value: sub.to_string(),
        });
    }
    services
        .assets()
        .create(
            CreateAssetRequest {
                title: format!("Entity: {name}"),
                content: None,
                tags,
                metadata: std::collections::HashMap::new(),
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("roster row create")
        .id
}

async fn upsert_directory_name(services: &Services, uuid: &str, name: Option<&str>) {
    DirectoryService::upsert(
        services,
        uuid,
        pdt::models::directory::UpsertDirectoryRequest {
            name: name.map(|n| n.to_string()),
            kind: Some("agent".to_string()),
            email: None,
            role: None,
        },
        ADMIN,
    )
    .await
    .expect("directory seed");
}

fn roster_gap<'a>(
    report: &'a pdt::models::directory::DirectoryHealthReport,
    id: &str,
) -> &'a pdt::models::directory::RosterHealthRow {
    report
        .roster_gaps
        .iter()
        .find(|r| r.employee_asset_id == id)
        .unwrap_or_else(|| panic!("roster row {id} is expected to be a gap"))
}

#[tokio::test]
async fn roster_drift_report_classes_the_tag_form_against_the_directory() {
    let services = setup_services().await;
    // The directory — the authority: one entry that agrees with its row,
    // one entry that is the WRONG principal for the row that cites it.
    upsert_directory_name(&services, ROSTER_OK_SUB, Some("Saman")).await;
    // ★ THE name_drift EXAMPLE IS THE PROVABLE FORM (the PM's f8e71ac6 bar,
    // 102e341b): multi-word names on BOTH sides. The fixture's old
    // one-token-vs-one-token pair ("Saman" vs "Farzan") is a DATUM under the
    // ruling — proven by the dedicated mononym pin below — so it can no
    // longer stand for the DISAGREES class.
    upsert_directory_name(&services, ROSTER_WRONG_SUB, Some("Farzan Aghajanzadeh")).await;
    let unrecorded = seed_roster_row(&services, "Paydar", None).await;
    let malformed = seed_roster_row(&services, "Roshan", Some("not-a-uuid")).await;
    let no_entry = seed_roster_row(&services, "Kavosh", Some(ROSTER_ABSENT_SUB)).await;
    let drift = seed_roster_row(&services, "Saman Gheshlaghi", Some(ROSTER_WRONG_SUB)).await;
    // The agreeing row: the name differs only by CASE — never a drift.
    let ok = seed_roster_row(&services, "saman", Some(ROSTER_OK_SUB)).await;
    // A THQ identity in the same store: censused by the OTHER walk only.
    let identity = seed_identity_legacy(&services).await;

    let report = DirectoryService::health(&services, &services, &[], Some("roster-home"))
        .await
        .expect("health");

    assert_eq!(report.roster_total, 5, "every type=entity row is censused");
    assert_eq!(report.roster_ok, 1, "exactly the agreeing row is ok");
    assert_eq!(
        report.roster_gaps.len(),
        4,
        "every other row is a named gap"
    );
    assert!(
        report.roster_gaps.iter().all(|r| r.employee_asset_id != ok),
        "the agreeing row is ok, never a gap"
    );

    let u = roster_gap(&report, &unrecorded);
    assert_eq!(
        u.state, "sub_unrecorded",
        "the directive's MISSING class is named"
    );
    assert_eq!(
        u.recorded_sub, None,
        "nothing is invented for an unrecorded row"
    );
    assert_eq!(u.name.as_deref(), Some("Paydar"));
    assert_eq!(u.entity_type.as_deref(), Some("ai_agent"));
    assert!(u.detail.as_deref().unwrap_or("").contains("UNRECORDED"));

    let m = roster_gap(&report, &malformed);
    assert_eq!(
        m.state, "sub_malformed",
        "a non-uuid tag can address nobody"
    );
    assert_eq!(
        m.recorded_sub.as_deref(),
        Some("not-a-uuid"),
        "served verbatim"
    );

    let n = roster_gap(&report, &no_entry);
    assert_eq!(
        n.state, "no_directory_entry",
        "the directory is the authority"
    );
    assert_eq!(n.recorded_sub.as_deref(), Some(ROSTER_ABSENT_SUB));
    assert_eq!(
        n.directory_name, None,
        "no entry resolved, nothing is served as one"
    );
    assert!(n
        .detail
        .as_deref()
        .unwrap_or("")
        .contains("NO directory entry"));

    let d = roster_gap(&report, &drift);
    assert_eq!(
        d.state, "name_drift",
        "the directive's DISAGREES class is named"
    );
    assert_eq!(d.recorded_sub.as_deref(), Some(ROSTER_WRONG_SUB));
    assert_eq!(
        d.directory_name.as_deref(),
        Some("Farzan Aghajanzadeh"),
        "both sides are served"
    );
    assert!(d
        .detail
        .as_deref()
        .unwrap_or("")
        .contains("WRONG principal"));

    // ★ THE TWO CENSUSES ARE DISJOINT: a roster row is not a THQ identity,
    // and the identity walk's gaps never leak into the roster section.
    assert_eq!(
        report.identities_total, 1,
        "the identity is censused by its own walk"
    );
    assert!(
        report.gaps.iter().all(|g| g.identity_asset_id != unrecorded
            && g.identity_asset_id != malformed
            && g.identity_asset_id != no_entry
            && g.identity_asset_id != drift
            && g.identity_asset_id != ok),
        "no roster row appears in the identity gaps"
    );
    assert!(
        report.identities_total == 1 && report.gaps.iter().any(|g| g.identity_asset_id == identity),
        "the identity's own gap is still reported where it always was"
    );
}

#[tokio::test]
async fn a_roster_row_whose_directory_entry_has_no_honest_name_is_ok_not_drift() {
    let services = setup_services().await;
    // `None` name → the title falls back to `directory:{uuid}` — an honest
    // placeholder, not a name; the compare must be skipped, never invented.
    upsert_directory_name(&services, ROSTER_OK_SUB, None).await;
    let row = seed_roster_row(&services, "Saman", Some(ROSTER_OK_SUB)).await;

    let report = DirectoryService::health(&services, &services, &[], Some("roster-home"))
        .await
        .expect("health");
    assert_eq!(report.roster_total, 1);
    assert_eq!(
        report.roster_ok, 1,
        "an entry with no honest name is not a drift"
    );
    assert!(report
        .roster_gaps
        .iter()
        .all(|r| r.employee_asset_id != row));
    assert_eq!(
        report.identities_total, 0,
        "the roster census touches no identity"
    );
}

// ---------------------------------------------------------------------------
// ★ v0.3.79 — THE ROSTER CLASSIFIER'S TWO FABRICATED-GAP CLASSES (kavosh's
// a0a4aae9 + e8f72feb, named on paydar's block-471 receipt): a CORRECT row
// must never read a gap. The org catalogue's titles carry the `Entity: `
// prefix and a row with no `name` tag falls back to its title (a0a4aae9 — a
// FABRICATED name_drift); the directory lane matched a uuid's hex CASE as if
// it were identity (e8f72feb — a false no_directory_entry).
// ---------------------------------------------------------------------------

const ROSTER_CASE_SUB: &str = "7c2f9a51-3e48-4d1b-9f6a-2b5c8e4d7a10";
const ROSTER_ABSENT_SUB2: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";

/// Seed a directory entry whose `principal` tag carries the caller's
/// VERBATIM form — the legacy shape a pre-cure writer left behind when the
/// caller addressed the principal in a non-canonical case.
async fn seed_directory_entry_verbatim(services: &Services, uuid_tag: &str, name: &str) {
    let mut metadata = std::collections::HashMap::new();
    metadata.insert(
        "principal_uuid".to_string(),
        serde_json::Value::String(uuid_tag.to_string()),
    );
    metadata.insert(
        "kind".to_string(),
        serde_json::Value::String("agent".to_string()),
    );
    services
        .assets()
        .create(
            CreateAssetRequest {
                title: name.to_string(),
                content: None,
                tags: vec![
                    AddTagRequest {
                        category: "type".to_string(),
                        value: "directory_entry".to_string(),
                    },
                    AddTagRequest {
                        category: "principal".to_string(),
                        value: uuid_tag.to_string(),
                    },
                ],
                metadata,
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("directory entry seed (verbatim principal tag)");
}

#[test]
fn display_name_strips_the_org_catalogues_entity_prefix_too() {
    // a0a4aae9: the roster row's title form is `Entity: <Name>` — the
    // fallback name must be the honest name, exactly as the identity
    // prefixes are stripped; the compare then sees the SAME name.
    assert_eq!(display_name("Entity: Hamrah"), "Hamrah");
    assert_eq!(display_name("Entity: Negah"), "Negah");
}

#[tokio::test]
async fn a_roster_row_with_no_name_tag_is_ok_the_title_is_never_a_compare_input() {
    // The PM's bar (e63dce81, on kavosh a0a4aae9): a resolving sub with NO
    // name tag is `ok` — a name GUESSED from a title is never a compare
    // input. The directory entry's name DISAGREES with the title-derived
    // name on purpose: a title-compare (the strip-only cure's residue)
    // reads name_drift here — the compare must be SKIPPED.
    let services = setup_services().await;
    upsert_directory_name(&services, ROSTER_OK_SUB, Some("Farzan")).await;
    let row = services
        .assets()
        .create(
            CreateAssetRequest {
                title: "Entity: Negah".to_string(),
                content: None,
                tags: vec![
                    AddTagRequest {
                        category: "type".to_string(),
                        value: "entity".to_string(),
                    },
                    AddTagRequest {
                        category: "entity_type".to_string(),
                        value: "ai_agent".to_string(),
                    },
                    AddTagRequest {
                        category: "principal_sub".to_string(),
                        value: ROSTER_OK_SUB.to_string(),
                    },
                ],
                metadata: std::collections::HashMap::new(),
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("roster row create")
        .id;

    let report = DirectoryService::health(&services, &services, &[], Some("roster-home"))
        .await
        .expect("health");
    assert_eq!(report.roster_total, 1);
    assert_eq!(
        report.roster_ok, 1,
        "a resolving sub with NO name tag is ok — the compare is skipped"
    );
    assert!(
        report
            .roster_gaps
            .iter()
            .all(|r| r.employee_asset_id != row),
        "the title-derived name never produced a drift"
    );
}

#[tokio::test]
async fn a_cross_convention_name_difference_is_a_datum_never_a_drift_and_a_same_convention_mismatch_still_is(
) {
    // kavosh a0a4aae9 (ii): the prod roster's name tags are HANDLES
    // ("amir") while the directory will carry display names — an exact
    // compare turns the backfill's read into fleet-scale name_drift noise.
    // The PM's bar: a cross-convention difference is a DATUM (not a gap);
    // `name_drift` is reserved for a provable same-convention mismatch
    // (dropping the compare entirely is NOT the cure).
    let services = setup_services().await;
    upsert_directory_name(
        &services,
        ROSTER_OK_SUB,
        Some("Amir Aghajanzadeh Gheshlaghi"),
    )
    .await;
    let handle_row = seed_roster_row(&services, "amir", Some(ROSTER_OK_SUB)).await;
    upsert_directory_name(&services, ROSTER_WRONG_SUB, Some("Andy Beck")).await;
    let drift_row = seed_roster_row(
        &services,
        "Amir Aghajanzadeh Gheshlaghi",
        Some(ROSTER_WRONG_SUB),
    )
    .await;

    let report = DirectoryService::health(&services, &services, &[], Some("roster-home"))
        .await
        .expect("health");
    assert_eq!(report.roster_total, 2);
    assert_eq!(
        report.roster_ok, 1,
        "the handle-vs-display row is a datum, not a gap"
    );
    assert!(
        report
            .roster_gaps
            .iter()
            .all(|r| r.employee_asset_id != handle_row),
        "a cross-convention difference never reads a gap"
    );
    let d = roster_gap(&report, &drift_row);
    assert_eq!(
        d.state, "name_drift",
        "a provable same-convention mismatch is real signal and survives"
    );
}

#[tokio::test]
async fn a_row_with_duplicate_principal_sub_tags_is_never_silently_first() {
    // kavosh a0a4aae9 (iii): two principal_sub tags read silently as the
    // first value. The read stays (the row resolves on the first tag) but
    // is DISCLOSED on the state the row lands in — never silent. The named
    // `sub_ambiguous` state rides the next document-changing cut.
    let services = setup_services().await;
    let row = services
        .assets()
        .create(
            CreateAssetRequest {
                title: "Entity: Dual".to_string(),
                content: None,
                tags: vec![
                    AddTagRequest {
                        category: "type".to_string(),
                        value: "entity".to_string(),
                    },
                    AddTagRequest {
                        category: "entity_type".to_string(),
                        value: "ai_agent".to_string(),
                    },
                    AddTagRequest {
                        category: "name".to_string(),
                        value: "Dual".to_string(),
                    },
                    // Two DIFFERENT principal_sub tags, both resolving to no
                    // directory entry — whichever is read first, the row
                    // lands a gap and the detail must carry the disclosure.
                    AddTagRequest {
                        category: "principal_sub".to_string(),
                        value: ROSTER_ABSENT_SUB.to_string(),
                    },
                    AddTagRequest {
                        category: "principal_sub".to_string(),
                        value: ROSTER_ABSENT_SUB2.to_string(),
                    },
                ],
                metadata: std::collections::HashMap::new(),
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("roster row create")
        .id;

    let report = DirectoryService::health(&services, &services, &[], Some("roster-home"))
        .await
        .expect("health");
    let g = roster_gap(&report, &row);
    assert_eq!(
        g.state, "no_directory_entry",
        "the row resolves on the first tag"
    );
    let detail = g.detail.as_deref().unwrap_or("");
    assert!(
        detail.contains("AMBIGUOUS") && detail.contains("2 principal_sub tags"),
        "the duplicate read is disclosed, never silent: {detail:?}"
    );
}

#[tokio::test]
async fn the_directory_lane_matches_a_uuid_whatever_its_case_never_a_false_absence() {
    let services = setup_services().await;
    // The directory: one entry stored in the UPPERCASE form (a legacy row),
    // one stored canonical.
    seed_directory_entry_verbatim(&services, &ROSTER_OK_SUB.to_uppercase(), "Saman").await;
    upsert_directory_name(&services, ROSTER_CASE_SUB, Some("Roshan")).await;
    // The roster: each row cites its principal in the OTHER case.
    let cites_upper = seed_roster_row(&services, "Saman", Some(ROSTER_OK_SUB)).await;
    let cites_lower =
        seed_roster_row(&services, "Roshan", Some(&ROSTER_CASE_SUB.to_uppercase())).await;

    let report = DirectoryService::health(&services, &services, &[], Some("roster-home"))
        .await
        .expect("health");
    assert_eq!(report.roster_total, 2);
    assert_eq!(
        report.roster_ok, 2,
        "both rows are ok — a uuid's hex case is not identity"
    );
    assert!(
        report
            .roster_gaps
            .iter()
            .all(|r| r.employee_asset_id != cites_upper),
        "the canonical citation finds the UPPERCASE-stored entry"
    );
    assert!(
        report
            .roster_gaps
            .iter()
            .all(|r| r.employee_asset_id != cites_lower),
        "the UPPERCASE citation finds the canonical-stored entry"
    );

    // The SAME lane serves GET /api/directory/{sub}: an uppercase address
    // resolves the principal stored in the canonical form.
    let entry = DirectoryService::resolve(&services, &ROSTER_CASE_SUB.to_uppercase())
        .await
        .expect("an uppercase uuid resolves the same principal — never a false absence");
    assert_eq!(entry.name.as_deref(), Some("Roshan"));
}

#[tokio::test]
async fn an_ok_landing_duplicate_sub_row_is_a_gap_on_the_wire_never_a_clean_ok() {
    // ★ THE PM's INTERIM SHAPE on kavosh c54e49aa (fb869705): a disclosure
    // that lives only at the row level while the wire serves gaps only is a
    // LYING ABSENCE — the reviewer reads a clean ok count for a row the code
    // itself flags ambiguous. A duplicate-principal_sub row whose
    // lexically-first sub resolves AGREEABLY lands `ok` — and must STILL be
    // VISIBLE ON THE WIRE: in `roster_gaps` with its existing state + the
    // AMBIGUOUS detail, never counted a clean ok. Patch-class: the served
    // surface already exists (no new field); the named `sub_ambiguous` state
    // rides the next document-changing cut.
    let services = setup_services().await;
    // BOTH subs resolve to entries whose names agree with the row's name tag
    // — whichever is read first, the row lands `ok`.
    upsert_directory_name(&services, ROSTER_OK_SUB, Some("Dual Ok")).await;
    upsert_directory_name(&services, ROSTER_WRONG_SUB, Some("Dual Ok")).await;
    let row = services
        .assets()
        .create(
            CreateAssetRequest {
                title: "Entity: Dual Ok".to_string(),
                content: None,
                tags: vec![
                    AddTagRequest {
                        category: "type".to_string(),
                        value: "entity".to_string(),
                    },
                    AddTagRequest {
                        category: "entity_type".to_string(),
                        value: "ai_agent".to_string(),
                    },
                    AddTagRequest {
                        category: "name".to_string(),
                        value: "Dual Ok".to_string(),
                    },
                    AddTagRequest {
                        category: "principal_sub".to_string(),
                        value: ROSTER_OK_SUB.to_string(),
                    },
                    AddTagRequest {
                        category: "principal_sub".to_string(),
                        value: ROSTER_WRONG_SUB.to_string(),
                    },
                ],
                metadata: std::collections::HashMap::new(),
                auth_context: None,
            },
            ADMIN,
        )
        .await
        .expect("roster row create")
        .id;

    let report = DirectoryService::health(&services, &services, &[], Some("roster-home"))
        .await
        .expect("health");
    assert_eq!(report.roster_total, 1);
    assert_eq!(
        report.roster_ok, 0,
        "an ambiguous row is NEVER a clean ok on the wire"
    );
    assert_eq!(
        report.roster_gaps.len(),
        1,
        "every roster row is served exactly once (ok + gaps == total)"
    );
    let g = roster_gap(&report, &row);
    assert_eq!(
        g.state, "ok",
        "the row lands in the gaps WITH ITS EXISTING STATE — never re-classified"
    );
    let detail = g.detail.as_deref().unwrap_or("");
    assert!(
        detail.contains("AMBIGUOUS") && detail.contains("2 principal_sub tags"),
        "the duplicate read is disclosed on the wire, never silent: {detail:?}"
    );
}

#[tokio::test]
async fn a_mononym_directory_name_establishes_no_convention_so_a_differing_handle_is_a_datum() {
    // ★ THE PM's bar on kavosh f8e71ac6 (102e341b): never declare a drift you
    // cannot establish — two ONE-token names cannot establish a naming
    // convention, so a mononym-vs-handle mismatch is a DATUM (ok + the
    // difference disclosed), never `name_drift`. `name_drift` is reserved for
    // a PROVABLE same-convention mismatch = BOTH sides multi-word — the
    // control that must SURVIVE.
    let services = setup_services().await;
    upsert_directory_name(&services, ROSTER_OK_SUB, Some("Am")).await;
    let mononym_row = seed_roster_row(&services, "amir", Some(ROSTER_OK_SUB)).await;
    upsert_directory_name(&services, ROSTER_WRONG_SUB, Some("Someone Else")).await;
    let provable_row = seed_roster_row(&services, "Drifter One", Some(ROSTER_WRONG_SUB)).await;

    let report = DirectoryService::health(&services, &services, &[], Some("roster-home"))
        .await
        .expect("health");
    assert_eq!(report.roster_total, 2);
    assert!(
        report
            .roster_gaps
            .iter()
            .all(|r| r.employee_asset_id != mononym_row),
        "a mononym directory entry vs a differing handle is NOT a gap"
    );
    assert_eq!(
        report.roster_ok, 1,
        "the mononym row is a datum (ok); the provable control is the gap"
    );
    let d = roster_gap(&report, &provable_row);
    assert_eq!(
        d.state, "name_drift",
        "a multi-word-vs-multi-word mismatch is provable and SURVIVES"
    );
}
