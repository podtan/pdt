//! OWNER-GROUPS SIDE TABLE (issue abfe48c6 — the sqlx slow-statement cure).
//!
//! The visibility prefilter's team arm probed `json_each(a.owner_groups)` —
//! a per-row table-valued function SQLite cannot index (the live-store slow
//! family: list-filter WARNs to an 84.7s arc high; the by-id SLOW class rides
//! the same contention). The cure is the `asset_owner_groups` side table
//! (migration 004, the tags-pattern semi-join) maintained by triggers.
//!
//! THREE gates in one file:
//!   1. THE SYNC-TRIGGER PINS — create/update/invalidate/hard-delete/soft-
//!      delete/restore all leave the side table exactly consistent with the
//!      base row (the derived-data contract; an invalid blob must neither
//!      error the write nor leave phantom rows).
//!   2. THE BACKFILL PIN — rows born BEFORE the migration (a 001-only store
//!      upgraded by 004) are covered exactly; NULL/invalid blobs contribute
//!      nothing; re-applying 004 is idempotent (the every-boot apply model).
//!   3. THE PLAN PIN — the prefiltered search shape consults the side table
//!      (`aog` present in the plan) and the probe is INDEX-BACKED (zero
//!      `SCAN aog`; the base `assets` walk stays index-backed too).
//!   4. THE SURVIVOR-SET PIN — the prefilter's conservative semantics are
//!      UNCHANGED at the repository tier (the side table is a plan cure,
//!      never a semantics change): NULL-visibility / public / org /
//!      created-by / band-overlap survive; private non-overlapping drops;
//!      team_pass_all keeps team rows.
//!   5. THE ARM-ORDER PIN (v0.3.104) — the cheap column arms precede the
//!      band arm in the generated clause (the order no survivor-set pin can
//!      see: the chain is OR-commutative), and the binding order is
//!      clause-locked (the team arm binds nothing).
//!
//! Run: cargo test --features sqlite-backend --test owner_groups_side_table_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use pdt::repository::traits::VisibilityPrefilter;
use pdt::repository::{
    build_search_filter_sql, finish_search_order, AssetRepository, SearchCursorKind,
    SqliteAssetRepository,
};
use sqlx::Row;

const M001: &str = include_str!("../migrations/sqlite/001_initial.sql");
const M004: &str = include_str!("../migrations/sqlite/004_asset_owner_groups_side_table.sql");

async fn raw_pool() -> sqlx::sqlite::SqlitePool {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(":memory:")
                .create_if_missing(true),
        )
        .await
        .expect("in-memory SQLite")
}

async fn migrated_pool() -> sqlx::sqlite::SqlitePool {
    let pool = raw_pool().await;
    sqlx::raw_sql(M001).execute(&pool).await.expect("001");
    sqlx::raw_sql(M004).execute(&pool).await.expect("004");
    // The repository reads the activity column; the 001-only upgrade test
    // below deliberately stays on raw SQL and does not come through here.
    pdt::repository::ensure_last_activity_at_column(&pool)
        .await
        .expect("005");
    pool
}

async fn insert_asset(pool: &sqlx::sqlite::SqlitePool, id: &str, owner_groups: Option<&str>) {
    let ts = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
         VALUES (?, ?, NULL, ?, ?, 'seed', 'seed', NULL, 'private', '', ?)",
    )
    .bind(id)
    .bind(format!("asset {id}"))
    .bind(&ts)
    .bind(&ts)
    .bind(owner_groups)
    .execute(pool)
    .await
    .expect("asset insert");
}

async fn side_rows(pool: &sqlx::sqlite::SqlitePool, id: &str) -> Vec<String> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT group_value FROM asset_owner_groups WHERE asset_id = ? ORDER BY group_value",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .expect("side rows");
    rows.into_iter().map(|(v,)| v).collect()
}

// ─── GATE 1: the sync triggers ──────────────────────────────────────────────

#[tokio::test]
async fn sync_triggers_maintain_the_side_table() {
    let pool = migrated_pool().await;

    // Create with a band → side rows exist.
    insert_asset(&pool, "a1", Some(r#"["dev","ops"]"#)).await;
    assert_eq!(side_rows(&pool, "a1").await, vec!["dev", "ops"]);

    // Reband → repopulated (old values gone).
    sqlx::query("UPDATE assets SET owner_groups = ? WHERE id = ?")
        .bind(r#"["ops","new"]"#)
        .bind("a1")
        .execute(&pool)
        .await
        .expect("reband");
    assert_eq!(side_rows(&pool, "a1").await, vec!["new", "ops"]);

    // NULL blob → side rows cleared (no error).
    sqlx::query("UPDATE assets SET owner_groups = NULL WHERE id = ?")
        .bind("a1")
        .execute(&pool)
        .await
        .expect("null band");
    assert!(side_rows(&pool, "a1").await.is_empty());

    // INVALID blob → side rows cleared, the WRITE MUST NOT ERROR (the TVF
    // guard lives in the WHEN clauses — a trigger error would fail the write).
    sqlx::query("UPDATE assets SET owner_groups = 'not-json' WHERE id = ?")
        .bind("a1")
        .execute(&pool)
        .await
        .expect("invalid band must not error");
    assert!(side_rows(&pool, "a1").await.is_empty());

    // Recover to a valid band → repopulated.
    sqlx::query("UPDATE assets SET owner_groups = ? WHERE id = ?")
        .bind(r#"["back"]"#)
        .bind("a1")
        .execute(&pool)
        .await
        .expect("recover band");
    assert_eq!(side_rows(&pool, "a1").await, vec!["back"]);

    // SOFT delete (deleted_at UPDATE, owner_groups untouched) → side rows
    // REMAIN: a restored row stays covered (soft delete is not a DELETE).
    sqlx::query("UPDATE assets SET deleted_at = ? WHERE id = ?")
        .bind(chrono::Utc::now().to_rfc3339())
        .bind("a1")
        .execute(&pool)
        .await
        .expect("soft delete");
    assert_eq!(side_rows(&pool, "a1").await, vec!["back"]);

    // Restore + reband in one UPDATE → side rows follow the new band.
    sqlx::query("UPDATE assets SET deleted_at = NULL, owner_groups = ? WHERE id = ?")
        .bind(r#"["restored"]"#)
        .bind("a1")
        .execute(&pool)
        .await
        .expect("restore");
    assert_eq!(side_rows(&pool, "a1").await, vec!["restored"]);

    // HARD delete → cascade.
    sqlx::query("DELETE FROM assets WHERE id = ?")
        .bind("a1")
        .execute(&pool)
        .await
        .expect("hard delete");
    assert!(side_rows(&pool, "a1").await.is_empty());
}

// ─── GATE 2: the backfill ───────────────────────────────────────────────────

#[tokio::test]
async fn backfill_covers_pre_migration_rows_and_is_idempotent() {
    // A 001-ONLY store: rows born before 004 existed.
    let pool = raw_pool().await;
    sqlx::raw_sql(M001).execute(&pool).await.expect("001 only");
    insert_asset(&pool, "b1", Some(r#"["dev","ops"]"#)).await;
    insert_asset(&pool, "b2", None).await;
    insert_asset(&pool, "b3", Some("not-json")).await;
    insert_asset(&pool, "b4", Some(r#"["x"]"#)).await;

    // The upgrade: 004 applies (the backfill must NOT error on the invalid
    // blob — the CASE guard keeps json_each away from it) and covers exactly
    // the valid-banded rows.
    sqlx::raw_sql(M004)
        .execute(&pool)
        .await
        .expect("004 upgrade");
    assert_eq!(side_rows(&pool, "b1").await, vec!["dev", "ops"]);
    assert_eq!(side_rows(&pool, "b4").await, vec!["x"]);
    assert!(side_rows(&pool, "b2").await.is_empty());
    assert!(side_rows(&pool, "b3").await.is_empty());

    // Idempotence: this codebase re-applies every migration file on every
    // boot — the INSERT OR IGNORE backfill must be a no-op scan, and the
    // trigger-maintained state must not double.
    sqlx::raw_sql(M004)
        .execute(&pool)
        .await
        .expect("004 re-apply");
    assert_eq!(side_rows(&pool, "b1").await, vec!["dev", "ops"]);
    assert_eq!(side_rows(&pool, "b4").await, vec!["x"]);

    // A row inserted AFTER the upgrade is trigger-covered (not backfill-only).
    insert_asset(&pool, "b5", Some(r#"["post"]"#)).await;
    assert_eq!(side_rows(&pool, "b5").await, vec!["post"]);
}

// ─── GATE 3: the plan pin ───────────────────────────────────────────────────

#[tokio::test]
async fn prefiltered_plan_is_index_backed_zero_scan() {
    let pool = migrated_pool().await;
    for i in 0..40 {
        let band = if i % 3 == 0 {
            r#"["team-a"]"#
        } else {
            r#"["other"]"#
        };
        insert_asset(&pool, &format!("p{i:012}"), Some(band)).await;
    }

    // The EXACT production SQL: the shared builders + the shared prefilter
    // pusher (never a test-local copy that can drift).
    let pf = VisibilityPrefilter {
        sub: "caller-1".into(),
        keys: vec!["team-a".into(), "caller-1".into()],
        team_pass_all: false,
        member_workspaces: Vec::new(),
    };
    let mut sql = build_search_filter_sql(
        "a.id, a.title, a.created_at, a.updated_at, a.created_by, a.updated_by, a.deleted_at, a.visibility, a.confidentiality, a.owner_groups",
        false,
        0,
        SearchCursorKind::None,
    );
    SqliteAssetRepository::push_visibility_prefilter(&mut sql, &pf);
    finish_search_order(&mut sql, false);

    let plan_rows = sqlx::query(&format!("EXPLAIN QUERY PLAN {sql}"))
        .bind("caller-1")
        .bind(r#"["team-a","caller-1"]"#)
        .fetch_all(&pool)
        .await
        .expect("explain");
    let detail: Vec<String> = plan_rows
        .iter()
        .map(|r| r.get::<String, usize>(3))
        .collect();

    // The arm consults the side table...
    assert!(
        detail.iter().any(|d| d.contains("aog")),
        "the plan must probe asset_owner_groups; got {detail:?}"
    );
    // ...INDEX-BACKED (the whole point of the cure — the per-row json_each
    // TVF could never say this), and the base walk stays index-backed.
    for d in &detail {
        assert!(
            !d.contains("SCAN aog"),
            "the side-table probe must be index-backed; got {detail:?}"
        );
        assert!(
            !d.contains("SCAN a ") && !d.ends_with("SCAN a"),
            "the assets walk must stay index-backed; got {detail:?}"
        );
    }
}

// ─── GATE 4: the survivor sets are UNCHANGED ────────────────────────────────

#[tokio::test]
async fn prefilter_survivor_sets_unchanged() {
    let pool = migrated_pool().await;
    // id, visibility, owner_groups, created_by — the four arms + the drop.
    let rows = [
        ("s1", Some("private"), Some(r#"["team-a"]"#), "someone"), // band overlap → KEEP
        ("s2", Some("private"), Some(r#"["other"]"#), "someone"),  // no overlap → DROP
        ("s3", Some("public"), Some(r#"["other"]"#), "someone"),   // public → KEEP
        ("s4", Some("org"), None, "someone"),                      // org → KEEP
        ("s5", None, None, "someone"),                             // grandfathered → KEEP
        ("s6", Some("private"), Some(r#"["other"]"#), "caller-1"), // creator → KEEP
        ("s7", Some("team"), Some(r#"["other"]"#), "someone"), // team, no overlap → drop w/o team_pass_all
    ];
    for (id, vis, band, creator) in rows {
        let ts = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO assets (id, title, content, created_at, updated_at, created_by, updated_by, deleted_at, visibility, confidentiality, owner_groups)
             VALUES (?, ?, NULL, ?, ?, ?, ?, NULL, ?, '', ?)",
        )
        .bind(id)
        .bind(format!("asset {id}"))
        .bind(&ts)
        .bind(&ts)
        .bind(creator)
        .bind(creator)
        .bind(vis)
        .bind(band)
        .execute(&pool)
        .await
        .expect("seed");
    }

    let repo = SqliteAssetRepository::new(pool.clone());

    // Plain member: keys = [team-a] only.
    let pf = VisibilityPrefilter {
        sub: "caller-1".into(),
        keys: vec!["team-a".into()],
        team_pass_all: false,
        member_workspaces: Vec::new(),
    };
    let got = repo
        .search_authz_rows_prefiltered(None, vec![], Some(&pf))
        .await
        .expect("search prefiltered");
    let mut ids: Vec<String> = got.iter().map(|a| a.id.clone()).collect();
    ids.sort();
    assert_eq!(ids, vec!["s1", "s3", "s4", "s5", "s6"]);

    // Workspace member: team_pass_all keeps the team row too.
    let pf_team = VisibilityPrefilter {
        sub: "caller-1".into(),
        keys: vec!["team-a".into()],
        team_pass_all: true,
        member_workspaces: Vec::new(),
    };
    let got = repo
        .search_authz_rows_prefiltered(None, vec![], Some(&pf_team))
        .await
        .expect("search prefiltered team");
    let mut ids: Vec<String> = got.iter().map(|a| a.id.clone()).collect();
    ids.sort();
    assert_eq!(ids, vec!["s1", "s3", "s4", "s5", "s6", "s7"]);

    // The LIST prefiltered pass shares the arm — same survivor sets.
    let got = repo
        .list_authz_rows_prefiltered(None, Some(&pf))
        .await
        .expect("list prefiltered");
    let mut ids: Vec<String> = got.iter().map(|a| a.id.clone()).collect();
    ids.sort();
    assert_eq!(ids, vec!["s1", "s3", "s4", "s5", "s6"]);
}

// ─── GATE 5: the ARM ORDER (v0.3.104) ───────────────────────────────────────
//
// The clause is OR-commutative, so NO survivor-set pin can see a revert of
// the arm order — only a pin on the generated TEXT can. The cheap COLUMN
// arms (`visibility IS NULL` / public / org / `created_by` / team) MUST
// precede the expensive band arm (`json_valid` + the `aog` semi-join):
// SQLite short-circuits an OR chain left to right and the band arm is never
// rewritten away (it carries an EXISTS), so a team row that reaches it pays
// the probe for nothing. The binding ORDER is clause-locked: sub, keys-JSON,
// then the member-workspaces JSON twice (the seat-id arm, the tag arm) —
// the team arm binds NOTHING, which is what lets it move.

fn prefilter_sql(team_pass_all: bool, member_workspaces: &[&str]) -> String {
    let pf = VisibilityPrefilter {
        sub: "caller-1".into(),
        keys: vec!["team-a".into()],
        team_pass_all,
        member_workspaces: member_workspaces.iter().map(|s| s.to_string()).collect(),
    };
    let mut sql = String::from("SELECT count(*) FROM assets a WHERE 1=1");
    SqliteAssetRepository::push_visibility_prefilter(&mut sql, &pf);
    sql
}

fn pos(sql: &str, needle: &str) -> usize {
    sql.find(needle)
        .unwrap_or_else(|| panic!("arm `{needle}` missing from the clause: {sql}"))
}

#[test]
fn cheap_column_arms_precede_the_band_arm_and_the_binding_order_holds() {
    const NULL_ARM: &str = "a.visibility IS NULL";
    const PUBLIC_ORG_ARM: &str = "a.visibility IN ('public','org')";
    const CREATOR_ARM: &str = "a.created_by = ?";
    const TEAM_ARM: &str = "a.visibility = 'team'";
    const BAND_ARM: &str = "json_valid(a.owner_groups)";
    const KEYS_ARM: &str = "aog.group_value IN (SELECT value FROM json_each(?))";
    const SEAT_ID_ARM: &str = "a.id IN (SELECT value FROM json_each(?))";
    const TAG_ARM: &str = "t.value IN (SELECT value FROM json_each(?))";

    // MEMBER form: the team arm is PRESENT and every cheap arm precedes the
    // band arm.
    let member = prefilter_sql(true, &[]);
    assert!(
        member.contains(TEAM_ARM),
        "team_pass_all → the team arm: {member}"
    );
    for arm in [NULL_ARM, PUBLIC_ORG_ARM, CREATOR_ARM, TEAM_ARM] {
        assert!(
            pos(&member, arm) < pos(&member, BAND_ARM),
            "`{arm}` must precede the band arm: {member}"
        );
    }
    // The cheap arms keep their relative clause order (NULL → public/org →
    // creator → team): the reorder moved ONE arm, it did not reshuffle.
    assert!(pos(&member, NULL_ARM) < pos(&member, PUBLIC_ORG_ARM));
    assert!(pos(&member, PUBLIC_ORG_ARM) < pos(&member, CREATOR_ARM));
    assert!(pos(&member, CREATOR_ARM) < pos(&member, TEAM_ARM));
    // Bindings: sub + keys-JSON only — the team arm binds nothing.
    assert_eq!(member.matches('?').count(), 2, "binding count: {member}");

    // NON-MEMBER form: no team arm; the three cheap arms still precede the
    // band arm; two bindings.
    let other = prefilter_sql(false, &[]);
    assert!(
        !other.contains(TEAM_ARM),
        "no team_pass_all → no team arm: {other}"
    );
    for arm in [NULL_ARM, PUBLIC_ORG_ARM, CREATOR_ARM] {
        assert!(pos(&other, arm) < pos(&other, BAND_ARM), "{other}");
    }
    assert_eq!(other.matches('?').count(), 2, "binding count: {other}");

    // SEAT form: the member-workspaces arms stay AFTER the band arm and the
    // binding order is clause-locked — sub, keys-JSON, then the JSON twice
    // (the seat-id arm, then the tag arm). Four bindings.
    let seat = prefilter_sql(true, &["ws-1"]);
    assert!(pos(&seat, BAND_ARM) < pos(&seat, SEAT_ID_ARM), "{seat}");
    assert!(pos(&seat, SEAT_ID_ARM) < pos(&seat, TAG_ARM), "{seat}");
    assert!(pos(&seat, KEYS_ARM) < pos(&seat, SEAT_ID_ARM), "{seat}");
    assert_eq!(seat.matches('?').count(), 4, "binding count: {seat}");
}
