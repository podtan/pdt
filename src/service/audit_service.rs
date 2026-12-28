//! Audit service

use crate::error::{ApiError, Result};
use crate::models::{AuditAction, AuditEntry};
use crate::service::Services;
use chrono::Utc;

/// Rows per archive-walk fetch — the explicit-id chunk size for
/// `list_by_ids` (PK-driven IN-lists; see the trait doc).
const ARCHIVE_PAGE: usize = 500;

/// Service for audit business logic
pub struct AuditService;

impl AuditService {
    /// List audit entries with filters
    pub async fn list(
        services: &Services,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
        user_id: Option<&str>,
        action: Option<&str>,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<(Vec<AuditEntry>, Option<String>)> {
        services
            .audit()
            .list(entity_type, entity_id, user_id, action, limit, cursor)
            .await
    }

    /// Get history for a specific asset
    pub async fn get_asset_history(
        services: &Services,
        asset_id: &str,
        limit: i64,
    ) -> Result<Vec<AuditEntry>> {
        services
            .audit()
            .get_entity_history("asset", asset_id, limit)
            .await
    }

    /// Count audit entries older than the cutoff (the audit-prune candidate
    /// count, issue 2c71e4e6).
    pub async fn count_before(services: &Services, cutoff: chrono::DateTime<Utc>) -> Result<i64> {
        services.audit().count_before(cutoff).await
    }

    /// AUDIT-ENTRIES RETENTION PRUNE (issue 2c71e4e6 — the THQ band's
    /// 1.88M-row audit_entries churn): ARCHIVE-THEN-DELETE, the mechanics
    /// behind POST /api/maintenance/audit-prune.
    ///
    /// BINDING GUARDS, mechanically enforced:
    /// 1. DRY-RUN ZERO-WRITES: dry_run=true answers the numbers only — no
    ///    file, no delete, no audit entry.
    /// 2. ARCHIVE-FIRST: execution exports EVERY candidate row to a dated
    ///    JSONL archive ({archive_dir}/audit-archive-<ts>.jsonl) and fsyncs
    ///    it BEFORE any delete — the archive IS the record.
    /// 3. ROW-COUNT VERIFY: the delete is REFUSED unless the archived row
    ///    count equals the candidate count (a partial archive is removed,
    ///    never kept, never trusted).
    /// 4. NO SILENT DELETES: the delete's rows_affected and the post-delete
    ///    count are both in the report; the prune itself rides ONE audit
    ///    entry (action=delete, entity_type=audit_entries) carrying the
    ///    archive path + counts.
    ///
    /// The gates (admin / PDT_PRUNE_ENABLED / policy window) live in the
    /// HANDLER — this function is the mechanics, callable only after the
    /// handler cleared them (defense-in-depth: it re-checks nothing about
    /// policy; the handler is the only caller).
    pub async fn audit_prune(
        services: &Services,
        older_than_days: u32,
        dry_run: bool,
        user_id: &str,
        archive_dir: Option<std::path::PathBuf>,
    ) -> Result<serde_json::Value> {
        let cutoff = Utc::now() - chrono::Duration::days(older_than_days as i64);
        let candidates = services.audit().count_before(cutoff).await?;

        // NO-OP SHORT-CIRCUIT (the >120s band-class hang, issue 2c71e4e6):
        // zero candidates means zero work — the dry-run answers the zero
        // report and the execution returns without the archive walk, the
        // delete, or an audit entry (nothing to archive, nothing to delete,
        // no silent deletes). The count itself is index-driven; skipping the
        // walk here keeps a 0-match window from scanning the table at all.
        if candidates == 0 {
            // Shape-uniform with the non-noop reports: the dry-run report
            // carries the (empty) sample; the execution report carries the
            // archive/delete counters (all zero — nothing to do).
            let mut noop = serde_json::Map::new();
            noop.insert("dry_run".to_string(), serde_json::Value::Bool(dry_run));
            noop.insert("candidates".to_string(), serde_json::Value::from(0));
            noop.insert("noop".to_string(), serde_json::Value::Bool(true));
            noop.insert(
                "older_than_days".to_string(),
                serde_json::Value::from(older_than_days),
            );
            noop.insert(
                "cutoff".to_string(),
                serde_json::Value::String(cutoff.to_rfc3339()),
            );
            noop.insert(
                "archive_dir".to_string(),
                archive_dir
                    .map(|d| serde_json::Value::String(d.to_string_lossy().to_string()))
                    .unwrap_or(serde_json::Value::Null),
            );
            if dry_run {
                noop.insert("sample".to_string(), serde_json::Value::Array(Vec::new()));
            } else {
                noop.insert("archived".to_string(), serde_json::Value::from(0));
                noop.insert("deleted".to_string(), serde_json::Value::from(0));
                noop.insert("post_count".to_string(), serde_json::Value::from(0));
                noop.insert("verified".to_string(), serde_json::Value::Bool(true));
            }
            return Ok(serde_json::Value::Object(noop));
        }

        if dry_run {
            // Dry-run: the numbers only. Zero writes, zero audits. A sample
            // of the newest candidates rides the report (the CPO sight reads
            // what WOULD be archived, not just how many) — timestamp-DESC via
            // sample_before, index-driven for ANY match count (the id-ordered
            // shape full-scans the table when the cutoff matches few/zero
            // rows — the >120s band-class hang).
            let sample = services.audit().sample_before(cutoff, 10).await?;
            let listed: Vec<serde_json::Value> = sample
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "id": e.id,
                        "entity_type": e.entity_type,
                        "entity_id": e.entity_id,
                        "action": e.action.to_string(),
                        "timestamp": e.timestamp.to_rfc3339(),
                    })
                })
                .collect();
            return Ok(serde_json::json!({
                "dry_run": true,
                "candidates": candidates,
                "older_than_days": older_than_days,
                "cutoff": cutoff.to_rfc3339(),
                "sample": listed,
                "archive_dir": archive_dir
                    .map(|d| d.to_string_lossy().to_string()),
            }));
        }

        // Execution — the archive directory is REQUIRED (the archive is the
        // record; no archive, no delete).
        let archive_dir = archive_dir.ok_or_else(|| {
            ApiError::Internal(
                "audit archive directory unresolved — execution refused (the archive is the \
                 record; no archive, no delete)"
                    .to_string(),
            )
        })?;
        std::fs::create_dir_all(&archive_dir).map_err(|e| {
            ApiError::Internal(format!(
                "audit archive directory not creatable ({}): {e} — execution refused",
                archive_dir.display()
            ))
        })?;

        // ARCHIVE phase: the candidate id set materializes in ONE
        // index-driven pass (ids_before — the set is stable during the
        // walk: rows created mid-walk are newer than the cutoff, never
        // candidates), then the walk fetches full rows per explicit-id
        // chunk (list_by_ids — PK-driven, exact, NO per-chunk re-scan; the
        // id-ASC cursor shape it replaces re-scanned forward through the
        // table per 500-row page on band-class volume — 238,958 candidates
        // ≈ 160 pages ≈ 25–40 min on prod, paydar's 2026-11-07 decode; the
        // materialized-id shape did the same volume in ~90s manually).
        // Rows land in a dated JSONL file, one AuditEntry per line.
        let archive_path = archive_dir.join(format!(
            "audit-archive-{}.jsonl",
            Utc::now().format("%Y%m%dT%H%M%SZ")
        ));
        let file = std::fs::File::create(&archive_path)
            .map_err(|e| ApiError::Internal(format!("archive file not creatable: {e}")))?;
        let mut writer = std::io::BufWriter::new(file);
        let mut archived: u64 = 0;
        let ids = services.audit().ids_before(cutoff).await?;
        for chunk in ids.chunks(ARCHIVE_PAGE) {
            let page = services.audit().list_by_ids(chunk).await?;
            for entry in &page {
                serde_json::to_writer(&mut writer, entry)
                    .map_err(|e| ApiError::Internal(format!("archive row write failed: {e}")))?;
                std::io::Write::write_all(&mut writer, b"\n")
                    .map_err(|e| ApiError::Internal(format!("archive row write failed: {e}")))?;
                archived += 1;
            }
        }
        std::io::Write::flush(&mut writer)
            .map_err(|e| ApiError::Internal(format!("archive flush failed: {e}")))?;
        // fsync — the archive must be durable on disk BEFORE any delete.
        writer
            .into_inner()
            .map_err(|e| ApiError::Internal(format!("archive flush failed: {e}")))?
            .sync_all()
            .map_err(|e| ApiError::Internal(format!("archive fsync failed: {e}")))?;

        // ROW-COUNT VERIFY: the delete is refused unless the archive holds
        // EVERY candidate. A partial archive is REMOVED (never kept, never
        // trusted) and the delete never fires.
        if archived != candidates as u64 {
            let _ = std::fs::remove_file(&archive_path);
            return Err(ApiError::Internal(format!(
                "archive verify failed: wrote {archived} rows, expected {candidates} — partial \
                 archive removed, delete REFUSED (no silent deletes)"
            )));
        }

        // DELETE phase: one statement; rows_affected is the deleted count.
        let deleted = services.audit().delete_before(cutoff).await?;

        // POST-VERIFY: nothing older than the cutoff remains.
        let post_count = services.audit().count_before(cutoff).await?;
        let verified = post_count == 0 && deleted == archived;

        // The prune itself rides ONE audit entry (timestamped NOW — it
        // survives its own prune window).
        services
            .audit()
            .create(
                "audit_entries",
                "*",
                AuditAction::Delete,
                serde_json::json!({
                    "operation": "audit-prune",
                    "older_than_days": older_than_days,
                    "cutoff": cutoff.to_rfc3339(),
                    "archived": archived,
                    "deleted": deleted,
                    "archive_path": archive_path.to_string_lossy(),
                }),
                user_id,
            )
            .await?;

        Ok(serde_json::json!({
            "dry_run": false,
            "candidates": candidates,
            "archived": archived,
            "deleted": deleted,
            "post_count": post_count,
            "verified": verified,
            "archive_path": archive_path.to_string_lossy(),
            "older_than_days": older_than_days,
            "cutoff": cutoff.to_rfc3339(),
        }))
    }

    /// THE ARCHIVE FILE NAME this verb writes (`audit-archive-<UTC ts>.jsonl`).
    pub const AUDIT_ARCHIVE_PREFIX: &'static str = "audit-archive-";
    /// The archive file suffix.
    pub const AUDIT_ARCHIVE_SUFFIX: &'static str = ".jsonl";
    /// The timestamp format inside the archive file name.
    pub const AUDIT_ARCHIVE_STAMP_FMT: &'static str = "%Y%m%dT%H%M%SZ";

    /// The archive's creation instant from its NAME — `Some` iff the name is
    /// the verb's exact `audit-archive-<stamp>.jsonl` shape with a parseable
    /// stamp. THE classifier's one definition: the classification and the
    /// verify re-read share it, so they can never disagree about what "own"
    /// means.
    fn own_archive_stamp(name: &str) -> Option<chrono::DateTime<Utc>> {
        name.strip_prefix(Self::AUDIT_ARCHIVE_PREFIX)
            .and_then(|rest| rest.strip_suffix(Self::AUDIT_ARCHIVE_SUFFIX))
            .and_then(|s| {
                chrono::NaiveDateTime::parse_from_str(s, Self::AUDIT_ARCHIVE_STAMP_FMT).ok()
            })
            .map(|t| t.and_utc())
    }

    /// ONE loud pass over a directory read: the verb's own files (path + the
    /// name's stamp) and the count of every other entry (never touched). An
    /// entry the read cannot deliver is an ERROR, never a skipped file — a
    /// silent skip undercounts the inventory this verb reports.
    fn classify_archives(
        entries: std::fs::ReadDir,
    ) -> std::io::Result<(Vec<(std::path::PathBuf, chrono::DateTime<Utc>)>, u64)> {
        let mut own: Vec<(std::path::PathBuf, chrono::DateTime<Utc>)> = Vec::new();
        let mut unrecognized = 0u64;
        // TEST-ONLY: the per-dirent fault plane this filesystem does not have (nghr 9d438189's
        // M-F — the per-entry loudness below was unpinned because no real ReadDir could be made to
        // fail on ONE entry). Compiled out of every non-test build; the injected error rides the
        // loop's own `entry?` — the SAME path a real per-entry read failure takes.
        #[cfg(test)]
        let entries = TestEntryFault::wrap(entries);
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            match Self::own_archive_stamp(&name) {
                Some(ts) if path.is_file() => own.push((path, ts)),
                _ => unrecognized += 1,
            }
        }
        Ok((own, unrecognized))
    }

    /// THE ARCHIVE SWEEP (pdt v0.3.90 — Ruling ADD598 (e)(2), the CPO's GO: "a
    /// policy line without a reader is a claim, not a control"). The dated JSONL
    /// archives this verb writes are records with a retention: A FILE's
    /// archive_then_delete = DELETE AT THE WINDOW — the file IS the archive.
    ///
    /// BINDING GUARDS, mechanically enforced:
    /// 1. ONLY THE VERB'S OWN FILES: a file is a candidate iff its name is the
    ///    verb's exact `audit-archive-<ts>.jsonl` shape with a PARSEABLE stamp;
    ///    everything else in the directory is counted (`unrecognized`) and NEVER
    ///    touched — the sweep never deletes what it did not write.
    /// 2. THE AGE IS THE NAME'S STAMP (the archive's own creation instant, the
    ///    record's), never the filesystem mtime (a copy moves an mtime; the name
    ///    is the verb's).
    /// 3. DRY-RUN ZERO-WRITES: execute=false classifies and reports only.
    /// 4. THE VERIFY IS A RE-READ: `files_after` is counted from the directory
    ///    again after the deletions — never derived as before − deleted — by
    ///    the SAME classifier; a re-read that cannot happen is an error naming
    ///    the half-known state, never a zero (v0.3.91: both faces pinned at
    ///    the unit layer — the in-process IT cannot see them, every phase's
    ///    arithmetic equals its re-read).
    /// 5. A FAILED REMOVAL IS LOUD: the sweep returns Err naming the file and the
    ///    files already removed (a half-swept dir is reported, never silent).
    ///
    /// `window_days = None` (the policy section absent — dry-run only reaches
    /// this, the handler refuses execution): the inventory is reported, no
    /// verdict of the sweep's own (`files_expired` stays null).
    pub fn audit_archive_sweep(
        archive_dir: Option<&std::path::Path>,
        window_days: Option<u32>,
        execute: bool,
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        let mut report = serde_json::Map::new();
        let archive_dir = match archive_dir {
            Some(d) => d,
            None => {
                report.insert("archive_files_before".to_string(), serde_json::Value::Null);
                return Ok(report);
            }
        };
        report.insert(
            "archive_window_days".to_string(),
            window_days
                .map(serde_json::Value::from)
                .unwrap_or(serde_json::Value::Null),
        );
        // CLASSIFY: the verb's own archives (stamp parsed from the name) vs the
        // directory's other entries (never touched). ONE shared LOUD read —
        // the same classifier the verify re-reads with (v0.3.91: an entry the
        // read cannot deliver is an error, never a skipped file).
        let entries = match std::fs::read_dir(archive_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // An absent archive dir is the honest empty (nothing was ever
                // archived here) — zero files, not an error.
                report.insert(
                    "archive_files_before".to_string(),
                    serde_json::Value::from(0u64),
                );
                report.insert(
                    "archive_files_expired".to_string(),
                    serde_json::Value::from(0u64),
                );
                report.insert(
                    "archive_files_deleted".to_string(),
                    serde_json::Value::from(0u64),
                );
                report.insert(
                    "archive_files_after".to_string(),
                    serde_json::Value::from(0u64),
                );
                report.insert(
                    "archive_unrecognized_files".to_string(),
                    serde_json::Value::from(0u64),
                );
                report.insert(
                    "archive_expired_files".to_string(),
                    serde_json::Value::Array(Vec::new()),
                );
                return Ok(report);
            }
            Err(e) => {
                return Err(ApiError::Internal(format!(
                    "audit archive directory unreadable ({}): {e} — sweep refused",
                    archive_dir.display()
                )))
            }
        };
        let (mut own, unrecognized) = Self::classify_archives(entries).map_err(|e| {
            ApiError::Internal(format!(
                "audit archive directory read failed ({}): {e} — sweep refused (a skipped \
                     entry would undercount the inventory)",
                archive_dir.display()
            ))
        })?;
        let before = own.len() as u64;
        report.insert(
            "archive_files_before".to_string(),
            serde_json::Value::from(before),
        );
        report.insert(
            "archive_unrecognized_files".to_string(),
            serde_json::Value::from(unrecognized),
        );
        let cutoff = window_days.map(|d| Utc::now() - chrono::Duration::days(d as i64));
        let mut expired: Vec<std::path::PathBuf> = Vec::new();
        if let Some(cutoff) = cutoff {
            own.sort_by_key(|(_, ts)| *ts);
            expired.extend(
                own.iter()
                    .filter(|(_, ts)| *ts <= cutoff)
                    .map(|(p, _)| p.clone()),
            );
        }
        report.insert(
            "archive_files_expired".to_string(),
            match cutoff {
                Some(_) => serde_json::Value::from(expired.len() as u64),
                None => serde_json::Value::Null,
            },
        );
        report.insert(
            "archive_expired_files".to_string(),
            serde_json::Value::Array(
                expired
                    .iter()
                    .take(10)
                    .map(|p| {
                        serde_json::Value::String(
                            p.file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_default(),
                        )
                    })
                    .collect(),
            ),
        );
        // DELETE (execute only) — a failed removal is loud and names the state.
        let mut deleted = 0u64;
        if execute {
            if cutoff.is_none() {
                return Err(ApiError::Internal(
                    "audit archive sweep has no window (the policy's audit_archive section is \
                     absent) — execution refused (fail-closed)"
                        .to_string(),
                ));
            }
            for path in &expired {
                std::fs::remove_file(path).map_err(|e| {
                    ApiError::Internal(format!(
                        "audit archive removal failed ({}): {e} — {deleted} of {} expired files \
                         removed before the failure; the directory is HALF-SWEPT (verify by \
                         re-reading, never assume)",
                        path.display(),
                        expired.len()
                    ))
                })?;
                deleted += 1;
            }
        }
        report.insert(
            "archive_files_deleted".to_string(),
            serde_json::Value::from(deleted),
        );
        // THE VERIFY: a real re-read of the directory — the verb's own files
        // that remain (never before − deleted). v0.3.91: a re-read that
        // CANNOT happen is LOUD — the remaining count is unknown, never a
        // zero on a 200 over a directory nobody just read.
        run_before_verify_hook();
        let after = std::fs::read_dir(archive_dir)
            .and_then(|rd| Self::classify_archives(rd).map(|(remaining, _)| remaining.len() as u64))
            .map_err(|e| {
                ApiError::Internal(format!(
                    "audit archive directory unreadable after the sweep ({}): {e} — {deleted} of \
                     {} expired files removed; the remaining-files count is UNKNOWN, never \
                     assumed 0 — re-read the directory",
                    archive_dir.display(),
                    expired.len()
                ))
            })?;
        report.insert(
            "archive_files_after".to_string(),
            serde_json::Value::from(after),
        );
        Ok(report)
    }

    /// TEST-ONLY (compiled out of every non-test build): arm the per-dirent
    /// fault plane at the given ordinal (1-based) — every pin clears it at its
    /// first line and its end (a leaked arm would fault the next test's read).
    #[cfg(test)]
    pub(crate) fn test_set_entry_fault_at(ordinal: u64) {
        TEST_ENTRY_FAULT_AT.with(|c| c.set(Some(ordinal)));
    }

    /// TEST-ONLY: disarm the per-dirent fault plane.
    #[cfg(test)]
    pub(crate) fn test_clear_entry_fault() {
        TEST_ENTRY_FAULT_AT.with(|c| c.set(None));
    }

    /// TEST-ONLY (compiled out of every non-test build): arm the before-verify
    /// seam — one shot, consumed by the next sweep on this thread.
    #[cfg(test)]
    pub(crate) fn test_set_before_verify_hook(hook: impl FnOnce() + 'static) {
        TEST_HOOK_BEFORE_VERIFY.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// TEST-ONLY: disarm the seam (a sweep that returned early never leaks an
    /// armed hook into the next test).
    #[cfg(test)]
    pub(crate) fn test_clear_before_verify_hook() {
        TEST_HOOK_BEFORE_VERIFY.with(|h| *h.borrow_mut() = None);
    }
}

// TEST-ONLY seam (compiled out of every non-test build): fires once between
// the delete loop and the verify re-read — the ONE window in which
// "before − deleted" and the directory disagree when the directory changes.
// Guard #4 is unobservable without it: in every IT phase the arithmetic
// equals the re-read (Kavosh #554's M-C survived the v0.3.90 instrument).
#[cfg(test)]
thread_local! {
    static TEST_HOOK_BEFORE_VERIFY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// TEST-ONLY (compiled out of every non-test build): the per-dirent fault plane — a wrapper over
/// the real `ReadDir` that yields ONE injected `Err` at the armed ordinal (1-based), then passes
/// every real entry through. The classifier's `entry?` is the line under pin: under M-F
/// (`Err(_) => continue`) the injected failure is swallowed and the pin goes red.
#[cfg(test)]
struct TestEntryFault {
    inner: std::fs::ReadDir,
    fault_at: Option<u64>,
    seen: u64,
}

#[cfg(test)]
impl TestEntryFault {
    fn wrap(inner: std::fs::ReadDir) -> Self {
        TestEntryFault {
            inner,
            fault_at: TEST_ENTRY_FAULT_AT.with(std::cell::Cell::get),
            seen: 0,
        }
    }
}

#[cfg(test)]
impl Iterator for TestEntryFault {
    type Item = std::io::Result<std::fs::DirEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        self.seen += 1;
        if Some(self.seen) == self.fault_at {
            return Some(Err(std::io::Error::other(
                "injected per-entry read failure (test seam, nghr 9d438189 M-F)",
            )));
        }
        self.inner.next()
    }
}

// A `//` on purpose: a `///` on a thread_local! warns "unused doc comment" in the lib-TEST profile only.
#[cfg(test)]
thread_local! {
    static TEST_ENTRY_FAULT_AT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
#[inline]
fn run_before_verify_hook() {
    if let Some(hook) = TEST_HOOK_BEFORE_VERIFY.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

#[cfg(not(test))]
#[inline]
fn run_before_verify_hook() {}

#[cfg(test)]
mod archive_sweep_tests {
    use super::*;

    /// A per-pid, per-test scratch dir (the fixed-path collision class) that
    /// removes itself.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "pdt_audit_sweep_unit_{}_{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).expect("scratch dir");
            Scratch(dir)
        }

        /// Plant one of the verb's own archives, aged `days` by the NAME's stamp.
        fn own(&self, days: i64) -> String {
            let name = own_name(days);
            std::fs::write(self.0.join(&name), b"{}\n").expect("plant own archive");
            name
        }

        /// The directory's own-archive count, read by the TEST — independent
        /// of the report under test.
        fn own_count(&self) -> usize {
            let entries = std::fs::read_dir(&self.0).expect("test re-read");
            AuditService::classify_archives(entries)
                .expect("test classify")
                .0
                .len()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn own_name(days: i64) -> String {
        let stamp = (Utc::now() - chrono::Duration::days(days))
            .format(AuditService::AUDIT_ARCHIVE_STAMP_FMT)
            .to_string();
        format!(
            "{}{stamp}{}",
            AuditService::AUDIT_ARCHIVE_PREFIX,
            AuditService::AUDIT_ARCHIVE_SUFFIX
        )
    }

    fn u(report: &serde_json::Map<String, serde_json::Value>, key: &str) -> u64 {
        report
            .get(key)
            .and_then(|v| v.as_u64())
            .unwrap_or_else(|| panic!("{key} must be a u64 in {report:?}"))
    }

    /// GUARD #4 PINNED (Kavosh #554 — M-C `after = before − deleted` survived
    /// the v0.3.90 instrument): the after-count is the DIRECTORY's re-read,
    /// never arithmetic. The seam plants a fresh own archive between the
    /// delete loop and the verify: the arithmetic says 1, the directory says 2.
    /// ★ THE SHARED CLASSIFIER PINNED (Kavosh #555 — M-E: a verify counting a
    /// LOOSER own-set (prefix + suffix, no stamp parse) survived a scratch of
    /// own files only): a foreign file with the verb's prefix and an
    /// unparseable stamp sits in the scratch BEFORE the sweep — unrecognized
    /// by the classification, never counted by the verify, never touched. The
    /// IT's own foreign specimen, adopted at the unit layer.
    #[test]
    fn verify_is_a_reread_never_before_minus_deleted() {
        let scratch = Scratch::new();
        let _expired = scratch.own(40);
        let _fresh = scratch.own(2);
        let foreign = scratch.0.join("audit-archive-not-a-stamp.jsonl");
        std::fs::write(&foreign, b"foreign\n").expect("plant the foreign-prefixed file (M-E)");
        let dir = scratch.0.clone();
        AuditService::test_set_before_verify_hook(move || {
            std::fs::write(dir.join(own_name(1)), b"{}\n").expect("plant mid-sweep");
        });
        let report =
            AuditService::audit_archive_sweep(Some(&scratch.0), Some(30), true).expect("execute");
        AuditService::test_clear_before_verify_hook();
        assert_eq!(u(&report, "archive_files_before"), 2, "{report:?}");
        assert_eq!(u(&report, "archive_files_deleted"), 1, "{report:?}");
        assert_eq!(
            u(&report, "archive_unrecognized_files"),
            1,
            "the foreign-prefixed file is unrecognized, never a candidate: {report:?}"
        );
        assert_eq!(
            u(&report, "archive_files_after"),
            2,
            "THE RE-READ (fresh + the mid-sweep archive); before − deleted would say 1; a verify \
             counting a looser own-set would say 3 (M-E): {report:?}"
        );
        assert_eq!(
            scratch.own_count(),
            2,
            "the directory agrees with the report"
        );
        assert!(
            foreign.is_file(),
            "the foreign-prefixed file is never counted, never touched"
        );
    }

    /// THE PER-ENTRY LOUDNESS (nghr 9d438189's M-F — saman's NAMED-UNPINNED at v0.3.91,
    /// kavosh-confirmed): a directory entry the read cannot deliver is an ERROR, never a skipped
    /// file — a skip undercounts the inventory the verb reports. The fault plane is test-only (the
    /// wrapper yields one injected Err at the armed ordinal); the fault rides the loop's own
    /// `entry?` — under M-F (`Err(_) => continue`) the sweep proceeds and this pin goes RED.
    #[test]
    fn entry_read_failure_refuses_the_sweep_never_a_skip() {
        AuditService::test_clear_entry_fault();
        let scratch = Scratch::new();
        let _expired = scratch.own(40);
        let _fresh = scratch.own(2);
        AuditService::test_set_entry_fault_at(1);
        let err = AuditService::audit_archive_sweep(Some(&scratch.0), Some(30), true)
            .expect_err("a per-entry read failure REFUSES the sweep");
        AuditService::test_clear_entry_fault();
        let msg = err.to_string();
        assert!(
            msg.contains("read failed")
                && msg.contains("sweep refused")
                && msg.contains("undercount"),
            "the refusal names its class: {msg}"
        );
        assert_eq!(
            scratch.own_count(),
            2,
            "NOTHING was deleted — the classification is the gate before the delete loop"
        );
        // The control: the same scratch, the plane disarmed, sweeps exactly the expired file.
        let report = AuditService::audit_archive_sweep(Some(&scratch.0), Some(30), true)
            .expect("disarmed: sweeps");
        assert_eq!(u(&report, "archive_files_deleted"), 1, "{report:?}");
    }

    /// THE LYING ZERO (guard #5's sibling, found while pinning #4): a re-read
    /// that CANNOT happen after deletions is loud — never `archive_files_after:
    /// 0` on a 200 over a half-known directory. The seam removes the directory
    /// between the delete loop and the verify.
    #[test]
    fn unreadable_verify_is_loud_never_a_zero() {
        let scratch = Scratch::new();
        let _expired = scratch.own(40);
        let _fresh = scratch.own(2);
        let dir = scratch.0.clone();
        AuditService::test_set_before_verify_hook(move || {
            std::fs::remove_dir_all(&dir).expect("vanish the directory mid-sweep");
        });
        let err = AuditService::audit_archive_sweep(Some(&scratch.0), Some(30), true)
            .expect_err("a re-read that cannot happen is an error, never a 200");
        AuditService::test_clear_before_verify_hook();
        let msg = err.to_string();
        assert!(
            msg.contains("unreadable after the sweep")
                && msg.contains("1 of 1 expired files removed")
                && msg.contains("UNKNOWN"),
            "{msg}"
        );
    }
}
