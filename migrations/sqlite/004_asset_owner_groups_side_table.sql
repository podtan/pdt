-- 004_asset_owner_groups_side_table.sql
-- The visibility prefilter's team arm (push_visibility_prefilter,
-- sqlite_asset_repository.rs) probed `json_each(a.owner_groups)` — a per-row
-- table-valued function that SQLite cannot index, so EVERY prefiltered pass
-- (search_authz_rows_prefiltered / list_authz_rows_prefiltered /
-- staleness_probe) materialized the owner_groups JSON of every candidate row.
-- The paydar/abadgar slow-statement family on the live stores (abfe48c6:
-- list-filter WARNs 237/h max 9.95s → arc high 84.7s; the by-id SLOW class
-- 1,016/3h17m rides the same contention) is that TVF under the shared pool's
-- small page cache.
-- Cure = the tags-pattern side table: one row per (asset, group) pair,
-- maintained by triggers (the assets_fts pattern from 001), turning the
-- EXISTS into an indexable semi-join. The prefilter keeps its base-row
-- json_valid guard, so side-table drift can only DROP a row (never widen)
-- — the conservative contract holds under drift in either direction.
-- The backfill is idempotent (INSERT OR IGNORE against the PK): it covers
-- the rows that existed before this migration on already-populated stores
-- and is a no-op scan afterwards (this codebase applies every migration
-- file on every boot — same lifecycle as 003's index build).
CREATE TABLE IF NOT EXISTS asset_owner_groups (
    asset_id    TEXT NOT NULL,
    group_value TEXT NOT NULL,
    PRIMARY KEY (asset_id, group_value)
);

CREATE INDEX IF NOT EXISTS idx_aog_group_value_asset ON asset_owner_groups(group_value, asset_id);
CREATE INDEX IF NOT EXISTS idx_aog_asset_id ON asset_owner_groups(asset_id);

-- Sync triggers (mirror the assets_fts trigger family in 001):
--   INSERT  → populate from the new row's JSON array;
--   UPDATE OF owner_groups → repopulate (delete + insert);
--   DELETE  → cascade (hard deletes only — soft delete is an UPDATE that
--             leaves owner_groups untouched, so the rows survive and a
--             restored row is still covered).
-- json_valid guards live in the WHEN clauses: json_each must never see an
-- invalid blob (a TVF error inside a trigger would fail the write). A row
-- with a NULL/invalid owner_groups blob simply carries no side rows — the
-- hydrate treats those as empty and the prefilter's team arm drops them,
-- exactly as the json_each form did.
CREATE TRIGGER IF NOT EXISTS asset_owner_groups_ai
AFTER INSERT ON assets
WHEN json_valid(NEW.owner_groups) AND NEW.owner_groups IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO asset_owner_groups(asset_id, group_value)
    SELECT NEW.id, je.value FROM json_each(NEW.owner_groups) je
    WHERE je.value IS NOT NULL;
END;

CREATE TRIGGER IF NOT EXISTS asset_owner_groups_au
AFTER UPDATE OF owner_groups ON assets
WHEN json_valid(NEW.owner_groups) AND NEW.owner_groups IS NOT NULL
BEGIN
    DELETE FROM asset_owner_groups WHERE asset_id = NEW.id;
    INSERT INTO asset_owner_groups(asset_id, group_value)
    SELECT NEW.id, je.value FROM json_each(NEW.owner_groups) je
    WHERE je.value IS NOT NULL;
END;

CREATE TRIGGER IF NOT EXISTS asset_owner_groups_au_invalidate
AFTER UPDATE OF owner_groups ON assets
WHEN NEW.owner_groups IS NULL OR NOT json_valid(NEW.owner_groups)
BEGIN
    DELETE FROM asset_owner_groups WHERE asset_id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS asset_owner_groups_ad
AFTER DELETE ON assets
BEGIN
    DELETE FROM asset_owner_groups WHERE asset_id = OLD.id;
END;

-- Backfill for rows born before this migration (idempotent: the PK ignores
-- rows the triggers already wrote; the scan is the 003-index-build class —
-- once per store, bounded). The CASE guards the TVF: json_each must never
-- see an invalid blob (a FROM-clause TVF error is not reachable by the
-- WHERE — the same discipline as the trigger WHEN clauses); json_each(NULL)
-- yields zero rows, so invalid/NULL rows contribute nothing.
INSERT OR IGNORE INTO asset_owner_groups(asset_id, group_value)
SELECT a.id, je.value
FROM assets a
JOIN json_each(CASE WHEN json_valid(a.owner_groups) THEN a.owner_groups END) je
WHERE je.value IS NOT NULL;
