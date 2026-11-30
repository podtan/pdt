-- 003_assets_listing_sort_index.sql
-- The assets listing (GET /api/assets) filters `deleted_at IS NULL` and sorts
-- on (updated_at | created_at, id). The single-column indexes of 001 let the
-- planner SEARCH idx_assets_deleted_at and then TEMP-B-TREE-SORT every live
-- row on EVERY listing call — the paydar datum febb4a4e slow-statement class
-- on the live 0.3.46 store (50 instance dbs / 4.6G): with the shared pool's
-- small page cache the cold sort spills to disk and crosses the sqlx 1s
-- slow-statement threshold (~6 WARN/min under routine listing traffic).
-- The compound indexes serve filter + sort order together — no sort step at
-- all. Measured on an 8k-asset / 325MB bench: 97.5ms -> 2.3ms (42x), plan
-- goes "USE TEMP B-TREE FOR ORDER BY" -> pure index scan. Both sort forms
-- covered (updated_at is the default and cursor-law sort; created_at is
-- wire-reachable via ?sort_by=created_at and would reproduce the class).
CREATE INDEX IF NOT EXISTS idx_assets_deleted_updated_id ON assets(deleted_at, updated_at, id);
CREATE INDEX IF NOT EXISTS idx_assets_deleted_created_id ON assets(deleted_at, created_at, id);
