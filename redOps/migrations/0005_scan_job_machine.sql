-- Several machines can share one database. Each scan records which machine
-- started it, because only that machine can pause or stop it, and only that
-- machine may mark it "interrupted" after a restart.
--
-- Scans recorded before this column existed have no machine (NULL).
ALTER TABLE scan_jobs ADD COLUMN machine_id TEXT;
