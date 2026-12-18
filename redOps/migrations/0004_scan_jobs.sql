-- One row per scan *attempt*, whatever kind of scan it was. It records how the
-- attempt went (running, paused, completed, failed, cancelled), how far it got,
-- and why it stopped, so a stopped or failed scan can never look completed.
--
-- The results themselves stay in the three run tables, saved under the same id
-- as the job. Runs saved before this table existed have no job row: they were
-- always run to the end, so the screen treats them as completed.

CREATE TABLE scan_jobs (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('singlePort', 'hostPorts', 'networkRange')),
    environment TEXT NOT NULL CHECK (environment IN ('development', 'staging')),
    target TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'paused', 'completed', 'failed', 'cancelled')),
    progress_done INTEGER NOT NULL DEFAULT 0 CHECK (progress_done >= 0),
    progress_total INTEGER NOT NULL DEFAULT 0 CHECK (progress_total >= 0),
    -- True when the run stopped before every planned check was made.
    partial BOOLEAN NOT NULL DEFAULT FALSE,
    -- Why a scan failed or was cancelled, in words the screen can show.
    reason TEXT,
    started_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ,
    -- A finished job must say when it finished; an active one must not.
    CHECK ((status IN ('completed', 'failed', 'cancelled')) = (ended_at IS NOT NULL))
);
CREATE INDEX scan_jobs_assessment_idx ON scan_jobs (assessment_id, started_at DESC);
