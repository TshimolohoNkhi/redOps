use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, postgres::PgPoolOptions};

use crate::{
    core::Assessment,
    discovery::{DiscoveredPort, HostDiscoveryRun, NetworkDiscoveryRun},
    execution::ScanRun,
    jobs::ScanJob,
};

/// Numbered SQL files from the `migrations` folder, built into the app.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

// Each of these builds, inside PostgreSQL, the same JSON shape the screens and
// Rust structs already use, so a record is rebuilt from its linked tables in one query.
macro_rules! service_json {
    ($name:literal, $evidence:literal) => {
        concat!(
            "CASE WHEN ",
            $name,
            " IS NULL THEN NULL ELSE jsonb_build_object('name', ",
            $name,
            ", 'evidence', ",
            $evidence,
            ") END"
        )
    };
}

macro_rules! assessment_json {
    () => {
        "jsonb_build_object(
            'id', a.id, 'name', a.name, 'status', a.status,
            'authorizationConfirmed', a.authorization_confirmed,
            'environments', COALESCE((
                SELECT jsonb_agg(jsonb_build_object(
                    'kind', e.kind, 'trigger', e.scan_trigger, 'profile', e.scan_profile,
                    'targets', COALESCE((
                        SELECT jsonb_agg(jsonb_build_object(
                            'kind', t.kind, 'address', t.address, 'port', t.port
                        ) ORDER BY t.position)
                        FROM assessment_targets t WHERE t.environment_id = e.id
                    ), '[]'::jsonb)
                ) ORDER BY e.position)
                FROM assessment_environments e WHERE e.assessment_id = a.id
            ), '[]'::jsonb))"
    };
}

macro_rules! scan_run_json {
    () => {
        concat!(
            "jsonb_build_object(
                'id', r.id, 'assessmentId', r.assessment_id, 'environment', r.environment,
                'target', r.target, 'port', r.port, 'outcome', r.outcome,
                'durationMs', r.duration_ms,
                'service', ",
            service_json!("r.service_name", "r.service_evidence"),
            ",
                'createdAt', EXTRACT(EPOCH FROM r.created_at)::bigint,
                'approvedScope', r.approved_scope)"
        )
    };
}

macro_rules! discovery_run_json {
    () => {
        concat!(
            "jsonb_build_object(
                'id', r.id, 'assessmentId', r.assessment_id, 'environment', r.environment,
                'target', r.target,
                'results', COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'port', p.port, 'outcome', p.outcome, 'durationMs', p.duration_ms,
                        'service', ",
            service_json!("p.service_name", "p.service_evidence"),
            "
                    ) ORDER BY p.port)
                    FROM discovery_port_results p WHERE p.run_id = r.id
                ), '[]'::jsonb),
                'createdAt', EXTRACT(EPOCH FROM r.created_at)::bigint,
                'approvedScope', r.approved_scope)"
        )
    };
}

macro_rules! network_run_json {
    () => {
        concat!(
            "jsonb_build_object(
                'id', r.id, 'assessmentId', r.assessment_id, 'environment', r.environment,
                'range', r.range_cidr, 'addressesChecked', r.addresses_checked,
                'hosts', COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'address', h.address, 'responded', h.responded,
                        'results', COALESCE((
                            SELECT jsonb_agg(jsonb_build_object(
                                'port', p.port, 'outcome', p.outcome,
                                'durationMs', p.duration_ms,
                                'service', ",
            service_json!("p.service_name", "p.service_evidence"),
            "
                            ) ORDER BY p.port)
                            FROM network_host_ports p WHERE p.host_id = h.id
                        ), '[]'::jsonb)
                    ) ORDER BY h.position)
                    FROM network_hosts h WHERE h.run_id = r.id
                ), '[]'::jsonb),
                'createdAt', EXTRACT(EPOCH FROM r.created_at)::bigint,
                'approvedScope', r.approved_scope)"
        )
    };
}

/// Turns an enum such as `PortOutcome::TimedOut` into the text stored in the database ("timedOut").
fn label<T: Serialize>(value: &T) -> Result<String, String> {
    match serde_json::to_value(value).map_err(|error| error.to_string())? {
        Value::String(text) => Ok(text),
        other => Err(format!("Expected a plain label but found {other}")),
    }
}

/// The approved-scope snapshot as JSON, or SQL NULL when the run has none.
fn scope_json(scope: &Option<crate::safety::ApprovedScope>) -> Result<Option<Value>, String> {
    scope
        .as_ref()
        .map(|scope| serde_json::to_value(scope).map_err(|error| error.to_string()))
        .transpose()
}

fn db_error(error: sqlx::Error) -> String {
    error.to_string()
}

fn from_json<T: serde::de::DeserializeOwned>(rows: Vec<Value>) -> Result<Vec<T>, String> {
    rows.into_iter()
        .map(|value| serde_json::from_value(value).map_err(|error| error.to_string()))
        .collect()
}

/// The columns shared by every saved port result, ready to insert in bulk.
#[derive(Default)]
struct PortColumns {
    owner: Vec<i64>,
    port: Vec<i32>,
    outcome: Vec<String>,
    duration_ms: Vec<i64>,
    service_name: Vec<Option<String>>,
    service_evidence: Vec<Option<String>>,
}

impl PortColumns {
    fn push(&mut self, owner: i64, result: &DiscoveredPort) -> Result<(), String> {
        self.owner.push(owner);
        self.port.push(i32::from(result.port));
        self.outcome.push(label(&result.outcome)?);
        self.duration_ms.push(clamp_duration(result.duration_ms));
        self.service_name
            .push(result.service.as_ref().map(|service| service.name.clone()));
        self.service_evidence.push(
            result
                .service
                .as_ref()
                .map(|service| service.evidence.clone()),
        );
        Ok(())
    }
}

fn clamp_duration(milliseconds: u128) -> i64 {
    i64::try_from(milliseconds).unwrap_or(i64::MAX)
}

/// Holds the shared connection pool for the PostgreSQL database.
#[derive(Clone)]
pub struct Storage {
    pool: PgPool,
}

impl Storage {
    /// Connects to PostgreSQL and brings its tables up to date.
    pub async fn connect(database_url: &str) -> Result<Self, String> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(database_url)
            .await
            .map_err(|error| format!("Could not connect to PostgreSQL: {error}"))?;

        // Apply any database updates (see the migrations folder) that have not run yet.
        // If one fails, report it and do not start: a half-updated database is unsafe.
        MIGRATOR
            .run(&pool)
            .await
            .map_err(|error| format!("Database update failed, redOps did not start: {error}"))?;

        Ok(Self { pool })
    }

    /// Saves an assessment, its environments and its targets together, or not at all.
    pub async fn save_assessment(&self, assessment: &Assessment) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;

        sqlx::query(
            "INSERT INTO assessments (id, name, status, authorization_confirmed)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                status = EXCLUDED.status,
                authorization_confirmed = EXCLUDED.authorization_confirmed",
        )
        .bind(&assessment.id)
        .bind(&assessment.name)
        .bind(label(&assessment.status)?)
        .bind(assessment.authorization_confirmed)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;

        // Replace the environment list wholesale; targets go with their environment.
        sqlx::query("DELETE FROM assessment_environments WHERE assessment_id = $1")
            .bind(&assessment.id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;

        for (env_position, environment) in assessment.environments.iter().enumerate() {
            let environment_id: i64 = sqlx::query_scalar(
                "INSERT INTO assessment_environments
                    (assessment_id, position, kind, scan_trigger, scan_profile)
                 VALUES ($1, $2, $3, $4, $5) RETURNING id",
            )
            .bind(&assessment.id)
            .bind(env_position as i32)
            .bind(label(&environment.kind)?)
            .bind(label(&environment.trigger)?)
            .bind(label(&environment.profile)?)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;

            for (target_position, target) in environment.targets.iter().enumerate() {
                sqlx::query(
                    "INSERT INTO assessment_targets (environment_id, position, kind, address, port)
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(environment_id)
                .bind(target_position as i32)
                .bind(label(&target.kind)?)
                .bind(&target.address)
                .bind(target.port.map(i32::from))
                .execute(&mut *tx)
                .await
                .map_err(db_error)?;
            }
        }

        tx.commit().await.map_err(db_error)
    }

    /// Loads assessments, with the newest one first.
    pub async fn list_assessments(&self) -> Result<Vec<Assessment>, String> {
        let rows = sqlx::query_scalar::<_, Value>(concat!(
            "SELECT ",
            assessment_json!(),
            " FROM assessments a ORDER BY a.created_at DESC, a.id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        from_json(rows)
    }

    /// Finds one assessment so a scan request can only use its saved targets.
    pub async fn get_assessment(&self, id: &str) -> Result<Option<Assessment>, String> {
        let row = sqlx::query_scalar::<_, Value>(concat!(
            "SELECT ",
            assessment_json!(),
            " FROM assessments a WHERE a.id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.map(|value| serde_json::from_value(value).map_err(|error| error.to_string()))
            .transpose()
    }

    /// Saves a check result so it can be reviewed later.
    pub async fn save_scan_run(&self, run: &ScanRun) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO scan_runs (id, assessment_id, environment, target, port, outcome,
                                    duration_ms, service_name, service_evidence, created_at, approved_scope)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, to_timestamp($10::bigint), $11)",
        )
        .bind(&run.id)
        .bind(&run.assessment_id)
        .bind(label(&run.environment)?)
        .bind(&run.target)
        .bind(i32::from(run.port))
        .bind(label(&run.outcome)?)
        .bind(clamp_duration(run.duration_ms))
        .bind(run.service.as_ref().map(|service| service.name.as_str()))
        .bind(
            run.service
                .as_ref()
                .map(|service| service.evidence.as_str()),
        )
        .bind(run.created_at)
        .bind(scope_json(&run.approved_scope)?)
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(())
    }

    /// Loads an assessment's check history, newest first.
    pub async fn list_scan_runs(&self, assessment_id: &str) -> Result<Vec<ScanRun>, String> {
        let rows = sqlx::query_scalar::<_, Value>(concat!(
            "SELECT ",
            scan_run_json!(),
            " FROM scan_runs r WHERE r.assessment_id = $1 ORDER BY r.created_at DESC, r.id DESC"
        ))
        .bind(assessment_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        from_json(rows)
    }

    /// Records a scan attempt, or updates it as it moves from running to its end state.
    pub async fn save_scan_job(&self, job: &ScanJob) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO scan_jobs (id, assessment_id, kind, environment, target, status,
                                    progress_done, progress_total, partial, reason, started_at, ended_at,
                                    machine_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, to_timestamp($11::bigint),
                     CASE WHEN $12::bigint IS NULL THEN NULL ELSE to_timestamp($12::bigint) END,
                     $13)
             ON CONFLICT (id) DO UPDATE SET
                 status = EXCLUDED.status,
                 progress_done = EXCLUDED.progress_done,
                 progress_total = EXCLUDED.progress_total,
                 partial = EXCLUDED.partial,
                 reason = EXCLUDED.reason,
                 ended_at = EXCLUDED.ended_at",
        )
        .bind(&job.id)
        .bind(&job.assessment_id)
        .bind(label(&job.kind)?)
        .bind(label(&job.environment)?)
        .bind(&job.target)
        .bind(label(&job.status)?)
        .bind(i32::try_from(job.progress_done).unwrap_or(i32::MAX))
        .bind(i32::try_from(job.progress_total).unwrap_or(i32::MAX))
        .bind(job.partial)
        .bind(&job.reason)
        .bind(job.started_at)
        .bind(job.ended_at)
        .bind(&job.machine_id)
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(())
    }

    /// Loads an assessment's scan attempts, newest first.
    pub async fn list_scan_jobs(&self, assessment_id: &str) -> Result<Vec<ScanJob>, String> {
        let rows = sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_object(
                 'id', id, 'assessmentId', assessment_id, 'kind', kind,
                 'environment', environment, 'target', target, 'status', status,
                 'progressDone', progress_done, 'progressTotal', progress_total,
                 'partial', partial, 'reason', reason,
                 'startedAt', EXTRACT(EPOCH FROM started_at)::bigint,
                 'endedAt', EXTRACT(EPOCH FROM ended_at)::bigint,
                 'machineId', machine_id)
             FROM scan_jobs WHERE assessment_id = $1 ORDER BY started_at DESC, id DESC",
        )
        .bind(assessment_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        from_json(rows)
    }

    /// Run when redOps starts. This machine is not running any scan yet, so any active
    /// scan the database still holds for it was cut off when redOps closed. It is marked
    /// failed, not completed. Its results were only held in memory, so none exist.
    ///
    /// Scans that belong to other machines sharing the database are left alone: they
    /// may well be running right now. (Scans from before machines were tracked have
    /// no owner, so any machine may tidy those.)
    pub async fn mark_interrupted_jobs(&self, machine_id: &str) -> Result<u64, String> {
        let result = sqlx::query(
            "UPDATE scan_jobs
             SET status = 'failed',
                 reason = 'redOps closed while this scan was running. No results were kept',
                 ended_at = NOW()
             WHERE status IN ('queued', 'running', 'paused')
               AND (machine_id = $1 OR machine_id IS NULL)",
        )
        .bind(machine_id)
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(result.rows_affected())
    }

    /// Saves a host-discovery run and all of its port results, or nothing.
    pub async fn save_discovery_run(&self, run: &HostDiscoveryRun) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;

        sqlx::query(
            "INSERT INTO discovery_runs (id, assessment_id, environment, target, created_at, approved_scope)
             VALUES ($1, $2, $3, $4, to_timestamp($5::bigint), $6)",
        )
        .bind(&run.id)
        .bind(&run.assessment_id)
        .bind(label(&run.environment)?)
        .bind(&run.target)
        .bind(run.created_at)
        .bind(scope_json(&run.approved_scope)?)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;

        sqlx::query(
            "INSERT INTO discovery_port_results
                (run_id, port, outcome, duration_ms, service_name, service_evidence)
             SELECT $1, * FROM UNNEST($2::int[], $3::text[], $4::bigint[], $5::text[], $6::text[])",
        )
        .bind(&run.id)
        .bind(
            run.results
                .iter()
                .map(|r| i32::from(r.port))
                .collect::<Vec<_>>(),
        )
        .bind(
            run.results
                .iter()
                .map(|r| label(&r.outcome))
                .collect::<Result<Vec<_>, _>>()?,
        )
        .bind(
            run.results
                .iter()
                .map(|r| clamp_duration(r.duration_ms))
                .collect::<Vec<_>>(),
        )
        .bind(
            run.results
                .iter()
                .map(|r| r.service.as_ref().map(|s| s.name.clone()))
                .collect::<Vec<_>>(),
        )
        .bind(
            run.results
                .iter()
                .map(|r| r.service.as_ref().map(|s| s.evidence.clone()))
                .collect::<Vec<_>>(),
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;

        tx.commit().await.map_err(db_error)
    }

    /// Loads past host-discovery runs, with the newest run first.
    pub async fn list_discovery_runs(
        &self,
        assessment_id: &str,
    ) -> Result<Vec<HostDiscoveryRun>, String> {
        let rows = sqlx::query_scalar::<_, Value>(concat!(
            "SELECT ",
            discovery_run_json!(),
            " FROM discovery_runs r WHERE r.assessment_id = $1
              ORDER BY r.created_at DESC, r.id DESC"
        ))
        .bind(assessment_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        from_json(rows)
    }

    /// Saves a network-range scan, every host, and every port result, or nothing.
    pub async fn save_network_discovery_run(
        &self,
        run: &NetworkDiscoveryRun,
    ) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;

        sqlx::query(
            "INSERT INTO network_discovery_runs
                (id, assessment_id, environment, range_cidr, addresses_checked, created_at, approved_scope)
             VALUES ($1, $2, $3, $4, $5, to_timestamp($6::bigint), $7)",
        )
        .bind(&run.id)
        .bind(&run.assessment_id)
        .bind(label(&run.environment)?)
        .bind(&run.range)
        .bind(i32::try_from(run.addresses_checked).unwrap_or(i32::MAX))
        .bind(run.created_at)
        .bind(scope_json(&run.approved_scope)?)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;

        // One statement for all hosts; the database hands back each new id and position.
        let inserted: Vec<(i64, i32)> = sqlx::query_as(
            "INSERT INTO network_hosts (run_id, position, address, responded)
             SELECT $1, * FROM UNNEST($2::int[], $3::text[], $4::bool[])
             RETURNING id, position",
        )
        .bind(&run.id)
        .bind((0..run.hosts.len() as i32).collect::<Vec<_>>())
        .bind(
            run.hosts
                .iter()
                .map(|h| h.address.clone())
                .collect::<Vec<_>>(),
        )
        .bind(run.hosts.iter().map(|h| h.responded).collect::<Vec<_>>())
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        let mut id_by_position = vec![0_i64; run.hosts.len()];
        for (id, position) in inserted {
            id_by_position[position as usize] = id;
        }

        let mut columns = PortColumns::default();
        for (host, host_id) in run.hosts.iter().zip(&id_by_position) {
            for result in &host.results {
                columns.push(*host_id, result)?;
            }
        }
        sqlx::query(
            "INSERT INTO network_host_ports
                (host_id, port, outcome, duration_ms, service_name, service_evidence)
             SELECT * FROM UNNEST($1::bigint[], $2::int[], $3::text[], $4::bigint[], $5::text[], $6::text[])",
        )
        .bind(columns.owner)
        .bind(columns.port)
        .bind(columns.outcome)
        .bind(columns.duration_ms)
        .bind(columns.service_name)
        .bind(columns.service_evidence)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;

        tx.commit().await.map_err(db_error)
    }

    /// Loads past network-range scans, newest first.
    pub async fn list_network_discovery_runs(
        &self,
        assessment_id: &str,
    ) -> Result<Vec<NetworkDiscoveryRun>, String> {
        let rows = sqlx::query_scalar::<_, Value>(concat!(
            "SELECT ",
            network_run_json!(),
            " FROM network_discovery_runs r WHERE r.assessment_id = $1
              ORDER BY r.created_at DESC, r.id DESC"
        ))
        .bind(assessment_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        from_json(rows)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! Database tests. Each test builds its own empty database, named
    //! `redops_test_<random>`, and deletes it afterwards. They read
    //! `TEST_DATABASE_URL` (a login that may create databases) and never read
    //! `DATABASE_URL`, so a developer's real data is not touched.
    //!
    //! Example: TEST_DATABASE_URL=postgres://user@127.0.0.1:5432/postgres cargo test

    use super::*;
    use crate::{
        core::{
            AssessmentEnvironment, AssessmentStatus, AssessmentTarget, EnvironmentKind,
            ScanProfile, ScanTrigger, TargetKind,
        },
        discovery::{DiscoveredHost, DiscoveredPort, PortOutcome},
        execution::ScanOutcome,
        jobs::JobStatus,
    };
    use uuid::Uuid;

    const TEST_DB_PREFIX: &str = "redops_test_";

    /// Splits "postgres://host/db?x=y" into ("postgres://host", "?x=y").
    fn url_parts(url: &str) -> (&str, &str) {
        let (without_query, query) = match url.find('?') {
            Some(index) => (&url[..index], &url[index..]),
            None => (url, ""),
        };
        let base = without_query
            .rsplit_once('/')
            .map_or(without_query, |(base, _)| base);
        (base, query)
    }

    async fn run_admin_statement(admin_url: &str, statement: &str) {
        use sqlx::Connection;
        let mut connection = sqlx::PgConnection::connect(admin_url)
            .await
            .expect("could not connect with TEST_DATABASE_URL");
        // Safe: built only from our own `redops_test_<random>` database names.
        sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
            .execute(&mut connection)
            .await
            .expect("admin statement failed");
    }

    /// A disposable database that is deleted when it goes out of scope.
    pub(crate) struct TestDb {
        admin_url: String,
        name: String,
        pub url: String,
    }

    impl TestDb {
        /// Returns None (and says why) when TEST_DATABASE_URL is not set.
        pub(crate) async fn create() -> Option<Self> {
            let admin_url = match std::env::var("TEST_DATABASE_URL") {
                Ok(url) if !url.is_empty() => url,
                _ => {
                    eprintln!("SKIPPED: set TEST_DATABASE_URL to run database tests");
                    return None;
                }
            };
            let name = format!("{TEST_DB_PREFIX}{}", Uuid::new_v4().simple());
            run_admin_statement(&admin_url, &format!("CREATE DATABASE {name}")).await;
            let (base, query) = url_parts(&admin_url);
            let url = format!("{base}/{name}{query}");
            Some(Self {
                admin_url,
                name,
                url,
            })
        }

        pub(crate) async fn storage(&self) -> Storage {
            Storage::connect(&self.url)
                .await
                .expect("test database should accept connections")
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            // Never delete anything that is not one of our own throwaway databases.
            assert!(self.name.starts_with(TEST_DB_PREFIX));
            let admin_url = self.admin_url.clone();
            let statement = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name);
            // Dropping needs async work, so run it on its own thread and wait.
            let _ = std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(run_admin_statement(&admin_url, &statement));
            })
            .join();
        }
    }

    macro_rules! test_db {
        () => {
            match TestDb::create().await {
                Some(db) => db,
                None => return,
            }
        };
    }

    // ---------- sample data ----------

    fn assessment(id: &str, name: &str) -> Assessment {
        Assessment {
            id: id.to_owned(),
            name: name.to_owned(),
            environments: vec![AssessmentEnvironment {
                kind: EnvironmentKind::Development,
                targets: vec![AssessmentTarget {
                    kind: TargetKind::Host,
                    address: "127.0.0.1".to_owned(),
                    port: None,
                }],
                trigger: ScanTrigger::Manual,
                profile: ScanProfile::Focused,
            }],
            status: AssessmentStatus::Draft,
            authorization_confirmed: true,
        }
    }

    fn scan_run(id: &str, assessment_id: &str) -> ScanRun {
        ScanRun {
            id: id.to_owned(),
            assessment_id: assessment_id.to_owned(),
            environment: EnvironmentKind::Development,
            target: "127.0.0.1".to_owned(),
            port: 80,
            outcome: ScanOutcome::Open,
            duration_ms: 5,
            service: None,
            created_at: 0,
            approved_scope: None,
        }
    }

    fn discovery_run(id: &str, assessment_id: &str) -> HostDiscoveryRun {
        HostDiscoveryRun {
            id: id.to_owned(),
            assessment_id: assessment_id.to_owned(),
            environment: EnvironmentKind::Development,
            target: "127.0.0.1".to_owned(),
            results: vec![DiscoveredPort {
                port: 22,
                outcome: PortOutcome::Open,
                duration_ms: 3,
                service: None,
            }],
            created_at: 0,
            approved_scope: None,
        }
    }

    fn network_run(id: &str, assessment_id: &str) -> NetworkDiscoveryRun {
        NetworkDiscoveryRun {
            id: id.to_owned(),
            assessment_id: assessment_id.to_owned(),
            environment: EnvironmentKind::Development,
            range: "192.168.1.0/24".to_owned(),
            addresses_checked: 254,
            hosts: vec![DiscoveredHost {
                address: "192.168.1.1".to_owned(),
                responded: true,
                results: vec![],
            }],
            created_at: 0,
            approved_scope: None,
        }
    }

    // ---------- tests ----------

    #[test]
    fn url_parts_swaps_only_the_database_name() {
        assert_eq!(
            url_parts("postgres://u@h:5432/postgres"),
            ("postgres://u@h:5432", "")
        );
        assert_eq!(
            url_parts("postgres://u:p@h/postgres?sslmode=disable"),
            ("postgres://u:p@h", "?sslmode=disable")
        );
    }

    #[tokio::test]
    async fn connect_creates_every_table() {
        let db = test_db!();
        let _storage = db.storage().await;
        use sqlx::Connection;
        let mut connection = sqlx::PgConnection::connect(&db.url).await.unwrap();
        let mut tables: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::text FROM information_schema.tables WHERE table_schema = 'public'",
        )
        .fetch_all(&mut connection)
        .await
        .unwrap();
        tables.sort();
        assert_eq!(
            tables,
            [
                "_sqlx_migrations", // the logbook of completed database updates
                "assessment_environments",
                "assessment_targets",
                "assessments",
                "discovery_port_results",
                "discovery_runs",
                "legacy_assessments", // old tables, kept after the move
                "legacy_discovery_runs",
                "legacy_network_discovery_runs",
                "legacy_scan_runs",
                "network_discovery_runs",
                "network_host_ports",
                "network_hosts",
                "scan_jobs",
                "scan_runs"
            ]
        );
    }

    fn job(id: &str, assessment_id: &str) -> ScanJob {
        ScanJob {
            id: id.to_owned(),
            assessment_id: assessment_id.to_owned(),
            kind: crate::safety::ScanKind::NetworkRange,
            environment: crate::core::EnvironmentKind::Development,
            target: "10.0.0.0/30".to_owned(),
            status: JobStatus::Running,
            progress_done: 0,
            progress_total: 0,
            partial: false,
            reason: None,
            started_at: 100,
            ended_at: None,
            machine_id: None,
            remote: false,
        }
    }

    #[tokio::test]
    async fn a_scan_job_is_recorded_when_it_starts_and_updated_when_it_ends() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();

        let mut started = job("j1", "a1");
        storage.save_scan_job(&started).await.unwrap();
        assert_eq!(
            storage.list_scan_jobs("a1").await.unwrap(),
            [started.clone()]
        );

        started.status = JobStatus::Cancelled;
        started.partial = true;
        started.reason = Some("Stopped by the user".to_owned());
        started.progress_done = 40;
        started.progress_total = 1016;
        started.ended_at = Some(160);
        storage.save_scan_job(&started).await.unwrap();

        // Saving again updates the same attempt; it does not add a second one.
        assert_eq!(storage.list_scan_jobs("a1").await.unwrap(), [started]);
    }

    #[tokio::test]
    async fn scan_jobs_stay_with_their_assessment_newest_first() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        storage
            .save_assessment(&assessment("a2", "Two"))
            .await
            .unwrap();
        let older = job("old", "a1");
        let mut newer = job("new", "a1");
        newer.started_at = 200;
        storage.save_scan_job(&older).await.unwrap();
        storage.save_scan_job(&newer).await.unwrap();
        storage.save_scan_job(&job("other", "a2")).await.unwrap();

        let ids: Vec<String> = storage
            .list_scan_jobs("a1")
            .await
            .unwrap()
            .into_iter()
            .map(|job| job.id)
            .collect();
        assert_eq!(ids, ["new", "old"]);
    }

    #[tokio::test]
    async fn a_job_for_a_missing_assessment_is_rejected() {
        let db = test_db!();
        let storage = db.storage().await;
        assert!(storage.save_scan_job(&job("j1", "nope")).await.is_err());
    }

    #[tokio::test]
    async fn the_database_refuses_a_finished_job_with_no_end_time() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        let mut finished = job("j1", "a1");
        finished.status = JobStatus::Completed; // but ended_at is still None
        assert!(storage.save_scan_job(&finished).await.is_err());
    }

    fn job_of(id: &str, machine: Option<&str>, status: JobStatus) -> ScanJob {
        let mut job = job(id, "a1");
        job.machine_id = machine.map(str::to_owned);
        job.status = status;
        if !status.is_active() {
            job.ended_at = Some(150);
        }
        job
    }

    #[tokio::test]
    async fn jobs_cut_off_by_closing_redops_are_marked_failed_not_completed() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        let done = job_of("done", Some("me"), JobStatus::Completed);
        let mut cancelled = job_of("cancelled", Some("me"), JobStatus::Cancelled);
        cancelled.partial = true;
        for each in [
            &done,
            &cancelled,
            &job_of("running", Some("me"), JobStatus::Running),
            &job_of("paused", Some("me"), JobStatus::Paused),
        ] {
            storage.save_scan_job(each).await.unwrap();
        }

        assert_eq!(storage.mark_interrupted_jobs("me").await.unwrap(), 2);

        let jobs = storage.list_scan_jobs("a1").await.unwrap();
        let find = |id: &str| jobs.iter().find(|job| job.id == id).unwrap().clone();
        for id in ["running", "paused"] {
            let cut_off = find(id);
            assert_eq!(cut_off.status, JobStatus::Failed);
            assert!(cut_off.ended_at.is_some());
            assert!(cut_off.reason.unwrap().contains("closed"));
        }
        // Scans that had really ended are left exactly as they were.
        assert_eq!(find("done"), done);
        assert_eq!(find("cancelled"), cancelled);
        // Running it again finds nothing left to fix.
        assert_eq!(storage.mark_interrupted_jobs("me").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn starting_redops_on_one_machine_never_fails_a_scan_running_on_another() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        let running_on_a = job_of("on-a", Some("machine-a"), JobStatus::Running);
        let paused_on_a = job_of("paused-on-a", Some("machine-a"), JobStatus::Paused);
        let stale_on_b = job_of("stale-on-b", Some("machine-b"), JobStatus::Running);
        for each in [&running_on_a, &paused_on_a, &stale_on_b] {
            storage.save_scan_job(each).await.unwrap();
        }

        // Machine B starts up (for example, a second person opens redOps).
        assert_eq!(storage.mark_interrupted_jobs("machine-b").await.unwrap(), 1);

        let jobs = storage.list_scan_jobs("a1").await.unwrap();
        let find = |id: &str| jobs.iter().find(|job| job.id == id).unwrap().clone();
        assert_eq!(
            find("on-a"),
            running_on_a,
            "machine A's scan must be untouched"
        );
        assert_eq!(find("paused-on-a"), paused_on_a);
        assert_eq!(
            find("stale-on-b").status,
            JobStatus::Failed,
            "B's own cut-off scan is cleaned up"
        );
    }

    #[tokio::test]
    async fn scans_recorded_before_machines_were_tracked_can_be_tidied_by_any_machine() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        storage
            .save_scan_job(&job_of("old", None, JobStatus::Running))
            .await
            .unwrap();
        assert_eq!(storage.mark_interrupted_jobs("anyone").await.unwrap(), 1);
    }

    #[tokio::test]
    async fn the_machine_that_started_a_scan_is_remembered_and_not_overwritten_by_updates() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        let mut started = job_of("j1", Some("machine-a"), JobStatus::Running);
        storage.save_scan_job(&started).await.unwrap();

        started.status = JobStatus::Completed;
        started.ended_at = Some(160);
        started.machine_id = Some("machine-b".to_owned()); // a later update must not change the owner
        storage.save_scan_job(&started).await.unwrap();

        let saved = &storage.list_scan_jobs("a1").await.unwrap()[0];
        assert_eq!(saved.machine_id.as_deref(), Some("machine-a"));
        assert_eq!(saved.status, JobStatus::Completed);
    }

    #[tokio::test]
    async fn every_table_has_row_level_security_and_redops_still_works() {
        let db = test_db!();
        let storage = db.storage().await;
        use sqlx::Connection;
        let mut connection = sqlx::PgConnection::connect(&db.url).await.unwrap();
        let open_tables: Vec<String> = sqlx::query_scalar(
            "SELECT tablename::text FROM pg_tables
             WHERE schemaname = 'public' AND NOT rowsecurity ORDER BY 1",
        )
        .fetch_all(&mut connection)
        .await
        .unwrap();
        // A migration that adds a table must also enable row-level security on it.
        assert!(
            open_tables.is_empty(),
            "tables without row-level security: {open_tables:?}"
        );

        // redOps connects as the owner, which row-level security does not restrict.
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        assert_eq!(storage.list_assessments().await.unwrap().len(), 1);
        storage.save_scan_job(&job("j1", "a1")).await.unwrap();
        assert_eq!(storage.list_scan_jobs("a1").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn connecting_again_keeps_existing_data() {
        let db = test_db!();
        db.storage()
            .await
            .save_assessment(&assessment("a1", "First"))
            .await
            .unwrap();
        let again = db.storage().await; // runs table setup a second time
        assert_eq!(again.list_assessments().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn connecting_to_a_missing_database_fails_clearly() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let (base, query) = url_parts(&db.url);
        let missing = format!("{base}/redops_test_does_not_exist{query}");
        let error = Storage::connect(&missing).await.err().expect("should fail");
        assert!(error.contains("Could not connect to PostgreSQL"), "{error}");
    }

    #[tokio::test]
    async fn assessment_round_trip_update_and_missing() {
        let db = test_db!();
        let storage = db.storage().await;

        assert!(storage.get_assessment("nope").await.unwrap().is_none());

        storage
            .save_assessment(&assessment("a1", "Original name"))
            .await
            .unwrap();
        let loaded = storage.get_assessment("a1").await.unwrap().unwrap();
        assert_eq!(loaded.name, "Original name");
        assert_eq!(loaded.environments[0].targets[0].address, "127.0.0.1");

        // Saving the same id again replaces it instead of failing or duplicating.
        storage
            .save_assessment(&assessment("a1", "Renamed"))
            .await
            .unwrap();
        assert_eq!(storage.list_assessments().await.unwrap().len(), 1);
        assert_eq!(
            storage.get_assessment("a1").await.unwrap().unwrap().name,
            "Renamed"
        );
    }

    #[tokio::test]
    async fn assessments_are_listed_newest_first() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "Older"))
            .await
            .unwrap();
        storage
            .save_assessment(&assessment("a2", "Newer"))
            .await
            .unwrap();
        let names: Vec<String> = storage
            .list_assessments()
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.name)
            .collect();
        assert_eq!(names, ["Newer", "Older"]);
    }

    #[tokio::test]
    async fn all_three_kinds_of_run_round_trip_and_stay_with_their_assessment() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        storage
            .save_assessment(&assessment("a2", "Two"))
            .await
            .unwrap();

        storage.save_scan_run(&scan_run("s1", "a1")).await.unwrap();
        storage
            .save_discovery_run(&discovery_run("d1", "a1"))
            .await
            .unwrap();
        storage
            .save_network_discovery_run(&network_run("n1", "a1"))
            .await
            .unwrap();

        assert_eq!(storage.list_scan_runs("a1").await.unwrap()[0].id, "s1");
        let discovery = storage.list_discovery_runs("a1").await.unwrap();
        assert_eq!(discovery[0].results[0].port, 22);
        let network = storage.list_network_discovery_runs("a1").await.unwrap();
        assert_eq!(network[0].hosts[0].address, "192.168.1.1");

        // The other assessment sees none of them.
        assert!(storage.list_scan_runs("a2").await.unwrap().is_empty());
        assert!(storage.list_discovery_runs("a2").await.unwrap().is_empty());
        assert!(
            storage
                .list_network_discovery_runs("a2")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn runs_for_a_missing_assessment_are_rejected() {
        let db = test_db!();
        let storage = db.storage().await;
        assert!(
            storage
                .save_scan_run(&scan_run("s1", "ghost"))
                .await
                .is_err()
        );
        assert!(
            storage
                .save_discovery_run(&discovery_run("d1", "ghost"))
                .await
                .is_err()
        );
        assert!(
            storage
                .save_network_discovery_run(&network_run("n1", "ghost"))
                .await
                .is_err()
        );
        // Nothing was half-saved.
        assert!(storage.list_scan_runs("ghost").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn saving_the_same_run_id_twice_is_an_error() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        storage.save_scan_run(&scan_run("s1", "a1")).await.unwrap();
        assert!(storage.save_scan_run(&scan_run("s1", "a1")).await.is_err());
        assert_eq!(storage.list_scan_runs("a1").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn deleting_an_assessment_deletes_its_runs() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        storage.save_scan_run(&scan_run("s1", "a1")).await.unwrap();
        storage
            .save_discovery_run(&discovery_run("d1", "a1"))
            .await
            .unwrap();
        storage
            .save_network_discovery_run(&network_run("n1", "a1"))
            .await
            .unwrap();

        use sqlx::Connection;
        let mut connection = sqlx::PgConnection::connect(&db.url).await.unwrap();
        sqlx::query("DELETE FROM assessments WHERE id = 'a1'")
            .execute(&mut connection)
            .await
            .unwrap();

        assert!(storage.list_scan_runs("a1").await.unwrap().is_empty());
        assert!(storage.list_discovery_runs("a1").await.unwrap().is_empty());
        assert!(
            storage
                .list_network_discovery_runs("a1")
                .await
                .unwrap()
                .is_empty()
        );
    }

    // ---------- database updates (migrations) ----------

    /// Versions of the migrations the database says it has completed.
    async fn applied_versions(url: &str) -> Vec<i64> {
        use sqlx::Connection;
        let mut connection = sqlx::PgConnection::connect(url).await.unwrap();
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success ORDER BY version")
            .fetch_all(&mut connection)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_new_database_is_set_up_by_migrations_alone() {
        let db = test_db!();
        let storage = db.storage().await;
        assert_eq!(applied_versions(&db.url).await, [1, 2, 3, 4, 5, 6]);
        // And it is usable.
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        assert_eq!(storage.list_assessments().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn completed_migrations_are_not_run_again() {
        let db = test_db!();
        db.storage().await;
        db.storage().await;
        db.storage().await;
        assert_eq!(applied_versions(&db.url).await, [1, 2, 3, 4, 5, 6]);
    }

    /// Writes numbered .sql files into a fresh folder and returns a runner for them.
    async fn migrator_from(files: &[(&str, &str)]) -> sqlx::migrate::Migrator {
        let folder = std::env::temp_dir().join(format!("redops_migrations_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        for (name, sql) in files {
            std::fs::write(folder.join(name), sql).unwrap();
        }
        let migrator = sqlx::migrate::Migrator::new(folder.as_path())
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&folder);
        migrator
    }

    async fn table_exists(url: &str, table: &str) -> bool {
        use sqlx::Connection;
        let mut connection = sqlx::PgConnection::connect(url).await.unwrap();
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = $1)",
        )
        .bind(table)
        .fetch_one(&mut connection)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_failed_migration_is_reported_and_leaves_nothing_half_done() {
        let db = test_db!();
        let pool = PgPoolOptions::new().connect(&db.url).await.unwrap();
        let migrator = migrator_from(&[
            ("0001_good.sql", "CREATE TABLE good (id INT);"),
            // Creates a table, then fails: the table must not survive.
            (
                "0002_bad.sql",
                "CREATE TABLE half_done (id INT); SELECT * FROM missing_table;",
            ),
        ])
        .await;

        let error = migrator.run(&pool).await.expect_err("0002 should fail");
        assert!(error.to_string().contains("missing_table"), "{error}");

        assert!(table_exists(&db.url, "good").await);
        assert!(!table_exists(&db.url, "half_done").await);
        assert_eq!(applied_versions(&db.url).await, [1]); // 0002 is not marked complete
    }

    #[tokio::test]
    async fn editing_an_already_applied_migration_is_caught() {
        let db = test_db!();
        let pool = PgPoolOptions::new().connect(&db.url).await.unwrap();
        migrator_from(&[("0001_x.sql", "CREATE TABLE x (id INT);")])
            .await
            .run(&pool)
            .await
            .unwrap();

        let edited = migrator_from(&[("0001_x.sql", "CREATE TABLE x (id INT, sneaky INT);")]).await;
        assert!(edited.run(&pool).await.is_err());
    }

    // ---------- structured tables ----------

    fn rich_network_run(id: &str, assessment_id: &str) -> NetworkDiscoveryRun {
        let port =
            |port: u16, outcome: PortOutcome, service: Option<(&str, &str)>| DiscoveredPort {
                port,
                outcome,
                duration_ms: 7,
                service: service.map(|(name, evidence)| crate::discovery::ServiceIdentification {
                    name: name.to_owned(),
                    evidence: evidence.to_owned(),
                }),
            };
        NetworkDiscoveryRun {
            id: id.to_owned(),
            assessment_id: assessment_id.to_owned(),
            environment: EnvironmentKind::Staging,
            range: "10.0.0.0/30".to_owned(),
            addresses_checked: 2,
            hosts: vec![
                DiscoveredHost {
                    address: "10.0.0.1".to_owned(),
                    responded: true,
                    results: vec![
                        port(
                            22,
                            PortOutcome::Open,
                            Some(("SSH", "Server greeting: SSH-2.0")),
                        ),
                        port(80, PortOutcome::Closed, None),
                        port(443, PortOutcome::TimedOut, None),
                    ],
                },
                DiscoveredHost {
                    address: "10.0.0.2".to_owned(),
                    responded: false,
                    results: vec![port(22, PortOutcome::Unreachable, None)],
                },
            ],
            created_at: 1_700_000_000,
            approved_scope: Some(crate::safety::ApprovedScope {
                version: 1,
                scan_kind: crate::safety::ScanKind::NetworkRange,
                target: "10.0.0.0/30".to_owned(),
                port: None,
                addresses: vec!["10.0.0.1".to_owned(), "10.0.0.2".to_owned()],
                limits: crate::safety::ScanLimits::for_kind(crate::safety::ScanKind::NetworkRange),
                approved_at: 1_700_000_000,
            }),
        }
    }

    #[tokio::test]
    async fn everything_saved_is_read_back_exactly() {
        let db = test_db!();
        let storage = db.storage().await;

        let mut saved = assessment("a1", "Round trip");
        saved.environments.push(AssessmentEnvironment {
            kind: EnvironmentKind::Staging,
            targets: vec![
                AssessmentTarget {
                    kind: TargetKind::Network,
                    address: "10.0.0.0/30".to_owned(),
                    port: None,
                },
                AssessmentTarget {
                    kind: TargetKind::LocalService,
                    address: "localhost".to_owned(),
                    port: Some(3000),
                },
            ],
            trigger: ScanTrigger::Daily,
            profile: ScanProfile::Full,
        });
        storage.save_assessment(&saved).await.unwrap();
        let network = rich_network_run("n1", "a1");
        storage.save_network_discovery_run(&network).await.unwrap();

        let as_json = |value: &dyn erased::Json| value.json();
        let loaded = storage.get_assessment("a1").await.unwrap().unwrap();
        assert_eq!(as_json(&loaded), as_json(&saved));
        let loaded_runs = storage.list_network_discovery_runs("a1").await.unwrap();
        assert_eq!(loaded_runs.len(), 1);
        assert_eq!(as_json(&loaded_runs[0]), as_json(&network));
    }

    /// Lets one helper compare any two serializable records by their JSON.
    mod erased {
        pub trait Json {
            fn json(&self) -> serde_json::Value;
        }
        impl<T: serde::Serialize> Json for T {
            fn json(&self) -> serde_json::Value {
                serde_json::to_value(self).unwrap()
            }
        }
    }

    async fn count(url: &str, table: &str) -> i64 {
        use sqlx::Connection;
        let mut connection = sqlx::PgConnection::connect(url).await.unwrap();
        // Safe: `table` is always a literal written in these tests.
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&mut connection)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_failed_save_leaves_no_partial_run_behind() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();

        // The same port twice on one host breaks a rule halfway through the save.
        let mut bad_network = rich_network_run("n-bad", "a1");
        let duplicate = bad_network.hosts[0].results[0].clone();
        bad_network.hosts[0].results.push(duplicate);
        assert!(
            storage
                .save_network_discovery_run(&bad_network)
                .await
                .is_err()
        );

        let mut bad_host = discovery_run("d-bad", "a1");
        let duplicate = bad_host.results[0].clone();
        bad_host.results.push(duplicate);
        assert!(storage.save_discovery_run(&bad_host).await.is_err());

        for table in [
            "network_discovery_runs",
            "network_hosts",
            "network_host_ports",
            "discovery_runs",
            "discovery_port_results",
        ] {
            assert_eq!(count(&db.url, table).await, 0, "{table} should be empty");
        }
        assert!(
            storage
                .list_network_discovery_runs("a1")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_failed_assessment_update_keeps_the_previous_version() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "Original"))
            .await
            .unwrap();

        let mut broken = assessment("a1", "Changed");
        let duplicate = broken.environments[0].clone();
        broken.environments.push(duplicate); // two Development environments
        assert!(storage.save_assessment(&broken).await.is_err());

        let kept = storage.get_assessment("a1").await.unwrap().unwrap();
        assert_eq!(kept.name, "Original");
        assert_eq!(kept.environments.len(), 1);
        assert_eq!(kept.environments[0].targets.len(), 1);
    }

    #[tokio::test]
    async fn the_database_itself_rejects_impossible_values() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        use sqlx::Connection;
        let mut connection = sqlx::PgConnection::connect(&db.url).await.unwrap();
        for bad in [
            "INSERT INTO scan_runs VALUES ('x','a1','development','h',80,'maybe',1,NULL,NULL,NOW())",
            "INSERT INTO scan_runs VALUES ('x','a1','production','h',80,'open',1,NULL,NULL,NOW())",
            "INSERT INTO scan_runs VALUES ('x','a1','development','h',70000,'open',1,NULL,NULL,NOW())",
            "INSERT INTO scan_runs VALUES ('x','a1','development','h',80,'open',1,'SSH',NULL,NOW())",
            "INSERT INTO scan_runs VALUES ('x','nobody','development','h',80,'open',1,NULL,NULL,NOW())",
            "INSERT INTO assessments (id,name,status,authorization_confirmed) VALUES ('y','n','finished',true)",
        ] {
            assert!(
                sqlx::query(bad).execute(&mut connection).await.is_err(),
                "should be rejected: {bad}"
            );
        }
    }

    #[tokio::test]
    async fn deleting_an_assessment_removes_every_row_beneath_it() {
        let db = test_db!();
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        storage
            .save_discovery_run(&discovery_run("d1", "a1"))
            .await
            .unwrap();
        storage
            .save_network_discovery_run(&rich_network_run("n1", "a1"))
            .await
            .unwrap();
        assert!(count(&db.url, "network_host_ports").await > 0);

        use sqlx::Connection;
        let mut connection = sqlx::PgConnection::connect(&db.url).await.unwrap();
        sqlx::query("DELETE FROM assessments WHERE id = 'a1'")
            .execute(&mut connection)
            .await
            .unwrap();

        for table in [
            "assessment_environments",
            "assessment_targets",
            "discovery_runs",
            "discovery_port_results",
            "network_discovery_runs",
            "network_hosts",
            "network_host_ports",
        ] {
            assert_eq!(count(&db.url, table).await, 0, "{table} should be empty");
        }
    }

    // ---------- upgrading a database that holds old-format data ----------

    /// A database as the previous version of redOps left it: only migration 1,
    /// with records stored as JSON, including ones from before `service` existed.
    async fn old_format_database_with_data(db: &TestDb) {
        let pool = PgPoolOptions::new().connect(&db.url).await.unwrap();
        MIGRATOR.run_to(1, &pool).await.unwrap();
        let old_records = [
            (
                "assessments",
                "legacy-a1",
                "legacy-a1",
                r#"{"id":"legacy-a1","name":"Saved long ago",
              "status":"draft","authorizationConfirmed":true,"environments":[
              {"kind":"development","trigger":"onChange","profile":"focused",
               "targets":[{"kind":"localService","address":"localhost","port":3000}]},
              {"kind":"staging","trigger":"manual","profile":"full",
               "targets":[{"kind":"host","address":"staging.example.com","port":null},
                          {"kind":"network","address":"192.168.1.0/24","port":null}]}]}"#,
            ),
            (
                "scan_runs",
                "legacy-s1",
                "legacy-a1",
                r#"{"id":"legacy-s1","assessmentId":"legacy-a1",
              "environment":"development","target":"localhost","port":3000,"outcome":"open",
              "durationMs":4,"createdAt":1600000000}"#,
            ),
            (
                "discovery_runs",
                "legacy-d1",
                "legacy-a1",
                r#"{"id":"legacy-d1","assessmentId":"legacy-a1",
              "environment":"staging","target":"staging.example.com","createdAt":1600000100,
              "results":[{"port":22,"outcome":"open","durationMs":9,
                          "service":{"name":"SSH","evidence":"Server greeting: SSH-2.0"}},
                         {"port":80,"outcome":"closed","durationMs":2}]}"#,
            ),
            (
                "network_discovery_runs",
                "legacy-n1",
                "legacy-a1",
                r#"{"id":"legacy-n1","assessmentId":"legacy-a1",
              "environment":"staging","range":"192.168.1.0/24","addressesChecked":254,
              "createdAt":1600000200,"hosts":[
              {"address":"192.168.1.1","responded":true,"results":[
                {"port":22,"outcome":"open","durationMs":3},{"port":23,"outcome":"closed","durationMs":1}]},
              {"address":"192.168.1.2","responded":false,"results":[
                {"port":22,"outcome":"timedOut","durationMs":500}]}]}"#,
            ),
        ];
        for (table, id, assessment_id, payload) in old_records {
            let json: Value = serde_json::from_str(payload).unwrap();
            let sql = if table == "assessments" {
                format!("INSERT INTO {table} (id, payload) VALUES ($1, $3)")
            } else {
                format!("INSERT INTO {table} (id, assessment_id, payload) VALUES ($1, $2, $3)")
            };
            let query = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(id)
                .bind(assessment_id);
            query.bind(json).execute(&pool).await.unwrap();
        }
    }

    #[tokio::test]
    async fn upgrading_an_old_database_moves_every_record_without_loss() {
        let db = test_db!();
        old_format_database_with_data(&db).await;

        let storage = db.storage().await; // runs migration 2

        assert_eq!(applied_versions(&db.url).await, [1, 2, 3, 4, 5, 6]);

        let moved = storage.get_assessment("legacy-a1").await.unwrap().unwrap();
        assert_eq!(moved.name, "Saved long ago");
        assert_eq!(moved.environments.len(), 2);
        assert_eq!(moved.environments[1].targets.len(), 2);
        assert_eq!(moved.environments[1].targets[1].address, "192.168.1.0/24");
        assert_eq!(moved.environments[0].targets[0].port, Some(3000));

        let scans = storage.list_scan_runs("legacy-a1").await.unwrap();
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0].created_at, 1_600_000_000);
        assert!(scans[0].service.is_none()); // saved before `service` existed

        let discovery = storage.list_discovery_runs("legacy-a1").await.unwrap();
        assert_eq!(discovery[0].results.len(), 2);
        assert_eq!(
            discovery[0].results[0].service.as_ref().unwrap().name,
            "SSH"
        );
        assert!(discovery[0].results[1].service.is_none());

        let network = storage
            .list_network_discovery_runs("legacy-a1")
            .await
            .unwrap();
        assert_eq!(network[0].addresses_checked, 254);
        assert_eq!(network[0].hosts.len(), 2);
        assert_eq!(network[0].hosts[0].results.len(), 2);
        assert!(!network[0].hosts[1].responded);

        // The old tables are kept so the original data stays recoverable.
        assert_eq!(count(&db.url, "legacy_assessments").await, 1);
        assert_eq!(count(&db.url, "legacy_network_discovery_runs").await, 1);
    }

    #[tokio::test]
    async fn a_record_that_cannot_be_moved_stops_the_upgrade_and_changes_nothing() {
        let db = test_db!();
        let pool = PgPoolOptions::new().connect(&db.url).await.unwrap();
        MIGRATOR.run_to(1, &pool).await.unwrap();
        sqlx::query("INSERT INTO assessments (id, payload) VALUES ('bad', '{\"nonsense\":true}')")
            .execute(&pool)
            .await
            .unwrap();
        drop(pool);

        let error = Storage::connect(&db.url)
            .await
            .err()
            .expect("upgrade must fail");
        assert!(error.contains("redOps did not start"), "{error}");

        // Rolled back: still version 1, old table untouched, no half-built new tables.
        assert_eq!(applied_versions(&db.url).await, [1]);
        assert_eq!(count(&db.url, "assessments").await, 1);
        assert!(!table_exists(&db.url, "legacy_assessments").await);
        assert!(!table_exists(&db.url, "assessment_environments").await);
    }

    // ---------- how a finished scan is recorded ----------

    use crate::jobs::{ActiveScans, Finish, ScanControl, settle};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Runs `settle` for a scan that planned 10 checks and made 4.
    async fn settle_scan(
        storage: &Storage,
        outcome: Result<(Option<u8>, Finish), String>,
        save_result: Result<(), String>,
    ) -> (ScanJob, bool) {
        let scans = ActiveScans::default();
        let started = job("j1", "a1");
        let control = ScanControl::new();
        scans.try_start(&started, 0, &control).unwrap();
        storage.save_scan_job(&started).await.unwrap();
        control.set_total(10);
        control.add_done(4);

        let saved = AtomicBool::new(false);
        let settled = settle(storage, &scans, started, &control, outcome, |_| {
            saved.store(true, Ordering::Relaxed);
            async { save_result }
        })
        .await;

        // Whatever happened, the target is free for a new scan again.
        assert!(scans.control("j1").is_none());
        // And the database says the same as the returned job.
        assert_eq!(
            storage.list_scan_jobs("a1").await.unwrap(),
            std::slice::from_ref(&settled)
        );
        (settled, saved.load(Ordering::Relaxed))
    }

    async fn storage_with_assessment(db: &TestDb) -> Storage {
        let storage = db.storage().await;
        storage
            .save_assessment(&assessment("a1", "One"))
            .await
            .unwrap();
        storage
    }

    #[tokio::test]
    async fn a_stopped_scan_keeps_its_results_and_is_marked_cancelled_and_partial() {
        let db = test_db!();
        let storage = storage_with_assessment(&db).await;
        let (job, saved) = settle_scan(&storage, Ok((Some(1), Finish::Cancelled)), Ok(())).await;

        assert!(saved, "what the scan found before the stop must be kept");
        assert_eq!(job.status, JobStatus::Cancelled);
        assert!(job.partial);
        assert!(job.reason.is_some());
        assert!(job.ended_at.is_some());
        assert_eq!((job.progress_done, job.progress_total), (4, 10));
    }

    #[tokio::test]
    async fn a_scan_stopped_before_finding_anything_is_still_recorded_as_cancelled() {
        let db = test_db!();
        let storage = storage_with_assessment(&db).await;
        let (job, saved) = settle_scan(&storage, Ok((None, Finish::Cancelled)), Ok(())).await;
        assert!(!saved);
        assert_eq!(job.status, JobStatus::Cancelled);
        assert!(job.partial);
    }

    #[tokio::test]
    async fn a_finished_scan_is_completed_with_full_progress_and_is_not_partial() {
        let db = test_db!();
        let storage = storage_with_assessment(&db).await;
        let (job, saved) = settle_scan(&storage, Ok((Some(1), Finish::Completed)), Ok(())).await;

        assert!(saved);
        assert_eq!(job.status, JobStatus::Completed);
        assert!(!job.partial);
        assert_eq!(job.reason, None);
        assert_eq!((job.progress_done, job.progress_total), (10, 10));
    }

    #[tokio::test]
    async fn a_scan_that_failed_is_failed_with_its_reason_and_saves_no_results() {
        let db = test_db!();
        let storage = storage_with_assessment(&db).await;
        let (job, saved) =
            settle_scan(&storage, Err("target unreachable".to_owned()), Ok(())).await;

        assert!(!saved);
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.reason.as_deref(), Some("target unreachable"));
        assert!(!job.partial);
        // Failed is not "completed": progress is left where it stopped.
        assert_eq!((job.progress_done, job.progress_total), (4, 10));
    }

    #[tokio::test]
    async fn results_that_could_not_be_saved_never_read_as_a_success() {
        let db = test_db!();
        let storage = storage_with_assessment(&db).await;
        let (job, _) = settle_scan(
            &storage,
            Ok((Some(1), Finish::Completed)),
            Err("disk full".to_owned()),
        )
        .await;
        assert_eq!(job.status, JobStatus::Failed);
        assert!(job.reason.unwrap().contains("disk full"));
    }
}
