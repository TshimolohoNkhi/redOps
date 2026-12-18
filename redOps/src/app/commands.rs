use std::{future::Future, sync::Arc};

use tauri::State;

use crate::{
    app::AppState,
    core::{self, Assessment, CreateAssessmentRequest},
    discovery::{
        self, DiscoverHostRequest, DiscoverNetworkRequest, HostDiscoveryRun, NetworkDiscoveryRun,
    },
    execution::{self, RunScanRequest, ScanRun},
    jobs::{self, Finish, ScanControl, ScanJob},
    safety::{self, ScanRequest},
    storage::Storage,
};

/// Everything a scan command does before the scan itself, so the screen hears
/// about a refusal right away: load the assessment, run the safety gate, refuse a
/// second scan on the same target, and write down that the scan has started.
async fn begin_scan(
    state: &AppState,
    assessment_id: &str,
    request: ScanRequest<'_>,
) -> Result<(Assessment, ScanJob, Arc<ScanControl>), String> {
    let assessment = state
        .storage
        .get_assessment(assessment_id)
        .await?
        .ok_or_else(|| "Assessment not found".to_string())?;
    // The scan re-checks this itself before connecting; this is the early refusal.
    let approved = safety::authorize_scan(&assessment, &request)?;

    let mut job = ScanJob::new(
        &assessment.id,
        request.kind,
        request.environment,
        safety::target_label(&approved.target),
    );
    job.machine_id = Some(state.machine_id.clone());
    let control = ScanControl::new();
    state
        .scans
        .try_start(&job, request.target_index, &control)?;
    if let Err(error) = state.storage.save_scan_job(&job).await {
        state.scans.finish(&job.id);
        return Err(error);
    }
    Ok((assessment, job, control))
}

/// Runs a scan in the background and records how it ended. If the scan crashes,
/// it is recorded as failed, never left looking like it is still running.
/// `save` stores the results under the scan's own id.
fn spawn_scan<R, Scan, Save, SaveFuture>(
    state: &AppState,
    job: ScanJob,
    control: Arc<ScanControl>,
    scan: Scan,
    save: Save,
) -> ScanJob
where
    R: Send + 'static,
    Scan: Future<Output = Result<(Option<R>, Finish), String>> + Send + 'static,
    Save: FnOnce(Storage, R) -> SaveFuture + Send + 'static,
    SaveFuture: Future<Output = Result<(), String>> + Send,
{
    let (storage, scans, started) = (state.storage.clone(), state.scans.clone(), job.clone());
    tokio::spawn(async move {
        let outcome = match tokio::spawn(scan).await {
            Ok(outcome) => outcome,
            Err(error) => Err(format!("The scan stopped unexpectedly: {error}")),
        };
        let saver = storage.clone();
        jobs::settle(&storage, &scans, job, &control, outcome, move |results| {
            save(saver, results)
        })
        .await;
    });
    started
}

#[tauri::command]
// This gives the screen all assessment drafts saved in PostgreSQL.
pub async fn list_assessments(state: State<'_, AppState>) -> Result<Vec<Assessment>, String> {
    state.storage.list_assessments().await
}

#[tauri::command]
// This checks the request, saves it, and sends the saved draft back to the screen.
pub async fn create_assessment(
    request: CreateAssessmentRequest,
    state: State<'_, AppState>,
) -> Result<Assessment, String> {
    let assessment = core::create_assessment(format!("RA-{}", uuid::Uuid::new_v4()), request)
        .map_err(|error| error.to_string())?;
    state.storage.save_assessment(&assessment).await?;
    Ok(assessment)
}

#[tauri::command]
// This loads the saved endpoint-check history for one assessment.
pub async fn list_scan_runs(
    assessment_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<ScanRun>, String> {
    state.storage.list_scan_runs(&assessment_id).await
}

#[tauri::command]
// This starts one small check on a target already saved in the assessment.
// It returns at once; the screen follows the scan with `list_scan_jobs`.
pub async fn run_target_check(
    request: RunScanRequest,
    state: State<'_, AppState>,
) -> Result<ScanJob, String> {
    let (assessment, job, control) = begin_scan(
        &state,
        &request.assessment_id,
        ScanRequest {
            kind: safety::ScanKind::SinglePort,
            environment: request.environment,
            target_index: request.target_index,
            expected_target: &request.expected_target,
            range_confirmed: false,
        },
    )
    .await?;

    let (id, scan_control) = (job.id.clone(), control.clone());
    Ok(spawn_scan(
        &state,
        job,
        control,
        async move {
            execution::run_target_check_controlled(&assessment, &request, &scan_control).await
        },
        move |storage, mut run: ScanRun| {
            run.id = id;
            async move { storage.save_scan_run(&run).await }
        },
    ))
}

#[tauri::command]
// This loads old host-discovery results for the assessment.
pub async fn list_discovery_runs(
    assessment_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<HostDiscoveryRun>, String> {
    state.storage.list_discovery_runs(&assessment_id).await
}

#[tauri::command]
// This starts checking a fixed set of ports on one host already saved in the assessment.
pub async fn discover_host_ports(
    request: DiscoverHostRequest,
    state: State<'_, AppState>,
) -> Result<ScanJob, String> {
    let (assessment, job, control) = begin_scan(
        &state,
        &request.assessment_id,
        ScanRequest {
            kind: safety::ScanKind::HostPorts,
            environment: request.environment,
            target_index: request.target_index,
            expected_target: &request.expected_target,
            range_confirmed: false,
        },
    )
    .await?;

    let (id, scan_control) = (job.id.clone(), control.clone());
    Ok(spawn_scan(
        &state,
        job,
        control,
        async move {
            discovery::discover_host_controlled(&assessment, &request, &scan_control)
                .await
                .map(|(run, finish)| (Some(run), finish))
        },
        move |storage, mut run: HostDiscoveryRun| {
            run.id = id;
            async move { storage.save_discovery_run(&run).await }
        },
    ))
}

#[tauri::command]
// This loads old network-range results for the assessment.
pub async fn list_network_discovery_runs(
    assessment_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<NetworkDiscoveryRun>, String> {
    state
        .storage
        .list_network_discovery_runs(&assessment_id)
        .await
}

#[tauri::command]
// This starts scanning only the small private range saved in the assessment and confirmed on screen.
// Rust re-checks the saved range, the confirmation, and the limits before connecting.
pub async fn discover_network_range(
    request: DiscoverNetworkRequest,
    state: State<'_, AppState>,
) -> Result<ScanJob, String> {
    let (assessment, job, control) = begin_scan(
        &state,
        &request.assessment_id,
        ScanRequest {
            kind: safety::ScanKind::NetworkRange,
            environment: request.environment,
            target_index: request.target_index,
            expected_target: &request.expected_target,
            range_confirmed: request.confirmed,
        },
    )
    .await?;

    let (id, scan_control) = (job.id.clone(), control.clone());
    Ok(spawn_scan(
        &state,
        job,
        control,
        async move {
            discovery::discover_network_controlled(&assessment, &request, &scan_control)
                .await
                .map(|(run, finish)| (Some(run), finish))
        },
        move |storage, mut run: NetworkDiscoveryRun| {
            run.id = id;
            async move { storage.save_network_discovery_run(&run).await }
        },
    ))
}

#[tauri::command]
// This lists every scan attempt for the assessment: the ones running now (with live
// progress) and the finished ones (completed, failed or cancelled).
pub async fn list_scan_jobs(
    assessment_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<ScanJob>, String> {
    let live = state.scans.snapshot(&assessment_id);
    let stored = state.storage.list_scan_jobs(&assessment_id).await?;
    Ok(jobs::merge_jobs(stored, &live, &state.machine_id))
}

#[tauri::command]
// Pauses a running scan. It starts no new connections until it is resumed.
pub async fn pause_scan(job_id: String, state: State<'_, AppState>) -> Result<(), String> {
    let control = state
        .scans
        .control(&job_id)
        .ok_or("That scan is not running")?;
    if control.pause() {
        Ok(())
    } else {
        Err("Only a running scan can be paused".to_owned())
    }
}

#[tauri::command]
// Continues a paused scan where it stopped.
pub async fn resume_scan(job_id: String, state: State<'_, AppState>) -> Result<(), String> {
    let control = state
        .scans
        .control(&job_id)
        .ok_or("That scan is not running")?;
    if control.resume() {
        Ok(())
    } else {
        Err("Only a paused scan can be resumed".to_owned())
    }
}

#[tauri::command]
// Stops a running or paused scan for good. What it already found is kept and marked partial.
pub async fn cancel_scan(job_id: String, state: State<'_, AppState>) -> Result<(), String> {
    let control = state
        .scans
        .control(&job_id)
        .ok_or("That scan is not running")?;
    if control.cancel() {
        Ok(())
    } else {
        Err("That scan is already stopping".to_owned())
    }
}

#[cfg(test)]
mod tests {
    //! These run the real flow behind the buttons (start, pause, resume, stop,
    //! crash) against a real database. They need TEST_DATABASE_URL, like the storage tests.

    use std::time::Duration;

    use super::*;
    use crate::{
        core::{
            AssessmentEnvironment, AssessmentStatus, AssessmentTarget, EnvironmentKind,
            ScanProfile, ScanTrigger, TargetKind,
        },
        discovery::DiscoverHostRequest,
        jobs::JobStatus,
        safety::{COMMON_TCP_PORTS, ScanKind},
        storage::tests::TestDb,
    };

    fn assessment() -> Assessment {
        Assessment {
            id: "a1".to_owned(),
            name: "Office".to_owned(),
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

    async fn app_state(db: &TestDb) -> AppState {
        let storage = db.storage().await;
        storage.save_assessment(&assessment()).await.unwrap();
        AppState::new(storage, "machine-a".to_owned())
    }

    fn host_request(shown: &str) -> DiscoverHostRequest {
        DiscoverHostRequest {
            assessment_id: "a1".to_owned(),
            environment: EnvironmentKind::Development,
            target_index: 0,
            expected_target: shown.to_owned(),
        }
    }

    async fn begin(
        state: &AppState,
        request: &DiscoverHostRequest,
    ) -> Result<(Assessment, ScanJob, Arc<ScanControl>), String> {
        begin_scan(
            state,
            &request.assessment_id,
            ScanRequest {
                kind: ScanKind::HostPorts,
                environment: request.environment,
                target_index: request.target_index,
                expected_target: &request.expected_target,
                range_confirmed: false,
            },
        )
        .await
    }

    /// Starts a real host scan the way the command does, but held paused at the
    /// first checkpoint so the test decides what happens next.
    async fn start_paused_host_scan(state: &AppState) -> (ScanJob, Arc<ScanControl>) {
        let request = host_request("127.0.0.1");
        let (assessment, job, control) = begin(state, &request).await.unwrap();
        control.pause();
        let (id, scan_control) = (job.id.clone(), control.clone());
        let started = spawn_scan(
            state,
            job,
            control.clone(),
            async move {
                discovery::discover_host_controlled(&assessment, &request, &scan_control)
                    .await
                    .map(|(run, finish)| (Some(run), finish))
            },
            move |storage, mut run: HostDiscoveryRun| {
                run.id = id;
                async move { storage.save_discovery_run(&run).await }
            },
        );
        (started, control)
    }

    async fn wait_until_over(state: &AppState, job_id: &str) {
        for _ in 0..250 {
            if state.scans.control(job_id).is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the scan never ended");
    }

    async fn the_job(state: &AppState, job_id: &str) -> ScanJob {
        let jobs = state.storage.list_scan_jobs("a1").await.unwrap();
        jobs.into_iter().find(|job| job.id == job_id).unwrap()
    }

    #[tokio::test]
    async fn a_refused_scan_registers_nothing_and_leaves_no_record() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let state = app_state(&db).await;

        let error = begin(&state, &host_request("10.9.9.9")).await.unwrap_err();
        assert!(error.contains("changed"), "{error}");
        assert!(state.scans.snapshot("a1").is_empty());
        assert!(state.storage.list_scan_jobs("a1").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_second_scan_on_the_same_target_is_refused_until_the_first_ends() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let state = app_state(&db).await;
        let (first, control) = start_paused_host_scan(&state).await;

        let error = begin(&state, &host_request("127.0.0.1")).await.unwrap_err();
        assert!(error.contains("already running"), "{error}");
        assert_eq!(state.storage.list_scan_jobs("a1").await.unwrap().len(), 1);

        control.cancel();
        wait_until_over(&state, &first.id).await;
        let (_, second, _) = begin(&state, &host_request("127.0.0.1")).await.unwrap();
        assert_ne!(second.id, first.id);
    }

    #[tokio::test]
    async fn a_paused_scan_reports_paused_and_has_checked_nothing_yet() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let state = app_state(&db).await;
        let (job, control) = start_paused_host_scan(&state).await;
        tokio::time::sleep(Duration::from_millis(150)).await;

        let shown = state.scans.snapshot("a1");
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].status, JobStatus::Paused);
        assert_eq!(
            (shown[0].progress_done, shown[0].progress_total),
            (0, COMMON_TCP_PORTS.len() as u32)
        );
        // Nothing is saved as a result while it is still running.
        assert!(
            state
                .storage
                .list_discovery_runs("a1")
                .await
                .unwrap()
                .is_empty()
        );

        control.cancel();
        wait_until_over(&state, &job.id).await;
    }

    #[tokio::test]
    async fn a_stopped_scan_is_recorded_cancelled_and_partial_with_its_results_kept() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let state = app_state(&db).await;
        let (job, control) = start_paused_host_scan(&state).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert!(control.cancel());
        wait_until_over(&state, &job.id).await;

        let ended = the_job(&state, &job.id).await;
        assert_eq!(ended.status, JobStatus::Cancelled);
        assert!(ended.partial);
        assert!(ended.reason.is_some());
        assert!(ended.ended_at.is_some());
        assert_eq!(ended.progress_done, 0, "no check ran after the stop");
        assert_eq!(
            ended.machine_id.as_deref(),
            Some("machine-a"),
            "the scan records who ran it"
        );

        // What it had (here, nothing) is saved under the scan's own id.
        let runs = state.storage.list_discovery_runs("a1").await.unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].id, job.id);
        assert!(runs[0].results.is_empty());
        assert!(runs[0].approved_scope.is_some());
    }

    #[tokio::test]
    async fn a_resumed_scan_finishes_and_is_recorded_completed() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let state = app_state(&db).await;
        let (job, control) = start_paused_host_scan(&state).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            state.scans.control(&job.id).is_some(),
            "still held by the pause"
        );

        assert!(control.resume());
        wait_until_over(&state, &job.id).await;

        let ended = the_job(&state, &job.id).await;
        assert_eq!(ended.status, JobStatus::Completed);
        assert!(!ended.partial);
        assert_eq!(ended.reason, None);
        let ports = COMMON_TCP_PORTS.len() as u32;
        assert_eq!((ended.progress_done, ended.progress_total), (ports, ports));

        let runs = state.storage.list_discovery_runs("a1").await.unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].id, job.id);
        assert_eq!(runs[0].results.len(), COMMON_TCP_PORTS.len());
    }

    #[tokio::test]
    async fn a_scan_that_returns_an_error_is_failed_with_its_reason_and_saves_nothing() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let state = app_state(&db).await;
        let (_, job, control) = begin(&state, &host_request("127.0.0.1")).await.unwrap();
        let id = job.id.clone();

        spawn_scan(
            &state,
            job,
            control,
            async { Err::<(Option<HostDiscoveryRun>, Finish), _>("target unreachable".to_owned()) },
            |_, _: HostDiscoveryRun| async { Ok(()) },
        );
        wait_until_over(&state, &id).await;

        let ended = the_job(&state, &id).await;
        assert_eq!(ended.status, JobStatus::Failed);
        assert_eq!(ended.reason.as_deref(), Some("target unreachable"));
        assert!(
            state
                .storage
                .list_discovery_runs("a1")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_scan_that_crashes_is_failed_and_frees_its_target() {
        let Some(db) = TestDb::create().await else {
            return;
        };
        let state = app_state(&db).await;
        let (_, job, control) = begin(&state, &host_request("127.0.0.1")).await.unwrap();
        let id = job.id.clone();

        spawn_scan(
            &state,
            job,
            control,
            async {
                if true {
                    panic!("simulated crash");
                }
                Ok::<(Option<HostDiscoveryRun>, Finish), String>((None, Finish::Completed))
            },
            |_, _: HostDiscoveryRun| async { Ok(()) },
        );
        wait_until_over(&state, &id).await;

        let ended = the_job(&state, &id).await;
        assert_eq!(ended.status, JobStatus::Failed);
        assert!(ended.reason.unwrap().contains("unexpectedly"));
        // The target can be scanned again; the crash did not leave it locked.
        begin(&state, &host_request("127.0.0.1")).await.unwrap();
    }
}
