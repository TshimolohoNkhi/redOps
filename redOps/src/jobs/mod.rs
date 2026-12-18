//! Tracks every scan from start to finish, and lets the user pause, resume or stop it.
//!
//! A scan is a "job". While it runs, its live state (running, paused, how far along)
//! lives in memory here. When it ends, the final state is written to PostgreSQL.

use std::{
    collections::HashMap,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use crate::{core::EnvironmentKind, safety::ScanKind, storage::Storage};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JobStatus {
    Queued,
    Running,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl JobStatus {
    /// A scan in one of these states can still be paused, resumed or stopped.
    pub fn is_active(self) -> bool {
        matches!(self, Self::Queued | Self::Running | Self::Paused)
    }
}

/// Shown on a scan that was told to stop but has not finished saving yet.
pub const STOPPING: &str = "Stopping";

/// How one scan attempt is going, or how it ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanJob {
    pub id: String,
    pub assessment_id: String,
    pub kind: ScanKind,
    pub environment: EnvironmentKind,
    /// The target as the screen shows it.
    pub target: String,
    pub status: JobStatus,
    pub progress_done: u32,
    pub progress_total: u32,
    /// True when the scan stopped before making every planned check.
    pub partial: bool,
    /// Why the scan failed or was cancelled.
    pub reason: Option<String>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    /// The machine that started the scan. Only that machine can pause or stop it.
    #[serde(default)]
    pub machine_id: Option<String>,
    /// True when the scan is running on another machine sharing this database.
    /// Worked out when listing; never stored.
    #[serde(default)]
    pub remote: bool,
}

pub fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl ScanJob {
    pub fn new(
        assessment_id: &str,
        kind: ScanKind,
        environment: EnvironmentKind,
        target: String,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            assessment_id: assessment_id.to_owned(),
            kind,
            environment,
            target,
            status: JobStatus::Running,
            progress_done: 0,
            progress_total: 0,
            partial: false,
            reason: None,
            started_at: now_seconds(),
            ended_at: None,
            machine_id: None,
            remote: false,
        }
    }
}

/// This machine's permanent name, kept in a file in the app's data folder so it
/// survives restarts. Made once, the first time redOps runs here.
pub fn load_or_create_machine_id(folder: &std::path::Path) -> Result<String, String> {
    let file = folder.join("machine-id");
    if let Ok(existing) = std::fs::read_to_string(&file) {
        let existing = existing.trim();
        if Uuid::parse_str(existing).is_ok() {
            return Ok(existing.to_owned());
        }
    }
    std::fs::create_dir_all(folder)
        .map_err(|error| format!("Could not create {}: {error}", folder.display()))?;
    let created = Uuid::new_v4().to_string();
    std::fs::write(&file, &created)
        .map_err(|error| format!("Could not save this machine's id: {error}"))?;
    Ok(created)
}

/// Combines what the database remembers with what this machine is running right now.
/// A scan that is still active in the database but is not one of ours is running
/// elsewhere, so it is marked `remote` and this machine offers no controls for it.
pub fn merge_jobs(from_database: Vec<ScanJob>, live: &[ScanJob], my_machine: &str) -> Vec<ScanJob> {
    from_database
        .into_iter()
        .map(|mut job| {
            if let Some(current) = live.iter().find(|current| current.id == job.id) {
                return current.clone();
            }
            job.remote = job.status.is_active() && job.machine_id.as_deref() != Some(my_machine);
            job
        })
        .collect()
}

/// How a scan that returned normally came to an end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
    /// Every planned check was made.
    Completed,
    /// The user stopped it. Only the checks made before that exist.
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Run,
    Pause,
    Cancel,
}

/// Returned by a checkpoint when the scan was cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stopped;

/// The switches and counters shared between a running scan and the screen's buttons.
#[derive(Debug)]
pub struct ScanControl {
    signal: watch::Sender<Signal>,
    done: AtomicU32,
    total: AtomicU32,
}

impl Default for ScanControl {
    fn default() -> Self {
        Self {
            signal: watch::channel(Signal::Run).0,
            done: AtomicU32::new(0),
            total: AtomicU32::new(0),
        }
    }
}

impl ScanControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Pauses a running scan. Returns false if it was not running.
    pub fn pause(&self) -> bool {
        self.signal.send_if_modified(|signal| {
            let running = *signal == Signal::Run;
            if running {
                *signal = Signal::Pause;
            }
            running
        })
    }

    /// Resumes a paused scan. Returns false if it was not paused.
    pub fn resume(&self) -> bool {
        self.signal.send_if_modified(|signal| {
            let paused = *signal == Signal::Pause;
            if paused {
                *signal = Signal::Run;
            }
            paused
        })
    }

    /// Stops the scan for good, whether it is running or paused.
    /// Returns false if it was already stopped.
    pub fn cancel(&self) -> bool {
        self.signal.send_if_modified(|signal| {
            let live = *signal != Signal::Cancel;
            *signal = Signal::Cancel;
            live
        })
    }

    pub fn is_paused(&self) -> bool {
        *self.signal.borrow() == Signal::Pause
    }

    pub fn is_cancelled(&self) -> bool {
        *self.signal.borrow() == Signal::Cancel
    }

    pub fn set_total(&self, total: u32) {
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn add_done(&self, count: u32) {
        self.done.fetch_add(count, Ordering::Relaxed);
    }

    /// Checks made so far, and checks planned so far.
    pub fn progress(&self) -> (u32, u32) {
        (
            self.done.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
        )
    }

    /// A scan calls this before it starts each new batch of connections.
    /// It waits here while paused, and says `Stopped` once cancelled, so no new
    /// check can start after a cancel.
    pub async fn checkpoint(&self) -> Result<(), Stopped> {
        let mut receiver = self.signal.subscribe();
        loop {
            let signal = *receiver.borrow_and_update();
            match signal {
                Signal::Run => return Ok(()),
                Signal::Cancel => return Err(Stopped),
                Signal::Pause => {}
            }
            if receiver.changed().await.is_err() {
                return Err(Stopped);
            }
        }
    }

    /// Finishes when the scan is cancelled; used to drop connections already in flight.
    pub async fn cancelled(&self) {
        let mut receiver = self.signal.subscribe();
        loop {
            if *receiver.borrow_and_update() == Signal::Cancel {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }

    /// Finishes as soon as the scan is paused.
    pub async fn paused(&self) {
        let mut receiver = self.signal.subscribe();
        loop {
            if *receiver.borrow_and_update() == Signal::Pause {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }

    /// Finishes once the scan is no longer paused (resumed or cancelled).
    pub async fn not_paused(&self) {
        let mut receiver = self.signal.subscribe();
        loop {
            if *receiver.borrow_and_update() != Signal::Pause {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }
}

struct Active {
    job: ScanJob,
    target_index: usize,
    control: Arc<ScanControl>,
}

/// Every scan that is running or paused right now.
#[derive(Default)]
pub struct ActiveScans {
    scans: Mutex<HashMap<String, Active>>,
}

impl ActiveScans {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Active>> {
        // A panic while the list was locked cannot leave it half-edited, so carry on.
        self.scans.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Registers a scan, unless one is already active on the same target.
    pub fn try_start(
        &self,
        job: &ScanJob,
        target_index: usize,
        control: &Arc<ScanControl>,
    ) -> Result<(), String> {
        let mut scans = self.lock();
        let busy = scans.values().any(|other| {
            other.job.assessment_id == job.assessment_id
                && other.job.environment == job.environment
                && other.target_index == target_index
        });
        if busy {
            return Err(
                "A scan is already running on this target. Stop it or wait for it to finish"
                    .to_owned(),
            );
        }
        scans.insert(
            job.id.clone(),
            Active {
                job: job.clone(),
                target_index,
                control: control.clone(),
            },
        );
        Ok(())
    }

    pub fn control(&self, job_id: &str) -> Option<Arc<ScanControl>> {
        self.lock().get(job_id).map(|active| active.control.clone())
    }

    pub fn finish(&self, job_id: &str) {
        self.lock().remove(job_id);
    }

    /// The active scans of one assessment, with their live status and progress.
    pub fn snapshot(&self, assessment_id: &str) -> Vec<ScanJob> {
        self.lock()
            .values()
            .filter(|active| active.job.assessment_id == assessment_id)
            .map(|active| {
                let mut job = active.job.clone();
                let (done, total) = active.control.progress();
                job.progress_done = done;
                job.progress_total = total;
                job.status = if active.control.is_paused() {
                    JobStatus::Paused
                } else {
                    JobStatus::Running
                };
                if active.control.is_cancelled() {
                    // Winding down: the scan is not "cancelled" until its partial
                    // results are saved, so the screen is told it is still stopping.
                    job.reason = Some(STOPPING.to_owned());
                }
                job
            })
            .collect()
    }
}

/// Writes down how a scan ended, saves its results, and frees its target.
///
/// `outcome` is what the scan returned: `Ok` when it ended normally (finished or
/// stopped by the user), `Err` when it failed. `save` stores the results; a scan
/// stopped before it produced anything passes `None` and saves nothing.
pub async fn settle<R, S, F>(
    storage: &Storage,
    scans: &ActiveScans,
    mut job: ScanJob,
    control: &ScanControl,
    outcome: Result<(Option<R>, Finish), String>,
    save: S,
) -> ScanJob
where
    S: FnOnce(R) -> F,
    F: Future<Output = Result<(), String>>,
{
    let (done, total) = control.progress();
    job.progress_done = done;
    job.progress_total = total;
    job.ended_at = Some(now_seconds());

    let (status, partial, reason, results) = match outcome {
        Ok((results, Finish::Completed)) => (JobStatus::Completed, false, None, results),
        Ok((results, Finish::Cancelled)) => (
            JobStatus::Cancelled,
            true,
            Some("Stopped by the user before every check was made".to_owned()),
            results,
        ),
        Err(reason) => (JobStatus::Failed, false, Some(reason), None),
    };
    job.status = status;
    job.partial = partial;
    job.reason = reason;
    if status == JobStatus::Completed {
        // Completed means every planned check ran.
        job.progress_done = job.progress_total;
    }

    if let Some(results) = results
        && let Err(error) = save(results).await
    {
        // The results were lost, so this run must not read as a success.
        job.status = JobStatus::Failed;
        job.partial = false;
        job.reason = Some(format!(
            "The scan ran but its results could not be saved: {error}"
        ));
    }

    if let Err(error) = storage.save_scan_job(&job).await {
        job.status = JobStatus::Failed;
        job.reason = Some(format!("Could not record how the scan ended: {error}"));
    }
    scans.finish(&job.id);
    job
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    fn job(assessment: &str) -> ScanJob {
        ScanJob::new(
            assessment,
            ScanKind::HostPorts,
            EnvironmentKind::Development,
            "h".into(),
        )
    }

    #[tokio::test]
    async fn a_new_scan_runs_freely() {
        let control = ScanControl::new();
        assert!(control.checkpoint().await.is_ok());
        assert!(!control.is_paused() && !control.is_cancelled());
    }

    #[tokio::test]
    async fn a_paused_scan_waits_at_the_checkpoint_until_resumed() {
        let control = ScanControl::new();
        assert!(control.pause());
        assert!(!control.pause(), "pausing twice changes nothing");

        let waiting = control.clone();
        let task = tokio::spawn(async move { waiting.checkpoint().await });
        assert!(
            timeout(Duration::from_millis(100), async {
                tokio::time::sleep(Duration::from_millis(50)).await
            })
            .await
            .is_ok()
        );
        assert!(!task.is_finished(), "a paused scan must not move on");

        assert!(control.resume());
        assert_eq!(task.await.unwrap(), Ok(()));
        assert!(!control.resume(), "resuming a running scan changes nothing");
    }

    #[tokio::test]
    async fn cancelling_lets_nothing_new_start_even_from_a_pause() {
        let control = ScanControl::new();
        control.pause();
        let waiting = control.clone();
        let task = tokio::spawn(async move { waiting.checkpoint().await });
        tokio::time::sleep(Duration::from_millis(30)).await;

        assert!(control.cancel());
        assert_eq!(task.await.unwrap(), Err(Stopped));
        assert_eq!(control.checkpoint().await, Err(Stopped));
        assert!(!control.cancel(), "a stopped scan cannot be stopped again");
        assert!(!control.resume(), "a stopped scan cannot be resumed");
        assert!(!control.pause(), "a stopped scan cannot be paused");
    }

    #[tokio::test]
    async fn cancelled_wakes_up_whoever_is_waiting_for_it() {
        let control = ScanControl::new();
        let waiting = control.clone();
        let task = tokio::spawn(async move { waiting.cancelled().await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!task.is_finished());
        control.cancel();
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn progress_counts_up_and_can_be_replanned() {
        let control = ScanControl::new();
        control.set_total(10);
        control.add_done(3);
        control.add_done(2);
        assert_eq!(control.progress(), (5, 10));
        control.set_total(40);
        assert_eq!(control.progress(), (5, 40));
    }

    #[test]
    fn a_second_scan_on_the_same_target_is_refused_until_the_first_ends() {
        let scans = ActiveScans::default();
        let first = job("a1");
        scans.try_start(&first, 0, &ScanControl::new()).unwrap();

        let error = scans
            .try_start(&job("a1"), 0, &ScanControl::new())
            .unwrap_err();
        assert!(error.contains("already running"), "{error}");

        // A different target, environment or assessment is a different scan.
        scans.try_start(&job("a1"), 1, &ScanControl::new()).unwrap();
        scans.try_start(&job("a2"), 0, &ScanControl::new()).unwrap();
        let mut staging = job("a1");
        staging.environment = EnvironmentKind::Staging;
        scans.try_start(&staging, 0, &ScanControl::new()).unwrap();

        scans.finish(&first.id);
        scans.try_start(&job("a1"), 0, &ScanControl::new()).unwrap();
    }

    #[test]
    fn the_snapshot_shows_live_status_and_progress() {
        let scans = ActiveScans::default();
        let running = job("a1");
        let control = ScanControl::new();
        scans.try_start(&running, 0, &control).unwrap();
        control.set_total(13);
        control.add_done(4);

        let shown = scans.snapshot("a1");
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].status, JobStatus::Running);
        assert_eq!((shown[0].progress_done, shown[0].progress_total), (4, 13));

        control.pause();
        assert_eq!(scans.snapshot("a1")[0].status, JobStatus::Paused);
        control.cancel();
        // Not "cancelled" until the partial results are saved.
        let stopping = &scans.snapshot("a1")[0];
        assert!(stopping.status.is_active());
        assert_eq!(stopping.reason.as_deref(), Some(STOPPING));
        assert!(scans.snapshot("someone-else").is_empty());
    }

    #[test]
    fn only_unfinished_states_count_as_active() {
        assert!(JobStatus::Queued.is_active());
        assert!(JobStatus::Running.is_active());
        assert!(JobStatus::Paused.is_active());
        assert!(!JobStatus::Completed.is_active());
        assert!(!JobStatus::Failed.is_active());
        assert!(!JobStatus::Cancelled.is_active());
    }

    fn on_machine(mut job: ScanJob, machine: &str) -> ScanJob {
        job.machine_id = Some(machine.to_owned());
        job
    }

    #[test]
    fn a_scan_active_in_the_database_but_not_here_is_marked_as_running_elsewhere() {
        let mine = on_machine(job("a1"), "me");
        let theirs = on_machine(job("a1"), "them");
        let legacy = job("a1"); // recorded before machines were tracked
        let mut done_elsewhere = on_machine(job("a1"), "them");
        done_elsewhere.status = JobStatus::Completed;
        done_elsewhere.ended_at = Some(5);

        let live = vec![mine.clone()];
        let merged = merge_jobs(vec![mine, theirs, legacy, done_elsewhere], &live, "me");
        assert!(!merged[0].remote, "ours, and live here");
        assert!(merged[1].remote, "another machine's active scan");
        assert!(merged[2].remote, "an unknown owner is not ours to control");
        assert!(!merged[3].remote, "a finished scan is just history");
    }

    #[test]
    fn the_live_state_replaces_what_the_database_remembers_for_our_own_scans() {
        let stored = on_machine(job("a1"), "me");
        let mut live = stored.clone();
        live.status = JobStatus::Paused;
        live.progress_done = 7;
        let merged = merge_jobs(vec![stored], &[live], "me");
        assert_eq!(merged[0].status, JobStatus::Paused);
        assert_eq!(merged[0].progress_done, 7);
    }

    #[test]
    fn a_machine_keeps_the_same_id_between_runs_and_two_machines_differ() {
        let folder = std::env::temp_dir().join(format!("redops-id-{}", Uuid::new_v4()));
        let first = load_or_create_machine_id(&folder).unwrap();
        assert_eq!(load_or_create_machine_id(&folder).unwrap(), first);
        assert!(Uuid::parse_str(&first).is_ok());

        let other = std::env::temp_dir().join(format!("redops-id-{}", Uuid::new_v4()));
        assert_ne!(load_or_create_machine_id(&other).unwrap(), first);
        let _ = std::fs::remove_dir_all(folder);
        let _ = std::fs::remove_dir_all(other);
    }

    #[test]
    fn a_damaged_machine_id_file_is_replaced_not_trusted() {
        let folder = std::env::temp_dir().join(format!("redops-id-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("machine-id"), "not an id").unwrap();
        let id = load_or_create_machine_id(&folder).unwrap();
        assert!(Uuid::parse_str(&id).is_ok());
        assert_eq!(
            std::fs::read_to_string(folder.join("machine-id")).unwrap(),
            id
        );
        let _ = std::fs::remove_dir_all(folder);
    }
}
