use std::sync::Arc;

use crate::{jobs::ActiveScans, storage::Storage};

/// Shared app state gives each command access to the local database,
/// and to the scans that are running right now.
pub struct AppState {
    pub(crate) storage: Storage,
    pub(crate) scans: Arc<ActiveScans>,
    /// This machine's permanent id. Machines sharing a database tell their scans apart by it.
    pub(crate) machine_id: String,
}

impl AppState {
    pub fn new(storage: Storage, machine_id: String) -> Self {
        Self {
            storage,
            scans: Arc::new(ActiveScans::default()),
            machine_id,
        }
    }
}
