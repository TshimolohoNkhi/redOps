pub mod analysis;
pub mod app;
pub mod core;
pub mod defense;
pub mod discovery;
pub mod engines;
pub mod evidence;
pub mod execution;
pub mod jobs;
pub mod reporting;
pub mod safety;
pub mod storage;

pub fn run() {
    // Load a local .env file when one exists; the connection string is never stored in source code.
    let _ = dotenvy::dotenv();

    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            app::commands::list_assessments,
            app::commands::create_assessment,
            app::commands::list_scan_runs,
            app::commands::run_target_check,
            app::commands::list_discovery_runs,
            app::commands::discover_host_ports,
            app::commands::list_network_discovery_runs,
            app::commands::discover_network_range,
            app::commands::list_scan_jobs,
            app::commands::pause_scan,
            app::commands::resume_scan,
            app::commands::cancel_scan,
        ])
        .setup(|app| {
            use tauri::Manager;

            // DATABASE_URL tells redOps which PostgreSQL server and database to use.
            let database_url = std::env::var("DATABASE_URL").map_err(|_| {
                std::io::Error::other("Set DATABASE_URL to your PostgreSQL connection string")
            })?;
            let storage = tauri::async_runtime::block_on(storage::Storage::connect(&database_url))
                .map_err(std::io::Error::other)?;
            // This machine's permanent id, so a shared database can tell whose scan is whose.
            let data_folder = app.path().app_data_dir().map_err(std::io::Error::other)?;
            let machine_id =
                jobs::load_or_create_machine_id(&data_folder).map_err(std::io::Error::other)?;
            // No scan of ours survives a restart, so any of ours still marked active was cut
            // off. Scans of other machines sharing this database are left alone.
            tauri::async_runtime::block_on(storage.mark_interrupted_jobs(&machine_id))
                .map_err(std::io::Error::other)?;
            app.manage(app::AppState::new(storage, machine_id));
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running redOps");
}
