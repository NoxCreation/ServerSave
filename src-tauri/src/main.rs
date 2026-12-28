#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod access;
mod certbot;
mod commands;
mod data;
mod disk;
mod explorer;
mod firewall;
mod mail;
mod map;
mod monitor;
mod nginx;
mod remote;
mod services;
mod space;
mod terminal;
mod trivy;
mod updates;

use serversave_core::{
    agent::Agent,
    cloud::Cloud,
    engine::{Engine, Event, Phase},
    github::GitHub,
    mail::Mail,
    secrets::{MemorySecrets, SecretStore, SystemSecrets},
    ssh,
};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, WindowEvent,
};
use tauri_plugin_notification::NotificationExt;

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn spanish(app: &AppHandle) -> bool {
    let engine = app.state::<Arc<Engine>>();
    commands::is_spanish(&engine.config().settings.language)
}

/// Windows usually hides new icons behind an arrow, so the first time it says where the window went.
fn explain_tray(app: &AppHandle) {
    static SAID: AtomicBool = AtomicBool::new(false);
    if SAID.swap(true, Ordering::Relaxed) {
        return;
    }
    let (title, body) = if spanish(app) {
        (
            "ServerSave sigue copiando",
            "Está junto al reloj. Para cerrarlo del todo, haga clic derecho en su icono y elija Cerrar ServerSave.",
        )
    } else {
        (
            "ServerSave keeps backing up",
            "It is next to the clock. To close it, right-click its icon and choose Quit ServerSave.",
        )
    };
    let _ = app.notification().builder().title(title).body(body).show();
}

fn on_event(app: &AppHandle, event: Event) {
    if let Event::Log(line) = &event {
        let engine = app.state::<Arc<Engine>>();
        if line.outcome == "failed" && engine.config().settings.notify_failures {
            let title = if spanish(app) { "Falló la copia de" } else { "Backup failed:" };
            let _ = app.notification().builder().title(format!("{title} {}", line.name)).body(&line.detail).show();
        }
    }
    if let Event::Status { status, .. } = &event {
        if matches!(status.phase, Phase::Running | Phase::Ok | Phase::Failed) {
            refresh_tray(app);
        }
    }
    let _ = app.emit("engine", event);
}

fn refresh_tray(app: &AppHandle) {
    let statuses = app.state::<Arc<Engine>>().statuses();
    let count = |p: Phase| statuses.values().filter(|s| s.phase == p).count();
    let (running, failed, es) = (count(Phase::Running), count(Phase::Failed), spanish(app));
    let text = match (running, failed) {
        (0, 0) => (if es { "Todo al día" } else { "Up to date" }).to_string(),
        (0, n) => format!("{n} {}", if es { "copias con error" } else { "backups failing" }),
        (n, _) => format!("{} {n}", if es { "Copiando:" } else { "Backing up:" }),
    };
    if let Some(tray) = app.tray_by_id("main") {
        let _ = tray.set_tooltip(Some(format!("ServerSave. {text}")));
    }
}

fn setup(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    // The override keeps test runs away from the real configuration.
    let dir = match std::env::var_os("SERVERSAVE_DATA_DIR") {
        Some(d) => PathBuf::from(d),
        None => app.path().app_config_dir()?,
    };
    let data = dir.clone();
    let documents = app.path().document_dir().unwrap_or_else(|_| dir.clone());
    let handle = app.handle().clone();
    let sink = Arc::new(move |e| on_event(&handle, e));
    // A test run keeps its credentials in memory, so it can never replace the real ones.
    let secrets: Arc<dyn SecretStore> = match test_service() {
        Some(_) => Arc::new(MemorySecrets::default()),
        None => Arc::new(SystemSecrets),
    };
    let engine = Engine::open(dir, disk::default_backup_dir(&documents), secrets.clone(), sink)?;
    app.manage(engine.clone());
    let terminals = terminal::Terminals::default();
    let screens = terminals.screens.clone();
    app.manage(terminals);
    app.manage(remote::Transfers::default());
    let cloud = Arc::new(Cloud::new(secrets.clone(), test_service())?);
    let github = Arc::new(GitHub::new(secrets, test_service())?);
    app.manage(Mail::new(engine.clone()));
    app.manage(Arc::new(serversave_core::data::Data::new(engine.clone())));
    app.manage(monitor::Monitors::default());
    let handle = app.handle().clone();
    app.manage(Agent::new(
        engine.clone(),
        cloud.clone(),
        github.clone(),
        data.join("agent"),
        Arc::new(move |server| screens.lock().unwrap().get(server).map(|s| ssh::plain(s))),
        Arc::new(move |e| drop(handle.emit("agent", e))),
    ));
    app.manage(cloud);
    app.manage(github);

    let es = spanish(app.handle());
    let open =
        MenuItem::with_id(app, "open", if es { "Abrir ServerSave" } else { "Open ServerSave" }, true, None::<&str>)?;
    let sync = MenuItem::with_id(
        app,
        "sync",
        if es { "Copiar todo ahora" } else { "Back up everything now" },
        true,
        None::<&str>,
    )?;
    let quit =
        MenuItem::with_id(app, "quit", if es { "Cerrar ServerSave" } else { "Quit ServerSave" }, true, None::<&str>)?;
    TrayIconBuilder::with_id("main")
        .icon(app.default_window_icon().cloned().ok_or("missing icon")?)
        .tooltip("ServerSave")
        .menu(&Menu::with_items(app, &[&open, &sync, &quit])?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, e| match e.id.as_ref() {
            "open" => show(app),
            "sync" => commands::start_all(&app.state::<Arc<Engine>>()),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                show(tray.app_handle());
            }
        })
        .build(app)?;

    tauri::async_runtime::spawn(engine.run_scheduler());
    if !std::env::args().any(|a| a == "--hidden") {
        show(app.handle());
    }
    Ok(())
}

/// Development builds can use a local imitation of the accounts. A released one never can.
fn test_service() -> Option<String> {
    if cfg!(debug_assertions) {
        std::env::var("SERVERSAVE_CLOUD_URL").ok()
    } else {
        None
    }
}

fn main() {
    let mut builder = tauri::Builder::default();
    // A test run works next to the installed application.
    if test_service().is_none() {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| show(app)));
    }
    let result = builder
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--hidden"]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .setup(setup)
        .on_window_event(|w, e| {
            if w.label() != "main" {
                return;
            }
            match e {
                WindowEvent::CloseRequested { api, .. } => {
                    if w.state::<Arc<Engine>>().config().settings.close_to_tray {
                        api.prevent_close();
                        let _ = w.hide();
                        explain_tray(w.app_handle());
                    }
                }
                // An explorer in its own window does not keep ServerSave open.
                WindowEvent::Destroyed => w.app_handle().exit(0),
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_state,
            commands::save_settings,
            commands::set_autostart,
            commands::probe_host,
            commands::test_server,
            commands::save_server,
            commands::remove_server,
            commands::test_database,
            commands::save_databases,
            commands::remove_database,
            commands::find_postgres,
            commands::run_job,
            commands::run_all,
            commands::cancel_job,
            commands::snapshots,
            commands::files_in,
            commands::tables_in,
            commands::read_file,
            commands::verify,
            commands::export,
            commands::restore,
            commands::open_folder,
            commands::host_info,
            commands::docker_list,
            commands::docker_act,
            commands::docker_stack,
            commands::docker_inspect,
            commands::docker_logs,
            firewall::firewall_overview,
            firewall::firewall_change,
            firewall::firewall_persist,
            mail::mail_save,
            mail::mail_remove,
            mail::mail_folders,
            mail::mail_messages,
            mail::mail_message,
            mail::mail_attachment,
            mail::mail_mark,
            mail::mail_move,
            mail::mail_delete,
            mail::mail_send,
            data::data_objects,
            data::data_describe,
            data::data_rows,
            data::data_count,
            data::data_cell,
            data::data_change,
            data::data_query,
            data::data_cancel,
            data::data_saved,
            mail::billionmail_find,
            mail::open_link,
            monitor::monitor_start,
            monitor::monitor_stop,
            nginx::nginx_containers,
            nginx::nginx_overview,
            nginx::nginx_change,
            nginx::nginx_control,
            nginx::nginx_probe,
            certbot::certbot_overview,
            certbot::certbot_plan,
            certbot::certbot_detail,
            certbot::certbot_start,
            certbot::certbot_work,
            access::access_overview,
            access::access_keys,
            access::access_key_add,
            access::access_key_revoke,
            access::access_visits,
            access::access_bans,
            access::access_ban,
            access::access_start,
            access::access_work,
            access::access_seen,
            map::map_overview,
            map::map_check,
            space::space_overview,
            space::space_folder,
            space::space_biggest,
            space::space_cancel,
            space::space_scan,
            space::space_start,
            space::space_work,
            trivy::trivy_overview,
            trivy::trivy_report,
            trivy::trivy_forget,
            trivy::trivy_ignore,
            trivy::trivy_start,
            trivy::trivy_stop,
            trivy::trivy_work,
            updates::updates_overview,
            updates::updates_plan,
            updates::updates_images,
            updates::updates_image_plan,
            updates::updates_start,
            updates::updates_work,
            explorer::explorer_window,
            explorer::explorer_console,
            remote::remote_list,
            remote::remote_read,
            remote::remote_save,
            remote::remote_create_folder,
            remote::remote_rename,
            remote::remote_permissions,
            remote::remote_delete,
            remote::remote_download,
            remote::remote_upload,
            remote::remote_cancel,
            services::save_ai,
            services::ai_models,
            services::ai_balance,
            services::agent_chat,
            services::agent_send,
            services::agent_decide,
            services::agent_stop,
            services::agent_clear,
            services::agent_remember,
            services::cloud_connect,
            services::open_account,
            services::github_connect,
            services::github_overview,
            services::github_abilities,
            services::github_projects,
            services::github_update,
            services::github_deploys,
            services::github_deploy,
            services::github_deploy_test,
            services::github_deploy_remove,
            services::github_deploy_forget,
            services::save_text,
            services::cloud_operations,
            services::cloud_call,
            terminal::term_open,
            terminal::term_write,
            terminal::term_resize,
            terminal::term_close,
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        disk::fatal(&format!("ServerSave could not start.\n\n{e}"));
    }
}
