//! The explorer in a window of its own, next to the main one.
use crate::show;
use serde_json::json;
use serversave_core::{
    engine::Engine,
    error::{AppError, Code, Result},
};
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};
use tauri::{window::Color, AppHandle, Emitter, State, Theme, WebviewUrl, WebviewWindowBuilder};

fn failed(e: tauri::Error) -> AppError {
    AppError::new(Code::Storage, e.to_string())
}

/// Several can be open at once. It is async because Windows blocks when a window is created from its own thread.
#[tauri::command]
pub async fn explorer_window(
    app: AppHandle,
    engine: State<'_, Arc<Engine>>,
    server_id: String,
    path: String,
) -> Result<()> {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let name = engine.config().server(&server_id)?.name.clone();
    let label = format!("explorer-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let start = format!("window.__EXPLORER__ = {};", json!({ "id": server_id, "path": path }));
    WebviewWindowBuilder::new(&app, label, WebviewUrl::default())
        .title(format!("{name} - ServerSave"))
        .inner_size(900.0, 680.0)
        .min_inner_size(560.0, 420.0)
        .decorations(false)
        .theme(Some(Theme::Dark))
        .background_color(Color(0x12, 0x1b, 0x27, 0xff))
        .initialization_script(start)
        .build()
        .map_err(failed)?;
    Ok(())
}

/// The consoles live in the main window, so one asked from another window opens there.
#[tauri::command]
pub fn explorer_console(app: AppHandle, server_id: String, path: String) -> Result<()> {
    show(&app);
    app.emit_to("main", "console", json!({ "id": server_id, "path": path })).map_err(failed)
}
