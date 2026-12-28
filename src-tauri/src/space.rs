//! What fills the disks of a server, and its cleaning, which goes on when the window looks elsewhere.
use serversave_core::{
    engine::Engine,
    error::Result,
    space::{self, Action, Biggest, Folder, Overview, Place, Scan, Work},
};
use std::sync::Arc;
use tauri::State;

type Eng<'a> = State<'a, Arc<Engine>>;

#[tauri::command]
pub async fn space_overview(engine: Eng<'_>, server_id: String) -> Result<Overview> {
    space::overview(&*engine.ssh(&server_id).await?, &Place::default()).await
}

#[tauri::command]
pub async fn space_folder(engine: Eng<'_>, server_id: String, path: String, token: String) -> Result<Folder> {
    space::folder(&*engine.ssh(&server_id).await?, &path, &token).await
}

#[tauri::command]
pub async fn space_biggest(engine: Eng<'_>, server_id: String, path: String, token: String) -> Result<Biggest> {
    space::biggest(&*engine.ssh(&server_id).await?, &path, &token).await
}

#[tauri::command]
pub fn space_cancel(token: String) {
    space::cancel(&token);
}

#[tauri::command]
pub async fn space_scan(engine: Eng<'_>, server_id: String) -> Result<Scan> {
    space::scan(&engine, &server_id, &Place::default()).await
}

/// Takes the kinds that the user chose from the last list. No path arrives here.
#[tauri::command]
pub async fn space_start(engine: Eng<'_>, server_id: String, action: Action) -> Result<Work> {
    space::start(&engine, &server_id, &Place::default(), action)
}

#[tauri::command]
pub async fn space_work(engine: Eng<'_>, server_id: String) -> Result<Option<Work>> {
    space::work(&engine, &server_id)
}
