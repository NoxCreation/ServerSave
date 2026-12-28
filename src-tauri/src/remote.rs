//! Files of a server, for the explorer.
use serversave_core::{
    engine::Engine,
    error::Result,
    remote::{Entry, Moved, Remote, Text, Watch},
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tauri::{ipc::Channel, State};
use tokio_util::sync::CancellationToken;

type Eng<'a> = State<'a, Arc<Engine>>;

/// Transfers in progress, by the identifier that the window gave them.
#[derive(Default)]
pub struct Transfers(Mutex<HashMap<String, CancellationToken>>);

async fn open(engine: &Engine, server: &str) -> Result<Remote> {
    Remote::open(engine.ssh(server).await?).await
}

#[tauri::command]
pub async fn remote_list(engine: Eng<'_>, server_id: String, path: String) -> Result<Vec<Entry>> {
    open(&engine, &server_id).await?.list(&path).await
}

#[tauri::command]
pub async fn remote_read(engine: Eng<'_>, server_id: String, path: String) -> Result<Text> {
    open(&engine, &server_id).await?.read(&path).await
}

#[tauri::command]
pub async fn remote_save(
    engine: Eng<'_>,
    server_id: String,
    path: String,
    text: String,
    seen: Option<String>,
) -> Result<Text> {
    open(&engine, &server_id).await?.save(&path, &text, seen.as_deref()).await
}

#[tauri::command]
pub async fn remote_create_folder(engine: Eng<'_>, server_id: String, path: String) -> Result<()> {
    open(&engine, &server_id).await?.create_folder(&path).await
}

#[tauri::command]
pub async fn remote_rename(engine: Eng<'_>, server_id: String, from: String, to: String) -> Result<()> {
    open(&engine, &server_id).await?.rename(&from, &to).await
}

#[tauri::command]
pub async fn remote_permissions(engine: Eng<'_>, server_id: String, path: String, mode: u32) -> Result<()> {
    open(&engine, &server_id).await?.permissions(&path, mode).await
}

#[tauri::command]
pub async fn remote_delete(engine: Eng<'_>, server_id: String, path: String) -> Result<()> {
    open(&engine, &server_id).await?.delete(&path).await
}

#[tauri::command]
pub async fn remote_download(
    engine: Eng<'_>,
    transfers: State<'_, Transfers>,
    server_id: String,
    id: String,
    path: String,
    into: PathBuf,
    progress: Channel<Moved>,
) -> Result<PathBuf> {
    let stop = CancellationToken::new();
    transfers.0.lock().unwrap().insert(id.clone(), stop.clone());
    let note = move |m: Moved| drop(progress.send(m));
    let r = async { open(&engine, &server_id).await?.download(&[path], &into, &Watch { progress: &note, stop }).await }
        .await;
    transfers.0.lock().unwrap().remove(&id);
    Ok(r?.remove(0))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn remote_upload(
    engine: Eng<'_>,
    transfers: State<'_, Transfers>,
    server_id: String,
    id: String,
    paths: Vec<PathBuf>,
    into: String,
    replace: bool,
    progress: Channel<Moved>,
) -> Result<usize> {
    let stop = CancellationToken::new();
    transfers.0.lock().unwrap().insert(id.clone(), stop.clone());
    let note = move |m: Moved| drop(progress.send(m));
    let r = async {
        open(&engine, &server_id).await?.upload(&paths, &into, replace, &Watch { progress: &note, stop }).await
    }
    .await;
    transfers.0.lock().unwrap().remove(&id);
    r
}

#[tauri::command]
pub fn remote_cancel(transfers: State<'_, Transfers>, id: String) {
    if let Some(t) = transfers.0.lock().unwrap().get(&id) {
        t.cancel();
    }
}
