//! Who can enter a server over SSH. What the server undoes by itself goes on when the window looks elsewhere.
use serversave_core::{
    access::{self, Action, Bans, Keys, Overview, Place, Visits, Work},
    engine::Engine,
    error::Result,
};
use std::sync::Arc;
use tauri::State;

type Eng<'a> = State<'a, Arc<Engine>>;

#[tauri::command]
pub async fn access_overview(engine: Eng<'_>, server_id: String) -> Result<Overview> {
    access::overview(&engine, &server_id, &Place::default()).await
}

#[tauri::command]
pub async fn access_keys(engine: Eng<'_>, server_id: String) -> Result<Keys> {
    access::keys(&engine, &server_id, &Place::default()).await
}

#[tauri::command]
pub async fn access_key_add(engine: Eng<'_>, server_id: String, user: String, text: String) -> Result<String> {
    access::add_key(&engine, &server_id, &Place::default(), &user, &text).await
}

#[tauri::command]
pub async fn access_key_revoke(
    engine: Eng<'_>,
    server_id: String,
    user: String,
    path: String,
    print: String,
) -> Result<String> {
    access::revoke_key(&engine, &server_id, &Place::default(), &user, &path, &print).await
}

#[tauri::command]
pub async fn access_visits(engine: Eng<'_>, server_id: String) -> Result<Visits> {
    access::visits(&*engine.ssh(&server_id).await?, &Place::default()).await
}

#[tauri::command]
pub async fn access_bans(engine: Eng<'_>, server_id: String) -> Result<Bans> {
    access::bans(&*engine.ssh(&server_id).await?, &Place::default()).await
}

#[tauri::command]
pub async fn access_ban(engine: Eng<'_>, server_id: String, jail: String, address: String, on: bool) -> Result<()> {
    access::ban(&*engine.ssh(&server_id).await?, &Place::default(), &jail, &address, on).await
}

#[tauri::command]
pub async fn access_start(engine: Eng<'_>, server_id: String, action: Action) -> Result<Work> {
    access::start(&engine, &server_id, &Place::default(), action)
}

#[tauri::command]
pub async fn access_work(engine: Eng<'_>, server_id: String) -> Result<Option<Work>> {
    access::work(&engine, &server_id)
}

#[tauri::command]
pub async fn access_seen(engine: Eng<'_>, server_id: String, token: String) -> Result<()> {
    access::seen(&*engine.ssh(&server_id).await?, &Place::default(), &token).await
}
