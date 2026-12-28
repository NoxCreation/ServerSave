//! nginx of a server. `at` is the container where it runs, or nothing when it is on the server itself.
use serversave_core::{
    engine::Engine,
    error::Result,
    nginx::{self, Answer, Change, Changed, Control, Overview, Probe},
};
use std::sync::Arc;
use tauri::State;

type Eng<'a> = State<'a, Arc<Engine>>;

#[tauri::command]
pub async fn nginx_containers(engine: Eng<'_>, server_id: String) -> Result<Vec<String>> {
    nginx::containers(&*engine.ssh(&server_id).await?).await
}

#[tauri::command]
pub async fn nginx_overview(engine: Eng<'_>, server_id: String, at: Option<String>) -> Result<Overview> {
    nginx::overview(&*engine.ssh(&server_id).await?, at.as_deref()).await
}

#[tauri::command]
pub async fn nginx_change(engine: Eng<'_>, server_id: String, at: Option<String>, change: Change) -> Result<Changed> {
    nginx::change(&*engine.ssh(&server_id).await?, at.as_deref(), &change).await
}

#[tauri::command]
pub async fn nginx_control(engine: Eng<'_>, server_id: String, at: Option<String>, what: Control) -> Result<()> {
    nginx::control(&*engine.ssh(&server_id).await?, at.as_deref(), what).await
}

#[tauri::command]
pub async fn nginx_probe(
    engine: Eng<'_>,
    server_id: String,
    at: Option<String>,
    sites: Vec<Probe>,
) -> Result<Vec<Answer>> {
    nginx::probe(&*engine.ssh(&server_id).await?, at.as_deref(), &sites).await
}
