//! Vulnerabilities, bad configuration and secrets on a server, looked for with Trivy.
use serversave_core::{
    engine::Engine,
    error::Result,
    trivy::{self, Action, Ignored, Overview, Place, Report, Work},
};
use std::sync::Arc;
use tauri::State;

type Eng<'a> = State<'a, Arc<Engine>>;

#[tauri::command]
pub async fn trivy_overview(engine: Eng<'_>, server_id: String) -> Result<Overview> {
    trivy::overview(&engine, &server_id, &Place::default()).await
}

#[tauri::command]
pub async fn trivy_report(engine: Eng<'_>, server_id: String, key: String) -> Result<Report> {
    trivy::report(&*engine.ssh(&server_id).await?, &Place::default(), &key).await
}

#[tauri::command]
pub async fn trivy_forget(engine: Eng<'_>, server_id: String, key: String) -> Result<()> {
    trivy::forget(&*engine.ssh(&server_id).await?, &Place::default(), &key).await
}

/// Without a reason it is looked at again.
#[tauri::command]
pub async fn trivy_ignore(
    engine: Eng<'_>,
    server_id: String,
    what: String,
    about: String,
    reason: Option<String>,
) -> Result<Vec<Ignored>> {
    let ssh = engine.ssh(&server_id).await?;
    trivy::ignore(&ssh, &Place::default(), &what, &about, reason.as_deref()).await
}

#[tauri::command]
pub async fn trivy_start(engine: Eng<'_>, server_id: String, action: Action) -> Result<Work> {
    trivy::start(&engine, &server_id, &Place::default(), action)
}

#[tauri::command]
pub async fn trivy_stop(engine: Eng<'_>, server_id: String) -> Result<()> {
    trivy::stop(&*engine.ssh(&server_id).await?, &Place::default()).await
}

#[tauri::command]
pub async fn trivy_work(engine: Eng<'_>, server_id: String) -> Result<Option<Work>> {
    trivy::work(&engine, &server_id)
}
