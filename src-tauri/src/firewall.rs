//! Firewall of a server. The assistant has no access to these commands.
use serversave_core::{
    engine::Engine,
    error::Result,
    firewall::{self, Change, Kind, Overview, Place},
};
use std::sync::Arc;
use tauri::State;

type Eng<'a> = State<'a, Arc<Engine>>;

#[tauri::command]
pub async fn firewall_overview(engine: Eng<'_>, server_id: String) -> Result<Overview> {
    let port = engine.config().server(&server_id)?.port;
    firewall::overview(&*engine.ssh(&server_id).await?, port, &Place::default()).await
}

/// Answers after a new connection proved that the server can still be reached.
#[tauri::command]
pub async fn firewall_change(engine: Eng<'_>, server_id: String, tool: Kind, change: Change) -> Result<String> {
    let port = engine.config().server(&server_id)?.port;
    let ssh = engine.ssh(&server_id).await?;
    firewall::change(&ssh, || engine.dedicated_ssh(&server_id), port, tool, &change, &Place::default()).await
}

#[tauri::command]
pub async fn firewall_persist(engine: Eng<'_>, server_id: String, tool: Kind) -> Result<String> {
    let port = engine.config().server(&server_id)?.port;
    firewall::persist(&*engine.ssh(&server_id).await?, port, tool, &Place::default()).await
}
