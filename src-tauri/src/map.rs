//! What a server runs and how it is joined. It only reads.
use serversave_core::{
    engine::Engine,
    error::Result,
    map::{self, Ask, Checked, Map, Place},
};
use std::sync::Arc;
use tauri::State;

type Eng<'a> = State<'a, Arc<Engine>>;

#[tauri::command]
pub async fn map_overview(engine: Eng<'_>, server_id: String) -> Result<Map> {
    let port = engine.config().server(&server_id)?.port;
    map::overview(&*engine.ssh(&server_id).await?, port, &Place::default()).await
}

/// Opens the sites and looks for their domains, which takes longer than the map.
#[tauri::command]
pub async fn map_check(engine: Eng<'_>, server_id: String, asks: Vec<Ask>) -> Result<Checked> {
    let host = engine.config().server(&server_id)?.host.clone();
    map::check(&*engine.ssh(&server_id).await?, &host, &asks).await
}
