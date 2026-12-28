//! Certificates of Let's Encrypt on a server. The operations go on when the window looks elsewhere.
use serversave_core::{
    certbot::{self, Action, Detail, Overview, Place, Plan, Work},
    engine::Engine,
    error::Result,
};
use std::sync::Arc;
use tauri::State;

type Eng<'a> = State<'a, Arc<Engine>>;

#[tauri::command]
pub async fn certbot_overview(engine: Eng<'_>, server_id: String) -> Result<Overview> {
    certbot::overview(&*engine.ssh(&server_id).await?, &Place::default()).await
}

#[tauri::command]
pub async fn certbot_plan(engine: Eng<'_>, server_id: String, domains: Vec<String>, redirect: bool) -> Result<Plan> {
    certbot::plan(&*engine.ssh(&server_id).await?, &Place::default(), &domains, redirect).await
}

#[tauri::command]
pub async fn certbot_detail(engine: Eng<'_>, server_id: String, name: String) -> Result<Detail> {
    certbot::detail(&*engine.ssh(&server_id).await?, &Place::default(), &name).await
}

#[tauri::command]
pub async fn certbot_start(engine: Eng<'_>, server_id: String, action: Action) -> Result<Work> {
    certbot::start(&engine, &server_id, &Place::default(), action)
}

#[tauri::command]
pub async fn certbot_work(engine: Eng<'_>, server_id: String) -> Result<Option<Work>> {
    certbot::work(&engine, &server_id)
}
