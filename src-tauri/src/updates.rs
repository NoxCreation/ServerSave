//! Updates of the system and of the images of the containers. They run on the server by themselves.
use serversave_core::{
    engine::Engine,
    error::Result,
    updates::{self, Action, ImagePlan, Images, Overview, Place, Plan, Scope, Work},
};
use std::sync::Arc;
use tauri::State;

type Eng<'a> = State<'a, Arc<Engine>>;

#[tauri::command]
pub async fn updates_overview(engine: Eng<'_>, server_id: String, fresh: bool) -> Result<Overview> {
    updates::overview(&engine, &server_id, &Place::default(), fresh).await
}

#[tauri::command]
pub async fn updates_plan(engine: Eng<'_>, server_id: String, scope: Scope) -> Result<Plan> {
    updates::plan(&*engine.ssh(&server_id).await?, &Place::default(), &scope).await
}

#[tauri::command]
pub async fn updates_images(engine: Eng<'_>, server_id: String, fresh: bool) -> Result<Images> {
    updates::images(&*engine.ssh(&server_id).await?, &Place::default(), fresh).await
}

#[tauri::command]
pub async fn updates_image_plan(engine: Eng<'_>, server_id: String, name: String) -> Result<ImagePlan> {
    updates::image_plan(&*engine.ssh(&server_id).await?, &Place::default(), &name).await
}

#[tauri::command]
pub async fn updates_start(engine: Eng<'_>, server_id: String, action: Action) -> Result<Work> {
    updates::start(&engine, &server_id, &Place::default(), action)
}

#[tauri::command]
pub async fn updates_work(engine: Eng<'_>, server_id: String) -> Result<Option<Work>> {
    updates::work(&engine, &server_id)
}
