//! Commands for the assistant and the Hostinger, Cloudflare and GitHub accounts. Keys and tokens only come in.
use serde_json::{Map, Value};
use serversave_core::{
    agent::{Agent, Balance, Chat, Decision, Provider, KEY},
    cloud::{Cloud, Operation, Service},
    config::Ask,
    engine::Engine,
    error::{AppError, Code, Result},
    github::{Ability, Deploy, GitHub, Overview, Plan, Project},
};
use std::sync::Arc;
use tauri::{AppHandle, State};
use tauri_plugin_opener::OpenerExt;

type Ai<'a> = State<'a, Arc<Agent>>;
type Eng<'a> = State<'a, Arc<Engine>>;
type Hub<'a> = State<'a, Arc<GitHub>>;

#[tauri::command]
pub fn save_ai(engine: Eng, url: String, model: String, ask: Ask, key: Option<String>) -> Result<()> {
    engine.save_ai(&url, &model, ask, key)
}

/// Models offered with settings that may not be saved yet. The stored key is only used with its own service.
#[tauri::command]
pub async fn ai_models(engine: Eng<'_>, url: String, key: Option<String>) -> Result<Vec<String>> {
    let key = match key {
        Some(k) => Some(k),
        None if engine.same_ai_service(&url) => engine.secrets.get(KEY)?,
        None => None,
    };
    Provider::new(&url, key)?.models().await
}

/// What is left in the account of the saved service, when it is DeepSeek.
#[tauri::command]
pub async fn ai_balance(engine: Eng<'_>) -> Result<Option<Balance>> {
    let url = engine.config().settings.ai_url;
    if url.is_empty() {
        return Ok(None);
    }
    Provider::new(&url, engine.secrets.get(KEY)?)?.balance().await
}

#[tauri::command]
pub fn agent_chat(agent: Ai, server_id: String) -> Result<Chat> {
    agent.chat(&server_id)
}

#[tauri::command]
pub async fn agent_send(agent: Ai<'_>, server_id: String, text: Option<String>) -> Result<()> {
    agent.send(&server_id, text)
}

#[tauri::command]
pub fn agent_decide(agent: Ai, server_id: String, call: String, decision: Decision) -> Result<()> {
    agent.decide(&server_id, &call, decision)
}

#[tauri::command]
pub fn agent_stop(agent: Ai, server_id: String) -> Result<()> {
    agent.stop(&server_id)
}

#[tauri::command]
pub fn agent_clear(agent: Ai, server_id: String) -> Result<()> {
    agent.clear(&server_id)
}

#[tauri::command]
pub fn agent_remember(agent: Ai, server_id: String, topic: String, content: String) -> Result<()> {
    agent.remember(&server_id, &topic, &content)
}

#[tauri::command]
pub async fn cloud_connect(cloud: State<'_, Arc<Cloud>>, service: Service, token: String) -> Result<()> {
    cloud.connect(service, &token).await
}

/// An empty token disconnects the account.
#[tauri::command]
pub async fn github_connect(github: State<'_, Arc<GitHub>>, token: String) -> Result<()> {
    github.connect(&token).await
}

#[tauri::command]
pub async fn github_overview(github: State<'_, Arc<GitHub>>) -> Result<Overview> {
    github.overview().await
}

/// What the token can read of a repository, from real answers.
#[tauri::command]
pub async fn github_abilities(github: Hub<'_>, repository: String) -> Result<Vec<Ability>> {
    github.abilities(&repository).await
}

#[tauri::command]
pub async fn github_projects(github: Hub<'_>, engine: Eng<'_>, server_id: String) -> Result<Vec<Project>> {
    let config = engine.config();
    github.projects(&*engine.ssh(&server_id).await?, config.server(&server_id)?).await
}

#[tauri::command]
pub async fn github_update(github: Hub<'_>, engine: Eng<'_>, server_id: String, folder: String) -> Result<String> {
    github.update(&*engine.ssh(&server_id).await?, &folder).await
}

#[tauri::command]
pub fn github_deploys(github: Hub, engine: Eng) -> Result<Vec<Deploy>> {
    github.deploys(&engine)
}

#[tauri::command]
pub async fn github_deploy(github: Hub<'_>, engine: Eng<'_>, plan: Plan) -> Result<Deploy> {
    github.deploy(&engine, plan).await
}

#[tauri::command]
pub async fn github_deploy_test(github: Hub<'_>, engine: Eng<'_>, id: String) -> Result<()> {
    github.deploy_test(&engine, &id).await
}

/// The answer is what could not be removed.
#[tauri::command]
pub async fn github_deploy_remove(github: Hub<'_>, engine: Eng<'_>, id: String) -> Result<Vec<String>> {
    github.deploy_remove(&engine, &id).await
}

#[tauri::command]
pub async fn github_deploy_forget(github: Hub<'_>, engine: Eng<'_>, id: String) -> Result<()> {
    github.deploy_forget(&engine, &id).await
}

/// Opens the page where the token is created. Without a service, the one of GitHub.
#[tauri::command]
pub fn open_account(app: AppHandle, service: Option<Service>) -> Result<()> {
    let page = match service {
        None | Some(Service::Github) => "https://github.com/settings/personal-access-tokens/new",
        Some(Service::Hostinger) => "https://hpanel.hostinger.com/profile/api",
        Some(Service::Cloudflare) => "https://dash.cloudflare.com/profile/api-tokens",
    };
    app.opener().open_url(page, None::<&str>).map_err(|e| AppError::new(Code::Invalid, e.to_string()))
}

/// Writes a DNS export where the user chose in the save window.
#[tauri::command]
pub fn save_text(path: String, text: String) -> Result<()> {
    Ok(std::fs::write(path, text)?)
}

#[tauri::command]
pub fn cloud_operations(service: Service) -> &'static [Operation] {
    service.operations()
}

#[tauri::command]
pub async fn cloud_call(
    cloud: State<'_, Arc<Cloud>>,
    service: Service,
    operation: String,
    params: Map<String, Value>,
    body: Option<Value>,
) -> Result<Value> {
    cloud.call(service, &operation, &params, body).await
}
