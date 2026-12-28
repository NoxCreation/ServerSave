//! Live state of a server. The assistant has no access to it, because it carries text written by strangers.
use serversave_core::{
    engine::Engine,
    error::Result,
    monitor::{follow, Event, Plan},
};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};
use tauri::{ipc::Channel, State};
use tokio_util::sync::CancellationToken;

/// Readings in progress.
#[derive(Default)]
pub struct Monitors {
    /// Server and way to stop, by identifier.
    all: Arc<Mutex<HashMap<String, (String, CancellationToken)>>>,
    count: AtomicU64,
}

/// Follows a server over a connection of its own until `monitor_stop`, or until the window is gone.
#[tauri::command]
pub async fn monitor_start(
    engine: State<'_, Arc<Engine>>,
    monitors: State<'_, Monitors>,
    server_id: String,
    on_event: Channel<Event>,
) -> Result<String> {
    engine.config().server(&server_id)?;
    let (stop, id) = (CancellationToken::new(), monitors.count.fetch_add(1, Ordering::Relaxed).to_string());
    let (engine, all) = (engine.inner().clone(), monitors.all.clone());
    {
        let mut all = all.lock().unwrap();
        // One for each server: a window that was loaded again forgot the previous one.
        all.values().filter(|(s, _)| *s == server_id).for_each(|(_, stop)| stop.cancel());
        all.insert(id.clone(), (server_id.clone(), stop.clone()));
    }
    let mine = id.clone();
    tokio::spawn(async move {
        let gone = stop.clone();
        let emit = move |e| {
            if on_event.send(e).is_err() {
                gone.cancel();
            }
        };
        follow(|| engine.dedicated_ssh(&server_id), stop, &Plan::default(), emit).await;
        all.lock().unwrap().remove(&mine);
    });
    Ok(id)
}

#[tauri::command]
pub fn monitor_stop(monitors: State<'_, Monitors>, id: String) {
    if let Some((_, stop)) = monitors.all.lock().unwrap().remove(&id) {
        stop.cancel();
    }
}
