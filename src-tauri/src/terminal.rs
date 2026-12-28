//! Interactive SSH sessions: the shell of a server or of a container.
use serde::Deserialize;
use serversave_core::{
    docker,
    engine::Engine,
    error::{AppError, Code, Result},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tauri::{
    ipc::{Channel, InvokeResponseBody},
    State,
};
use tokio::sync::mpsc;

enum Input {
    Data(Vec<u8>),
    Resize(u32, u32),
}

type Sessions = Arc<Mutex<HashMap<String, mpsc::UnboundedSender<Input>>>>;

#[derive(Default)]
pub struct Terminals {
    sessions: Sessions,
    /// Latest output of the last shell used on each server, for the assistant.
    pub screens: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

const SCREEN: usize = 24 * 1024;

fn record(screens: &Mutex<HashMap<String, Vec<u8>>>, server: &str, data: &[u8]) {
    let mut all = screens.lock().unwrap();
    let s = all.entry(server.into()).or_default();
    s.extend_from_slice(data);
    if s.len() > SCREEN * 2 {
        s.drain(..s.len() - SCREEN);
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum What {
    Shell {
        /// Where it starts, instead of the folder of the user.
        folder: Option<String>,
    },
    Container {
        name: String,
    },
}

/// Output arrives through `output`; an empty message means the session ended.
#[tauri::command]
#[allow(clippy::too_many_arguments)] // Each one is a named field of the call.
pub async fn term_open(
    engine: State<'_, Arc<Engine>>,
    terminals: State<'_, Terminals>,
    id: String,
    server_id: String,
    what: What,
    cols: u32,
    rows: u32,
    output: Channel<InvokeResponseBody>,
) -> Result<()> {
    let ssh = engine.dedicated_ssh(&server_id).await?;
    let mut channel = match &what {
        What::Shell { folder: None } => ssh.terminal(None, cols, rows).await?,
        What::Shell { folder: Some(f) } => ssh.shell_in(f, cols, rows).await?,
        What::Container { name } => ssh.terminal(Some(&docker::shell_command(name)?), cols, rows).await?,
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let all = terminals.sessions.clone();
    let screens = terminals.screens.clone();
    all.lock().unwrap().insert(id.clone(), tx);
    tokio::spawn(async move {
        let _connection = ssh; // Closes with the session.
        loop {
            tokio::select! {
                input = rx.recv() => {
                    let sent = match input {
                        Some(Input::Data(d)) => channel.data_bytes(d).await,
                        Some(Input::Resize(c, r)) => channel.window_change(c, r, 0, 0).await,
                        None => break,
                    };
                    if sent.is_err() { break }
                }
                msg = channel.wait() => match msg {
                    Some(russh::ChannelMsg::Data { data } | russh::ChannelMsg::ExtendedData { data, .. }) => {
                        record(&screens, &server_id, &data);
                        if output.send(InvokeResponseBody::Raw(data.to_vec())).is_err() { break }
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        }
        let _ = channel.close().await;
        all.lock().unwrap().remove(&id);
        let _ = output.send(InvokeResponseBody::Raw(vec![]));
    });
    Ok(())
}

fn send(t: &Terminals, id: &str, input: Input) -> Result<()> {
    let ended = || AppError::new(Code::NotFound, "The session has ended");
    t.sessions.lock().unwrap().get(id).ok_or_else(ended)?.send(input).map_err(|_| ended())
}

#[tauri::command]
pub fn term_write(terminals: State<'_, Terminals>, id: String, data: String) -> Result<()> {
    send(&terminals, &id, Input::Data(data.into_bytes()))
}

#[tauri::command]
pub fn term_resize(terminals: State<'_, Terminals>, id: String, cols: u32, rows: u32) -> Result<()> {
    send(&terminals, &id, Input::Resize(cols, rows))
}

#[tauri::command]
pub fn term_close(terminals: State<'_, Terminals>, id: String) {
    terminals.sessions.lock().unwrap().remove(&id);
}
