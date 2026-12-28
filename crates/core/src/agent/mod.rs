//! Assistant that works on a server through a chat service chosen by the user.
//!
//! The model only names tools. This program runs them with its own connections, so no password, key
//! or token is ever part of a conversation, and everything that changes something waits for approval.
mod provider;
mod safety;
mod tools;

pub use provider::{parse_url, Balance, Provider};
pub use safety::{is_read_only, redact, MASK};

use crate::{
    certbot::Place,
    cloud::Cloud,
    config::{read_json, write_json},
    engine::Engine,
    error::{AppError, Code, Result},
    github::GitHub,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

/// Entry in the secret store. The key never leaves it except in the request to the service.
pub const KEY: &str = "ai";
const MAX_STEPS: usize = 80;
/// Older results are left out of the request beyond this size, counted in characters.
const CONTEXT: usize = 300_000;
const MAX_MEMORY: usize = 40_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Note {
    pub topic: String,
    pub content: String,
    pub at: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    messages: Vec<Value>,
    notes: Vec<Note>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Run,
    /// This one and the rest of the current answer, except the operations marked as dangerous.
    RunAll,
    Refuse,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEvent {
    Text {
        server: String,
        text: String,
    },
    /// Something else changed; `Agent::chat` has the current state.
    Changed {
        server: String,
    },
}

/// What the interface shows.
#[derive(Debug, Serialize)]
pub struct Chat {
    pub messages: Vec<Value>,
    pub notes: Vec<Note>,
    pub busy: bool,
    /// Text of the answer being written.
    pub live: String,
    /// Call waiting for a decision, and whether it always needs its own.
    pub pending: Option<(String, bool)>,
    pub error: Option<AppError>,
}

#[derive(Default)]
struct Session {
    saved: Saved,
    live: String,
    error: Option<AppError>,
    pending: Option<(String, bool, oneshot::Sender<Decision>)>,
    stop: Option<CancellationToken>,
    allow_all: bool,
    /// Its server was removed, so nothing else is written.
    gone: bool,
}

type Shared = Arc<Mutex<Session>>;
pub type AgentSink = Arc<dyn Fn(AgentEvent) + Send + Sync>;
/// Recent text of the terminal open on a server.
pub type Screen = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub struct Agent {
    engine: Arc<Engine>,
    cloud: Arc<Cloud>,
    github: Arc<GitHub>,
    dir: PathBuf,
    sessions: Mutex<HashMap<String, Shared>>,
    screen: Screen,
    sink: AgentSink,
    certbot: Place,
}

impl Agent {
    pub fn new(
        engine: Arc<Engine>,
        cloud: Arc<Cloud>,
        github: Arc<GitHub>,
        dir: PathBuf,
        screen: Screen,
        sink: AgentSink,
    ) -> Arc<Self> {
        Self::at(engine, cloud, github, dir, screen, sink, Place::default())
    }

    /// With the files of certbot in another place, for tests.
    pub fn at(
        engine: Arc<Engine>,
        cloud: Arc<Cloud>,
        github: Arc<GitHub>,
        dir: PathBuf,
        screen: Screen,
        sink: AgentSink,
        certbot: Place,
    ) -> Arc<Self> {
        Arc::new(Self { engine, cloud, github, dir, sessions: Mutex::default(), screen, sink, certbot })
    }

    fn file(&self, server: &str) -> Result<PathBuf> {
        if server.is_empty() || !server.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(AppError::new(Code::Invalid, "Invalid identifier"));
        }
        Ok(self.dir.join(format!("{server}.json")))
    }

    fn session(&self, server: &str) -> Result<Shared> {
        self.engine.config().server(server)?;
        let mut all = self.sessions.lock().unwrap();
        if let Some(s) = all.get(server) {
            return Ok(s.clone());
        }
        let saved = read_json(&self.file(server)?)?.unwrap_or_default();
        let s = Arc::new(Mutex::new(Session { saved, ..Default::default() }));
        all.insert(server.into(), s.clone());
        Ok(s)
    }

    fn save(&self, server: &str, s: &Session) -> Result<()> {
        if s.gone {
            return Ok(());
        }
        write_json(&self.file(server)?, &s.saved)
    }

    fn changed(&self, server: &str) {
        (self.sink)(AgentEvent::Changed { server: server.into() });
    }

    pub fn chat(&self, server: &str) -> Result<Chat> {
        let s = self.session(server)?;
        let s = s.lock().unwrap();
        let mut messages = s.saved.messages.clone();
        for m in &mut messages {
            if let Some(o) = m.as_object_mut() {
                o.remove("reasoning_content");
            }
        }
        Ok(Chat {
            messages,
            notes: s.saved.notes.clone(),
            busy: s.stop.is_some(),
            live: s.live.clone(),
            pending: s.pending.as_ref().map(|p| (p.0.clone(), p.1)),
            error: s.error.clone(),
        })
    }

    /// Starts an answer. Without `text` it continues where the last one stopped.
    pub fn send(self: &Arc<Self>, server: &str, text: Option<String>) -> Result<()> {
        let settings = self.engine.config().settings;
        if settings.ai_url.is_empty() || settings.ai_model.is_empty() {
            return Err(AppError::new(Code::Invalid, "Connect an AI service in Settings first"));
        }
        let provider = Provider::new(&settings.ai_url, self.engine.secrets.get(KEY)?)?;
        let shared = self.session(server)?;
        let stop = CancellationToken::new();
        {
            let mut s = shared.lock().unwrap();
            if s.stop.is_some() {
                return Err(AppError::new(Code::Busy, "The assistant is still working"));
            }
            close_open_calls(&mut s.saved.messages);
            match text.map(|t| t.trim().to_string()) {
                Some(t) if t.is_empty() => return Err(AppError::new(Code::Invalid, "Write a message")),
                Some(t) => s.saved.messages.push(json!({ "role": "user", "content": t })),
                None if s.saved.messages.is_empty() => return Err(AppError::new(Code::Invalid, "Write a message")),
                None => {}
            }
            self.save(server, &s)?;
            (s.error, s.allow_all, s.stop) = (None, false, Some(stop.clone()));
            s.live.clear();
        }
        self.changed(server);
        let (me, id) = (self.clone(), server.to_string());
        tokio::spawn(async move {
            let r = tokio::select! {
                r = me.answer(&id, &shared, &provider, &settings.ai_model) => r,
                _ = stop.cancelled() => Ok(()),
            };
            {
                let mut s = shared.lock().unwrap();
                (s.stop, s.pending, s.error) = (None, None, r.err());
                s.live.clear();
                close_open_calls(&mut s.saved.messages);
                if let Err(e) = me.save(&id, &s) {
                    s.error.get_or_insert(e);
                }
            }
            me.changed(&id);
        });
        Ok(())
    }

    async fn answer(&self, server: &str, shared: &Shared, provider: &Provider, model: &str) -> Result<()> {
        for _ in 0..MAX_STEPS {
            let messages = self.request(server, &shared.lock().unwrap().saved)?;
            let tools = tools::definitions(&self.cloud, self.github.connected());
            let message = provider
                .chat(model, &messages, &tools, |t| {
                    shared.lock().unwrap().live.push_str(t);
                    (self.sink)(AgentEvent::Text { server: server.into(), text: t.into() });
                })
                .await?;
            let calls = message["tool_calls"].as_array().cloned().unwrap_or_default();
            {
                let mut s = shared.lock().unwrap();
                s.live.clear();
                s.saved.messages.push(message);
                self.save(server, &s)?;
            }
            self.changed(server);
            if calls.is_empty() {
                return Ok(());
            }
            for call in calls {
                let id = call["id"].as_str().unwrap_or("").to_string();
                let (ok, text) = match self.run_tool(server, shared, &id, &call["function"]).await {
                    Ok(t) => (true, t),
                    Err(e) => (false, e.detail),
                };
                let text = tools::shorten(&self.clean(&text));
                {
                    let mut s = shared.lock().unwrap();
                    s.saved.messages.push(json!({ "role": "tool", "tool_call_id": id, "content": text, "ok": ok }));
                    self.save(server, &s)?;
                }
                self.changed(server);
            }
        }
        Err(AppError::new(Code::Ai, "The assistant stopped after many steps. Press Continue to go on"))
    }

    /// Waits for the user. `alone` operations cannot be covered by an earlier "run all".
    async fn approved(&self, server: &str, shared: &Shared, id: &str, alone: bool) -> Result<()> {
        let wait = {
            let mut s = shared.lock().unwrap();
            if s.allow_all && !alone {
                return Ok(());
            }
            let (tx, rx) = oneshot::channel();
            s.pending = Some((id.into(), alone, tx));
            rx
        };
        self.changed(server);
        let decision = wait.await.unwrap_or(Decision::Refuse);
        shared.lock().unwrap().allow_all |= decision == Decision::RunAll && !alone;
        self.changed(server);
        match decision {
            Decision::Refuse => Err(AppError::new(
                Code::Invalid,
                "The user did not allow this. Do not try it another way; ask what they prefer.",
            )),
            _ => Ok(()),
        }
    }

    pub fn decide(&self, server: &str, call: &str, decision: Decision) -> Result<()> {
        let s = self.session(server)?;
        let mut s = s.lock().unwrap();
        // A click on an old question must never answer the next one.
        match s.pending.take() {
            Some((id, _, tx)) if id == call => drop(tx.send(decision)),
            other => {
                s.pending = other;
                return Err(AppError::new(Code::NotFound, "This action is no longer waiting"));
            }
        }
        Ok(())
    }

    pub fn stop(&self, server: &str) -> Result<()> {
        if let Some(t) = &self.session(server)?.lock().unwrap().stop {
            t.cancel();
        }
        Ok(())
    }

    /// Forgets the conversation and keeps the memory.
    pub fn clear(&self, server: &str) -> Result<()> {
        let s = self.session(server)?;
        let mut s = s.lock().unwrap();
        if s.stop.is_some() {
            return Err(AppError::new(Code::Busy, "The assistant is still working"));
        }
        s.saved.messages.clear();
        s.error = None;
        self.save(server, &s)?;
        drop(s);
        self.changed(server);
        Ok(())
    }

    /// Adds or replaces a note; an empty one is deleted.
    pub fn remember(&self, server: &str, topic: &str, content: &str) -> Result<()> {
        let (topic, content) = (topic.trim(), self.clean(content.trim()));
        if topic.is_empty() || topic.chars().count() > 80 {
            return Err(AppError::new(Code::Invalid, "The topic must have between 1 and 80 characters"));
        }
        let s = self.session(server)?;
        let mut s = s.lock().unwrap();
        let others: usize = s.saved.notes.iter().filter(|n| n.topic != topic).map(|n| n.content.len()).sum();
        if others + content.len() > MAX_MEMORY {
            return Err(AppError::new(Code::Invalid, "The memory is full. Shorten or delete other notes first"));
        }
        let place = s.saved.notes.iter().position(|n| n.topic == topic);
        let note = Note { topic: topic.into(), content, at: Utc::now().to_rfc3339() };
        match place {
            Some(i) if note.content.is_empty() => drop(s.saved.notes.remove(i)),
            Some(i) => s.saved.notes[i] = note,
            None if note.content.is_empty() => {}
            None => s.saved.notes.push(note),
        }
        self.save(server, &s)?;
        drop(s);
        self.changed(server);
        Ok(())
    }

    /// Deletes the conversation and memory of a server that is being removed.
    pub fn forget(&self, server: &str) -> Result<()> {
        if let Some(s) = self.sessions.lock().unwrap().remove(server) {
            let mut s = s.lock().unwrap();
            s.gone = true;
            if let Some(t) = &s.stop {
                t.cancel();
            }
        }
        match std::fs::remove_file(self.file(server)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Hides secrets by their shape, and every one this program stores by its exact value.
    fn clean(&self, text: &str) -> String {
        redact(&self.without_stored(text))
    }

    fn without_stored(&self, text: &str) -> String {
        self.engine.secret_values().iter().fold(text.to_string(), |t, s| {
            let escaped = serde_json::to_string(s).unwrap_or_default();
            t.replace(&escaped[1..escaped.len() - 1], MASK).replace(s, MASK)
        })
    }

    /// The conversation as it is sent. Whatever its origin, no stored secret goes out.
    fn request(&self, server: &str, saved: &Saved) -> Result<Vec<Value>> {
        let system =
            self.clean(&tools::instructions(&self.engine, &self.cloud, self.github.connected(), server, &saved.notes)?);
        let mut out = vec![json!({ "role": "system", "content": system })];
        let mut room = CONTEXT;
        let mut recent = Vec::new();
        for m in saved.messages.iter().rev() {
            let mut m = m.clone();
            let o = m.as_object_mut().ok_or_else(|| AppError::new(Code::Corrupt, "Damaged conversation"))?;
            o.remove("ok");
            for part in ["content", "reasoning_content"] {
                if let Some(Value::String(t)) = o.get_mut(part) {
                    *t = self.clean(t);
                }
            }
            for c in o.get_mut("tool_calls").and_then(Value::as_array_mut).into_iter().flatten() {
                if let Some(Value::String(t)) = c.pointer_mut("/function/arguments") {
                    // By value only: hiding by shape could break the JSON the service checks.
                    *t = self.without_stored(t);
                }
            }
            let size = m.to_string().len();
            if size > room && m["role"] == "tool" {
                m["content"] = json!("[Result left out because it is old. Run it again if needed.]");
            }
            room = room.saturating_sub(size);
            recent.push(m);
        }
        out.extend(recent.into_iter().rev());
        Ok(out)
    }
}

/// The service refuses a conversation with actions that have no result.
fn close_open_calls(messages: &mut Vec<Value>) {
    let Some(last) = messages.iter().rposition(|m| m["tool_calls"].is_array()) else { return };
    let done: Vec<String> =
        messages[last..].iter().filter_map(|m| m["tool_call_id"].as_str().map(String::from)).collect();
    let open: Vec<Value> = messages[last]["tool_calls"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| !done.iter().any(|d| Some(d.as_str()) == c["id"].as_str()))
        .map(|c| {
            let text = "Stopped before finishing. It may have run in part; check before repeating it.";
            json!({ "role": "tool", "tool_call_id": c["id"], "content": text, "ok": false })
        })
        .collect();
    messages.extend(open);
}
