//! The steps of each change. Whatever could lock everyone out is made under a countdown of the server, is
//! proved with a connection from scratch, and only stays when the user confirms.
use super::{
    doors::{doors, Task as Door, WAS_OPENED},
    jail::{self, Jail},
    same, script,
    sshd::{self, State as Sshd, Task},
    waiting, Action, Change, Place, Stage,
};
use crate::{
    config::{Server, SshAuth},
    engine::Engine,
    error::{AppError, Code},
    firewall::{self, guard, Kind, Plan},
    ssh::Ssh,
    work::{plain, say, Fault, Result, Said, State, Teller},
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// Types of SELinux for ports that nobody claimed.
const FREE: [&str; 5] = ["unreserved_port_t", "reserved_port_t", "hi_reserved_port_t", "ephemeral_port_t", "port_t"];

pub(super) struct Flow {
    engine: Arc<Engine>,
    server: String,
    place: Place,
    tell: Teller<Action>,
}
impl std::ops::Deref for Flow {
    type Target = Teller<Action>;
    fn deref(&self) -> &Self::Target {
        &self.tell
    }
}

fn undone(what: Said, detail: String) -> Fault {
    Fault { code: Code::Undone, what: Some(what), detail }
}

/// Which type of SELinux has a port, from the lines of `semanage port -l`. A single port wins over a range.
fn labelled(text: &str, port: u16) -> Option<&str> {
    let mut wide = None;
    for l in text.lines() {
        let mut w = l.split_whitespace();
        let (Some(kind), Some("tcp")) = (w.next(), w.next()) else { continue };
        for p in w.map(|p| p.trim_end_matches(',')) {
            let (a, b) = p.split_once('-').unwrap_or((p, p));
            let Some((a, b)) = a.parse::<u16>().ok().zip(b.parse::<u16>().ok()) else { continue };
            if (a..=b).contains(&port) {
                if a == b {
                    return Some(kind);
                }
                if wide.is_none_or(|w| FREE.contains(&w)) {
                    wide = Some(kind);
                }
            }
        }
    }
    wide
}

impl Flow {
    pub fn new(engine: Arc<Engine>, server: String, place: Place, tell: Teller<Action>) -> Self {
        Self { engine, server, place, tell }
    }

    pub async fn run(&self, action: Action) -> Result<Said> {
        match action {
            Action::Port { to } => self.port(to).await,
            Action::Passwords { on } => self.passwords(on).await,
            Action::Root { value } => self.root(&value).await,
            Action::Confirm { token } => self.confirm(&token).await,
            Action::Undo { token } => self.undo(&token).await,
            Action::Install { spare } => self.install(spare).await,
            Action::Jail { jail } => self.jail(&jail).await,
        }
    }

    fn entry(&self) -> Result<Server> {
        Ok(self.engine.config().server(&self.server)?.clone())
    }
    async fn ssh(&self) -> Result<Arc<Ssh>> {
        Ok(self.engine.ssh(&self.server).await?)
    }
    fn minutes(&self) -> String {
        self.place.wait.div_ceil(60).to_string()
    }

    /// A connection of its own, from scratch, that has to be the same server.
    async fn fresh(&self, port: u16) -> std::result::Result<Ssh, AppError> {
        let s = Server { port, ..self.engine.config().server(&self.server)?.clone() };
        let mut last = AppError::new(Code::Network, "No answer");
        for i in 0..3 {
            if i > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let enter = async {
                let ssh = Ssh::connect(&s, &*self.engine.secrets).await?;
                // It has to serve for something, not only open.
                ssh.exec("exit 0").await?.ok()?;
                Ok(ssh)
            };
            match tokio::time::timeout(Duration::from_secs(20), enter).await {
                Ok(Ok(ssh)) => return Ok(ssh),
                Ok(Err(e)) => last = e,
                Err(_) => {}
            }
            // Repeating a refusal only gets this computer banned.
            if matches!(last.code, Code::Auth | Code::HostKeyChanged) {
                break;
            }
        }
        Err(last)
    }

    async fn look(&self) -> Result<Sshd> {
        self.step(say("Reading the configuration of SSH", &[]), async {
            let ssh = self.ssh().await?;
            let state = sshd::read(&ssh, &self.place).await?;
            if !state.settings.error.is_empty() || state.settings.ports.is_empty() {
                return Err(Fault {
                    code: Code::Remote,
                    what: Some(say("SSH does not accept its current configuration. Repair it before changing anything here.", &[])),
                    detail: state.settings.error,
                });
            }
            match waiting(&ssh, &self.place).await? {
                Some(w) if w.stage == Stage::Stuck => Err(say(
                    "An earlier change could not be undone. Look at the configuration of SSH on the server before changing anything else.",
                    &[],
                )
                .into()),
                Some(w) if w.stage != Stage::Undone => {
                    Err(say("Another change to the SSH access is waiting for your confirmation", &[]).into())
                }
                _ => Ok(state),
            }
        })
        .await
    }

    /// Applies a change under the countdown and proves it. It stays waiting for the user.
    async fn apply(&self, what: Said, plan: Plan, change: Change, port: u16) -> Result<()> {
        let token = uuid::Uuid::new_v4().simple().to_string();
        let place = self.place.guard(self.place.wait);
        let about = serde_json::to_string(&change).map_err(AppError::from)?;
        let ssh = self.ssh().await?;
        self.step(what, async {
            match guard::begin(&ssh, &plan, &place, &token, &about).await {
                Ok(_) => Ok(()),
                Err(e) if e.code == Code::Network => Err(Fault {
                    code: Code::Network,
                    what: Some(say("The connection was lost in the middle. If nobody confirms, the server puts everything back by itself in {0} minutes. Open this screen again to see it.", &[&self.minutes()])),
                    detail: e.detail,
                }),
                Err(e) if e.code == Code::Busy => {
                    Err(say("The server is still confirming another change, or its configuration changed meanwhile. Try again in a moment.", &[]).into())
                }
                Err(e) if e.code == Code::Invalid => Err(Fault {
                    code: Code::Invalid,
                    what: Some(say("The server did not accept the change, so everything is as it was", &[])),
                    detail: e.detail,
                }),
                Err(e) => Err(e.into()),
            }
        })
        .await?;
        self.begin(say("Entering on port {0} with a new connection", &[&port.to_string()]));
        let Err(e) = self.fresh(port).await else {
            self.end(State::Done);
            return Ok(());
        };
        self.end(State::Failed);
        self.take_back(&ssh, &token).await?;
        let what = if matches!(change, Change::Port { .. }) {
            say("ServerSave could not enter on port {0}, so everything is as it was. If the provider of the server has a firewall of its own, such as the one of Hostinger, open the port there first.", &[&port.to_string()])
        } else {
            say("ServerSave could not enter again with the change, so everything is as it was", &[])
        };
        Err(undone(what, e.detail))
    }

    async fn take_back(&self, ssh: &Ssh, token: &str) -> Result<()> {
        self.step(say("Putting everything back as it was", &[]), async {
            guard::undo(ssh, &self.place.guard(self.place.wait), token).await.map_err(|e| Fault {
                code: e.code,
                what: Some(if e.code == Code::Network {
                    say("The connection was lost while undoing. The server does it by itself in {0} minutes at most.", &[&self.minutes()])
                } else {
                    say("The server could not put everything back. Look at SSH and the firewall now, and do not close the connections that are open.", &[])
                }),
                detail: e.detail,
            })
        })
        .await
    }

    // ------------------------------------------------------------ port

    async fn port(&self, to: u16) -> Result<Said> {
        let state = self.look().await?;
        let from = self.entry()?.port;
        let (f, t) = (from.to_string(), to.to_string());
        if !state.settings.ports.contains(&from) {
            return Err(say("ServerSave enters on port {0}, but SSH does not listen on it: something in between changes the port, such as a router. ServerSave cannot change it safely.", &[&f]).into());
        }
        if from == to {
            return Err(say("SSH already uses port {0}", &[&t]).into());
        }
        if let Some(l) = state.fixed() {
            return Err(say("The configuration of SSH ties the port to an address (ListenAddress {0}). Change that line by hand first.", &[&l]).into());
        }
        let ssh = self.ssh().await?;
        let new = !state.settings.ports.contains(&to);
        let label = self.step(say("Checking that port {0} is free", &[&t]), self.free(&ssh, to, new)).await?;
        let door = self
            .step(say("Reading the firewall", &[]), async {
                let now = firewall::overview(&ssh, from, &self.place.guard(self.place.wait)).await?;
                Ok(doors(&now, from, Door::Open { from, to })?)
            })
            .await?;
        if door.kinds.is_empty() {
            self.note(say("This server has no active firewall of its own, so there is nothing to open in it", &[]));
        }
        let plan = joined(state.plan(Task::Open(to), from, &self.place), door.plan, label.then_some(to));
        let what = say("Opening port {0} in the firewall and making SSH listen on both, {1} and {0}. The server undoes it by itself in {2} minutes if you do not confirm.", &[&t, &f, &self.minutes()]);
        self.apply(what, plan, Change::Port { from, to }, to).await?;
        Ok(say("Port {0} works, and port {1} is still open too. Confirm to close port {1}.", &[&t, &f]))
    }

    /// Whether SELinux has to be told about the port. Refuses the ones that belong to something else.
    async fn free(&self, ssh: &Ssh, to: u16, new: bool) -> Result<bool> {
        let body = r#"
if has ss; then say used "$(ss -Hltnp 2>/dev/null)"; fi
if has getenforce; then say mode "$(getenforce)"; if has semanage; then say ports "$(lim 60 semanage port -l 2>/dev/null)"; fi; fi
exit 0"#;
        let out = script(ssh, &self.place, body).await?.ok()?.text();
        let get = |k: &str| out.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' ')).map(plain);
        let t = to.to_string();
        let used = get("used").unwrap_or_default();
        let taken = used
            .lines()
            .find(|l| l.split_whitespace().nth(3).and_then(|a| a.rsplit_once(':')).is_some_and(|(_, p)| p == t));
        if let (true, Some(l)) = (new, taken) {
            let who = l.split('"').nth(1).unwrap_or("?");
            return Err(say("Port {0} is already in use on the server, by {1}. Choose another one.", &[&t, who]).into());
        }
        let mode = get("mode").unwrap_or_default();
        if !matches!(mode.trim(), "Enforcing" | "Permissive") {
            return Ok(false);
        }
        let Some(ports) = get("ports").filter(|p| !p.trim().is_empty()) else {
            if mode.trim() == "Permissive" {
                return Ok(false);
            }
            return Err(say("SELinux protects this server and only lets SSH use the ports on its list. The program that changes that list, semanage, is missing. Install it with: dnf install policycoreutils-python-utils", &[]).into());
        };
        match labelled(&ports, to) {
            Some("ssh_port_t") => Ok(false),
            Some(k) if !FREE.contains(&k) => {
                Err(say("SELinux keeps port {0} for another service ({1}). Choose another one.", &[&t, k]).into())
            }
            _ => Ok(true),
        }
    }

    async fn close_port(&self, token: &str, from: u16, to: u16) -> Result<Said> {
        let (f, t) = (from.to_string(), to.to_string());
        let place = self.place.guard(self.place.finish);
        // The connection of always came in through the port that closes.
        let ssh = self
            .step(say("Entering on port {0} with a new connection", &[&t]), async {
                self.fresh(to).await.map_err(|e| Fault {
                    code: e.code,
                    what: Some(say("Port {0} does not answer now, so port {1} stays open. The server puts everything back by itself when the time is over.", &[&t, &f])),
                    detail: e.detail,
                })
            })
            .await?;
        let (state, mut door) = self
            .step(say("Reading the configuration of SSH", &[]), async {
                let state = sshd::read(&ssh, &self.place).await?;
                let now = firewall::overview(&ssh, to, &place).await?;
                let mut door = doors(&now, to, Door::Close(from))?;
                // The rules are saved while they let into both ports, and only then the old one closes. So a
                // restart finds the way in at any moment, whoever is left to finish this.
                let when = if door.changes > 0 { "true" } else { WAS_OPENED };
                let mut first = vec![];
                for k in &door.kinds {
                    if let Some(p) = firewall::saving(&now, *k, when, to)? {
                        first.extend(p.run);
                        door.plan.backup += &p.backup;
                        door.plan.undo += &format!("\n{}", p.undo);
                    }
                }
                door.plan.run.splice(0..0, first);
                Ok((state, door))
            })
            .await?;
        let wall = std::mem::take(&mut door.plan);
        let plan = joined(state.plan(Task::Close(from), to, &self.place), wall, None);
        let done = self
            .step(say("Closing port {0} in SSH and in the firewall", &[&f]), async {
                Ok(guard::go_on(&ssh, &plan, &place, token).await?)
            })
            .await;
        if let Err(e) = done {
            return Err(self.why_not(e));
        }
        self.begin(say("Entering once more on port {0}, now the only one", &[&t]));
        let last = match self.fresh(to).await {
            Ok(s) => s,
            Err(e) => {
                self.end(State::Failed);
                self.take_back(&ssh, token).await?;
                return Err(undone(
                    say("Port {0} stopped answering when the other one closed, so everything is as it was", &[&t]),
                    e.detail,
                ));
            }
        };
        self.end(State::Done);
        let ssh = self.keep(last, token, to, Some(from)).await?;

        // From here on the server is on its new port for good. Nothing below can undo it, and what fails does
        // not stop the rest.
        let names = self
            .step(say("Saving the new port in ServerSave", &[]), async {
                Ok(self.engine.move_port(&self.server, from, to)?)
            })
            .await
            .map_err(|e| Fault {
                what: Some(say("The server now uses port {0}, but ServerSave could not save it. Write it yourself in the settings of the server.", &[&t])),
                ..e
            });
        if let Some(names) = names.as_ref().ok().filter(|n| n.len() > 1) {
            self.note(say("The port was changed in all the entries with this address: {0}", &[&names.join(", ")]));
        }
        // What was saved before still lets into the port that closed.
        let again = |k: &&Kind| door.changes > 0 && matches!(k, Kind::Iptables | Kind::Nftables);
        for k in door.kinds.iter().filter(again) {
            self.begin(say("Saving the rules of the firewall, so they are still there after a restart", &[]));
            match firewall::persist(&ssh, to, *k, &place).await {
                Ok(_) => self.end(State::Done),
                Err(e) => {
                    self.end(State::Notice);
                    self.note(say("The rules of the firewall could not be saved ({0}). Save them in Firewall before restarting the server.", &[&e.detail]));
                }
            }
        }
        for rule in &door.left {
            self.note(say(
                "The firewall still has a rule that covers port {0}, and it is for other ports too, so it stays: {1}",
                &[&f, rule],
            ));
        }
        self.follow(&ssh).await;
        let deploys = super::deploys(&self.engine, &self.server);
        if !deploys.is_empty() {
            let all: Vec<String> = deploys.into_iter().map(|(_, r)| r).collect();
            self.note(say("GitHub still has the old port for the automatic deploys of {0}, and they will fail. In the GitHub screen, remove each one and set it up again.", &[&all.join(", ")]));
        }
        names?;
        Ok(say("SSH now uses only port {0}. Other programs that enter this server, such as FileZilla, need the new port too.", &[&t]))
    }

    /// The jail of SSH bans on the port that is written in it.
    async fn follow(&self, ssh: &Ssh) {
        let Ok(now) = jail::read(ssh, &self.place).await else { return };
        if now.version.is_none() || !(now.own || now.jail.on) {
            return;
        }
        if !now.own {
            return self.note(say("fail2ban protects SSH with a configuration that ServerSave did not write. Save it once in the tab fail2ban, so it uses the new port.", &[]));
        }
        self.begin(say("Telling fail2ban the new port", &[]));
        let done = async {
            let ports = sshd::read(ssh, &self.place).await?.settings.ports;
            // The port is all that changes: it stays on or off as our file says, running or not.
            let jail = Jail { on: now.wanted, ..now.jail.clone() };
            jail::save(ssh, &self.place, &now, &jail, &ports, false).await
        };
        match done.await {
            Ok(true) => self.end(State::Done),
            Ok(false) => {
                self.end(State::Done);
                self.note(say("fail2ban is stopped, and it stays so. It will use the new port when it starts.", &[]));
            }
            Err(e) => {
                self.end(State::Notice);
                self.note(say("fail2ban did not take the new port: {0}", &[&e.detail]));
            }
        }
    }

    // ------------------------------------------------------------ passwords and root

    /// Everyone that this computer enters as, so none of its entries is left out. The same server may be saved
    /// with another name or port, but it always shows the same key.
    fn entries(&self) -> Result<Vec<Server>> {
        let config = self.engine.config();
        let s = config.server(&self.server)?;
        let here: Vec<&str> = same(&config.servers, s).map(|x| x.id.as_str()).collect();
        let alias = |x: &&Server| x.host_key.is_some() && x.host_key == s.host_key || here.contains(&x.id.as_str());
        Ok(config.servers.iter().filter(alias).cloned().collect())
    }

    async fn passwords(&self, on: bool) -> Result<Said> {
        let all = self.entries()?;
        if let (false, Some(s)) = (on, all.iter().find(|s| s.auth == SshAuth::Password)) {
            return Err(say("ServerSave itself enters with a password in “{0}”, so it would be left out. First add a key in the tab Keys, and choose it in the settings of the server.", &[&s.name]).into());
        }
        let state = self.look().await?;
        let port = self.entry()?.port;
        if !on {
            if !state.settings.pubkey {
                return Err(
                    say("This server does not accept keys, so without passwords nobody could enter", &[]).into()
                );
            }
            if !state.settings.methods.is_empty() {
                return Err(say("This server asks for several proofs at once ({0}). Turning passwords off here could leave everyone out, so change it by hand.", &[&state.settings.methods]).into());
            }
            self.step(say("Entering with a new connection that offers only the key", &[]), async {
                self.fresh(port).await.map_err(|e| Fault {
                    code: e.code,
                    what: Some(say("The key of ServerSave does not open the server, so passwords stay on", &[])),
                    detail: e.detail,
                })
            })
            .await?;
        }
        let what = if on {
            say(
                "Turning passwords on. The server undoes it by itself in {0} minutes if you do not confirm.",
                &[&self.minutes()],
            )
        } else {
            say(
                "Turning passwords off. The server undoes it by itself in {0} minutes if you do not confirm.",
                &[&self.minutes()],
            )
        };
        self.apply(what, state.plan(Task::Passwords(on), port, &self.place), Change::Passwords { on }, port).await?;
        if !on && state.settings.apart.iter().any(|a| a.to_lowercase().ends_with("passwordauthentication yes")) {
            self.note(say(
                "The configuration has exceptions that still accept passwords: {0}",
                &[&state.settings.apart.join(", ")],
            ));
        }
        Ok(if on {
            say("Passwords are on. Confirm to keep them.", &[])
        } else {
            say("Passwords are off and the key still opens the server. Confirm to keep it.", &[])
        })
    }

    async fn root(&self, value: &str) -> Result<Said> {
        for s in self.entries()?.iter().filter(|s| s.user == "root") {
            if value == "no" {
                return Err(say("ServerSave enters as root in “{0}”, so it would be left out. First change its user in the settings of the server.", &[&s.name]).into());
            }
            if value == "prohibit-password" && s.auth == SshAuth::Password {
                return Err(say("ServerSave itself enters with a password in “{0}”, so it would be left out. First add a key in the tab Keys, and choose it in the settings of the server.", &[&s.name]).into());
            }
        }
        let state = self.look().await?;
        let port = self.entry()?.port;
        let what = say(
            "Changing how root enters. The server undoes it by itself in {0} minutes if you do not confirm.",
            &[&self.minutes()],
        );
        let change = Change::Root { value: value.into() };
        self.apply(what, state.plan(Task::Root(value), port, &self.place), change, port).await?;
        Ok(say("The change is applied and ServerSave still enters. Confirm to keep it.", &[]))
    }

    // ------------------------------------------------------------ second step

    /// What a change waiting for the user is about, or why there is none.
    async fn pending(&self, token: &str) -> Result<Change> {
        // The change may have closed the way of always.
        let found = waiting(&*self.ssh().await?, &self.place).await?.filter(|w| w.token == token);
        match found {
            Some(w) if w.stage == Stage::Waiting => Ok(w.change),
            Some(w) if w.stage == Stage::Stuck => Err(say("The server could not put everything back. Look at SSH and the firewall now, and do not close the connections that are open.", &[]).into()),
            Some(_) => Err(undone(say("The time was over and the server already put everything back", &[]), String::new())),
            None => Err(say("There is no change waiting for confirmation. What you see now is how the server is.", &[]).into()),
        }
    }

    fn why_not(&self, e: Fault) -> Fault {
        match e.code {
            Code::Undone => undone(say("The time was over and the server already put everything back", &[]), String::new()),
            Code::Network => Fault {
                what: Some(say("The connection was lost in the middle. If nobody confirms, the server puts everything back by itself in {0} minutes. Open this screen again to see it.", &[&self.minutes()])),
                ..e
            },
            Code::Invalid => Fault { what: Some(say("The server did not accept the change, so everything is as it was", &[])), ..e },
            _ => e,
        }
    }

    /// Stops the countdown. When the answer is lost, the server itself says whether it was in time, and it is
    /// asked for as long as it may take to go back. `old` is the port that opens again then. Returns the
    /// connection that works.
    async fn keep(&self, mut ssh: Ssh, token: &str, port: u16, old: Option<u16>) -> Result<Ssh> {
        self.begin(say("Telling the server to keep the change", &[]));
        let place = self.place.guard(self.place.finish);
        let mut r = guard::confirm(&ssh, &place, token).await;
        let refused = |e: &AppError| matches!(e.code, Code::Auth | Code::HostKeyChanged);
        let end = Instant::now() + Duration::from_secs(u64::from(self.place.finish) + 30);
        while r.as_ref().is_err_and(|e| e.code == Code::Network) && Instant::now() < end {
            match self.fresh(port).await {
                Ok(again) => {
                    r = match waiting(&again, &self.place).await {
                        Ok(Some(w)) if w.token == token => guard::confirm(&again, &place, token).await,
                        Ok(_) => Ok(()),
                        Err(e) => Err(e),
                    };
                    ssh = again;
                    continue;
                }
                Err(e) if refused(&e) => break,
                Err(_) => {}
            }
            let Some(old) = old else { continue };
            match self.fresh(old).await {
                // It was closed, so only the way back can have opened it.
                Ok(again) => {
                    r = match waiting(&again, &self.place).await {
                        Ok(Some(w)) if w.token == token && w.stage == Stage::Stuck => {
                            self.end(State::Failed);
                            return Err(say("The server could not put everything back. Look at SSH and the firewall now, and do not close the connections that are open.", &[]).into());
                        }
                        Ok(_) => Err(AppError::new(Code::Undone, String::new())),
                        Err(e) => Err(e),
                    };
                }
                Err(e) if refused(&e) => break,
                Err(_) => {}
            }
        }
        self.end(if r.is_ok() { State::Done } else { State::Failed });
        match r {
            Ok(()) => Ok(ssh),
            Err(e) if e.code == Code::Network => Err(Fault {
                code: Code::Network,
                what: Some(match old {
                    Some(old) => say("The server does not answer, so it is not known whether the change stayed. Try to enter on port {0} and, if it does not open, on port {1}. Write the one that works in the settings of the server.", &[&port.to_string(), &old.to_string()]),
                    None => say("The server does not answer, so it is not known whether the change stayed. Open this screen again to see it.", &[]),
                }),
                detail: e.detail,
            }),
            Err(e) => Err(self.why_not(e.into())),
        }
    }

    async fn confirm(&self, token: &str) -> Result<Said> {
        let change = self.step(say("Looking at the change that waits", &[]), self.pending(token)).await?;
        if let Change::Port { from, to } = change {
            return self.close_port(token, from, to).await;
        }
        let port = self.entry()?.port;
        let ssh = self
            .step(say("Entering on port {0} with a new connection", &[&port.to_string()]), async {
                self.fresh(port).await.map_err(|e| Fault {
                    code: e.code,
                    what: Some(say("ServerSave cannot enter with a new connection, so the change is not kept. The server puts everything back by itself when the time is over.", &[])),
                    detail: e.detail,
                })
            })
            .await?;
        self.keep(ssh, token, port, None).await?;
        Ok(match change {
            Change::Passwords { on: false } => say("Passwords are off for good. Only keys open this server.", &[]),
            Change::Passwords { on: true } => say("Passwords stay on", &[]),
            _ => say("The change stays", &[]),
        })
    }

    async fn undo(&self, token: &str) -> Result<Said> {
        let ssh = self.ssh().await?;
        let here = waiting(&ssh, &self.place).await?.filter(|w| w.token == token);
        if here.is_none() {
            return Err(say(
                "There is no change waiting for confirmation. What you see now is how the server is.",
                &[],
            )
            .into());
        }
        self.take_back(&ssh, token).await?;
        Ok(say("Everything is as it was before the change", &[]))
    }

    // ------------------------------------------------------------ fail2ban

    async fn jail(&self, jail: &Jail) -> Result<Said> {
        let ssh = self.ssh().await?;
        let (now, ports) = self
            .step(say("Reading fail2ban", &[]), async {
                let now = jail::read(&ssh, &self.place).await?;
                if now.version.is_none() {
                    return Err(say("fail2ban is not installed on this server", &[]).into());
                }
                Ok((now, sshd::read(&ssh, &self.place).await?.settings.ports))
            })
            .await?;
        self.protect(&ssh, &now, jail, &ports).await?;
        Ok(if jail.on {
            say("fail2ban protects SSH with these values", &[])
        } else {
            say("fail2ban no longer watches SSH", &[])
        })
    }

    async fn protect(&self, ssh: &Ssh, now: &jail::Bans, jail: &Jail, ports: &[u16]) -> Result<()> {
        if ports.is_empty() {
            return Err(say(
                "SSH does not accept its current configuration. Repair it before changing anything here.",
                &[],
            )
            .into());
        }
        self.step(say("Writing, testing and loading the jail of SSH, which bans with {0}", &[&now.wall]), async {
            Ok(jail::save(ssh, &self.place, now, jail, ports, jail.on).await.map(drop)?)
        })
        .await
        .map_err(|e| Fault {
            what: Some(say("fail2ban did not take the change, so its previous configuration is back", &[])),
            ..e
        })
    }

    async fn install(&self, spare: bool) -> Result<Said> {
        let ssh = self.ssh().await?;
        let now =
            self.step(say("Looking at the system", &[]), async { Ok(jail::read(&ssh, &self.place).await?) }).await?;
        if now.version.is_some() {
            return Err(say("fail2ban is already installed on this server", &[]).into());
        }
        let Some(how) = now.installer else {
            return Err(say("ServerSave does not know how to install fail2ban on {0}", &[&now.system]).into());
        };
        let steps = jail::recipe(how);
        self.log(&format!("{steps}\n"));
        self.step(say("Installing fail2ban. It can take some minutes.", &[]), async {
            let (code, out) = self.long(&ssh, &format!("set -e\n{steps}")).await?;
            if code == 0 {
                return Ok(());
            }
            let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
            Err(Fault {
                code: Code::Remote,
                what: Some(say("The system could not install fail2ban", &[])),
                detail: lines[lines.len().saturating_sub(15)..].join("\n"),
            })
        })
        .await?;
        let now = jail::read(&ssh, &self.place).await?;
        if now.version.is_none() {
            return Err(say("The installation ended without an error, but fail2ban does not run", &[]).into());
        }
        let mut jail = Jail::default();
        if spare && !now.me.is_empty() {
            jail.ignore.push(now.me.clone());
        }
        let ports = sshd::read(&ssh, &self.place).await?.settings.ports;
        self.protect(&ssh, &now, &jail, &ports).await?;
        Ok(say("fail2ban is installed and protects SSH", &[]))
    }
}

/// One plan with everything, that goes back in the opposite order. SSH goes first on the way back: it is the
/// one that listens again where everyone enters.
fn joined(ssh: Plan, firewall: Plan, label: Option<u16>) -> Plan {
    let mut run = vec![];
    let mut undo = format!("( bad=0\n{}\n) || bad=1\n{}\n", ssh.undo, firewall.undo);
    if let Some(p) = label {
        run.push(format!(": > \"$old/label\" && lim 120 semanage port -a -t ssh_port_t -p tcp {p}"));
        undo += &format!(
            "if [ -e \"$old/label\" ] && semanage port -l -C | grep -Eq '^ssh_port_t +tcp +(.*[ ,])?{p}(,|$)'; then semanage port -d -p tcp {p} || bad=1; fi\n"
        );
    }
    run.extend(firewall.run);
    run.extend(ssh.run);
    let lim = r#"lim() { s=$1; shift; if has timeout; then timeout -k 10 "$s" "$@"; else "$@"; fi; }"#;
    Plan {
        backup: format!("{}{}", ssh.backup, firewall.backup),
        check: format!("{lim}\n{}{}", ssh.check, firewall.check),
        run,
        undo: undo + "[ $bad = 0 ]",
        saved: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinux_says_whose_a_port_is() {
        let list = "SELinux Port Type              Proto    Port Number\n\
            http_port_t                    tcp      80, 81, 443, 488, 8008, 8009, 8443, 9000\n\
            hi_reserved_port_t             tcp      512-1023\n\
            ssh_port_t                     tcp      2200, 22\n\
            unreserved_port_t              tcp      61001-65535, 1024-32767\n\
            vnc_port_t                     tcp      5985-5999, 5900-5983\n\
            dns_port_t                     udp      2222\n";
        for (port, kind) in [
            (22, "ssh_port_t"),
            (2200, "ssh_port_t"),
            (443, "http_port_t"),
            (2222, "unreserved_port_t"),
            (5901, "vnc_port_t"),
            (600, "hi_reserved_port_t"),
        ] {
            assert_eq!(labelled(list, port), Some(kind), "{port}");
        }
        assert_eq!(labelled(list, 40000), None);
        assert_eq!(labelled("", 22), None);
    }

    #[test]
    fn everything_goes_back_in_the_opposite_order() {
        let part = |n: &str| Plan { run: vec![format!("do {n}")], undo: format!("undo {n}"), ..Default::default() };
        let p = joined(part("ssh"), part("wall"), Some(2222));
        assert!(p.run[0].contains("semanage port -a") && p.run[1..] == ["do wall", "do ssh"]);
        let at = |t: &str| p.undo.find(t).unwrap();
        assert!(at("undo ssh") < at("undo wall") && at("undo wall") < at("semanage port -d"));
        assert!(!joined(part("ssh"), part("wall"), None).undo.contains("semanage"));
    }
}
