//! Cloudflare, Hostinger and GitHub accounts, driven by catalogs made from their official API definitions
//! with `scripts/api-catalog.mjs`. Only operations in a catalog can be called.
use crate::{
    error::{AppError, Code, Result},
    github,
    secrets::SecretStore,
};
use reqwest::{redirect::Policy, Client, Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Hostinger,
    Cloudflare,
    Github,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Read,
    Change,
    /// Costs money, interrupts a service or cannot be undone.
    Danger,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    #[serde(rename = "in")]
    pub place: String,
    pub required: bool,
    #[serde(rename = "type")]
    pub kind: Value,
    #[serde(rename = "enum", default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub about: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operation {
    pub id: String,
    pub method: String,
    pub path: String,
    pub title: String,
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub about: Option<String>,
    pub risk: Risk,
    /// Creates, returns or replaces credentials. The assistant never sees or calls it.
    pub secret: bool,
    pub params: Vec<Param>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

static HOSTINGER: LazyLock<Vec<Operation>> =
    LazyLock::new(|| serde_json::from_str(include_str!("hostinger.json")).expect("valid catalog"));
static CLOUDFLARE: LazyLock<Vec<Operation>> =
    LazyLock::new(|| serde_json::from_str(include_str!("cloudflare.json")).expect("valid catalog"));
static GITHUB: LazyLock<Vec<Operation>> =
    LazyLock::new(|| serde_json::from_str(include_str!("github.json")).expect("valid catalog"));

impl Service {
    pub fn operations(self) -> &'static [Operation] {
        match self {
            Service::Hostinger => &HOSTINGER,
            Service::Cloudflare => &CLOUDFLARE,
            Service::Github => &GITHUB,
        }
    }
    pub fn operation(self, id: &str) -> Result<&'static Operation> {
        let missing = || AppError::new(Code::NotFound, format!("Unknown operation: {id}"));
        self.operations().iter().find(|o| o.id == id).ok_or_else(missing)
    }
    pub fn secret_key(self) -> &'static str {
        match self {
            Service::Hostinger => "hostinger",
            Service::Cloudflare => "cloudflare",
            Service::Github => github::KEY,
        }
    }
    fn base(self) -> &'static str {
        match self {
            Service::Hostinger => "https://developers.hostinger.com",
            Service::Cloudflare => "https://api.cloudflare.com/client/v4",
            Service::Github => github::API,
        }
    }
    /// A harmless request that only works with a valid token.
    fn check(self) -> &'static str {
        match self {
            Service::Hostinger => "/api/vps/v1/virtual-machines",
            Service::Cloudflare => "/zones?per_page=5",
            Service::Github => "/user",
        }
    }
}

pub struct Cloud {
    secrets: Arc<dyn SecretStore>,
    http: Client,
    /// Another address for every service, only for tests.
    base: Option<String>,
}

fn fail(detail: impl Into<String>) -> AppError {
    AppError::new(Code::Cloud, detail)
}

fn text_of(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), String::from)
}

/// Fills the path and the query. Values cannot leave their place in the address.
fn address(base: &str, op: &Operation, params: &Map<String, Value>) -> Result<Url> {
    let invalid = |m: String| AppError::new(Code::Invalid, m);
    if let Some(k) = params.keys().find(|k| !op.params.iter().any(|p| p.name == **k)) {
        return Err(invalid(format!("Unknown parameter: {k}")));
    }
    let mut url = Url::parse(base).map_err(|e| fail(e.to_string()))?;
    let depth_of = |path: &str| path.split('/').filter(|s| !s.is_empty()).count();
    let start = depth_of(url.path());
    // GitHub calls the main folder of a repository by an empty path.
    let top = op.id == "repos/get-content" && params.get("path").and_then(Value::as_str) == Some("");
    {
        let mut segments = url.path_segments_mut().map_err(|_| fail("Invalid address"))?;
        segments.pop_if_empty();
        for part in op.path.split('/').skip(1).filter(|p| !(top && *p == "{path}")) {
            let mut part = part.to_string();
            for p in op.params.iter().filter(|p| p.place == "path") {
                let hole = format!("{{{}}}", p.name);
                if part.contains(&hole) {
                    let v = params.get(&p.name).map(text_of).unwrap_or_default();
                    if v.trim().is_empty() || v.contains(char::is_control) || matches!(v.trim(), "." | "..") {
                        return Err(invalid(format!("Missing or invalid parameter: {}", p.name)));
                    }
                    part = part.replace(&hole, &v);
                }
            }
            segments.push(&part);
        }
    }
    // Whatever the values were, the request must reach the operation that was named.
    if depth_of(url.path()) != start + depth_of(&op.path) - usize::from(top) {
        return Err(invalid("Invalid parameter in the address".into()));
    }
    for p in op.params.iter().filter(|p| p.place == "query") {
        match params.get(&p.name) {
            None | Some(Value::Null) if p.required => return Err(invalid(format!("Missing parameter: {}", p.name))),
            None | Some(Value::Null) => {}
            Some(Value::Array(all)) => {
                for v in all {
                    url.query_pairs_mut().append_pair(&p.name, &text_of(v));
                }
            }
            Some(v) => {
                url.query_pairs_mut().append_pair(&p.name, &text_of(v));
            }
        }
    }
    Ok(url)
}

impl Cloud {
    pub fn new(secrets: Arc<dyn SecretStore>, base: Option<String>) -> Result<Self> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(90))
            // The token must never travel to another address.
            .redirect(Policy::none())
            .user_agent("ServerSave")
            .build()
            .map_err(|e| fail(e.to_string()))?;
        Ok(Self { secrets, http, base })
    }

    fn base(&self, s: Service) -> &str {
        self.base.as_deref().unwrap_or(s.base())
    }

    pub fn connected(&self, s: Service) -> bool {
        matches!(self.secrets.get(s.secret_key()), Ok(Some(_)))
    }

    /// Checks the token with the service before saving it. An empty one disconnects the account.
    pub async fn connect(&self, s: Service, token: &str) -> Result<()> {
        let token = token.trim();
        if token.is_empty() {
            return self.secrets.delete(s.secret_key());
        }
        let url = Url::parse(&format!("{}{}", self.base(s), s.check())).map_err(|e| fail(e.to_string()))?;
        self.request(Method::GET, url, token, None).await?;
        self.secrets.set(s.secret_key(), token)
    }

    pub async fn call(&self, s: Service, id: &str, params: &Map<String, Value>, body: Option<Value>) -> Result<Value> {
        let op = s.operation(id)?;
        let url = address(self.base(s), op, params)?;
        let missing = || AppError::new(Code::Invalid, "Connect this account in Settings first");
        let token = self.secrets.get(s.secret_key())?.ok_or_else(missing)?;
        let method = op.method.parse().map_err(|_| fail("Invalid method"))?;
        let body = body.filter(|_| op.body.is_some());
        if s == Service::Github {
            return Ok(github::request(&self.http, method, url, &token, body.as_ref()).await?.value);
        }
        self.request(method, url, &token, body).await
    }

    async fn request(&self, method: Method, url: Url, token: &str, body: Option<Value>) -> Result<Value> {
        let hide = |t: String| fail(t.replace(token, crate::agent::MASK));
        let mut r = self.http.request(method, url).bearer_auth(token).header("Accept", "application/json");
        if let Some(b) = &body {
            r = r.json(b);
        }
        let r = r.send().await.map_err(|e| hide(e.to_string()))?;
        let status = r.status();
        let wait = r.headers().get("retry-after").and_then(|v| v.to_str().ok()).map(String::from);
        let text = r.text().await.map_err(|e| hide(e.to_string()))?;
        let value = match serde_json::from_str::<Value>(&text) {
            Ok(v) => v,
            Err(_) if text.trim().is_empty() => Value::Null,
            Err(_) => Value::String(text), // Such as a DNS export.
        };
        if status.is_success() && value["success"] != Value::Bool(false) {
            return Ok(value);
        }
        if status.as_u16() == 429 {
            let wait = wait.map(|w| format!(" Try again in {w} seconds.")).unwrap_or_default();
            return Err(fail(format!("Too many requests.{wait}")));
        }
        let mut parts: Vec<String> = value["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| Some(format!("{} ({})", e["message"].as_str()?, e["code"])))
            .collect();
        if parts.is_empty() {
            parts.extend(value["message"].as_str().or(value["error"].as_str()).map(String::from));
            if let Some(fields) = value["errors"].as_object() {
                parts.extend(fields.iter().map(|(k, v)| format!("{k}: {v}")));
            }
        }
        Err(hide(format!("{status}. {}", parts.join(". ").chars().take(800).collect::<String>())))
    }
}

/// Operations that best match some words. Used by the assistant, so credentials stay out.
pub fn search(s: Service, words: &str) -> Vec<&'static Operation> {
    let words: Vec<String> = words.to_lowercase().split_whitespace().map(String::from).collect();
    let mut found: Vec<(usize, &Operation)> = s
        .operations()
        .iter()
        .filter(|o| !o.secret)
        .map(|o| {
            let title = format!("{} {}", o.title, o.group).to_lowercase();
            let rest = format!("{} {} {}", o.path, o.id, o.about.as_deref().unwrap_or("")).to_lowercase();
            let score = |w: &String| if title.contains(w) { 3 } else { usize::from(rest.contains(w)) };
            (words.iter().map(score).sum(), o)
        })
        .filter(|(n, _)| *n > 0)
        .collect();
    found.sort_by_key(|(n, o)| (std::cmp::Reverse(*n), o.path.len()));
    found.into_iter().map(|x| x.1).take(12).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn op(s: Service, method: &str, path: &str) -> &'static Operation {
        s.operations()
            .iter()
            .find(|o| o.method == method && o.path == path)
            .unwrap_or_else(|| panic!("{method} {path}"))
    }

    #[test]
    fn values_stay_in_their_place_in_the_address() {
        let o = op(Service::Hostinger, "GET", "/api/dns/v1/zones/{domain}");
        let at = |v: Value| address("https://x.test", o, v.as_object().unwrap()).map(|u| u.to_string());
        assert_eq!(at(json!({"domain": "a.com"})).unwrap(), "https://x.test/api/dns/v1/zones/a.com");
        assert_eq!(at(json!({"domain": "../b?c#d"})).unwrap(), "https://x.test/api/dns/v1/zones/..%2Fb%3Fc%23d");
        for bad in [
            json!({}),
            json!({"domain": ".."}),
            json!({"domain": ""}),
            json!({"domain": "a", "x": 1}),
            json!({"domain": "\t.."}),
            json!({"domain": ".\n."}),
            json!({"domain": " .. "}),
        ] {
            assert_eq!(at(bad).unwrap_err().code, Code::Invalid);
        }
        let o = op(Service::Github, "GET", "/repos/{owner}/{repo}/contents/{path}");
        let at = |path: &str, owner: &str| {
            address("https://x.test", o, json!({"owner": owner, "repo": "web", "path": path}).as_object().unwrap())
        };
        assert_eq!(at("", "ana").unwrap().path(), "/repos/ana/web/contents");
        assert_eq!(at("src/a b.rs", "ana").unwrap().path(), "/repos/ana/web/contents/src%2Fa%20b.rs");
        assert!(at("..", "ana").is_err() && at("", "").is_err());
        let o = op(Service::Github, "DELETE", "/repos/{owner}/{repo}/contents/{path}");
        let v = json!({"owner": "ana", "repo": "web", "path": ""});
        assert!(address("https://x.test", o, v.as_object().unwrap()).is_err());
        let o = op(Service::Cloudflare, "GET", "/zones");
        let u = address("https://x.test/v4", o, json!({"name": "a&b", "per_page": 50}).as_object().unwrap()).unwrap();
        assert_eq!(u.to_string(), "https://x.test/v4/zones?name=a%26b&per_page=50");
    }

    #[test]
    fn credentials_and_costly_operations_are_marked() {
        use Service::*;
        for (s, m, p) in [
            (Hostinger, "PUT", "/api/vps/v1/virtual-machines/{virtualMachineId}/root-password"),
            (Hostinger, "PUT", "/api/vps/v1/virtual-machines/{virtualMachineId}/panel-password"),
            (Hostinger, "POST", "/api/vps/v1/virtual-machines/{virtualMachineId}/recreate"),
            (Hostinger, "GET", "/api/domains/v1/portfolio/{domain}/auth-code"),
            (Cloudflare, "GET", "/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token"),
            (Cloudflare, "POST", "/accounts/{account_id}/cfd_tunnel/{tunnel_id}/management"),
            (Cloudflare, "GET", "/accounts/{account_id}/pages/projects/{project_name}/upload-token"),
            (Hostinger, "POST", "/api/hosting/v1/accounts/{username}/wordpress/{software}/login/links"),
            (Hostinger, "POST", "/api/hosting/v1/files/upload-urls"),
        ] {
            assert!(op(s, m, p).secret, "{p}");
        }
        for (s, m, p) in [
            (Hostinger, "POST", "/api/billing/v1/orders"),
            (Hostinger, "POST", "/api/domains/v1/portfolio"),
            (Hostinger, "POST", "/api/vps/v1/virtual-machines/{virtualMachineId}/stop"),
            (Hostinger, "POST", "/api/vps/v1/virtual-machines/{virtualMachineId}/snapshot/restore"),
            (Cloudflare, "DELETE", "/zones/{zone_id}"),
            (Cloudflare, "POST", "/accounts/{account_id}/registrar/registrations"),
            (Cloudflare, "POST", "/zones/{zone_id}/subscription"),
            (Cloudflare, "POST", "/accounts/{account_id}/members"),
            (Hostinger, "POST", "/api/gpu/v1/instances"),
            (Hostinger, "POST", "/api/managed-apps/v1/virtual-machines/{virtualMachineId}/move"),
            (Hostinger, "PUT", "/api/vps/v1/firewall/{firewallId}/rules"),
        ] {
            assert_eq!(op(s, m, p).risk, Risk::Danger, "{p}");
        }
        for s in [Hostinger, Cloudflare] {
            assert!(s.operations().iter().all(|o| o.risk != Risk::Read || o.method == "GET" || o.method == "POST"));
        }
        assert!(search(Hostinger, "root password auth-code").iter().all(|o| !o.secret));
        assert_eq!(search(Cloudflare, "create dns record")[0].path, "/zones/{zone_id}/dns_records");
    }

    #[test]
    fn credentials_and_serious_operations_of_github_are_marked() {
        use Service::Github;
        for (m, p) in [
            ("POST", "/repos/{owner}/{repo}/keys"),
            ("POST", "/repos/{owner}/{repo}/actions/runners/registration-token"),
            ("POST", "/orgs/{org}/actions/runners/generate-jitconfig"),
            ("PUT", "/repos/{owner}/{repo}/actions/secrets/{secret_name}"),
            ("PUT", "/repos/{owner}/{repo}/environments/{environment_name}/secrets/{secret_name}"),
            ("PUT", "/repos/{owner}/{repo}/dependabot/secrets/{secret_name}"),
            ("GET", "/repos/{owner}/{repo}/secret-scanning/alerts"),
            ("POST", "/repos/{owner}/{repo}/hooks"),
            ("PATCH", "/repos/{owner}/{repo}/hooks/{hook_id}/config"),
            ("GET", "/repos/{owner}/{repo}/hooks/{hook_id}/deliveries/{delivery_id}"),
            ("POST", "/user/keys"),
            ("POST", "/user/gpg_keys"),
            ("GET", "/feeds"),
        ] {
            assert!(op(Github, m, p).secret, "{m} {p}");
        }
        for (m, p) in [
            ("DELETE", "/repos/{owner}/{repo}"),
            ("PATCH", "/repos/{owner}/{repo}"),
            ("POST", "/repos/{owner}/{repo}/transfer"),
            ("PUT", "/repos/{owner}/{repo}/pulls/{pull_number}/merge"),
            ("POST", "/repos/{owner}/{repo}/merges"),
            ("POST", "/repos/{owner}/{repo}/merge-upstream"),
            ("PATCH", "/repos/{owner}/{repo}/git/refs/{ref}"),
            ("DELETE", "/repos/{owner}/{repo}/git/refs/{ref}"),
            ("DELETE", "/repos/{owner}/{repo}/contents/{path}"),
            ("PUT", "/repos/{owner}/{repo}/branches/{branch}/protection"),
            ("DELETE", "/repos/{owner}/{repo}/branches/{branch}/protection"),
            ("PUT", "/repos/{owner}/{repo}/rulesets/{ruleset_id}"),
            ("PUT", "/repos/{owner}/{repo}/collaborators/{username}"),
            ("PUT", "/repos/{owner}/{repo}/actions/permissions/workflow"),
            ("POST", "/repos/{owner}/{repo}/actions/runs/{run_id}/pending_deployments"),
            ("PUT", "/orgs/{org}/memberships/{username}"),
        ] {
            assert!(op(Github, m, p).risk == Risk::Danger && !op(Github, m, p).secret, "{m} {p}");
        }
        for (m, p, risk) in [
            ("GET", "/repos/{owner}/{repo}", Risk::Read),
            ("GET", "/repos/{owner}/{repo}/contents/{path}", Risk::Read),
            ("GET", "/repos/{owner}/{repo}/actions/jobs/{job_id}/logs", Risk::Read),
            ("POST", "/repos/{owner}/{repo}/issues", Risk::Change),
            ("PUT", "/repos/{owner}/{repo}/contents/{path}", Risk::Change),
            ("POST", "/repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches", Risk::Change),
        ] {
            assert!(op(Github, m, p).risk == risk && !op(Github, m, p).secret, "{m} {p}");
        }
        let all = Github.operations();
        for o in all.iter().filter(|o| o.risk == Risk::Read && o.method != "GET") {
            assert!(o.method == "POST", "{} {}", o.method, o.path);
        }
        assert!(all.iter().all(|o| o.method != "DELETE" || o.risk == Risk::Danger));
        for words in ["registration token runner", "webhook secret", "deploy key", "actions secret public key"] {
            assert!(search(Github, words).iter().all(|o| !o.secret), "{words}");
        }
        assert!(search(Github, "merge pull request").iter().any(|o| o.id == "pulls/merge"));
    }
}
