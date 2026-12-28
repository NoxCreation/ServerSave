//! Client for services compatible with the OpenAI chat completions API.
use crate::error::{AppError, Code, Result};
use futures_util::StreamExt;
use reqwest::{redirect::Policy, Client, RequestBuilder, Response, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{net::IpAddr, time::Duration};

/// Amounts are text, as the service sends them.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Balance {
    /// Whether it is enough to keep using the service.
    pub is_available: bool,
    #[serde(default)]
    pub balance_infos: Vec<Amount>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Amount {
    pub currency: String,
    pub total_balance: String,
    #[serde(default)]
    pub granted_balance: String,
    #[serde(default)]
    pub topped_up_balance: String,
}

pub struct Provider {
    base: Url,
    key: Option<String>,
    http: Client,
}

fn fail(detail: impl Into<String>) -> AppError {
    AppError::new(Code::Ai, detail)
}

/// Accepts the base URL or the full address of the chat endpoint.
pub fn parse_url(url: &str) -> Result<Url> {
    let invalid = |m: &str| AppError::new(Code::Invalid, m);
    let text = url.trim().trim_end_matches('/').trim_end_matches("/chat/completions").trim_end_matches('/');
    let u = Url::parse(text).map_err(|_| invalid("The URL must look like https://api.deepseek.com"))?;
    let host = u.host_str().unwrap_or("");
    let nearby = match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_loopback() || a.is_private(),
        Ok(IpAddr::V6(a)) => a.is_loopback(),
        Err(_) => host == "localhost",
    };
    if !(u.scheme() == "https" || u.scheme() == "http" && nearby) {
        return Err(invalid("The URL must start with https://. Only local services can use http://"));
    }
    if u.query().is_some() || !u.username().is_empty() {
        return Err(invalid("Write the URL without parameters or user"));
    }
    Ok(u)
}

impl Provider {
    pub fn new(url: &str, key: Option<String>) -> Result<Self> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(20))
            // Between pieces of the answer. Reasoning models can stay silent for a while.
            .read_timeout(Duration::from_secs(180))
            // The key must not travel to an address the user did not write.
            .redirect(Policy::none())
            .build()
            .map_err(|e| fail(e.to_string()))?;
        Ok(Self { base: parse_url(url)?, key: key.filter(|k| !k.is_empty()), http })
    }

    fn at(&self, path: &str) -> String {
        format!("{}/{path}", self.base.as_str().trim_end_matches('/'))
    }

    async fn send(&self, r: RequestBuilder) -> Result<Response> {
        let r = if let Some(k) = &self.key { r.bearer_auth(k) } else { r };
        let r = r.send().await.map_err(|e| self.lost(e))?;
        if r.status().is_success() {
            return Ok(r);
        }
        let status = r.status();
        let body = r.text().await.unwrap_or_default();
        let message = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v.pointer("/error/message").or(v.get("message")).and_then(Value::as_str).map(String::from))
            .unwrap_or(body);
        Err(self.hide(format!("{status}. {}", message.chars().take(500).collect::<String>())))
    }

    /// Some services repeat the key in their error messages.
    fn hide(&self, text: String) -> AppError {
        fail(match &self.key {
            Some(k) => text.replace(k.as_str(), super::safety::MASK),
            None => text,
        })
    }

    fn lost(&self, e: reqwest::Error) -> AppError {
        let mut text = e.to_string();
        let mut source = std::error::Error::source(&e);
        while let Some(s) = source {
            text = format!("{text}: {s}");
            source = s.source();
        }
        self.hide(text)
    }

    pub async fn models(&self) -> Result<Vec<String>> {
        let r = self.send(self.http.get(self.at("models")).timeout(Duration::from_secs(30))).await?;
        let v: Value = r.json().await.map_err(|e| self.lost(e))?;
        let list = v["data"].as_array().ok_or_else(|| fail("The service did not return its list of models"))?;
        let mut ids: Vec<String> = list.iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
        ids.sort();
        Ok(ids)
    }

    /// What is left in a DeepSeek account. Nothing with other services, which have no such address.
    pub async fn balance(&self) -> Result<Option<Balance>> {
        if self.base.host_str() != Some("api.deepseek.com") {
            return Ok(None);
        }
        let mut url = self.base.clone();
        // It is beside the API and not inside, so an address that ends in /v1 works too.
        url.set_path("/user/balance");
        self.read_balance(url).await.map(Some)
    }

    async fn read_balance(&self, url: Url) -> Result<Balance> {
        let r = self.send(self.http.get(url).timeout(Duration::from_secs(30))).await?;
        r.json().await.map_err(|e| self.lost(e))
    }

    /// Returns the complete assistant message; `on_text` receives the visible text as it arrives.
    pub async fn chat(
        &self,
        model: &str,
        messages: &[Value],
        tools: &Value,
        mut on_text: impl FnMut(&str),
    ) -> Result<Value> {
        let body = json!({ "model": model, "messages": messages, "tools": tools, "stream": true });
        let r = self.send(self.http.post(self.at("chat/completions")).json(&body)).await?;
        let mut answer = Answer::default();
        let mut buf = Vec::new();
        let mut stream = r.bytes_stream();
        while let Some(piece) = stream.next().await {
            buf.extend_from_slice(&piece.map_err(|e| self.lost(e))?);
            // Whole lines only: a piece can end in the middle of a character.
            while let Some(n) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=n).collect();
                answer.line(&String::from_utf8_lossy(&line), &mut on_text).map_err(|e| self.hide(e.detail))?;
            }
            if buf.len() > 16 * 1024 * 1024 {
                return Err(fail("The answer is too large"));
            }
        }
        answer.line(&String::from_utf8_lossy(&buf), &mut on_text).map_err(|e| self.hide(e.detail))?;
        answer.finish()
    }
}

#[derive(Default)]
struct Answer {
    content: String,
    /// DeepSeek refuses later requests that do not send this back.
    reasoning: Option<String>,
    /// Identifier, name and arguments.
    calls: Vec<(String, String, String)>,
    finish: Option<String>,
}

impl Answer {
    fn line(&mut self, line: &str, on_text: &mut impl FnMut(&str)) -> Result<()> {
        let Some(data) = line.trim().strip_prefix("data:").map(str::trim) else { return Ok(()) };
        if data == "[DONE]" {
            self.finish.get_or_insert_with(|| "stop".into());
            return Ok(());
        }
        let v: Value = serde_json::from_str(data).map_err(|e| fail(format!("Unexpected answer: {e}")))?;
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            return Err(fail(e["message"].as_str().map_or_else(|| e.to_string(), String::from)));
        }
        let choice = &v["choices"][0];
        let d = &choice["delta"];
        if let Some(t) = d["content"].as_str().filter(|t| !t.is_empty()) {
            self.content.push_str(t);
            on_text(t);
        }
        if let Some(t) = d["reasoning_content"].as_str() {
            self.reasoning.get_or_insert_default().push_str(t);
        }
        for c in d["tool_calls"].as_array().into_iter().flatten() {
            let i = c["index"].as_u64().unwrap_or(0) as usize;
            if i >= 64 {
                return Err(fail("Too many actions in one answer"));
            }
            if self.calls.len() <= i {
                self.calls.resize_with(i + 1, Default::default);
            }
            let (id, name, args) = &mut self.calls[i];
            for (to, from) in [(id, &c["id"]), (name, &c["function"]["name"])] {
                if let Some(s) = from.as_str().filter(|s| !s.is_empty()) {
                    *to = s.into();
                }
            }
            args.push_str(c["function"]["arguments"].as_str().unwrap_or(""));
        }
        if let Some(f) = choice["finish_reason"].as_str() {
            self.finish = Some(f.into());
        }
        Ok(())
    }

    fn finish(self) -> Result<Value> {
        match self.finish.as_deref() {
            None => return Err(fail("The connection was lost in the middle of the answer")),
            Some(f @ ("insufficient_system_resource" | "aborted" | "content_filter")) => {
                return Err(fail(format!("The service stopped the answer ({f})")))
            }
            _ => {}
        }
        let mut m = Map::new();
        m.insert("role".into(), json!("assistant"));
        m.insert("content".into(), json!(self.content));
        if let Some(r) = self.reasoning {
            m.insert("reasoning_content".into(), json!(r));
        }
        let calls: Vec<Value> = self
            .calls
            .into_iter()
            .filter(|c| !c.1.is_empty())
            .map(|(_, name, args)| {
                // An approval names one call, so a service that repeats identifiers must not decide them.
                let id = uuid::Uuid::new_v4().simple().to_string();
                // Written again so the user sees exactly what runs, whatever the original form was.
                let args = serde_json::from_str::<Map<String, Value>>(&args).unwrap_or_default();
                let args = Value::Object(args).to_string();
                json!({ "id": id, "type": "function", "function": { "name": name, "arguments": args } })
            })
            .collect();
        if calls.is_empty() && self.content.is_empty() {
            return Err(fail("The service returned an empty answer"));
        }
        if !calls.is_empty() {
            m.insert("tool_calls".into(), json!(calls));
        }
        Ok(m.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_completed_and_keys_never_travel_unencrypted() {
        for u in
            ["https://api.deepseek.com", "https://api.deepseek.com/", " https://api.deepseek.com/chat/completions "]
        {
            let p = Provider::new(u, None).unwrap();
            assert_eq!(p.at("chat/completions"), "https://api.deepseek.com/chat/completions");
        }
        let local = Provider::new("http://localhost:11434/v1", None).unwrap();
        assert_eq!(local.at("models"), "http://localhost:11434/v1/models");
        for u in ["http://api.deepseek.com", "api.deepseek.com", "ftp://x", "https://x/v1?key=1", "https://a:b@x", ""] {
            assert_eq!(parse_url(u).unwrap_err().code, Code::Invalid, "{u}");
        }
    }

    #[tokio::test]
    async fn reads_what_is_left_in_deepseek() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let web = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", web.local_addr().unwrap());
        let asked = tokio::spawn(async move {
            let (mut c, _) = web.accept().await.unwrap();
            let mut b = [0; 2048];
            let n = c.read(&mut b).await.unwrap();
            let body = r#"{"is_available":true,"balance_infos":[{"currency":"USD","total_balance":"12.50","granted_balance":"2.50","topped_up_balance":"10.00"}]}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            c.write_all(format!("{head}{body}").as_bytes()).await.unwrap();
            String::from_utf8_lossy(&b[..n]).to_string()
        });
        let other = Provider::new(&url, Some("sk-x".into())).unwrap();
        // The key of another service is never sent to an address that only DeepSeek has.
        assert_eq!(other.balance().await.unwrap(), None);
        let got = other.read_balance(Url::parse(&format!("{url}/user/balance")).unwrap()).await.unwrap();
        assert!(got.is_available && got.balance_infos[0].total_balance == "12.50");
        let asked = asked.await.unwrap().to_lowercase();
        assert!(asked.starts_with("get /user/balance ") && asked.contains("authorization: bearer sk-x"));
    }
}
