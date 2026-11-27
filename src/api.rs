// Read-only client for what audit-chain needs: the audit log, its chain
// verification, and vault/secret/agent names to make the log readable.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const DEFAULT_BASE_URL: &str = "https://api.1claw.co";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum KeyKind {
    User,
    Agent,
}

#[derive(Clone, Debug)]
pub struct Credentials {
    pub base_url: String,
    pub kind: KeyKind,
    pub api_key: String,
}

#[derive(Deserialize, Debug, Clone)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Vault {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct SecretMeta {
    pub id: String,
    pub path: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Agent {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
pub struct AuditEvent {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub actor_id: String,
    #[serde(default)]
    pub actor_type: String,
    #[serde(default)]
    pub resource_type: String,
    #[serde(default)]
    pub resource_id: String,
    #[serde(default)]
    pub details: Option<Value>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub created_at: String,
    /// anything else, e.g. the integrity hash fields named in the verify scheme
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
pub struct Scheme {
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub chain_structure: String,
    #[serde(default)]
    pub hash_field: String,
    #[serde(default)]
    pub link_field: String,
    #[serde(default)]
    pub documentation: String,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
pub struct Verify {
    pub chain_valid: bool,
    #[serde(default)]
    pub events_verified: i64,
    #[serde(default)]
    pub events_checked: i64,
    #[serde(default)]
    pub broken_at_event_id: Option<String>,
    #[serde(default)]
    pub scheme: Scheme,
}

pub struct Client {
    http: reqwest::blocking::Client,
    creds: Credentials,
    token: Option<(String, Instant)>,
}

fn http() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("audit-chain/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client")
}

impl Client {
    pub fn new(creds: Credentials) -> Self {
        Self { http: http(), creds, token: None }
    }

        fn url(&self, path: &str) -> String {
        format!("{}{}", self.creds.base_url.trim_end_matches('/'), path)
    }

    pub fn login(&mut self) -> Result<(), String> {
        let endpoint = match self.creds.kind {
            KeyKind::User => "/v1/auth/api-key-token",
            KeyKind::Agent => "/v1/auth/agent-token",
        };
        let resp = self
            .http
            .post(self.url(endpoint))
            .json(&json!({ "api_key": self.creds.api_key }))
            .send()
            .map_err(|e| format!("network error: {e}"))?;
        let tok: TokenResponse = read_json(resp)?;
        let ttl = tok.expires_in.unwrap_or(900).saturating_sub(30).max(30);
        self.token = Some((tok.access_token, Instant::now() + Duration::from_secs(ttl)));
        Ok(())
    }

    fn bearer(&mut self) -> Result<String, String> {
        match &self.token {
            Some((t, exp)) if Instant::now() < *exp => Ok(t.clone()),
            _ => {
                self.login()?;
                Ok(self.token.as_ref().unwrap().0.clone())
            }
        }
    }

    fn send(&mut self, method: reqwest::Method, path: &str, body: Option<&Value>) -> Result<reqwest::blocking::Response, String> {
        for attempt in 0..2 {
            let token = self.bearer()?;
            let mut req = self.http.request(method.clone(), self.url(path)).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(b);
            }
            let resp = req.send().map_err(|e| format!("network error: {e}"))?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                self.token = None;
                continue;
            }
            return Ok(resp);
        }
        unreachable!()
    }

    fn get<T: for<'de> Deserialize<'de>>(&mut self, path: &str) -> Result<T, String> {
        let r = self.send(reqwest::Method::GET, path, None)?;
        read_json(r)
    }
    pub fn vaults(&mut self) -> Result<Vec<Vault>, String> {
        #[derive(Deserialize)]
        struct R {
            #[serde(default)]
            vaults: Vec<Vault>,
        }
        Ok(self.get::<R>("/v1/vaults")?.vaults)
    }

    pub fn secrets(&mut self, vault_id: &str) -> Result<Vec<SecretMeta>, String> {
        #[derive(Deserialize)]
        struct R {
            #[serde(default)]
            secrets: Vec<SecretMeta>,
        }
        Ok(self.get::<R>(&format!("/v1/vaults/{}/secrets", enc(vault_id)))?.secrets)
    }

    pub fn agents(&mut self) -> Result<Vec<Agent>, String> {
        #[derive(Deserialize)]
        struct R {
            #[serde(default)]
            agents: Vec<Agent>,
        }
        Ok(self.get::<R>("/v1/agents")?.agents)
    }

    /// Everything since `from`, newest first, paging until it runs out (or hits `max`).
    pub fn events(&mut self, from: &str, max: usize) -> Result<Vec<AuditEvent>, String> {
        #[derive(Deserialize)]
        struct R {
            #[serde(default)]
            events: Vec<AuditEvent>,
        }
        const PAGE: usize = 500;
        let mut out = vec![];
        loop {
            let q = format!("/v1/audit/events?from={}&limit={PAGE}&offset={}", enc(from), out.len());
            let page = self.get::<R>(&q)?.events;
            let n = page.len();
            out.extend(page);
            if n < PAGE || out.len() >= max {
                break;
            }
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(out)
    }

    pub fn verify(&mut self, from: &str, limit: u32) -> Result<Verify, String> {
        self.get(&format!("/v1/audit/verify?from={}&limit={limit}", enc(from)))
    }
}

fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

fn enc_path(p: &str) -> String {
    p.split('/').map(enc).collect::<Vec<_>>().join("/")
}

fn check(resp: reqwest::blocking::Response) -> Result<reqwest::blocking::Response, String> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let text = resp.text().unwrap_or_default();
    let msg = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| {
            ["detail", "title", "error", "message"]
                .iter()
                .find_map(|k| v.get(*k).and_then(|m| m.as_str().map(str::to_string)))
        })
        .unwrap_or_else(|| text.chars().take(200).collect());
    Err(format!("{} {}", status.as_u16(), msg).trim().to_string())
}

fn read_json<T: for<'de> Deserialize<'de>>(resp: reqwest::blocking::Response) -> Result<T, String> {
    check(resp)?.json::<T>().map_err(|e| format!("bad response: {e}"))
}
