// One fetch of everything the views need. Shared by the app and the CLI.

use crate::analysis::{self, Finding, LinkCheck, Rules};
use crate::api::{AuditEvent, Client, Verify};
use crate::config::Settings;
use std::collections::HashMap;

pub struct Data {
    pub from: String,
    pub to: String,
    pub events: Vec<AuditEvent>,
    pub verify: Result<Verify, String>,
    pub names: HashMap<String, String>,
    /// (id, path, created_at)
    pub secrets: Vec<(String, String, String)>,
    pub vaults: usize,
}

pub const MAX_EVENTS: usize = 20_000;

pub fn fetch(c: &mut Client, days: i64) -> Result<Data, String> {
    let now = chrono::Utc::now();
    let from = (now - chrono::Duration::days(days)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let to = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let events = c.events(&from, MAX_EVENTS)?;
    // verify the same window the views show
    let verify = c.verify(&from, 10_000);
    let mut names = HashMap::new();
    let mut secrets = vec![];
    let mut vaults = 0;
    // names are nice to have, the log still works without them
    if let Ok(agents) = c.agents() {
        for a in agents {
            names.insert(a.id, format!("⚙ {}", a.name));
        }
    }
    if let Ok(vs) = c.vaults() {
        vaults = vs.len();
        for v in vs {
            names.insert(v.id.clone(), format!("vault {}", v.name));
            if let Ok(ss) = c.secrets(&v.id) {
                for s in ss {
                    names.insert(s.id.clone(), format!("{}/{}", v.name, s.path));
                    secrets.push((s.id, format!("{}/{}", v.name, s.path), s.created_at));
                }
            }
        }
    }
    for e in &events {
        if e.actor_type == "user" && !e.actor_id.is_empty() {
            names.entry(e.actor_id.clone()).or_insert_with(|| format!("👤 user {}", e.actor_id.chars().take(8).collect::<String>()));
        }
    }
    Ok(Data { from, to, events, verify, names, secrets, vaults })
}

impl Data {
    pub fn rules(s: &Settings) -> Rules {
        Rules { quiet_from: s.quiet_from, quiet_to: s.quiet_to, burst_count: s.burst_count.max(2), ..Rules::default() }
    }

    pub fn findings(&self, r: Rules) -> Vec<Finding> {
        analysis::findings(&self.events, &self.names, &self.secrets, r, chrono::Utc::now())
    }

    pub fn links(&self) -> Option<LinkCheck> {
        let v = self.verify.as_ref().ok()?;
        analysis::check_links(&self.events, &v.scheme.hash_field, &v.scheme.link_field)
    }

    pub fn name(&self, id: &str) -> String {
        self.names.get(id).cloned().unwrap_or_else(|| if id.is_empty() { "anonymous".into() } else { id.chars().take(8).collect() })
    }
}

impl Data {
    /// placeholder handed back when a fetch fails, so the client isn't lost
    pub fn empty() -> Self {
        Data { from: String::new(), to: String::new(), events: vec![], verify: Err(String::new()), names: HashMap::new(), secrets: vec![], vaults: 0 }
    }
}
