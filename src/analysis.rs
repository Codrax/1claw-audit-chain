// Turns a pile of audit events into something a human can read:
// per-hour heatmap, swimlanes, and a list of things that look off.
// All of it runs locally on the events we fetched.

use crate::api::{AuditEvent, Verify};
use chrono::{DateTime, Datelike, Local, Timelike, Utc};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Sev {
    High,
    Medium,
    Low,
}

impl Sev {
    pub fn label(self) -> &'static str {
        match self {
            Sev::High => "high",
            Sev::Medium => "medium",
            Sev::Low => "low",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub sev: Sev,
    pub kind: &'static str,
    pub title: String,
    pub detail: String,
    pub actor: String,
    pub at: String,
    pub events: Vec<String>,
}

#[derive(Clone, Copy)]
pub struct Rules {
    /// reads between these local hours count as "odd hours" (start inclusive, end exclusive)
    pub quiet_from: u32,
    pub quiet_to: u32,
    pub burst_count: usize,
    pub burst_secs: i64,
    /// how much history an actor needs before a new IP is interesting
    pub ip_history: usize,
    pub stale_days: i64,
}

impl Default for Rules {
    fn default() -> Self {
        Self { quiet_from: 0, quiet_to: 5, burst_count: 20, burst_secs: 10, ip_history: 5, stale_days: 90 }
    }
}

pub fn ts(e: &AuditEvent) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(&e.created_at).ok().map(|t| t.with_timezone(&Utc))
}

pub fn is_read(e: &AuditEvent) -> bool {
    let a = e.action.as_str();
    (a.contains("read") || a.contains("access")) && !is_denied(e)
}

pub fn is_denied(e: &AuditEvent) -> bool {
    let a = e.action.as_str();
    a.contains("denied") || a.contains("forbidden") || a.contains("fail")
}

pub fn is_destructive(e: &AuditEvent) -> bool {
    let a = e.action.as_str();
    a.ends_with(".delete") || a.ends_with(".deleted") || a.contains("rotate-key") || a.contains("disable")
}

/// the secret path an event is about, if it says
pub fn path_of(e: &AuditEvent) -> Option<String> {
    let d = e.details.as_ref()?;
    ["path", "secret_path", "key"].iter().find_map(|k| d.get(*k).and_then(|v| v.as_str()).map(str::to_string))
}

/// Run every detector. `names` maps actor ids to something readable,
/// `secrets` is (id, path, created_at) for the stale check.
pub fn findings(events: &[AuditEvent], names: &HashMap<String, String>, secrets: &[(String, String, String)], r: Rules, now: DateTime<Utc>) -> Vec<Finding> {
    let name = |id: &str| names.get(id).cloned().unwrap_or_else(|| if id.is_empty() { "anonymous".into() } else { id.chars().take(8).collect() });
    let mut asc: Vec<&AuditEvent> = events.iter().filter(|e| ts(e).is_some()).collect();
    asc.sort_by(|a, b| a.created_at.cmp(&b.created_at));
    let mut out = vec![];

    // denied attempts, grouped per actor
    let mut denied: HashMap<&str, Vec<&AuditEvent>> = HashMap::new();
    for e in asc.iter().filter(|e| is_denied(e)) {
        denied.entry(e.actor_id.as_str()).or_default().push(e);
    }
    for (actor, evs) in denied {
        let paths: HashSet<String> = evs.iter().filter_map(|e| path_of(e)).collect();
        let mut p: Vec<_> = paths.into_iter().collect();
        p.sort();
        out.push(Finding {
            sev: if evs.len() >= 5 { Sev::High } else { Sev::Medium },
            kind: "denied",
            title: format!("{} denied request{}", evs.len(), if evs.len() == 1 { "" } else { "s" }),
            detail: if p.is_empty() { "access to something it isn't allowed to touch".into() } else { format!("tried {}", p.join(", ")) },
            actor: name(actor),
            at: evs.last().unwrap().created_at.clone(),
            events: evs.iter().map(|e| e.id.clone()).collect(),
        });
    }

    // bursts: N reads by one actor inside the window
    let mut by_actor: HashMap<&str, Vec<&AuditEvent>> = HashMap::new();
    for e in asc.iter().filter(|e| is_read(e)) {
        by_actor.entry(e.actor_id.as_str()).or_default().push(e);
    }
    for (actor, evs) in &by_actor {
        let mut i = 0;
        let mut j = 0;
        while j < evs.len() {
            let tj = ts(evs[j]).unwrap();
            while (tj - ts(evs[i]).unwrap()).num_seconds() > r.burst_secs {
                i += 1;
            }
            if j + 1 - i >= r.burst_count {
                // grow to the end of the burst so it's reported once
                let mut k = j;
                while k + 1 < evs.len() && (ts(evs[k + 1]).unwrap() - ts(evs[i]).unwrap()).num_seconds() <= r.burst_secs * 3 {
                    k += 1;
                }
                let n = k + 1 - i;
                let ips: HashSet<&str> = evs[i..=k].iter().filter_map(|e| e.ip_address.as_deref()).collect();
                let secs = (ts(evs[k]).unwrap() - ts(evs[i]).unwrap()).num_seconds().max(1);
                out.push(Finding {
                    sev: Sev::High,
                    kind: "burst",
                    title: format!("{n} reads in {secs} s"),
                    detail: format!("from {}", ips.into_iter().collect::<Vec<_>>().join(", ")),
                    actor: name(actor),
                    at: evs[i].created_at.clone(),
                    events: evs[i..=k].iter().map(|e| e.id.clone()).collect(),
                });
                j = k + 1;
                i = j;
                continue;
            }
            j += 1;
        }
    }

    // new IP for an actor that has a history
    let mut seen: HashMap<&str, (usize, HashSet<&str>)> = HashMap::new();
    let mut new_ip: HashMap<(&str, &str), &AuditEvent> = HashMap::new();
    for e in &asc {
        let Some(ip) = e.ip_address.as_deref() else { continue };
        let s = seen.entry(e.actor_id.as_str()).or_default();
        if s.0 >= r.ip_history && !s.1.contains(ip) {
            new_ip.entry((e.actor_id.as_str(), ip)).or_insert(e);
        }
        s.0 += 1;
        s.1.insert(ip);
    }
    for ((actor, ip), e) in new_ip {
        let n = asc.iter().filter(|x| x.actor_id == actor && x.ip_address.as_deref() == Some(ip)).count();
        out.push(Finding {
            sev: if e.actor_type == "agent" { Sev::High } else { Sev::Medium },
            kind: "new-ip",
            title: format!("new IP {ip}"),
            detail: format!("{n} event{} from an address this {} never used before", if n == 1 { "" } else { "s" }, if e.actor_type.is_empty() { "actor" } else { &e.actor_type }),
            actor: name(actor),
            at: e.created_at.clone(),
            events: vec![e.id.clone()],
        });
    }

    // odd hours, one finding per actor per night
    let mut nights: HashMap<(&str, String), Vec<&AuditEvent>> = HashMap::new();
    for e in asc.iter().filter(|e| is_read(e)) {
        let l = ts(e).unwrap().with_timezone(&Local);
        let h = l.hour();
        let quiet = if r.quiet_from <= r.quiet_to { h >= r.quiet_from && h < r.quiet_to } else { h >= r.quiet_from || h < r.quiet_to };
        if quiet {
            nights.entry((e.actor_id.as_str(), l.format("%Y-%m-%d").to_string())).or_default().push(e);
        }
    }
    // one night is odd, the same thing every night is a cron job
    let mut per_actor: HashMap<&str, Vec<(String, Vec<&AuditEvent>)>> = HashMap::new();
    for ((actor, day), evs) in nights {
        per_actor.entry(actor).or_default().push((day, evs));
    }
    for (actor, mut list) in per_actor {
        list.sort_by(|a, b| a.0.cmp(&b.0));
        if list.len() >= 3 {
            let t = ts(list[0].1[0]).unwrap().with_timezone(&Local).format("%H:%M");
            out.push(Finding {
                sev: Sev::Low,
                kind: "odd-hours",
                title: format!("night reads on {} nights", list.len()),
                detail: format!("around {t} each time, looks like a scheduled job"),
                actor: name(actor),
                at: list.last().unwrap().1[0].created_at.clone(),
                events: list.iter().flat_map(|(_, e)| e.iter().map(|e| e.id.clone())).collect(),
            });
            continue;
        }
        for (day, evs) in list {
            let t = ts(evs[0]).unwrap().with_timezone(&Local).format("%H:%M");
            out.push(Finding {
                sev: Sev::Medium,
                kind: "odd-hours",
                title: format!("{} read{} at {t}", evs.len(), if evs.len() == 1 { "" } else { "s" }),
                detail: format!("between {:02}:00 and {:02}:00 on {day}", r.quiet_from, r.quiet_to),
                actor: name(actor),
                at: evs[0].created_at.clone(),
                events: evs.iter().map(|e| e.id.clone()).collect(),
            });
        }
    }

    // destructive stuff is worth a look even if it was fine
    for e in asc.iter().filter(|e| is_destructive(e)) {
        out.push(Finding {
            sev: Sev::Low,
            kind: "change",
            title: e.action.clone(),
            detail: path_of(e).unwrap_or_else(|| e.resource_id.chars().take(12).collect()),
            actor: name(&e.actor_id),
            at: e.created_at.clone(),
            events: vec![e.id.clone()],
        });
    }

    // secrets nobody read for a long time: probably safe to delete or rotate
    let read_ids: HashSet<&str> = asc.iter().filter(|e| is_read(e)).map(|e| e.resource_id.as_str()).collect();
    let read_paths: HashSet<String> = asc.iter().filter(|e| is_read(e)).filter_map(|e| path_of(e)).collect();
    let old: Vec<&(String, String, String)> = secrets
        .iter()
        .filter(|(id, path, created)| {
            let aged = DateTime::parse_from_rfc3339(created).is_ok_and(|c| (now - c.with_timezone(&Utc)).num_days() >= r.stale_days);
            aged && !read_ids.contains(id.as_str()) && !read_paths.contains(path)
        })
        .collect();
    if !old.is_empty() {
        let names: Vec<&str> = old.iter().map(|s| s.1.as_str()).take(6).collect();
        out.push(Finding {
            sev: Sev::Low,
            kind: "stale",
            title: format!("{} secret{} not read in the loaded window", old.len(), if old.len() == 1 { "" } else { "s" }),
            detail: format!("older than {} days: {}{}", r.stale_days, names.join(", "), if old.len() > 6 { ", ..." } else { "" }),
            actor: "-".into(),
            at: String::new(),
            events: vec![],
        });
    }

    out.sort_by(|a, b| a.sev.cmp(&b.sev).then(b.at.cmp(&a.at)));
    out
}

/// events per (weekday, hour), local time. Monday = 0.
pub fn heatmap(events: &[AuditEvent]) -> [[u32; 24]; 7] {
    let mut m = [[0u32; 24]; 7];
    for e in events {
        if let Some(t) = ts(e) {
            let l = t.with_timezone(&Local);
            m[l.weekday().num_days_from_monday() as usize][l.hour() as usize] += 1;
        }
    }
    m
}

#[derive(Debug, PartialEq)]
pub struct LinkCheck {
    pub checked: usize,
    pub broken_at: Option<String>,
}

fn field<'a>(e: &'a AuditEvent, name: &str) -> Option<&'a str> {
    e.extra
        .get(name)
        .or_else(|| e.details.as_ref().and_then(|d| d.get(name)))
        .and_then(|v| v.as_str())
}

/// Second opinion on the chain: each event's link field should equal the
/// previous event's hash. We can't recompute the HMAC (that needs 1Claw's
/// key) but we can see if the links line up. None if the events don't carry
/// the fields.
pub fn check_links(events: &[AuditEvent], hash_field: &str, link_field: &str) -> Option<LinkCheck> {
    if hash_field.is_empty() || link_field.is_empty() {
        return None;
    }
    let mut asc: Vec<&AuditEvent> = events.iter().filter(|e| field(e, hash_field).is_some()).collect();
    if asc.len() < 2 {
        return None;
    }
    asc.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    let mut checked = 0;
    for w in asc.windows(2) {
        let (prev, cur) = (w[0], w[1]);
        checked += 1;
        if field(cur, link_field) != field(prev, hash_field) {
            return Some(LinkCheck { checked, broken_at: Some(cur.id.clone()) });
        }
    }
    Some(LinkCheck { checked, broken_at: None })
}

pub struct ReportInput<'a> {
    pub org: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub verify: Option<&'a Verify>,
    pub links: Option<&'a LinkCheck>,
    pub events: &'a [AuditEvent],
    pub findings: &'a [Finding],
    pub names: &'a HashMap<String, String>,
}

/// Markdown compliance report. Plain enough to paste into a ticket or PDF it.
pub fn report(r: &ReportInput) -> String {
    let mut s = String::new();
    let p = |s: &mut String, t: &str| {
        s.push_str(t);
        s.push('\n');
    };
    p(&mut s, "# 1Claw audit report");
    p(&mut s, "");
    p(&mut s, &format!("- **Org / key:** {}", r.org));
    p(&mut s, &format!("- **Period:** {} to {}", r.from, r.to));
    p(&mut s, &format!("- **Generated:** {} by audit-chain", Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)));
    p(&mut s, "");
    p(&mut s, "## Integrity");
    p(&mut s, "");
    match r.verify {
        Some(v) if v.chain_valid => p(&mut s, &format!("✅ **Hash chain valid.** {} of {} events verified ({}).", v.events_verified, v.events_checked, v.scheme.algorithm)),
        Some(v) => p(&mut s, &format!("❌ **Hash chain broken** at event `{}`. {} of {} events verified.", v.broken_at_event_id.as_deref().unwrap_or("?"), v.events_verified, v.events_checked)),
        None => p(&mut s, "Chain not verified."),
    }
    if let Some(l) = r.links {
        match &l.broken_at {
            None => p(&mut s, &format!("\nLocal link check: {} consecutive links match.", l.checked)),
            Some(id) => p(&mut s, &format!("\nLocal link check: link mismatch at `{id}` after {} links.", l.checked)),
        }
    }
    p(&mut s, "");
    p(&mut s, "## Activity");
    p(&mut s, "");
    let reads = r.events.iter().filter(|e| is_read(e)).count();
    let denied = r.events.iter().filter(|e| is_denied(e)).count();
    let actors: HashSet<&str> = r.events.iter().map(|e| e.actor_id.as_str()).collect();
    p(&mut s, "| events | reads | denied | actors |");
    p(&mut s, "|---|---|---|---|");
    p(&mut s, &format!("| {} | {reads} | {denied} | {} |", r.events.len(), actors.len()));
    p(&mut s, "");
    let mut per: HashMap<&str, (usize, usize)> = HashMap::new();
    for e in r.events {
        let x = per.entry(e.actor_id.as_str()).or_default();
        x.0 += 1;
        if is_denied(e) {
            x.1 += 1;
        }
    }
    let mut per: Vec<_> = per.into_iter().collect();
    per.sort_by(|a, b| b.1.0.cmp(&a.1.0));
    p(&mut s, "| actor | events | denied |");
    p(&mut s, "|---|---|---|");
    for (a, (n, d)) in per.iter().take(20) {
        let nm = r.names.get(*a).cloned().unwrap_or_else(|| a.to_string());
        p(&mut s, &format!("| {nm} | {n} | {d} |"));
    }
    p(&mut s, "");
    p(&mut s, "## Findings");
    p(&mut s, "");
    if r.findings.is_empty() {
        p(&mut s, "Nothing unusual.");
    } else {
        p(&mut s, "| severity | what | who | when | detail |");
        p(&mut s, "|---|---|---|---|---|");
        for f in r.findings {
            p(&mut s, &format!("| {} | {} | {} | {} | {} |", f.sev.label(), f.title, f.actor, f.at, f.detail.replace('|', "/")));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(id: &str, action: &str, actor: &str, ip: &str, t: DateTime<Utc>) -> AuditEvent {
        AuditEvent {
            id: id.into(),
            action: action.into(),
            actor_id: actor.into(),
            actor_type: "agent".into(),
            ip_address: Some(ip.into()),
            created_at: t.to_rfc3339(),
            details: Some(json!({ "path": "stripe/key" })),
            ..Default::default()
        }
    }

    #[test]
    fn finds_burst_and_new_ip() {
        // noon local, so the odd-hours rule stays out of it
        let base = Local::now().date_naive().and_hms_opt(12, 0, 0).unwrap().and_local_timezone(Local).unwrap().with_timezone(&Utc);
        let mut v = vec![];
        for i in 0..6 {
            v.push(ev(&format!("a{i}"), "secret.read", "bot", "10.0.0.4", base + chrono::Duration::minutes(i)));
        }
        for i in 0..25 {
            v.push(ev(&format!("b{i}"), "secret.read", "bot", "203.0.113.9", base + chrono::Duration::minutes(30) + chrono::Duration::milliseconds(300 * i)));
        }
        let f = findings(&v, &HashMap::new(), &[], Rules::default(), base);
        assert!(f.iter().any(|f| f.kind == "burst" && f.title.starts_with("25 reads")), "{f:?}");
        assert!(f.iter().any(|f| f.kind == "new-ip" && f.title.contains("203.0.113.9")));
        assert!(!f.iter().any(|f| f.kind == "odd-hours"));
    }

    #[test]
    fn denied_and_stale() {
        let now = Utc::now();
        let v = vec![ev("1", "secret.read_denied", "bot", "1.1.1.1", now), ev("2", "secret.read", "bot", "1.1.1.1", now)];
        let secrets = vec![
            ("s1".to_string(), "stripe/key".to_string(), "2020-01-01T00:00:00Z".to_string()),
            ("s2".to_string(), "old/thing".to_string(), "2020-01-01T00:00:00Z".to_string()),
        ];
        let f = findings(&v, &HashMap::new(), &secrets, Rules::default(), now);
        assert!(f.iter().any(|f| f.kind == "denied"));
        let stale = f.iter().find(|f| f.kind == "stale").unwrap();
        assert!(stale.detail.contains("old/thing") && !stale.detail.contains("stripe/key"));
    }

    #[test]
    fn link_check() {
        let now = Utc::now();
        let mut v: Vec<AuditEvent> = (0..4).map(|i| ev(&format!("{i}"), "secret.read", "x", "1", now + chrono::Duration::seconds(i))).collect();
        for (i, e) in v.iter_mut().enumerate() {
            e.extra.insert("integrity_hash".into(), json!(format!("h{i}")));
            if i > 0 {
                e.extra.insert("prev_hash".into(), json!(format!("h{}", i - 1)));
            }
        }
        assert_eq!(check_links(&v, "integrity_hash", "prev_hash"), Some(LinkCheck { checked: 3, broken_at: None }));
        v[2].extra.insert("prev_hash".into(), json!("tampered"));
        assert_eq!(check_links(&v, "integrity_hash", "prev_hash").unwrap().broken_at.as_deref(), Some("2"));
        assert_eq!(check_links(&v, "", "prev_hash"), None);
    }

    #[test]
    fn heatmap_counts() {
        let now = Utc::now();
        let v = vec![ev("1", "a", "x", "1", now), ev("2", "a", "x", "1", now)];
        let m = heatmap(&v);
        assert_eq!(m.iter().flatten().sum::<u32>(), 2);
    }
}
