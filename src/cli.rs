// Headless mode, meant for cron / CI:
//
//   audit-chain verify [--days N]      exit 0 valid, 2 broken
//   audit-chain report [--days N]      markdown on stdout
//   audit-chain findings [--days N]    exit 1 if anything high severity

use crate::analysis::{self, ReportInput, Sev};
use crate::api::{Client, Credentials, KeyKind};
use crate::config::Settings;
use crate::data::{Data, fetch};

const HELP: &str = "audit-chain: verify and read your 1Claw audit log

usage:
  audit-chain                        open the app
  audit-chain verify [--days N]      check the hash chain (exit 2 if broken)
  audit-chain findings [--days N]    list anomalies (exit 1 if any are high)
  audit-chain report [--days N]      markdown compliance report on stdout

Uses ONECLAW_API_KEY, or the key saved with 'remember me'. --days defaults to 7.";

fn fail(e: &str) -> i32 {
    eprintln!("audit-chain: {e}");
    1
}

pub fn run(args: &[String]) -> Option<i32> {
    let cmd = args.get(1)?.as_str();
    if matches!(cmd, "-h" | "--help" | "help") {
        println!("{HELP}");
        return Some(0);
    }
    if !matches!(cmd, "verify" | "report" | "findings") {
        return None;
    }
    let s = Settings::load();
    let days = args.iter().position(|a| a == "--days").and_then(|i| args.get(i + 1)).and_then(|d| d.parse().ok()).unwrap_or(s.days);
    let Some(key) = std::env::var("ONECLAW_API_KEY").ok().filter(|k| !k.trim().is_empty()).or_else(|| (!s.api_key.is_empty()).then(|| s.api_key.clone())) else {
        return Some(fail("no api key: set ONECLAW_API_KEY or use 'remember me' in the app"));
    };
    let mut c = Client::new(Credentials {
        base_url: std::env::var("ONECLAW_BASE_URL").unwrap_or_else(|_| s.base_url.clone()),
        kind: if key.starts_with("ocv_") { KeyKind::Agent } else { KeyKind::User },
        api_key: key.trim().to_string(),
    });
    let d = match c.login().and_then(|_| fetch(&mut c, days)) {
        Ok(d) => d,
        Err(e) => return Some(fail(&e)),
    };
    Some(match cmd {
        "verify" => match &d.verify {
            Ok(v) if v.chain_valid => {
                println!("✔ chain valid: {}/{} events verified ({}), last {days} days", v.events_verified, v.events_checked, v.scheme.algorithm);
                0
            }
            Ok(v) => {
                println!("✘ chain BROKEN at event {}: {}/{} verified", v.broken_at_event_id.as_deref().unwrap_or("?"), v.events_verified, v.events_checked);
                2
            }
            Err(e) => fail(&format!("verify failed: {e}")),
        },
        "findings" => {
            let f = d.findings(Data::rules(&s));
            for x in &f {
                println!("{:<6} {:<10} {:<22} {:<28} {}", x.sev.label(), x.kind, x.actor, x.title, x.detail);
            }
            if f.is_empty() {
                println!("nothing unusual in {} events", d.events.len());
            }
            i32::from(f.iter().any(|x| x.sev == Sev::High))
        }
        _ => {
            let f = d.findings(Data::rules(&s));
            let links = d.links();
            print!(
                "{}",
                analysis::report(&ReportInput {
                    org: &format!("{} vaults", d.vaults),
                    from: &d.from,
                    to: &d.to,
                    verify: d.verify.as_ref().ok(),
                    links: links.as_ref(),
                    events: &d.events,
                    findings: &f,
                    names: &d.names,
                })
            );
            0
        }
    })
}
