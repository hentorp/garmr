// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! `garmr init`: a new installation in one directory, that starts as it is.
//!
//! What it writes is the cautious end of every choice: no language model, nothing
//! fetched from outside, a login on everything and no address that others can
//! reach. Each of those is one line to change.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

/// The rules, correlations and policies of this version: path and text.
const CONTENT: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/content.rs"));
const UNIT: &str = include_str!("../../../../packaging/garmr.service");

pub(crate) struct Init {
    pub dir: PathBuf,
    pub organization: String,
    pub ingest: String,
    pub console: String,
    pub ui: Option<PathBuf>,
}

/// The name of the collector that the first log source logs in with.
const COLLECTOR: &str = "first-collector";

fn quoted(s: &str) -> String {
    toml::Value::from(s).to_string()
}

fn config(i: &Init, dir: &Path) -> String {
    let at = |p: &str| quoted(&dir.join(p).display().to_string());
    let ui = match &i.ui {
        Some(ui) => format!("ui_dir = {}", quoted(&ui.display().to_string())),
        None => "# ui_dir = \"/opt/garmr/ui\"     # where the web console's files are".into(),
    };
    format!(
        r#"# garmr, set up by `garmr init`. Every setting there is, with what it does, is in
# garmr.example.toml. Secrets are not here but in garmr.env, in the environment.

[organization]
# As an authority should read it in an incident report.
name = {name}
registration_number = ""
contact = ""                         # a role, a phone number and an email address

[store]
warehouse_dir = {warehouse}
state_db = {state}
search_dir = {search}
retention_days = 90                  # searchable at once; what is older is sealed
                                     # into archives, and nothing is deleted

[retention]
enabled = true
cold_dir = {cold}
archiver = "plain"

# A complete copy every night, checked and signed. Keep it on another disk or a mounted
# share: a copy beside the original does not survive what happens to the original.
[backup]
interval_secs = 86400
dir = {backups}
keep = 3
include_cold = true

[ingest]
# Log sources send to this address, each with a token from `garmr collector add`.
ingest_bind = {ingest}
collectors_file = {collectors}
# syslog_bind = "127.0.0.1:5514"     # syslog has no login: only where the network
                                     # keeps others out
api_bind = {console}
{ui}
dedup_recent = 100000                # a batch that is sent again is stored once

# Encrypts all of the above. Needed as soon as logs come from other machines.
# [tls]
# cert_file = "/etc/garmr/tls/server.pem"
# key_file = "/etc/garmr/tls/server.key"

[detect]
rules_dir = {rules}
correlations_dir = {correlations}
policies_dir = {policies}
hunts_dir = {hunts}

[agent]
# The language model is off: a budget of 0 sends every case to a person. To turn it
# on, choose a backend, set its key in garmr.env, and give it a budget.
daily_budget_usd = 0.0
backend = "anthropic"                # or "open_ai_compat", with openai_base_url
model = "claude-opus-4-8"

[audit]
dir = {audit}

[route]
# The console's address as your colleagues type it, for links in notifications.
# console_url = "https://garmr.example.com"
"#,
        name = quoted(&i.organization),
        warehouse = at("data/warehouse"),
        state = at("data/state.redb"),
        search = at("data/search"),
        cold = at("data/cold"),
        backups = at("data/backups"),
        ingest = quoted(&i.ingest),
        collectors = at("data/collectors.json"),
        console = quoted(&i.console),
        rules = at("rules"),
        correlations = at("correlations"),
        policies = at("policies"),
        hunts = at("hunts"),
        audit = at("data/audit"),
    )
}

fn environment(dir: &Path, api: &str, admin: &str) -> String {
    format!(
        "# Secrets of this garmr. Keep this file readable by garmr only.\n\
         GARMR_CONFIG={config}\n\
         \n\
         # Logs in to read the console and the API.\n\
         GARMR_API_TOKEN={api}\n\
         # Logs in to everything. Use it to let the first administrator in, and remove it\n\
         # when two of them have a login of their own.\n\
         GARMR_ADMIN_TOKEN={admin}\n\
         \n\
         # Lists of known bad addresses to fetch, as url|name separated by commas. Empty\n\
         # fetches nothing. Read the terms of a list before you use it commercially.\n\
         GARMR_IOC_FEED_URLS=\n\
         \n\
         # Login with a passkey: the host name of the console, and its address.\n\
         # GARMR_WEBAUTHN_RP_ID=garmr.example.com\n\
         # GARMR_WEBAUTHN_ORIGIN=https://garmr.example.com\n\
         \n\
         # Where to send what somebody has to see: a webhook, or mail.\n\
         # GARMR_WEBHOOK_URL=\n\
         # GARMR_SMTP_HOST=\n\
         # GARMR_SMTP_FROM=\n\
         # GARMR_SMTP_TO=\n",
        config = dir.join("garmr.toml").display(),
    )
}

/// The shipped unit, with this installation's paths and user.
fn unit(dir: &Path, binary: &Path, user: &str) -> String {
    let mut unit = String::new();
    let home = [dir, binary]
        .iter()
        .any(|p| p.starts_with("/home") || p.starts_with("/root"));
    for line in UNIT.lines() {
        // The header explains how to adapt the shipped file, which is done here.
        if line.starts_with('#') && unit.is_empty() {
            continue;
        }
        let line = match line.split_once('=').map_or(line, |(key, _)| key) {
            "User" => format!("User={user}"),
            "Group" => continue,
            "EnvironmentFile" => format!("EnvironmentFile={}", dir.join("garmr.env").display()),
            "ExecStart" => format!("ExecStart={} serve", binary.display()),
            "WorkingDirectory" => format!("WorkingDirectory={}", dir.display()),
            "ReadWritePaths" => format!("ReadWritePaths={}", dir.display()),
            "ProtectHome" if home => "ProtectHome=read-only".to_string(),
            _ => line.to_string(),
        };
        unit += &line;
        unit.push('\n');
    }
    unit
}

/// 256 bits from the system's generator.
fn secret() -> String {
    let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    blake3::hash(&[*a.as_bytes(), *b.as_bytes()].concat())
        .to_hex()
        .to_string()
}

fn write(path: &Path, text: &str, mode: u32) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::OpenOptions::new()
        .write(true)
        // Nothing that is there is written over.
        .create_new(true)
        .mode(mode)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .with_context(|| format!("writing {}", path.display()))
}

pub(crate) fn init(i: &Init) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    for (what, address) in [("--ingest", &i.ingest), ("--console", &i.console)] {
        if address.parse::<std::net::SocketAddr>().is_err() {
            bail!("{what} takes an address and a port, such as 127.0.0.1:3100, not {address:?}");
        }
    }
    let used = std::fs::read_dir(&i.dir).is_ok_and(|mut d| d.next().is_some());
    if used {
        bail!(
            "{} is not empty. garmr init makes a new installation and changes none that exists: \
             give it a new directory with --dir",
            i.dir.display()
        );
    }
    std::fs::create_dir_all(&i.dir).with_context(|| format!("creating {}", i.dir.display()))?;
    let dir = i.dir.canonicalize()?;

    for (path, text) in CONTENT {
        write(&dir.join(path), text, 0o644)?;
    }
    std::fs::create_dir_all(dir.join("hunts"))?;
    // Other users of the machine have no business in the logs.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir.join("data"))?;
    write(&dir.join("garmr.toml"), &config(i, &dir), 0o640)?;
    write(
        &dir.join("garmr.env"),
        &environment(&dir, &secret(), &secret()),
        0o600,
    )?;
    let binary = std::env::current_exe().context("finding the garmr binary")?;
    let user = std::env::var("USER").unwrap_or_default();
    // As root, it runs as the user the packaging makes for it.
    let (user, as_root) = match user.as_str() {
        "" | "root" => ("garmr", true),
        other => (other, false),
    };
    write(
        &dir.join("garmr.service"),
        &unit(&dir, &binary, user),
        0o644,
    )?;

    println!("garmr is set up in {}", dir.display());
    println!();
    super::collectors_add(&dir.join("data/collectors.json"), COLLECTOR, &[], None)?;
    println!();
    println!("Start it:");
    println!("  set -a; . {}; set +a", dir.join("garmr.env").display());
    println!("  {} serve", binary.display());
    println!("or as a service:");
    if as_root {
        println!("  sudo useradd --system --shell /usr/sbin/nologin garmr");
        println!("  sudo chown -R garmr: {}", dir.display());
    }
    println!(
        "  sudo cp {} /etc/systemd/system/",
        dir.join("garmr.service").display()
    );
    println!("  sudo systemctl enable --now garmr");
    println!();
    println!(
        "Log in at http://{} with any name, and as the password",
        i.console
    );
    println!("GARMR_ADMIN_TOKEN from garmr.env. Then open System, Setup.");
    println!();
    println!("Send it a first event:");
    println!(
        "  curl http://{}/ingest/v1/events -H 'Authorization: Bearer <the token above>' \\\n    \
         -d '[{{\"host\":\"test\",\"service\":\"test\",\"message\":\"hello garmr\"}}]'",
        i.ingest
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn into(dir: &Path) -> Init {
        Init {
            dir: dir.to_path_buf(),
            organization: "Åsa \"Ö\" AB".into(),
            ingest: "127.0.0.1:3100".into(),
            console: "127.0.0.1:3110".into(),
            ui: None,
        }
    }

    #[test]
    fn what_it_writes_is_a_whole_installation() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new/garmr");
        init(&into(&dir)).unwrap();
        let dir = dir.canonicalize().unwrap();

        let path = dir.join("garmr.toml");
        let cfg = garmr_core::Config::load(&path).unwrap();
        assert_eq!(cfg.unknown_settings(&path), Vec::<String>::new());
        assert_eq!(cfg.organization.name, "Åsa \"Ö\" AB");
        assert_eq!(cfg.agent.daily_budget_usd, 0.0);
        assert!(cfg.store.state_db.is_absolute() && cfg.store.state_db.starts_with(&dir));
        assert!(cfg.retention.enabled);
        let rules = garmr_detect::Detector::load(&cfg.detect.rules_dir).unwrap();
        assert!(rules.rule_count() > 60, "{}", rules.rule_count());
        let correlations = garmr_correlate::CorrelationEngine::load(&cfg.detect.correlations_dir);
        assert!(correlations.rules().len() > 10);

        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let env = dir.join("garmr.env");
        assert_eq!(mode(&env), 0o600, "it holds the secrets");
        assert_eq!(mode(&dir.join("data")), 0o700, "it holds the logs");
        let secrets: Vec<String> = std::fs::read_to_string(env)
            .unwrap()
            .lines()
            .filter_map(|l| l.split_once("_TOKEN=").map(|(_, t)| t.to_string()))
            .collect();
        assert_eq!(secrets.len(), 2);
        assert!(secrets[0] != secrets[1] && secrets.iter().all(|s| s.len() == 64));

        let again = init(&into(&dir)).unwrap_err().to_string();
        assert!(again.contains("is not empty"), "{again}");
    }

    #[test]
    fn the_unit_keeps_its_hardening_and_points_here() {
        let u = unit(Path::new("/srv/g"), Path::new("/opt/garmr"), "log");
        assert!(u.starts_with("[Unit]"));
        for line in [
            "User=log",
            "EnvironmentFile=/srv/g/garmr.env",
            "ExecStart=/opt/garmr serve",
            "ReadWritePaths=/srv/g",
            "ProtectHome=true",
            "ProtectSystem=strict",
            "Restart=always",
        ] {
            assert!(u.lines().any(|l| l == line), "{line}:\n{u}");
        }
        assert!(!u.contains("/var/lib/garmr") && !u.contains("/etc/garmr"));
        let u = unit(Path::new("/home/a/g"), Path::new("/opt/garmr"), "a");
        assert!(u.contains("ProtectHome=read-only"));
    }
}
