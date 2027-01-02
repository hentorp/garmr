// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! `garmr learn rank`: would another order of the queue have shown the incidents sooner?
//!
//! The replay itself is `garmr_learning::rank`, which is pure. This reads the cases, from
//! the store or from the dump of an online backup, and prints the answer. It writes no
//! records to the store. The one thing it can write is a blind sample, to a file the
//! operator names.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use garmr_learning::rank::{
    form, key, one_line, tally, Order, Queue, RankInputs, RankPolicy, RankReport, Replay, Tally,
    Verdict, Wait, MIN_INCIDENTS,
};
use serde::de::DeserializeOwned;

use super::*;

/// Rows of the incident table. The JSON report has them all.
const SHOWN_INCIDENTS: usize = 30;

/// With no closed case this old, counted from the start of the replay, closed cases have perhaps
/// been pruned.
const LONG_WITHOUT_CLOSED: chrono::Duration = chrono::Duration::days(7);

/// The values of some tables, by name, as they stand in a dump.
type Tables = HashMap<String, Vec<Vec<u8>>>;

pub(crate) fn rank_cases(
    cli: &Cli,
    policy: &RankPolicy,
    dump: Option<&Path>,
    sample: Option<(&Path, usize)>,
    json: bool,
) -> Result<()> {
    for file in sample
        .iter()
        .flat_map(|(file, _)| [file.to_path_buf(), key_path(file)])
    {
        // Said before the work starts. `write_new` holds to it in any case.
        anyhow::ensure!(!file.exists(), "{} already exists", file.display());
    }
    let inputs = match dump {
        Some(file) => from_dump(file)?,
        None => from_store(cli)?,
    };
    let queue = Queue::new(&inputs);
    let report = queue.report(policy);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        match &report {
            Some(report) => print!("{}", text(report)),
            None => println!("There are no cases."),
        }
    }
    let Some((file, per_order)) = sample else {
        return Ok(());
    };
    let drawn = queue.draw(policy, per_order);
    anyhow::ensure!(
        !drawn.is_empty(),
        "there are no cases to draw a sample from"
    );
    let key_file = key_path(file);
    // The key first: a form without a key could be filled in for nothing.
    write_new(&key_file, &key(&drawn))?;
    write_new(file, &form(&drawn))?;
    // On stderr, so that --json stays JSON.
    eprintln!(
        "\nBlind sample: {} cases to judge in {}\nWhat each case was drawn for is in {}\nLeave that \
         file closed until you are done, and then run\n  garmr learn rank-score {}",
        drawn.len(),
        file.display(),
        key_file.display(),
        file.display()
    );
    Ok(())
}

pub(crate) fn rank_score(file: &Path) -> Result<()> {
    let read = |path: &Path| {
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
    };
    let key_file = key_path(file);
    let counted = tally(&read(file)?, &read(&key_file)?)
        .map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    print!("{}", tally_text(&counted));
    Ok(())
}

/// The key lies beside the form: `cases.txt` has `cases.txt.key`.
fn key_path(form: &Path) -> PathBuf {
    let mut name = form.as_os_str().to_owned();
    name.push(".key");
    name.into()
}

/// Write a file that only its owner can read, and never over an existing one: that could
/// be a form somebody spent an hour on.
fn write_new(path: &Path, text: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .with_context(|| format!("writing {}", path.display()))
}

fn from_store(cli: &Cli) -> Result<RankInputs> {
    let path = load_config(cli)?.store.state_db;
    // Opening a path that is not there would create an empty store.
    anyhow::ensure!(
        path.exists(),
        "there is no state store at {}",
        path.display()
    );
    let state = garmr_store::StateStore::open(&path).with_context(|| {
        format!(
            "opening the state store {}. If `garmr serve` is running, stop it while this runs, or \
             use --dump with the state/state.dump of an online backup",
            path.display()
        )
    })?;
    Ok(RankInputs {
        cases: state.list_cases()?,
        decisions: state.list_decisions()?,
        outcomes: state.list_incident_outcomes()?,
        read_at: Some(chrono::Utc::now()),
    })
}

/// As the store reads it: a case that cannot be read is an error, and a judgement that cannot
/// be read is left out with a warning.
fn from_dump(file: &Path) -> Result<RankInputs> {
    fn judgements<T: DeserializeOwned>(tables: &Tables, name: &str) -> Vec<T> {
        let decode = |v: &Vec<u8>| {
            let skip =
                |e| tracing::warn!(error = %e, table = name, "skipping undecodable record row");
            serde_json::from_slice(v).map_err(skip).ok()
        };
        tables[name].iter().filter_map(decode).collect()
    }
    let read = || -> Result<RankInputs> {
        let mut from = std::io::BufReader::new(std::fs::File::open(file)?);
        let wanted = ["cases", "decisions", "incident_outcomes"];
        let tables = garmr_store::state::dump::read_tables(&mut from, &wanted)?;
        let cases: serde_json::Result<_> = tables["cases"]
            .iter()
            .map(|v| serde_json::from_slice(v))
            .collect();
        Ok(RankInputs {
            cases: cases.context("a case cannot be read")?,
            decisions: judgements(&tables, "decisions"),
            outcomes: judgements(&tables, "incident_outcomes"),
            read_at: Some(chrono::Utc::now()),
        })
    };
    read().with_context(|| format!("reading the dump {}", file.display()))
}

fn text(report: &RankReport) -> String {
    let v = &report.volume;
    let mut out = format!(
        "Cases from {} to {}, {} with cases\n  {:<22}{:>8}{:>9}\n",
        v.first.format("%Y-%m-%d"),
        v.last.format("%Y-%m-%d"),
        plural(v.days, "day"),
        "",
        "in all",
        "a day",
    );
    let a_day = |n: usize| n as f64 / v.days.max(1) as f64;
    for (label, n, note) in [
        ("opened", v.opened, ""),
        (
            "waited for a person",
            v.waited,
            "   the agent closed the rest by itself",
        ),
        (
            "handled by a person",
            v.handled,
            "   judged, closed, commented on or assigned",
        ),
    ] {
        let digits = usize::from(a_day(n) < 10.0);
        let _ = writeln!(out, "  {label:<22}{n:>8}{:>9.digits$}{note}", a_day(n));
    }
    out.push_str("  That somebody only read a case is not recorded.\n");
    if v.misdated > 0 {
        let _ = writeln!(
            out,
            "  Left out: {} dated in the future. Some clock is wrong.",
            plural(v.misdated, "case"),
        );
    }
    if let Some(early) = &v.early {
        // The counts need two days to go on.
        let days = ((v.last - early.until).num_days() - 2).max(1);
        let _ = writeln!(
            out,
            "  More than two weeks older than all others: {}. If a clock was wrong, the numbers a\n  \
             day are too low. --days {days} shows the rest.",
            plural(early.cases, "case"),
        );
    }
    out.push('\n');
    match &report.replay {
        None => out.push_str(TOO_SHORT),
        Some(replay) => {
            out.push_str(if a_day(v.waited) > replay.per_day as f64 {
                "More cases wait than are read below, so the order decides which ones are seen.\n\n"
            } else {
                "No more cases wait than are read below, so the order matters on busy days only.\n\n"
            });
            orders_text(replay, &mut out);
            incidents_text(replay, &mut out);
            result_text(replay, &mut out);
        }
    }
    out
}

const TOO_SHORT: &str = "\
The cases cover too short a time to replay. The first two days only show what is normal.
";

const COLUMNS: &str = concat!(
    "  Means over nine replays with different starting times. Severe is high or critical. A\n",
    "  kind is a rule and its message without names and numbers. Severity does well in the\n",
    "  second column and rarity in the third by design. Only the first says whether an order\n",
    "  finds what matters.\n\n",
);

const KEEP_IN_MIND: &str = "
Keep in mind
  - An incident is one or more cases that a person judged malicious or suspicious. What
    nobody found is missing, and what was found was found in the order people read then.
    That makes that order look better than it is, and it was mostly newest first.
  - Each incident counts by itself. If several are the same kind of attack, they prove less
    than their number says.
  - Only the level of the rule makes a case severe here. In the console the suggested order
    also keeps slots for cases that are overdue, that the agent escalated, or whose log text
    tries to instruct it. Notes about known activity are not replayed either.
  - To see which list is more worth reading, judge a blind sample: --sample FILE
";

/// What each order showed.
fn orders_text(r: &Replay, out: &mut String) {
    let _ = writeln!(
        out,
        "If a person had read {} a day, in three sittings, from {} on",
        plural(r.per_day, "case"),
        r.from.format("%Y-%m-%d")
    );
    for (a, b, c) in [
        ("incidents found", "severe cases read", "kinds of case"),
        ("within a day", "within a day", "ever shown"),
    ] {
        let _ = writeln!(out, "  {:<35}{a:>17}{b:>19}{c:>15}", "");
    }
    let percent = |share: f64| format!("{:.0} %", share * 100.0);
    for o in &r.orders {
        let found = match r.incidents.len() {
            0 => "-".into(),
            n => format!("{:.1} of {n}", o.incidents_in_a_day),
        };
        let _ = writeln!(
            out,
            "  {:<35}{found:>17}{:>19}{:>15}",
            o.order.label(),
            o.severe_in_a_day.map_or("-".into(), percent),
            percent(o.kinds_seen),
        );
    }
    out.push_str(COLUMNS);
}

/// How long each incident waited.
fn incidents_text(r: &Replay, out: &mut String) {
    let row = |case: &str, opened: &str, rule: &str, waits: Vec<String>| {
        let waits: String = waits.iter().map(|w| format!("{w:>10}")).collect();
        format!("  {case:<8}  {opened:<16}  {rule:<24}{waits}\n")
    };
    if !r.incidents.is_empty() {
        out.push_str(
            "Time until a case of the incident was read, as a median over the replays. \"seldom\" is\n\
             read in fewer than half of them, and \"never\" in none.\n",
        );
        let orders = Order::ALL.iter().map(|o| o.short().to_string()).collect();
        out.push_str(&row("case", "opened (UTC)", "rule", orders));
    }
    for i in r.incidents.iter().take(SHOWN_INCIDENTS) {
        out.push_str(&row(
            &one_line(i.first_case.get(..8).unwrap_or(&i.first_case), 8),
            &i.opened_at.format("%Y-%m-%d %H:%M").to_string(),
            &one_line(&i.rule_title, 23),
            i.waits.iter().map(wait).collect(),
        ));
    }
    if r.incidents.len() > SHOWN_INCIDENTS {
        let more = r.incidents.len() - SHOWN_INCIDENTS;
        let _ = writeln!(out, "  and {more} more, which --json shows");
    }
    if r.incidents_outside > 0 {
        let _ = writeln!(
            out,
            "  Left out: {} that opened before the replay or in its last 24 hours.",
            plural(r.incidents_outside, "incident"),
        );
    }
    if r.incidents.len() + r.incidents_outside > 0 {
        out.push('\n');
    }
}

/// What it comes to, and how far to trust it.
fn result_text(r: &Replay, out: &mut String) {
    let n = r.incidents.len();
    // As the table says it.
    let found = |order: Order| {
        let row = r.orders.iter().find(|o| o.order == order);
        format!("{:.1}", row.map_or(0.0, |o| o.incidents_in_a_day))
    };
    if n < MIN_INCIDENTS {
        let _ = writeln!(
            out,
            "Result: too few to tell. Comparing the orders takes {MIN_INCIDENTS} incidents, and \
             there {} {n}.",
            if n == 1 { "is" } else { "are" },
        );
    } else {
        let _ = writeln!(
            out,
            "Result: of {n} incidents, the suggested order found {} within a day. That is",
            found(Order::Suggested),
        );
        for c in &r.result {
            let (ours, theirs) = (found(Order::Suggested), found(c.with));
            let (how, but) = match c.verdict {
                Verdict::Better => ("clearly more than", ""),
                Verdict::Worse => ("clearly fewer than", ""),
                _ if ours == theirs => ("as many as", ""),
                _ if c.gained > c.lost => ("more than", ", but it can be chance"),
                _ => ("fewer than", ", but it can be chance"),
            };
            let with = match c.with {
                Order::Newest => "newest first",
                other => other.short(),
            };
            let _ = writeln!(out, "  - {how} {with}, which found {theirs}{but}");
        }
        out.push_str(
            "  \"Clearly\" means that two equally good orders would differ that much less than one time\n  \
             in twenty.\n",
        );
    }
    out.push_str(KEEP_IN_MIND);
    match r.oldest_closed {
        None => out.push_str(
            "  - No case is closed. If closed cases have been pruned, their incidents are missing.\n",
        ),
        Some(since) if since - r.from > LONG_WITHOUT_CLOSED => {
            // The counts need two days to go on.
            let days = ((r.to - since).num_days() - 2).max(1);
            let _ = writeln!(
                out,
                "  - No closed case was last changed before {}. If older ones have been pruned, the\n    \
                 part before that is incomplete. --days {days} leaves it out.",
                since.format("%Y-%m-%d"),
            );
        }
        Some(_) => {}
    }
    if r.new_texts > 0.5 {
        let _ = writeln!(
            out,
            "  - {:.0} % of the cases had a message that was new for their rule. Names probably \
             slip\n    through the masking, and then the counts say little about the message.",
            r.new_texts * 100.0
        );
    }
}

fn wait(w: &Wait) -> String {
    match w.hours {
        None if w.read == 0 => "never".into(),
        None => "seldom".into(),
        Some(h) if h < 47.5 => format!("{:.0} h", h.max(1.0)),
        Some(h) => format!("{:.1} d", h / 24.0),
    }
}

fn plural(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

const AFTER_TALLY: &str = "
When the intervals overlap, the difference can be chance. This says which list is more
worth reading, not which one finds attacks. The answers stay in the file. Judge real
findings in the console, so that the next report counts them as incidents.
";

fn tally_text(t: &Tally) -> String {
    let mut out = format!(
        "{} in the sample, {} without an answer\n\n  {:<35}{:>5}{:>5}{:>8}{:>16}{:>16}\n",
        plural(t.cases, "case"),
        t.unanswered,
        "",
        "yes",
        "no",
        "unsure",
        "worth reading",
        "95 % interval",
    );
    for row in &t.orders {
        let (share, interval) = match row.worth_reading {
            None => ("-".into(), "-".into()),
            Some((share, low, high)) => (
                format!("{:.0} %", share * 100.0),
                format!("{:.0} to {:.0} %", low * 100.0, high * 100.0),
            ),
        };
        let _ = writeln!(
            out,
            "  {:<35}{:>5}{:>5}{:>8}{share:>16}{interval:>16}",
            row.order.label(),
            row.yes,
            row.no,
            row.unsure
        );
    }
    out.push_str(AFTER_TALLY);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use garmr_store::StateStore;

    const POLICY: RankPolicy = RankPolicy {
        per_day: 9,
        days: None,
    };

    fn cli(base: &Path) -> Cli {
        let config = base.join("garmr.toml");
        let dir = base.display();
        std::fs::write(
            &config,
            format!(
                "[store]\nwarehouse_dir = '{dir}/wh'\nstate_db = '{dir}/state.redb'\n\
                 [ingest]\n[detect]\nrules_dir = '{dir}/rules'\n\
                 [agent]\nbackend = 'anthropic'\nmodel = 'none'\n"
            ),
        )
        .unwrap();
        let config = config.to_str().unwrap();
        <Cli as clap::Parser>::parse_from(["garmr", "--config", config, "learn", "rank"])
    }

    /// Ten days with two cases an hour. Every 40th is rare, and a person found it malicious.
    /// Eight of those twelve can be followed for a day.
    fn store(base: &Path) -> StateStore {
        let state = StateStore::open(&base.join("state.redb")).unwrap();
        for n in 0..480_i64 {
            let odd = n % 40 == 39;
            let detection = serde_json::json!({
                "rule_id": if odd { format!("odd-{n}") } else { "common".into() },
                "rule_title": if odd { "Something \u{1b}[31modd" } else { "Something common" },
                "level": "low",
                "attack": [],
                "event": {
                    "ts": "2026-12-01T00:00:00Z", "host": format!("host-{n}"), "service": "s",
                    "source": "src", "environment": "test", "severity": "info",
                    "log_type": "auth", "message": "a line of log", "fields": {}
                },
                "observed_at": "2026-12-01T00:00:00Z"
            });
            let mut case = Case::open(serde_json::from_value(detection).unwrap());
            case.id = format!("case-{n:03}");
            case.opened_at += chrono::Duration::minutes(30 * n);
            state.put_case(&case).unwrap();
            if odd {
                let decision = serde_json::json!({
                    "decision_id": case.id, "case_id": case.id, "disposition": "malicious",
                    "created_at": "2026-12-20T00:00:00Z"
                });
                let decision = serde_json::from_value(decision).unwrap();
                state.append_decision(&decision).unwrap();
            }
        }
        state
    }

    fn report(inputs: &RankInputs) -> String {
        text(&Queue::new(inputs).report(&POLICY).unwrap())
    }

    #[test]
    fn the_store_and_a_dump_of_it_give_the_same_report() {
        let dir = tempfile::tempdir().unwrap();
        let cli = cli(dir.path());
        let state = store(dir.path());
        let dump = dir.path().join("state.dump");
        state
            .dump_to(&mut std::fs::File::create(&dump).unwrap())
            .unwrap();
        // While somebody holds the store, the error says what to do instead.
        let error = format!("{:#}", from_store(&cli).unwrap_err());
        assert!(error.contains("--dump"), "{error}");
        let from_dump = report(&from_dump(&dump).unwrap());
        drop(state);
        assert_eq!(report(&from_store(&cli).unwrap()), from_dump);
        // Each number stands beside the order it belongs to.
        let line = |start: &str| {
            let lines = from_dump.lines().map(str::trim_start);
            let mut lines = lines.filter(|l| l.starts_with(start));
            lines.next().unwrap_or_else(|| panic!("{from_dump}"))
        };
        // Two sittings of nine come within an hour and a half of each of them.
        for (order, found) in [
            ("newest first (the default)", "1.8 of 8"),
            ("severity, then newest", "1.8 of 8"),
            ("rarest first, no slots", "8.0 of 8"),
            ("suggested (", "8.0 of 8"),
        ] {
            assert!(line(order).contains(found), "{from_dump}");
        }
        assert!(line("case ").ends_with("newest  severity    rarest suggested    closed"));
        let waits: Vec<&str> = line("case-159").split_whitespace().collect();
        assert_eq!(
            waits[waits.len() - 8..],
            ["seldom", "seldom", "4", "h", "4", "h", "4", "h"]
        );
        assert!(line("Result").contains("of 8 incidents, the suggested order found 8.0"));
        assert!(line("- clearly more than newest first").ends_with("found 1.8"));
        assert!(line("- clearly more than severity").ends_with("found 1.8"));
        assert!(
            !from_dump.contains('\u{1b}'),
            "log text must not reach the terminal raw"
        );
    }

    #[test]
    fn a_judgement_that_cannot_be_read_is_skipped_in_a_dump_too() {
        let dir = tempfile::tempdir().unwrap();
        let (state, dump) = (store(dir.path()), dir.path().join("state.dump"));
        let mut bytes = Vec::new();
        state.dump_to(&mut bytes).unwrap();
        // One decision turns into something that is not JSON.
        let row = b"{\"decision_id\":\"case-039\"";
        let found = bytes.windows(row.len()).position(|w| w == row).unwrap();
        bytes[found] = b'x';
        std::fs::write(&dump, &bytes).unwrap();
        let inputs = from_dump(&dump).unwrap();
        assert_eq!((inputs.cases.len(), inputs.decisions.len()), (480, 11));
    }

    #[test]
    fn what_is_left_out_is_said() {
        let dir = tempfile::tempdir().unwrap();
        let cli = cli(dir.path());
        drop(store(dir.path()));
        let mut inputs = from_store(&cli).unwrap();
        let clean = report(&inputs);
        // Two of twelve incidents open in the warm-up and two on the last day.
        assert!(clean.contains("  Left out: 4 incidents that opened before the replay or in"));
        assert!(!clean.contains("in the future"));
        inputs.cases[0].opened_at += chrono::Duration::days(9000);
        assert!(report(&inputs).contains("  Left out: 1 case dated in the future. Some clock"));
        assert!(!clean.contains("older than all others"));
        inputs.cases[1].opened_at -= chrono::Duration::days(9000);
        let said = report(&inputs);
        assert!(said.contains("  More than two weeks older than all others: 1 case. If a clock"));
        assert!(said.contains("--days 7 shows the rest"), "{said}");
    }

    #[test]
    fn the_result_says_what_the_numbers_say() {
        let dir = tempfile::tempdir().unwrap();
        drop(store(dir.path()));
        let inputs = from_store(&cli(dir.path())).unwrap();
        let mut replay = Queue::new(&inputs).report(&POLICY).unwrap().replay.unwrap();
        let mut said = |verdict: Verdict, ours: f64, theirs: f64| {
            for o in &mut replay.orders {
                let newest = o.order == Order::Newest;
                o.incidents_in_a_day = if newest { theirs } else { ours };
            }
            let c = &mut replay.result[0];
            (c.verdict, c.gained, c.lost) = (verdict, ours, theirs);
            let mut out = String::new();
            result_text(&replay, &mut out);
            assert!(out.contains(&format!("the suggested order found {ours:.1} within")));
            let line = out.lines().find_map(|l| l.strip_prefix("  - "));
            line.unwrap().to_string()
        };
        assert_eq!(
            said(Verdict::Better, 8.0, 3.3),
            "clearly more than newest first, which found 3.3"
        );
        assert_eq!(
            said(Verdict::Worse, 1.0, 8.0),
            "clearly fewer than newest first, which found 8.0"
        );
        assert_eq!(
            said(Verdict::Unclear, 7.0, 3.0),
            "more than newest first, which found 3.0, but it can be chance"
        );
        assert_eq!(
            said(Verdict::Unclear, 3.0, 7.0),
            "fewer than newest first, which found 7.0, but it can be chance"
        );
        assert_eq!(
            said(Verdict::Unclear, 3.01, 2.99),
            "as many as newest first, which found 3.0"
        );
    }

    #[test]
    fn a_store_that_looks_pruned_is_pointed_out() {
        let dir = tempfile::tempdir().unwrap();
        drop(store(dir.path()));
        let inputs = from_store(&cli(dir.path())).unwrap();
        let mut replay = Queue::new(&inputs).report(&POLICY).unwrap().replay.unwrap();
        replay.from -= chrono::Duration::days(80);
        let mut said = |oldest_closed: Option<i64>| {
            let day = |n: i64| replay.to - chrono::Duration::days(n);
            replay.oldest_closed = oldest_closed.map(day);
            let mut out = String::new();
            result_text(&replay, &mut out);
            let note = out.find("  - No ").map(|at| out[at..].to_string());
            note.unwrap_or_default()
        };
        assert!(said(None).starts_with("  - No case is closed. If"));
        // 30 days are whole, and the counts need the first two of them.
        let note = said(Some(30));
        assert!(note.starts_with("  - No closed case was last changed before 2026-11-10."));
        assert!(note.contains("--days 28 leaves it out"), "{note}");
        assert!(said(Some(1)).contains("--days 1 leaves it out"));
        // In a store that is whole, somebody closes the first case within a week or so.
        assert_eq!(said(Some(85)), "");
    }

    #[test]
    fn a_store_that_is_not_there_is_an_error_and_is_not_made() {
        let dir = tempfile::tempdir().unwrap();
        assert!(from_store(&cli(dir.path())).is_err());
        assert!(!dir.path().join("state.redb").exists());
        assert!(from_dump(&dir.path().join("state.dump")).is_err());
    }

    #[test]
    fn a_sample_is_private_and_never_written_over() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let cli = cli(dir.path());
        drop(store(dir.path()));
        let form = dir.path().join("sample.txt");
        let draw = || rank_cases(&cli, &POLICY, None, Some((&form, 5)), false);
        draw().unwrap();
        for file in [&form, &key_path(&form)] {
            let mode = std::fs::metadata(file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", file.display());
        }
        let answered = std::fs::read_to_string(&form)
            .unwrap()
            .replace("\nanswer: \n", "\nanswer: yes\n");
        std::fs::write(&form, &answered).unwrap();
        assert!(draw().is_err());
        assert_eq!(std::fs::read_to_string(&form).unwrap(), answered);
        rank_score(&form).unwrap();
    }

    #[test]
    fn a_wait_is_short_to_read() {
        let text = |hours: Option<f64>, read: usize| {
            wait(&Wait {
                order: Order::Newest,
                hours,
                read,
                in_a_day: 0,
            })
        };
        assert_eq!(text(None, 0), "never");
        assert_eq!(text(None, 4), "seldom");
        assert_eq!(text(Some(0.1), 9), "1 h");
        assert_eq!(text(Some(47.0), 9), "47 h");
        assert_eq!(text(Some(60.0), 9), "2.5 d");
    }
}
