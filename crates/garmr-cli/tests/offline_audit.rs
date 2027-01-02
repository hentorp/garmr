// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Offline commands that destroy data or move a role are recorded in the audit ledger
//! before they do anything, and do nothing if they cannot be.
//!
//! These run the real binary, one process per command. The ledger is opened once per
//! process, so only a process that runs a single command shows that the command opens
//! it itself.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use garmr_audit::{AuditLedger, AuditRecord, LedgerConfig, SoftwareSigner};
use garmr_core::{ColdArchive, ColdDeletion, EraseField, Event, Tombstone};
use garmr_store::Store;

type Args = &'static [&'static str];
type Object = fn(&State) -> &str;

/// From 2020, because the archive under legal hold is from 2019 and would stop it.
const ERASE: Args = &[
    "erase",
    "--field=src_ip",
    "--value=203.0.113.7",
    "--from=2020-01-01T00:00:00Z",
    "--reason=test",
    "--apply",
];
/// The first file of the ledger, and the only one here.
const SEGMENT: &str = "audit/segments/0000000000000001.jsonl";
const PROMOTE: Args = &["ha", "promote", "--reason=test", "--holder=node-b"];

/// Each command, with the action and the object that its record names.
const COMMANDS: [(Args, &str, Object); 5] = [
    (ERASE, "data.erase", |after| &after.tombstones[1].id),
    (
        &["retention", "expire", "--older-than=1", "--apply"],
        "retention.expire",
        |_| "free",
    ),
    (
        &["retention", "hold", "free"],
        "retention.legal_hold",
        |_| "free",
    ),
    (
        &["retention", "hold", "held", "--clear"],
        "retention.legal_hold",
        |_| "held",
    ),
    (PROMOTE, "ha.promote", |_| "node-b"),
];

#[test]
fn each_command_leaves_its_record() {
    let mut expected = Vec::new();
    let mut recorded = Vec::new();
    for (args, action, object) in COMMANDS {
        let node = Node::new("dir = 'audit'");
        let before = node.state();
        node.succeeds(args);
        let after = node.state();
        assert_ne!(before, after, "{args:?} had nothing to do");
        expected.push((args, vec![format!("{action} {}", object(&after))]));
        recorded.push((args, node.records()));
    }
    assert_eq!(recorded, expected);
}

/// Nothing can be removed from the ledger, so what is erased must not get into it.
#[test]
fn the_record_of_an_erasure_leaves_out_the_erased_value() {
    for (field, value, reason, reason_kept) in [
        ("src_ip", "203.0.113.7", "DSR-2026-041", true),
        ("user", "alice", "Alice asked for it", false),
    ] {
        let node = Node::new("dir = 'audit'");
        let args = [("field", field), ("value", value), ("reason", reason)];
        let args = args.map(|(name, text)| format!("--{name}={text}"));
        node.succeeds(&["erase", &args[0], &args[1], &args[2], ERASE[3], "--apply"]);

        let ledger = std::fs::read_to_string(node.path(SEGMENT)).unwrap();
        assert!(!ledger.to_lowercase().contains(value), "{ledger}");
        assert_eq!(ledger.contains(reason), reason_kept, "{ledger}");
        // The tombstone that the record names has them both.
        let erasure = &node.state().tombstones[1];
        assert_eq!((&*erasure.value, &*erasure.reason), (value, reason));
        assert_eq!(node.records(), [format!("data.erase {}", erasure.id)]);
    }
}

#[test]
fn a_ledger_that_cannot_be_written_stops_each_command() {
    // Below a file, so that not even root can create it.
    let node = Node::new("dir = 'garmr.toml/audit'");
    let before = node.state();
    for (args, ..) in COMMANDS {
        let out = node.run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} went ahead");
        assert!(stderr.contains("garmr.toml/audit"), "{args:?}: {stderr}");
        assert_eq!(node.state(), before, "{args:?} changed something");
    }
}

#[test]
fn with_auditing_off_each_command_goes_ahead() {
    for (args, ..) in COMMANDS {
        let node = Node::new("enabled = false\ndir = 'audit'");
        let before = node.state();
        node.succeeds(args);
        assert_ne!(before, node.state(), "{args:?} had nothing to do");
        assert!(!node.path("audit").exists(), "{args:?} made a ledger");
    }
}

#[test]
fn a_command_that_changes_nothing_leaves_no_record() {
    let node = Node::new("dir = 'audit'");
    let before = node.state();
    let commands: [Args; 6] = [
        ERASE.strip_suffix(&["--apply"]).unwrap(),
        &["retention", "expire", "--older-than=1"],
        &["retention", "hold", "held"],
        &["retention", "hold", "free", "--clear"],
        &["retention", "hold", "unknown"],
        &["ha", "lease"],
    ];
    for args in commands {
        node.succeeds(args);
    }
    assert!(!node.path("audit").exists());
    assert_eq!(node.state(), before);
}

/// `garmr serve` has the ledger open. A second writer would break the chain, and then
/// `serve` would refuse the ledger at its next start.
#[test]
fn a_ledger_that_garmr_has_open_stops_each_command() {
    let node = Node::new("dir = 'audit'");
    let before = node.state();
    // Not the state DB: a follower lets go of it each time it swaps in a snapshot.
    let key = SoftwareSigner::load_or_create(&node.path("audit/signing.key")).unwrap();
    let running =
        AuditLedger::open(node.path("audit"), LedgerConfig::default(), Arc::new(key)).unwrap();
    let record = AuditRecord::new("auth.login", "session").object_id("running");
    running.append(record).unwrap();

    node.succeeds(&["bundle", "build", "bundle", "--content-only"]);
    let key = std::fs::read_to_string(node.path("bundle/public_key.hex")).unwrap();
    let mut commands: Vec<&[&str]> = COMMANDS.iter().map(|(args, ..)| *args).collect();
    let import = ["bundle", "import", "bundle", "--key", &key];
    commands.extend([
        &import[..],
        &["backup", "create", "backup"],
        &["audit", "checkpoint"],
    ]);
    for args in commands {
        let out = node.run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} went ahead");
        assert!(
            stderr.contains("has the audit ledger open: stop `garmr serve`"),
            "{args:?}: {stderr}"
        );
    }
    assert_eq!(node.state(), before);

    // Reading it is not writing it.
    assert_eq!(node.records(), ["auth.login running"]);
    node.succeeds(&["audit", "status"]);
    node.succeeds(&["audit", "export", "exported"]);
    drop(running);
}

/// Everything the commands can change, apart from the ledger.
#[derive(Debug, PartialEq)]
struct State {
    hot_rows: usize,
    search_hits: usize,
    archives: Vec<ColdArchive>,
    deletions: Vec<ColdDeletion>,
    tombstones: Vec<Tombstone>,
    files: Vec<&'static str>,
    lease_writes: usize,
}

/// A node with something for every command to do: an event, two old archives of which one
/// is under legal hold, a semantic index, and an object store where no one has the lease.
struct Node {
    dir: tempfile::TempDir,
    object_store: String,
    lease_writes: Arc<Mutex<usize>>,
}

impl Node {
    /// `audit` is the `[audit]` table of its configuration.
    fn new(audit: &str) -> Node {
        let lease_writes = Arc::new(Mutex::new(0));
        let node = Node {
            dir: tempfile::tempdir().unwrap(),
            object_store: object_store(lease_writes.clone()),
            lease_writes,
        };
        let dir = node.dir.path().display();
        std::fs::write(
            node.path("garmr.toml"),
            format!(
                "[store]\nwarehouse_dir = '{dir}/wh'\nstate_db = '{dir}/state.redb'\n\
                 search_dir = '{dir}/search'\n[retention]\ncold_dir = '{dir}/cold'\n\
                 [ingest]\n[detect]\nrules_dir = '{dir}/rules'\n\
                 [agent]\nbackend = 'anthropic'\nmodel = 'none'\n[audit]\n{audit}\n"
            ),
        )
        .unwrap();

        std::fs::create_dir(node.path("cold")).unwrap();
        std::fs::write(node.path("cold/free"), "an archive").unwrap();
        std::fs::write(node.path("semantic-vectors.bin"), "an index").unwrap();
        let event = Event {
            ts: chrono::Utc::now() - chrono::Duration::days(1),
            host: "web".into(),
            service: "sshd".into(),
            source: "journald".into(),
            environment: "test".into(),
            severity: "info".into(),
            log_type: "auth".into(),
            message: "marker".into(),
            fields: [("src_ip".to_string(), "203.0.113.7".to_string())].into(),
        };
        node.step(async |store| {
            store.events.append(vec![event.clone()]).await.unwrap();
            store.search.index(vec![event]).await.unwrap();
            for (id, legal_hold) in [("free", false), ("held", true)] {
                store
                    .state
                    .put_cold_archive(&archive(id, legal_hold))
                    .unwrap();
            }
            // An erasure in force, because then releasing a hold deletes the index.
            store.state.put_tombstone(&earlier_erasure()).unwrap();
        });
        node
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Use the store the way a command does: in a runtime of its own, so that its locks
    /// are free before the next step.
    fn step<T>(&self, f: impl AsyncFnOnce(Store) -> T) -> T {
        let cfg = garmr_core::Config::load(&self.path("garmr.toml")).unwrap();
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async { f(Store::open_writable(&cfg).await.unwrap()).await })
    }

    fn state(&self) -> State {
        self.step(async |store| State {
            hot_rows: {
                let rows = store
                    .events
                    .sql("SELECT message FROM events")
                    .await
                    .unwrap();
                rows.iter().map(|batch| batch.num_rows()).sum()
            },
            search_hits: store.search.search("marker", 10).unwrap().len(),
            archives: store.state.list_cold_archives().unwrap(),
            deletions: store.state.list_cold_deletions().unwrap(),
            tombstones: store.state.list_tombstones().unwrap(),
            files: [
                "cold/free",
                "semantic-vectors.bin",
                "erasure-certificate.json",
            ]
            .into_iter()
            .filter(|name| self.path(name).exists())
            .collect(),
            lease_writes: *self.lease_writes.lock().unwrap(),
        })
    }

    /// Run `garmr` in the node's directory, with nothing from this environment.
    fn run(&self, args: &[&str]) -> Output {
        let mut garmr = Command::new(env!("CARGO_BIN_EXE_garmr"));
        garmr.args(["--config", "garmr.toml"]).args(args);
        garmr.current_dir(&self.dir).env_clear();
        // Not for the others: `expire` would look for the archive there.
        if args[0] == "ha" {
            garmr
                .env("GARMR_S3_ENDPOINT", &self.object_store)
                .env("GARMR_S3_BUCKET", "bucket")
                .env("GARMR_S3_ACCESS_KEY", "test")
                .env("GARMR_S3_SECRET_KEY", "test");
        }
        garmr.output().unwrap()
    }

    fn succeeds(&self, args: &[&str]) {
        let out = self.run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {stderr}");
    }

    /// The action and object of every record in the ledger, which has to verify.
    fn records(&self) -> Vec<String> {
        let segment = self.path(SEGMENT);
        if !segment.exists() {
            return Vec::new();
        }
        self.succeeds(&["audit", "verify"]);
        let text = |v: &serde_json::Value| v.as_str().unwrap().to_string();
        std::fs::read_to_string(segment)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .map(|r| format!("{} {}", text(&r["action"]), text(&r["object_id"])))
            .collect()
    }
}

/// An archive of one day in 2019.
fn archive(id: &str, legal_hold: bool) -> ColdArchive {
    let start_us = 1_546_300_800_000_000;
    ColdArchive {
        id: id.into(),
        kind: "plain".into(),
        file: id.into(),
        start_us,
        end_us: start_us + 86_400_000_000,
        rows: 1,
        bytes_in: 1,
        bytes_out: 1,
        checksum: "0".repeat(64),
        hot_pruned: true,
        sealed_at: chrono::Utc::now(),
        legal_hold,
        excluded_sources: Some(Vec::new()),
    }
}

fn earlier_erasure() -> Tombstone {
    Tombstone {
        id: "earlier".into(),
        field: EraseField::Host,
        value: "someone-else".into(),
        from_us: None,
        to_us: None,
        placed_at: chrono::Utc::now(),
        reason: "test".into(),
    }
}

/// Serve an object store that is empty and takes every write. Returns its address, and
/// counts the writes in `writes`.
fn object_store(writes: Arc<Mutex<usize>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let (mut is_write, mut body) = (false, 0);
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                let line = line.trim_end().to_lowercase();
                is_write |= line.starts_with("put ");
                if let Some(length) = line.strip_prefix("content-length: ") {
                    body = length.parse().unwrap();
                }
                if line.is_empty() {
                    break;
                }
            }
            stream.read_exact(&mut vec![0; body]).unwrap();
            *writes.lock().unwrap() += is_write as usize;
            let status = if is_write { "200 OK" } else { "404 Not Found" };
            let head = "ETag: \"1\"\r\nContent-Length: 0\r\nConnection: close";
            write!(stream.get_mut(), "HTTP/1.1 {status}\r\n{head}\r\n\r\n").ok();
        }
    });
    address
}
