// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! A disk that fills up in the middle of a write must not damage the ledger: what
//! was reported as failed is not there, and what comes after can be read.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use garmr_audit::{
    verify_dir, AuditError, AuditLedger, AuditRecord, LedgerConfig, SoftwareSigner, TrustRoot,
    VerifyReport,
};

const LIMITED_DIR: &str = "GARMR_AUDIT_TEST_LIMITED_DIR";

fn open(dir: &Path, checkpoint_every: u64) -> AuditLedger {
    let cfg = LedgerConfig {
        checkpoint_every,
        ..LedgerConfig::default()
    };
    let signer = Arc::new(SoftwareSigner::from_seed([7u8; 32]));
    AuditLedger::open(dir, cfg, signer).expect("the ledger must open")
}

fn verify(dir: &Path, ledger: &AuditLedger) -> VerifyReport {
    verify_dir(dir, &TrustRoot::from_public_key(ledger.public_key())).unwrap()
}

/// The test runs itself again under a small limit on file size. That cuts a write
/// short in the middle of a line, as a full disk does, and needs no disk to fill.
#[test]
fn an_append_that_is_cut_short_leaves_nothing_behind() {
    if let Some(dir) = std::env::var_os(LIMITED_DIR) {
        return append_past_the_limit(Path::new(&dir));
    }
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new("sh")
        .arg("-c")
        .arg("trap '' XFSZ; ulimit -f 16; exec \"$0\" \"$@\"")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "an_append_that_is_cut_short_leaves_nothing_behind",
        ])
        .env(LIMITED_DIR, dir.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    let ledger = open(dir.path(), 1000);
    ledger.append(AuditRecord::new("t", "t")).unwrap();
    let report = verify(dir.path(), &ledger);
    assert!(report.ok, "{:?}", report.findings);
    assert_eq!(report.segments, 2);
}

fn append_past_the_limit(dir: &Path) {
    let segment = dir.join("segments/0000000000000001.jsonl");
    let ledger = open(dir, 1000);
    let mut before = 0;
    let err = (0..1000)
        .find_map(|_| {
            before = fs::metadata(&segment).unwrap().len();
            ledger.append(AuditRecord::new("t", "t")).err()
        })
        .expect("the limit must stop an append");
    assert!(matches!(err, AuditError::DurabilityFailed(_)), "{err}");
    assert_eq!(fs::metadata(&segment).unwrap().len(), before);
    // The next segment is a file of its own, with room again.
    ledger.seal().unwrap();
    ledger.append(AuditRecord::new("t", "t")).unwrap();
}

/// `/dev/full` takes no bytes. A checkpoint that could not be written must not
/// leave a file that every later verification fails on, nor the record whose append
/// was reported as failed.
#[test]
#[cfg(target_os = "linux")]
fn a_checkpoint_that_could_not_be_written_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = open(dir.path(), 2);
    ledger.append(AuditRecord::new("t", "t")).unwrap();

    std::os::unix::fs::symlink("/dev/full", dir.path().join("checkpoint.tmp")).unwrap();
    let err = ledger.append(AuditRecord::new("refused", "t")).unwrap_err();
    assert!(matches!(err, AuditError::DurabilityFailed(_)), "{err}");
    let checkpoints = dir.path().join("checkpoints");
    assert_eq!(fs::read_dir(&checkpoints).unwrap().count(), 0);
    let segment = dir.path().join("segments/0000000000000001.jsonl");
    assert!(!fs::read_to_string(&segment).unwrap().contains("refused"));
    assert_eq!(ledger.head_sequence(), 1);

    // With room again, the next append takes its place, and so does a restart.
    let receipt = ledger.append(AuditRecord::new("t", "t")).unwrap();
    assert_eq!(receipt.global_sequence, 2);
    drop(ledger);
    let ledger = open(dir.path(), 2);
    ledger.append(AuditRecord::new("t", "t")).unwrap();
    let report = verify(dir.path(), &ledger);
    assert!(report.ok, "{:?}", report.findings);
    assert_eq!((report.records_checked, report.checkpoints_checked), (3, 1));
}
