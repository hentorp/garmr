// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The append-only, single-writer audit ledger.
//!
//! One [`AuditLedger`] owns the writer state behind a mutex, so all appends are
//! serialized and the hash chain is total. It holds a lock on the segments
//! directory, so that no other process can open a second one. Records are stamped
//! (sequence/hashes/identity), written as a JSON line, flushed, and optionally
//! fsynced. State (`segment_id`, `next_seq`, `prev_hash`) is recovered by
//! scanning the last segment on open, so the files are authoritative — there is
//! no separate mutable pointer that could disagree with them after a crash.
//!
//! `append` is the durable, fail-closed path: on any persistence error it
//! returns [`AuditError::DurabilityFailed`] and does **not** advance the chain,
//! so a caller performing a protected state change can abort before
//! acknowledging it (the outbox / fail-closed invariant).

use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::canonical::compute_record_hash;
use crate::checkpoint::Checkpoint;
use crate::content::apply_content_mode;
use crate::error::{AuditError, Result};
use crate::event::{AuditRecord, ContentMode, Digest};
use crate::segment::{checkpoint_filename, list_segment_ids, read_segment, segment_filename};
use crate::sign::Signer;

/// Ledger tuning. Defaults are safe for a single-node deployment.
#[derive(Clone, Debug)]
pub struct LedgerConfig {
    /// This node's identity, stamped into every record.
    pub node_id: String,
    /// How much record content to persist (default: digest-only).
    pub content_mode: ContentMode,
    /// Sign every record individually (default false — checkpoints are always
    /// signed, which is sufficient for tamper-evidence and far cheaper).
    pub per_record_sign: bool,
    /// Seal + roll to a new segment after this many records.
    pub segment_max_records: u64,
    /// Emit a checkpoint after this many records.
    pub checkpoint_every: u64,
    /// fsync each append before returning (durable; required for fail-closed).
    pub fsync: bool,
}

impl Default for LedgerConfig {
    fn default() -> Self {
        LedgerConfig {
            node_id: "garmr".to_string(),
            content_mode: ContentMode::DigestOnly,
            per_record_sign: false,
            segment_max_records: 10_000,
            checkpoint_every: 1_000,
            fsync: true,
        }
    }
}

/// What an append returns: enough to reference the record and prove it landed.
#[derive(Clone, Debug)]
pub struct AuditReceipt {
    pub audit_id: String,
    pub global_sequence: u64,
    pub record_hash: Digest,
}

struct Inner {
    segment_id: u64,
    next_seq: u64,
    prev_hash: Digest,
    records_in_segment: u64,
    records_since_ckpt: u64,
    file: File,
    /// Set when a failed append could not be cut back: the length `file` has to
    /// return to before anything more is written.
    torn_at: Option<u64>,
    /// The segments directory, locked for as long as this writer is around.
    _lock: File,
}

/// The audit ledger. Cheap to clone (shares one writer via `Arc`).
#[derive(Clone)]
pub struct AuditLedger {
    dir: PathBuf,
    cfg: LedgerConfig,
    process_id: String,
    signer: Arc<dyn Signer>,
    inner: Arc<Mutex<Inner>>,
}

impl AuditLedger {
    fn segments_dir(dir: &Path) -> PathBuf {
        dir.join("segments")
    }
    fn checkpoints_dir(dir: &Path) -> PathBuf {
        dir.join("checkpoints")
    }

    /// Open (or initialize) a ledger rooted at `dir`, recovering writer state by
    /// scanning the last segment. A torn trailing record is healed; a corrupt
    /// complete record fails the open (fail closed). So does another writer that
    /// has the ledger open ([`AuditError::AlreadyOpen`]).
    pub fn open(dir: impl AsRef<Path>, cfg: LedgerConfig, signer: Arc<dyn Signer>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        let seg_dir = Self::segments_dir(&dir);
        let ckpt_dir = Self::checkpoints_dir(&dir);
        std::fs::create_dir_all(&seg_dir)?;
        std::fs::create_dir_all(&ckpt_dir)?;

        // Before anything is read: what looks like a torn record could be the one
        // another writer is writing. The lock is on the directory, not on a lock
        // file: a command run as root would leave a file that the daemon, which is
        // not root, could not open.
        let lock = File::open(&seg_dir)?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => AuditError::AlreadyOpen,
            TryLockError::Error(e) => e.into(),
        })?;

        let ids = list_segment_ids(&seg_dir)?;
        let (segment_id, next_seq, prev_hash, records_in_segment) = if ids.is_empty() {
            // Fresh ledger: segment 1, sequence starts at 1, genesis prev-hash.
            (1u64, 1u64, Digest::ZERO, 0u64)
        } else {
            let last_id = *ids.last().unwrap();
            let path = seg_dir.join(segment_filename(last_id));
            let read = read_segment(&path)?;
            if read.torn_tail {
                // Heal a crash mid-append by truncating the partial trailing line.
                let f = OpenOptions::new().write(true).open(&path)?;
                f.set_len(read.valid_len)?;
                f.sync_all()?;
            }
            // Verify the recovered segment's internal chain so we never resume on
            // top of a tampered tail. It starts where the segment before it
            // ended: genesis only for the very first one.
            let (start_seq, start_hash) = Self::head_before(&seg_dir, &ids, last_id)?;
            Self::verify_recovered_chain(&read.records, start_seq, start_hash)?;
            let (next_seq, prev_hash) = match read.records.last() {
                Some(last) => (last.global_sequence + 1, last.record_hash),
                None => (start_seq, start_hash),
            };
            (last_id, next_seq, prev_hash, read.records.len() as u64)
        };

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(seg_dir.join(segment_filename(segment_id)))?;

        let process_id = std::process::id().to_string();
        Ok(AuditLedger {
            dir,
            cfg,
            process_id,
            signer,
            inner: Arc::new(Mutex::new(Inner {
                segment_id,
                next_seq,
                prev_hash,
                records_in_segment,
                records_since_ckpt: 0,
                file,
                torn_at: None,
                _lock: lock,
            })),
        })
    }

    /// Recompute the chain over recovered records to detect a tampered tail on
    /// open, starting from the head of the segment before (`start_seq`,
    /// `start_hash`). Fails closed on any mismatch.
    fn verify_recovered_chain(
        records: &[AuditRecord],
        start_seq: u64,
        start_hash: Digest,
    ) -> Result<()> {
        let mut prev = start_hash;
        let mut want = start_seq;
        for r in records {
            if r.previous_hash != prev {
                return Err(AuditError::Integrity(format!(
                    "recovered segment chain broken at sequence {}",
                    r.global_sequence
                )));
            }
            if r.global_sequence != want {
                return Err(AuditError::Integrity(format!(
                    "recovered segment sequence gap: expected {want}, got {}",
                    r.global_sequence
                )));
            }
            if compute_record_hash(r) != r.record_hash {
                return Err(AuditError::Integrity(format!(
                    "recovered record hash mismatch at sequence {}",
                    r.global_sequence
                )));
            }
            prev = r.record_hash;
            want = r.global_sequence + 1;
        }
        Ok(())
    }

    /// Where the chain stood when `last_id` was started: the next sequence and
    /// the previous hash its first record must carry. Genesis for segment 1.
    ///
    /// A missing predecessor is an error. Starting over from genesis would either
    /// refuse a healthy ledger or, for an empty last segment, silently begin a
    /// second chain.
    fn head_before(seg_dir: &Path, ids: &[u64], last_id: u64) -> Result<(u64, Digest)> {
        // Segment ids are consecutive, so a gap is a lost file.
        for id in (1..last_id).rev() {
            if !ids.contains(&id) {
                return Err(AuditError::Integrity(format!(
                    "audit segment {} is missing — restore it from a backup; the ledger \
                     cannot be continued without it",
                    segment_filename(id)
                )));
            }
            let read = read_segment(&seg_dir.join(segment_filename(id)))?;
            if let Some(last) = read.records.last() {
                return Ok((last.global_sequence + 1, last.record_hash));
            }
        }
        Ok((1, Digest::ZERO))
    }

    /// The signer's public key (for building a trust root / offline verification).
    pub fn public_key(&self) -> [u8; 32] {
        self.signer.public_key()
    }

    /// The signer's key id.
    pub fn key_id(&self) -> String {
        self.signer.key_id().to_string()
    }

    /// Write the public key (hex) to `dir/public_key.hex` for convenience export.
    /// This is a convenience copy only; trust must be established out-of-band.
    pub fn export_public_key(&self) -> Result<PathBuf> {
        let path = self.dir.join("public_key.hex");
        std::fs::write(&path, hex::encode(self.signer.public_key()))?;
        Ok(path)
    }

    /// Append a record durably. Fail-closed: on any persistence error the chain
    /// does not advance and the caller must abort the protected action.
    pub fn append(&self, mut rec: AuditRecord) -> Result<AuditReceipt> {
        let mut inner = self.inner.lock().unwrap();

        // Roll to a fresh segment first if the current one is full.
        if inner.records_in_segment >= self.cfg.segment_max_records {
            self.seal_locked(&mut inner)?;
            self.roll_locked(&mut inner)?;
        }

        // Stamp ledger-owned fields.
        rec.audit_id = random_id()?;
        rec.global_sequence = inner.next_seq;
        rec.recorded_at = chrono::Utc::now();
        rec.node_id = self.cfg.node_id.clone();
        rec.process_id = self.process_id.clone();
        rec.content_mode = self.cfg.content_mode;
        apply_content_mode(&mut rec);
        rec.previous_hash = inner.prev_hash;
        // signing_key_id is part of the canonical body, so set it before hashing.
        if self.cfg.per_record_sign {
            rec.signing_key_id = Some(self.signer.key_id().to_string());
        } else {
            rec.signing_key_id = None;
            rec.signature = None;
        }
        rec.record_hash = compute_record_hash(&rec);
        if self.cfg.per_record_sign {
            rec.signature = Some(self.signer.sign(&rec.record_hash.0));
        }

        // Serialize + append one line. On any I/O error, do not advance state.
        let mut line = serde_json::to_vec(&rec).map_err(AuditError::from)?;
        line.push(b'\n');
        let before = self
            .write_line(&mut inner, &line)
            .map_err(|e| AuditError::DurabilityFailed(e.to_string()))?;

        // Advance the chain.
        let head = (inner.prev_hash, inner.records_since_ckpt);
        inner.prev_hash = rec.record_hash;
        inner.next_seq += 1;
        inner.records_in_segment += 1;
        inner.records_since_ckpt += 1;

        // Periodic (unsealed) checkpoint.
        if inner.records_since_ckpt >= self.cfg.checkpoint_every {
            if let Err(e) = self.write_checkpoint_locked(&inner, false) {
                // The caller is told that this failed and refuses the action, so the
                // record must not say that it was done. The next append tries again.
                (inner.prev_hash, inner.records_since_ckpt) = head;
                inner.next_seq -= 1;
                inner.records_in_segment -= 1;
                inner.torn_at = Some(before);
                let _ = self.cut_torn(&mut inner);
                return Err(AuditError::DurabilityFailed(format!("checkpoint: {e}")));
            }
            inner.records_since_ckpt = 0;
        }

        Ok(AuditReceipt {
            audit_id: rec.audit_id,
            global_sequence: rec.global_sequence,
            record_hash: rec.record_hash,
        })
    }

    /// Append one line, or leave the file as it was. Returns its length before.
    ///
    /// A full disk can accept half a line, and a failed fsync can leave a whole
    /// one the caller was told is not there. Either would end up in front of the
    /// next successful append and make the segment unreadable at the next start,
    /// so a failure cuts the file back. If even that fails, the cut is retried
    /// before anything else is written.
    ///
    /// That retry is only remembered in memory. If the process ends before it
    /// succeeds, a whole line that was reported as failed is there at the next start
    /// and is taken for a record: nothing on a disk that refused both the write and
    /// the cut could tell them apart.
    fn write_line(&self, inner: &mut Inner, line: &[u8]) -> std::io::Result<u64> {
        self.cut_torn(inner)?;
        let before = inner.file.metadata()?.len();
        let written = (|| {
            inner.file.write_all(line)?;
            inner.file.flush()?;
            if self.cfg.fsync {
                inner.file.sync_data()?;
            }
            Ok(before)
        })();
        if written.is_err() {
            inner.torn_at = Some(before);
            let _ = self.cut_torn(inner);
        }
        written
    }

    /// Cut off what a failed append left, if anything. Synced like a record: a line
    /// that is already on the disk must not come back after a power cut.
    fn cut_torn(&self, inner: &mut Inner) -> std::io::Result<()> {
        if let Some(len) = inner.torn_at {
            inner.file.set_len(len)?;
            if self.cfg.fsync {
                inner.file.sync_data()?;
            }
            inner.torn_at = None;
        }
        Ok(())
    }

    /// Force an (unsealed) checkpoint over the current chain head.
    pub fn checkpoint(&self) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.next_seq == 1 {
            return Ok(()); // nothing recorded yet
        }
        self.write_checkpoint_locked(&inner, false)?;
        inner.records_since_ckpt = 0;
        Ok(())
    }

    /// Force-seal the current segment and roll to a new one.
    pub fn seal(&self) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.records_in_segment == 0 {
            return Ok(());
        }
        self.seal_locked(&mut inner)?;
        self.roll_locked(&mut inner)?;
        Ok(())
    }

    fn seal_locked(&self, inner: &mut Inner) -> Result<()> {
        if inner.records_in_segment == 0 {
            return Ok(());
        }
        self.write_checkpoint_locked(inner, true)?;
        inner.records_since_ckpt = 0;
        Ok(())
    }

    fn roll_locked(&self, inner: &mut Inner) -> Result<()> {
        // Open the new segment before mutating any writer state, so a failed open
        // (e.g. a read-only directory) leaves the ledger exactly as it was and the
        // append fails closed.
        self.cut_torn(inner)?;
        let new_id = inner.segment_id + 1;
        let path = Self::segments_dir(&self.dir).join(segment_filename(new_id));
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        inner.segment_id = new_id;
        inner.records_in_segment = 0;
        inner.file = file;
        Ok(())
    }

    fn write_checkpoint_locked(&self, inner: &Inner, sealed: bool) -> Result<()> {
        let last_seq = inner.next_seq - 1;
        let cp = Checkpoint::create(
            self.signer.as_ref(),
            &self.cfg.node_id,
            inner.segment_id,
            last_seq,
            inner.prev_hash,
            inner.records_in_segment,
            sealed,
        );
        let path = Self::checkpoints_dir(&self.dir).join(checkpoint_filename(last_seq));
        let bytes = serde_json::to_vec_pretty(&cp)?;
        // Write it elsewhere and rename, so that a checkpoint is there whole or not
        // at all. Half a file from a full disk would stay, since the next attempt
        // has another sequence and so another name, and every later verification
        // would fail on it. Not in `checkpoints/`: a backup or an export that copies
        // that directory would trip over a file that comes and goes.
        let tmp = self.dir.join("checkpoint.tmp");
        let written = (|| {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            if self.cfg.fsync {
                f.sync_all()?;
            }
            std::fs::rename(&tmp, &path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        Ok(written?)
    }

    /// The current chain head (sequence of the last record, or 0 if empty).
    pub fn head_sequence(&self) -> u64 {
        let inner = self.inner.lock().unwrap();
        inner.next_seq.saturating_sub(1)
    }

    /// Do something with the ledger's files while nothing can be appended to them.
    /// Every append waits, so what takes long should be done before.
    pub fn while_quiet<T>(&self, f: impl FnOnce(&Path) -> T) -> T {
        let _inner = self.inner.lock().unwrap();
        f(&self.dir)
    }

    /// The ledger root directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// A random 128-bit audit id, hex-encoded.
fn random_id() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| AuditError::Random(e.to_string()))?;
    Ok(hex::encode(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{verify_dir, SoftwareSigner, TrustRoot};

    /// What a full disk leaves behind: half a line that the append reported as
    /// failed, in a file that could not be cut back at the time.
    #[test]
    fn a_torn_append_is_cut_back_before_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Arc::new(SoftwareSigner::from_seed([9u8; 32]));
        let open =
            || AuditLedger::open(dir.path(), LedgerConfig::default(), signer.clone()).unwrap();
        let ledger = open();
        ledger.append(AuditRecord::new("t", "t")).unwrap();

        // A handle that may only read refuses both the write and the cut.
        let segment = dir.path().join("segments/0000000000000001.jsonl");
        let len = std::fs::metadata(&segment).unwrap().len();
        let read_only = File::open(&segment).unwrap();
        let mut file = std::mem::replace(&mut ledger.inner.lock().unwrap().file, read_only);
        ledger.append(AuditRecord::new("t", "t")).unwrap_err();
        assert_eq!(ledger.inner.lock().unwrap().torn_at, Some(len));
        file.write_all(b"{\"half\":").unwrap();
        ledger.inner.lock().unwrap().file = file;

        ledger.append(AuditRecord::new("t", "t")).unwrap();
        drop(ledger);

        let ledger = open();
        ledger.append(AuditRecord::new("t", "t")).unwrap();
        let root = TrustRoot::from_public_key(ledger.public_key());
        let report = verify_dir(dir.path(), &root).unwrap();
        assert!(report.ok, "{:?}", report.findings);
        assert_eq!(report.records_checked, 3);
    }
}
