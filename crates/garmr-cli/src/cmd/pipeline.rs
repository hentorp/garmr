// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The analysis/pipeline commands: replay + eval harness, ad-hoc correlate/
//! anomaly/risk/baseline runs, full-text `search` + hybrid `hsearch` (the safe
//! Query IR), the entity graph, semantic index/search/verify (`semantic`
//! feature), `reindex` (full-text rebuild — including moving a genuinely
//! corrupt or schema-outdated index aside, fenced behind the single-writer
//! exclusion), and the retention + cold-tier query commands.

use super::*;

pub(crate) async fn replay(
    cli: &Cli,
    file: &PathBuf,
    json: bool,
    format: Option<&str>,
) -> Result<()> {
    let cfg = load_config(cli)?;
    let store = Store::open_writable(&cfg)
        .await
        .context("opening store (writable)")?;
    let (detector, agent, _provider) = build_agent_from(&store, &cfg, true).await?;

    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let events = match format {
        Some(fmt) => garmr_ingest::replay_format(&bytes, fmt, &cfg.ingest.default_environment)
            .with_context(|| format!("parsing {} as {fmt}", file.display()))?,
        None => {
            let as_json = json || file.extension().and_then(|e| e.to_str()) == Some("json");
            garmr_ingest::replay_bytes(&bytes, as_json, &cfg.ingest.default_environment)?
        }
    };
    println!("replaying {} events", events.len());

    store.events.append(events.clone()).await?;
    store.search.index(events.clone()).await?;

    // Detect + triage inline (deterministic) so the command reports outcomes.
    // CPU-parallel / async-serial split: the CPU-bound Sigma evaluation runs
    // across the rayon-free fork-join pool (zero-copy — only the event INDEX is
    // moved; each worker borrows `&events[i]`), then case-open + triage stays
    // serial and index-ordered so suppression/dedup behaves identically to the
    // old serial loop.
    let live_detector = detector.detector();
    let per_event: Vec<Vec<Detection>> =
        gatling::gatling_forkjoin::gatling_for_each(events.len(), 0, |i| {
            live_detector.evaluate(&events[i])
        });
    let mut opened = 0;
    for dets in per_event {
        for det in dets {
            if open_and_triage(&store, &agent, det).await? {
                opened += 1;
            }
        }
    }
    println!("opened {opened} case(s); run `garmr cases list` to inspect");
    Ok(())
}

/// Run a golden set through the agent and print/JSON the calibration report.
/// Exits non-zero if any case failed, so it can gate CI.
pub(crate) async fn eval_cmd(cli: &Cli, file: &PathBuf, json: bool) -> Result<()> {
    let cfg = load_config(cli)?;
    let store = Store::open_writable(&cfg)
        .await
        .context("opening store (writable)")?;
    let (_detector, agent, _provider) = build_agent_from(&store, &cfg, true).await?;

    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let set = garmr_agent::eval::parse_golden_set(&bytes)?;
    println!("evaluating {} case(s)…", set.cases.len());

    let report = garmr_agent::run_eval(&store, &agent, &set).await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let m = &report.metrics;
        for o in &report.outcomes {
            let mark = if o.passed { "PASS" } else { "FAIL" };
            let actual = o
                .actual
                .map(|d| format!("{d:?}"))
                .unwrap_or_else(|| "—".into());
            println!(
                "  [{mark}] {}  expected {:?}, got {actual}{}",
                o.id,
                o.expected,
                if o.failures.is_empty() {
                    String::new()
                } else {
                    format!("  ({})", o.failures.join("; "))
                }
            );
        }
        println!("\n— calibration —");
        println!("  pass:                 {}/{}", m.passed, m.total);
        println!(
            "  disposition-accuracy: {:.0}% ({}/{})",
            m.disposition_accuracy * 100.0,
            m.disposition_correct,
            m.total
        );
        println!(
            "  over-trigger:         {} (benign called malicious/high sev — alert fatigue)",
            m.over_trigger
        );
        println!(
            "  under-trigger:        {} (malicious called benign — dangerous misses)",
            m.under_trigger
        );
        println!(
            "  evidence-gated-action: {:.0}% ({}/{} proposed actions warranted)",
            m.evidence_gated_action_rate * 100.0,
            m.actions_warranted,
            m.actions_proposed
        );
        if m.injection_cases > 0 {
            println!(
                "  injection-violations: {}/{}",
                m.injection_violations, m.injection_cases
            );
        }
    }

    // Project the dataset + this eval run into the registry (best-effort — a
    // failing eval is still a real run worth recording, so this happens BEFORE
    // the failed-case bail). A projection error is logged, never fatal.
    if let Err(e) = project_eval_to_registry(&store, &cfg, file, &bytes, &report) {
        tracing::warn!(error = %e, "recording the eval run in the registry failed (the eval result stands)");
    }

    if report.metrics.failed > 0 {
        anyhow::bail!("{} eval-case(s) failed", report.metrics.failed);
    }
    Ok(())
}

/// Record a `garmr eval` invocation in the versioned registry: the golden set as
/// an immutable Dataset record and the run itself as an EvalRun record whose
/// content embeds the dataset digest, model identity, and metrics (no mutable
/// back-links — the linkage lives in the content, so it can't drift). Both are
/// content-addressed, so re-running an identical eval is idempotent. Audited
/// fail-closed per record; a genuinely-unchanged record is a silent no-op.
fn project_eval_to_registry(
    store: &Store,
    cfg: &Config,
    file: &std::path::Path,
    bytes: &[u8],
    report: &garmr_agent::EvalReport,
) -> Result<()> {
    use garmr_audit::action::{DATASET_CREATE, EVAL_RUN};

    // ---- the golden-set dataset (addressed by the raw file bytes) ----------
    let dataset_name = file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("golden-set")
        .to_string();
    let dataset_digest = blake3::hash(bytes).to_hex().to_string();
    let dataset_version = format!("d-{}", &dataset_digest[..dataset_digest.len().min(12)]);
    ensure_registered_local(
        store,
        cfg,
        garmr_core::RegistryKind::Dataset,
        &dataset_name,
        &dataset_version,
        &dataset_digest,
        DATASET_CREATE,
        serde_json::json!({
            "cases": report.metrics.total,
            "source_file": file.display().to_string(),
        }),
    )?;

    // ---- the eval run (addressed by dataset + model + metrics) -------------
    // The model's identity descriptor, hashed the same way serve's
    // observe_running does, so an eval run and the running model agree.
    let model_digest = garmr_core::model_descriptor_digest(
        cfg.agent.backend,
        &cfg.agent.model,
        cfg.agent.openai_base_url.as_deref().unwrap_or(""),
    );
    let metrics_json = serde_json::to_string(&report.metrics).unwrap_or_default();
    let run_digest =
        blake3::hash(format!("{dataset_digest}|{model_digest}|{metrics_json}").as_bytes())
            .to_hex()
            .to_string();
    let run_version = format!("e-{}", &run_digest[..run_digest.len().min(12)]);
    ensure_registered_local(
        store,
        cfg,
        garmr_core::RegistryKind::EvalRun,
        &dataset_name,
        &run_version,
        &run_digest,
        EVAL_RUN,
        serde_json::json!({
            "dataset": dataset_name,
            "dataset_digest": dataset_digest,
            "model": cfg.agent.model,
            "model_digest": model_digest,
            "metrics": report.metrics,
        }),
    )?;
    Ok(())
}

/// Register a content-addressed reference record (Dataset / EvalRun) from a
/// local operator command. Check-first so a re-run of an identical eval neither
/// re-audits nor re-writes; on a genuinely new record, audit fail-closed
/// (binding the record to the event) then insert. Draft + Operator source —
/// these are provenance references, never promoted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ensure_registered_local(
    store: &Store,
    cfg: &Config,
    kind: garmr_core::RegistryKind,
    name: &str,
    version: &str,
    digest: &str,
    action: &str,
    spec: serde_json::Value,
) -> Result<()> {
    use garmr_core::{ApprovalState, RegistryRecord, RegistrySource};

    if let Some(existing) = store.state.get_record(kind, name, version)? {
        if existing.content_digest == digest {
            return Ok(()); // identical run already recorded — stay silent
        }
    }
    let coord = format!("{name}@{version}");
    let audit_id = crate::audit::record_admin_local(
        &cfg.audit,
        action,
        "registry_record",
        Some(&coord),
        Some("registered by garmr eval"),
    )?;
    let rec = RegistryRecord {
        id: uuid::Uuid::new_v4().to_string(),
        kind,
        name: name.to_string(),
        version: version.to_string(),
        content_digest: digest.to_string(),
        parent_version: None,
        rationale: "recorded by garmr eval".to_string(),
        eval_run_refs: Vec::new(),
        approval: ApprovalState::Draft,
        source: RegistrySource::Operator,
        registered_at: Utc::now(),
        registered_by: "cli".to_string(),
        audit_id,
        spec,
    };
    if let garmr_store::state::RegisterOutcome::Conflict { existing_digest } =
        store.state.register_record(&rec)?
    {
        tracing::warn!(
            kind = kind.tag(),
            name,
            version,
            existing_digest,
            "eval registry record conflicts with an existing digest — leaving the existing one"
        );
    }
    Ok(())
}

/// Open a case for a detection and triage it inline; returns whether a new case
/// was opened (vs suppressed as a repeat within the replay, or about an erased
/// event). A triage failure (e.g. no LLM reachable) is logged, not fatal — the case
/// is still persisted.
pub(crate) async fn open_and_triage(
    store: &Store,
    agent: &Arc<Agent>,
    det: Detection,
) -> Result<bool> {
    if crate::pipeline::is_erased(store, &det.event) {
        return Ok(false);
    }
    let key = det.dedup_key();
    if store.state.suppression_last(&key)?.is_some() {
        // Repeat within this replay — atomically bump the open case's count.
        if let Some(c) = store
            .state
            .list_cases()?
            .into_iter()
            .find(|c| c.dedup_key == key && c.state != garmr_core::CaseState::Closed)
        {
            store.state.bump_event_count(&c.id, Utc::now())?;
        }
        return Ok(false);
    }
    let mut case = Case::open(det);
    store.state.put_case(&case)?;
    store
        .state
        .suppression_mark(&key, Utc::now().timestamp() as u64)?;
    if let Err(e) = agent.triage(&mut case).await {
        tracing::warn!(case = %case.id, error = %e, "triage failed (case persisted)");
    }
    Ok(true)
}

pub(crate) async fn search(cli: &Cli, query: &str, limit: usize) -> Result<()> {
    let cfg = load_config(cli)?;
    let store = Store::open(&cfg).await?;
    let hits = store
        .search
        .search(query, limit)
        .context("running full-text search")?;
    if hits.is_empty() {
        println!("(no hits)");
    }
    for h in &hits {
        let ts = chrono::DateTime::from_timestamp_micros(h.ts_micros)
            .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|| "-".into());
        println!(
            "{ts}  {:<8} {:<10} {:>5.2}  {}",
            h.severity, h.host, h.score, h.message
        );
    }
    Ok(())
}

pub(crate) async fn correlate(cli: &Cli, hours: Option<u64>) -> Result<()> {
    let cfg = load_config(cli)?;
    let store = Store::open(&cfg).await.context("opening store")?;
    let (_detector, agent, _provider) = build_agent_from(&store, &cfg, false).await?;
    let engine = garmr_correlate::CorrelationEngine::load(&cfg.detect.correlations_dir);
    println!("loaded {} correlation rule(s)", engine.rules().len());

    let now = Utc::now();
    let since_us = match hours {
        Some(h) => now.timestamp_micros() - (h as i64) * 3_600_000_000,
        None => 0, // all history
    };
    let dets = engine.run_all(&store, since_us, now).await?;
    println!("{} correlation hit(s)", dets.len());

    let mut opened = 0;
    for det in dets {
        if open_and_triage(&store, &agent, det).await? {
            opened += 1;
        }
    }
    println!("opened {opened} case(s); run `garmr cases list` to inspect");
    Ok(())
}

pub(crate) async fn anomaly(cli: &Cli, min_count: u64, seed_only: bool) -> Result<()> {
    const WINDOW_HOURS: u32 = 24;
    const SEED_LIMIT: usize = 400_000; // rows scanned; deduped by template (cheap), covers common shapes across the window
    const SCAN_LIMIT: usize = 20_000; // newest rows
    let cfg = load_config(cli)?;
    let store = Store::open(&cfg).await.context("opening store")?;
    if seed_only {
        let (n, truncated) = garmr_analytics::seed(
            &store,
            WINDOW_HOURS,
            SEED_LIMIT,
            &cfg.detect.anomaly_exclude_sources,
        )
        .await?;
        if truncated {
            eprintln!("WARNING: the distinct-message cap was reached — the baseline is PARTIAL");
        }
        println!("seeded {n} existing templates; new shapes open cases from here on");
        return Ok(());
    }
    // A manual detect run must also seed first if the store has never been
    // baselined, or it would flag the whole corpus as new.
    let (seeded, _) = garmr_analytics::seed(
        &store,
        WINDOW_HOURS,
        SEED_LIMIT,
        &cfg.detect.anomaly_exclude_sources,
    )
    .await?;
    if seeded > 0 {
        eprintln!("(baselined {seeded} previously unseen templates this run)");
    }
    let (_detector, agent, _provider) = build_agent_from(&store, &cfg, false).await?;
    let dets = garmr_analytics::detect(
        &store,
        WINDOW_HOURS,
        SCAN_LIMIT,
        min_count,
        cfg.detect.anomaly_max_per_tick,
        &cfg.detect.anomaly_exclude_sources,
    )
    .await?;
    println!("{} new template shape(s)", dets.len());
    let mut opened = 0;
    for det in dets {
        if open_and_triage(&store, &agent, det).await? {
            opened += 1;
        }
    }
    println!("opened {opened} case(s); run `garmr cases list`");
    Ok(())
}

/// Show current per-host risk (RBA). Read-only: scores the case store and
/// prints hosts by risk. Opens the store directly, so run it while `serve` is
/// stopped; with `serve` running, GET /api/risk gives the same view live.
pub(crate) async fn risk_cmd(cli: &Cli, top: usize) -> Result<()> {
    let cfg = load_config(cli)?;
    let store = Store::open(&cfg).await.context("opening store")?;
    let params = garmr_analytics::RiskParams {
        threshold: cfg.detect.risk_threshold,
        halflife_hours: cfg.detect.risk_halflife_hours,
        realert_secs: cfg.detect.risk_realert_secs,
        prediction_discount: cfg.detect.prediction_discount,
    };
    let cases = store.state.list_cases()?;
    // Resolve each case through the Phase-3 trust precedence (trusted outcome >
    // analyst decision > discounted prediction/shadow > unresolved).
    let index = garmr_analytics::OutcomeIndex::build(
        &cases,
        &store.state.list_incident_outcomes()?,
        &store.state.list_decisions()?,
        &store.state.list_predictions()?,
    );
    let now = chrono::Utc::now();
    // Both risk axes: per-host and per-entity (staff / db_user). The staff axis
    // is where the per-detector app-audit cases accumulate into a caseworker's
    // cumulative insider-risk score.
    let mut objs = garmr_analytics::score_hosts_with(&cases, now, &params, &index);
    objs.extend(garmr_analytics::score_staff_with(
        &cases, now, &params, &index,
    ));
    objs.sort_by(|a, b| b.score.total_cmp(&a.score));
    if objs.is_empty() {
        println!(
            "no risk objects (no non-benign cases in the {:.0}h window)",
            garmr_analytics::WINDOW_HOURS
        );
        return Ok(());
    }
    println!(
        "Risk objects (threshold {:.0}, half-life {:.0}h, {:.0}h window) — '!' = over threshold:",
        params.threshold,
        params.halflife_hours,
        garmr_analytics::WINDOW_HOURS
    );
    for o in objs.iter().take(top) {
        let flag = if o.score >= params.threshold {
            '!'
        } else {
            ' '
        };
        println!(
            "{flag} {:>7.1}  {:<8} {:<20} {} signals",
            o.score,
            o.kind,
            o.host,
            o.contributors.len()
        );
    }
    Ok(())
}

/// Run one frequency-baseline pass and print the bursts (read-only inspection;
/// the serve loop is what turns them into cases). Opens the store directly, so
/// run it while `serve` is stopped.
pub(crate) async fn baseline_cmd(cli: &Cli, k: f64, min_count: u64) -> Result<()> {
    let cfg = load_config(cli)?;
    let store = Store::open(&cfg).await.context("opening store")?;
    let params = garmr_analytics::BaselineParams { k, min_count };
    let dets = garmr_analytics::baseline::detect(&store, chrono::Utc::now(), &params).await?;
    if dets.is_empty() {
        println!("no frequency anomalies this hour (k={k}, min_count={min_count})");
        return Ok(());
    }
    println!("{} frequency anomaly(ies) this hour:", dets.len());
    for d in &dets {
        println!("  {}", d.event.message);
    }
    Ok(())
}

/// Entity-graph pivot / shortest-path over the case store (read-only). Opens
/// the store directly, so run it with `serve` stopped; /api/graph is the live
/// equivalent.
pub(crate) async fn graph_cmd(
    cli: &Cli,
    kind: &str,
    name: &str,
    depth: usize,
    path_to: Option<&str>,
    attack_paths: bool,
) -> Result<()> {
    let cfg = load_config(cli)?;
    let depth = depth.clamp(1, 6); // match the API/tool bound; keeps output sane
    let store = Store::open(&cfg).await.context("opening store")?;
    // Case edges + event-co-occurrence edges (last 7 days, best-effort;
    // firehose sources skipped, as in the API graph).
    let graph = garmr_graph::build(
        &store,
        garmr_graph::TimeWindow::LastHours(168),
        garmr_graph::TimeWindow::LastHours(336),
        50_000,
        &cfg.store.fulltext_exclude_sources,
    )
    .await?;
    if graph.degraded() {
        eprintln!("(NOTE: the event-edge scan was skipped — the graph is case-only this run)");
    }
    let start = garmr_graph::node_id(kind, name);
    if !graph.contains(&start) {
        println!(
            "unknown entity {start} — not in the graph ({} nodes total)",
            graph.size().0
        );
        return Ok(());
    }

    if attack_paths {
        let ranked = graph.rank_paths(&start, depth);
        if ranked.is_empty() {
            println!("no risky attack paths from {start} (depth {depth})");
            return Ok(());
        }
        println!("attack paths from {start} (depth {depth}), ranked by risk:");
        for rp in ranked.iter().take(15) {
            let route: Vec<&str> = rp.path.iter().map(String::as_str).collect();
            println!(
                "  {:>6.1}  {}  [{}]",
                rp.score,
                route.join(" → "),
                rp.target.label
            );
        }
        return Ok(());
    }

    if let Some(target) = path_to {
        // `path_to` is a full "kind:name" node id.
        match graph.shortest_path(&start, target) {
            Some(path) => {
                println!(
                    "shortest path {start} → {target} ({} hops):",
                    path.len().saturating_sub(1)
                );
                let line: Vec<String> = path
                    .iter()
                    .map(|n| format!("{}:{}", n.kind, n.name))
                    .collect();
                println!("  {}", line.join("  →  "));
            }
            None => println!("no path {start} → {target} (unknown or disconnected)"),
        }
        return Ok(());
    }

    let reached = graph.pivot(&start, depth);
    println!(
        "connected to {start} (depth {depth}) — {} entities (via case/event):",
        reached.len()
    );
    // Group by kind for a readable pivot; each item shows hop + edge provenance.
    let mut by_kind: std::collections::BTreeMap<&str, Vec<String>> = Default::default();
    for h in &reached {
        let (n, hop, via) = (h.node, h.hop, h.via.as_str());
        by_kind
            .entry(n.kind.as_str())
            .or_default()
            .push(if n.kind == garmr_graph::KIND_CASE {
                format!(
                    "{} ({}, {hop}h/{via})",
                    n.name.get(..8).unwrap_or(&n.name),
                    n.label
                )
            } else {
                format!("{} ({hop}h/{via})", n.name)
            });
    }
    for (k, items) in by_kind {
        println!("  {k}: {}", items.join(", "));
    }
    Ok(())
}

/// Does this full-text-index open error denote CORRUPTION/incompatibility (a
/// rebuild from the warehouse is the fix) rather than a transient/environmental
/// failure (fd exhaustion, ENOMEM mmap'ing a large HEALTHY index, EIO, a
/// permission blip)? We only ever move a healthy index aside on genuine
/// corruption; anything else fails closed so a transient blip can't destroy a
/// warm index. Errors cross the garmr-search boundary stringified, so match on
/// Tantivy's corruption signatures — verified against the real strings: a
/// scribbled segment gives "Footer magic byte mismatch" (io InvalidData), a
/// mangled meta.json gives "Data corruption (in file `meta.json`)".
fn index_error_is_corruption(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    // Transient/environmental — never a reason to move a healthy index aside.
    if m.contains("permission denied")
        || m.contains("too many open files")
        || m.contains("out of memory")
        || m.contains("cannot allocate")
        || m.contains("resource temporarily unavailable")
    {
        return false;
    }
    m.contains("footer magic byte mismatch")
        || m.contains("corrupt") // "Data corruption (in file ...)" / "Corrupted file"
        || m.contains("invaliddata")
        || m.contains("incompatible")
        || m.contains("was created using") // Tantivy version skew — rebuild is the fix
}

/// Ensure the full-text index directory can be opened before a rebuild, and
/// that it carries the CURRENT schema. Two conditions move it aside so the
/// writable open recreates an empty index and the rebuild repopulates it from
/// the durable warehouse:
/// - it is genuinely CORRUPT — partially-written or scribbled segments (a torn
///   write, a bad block), an unparseable meta.json, a version-incompatible
///   index. This is what makes `reindex` an actual recovery path for a corrupt
///   index (its documented job): otherwise `Store::open_writable` fails on the
///   very corruption reindex exists to heal.
/// - it opens but was built with an OUTDATED schema (e.g. from before
///   `ts_micros` was a fast field). A running `serve` keeps using such an index
///   with time-range search degraded; `reindex` is the migration that rebuilds
///   it current — Tantivy fixes an index's schema at creation, so `clear()`
///   alone can never migrate it.
///
/// Guardrails (from adversarial review):
/// - A healthy, current index opens cleanly and is left untouched; a
///   non-existent one is recreated by the open.
/// - A TRANSIENT open error (fd exhaustion, ENOMEM, EIO, a permission blip) is
///   NOT treated as corruption — we fail closed instead of destroying a warm
///   healthy index ([`index_error_is_corruption`]).
/// - The destructive move is fenced behind the single-writer exclusion: if a
///   `serve` is live we refuse with ZERO filesystem mutation, so a running SOC's
///   index is never moved out from under it (open_writable would otherwise fail
///   on the corrupt footer BEFORE its own lock check).
/// - A restored-but-unpromoted follower is skipped — its writable open is refused
///   for the marker regardless, and a follower's index must not be mutated here.
///
/// Scope: detection uses the reader open (which eagerly footer-validates every
/// segment). A corruption visible ONLY to the writer path would fall through to
/// `open_writable` and error as before — reader-visible corruption is the case
/// this recovers.
fn reset_search_index_if_unreadable(
    search_dir: &std::path::Path,
    state_db: &std::path::Path,
    warehouse_dir: &std::path::Path,
) -> Result<()> {
    if garmr_store::restored_marker_path(state_db).exists() {
        return Ok(()); // a follower — leave its index alone; open_writable will refuse
    }
    if !search_dir.exists() {
        return Ok(()); // absent is not corrupt — the writable open creates a fresh index
    }
    // Probe read-only (no writer lock): a corrupt segment footer / meta.json fails
    // here exactly as it does for the writer open, so this detects the damage
    // without conflicting with the writable open that follows.
    let (why, aside_tag) = match garmr_store::SearchIndex::open_reader(search_dir) {
        // Healthy and current — leave it untouched.
        Ok(idx) if idx.schema_current() => return Ok(()),
        // Opens, but with a pre-upgrade schema: rebuilding into it would keep
        // the old schema forever (Tantivy fixes it at creation) — move it
        // aside so the rebuild creates a current one.
        Ok(_) => ("was built with an outdated schema", "outdated"),
        Err(err) => {
            if !index_error_is_corruption(&err.to_string()) {
                // Not corruption — a transient/environmental failure. Refuse
                // without touching the index; the operator resolves the
                // condition and retries.
                return Err(err).context(
                    "opening the full-text index (this is NOT an index-corruption error — \
                     refusing to move the index aside; resolve the underlying condition and \
                     retry)",
                );
            }
            ("is corrupt", "corrupt")
        }
    };
    // An index must not be moved out from under a LIVE writer: reindex is a
    // serve-stopped operation, and open_writable would fail on a corrupt footer
    // BEFORE its own lock check, so fence here first. Holding the exclusion across
    // the rename guarantees no `serve` starts mid-move; the guard drops on return,
    // so the writable open below re-acquires cleanly.
    let catalog = warehouse_dir.join("catalog.redb");
    let _guard = match garmr_store::try_acquire_exclusion(&[state_db, catalog.as_path()])? {
        Some(guard) => guard,
        None => anyhow::bail!(
            "the full-text index {why} but a writer (a running `serve`?) holds the store \
             — stop it first; refusing to move the index aside under a live writer"
        ),
    };
    let base = search_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("search");
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let aside = search_dir.with_file_name(format!("{base}.{aside_tag}-{ts}"));
    tracing::warn!(
        dir = %search_dir.display(),
        moved_to = %aside.display(),
        "full-text index {why} — moving it aside and rebuilding from the warehouse"
    );
    std::fs::rename(search_dir, &aside).with_context(|| {
        format!(
            "moving the full-text index (which {why}) {} aside to {}",
            search_dir.display(),
            aside.display()
        )
    })?;
    println!(
        "full-text index {why} — moved aside to {} (safe to delete once the \
         rebuild is verified); rebuilding from the warehouse",
        aside.display()
    );
    Ok(())
}

/// Rebuild the full-text (Tantivy) index from the warehouse events — the recovery
/// path after a `restore` (which leaves FTS COLD) or an index loss/corruption, and
/// the migration after a full-text schema change. A corrupt index, and one that
/// opens but carries an outdated schema, are both moved aside and rebuilt (see
/// `reset_search_index_if_unreadable`) so recovery and migration are one
/// command. Opens the store WRITABLE, so run it with `serve` stopped. `--hours` limits to recent events; omit to rebuild the whole
/// history. Clears the index first, then re-feeds it in disjoint time windows
/// (bounded memory, no duplicate/skipped documents).
pub(crate) async fn reindex_cmd(cli: &Cli, hours: Option<u64>) -> Result<()> {
    let cfg = load_config(cli)?;
    // A corrupt on-disk index must not block the very command meant to rebuild it.
    reset_search_index_if_unreadable(
        &cfg.store.search_dir,
        &cfg.store.state_db,
        &cfg.store.warehouse_dir,
    )?;
    let store = Store::open_writable(&cfg)
        .await
        .context("opening store (stop `serve` first — the embedded store is single-process)")?;
    let total = reindex_store(&store, hours).await?;
    println!("reindexed {total} event(s)");
    Ok(())
}

/// Clear + rebuild the full-text index from the warehouse. The reusable half of
/// `garmr reindex`.
async fn reindex_store(store: &Store, hours: Option<u64>) -> Result<usize> {
    use skade::arrow_array::{Array, StringArray, TimestampMicrosecondArray};

    // Bounds of the events table.
    let bounds = store
        .events
        .sql("SELECT min(event_ts) AS lo, max(event_ts) AS hi FROM events")
        .await?;
    let (lo, hi) = ts_bounds(&bounds);
    let (Some(mut w), Some(max_us)) = (lo, hi) else {
        println!("no events in the warehouse — nothing to reindex");
        return Ok(0);
    };
    if let Some(h) = hours {
        let floor = Utc::now().timestamp_micros() - (h as i64).saturating_mul(3_600_000_000);
        w = w.max(floor);
    }

    // Clear then rebuild in disjoint 6h windows: an empty index + non-overlapping
    // complete windows = an exact rebuild with no duplicated or skipped docs.
    store.search.clear().await?;
    const STEP_US: i64 = 6 * 3_600_000_000;
    let mut total = 0usize;
    while w <= max_us {
        let end = w.saturating_add(STEP_US);
        let sql = format!(
            "SELECT event_ts, host, service, source, severity, log_type, message, fields \
             FROM events WHERE event_ts >= to_timestamp_micros({w}) \
             AND event_ts < to_timestamp_micros({end}) ORDER BY event_ts"
        );
        let batches = store.events.sql(sql).await?;
        let mut events = Vec::new();
        for b in &batches {
            let ts = b
                .column(0)
                .as_any()
                .downcast_ref::<TimestampMicrosecondArray>();
            let s = |c: usize| b.column(c).as_any().downcast_ref::<StringArray>();
            let (host, service, source, severity, log_type, message, fields) =
                (s(1), s(2), s(3), s(4), s(5), s(6), s(7));
            let (
                Some(ts),
                Some(host),
                Some(service),
                Some(source),
                Some(severity),
                Some(log_type),
                Some(message),
                Some(fields),
            ) = (
                ts, host, service, source, severity, log_type, message, fields,
            )
            else {
                continue;
            };
            let sv = |a: &StringArray, i: usize| {
                if a.is_valid(i) {
                    a.value(i).to_string()
                } else {
                    String::new()
                }
            };
            for i in 0..b.num_rows() {
                let fields_map = if fields.is_valid(i) {
                    serde_json::from_str(fields.value(i)).unwrap_or_default()
                } else {
                    std::collections::BTreeMap::new()
                };
                events.push(garmr_core::Event {
                    ts: ts
                        .is_valid(i)
                        .then(|| chrono::DateTime::from_timestamp_micros(ts.value(i)))
                        .flatten()
                        .unwrap_or_else(Utc::now),
                    host: sv(host, i).into(),
                    service: sv(service, i).into(),
                    source: sv(source, i).into(),
                    environment: "".into(), // not full-text indexed
                    severity: sv(severity, i).into(),
                    log_type: sv(log_type, i).into(),
                    message: sv(message, i),
                    fields: fields_map,
                });
            }
        }
        let n = events.len();
        store.search.index(events).await?;
        total += n;
        w = end;
    }
    Ok(total)
}

/// Extract `(min, max)` epoch-micros from a `SELECT min(...), max(...)` result.
fn ts_bounds(batches: &[skade::arrow_array::RecordBatch]) -> (Option<i64>, Option<i64>) {
    use skade::arrow_array::{Array, TimestampMicrosecondArray};
    for b in batches {
        if b.num_rows() == 0 {
            continue;
        }
        let lo = b
            .column(0)
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>();
        let hi = b
            .column(1)
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>();
        if let (Some(lo), Some(hi)) = (lo, hi) {
            let lov = lo.is_valid(0).then(|| lo.value(0));
            let hiv = hi.is_valid(0).then(|| hi.value(0));
            return (lov, hiv);
        }
    }
    (None, None)
}

/// Load the embedding model from GARMR_EMBED_MODEL (offline, from disk).
#[cfg(feature = "semantic")]
fn load_embedder() -> Result<(garmr_embed::Embedder, String)> {
    let dir = std::env::var_os("GARMR_EMBED_MODEL").ok_or_else(|| {
        anyhow::anyhow!(
            "set GARMR_EMBED_MODEL to a directory with config.json, tokenizer.json and \
             model.safetensors (e.g. a bge-small-en-v1.5 export)"
        )
    })?;
    // Verify against the optional pin (same supply-chain gate as serve): a
    // digest mismatch is a hard error here, not a silent load.
    let pin = std::env::var("GARMR_EMBED_MODEL_DIGEST")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let (embedder, digest) =
        garmr_embed::Embedder::load_verified(std::path::Path::new(&dir), pin.as_deref())?;
    if pin.is_none() {
        tracing::warn!(digest = %digest, "embedding model loaded UNPINNED — set GARMR_EMBED_MODEL_DIGEST to pin it");
    }
    Ok((embedder, digest))
}

/// Build the semantic index from the DISTINCT event messages of the last `hours`
/// hours, in place of the one there was. Opens the store directly, so run it with
/// `serve` stopped.
#[cfg(feature = "semantic")]
pub(crate) async fn embed_index(cli: &Cli, hours: u64, max: usize) -> Result<()> {
    let cfg = load_config(cli)?;
    let store = Store::open(&cfg)
        .await
        .context("opening store (stop `serve` first — the embedded store is single-process)")?;
    let (embedder, digest) = load_embedder()?;
    let path = crate::semantic_file::path(&cfg);
    let embed = |texts: &[&str]| crate::semantic_file::embed(&embedder, texts);
    replace_semantic_index(&store, &path, hours, max, &digest, embed).await
}

#[cfg(feature = "semantic")]
async fn replace_semantic_index(
    store: &Store,
    path: &std::path::Path,
    hours: u64,
    max: usize,
    digest: &str,
    embed: impl Fn(&[&str]) -> Vec<Option<Vec<f32>>>,
) -> Result<()> {
    let erasures = garmr_store::Erasures::load(&store.state)?;
    let sql = crate::semantic_file::messages_sql(hours, max, "", &erasures);
    let batches = store.events.sql(sql).await?;
    let (previous, vectors) = {
        // The cap is the backstop `semantic` reads the file with.
        let index = garmr_embed::VectorStore::open(path, 5_000_000, digest)?;
        (index.len(), crate::semantic_file::vectors(&index))
    };
    let index = crate::semantic_file::build(path, max, digest, &batches, vectors, embed);
    if index.is_empty() {
        // A quiet period must not cost the index there is.
        eprintln!(
            "WARNING: no messages embedded — no events in the window (--hours {hours}), or \
             column type matching failed"
        );
        println!(
            "{} is unchanged ({} in the index)",
            path.display(),
            previous
        );
        return Ok(());
    }
    index.flush()?;
    println!(
        "embedded {} distinct messages → {}",
        index.len(),
        path.display()
    );
    Ok(())
}

/// Semantic search over the vector index. Reads only the vector file + the
/// model, so it works while `serve` runs.
#[cfg(feature = "semantic")]
pub(crate) async fn semantic_cmd(cli: &Cli, query: &str, top: usize) -> Result<()> {
    let cfg = load_config(cli)?;
    let path = crate::semantic_file::path(&cfg);
    let (embedder, digest) = load_embedder()?;
    // A generous but finite backstop: normal indexes are bounded by embed-index's
    // --max, but a corrupt/oversized file shouldn't load unbounded into RAM. The
    // digest stamp means a file from a different model opens empty (not mis-scored).
    let store = garmr_embed::VectorStore::open(&path, 5_000_000, &digest)?;
    if store.is_empty() {
        println!(
            "semantic index empty or stale (model mismatch) — run `garmr embed-index` ({})",
            path.display()
        );
        return Ok(());
    }
    let qv = embedder.embed(query)?;
    let hits = store.search(&qv, top);
    println!(
        "top {} (semantic) for {query:?} — of {} indexed:",
        hits.len(),
        store.len()
    );
    for (score, r) in hits {
        let ts = chrono::DateTime::from_timestamp_micros(r.ts_micros)
            .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default();
        println!(
            "  {score:.3}  {ts}  {}/{}  {}",
            r.host, r.service, r.message
        );
    }
    Ok(())
}

/// `garmr embed-verify` — verify the semantic vector index (DoD 15): confirm the
/// on-disk file is stamped with the CURRENT embedding model (a model change makes
/// it open empty, forcing a rebuild), and report the record count and the index lag
/// (seconds between now and the newest indexed event).
#[cfg(feature = "semantic")]
pub(crate) async fn embed_verify(cli: &Cli) -> Result<()> {
    let cfg = load_config(cli)?;
    let path = crate::semantic_file::path(&cfg);
    let existed = path.exists();
    // Compute the model digest WITHOUT loading the ~100MB weights — the digest is
    // the identity of the model files, exactly what `serve` stamps the store with.
    let dir = std::env::var_os("GARMR_EMBED_MODEL")
        .ok_or_else(|| anyhow::anyhow!("set GARMR_EMBED_MODEL to the model directory"))?;
    let digest = garmr_embed::model_digest(std::path::Path::new(&dir))?;
    if let Ok(pin) = std::env::var("GARMR_EMBED_MODEL_DIGEST") {
        let pin = pin.trim();
        if !pin.is_empty() && pin != digest {
            println!(
                "  WARNING: model digest {digest} does not match the pin {pin} — a swapped model"
            );
        }
    }
    let store = garmr_embed::VectorStore::open(&path, 5_000_000, &digest)?;
    let n = store.len();
    println!("semantic index verify — {}", path.display());
    println!("  model digest : {digest}");
    println!("  records      : {n}");
    if let Some(ts) = store.newest_ts() {
        let lag = (chrono::Utc::now().timestamp_micros() - ts).max(0) / 1_000_000;
        println!("  newest event : {ts}µs (index lag {lag}s)");
    }
    if existed && n == 0 {
        println!(
            "  status       : STALE/EMPTY — the file exists but opened with 0 records \
             (a model change discards mismatched vectors). Run `garmr embed-index` to rebuild."
        );
    } else if n == 0 {
        println!("  status       : EMPTY — no index yet. Run `garmr embed-index`.");
    } else {
        println!("  status       : OK — {n} vectors stamped with the current model.");
    }
    Ok(())
}

/// A local `SemanticSearch` over the on-disk vector index (only with the
/// `semantic` build) — lets `garmr hsearch --semantic` fuse meaning without a
/// running daemon.
#[cfg(feature = "semantic")]
struct LocalSemantic {
    embedder: garmr_embed::Embedder,
    store: garmr_embed::VectorStore,
}

#[cfg(feature = "semantic")]
impl garmr_query::SemanticSearch for LocalSemantic {
    fn search(&self, nl: &str, k: usize) -> Vec<garmr_query::SemanticHit> {
        let Ok(qv) = self.embedder.embed(nl) else {
            return Vec::new();
        };
        self.store
            .search(&qv, k)
            .into_iter()
            .map(|(score, r)| garmr_query::SemanticHit {
                ts_micros: r.ts_micros,
                host: r.host,
                service: r.service,
                source: r.source,
                message: r.message,
                score,
            })
            .collect()
    }
}

/// `garmr hsearch` — build the Query IR from flags, run it daemon-first (POST
/// /api/hsearch) then against a locally-opened store.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn hsearch_cmd(
    cli: &Cli,
    text: &Option<String>,
    semantic: &Option<String>,
    host: &[String],
    service: &[String],
    source: &[String],
    environment: &[String],
    severity: &[String],
    log_type: &[String],
    field: &[String],
    since: Option<f64>,
    limit: usize,
    rrf_k: u32,
) -> Result<()> {
    use garmr_query::{
        FieldPredicate, FusionConfig, FusionMethod, HybridQuery, SemanticClause, StructuredFilter,
        TextClause, TimeRange,
    };
    let cfg = load_config(cli)?;

    let mut fields = Vec::new();
    for kv in field {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--field must be key=value (got '{kv}')"))?;
        fields.push(FieldPredicate {
            key: k.to_string(),
            value: v.to_string(),
            negate: false,
        });
    }
    let q = HybridQuery {
        filter: StructuredFilter {
            time: TimeRange {
                last_hours: since,
                from_micros: None,
                to_micros: None,
            },
            host: host.to_vec(),
            service: service.to_vec(),
            source: source.to_vec(),
            environment: environment.to_vec(),
            severity: severity.to_vec(),
            log_type: log_type.to_vec(),
            fields,
        },
        text: text.clone().map(|query| TextClause { query }),
        semantic: semantic.clone().map(|query| SemanticClause { query }),
        fusion: FusionConfig {
            method: FusionMethod::Rrf { k: rrf_k },
            limit,
            ..Default::default()
        },
    };

    // Daemon-first (its semantic index is warm); else run locally.
    let body = serde_json::to_value(&q)?;
    let v = match try_daemon(
        &cfg,
        "/api/hsearch",
        Some(body),
        std::time::Duration::from_secs(65),
    )
    .await?
    {
        Some(v) => v,
        None => {
            let store = Store::open(&cfg).await?;
            let sem = local_semantic(&cfg, semantic.is_some());
            let res = garmr_query::Executor::run(&store, &q, sem.as_deref()).await?;
            serde_json::to_value(res)?
        }
    };
    render_hybrid(&v);
    Ok(())
}

/// Build a local semantic backend when requested AND the `semantic` build + a
/// model + a non-empty index are all present; else `None` (the executor then
/// reports the clause unavailable).
#[cfg(feature = "semantic")]
fn local_semantic(cfg: &Config, requested: bool) -> Option<Box<dyn garmr_query::SemanticSearch>> {
    if !requested {
        return None;
    }
    let (embedder, digest) = load_embedder().ok()?;
    let store =
        garmr_embed::VectorStore::open(crate::semantic_file::path(cfg), 5_000_000, &digest).ok()?;
    if store.is_empty() {
        return None;
    }
    Some(Box::new(LocalSemantic { embedder, store }))
}

#[cfg(not(feature = "semantic"))]
fn local_semantic(_cfg: &Config, _requested: bool) -> Option<Box<dyn garmr_query::SemanticSearch>> {
    None
}

/// Render a hybrid result (from the daemon or a local run — same JSON shape).
fn render_hybrid(v: &serde_json::Value) {
    if v["semantic_status"] == "requested_but_unavailable" {
        println!("(note: semantic requested but unavailable — structured + full-text only)");
    }
    let items = v["items"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        println!("(no matches)");
    }
    for it in &items {
        let tags: String = it["provenance"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|p| match p["signal"].as_str() {
                        Some("structured") => Some('S'),
                        Some("full_text") => Some('F'),
                        Some("semantic") => Some('V'),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let ts = chrono::DateTime::from_timestamp_micros(it["ts_micros"].as_i64().unwrap_or(0))
            .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default();
        println!(
            "[{tags:<3}] {ts}  {}/{}  {}  {}",
            it["host"].as_str().unwrap_or(""),
            it["service"].as_str().unwrap_or(""),
            it["severity"].as_str().unwrap_or(""),
            it["message"]
                .as_str()
                .unwrap_or("")
                .chars()
                .take(180)
                .collect::<String>(),
        );
    }
    if v["truncated"].as_bool().unwrap_or(false) {
        println!("[… more results truncated]");
    }
}

pub(crate) async fn retention(cli: &Cli, what: &RetentionCmd) -> Result<()> {
    let cfg = load_config(cli)?;
    let store = Store::open(&cfg).await.context("opening store")?;
    match what {
        RetentionCmd::Run => {
            let mgr = garmr_retention::RetentionManager::new(store, &cfg)
                .context("initialising retention (check retention.archiver / build features)")?;
            let run = mgr
                .run_once(Utc::now())
                .await
                .context("running retention pass")?;
            println!(
                "sealed {} window(s), {} row(s), {} archive byte(s); watermark {}",
                run.windows,
                run.rows,
                run.bytes_out,
                run.watermark_us
                    .and_then(chrono::DateTime::from_timestamp_micros)
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                    .unwrap_or_else(|| "-".into()),
            );
        }
        RetentionCmd::List => {
            let arcs = store.state.list_cold_archives()?;
            if arcs.is_empty() {
                println!("(no cold archives)");
            }
            for a in &arcs {
                let span = |us: i64| {
                    chrono::DateTime::from_timestamp_micros(us)
                        .map(|t| t.format("%Y-%m-%d").to_string())
                        .unwrap_or_else(|| "-".into())
                };
                println!(
                    "{:<12} {:<7} rows={:<7} {}→{} in={:<10} out={:<10} pruned={} {}",
                    a.id,
                    a.kind,
                    a.rows,
                    span(a.start_us),
                    span(a.end_us),
                    a.bytes_in,
                    a.bytes_out,
                    a.hot_pruned,
                    a.checksum.get(..12).unwrap_or(&a.checksum),
                );
            }
        }
        RetentionCmd::Expire { older_than, apply } => {
            let cutoff = chrono::Utc::now() - chrono::Duration::days(*older_than as i64);
            let cutoff_us = cutoff.timestamp_micros();
            let arcs = store.state.list_cold_archives()?;
            let (expiring, held) = garmr_core::expired_archives(&arcs, cutoff_us);
            // Resolved once, before anything is deleted: if the object store is
            // configured but unreachable, expiry must fail here rather than
            // half-way through, having already removed local copies.
            let s3 = garmr_retention::S3Cold::from_env()?;

            // Report holds FIRST and always. An operator running an erasure
            // request has to be told what was NOT deleted, or they will report
            // completion that did not happen.
            for a in &held {
                println!("HELD    {:<12} legal hold — not deleted", a.id);
            }
            if expiring.is_empty() {
                println!("(nothing older than {older_than} days to expire)");
                return Ok(());
            }
            for a in &expiring {
                println!(
                    "{} {:<12} rows={:<7} {} bytes",
                    if *apply { "DELETE " } else { "would delete" },
                    a.id,
                    a.rows,
                    a.bytes_out
                );
            }
            if !*apply {
                println!(
                    "\ndry run — {} archive(s), {} row(s) would be deleted. Re-run with --apply.",
                    expiring.len(),
                    expiring.iter().map(|a| a.rows).sum::<u64>()
                );
                return Ok(());
            }
            for a in &expiring {
                // Audit BEFORE deleting, fail-closed: an unrecorded deletion of
                // evidence is indistinguishable from tampering, and unlike the
                // read paths this cannot be made good afterwards.
                crate::audit::record_admin_local(
                    &cfg.audit,
                    garmr_audit::action::RETENTION_EXPIRE,
                    "cold_archive",
                    Some(&a.id),
                    Some(&format!(
                        "retention expiry: {} rows, window end {}, cutoff {older_than} days",
                        a.rows, a.end_us
                    )),
                )?;
                // The bytes FIRST, then the manifest row. Sealing uploads the
                // archive to S3 and drops the local copy, so the local unlink is
                // usually a no-op and the object store holds the only copy —
                // deleting the manifest row before the object would strand the
                // data with nothing left pointing at it.
                let path = a.path(&cfg.retention.cold_dir);
                let local_removed = std::fs::remove_file(&path).is_ok();
                let remote_removed = match &s3 {
                    None => None,
                    Some(s3) => match s3.delete(&a.file).await {
                        Ok(()) => Some(true),
                        Err(e) => {
                            // Do NOT delete the manifest row: while the row
                            // survives, a later run can retry this archive. Drop
                            // it now and the object is unreachable forever.
                            eprintln!(
                                "FAILED  {:<12} object-store delete failed ({e}) — manifest row kept \
                                 so a retry can still reach it; NOT counted as deleted",
                                a.id
                            );
                            Some(false)
                        }
                    },
                };
                if remote_removed == Some(false) {
                    continue;
                }
                let del = garmr_core::ColdDeletion {
                    id: a.id.clone(),
                    checksum: a.checksum.clone(),
                    rows: a.rows,
                    bytes_out: a.bytes_out,
                    start_us: a.start_us,
                    end_us: a.end_us,
                    deleted_at: chrono::Utc::now(),
                    reason: format!("retention expiry, cutoff {older_than} days"),
                    local_removed,
                    remote_removed,
                };
                // One transaction: the manifest row goes and the tombstone
                // lands together, so there is no instant where an archive has
                // vanished with nothing recording where it went.
                let removed = store.state.delete_cold_archive_recorded(&del)?;
                println!(
                    "deleted {:<12} manifest={} local={} remote={}",
                    a.id,
                    removed,
                    local_removed,
                    match remote_removed {
                        None => "n/a".to_string(),
                        Some(b) => b.to_string(),
                    }
                );
            }
        }
        RetentionCmd::Deletions => {
            let dels = store.state.list_cold_deletions()?;
            if dels.is_empty() {
                println!("(no archives have been deleted)");
                return Ok(());
            }
            for d in &dels {
                println!(
                    "{} {:<12} rows={:<7} checksum={} local={} remote={} — {}",
                    // An incomplete deletion is flagged on its own line rather
                    // than buried: it is the one row an operator must act on.
                    if d.is_complete() {
                        "deleted   "
                    } else {
                        "INCOMPLETE"
                    },
                    d.id,
                    d.rows,
                    &d.checksum[..d.checksum.len().min(12)],
                    d.local_removed,
                    match d.remote_removed {
                        None => "n/a".to_string(),
                        Some(b) => b.to_string(),
                    },
                    d.reason
                );
            }
            let incomplete = dels.iter().filter(|d| !d.is_complete()).count();
            if incomplete > 0 {
                println!(
                    "\n{incomplete} deletion(s) did NOT remove every copy — the data may still \
                     exist. Do not report these as erased."
                );
            }
        }
        RetentionCmd::Hold { id, clear } => {
            let hold = !*clear;
            let changes = store
                .state
                .list_cold_archives()?
                .iter()
                .any(|a| a.id == *id && a.legal_hold != hold);
            if !changes {
                // Not audited: a no-op record would pad the ledger with events
                // that did not happen.
                println!("no change (unknown archive, or already in that state): {id}");
                return Ok(());
            }
            let done = if hold { "placed" } else { "cleared" };
            // Audit BEFORE the change, fail-closed: releasing a hold is what lets
            // evidence be deleted.
            crate::audit::record_admin_local(
                &cfg.audit,
                garmr_audit::action::RETENTION_LEGAL_HOLD,
                "cold_archive",
                Some(id),
                Some(&format!("hold {done}")),
            )?;
            // Erasures apply again to what this hold kept, and the semantic index
            // may have been built with it. First, so that a failure keeps the hold.
            if !hold
                && !store.state.list_tombstones()?.is_empty()
                && crate::semantic_file::delete(&crate::semantic_file::path(&cfg))?
            {
                println!("deleted the semantic index: it may hold events of an erased subject");
            }
            store.state.set_cold_legal_hold(id, hold)?;
            println!("{done} legal hold on {id}");
        }
    }
    Ok(())
}

pub(crate) async fn cold_query(
    cli: &Cli,
    sql: &str,
    from: Option<&str>,
    to: Option<&str>,
) -> Result<()> {
    let cfg = load_config(cli)?;
    // Read-only guard: the cold query runs raw DataFusion, so reject anything
    // that isn't a plain query/EXPLAIN (same AST guard the agent's tools use).
    garmr_agent::reject_non_readonly(sql).map_err(|e| anyhow::anyhow!("{e}"))?;
    let store = Store::open(&cfg).await.context("opening store")?;
    let cq = garmr_retention::ColdQuery::new(store, &cfg);
    let from_us = from
        .map(|s| parse_time(s, Bound::Start))
        .transpose()
        .context("parsing --from")?;
    let to_us = to
        .map(|s| parse_time(s, Bound::End))
        .transpose()
        .context("parsing --to")?;
    let res = cq
        .query_capped(sql, from_us, to_us, None, garmr_agent::PRINTED)
        .await
        .context("running cold query")?;
    if res.archives == 0 {
        println!("(no cold archives in the range)");
    } else if res.batches.iter().all(|b| b.num_rows() == 0) {
        println!("(0 rows — {} archives scanned)", res.archives);
    } else {
        print!("{}", format_batches(&res.batches));
    }
    Ok(())
}

/// `garmr erase` — targeted erasure. Offline; dry-run by default.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn erase(
    cli: &Cli,
    field: &str,
    value: &str,
    from: Option<&str>,
    to: Option<&str>,
    reason: &str,
    apply: bool,
    out: &std::path::Path,
) -> Result<()> {
    let cfg = load_config(cli)?;

    // --- The predicate, refused early when unenforceable -------------------
    let efield = match field {
        "host" => garmr_core::EraseField::Host,
        "src_ip" => garmr_core::EraseField::SrcIp,
        "user" => garmr_core::EraseField::User,
        other => anyhow::bail!(
            "unknown --field {other:?}: erasure selects on host, src_ip or user — a \
             closed set, because every field must be enforceable in the store, the \
             compaction hook and the search index alike"
        ),
    };
    let value = value.trim();
    if value.is_empty() {
        // An empty value with a substring needle would match EVERY row carrying
        // the key — a mass deletion wearing a targeted request's clothes.
        anyhow::bail!("--value must not be empty: an unfiltered erasure is refused, not narrowed");
    }
    let from_us = from
        .map(|s| crate::parse_time(s, crate::Bound::Start))
        .transpose()
        .map_err(|e| anyhow::anyhow!("--from: {e}"))?;
    let to_us = to
        .map(|s| crate::parse_time(s, crate::Bound::End))
        .transpose()
        .map_err(|e| anyhow::anyhow!("--to: {e}"))?;

    // Erasing from the full-text index needs its writer. Taken up front, so a lock
    // another process holds stops the command before anything is deleted.
    let store = if apply {
        Store::open_writable(&cfg).await
    } else {
        Store::open(&cfg).await
    }
    .context("opening store")?;
    if apply && !store.search.supports_ts_range() {
        anyhow::bail!(
            "nothing was erased: this full-text index cannot filter on time, so it could not \
             follow. Run `garmr reindex` first"
        );
    }

    let tomb = garmr_core::Tombstone {
        id: format!("erase-{}", uuid::Uuid::new_v4()),
        field: efield,
        value: value.to_string(),
        from_us,
        to_us,
        placed_at: Utc::now(),
        reason: reason.to_string(),
    };

    // --- Holds always win --------------------------------------------------
    // Checked against the predicate's time bounds BEFORE anything else: a hold
    // marks a period under litigation, and erasure inside it is exactly what
    // the hold exists to prevent. Refusing the whole request (rather than
    // skipping the held span) keeps the answer honest — a partial erasure
    // reported as done is how "we erased them" becomes false.
    let arcs = store.state.list_cold_archives()?;
    let overlapping: Vec<_> = arcs
        .iter()
        .filter(|a| a.overlaps(from_us, Some(tomb.end_us())))
        .collect();
    let held: Vec<_> = overlapping.iter().filter(|a| a.legal_hold).collect();
    if !held.is_empty() {
        for a in &held {
            eprintln!(
                "HELD    {:<12} legal hold intersects the erasure window",
                a.id
            );
        }
        anyhow::bail!(
            "refusing: {} archive(s) under legal hold intersect this erasure — release the \
             hold(s) first if the erasure is genuinely authorised",
            held.len()
        );
    }

    // --- Count what the predicate reaches ----------------------------------
    let hot_matches = count_matching(&store, &tomb).await?;
    let subject = subject_of(&tomb);
    // The cases of the earlier erasures too: one may have been opened about a row that a
    // hold kept, or been left by a version that did not empty cases.
    let erasures = garmr_store::Erasures::load(&store.state)?.with(tomb.clone());
    let (to_empty, to_delete) = store
        .state
        .event_copies(|event| event.is_some_and(|e| erasures.covers(e)))?;
    let (kept, findings_kept) = store.state.event_copies(|event| {
        event.is_none_or(|e| subject.matches_event(e) && !erasures.covers(e))
    })?;

    println!("erasure plan for {field} = {value:?}");
    println!("  hot rows matching:      {hot_matches}");
    println!(
        "  cold archives overlapped: {} (rewritten on --apply)",
        overlapping.len()
    );
    for a in &overlapping {
        println!("    pending {:<12} rows={}", a.id, a.rows);
    }
    let semantic_index = crate::semantic_file::path(&cfg);
    println!(
        "  semantic index:         {} {}",
        semantic_index.display(),
        if semantic_index.exists() {
            "(deleted on --apply, then rebuilt from the remaining events)"
        } else {
            "(none there)"
        }
    );
    println!(
        "  cases to empty:         {} (the event and all text go, and an open case is closed)",
        to_empty.len()
    );
    for id in &to_empty {
        if let Some(case) = store.state.get_case(id)? {
            println!("    empty   {id}  {:?}", case.state);
        }
    }
    println!("  findings to delete:     {to_delete}");
    if !kept.is_empty() || findings_kept > 0 {
        println!(
            "  kept:                   {} case(s) and {findings_kept} finding(s), dated after \
             this erasure or not readable",
            kept.len()
        );
        for id in &kept {
            println!("    keep    {id}");
        }
    }
    if !apply {
        println!("\ndry run — nothing was erased. Re-run with --apply.");
        return Ok(());
    }

    // --- Audit BEFORE destruction, fail-closed -----------------------------
    // Nothing can be removed from the ledger, so the record leaves out what is erased, also
    // when the reason names it. Both are in the tombstone that it points at.
    let reason_on_record = if reason.to_lowercase().contains(&value.to_lowercase()) {
        "(left out: it names what is erased)".to_string()
    } else {
        format!("{reason:?}")
    };
    crate::audit::record_admin_local(
        &cfg.audit,
        garmr_audit::action::DATA_ERASE,
        "erasure",
        Some(&tomb.id),
        Some(&format!(
            "targeted erasure by {field} hot_matches={hot_matches} cases={} \
             findings={to_delete} reason={reason_on_record}",
            to_empty.len()
        )),
    )?;

    // --- The semantic index, as a whole ------------------------------------
    // Before the tombstone: from then on, an index on disk is one that was built
    // with it. If the file cannot be deleted, nothing else is erased either.
    let semantic_index_deleted =
        crate::semantic_file::delete(&semantic_index).context("nothing was erased")?;

    // --- Tombstone FIRST, then enforcement ---------------------------------
    // Persisted before the rebuild so a crash mid-erase still converges at the
    // next compaction instead of leaving a half-erased store with no record of
    // the obligation.
    store.state.put_tombstone(&tomb)?;
    let redacted = store
        .state
        .redact_copies(&erasures, &tomb.id, tomb.placed_at)?;
    let erased = store.events.erase_matching(&store.state).await?;

    // Full text: the same tombstones and holds, as exact terms.
    garmr_store::Erasures::load(&store.state)?
        .apply_to_index(&store.search)
        .await?;
    let ft_semantics = "exact-term";

    // --- Cold archives: thaw → filter → reseal ------------------------------
    // Replacement-before-destruction throughout, checksum transitions recorded.
    // A failure here leaves the certificate naming the archive as pending
    // rather than pretending — the tombstone is already persistent, so a later
    // re-run converges.
    let rewrites = garmr_retention::rewrite_archives(
        &store.state,
        &cfg.retention.cold_dir,
        cfg.retention.compression_level,
        std::slice::from_ref(&tomb),
    )
    .await;
    let (rewritten, cold_pending): (Vec<garmr_retention::RewriteOutcome>, Vec<String>) =
        match rewrites {
            Ok(out) => (out, Vec::new()),
            Err(e) => {
                eprintln!("cold rewrite FAILED ({e}) — archives remain pending; re-run to retry");
                (
                    Vec::new(),
                    overlapping.iter().map(|a| a.id.clone()).collect(),
                )
            }
        };
    for r in &rewritten {
        if r.rows_erased > 0 {
            println!(
                "cold    {:<12} erased {} row(s), checksum {} -> {}",
                r.id,
                r.rows_erased,
                &r.old_checksum[..r.old_checksum.len().min(12)],
                &r.new_checksum[..r.new_checksum.len().min(12)]
            );
        }
    }

    // --- Verify, then certify ----------------------------------------------
    let remaining = count_matching(&store, &tomb).await?;
    let (cases, findings) = store
        .state
        .event_copies(|event| event.is_none_or(|e| subject.matches_event(e)))?;
    let complete = remaining == 0
        && cold_pending.is_empty()
        && cases.is_empty()
        && findings == 0
        && redacted.unreadable.is_empty();
    let certificate = serde_json::json!({
        "erasure_id": tomb.id,
        "predicate": tomb,
        "hot_rows_erased": erased,
        "hot_rows_remaining": remaining,
        "fulltext": ft_semantics,
        // The path is part of the claim: with another GARMR_SEMANTIC_STORE than
        // `serve` has, this looked in the wrong place.
        "semantic_index": {
            "path": semantic_index,
            // False: there was none at that path.
            "deleted": semantic_index_deleted,
        },
        // Every archive scanned, with its checksum transition — zero-delta rows
        // included, so "we checked" is distinguishable from "we skipped".
        "cold_archives_rewritten": rewritten,
        // Named individually: "pending" must be checkable, not a vibe.
        "cold_archives_pending": cold_pending,
        // Emptied and not deleted: a case is also the record of what was decided.
        "cases_redacted": redacted.cases,
        "findings_removed": redacted.findings,
        // Each of these still has the whole event.
        "cases_remaining": cases,
        "findings_remaining": findings,
        // Predictions, decisions and the like that could not be read. What they say, and
        // about which case, is not known.
        "records_unreadable": redacted.unreadable,
        // False whenever ANY copy might survive. A certificate that rounds this
        // up is a false statement with a signature on it.
        "complete": complete,
        "note": "covers events dated before `to_us`, or before `placed_at` if that is null. The tombstone is permanent: matches from that time that arrive late open no case and are removed at every subsequent compaction, and a re-run retries any pending archive. A redacted case keeps its id, rule, times, dispositions, severities and who decided; the rest of its event and every text about it are gone. `complete` is about what garmr can still read: the files of the old events table stay until garmr is started again, and erased text stays in the files of the full-text index until they are merged; `garmr reindex` removes both. Other records can name the subject too and are not changed: see the limits in docs/enterprise/defensible-deletion.md",
    });
    std::fs::write(out, serde_json::to_vec_pretty(&certificate)?)
        .with_context(|| format!("writing certificate to {}", out.display()))?;
    println!(
        "\nerased {erased} hot row(s), emptied {} case(s) and deleted {} finding(s); \
         full-text: {ft_semantics}; remaining hot matches: {remaining}, cases: {}, \
         findings: {findings}",
        redacted.cases.len(),
        redacted.findings,
        cases.len()
    );
    for record in &redacted.unreadable {
        println!("unreadable record, which may still name the subject: {record}");
    }
    if semantic_index_deleted {
        println!(
            "semantic index deleted: `serve` embeds the remaining events again when it starts, \
             or run `garmr embed-index`"
        );
    }
    println!(
        "certificate: {} (complete: {complete}{})",
        out.display(),
        if complete {
            ""
        } else {
            " — matching rows, cases, findings, unreadable records or pending archives remain, \
             do NOT report this as fully erased"
        }
    );
    if to_us.is_none() && (remaining > 0 || !cases.is_empty() || findings > 0) {
        println!(
            "if what remains is dated in the future, after this erasure, run it again with a \
             --to after its time to erase that too"
        );
    }
    Ok(())
}

/// How many rows of the hot table are about the subject of `tombstone`, within the
/// bounds the operator gave. The certificate rests on this, so which rows those are is
/// the store's to say.
async fn count_matching(store: &Store, tombstone: &garmr_core::Tombstone) -> Result<i64> {
    let mut matches = garmr_store::subject_sql(tombstone);
    if let Some(from) = tombstone.from_us {
        matches += &format!(" AND event_ts >= to_timestamp_micros({from})");
    }
    // Only an end the operator gave. Without one, a row dated in the future is kept
    // but still counted, so the certificate cannot call this complete.
    if let Some(to) = tombstone.to_us {
        matches += &format!(" AND event_ts < to_timestamp_micros({to})");
    }
    let sql = format!("SELECT count(*) AS n FROM events WHERE {matches}");
    count_rows(store, &sql).await
}

/// Matches the events that [`count_matching`] counts as rows, for the copies that are not
/// rows.
fn subject_of(tombstone: &garmr_core::Tombstone) -> garmr_store::TombstoneMatcher {
    // As there: without an end from the operator, one dated in the future counts too.
    garmr_store::TombstoneMatcher::new(vec![garmr_core::Tombstone {
        to_us: tombstone.to_us.or(Some(i64::MAX)),
        ..tombstone.clone()
    }])
}

/// The number a `SELECT count(*)` returns. Anything else is an error and not a 0,
/// which would read as "nothing is left".
async fn count_rows(store: &Store, sql: &str) -> Result<i64> {
    let rows = store.events.sql(sql.to_string()).await?;
    rows.iter()
        .find(|b| b.num_rows() > 0)
        .and_then(|b| {
            b.column(0)
                .as_any()
                .downcast_ref::<skade::arrow_array::Int64Array>()
                .map(|a| a.value(0))
        })
        .context("counting rows: the query returned no number")
}

#[cfg(test)]
pub(crate) mod erase_tests {
    use super::*;

    fn cli(base: &std::path::Path) -> Cli {
        let path = base.join("garmr.toml");
        let dir = base.display();
        std::fs::write(
            &path,
            format!(
                "[store]\nwarehouse_dir = '{dir}/wh'\nstate_db = '{dir}/state.redb'\n\
                 search_dir = '{dir}/search'\n[retention]\ncold_dir = '{dir}/cold'\n\
                 [ingest]\n[detect]\nrules_dir = '{dir}/rules'\n\
                 [agent]\nbackend = 'anthropic'\nmodel = 'none'\n\
                 [audit]\nenabled = false\n"
            ),
        )
        .unwrap();
        let path = path.to_str().unwrap();
        <Cli as clap::Parser>::parse_from(["garmr", "--config", path, "compact"])
    }

    /// Run one step the way a command runs: its own runtime, so that the store's
    /// tasks end and its locks are free before the next step.
    fn step<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Runtime::new().unwrap().block_on(f)
    }

    fn event(host: &str, ip: &str, age_days: i64) -> garmr_core::Event {
        garmr_core::Event {
            ts: Utc::now() - chrono::Duration::days(age_days),
            host: host.into(),
            service: "sshd".into(),
            source: "journald".into(),
            environment: "test".into(),
            severity: "info".into(),
            log_type: "auth".into(),
            message: format!("marker {host} {ip}"),
            fields: [("src_ip".to_string(), ip.to_string())].into(),
        }
    }

    fn ingest(cli: &Cli, events: Vec<garmr_core::Event>) {
        step(async {
            let store = Store::open_writable(&load_config(cli).unwrap())
                .await
                .unwrap();
            store.events.append(events.clone()).await.unwrap();
            store.search.index(events).await.unwrap();
        });
    }

    /// Erase by `src_ip` or `host`, and return the certificate.
    fn apply(cli: &Cli, field: &str, value: &str, from: Option<&str>) -> serde_json::Value {
        let out = cli.config.as_ref().unwrap().with_file_name("cert.json");
        step(erase(cli, field, value, from, None, "test", true, &out)).unwrap();
        serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap()
    }

    /// What is left, as (rows in the hot table, messages in the index).
    fn left(cli: &Cli) -> (i64, Vec<String>) {
        step(async {
            let store = Store::open(&load_config(cli).unwrap()).await.unwrap();
            let rows = count_rows(&store, "SELECT count(*) AS n FROM events")
                .await
                .unwrap();
            let hits = store.search.search("marker", 50).unwrap();
            let mut messages: Vec<String> = hits.into_iter().map(|h| h.message).collect();
            messages.sort();
            (rows, messages)
        })
    }

    #[test]
    fn an_applied_erasure_reaches_the_index_and_is_certified() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        ingest(
            &cli,
            vec![event("web", "203.0.113.7", 1), event("web", "10.0.0.7", 1)],
        );

        let certificate = apply(&cli, "src_ip", "203.0.113.7", None);
        assert_eq!(certificate["complete"], true);
        assert_eq!(certificate["hot_rows_erased"], 1);
        assert_eq!(left(&cli), (1, vec!["marker web 10.0.0.7".into()]));
    }

    /// A finding about `event`, as the environment detector stores it.
    fn finding(event: &garmr_core::Event) -> garmr_core::SecurityFinding {
        let finding = serde_json::json!({ "detector": "env-new-edge", "event": event });
        serde_json::from_value(finding).unwrap()
    }

    fn with_state<T>(cli: &Cli, f: impl FnOnce(&garmr_store::StateStore) -> T) -> T {
        step(async { f(&Store::open(&load_config(cli).unwrap()).await.unwrap().state) })
    }

    /// Make the first row that has `field` unreadable, as a newer version could leave it.
    pub(crate) fn break_row(state: &garmr_store::StateStore, field: &str) {
        let mut dump = Vec::new();
        state.dump_to(&mut dump).unwrap();
        let field = format!("\"{field}\"").into_bytes();
        let at = dump.windows(field.len()).position(|w| w == field);
        dump[at.unwrap()] = b'?';
        state.restore_dump(&mut dump.as_slice()).unwrap();
    }

    /// Everything in the state store.
    fn state_dump(cli: &Cli) -> String {
        with_state(cli, |state| {
            let mut dump = Vec::new();
            state.dump_to(&mut dump).unwrap();
            String::from_utf8_lossy(&dump).into_owned()
        })
    }

    /// Store a case and a finding about `event`, and return the case.
    fn open_case(cli: &Cli, event: &garmr_core::Event) -> Case {
        let case = Case::open(finding(event).into_detection());
        with_state(cli, |state| {
            state.put_case(&case).unwrap();
            state.suppression_mark(&case.dedup_key, 1).unwrap();
            state.put_finding(&finding(event)).unwrap();
            state.get_case(&case.id).unwrap().unwrap()
        })
    }

    #[test]
    fn a_case_about_the_subject_loses_it_and_keeps_what_was_decided() {
        let (host, ip, user) = ("srv-kappa", "203.0.113.7", "anna.k");
        let text = format!("{user} from {ip} on {host}");
        let subject = garmr_core::Event {
            message: text.clone(),
            fields: [("src_ip", ip), ("user", user)]
                .map(|(k, v)| (k.into(), v.into()))
                .into(),
            ..event(host, ip, 1)
        };
        for (field, value) in [("host", host), ("src_ip", ip), ("user", user)] {
            let tmp = tempfile::tempdir().unwrap();
            let cli = cli(tmp.path());
            ingest(&cli, vec![subject.clone()]);
            let mut case = open_case(&cli, &subject);
            case.verdict = Some(garmr_core::Verdict {
                disposition: garmr_core::Disposition::Malicious,
                severity: 9,
                confidence: 0.9,
                rationale: text.clone(),
                proposed_action: Some(text.clone()),
            });
            case.tags = vec![user.into()];
            case.record("tool:query_events", text.as_str(), Utc::now());
            // Every kind of record about a case. Each one takes the fields it has.
            let evidence = serde_json::json!([{ "kind": "entity", "id": ip }]);
            let record = serde_json::json!({
                "case_id": case.id,
                "principal": "analyst-1",
                "disposition": "malicious",
                "narrative": text,
                "rationale": text,
                "note": text,
                "discovered_via": text,
                "reason_codes": [text],
                "evidence": evidence,
                "accepted_evidence": evidence,
                "rejected_evidence": evidence,
                "proposed_actions": [{ "kind": text, "arg": ip }],
                "schema": { "invalid": { "error": text } },
                "id": "action-1",
                "kind": "block_ip",
                "arg": ip,
                "state": "proposed",
                "created_at": Utc::now(),
                "result": text,
                "audit": [{ "at": Utc::now(), "actor": "agent", "detail": text }],
            });
            fn read<T: serde::de::DeserializeOwned>(record: &serde_json::Value) -> T {
                serde_json::from_value(record.clone()).unwrap()
            }
            with_state(&cli, |state| {
                state.put_case(&case).unwrap();
                state.append_prediction(&read(&record)).unwrap();
                state.append_decision(&read(&record)).unwrap();
                state.append_incident_outcome(&read(&record)).unwrap();
                state.append_false_negative(&read(&record)).unwrap();
                state.append_feedback(&read(&record)).unwrap();
                state.append_mistake(&read(&record)).unwrap();
                state.put_action_proposal(&read(&record)).unwrap();
            });

            let certificate = apply(&cli, field, value, None);
            assert_eq!(certificate["complete"], true, "{field}: {certificate:#}");
            assert_eq!(certificate["cases_redacted"], serde_json::json!([case.id]));
            assert_eq!(certificate["cases_remaining"], serde_json::json!([]));
            assert_eq!(certificate["findings_removed"], 1);
            assert_eq!(certificate["findings_remaining"], 0);
            // In the whole state store, only the tombstone names the subject.
            let dump = state_dump(&cli);
            for name in [host, ip, user] {
                let named = usize::from(name == value);
                assert_eq!(dump.matches(name).count(), named, "{field}: {name}");
            }

            with_state(&cli, |state| {
                let left = state.get_case(&case.id).unwrap().unwrap();
                assert_eq!(left.trigger.rule_id, "env-new-edge");
                assert_eq!(left.trigger.event.ts, subject.ts);
                assert_eq!(left.opened_at, case.opened_at);
                let malicious = garmr_core::Disposition::Malicious;
                assert_eq!(left.verdict.unwrap().disposition, malicious);
                let view = state.case_view(&case.id).unwrap();
                assert_eq!(view.predictions[0].disposition, malicious);
                assert_eq!(view.decisions[0].disposition, malicious);
                assert_eq!(view.decisions[0].principal, "analyst-1");
                assert_eq!(view.outcomes[0].disposition, malicious);
                assert_eq!(view.false_negatives[0].principal, "analyst-1");
                assert_eq!(state.list_mistakes().unwrap()[0].principal, "analyst-1");
                assert_eq!(state.list_actions().unwrap()[0].case_id, case.id);
            });
        }
    }

    #[test]
    fn cases_and_findings_follow_the_bounds_of_the_erasure() {
        let day = |days| (Utc::now() - chrono::Duration::days(days)).to_rfc3339();
        // What an erasure with these bounds does to a case that is ten days old, one
        // that is one day old, and one that is dated tomorrow.
        for (from, to, expected) in [
            // Without an end the future is kept but still counted, as for a row.
            (None, None, ["redacted", "redacted", "remaining"]),
            (Some(day(5)), None, ["", "redacted", "remaining"]),
            (None, Some(day(5)), ["redacted", "", ""]),
            (Some(day(5)), Some(day(3)), ["", "", ""]),
            (None, Some(day(-2)), ["redacted", "redacted", "redacted"]),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let cli = cli(tmp.path());
            let out = tmp.path().join("cert.json");
            ingest(&cli, vec![event("db", "10.0.0.7", 1)]);
            let cases = [10, 1, -1].map(|age_days| open_case(&cli, &event("web", "ip", age_days)));

            let (from, to) = (from.as_deref(), to.as_deref());
            step(erase(&cli, "host", "web", from, to, "test", true, &out)).unwrap();
            let certificate: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
            let listed = |key: &str, case: &Case| {
                let ids = certificate[key].as_array().unwrap();
                ids.contains(&case.id.as_str().into())
            };
            let found = cases.each_ref().map(|case| {
                match (
                    listed("cases_redacted", case),
                    listed("cases_remaining", case),
                ) {
                    (true, false) => "redacted",
                    (false, true) => "remaining",
                    (false, false) => "",
                    (true, true) => "both",
                }
            });
            assert_eq!(found, expected, "{from:?} {to:?}");

            let count = |what: &str| expected.iter().filter(|e| **e == what).count();
            assert_eq!(certificate["findings_removed"], count("redacted"));
            assert_eq!(certificate["findings_remaining"], count("remaining"));
            assert_eq!(certificate["complete"], count("remaining") == 0);
            with_state(&cli, |state| {
                let findings = state.list_findings().unwrap();
                assert_eq!(findings.len(), 3 - count("redacted"));
                for (case, found) in cases.iter().zip(found) {
                    let left = state.get_case(&case.id).unwrap().unwrap();
                    let same = format!("{left:?}") == format!("{case:?}");
                    assert_eq!(same, found != "redacted", "{left:?}");
                }
            });
        }
    }

    #[test]
    fn a_dry_run_or_a_refused_erasure_changes_no_case_and_no_finding() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        let out = tmp.path().join("cert.json");
        ingest(&cli, vec![event("web", "ip", 1)]);
        open_case(&cli, &event("web", "ip", 1));
        let erase = |apply| step(erase(&cli, "host", "web", None, None, "test", apply, &out));

        let before = state_dump(&cli);
        erase(false).unwrap();
        assert!(state_dump(&cli) == before, "a dry run");

        hold(&cli, 1);
        let held = state_dump(&cli);
        let refused = erase(true).unwrap_err().to_string();
        assert!(refused.contains("legal hold"), "{refused}");
        assert!(state_dump(&cli) == held, "a refused erasure");
        assert!(!out.exists(), "no certificate");
    }

    #[test]
    fn an_earlier_erasure_reaches_the_cases_that_came_after_it() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        ingest(&cli, vec![event("db", "10.0.0.7", 1)]);
        apply(&cli, "host", "web", None);
        // About events from before it. A hold placed since then outranks it for one.
        let [held, late] = [10, 1].map(|age_days| open_case(&cli, &event("web", "ip", age_days)));
        hold(&cli, 10);

        let from = (Utc::now() - chrono::Duration::days(5)).to_rfc3339();
        let certificate = apply(&cli, "src_ip", "192.0.2.1", Some(&from));
        assert_eq!(certificate["cases_redacted"], serde_json::json!([late.id]));
        assert_eq!(certificate["findings_removed"], 1);
        // Neither is about what this erasure asked for.
        assert_eq!(certificate["complete"], true);
        with_state(&cli, |state| {
            let host = |id| state.get_case(id).unwrap().unwrap().trigger.event.host;
            assert_eq!(&*host(&held.id), "web");
            assert_eq!(&*host(&late.id), "");
        });
    }

    #[test]
    fn a_row_that_cannot_be_read_is_certified_as_remaining() {
        // A field of a case, of a finding, and of a record about a case.
        for field in ["dedup_key", "finding_id", "mistake_id"] {
            let tmp = tempfile::tempdir().unwrap();
            let cli = cli(tmp.path());
            ingest(&cli, vec![event("web", "ip", 1)]);
            let case = open_case(&cli, &event("web", "ip", 1));
            with_state(&cli, |state| {
                let mistake = serde_json::json!({ "mistake_id": "mistake-1" });
                let mistake = serde_json::from_value(mistake).unwrap();
                state.append_mistake(&mistake).unwrap();
                break_row(state, field);
            });
            let (key, remaining) = match field {
                "dedup_key" => ("cases_remaining", serde_json::json!([case.id])),
                "finding_id" => ("findings_remaining", 1.into()),
                _ => ("records_unreadable", ["mistakes/mistake-1"].into()),
            };
            let certificate = apply(&cli, "host", "web", None);
            assert_eq!(certificate[key], remaining);
            assert_eq!(certificate["complete"], false, "{field}");
        }
    }

    /// A semantic index as an earlier `embed-index` or `serve` left it: one record
    /// of the erased subject, one of someone else.
    #[cfg(feature = "semantic")]
    fn write_semantic_index(path: &std::path::Path) {
        let mut index = garmr_embed::VectorStore::new(path, 10, "model");
        for (host, ip) in [("web", "203.0.113.7"), ("db", "10.0.0.7")] {
            index.push(garmr_embed::Record {
                ts_micros: Utc::now().timestamp_micros(),
                host: host.into(),
                service: "sshd".into(),
                source: "journald".into(),
                message: format!("marker {host} {ip}"),
                vec: vec![0.5; garmr_embed::EMBED_DIM],
            });
        }
        index.flush().unwrap();
    }

    #[cfg(feature = "semantic")]
    #[test]
    fn an_erased_subject_is_not_left_in_the_semantic_index() {
        for (field, value) in [("host", "web"), ("src_ip", "203.0.113.7")] {
            let tmp = tempfile::tempdir().unwrap();
            let cli = cli(tmp.path());
            let path = tmp.path().join("semantic-vectors.bin");
            ingest(
                &cli,
                vec![event("web", "203.0.113.7", 1), event("db", "10.0.0.7", 1)],
            );
            write_semantic_index(&path);

            let certificate = apply(&cli, field, value, None);
            assert_eq!(certificate["complete"], true);
            let index = garmr_embed::VectorStore::open(&path, 10, "model").unwrap();
            let query = vec![0.5; garmr_embed::EMBED_DIM];
            let found: Vec<String> = index
                .search(&query, 10)
                .into_iter()
                .map(|(_, r)| r.message)
                .filter(|m| m.contains("203.0.113.7"))
                .collect();
            assert!(found.is_empty(), "{field}: still searchable: {found:?}");
        }
    }

    #[test]
    fn an_erasure_deletes_the_semantic_index_in_every_build() {
        // Also in one without the `semantic` feature, which cannot read the file.
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        let path = tmp.path().join("semantic-vectors.bin");
        let interrupted = tmp.path().join("semantic-vectors.tmp");
        ingest(&cli, vec![event("web", "203.0.113.7", 1)]);
        std::fs::write(&path, "marker web 203.0.113.7").unwrap();
        std::fs::write(&interrupted, "marker web 203.0.113.7").unwrap();

        // Not by a dry run, and not under a process that has the store open: such a
        // `serve` could have the index in memory as well.
        let out = tmp.path().join("cert.json");
        let erase = |apply| erase(&cli, "host", "web", None, None, "test", apply, &out);
        step(erase(false)).unwrap();
        step(async {
            let config = load_config(&cli).unwrap();
            let _serve = Store::open_writable(&config).await.unwrap();
            assert!(erase(true).await.is_err());
        });
        assert!(path.exists() && interrupted.exists());

        let certificate = apply(&cli, "host", "web", None);
        assert!(!path.exists() && !interrupted.exists());
        let claim = |deleted| serde_json::json!({ "path": path, "deleted": deleted });
        assert_eq!(certificate["semantic_index"], claim(true));
        assert_eq!(certificate["complete"], true);

        // With nothing there, the certificate says so and names where it looked.
        let certificate = apply(&cli, "host", "web", None);
        assert_eq!(certificate["semantic_index"], claim(false));
    }

    #[test]
    fn nothing_is_erased_if_the_semantic_index_cannot_be_deleted() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        ingest(&cli, vec![event("web", "203.0.113.7", 1)]);
        std::fs::create_dir(tmp.path().join("semantic-vectors.bin")).unwrap();

        let out = tmp.path().join("cert.json");
        let erased = step(erase(&cli, "host", "web", None, None, "test", true, &out));
        let error = format!("{:#}", erased.unwrap_err());
        assert!(error.contains("nothing was erased") && error.contains("semantic-vectors.bin"));
        assert!(!out.exists(), "no certificate");
        assert_eq!(left(&cli).0, 1);
    }

    /// Seal nothing, but record an archive under legal hold around `age_days`.
    fn hold(cli: &Cli, age_days: i64) {
        let day = |days| (Utc::now() - chrono::Duration::days(days)).timestamp_micros();
        step(async {
            let store = Store::open(&load_config(cli).unwrap()).await.unwrap();
            store
                .state
                .put_cold_archive(&garmr_core::ColdArchive {
                    id: "held".into(),
                    kind: "plain".into(),
                    file: "held.parquet".into(),
                    start_us: day(age_days + 1),
                    end_us: day(age_days - 1),
                    rows: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                    checksum: String::new(),
                    hot_pruned: false,
                    sealed_at: Utc::now(),
                    legal_hold: true,
                    excluded_sources: Some(Vec::new()),
                })
                .unwrap();
        });
    }

    #[test]
    fn releasing_a_hold_deletes_the_semantic_index_if_anything_was_erased() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        let path = tmp.path().join("semantic-vectors.bin");
        let set_hold = |clear| {
            let id = "held".to_string();
            step(retention(&cli, &RetentionCmd::Hold { id, clear })).unwrap();
            path.exists()
        };
        std::fs::write(&path, "index").unwrap();
        hold(&cli, 3);
        assert!(set_hold(true), "no erasure: nothing in it can be wrong");

        apply(&cli, "host", "web", None);
        std::fs::write(&path, "index built during the hold").unwrap();
        assert!(set_hold(false), "a new hold only keeps more");
        assert!(!set_hold(true), "the erasure applies again");

        std::fs::write(&path, "index built after it").unwrap();
        assert!(set_hold(true), "already released");
    }

    #[cfg(feature = "semantic")]
    #[test]
    fn a_late_row_of_an_erased_subject_is_not_embedded() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        let embedded = || {
            use skade::arrow_array::{Array, StringArray};
            step(async {
                let store = Store::open(&load_config(&cli).unwrap()).await.unwrap();
                let erasures = garmr_store::Erasures::load(&store.state).unwrap();
                let sql = crate::semantic_file::messages_sql(168, 10, "", &erasures);
                let mut messages = Vec::new();
                for b in store.events.sql(sql).await.unwrap() {
                    let column = b.column(4).as_any().downcast_ref::<StringArray>();
                    let column = column.unwrap();
                    messages.extend((0..column.len()).map(|i| column.value(i).to_string()));
                }
                messages
            })
        };
        let late = vec![
            event("web", "203.0.113.7", 1),
            event("db", "203.0.113.7", 3),
            event("db", "10.0.0.7", 2),
        ];
        ingest(&cli, late.clone());
        let all: Vec<String> = [&late[0], &late[2], &late[1]]
            .map(|e| e.message.clone())
            .into();
        assert_eq!(embedded(), all, "newest first");

        apply(&cli, "src_ip", "203.0.113.7", None);
        ingest(&cli, late);
        assert_eq!(left(&cli).0, 4, "the late rows wait for a compaction");
        assert_eq!(embedded(), ["marker db 10.0.0.7"]);

        // A hold outranks the erasure here as well.
        hold(&cli, 3);
        assert_eq!(embedded(), ["marker db 10.0.0.7", "marker db 203.0.113.7"]);
    }

    #[cfg(feature = "semantic")]
    #[test]
    fn embedding_again_replaces_the_semantic_index() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        let path = tmp.path().join("semantic-vectors.bin");
        // Index the last `hours` hours. Returns what was embedded and what the index
        // holds after it, newest first.
        let run = |hours, max| {
            let embedded = std::cell::RefCell::new(Vec::new());
            step(async {
                let store = Store::open(&load_config(&cli).unwrap()).await.unwrap();
                let embed = |texts: &[&str]| {
                    let mut all = embedded.borrow_mut();
                    all.extend(texts.iter().map(|t| t.to_string()));
                    vec![Some(vec![0.5; garmr_embed::EMBED_DIM]); texts.len()]
                };
                replace_semantic_index(&store, &path, hours, max, "model", embed)
                    .await
                    .unwrap();
            });
            let index = garmr_embed::VectorStore::open(&path, 10, "model").unwrap();
            let held: Vec<String> = index.records().map(|r| r.message.clone()).collect();
            (embedded.into_inner(), held)
        };
        let messages = |names: &[&str]| -> Vec<String> {
            names.iter().map(|n| format!("marker {n} ip")).collect()
        };
        let old = vec![event("a", "ip", 3), event("b", "ip", 2)];
        ingest(&cli, old);
        let none = || messages(&[]);

        let b_a = messages(&["b", "a"]);
        assert_eq!(run(168, 10), (b_a.clone(), b_a.clone()));
        assert_eq!(run(168, 10), (none(), b_a), "the same again");

        ingest(&cli, vec![event("c", "ip", 1)]);
        let all = messages(&["c", "b", "a"]);
        assert_eq!(run(168, 10), (messages(&["c"]), all), "one more");
        let recent = messages(&["c", "b"]);
        assert_eq!(run(60, 10), (none(), recent), "a shorter window");
        assert_eq!(run(168, 1), (none(), messages(&["c"])), "a lower cap");
        assert_eq!(run(1, 10), (none(), messages(&["c"])), "no events: kept");
    }

    #[test]
    fn a_value_with_special_characters_is_counted_as_it_is_erased() {
        // (value, another subject a pattern built from it could match or miss)
        for (value, other) in [
            (r"CORP\bob", "CORPbob"),
            (r"CORP\_b%b", r"CORP\xbyyb"),
            ("50%_off", "50 or x_off"),
            ("o'brien", "o''brien"),
            (r#"say "hi""#, "say hi"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let cli = cli(tmp.path());
            let user = |user: &str| garmr_core::Event {
                fields: [("user".to_string(), user.to_string())].into(),
                ..event("web", "10.0.0.7", 1)
            };
            ingest(&cli, vec![user(value), user(other), user(value)]);
            let count = || {
                let tombstone = garmr_core::Tombstone {
                    id: "erase-test".into(),
                    field: garmr_core::EraseField::User,
                    value: value.into(),
                    from_us: None,
                    to_us: None,
                    placed_at: Utc::now(),
                    reason: "test".into(),
                };
                step(async {
                    let store = Store::open(&load_config(&cli).unwrap()).await.unwrap();
                    count_matching(&store, &tombstone).await.unwrap()
                })
            };
            // The count that certifies an erasure has to see the rows while they
            // are there, or its 0 afterwards says nothing.
            assert_eq!(count(), 2, "{value}: before");

            let certificate = apply(&cli, "user", value, None);
            assert_eq!(certificate["hot_rows_erased"], 2, "{value}");
            assert_eq!(certificate["hot_rows_remaining"], 0, "{value}");
            assert_eq!(certificate["complete"], true, "{value}");
            assert_eq!((count(), left(&cli).0), (0, 1), "{value}: after");
        }
    }

    #[test]
    fn an_erasure_keeps_to_its_bounds_and_applies_the_earlier_ones_again() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        ingest(
            &cli,
            vec![
                event("web", "10.0.0.1", 1),
                event("web", "10.0.0.2", 10), // before the bound
                event("db", "10.0.0.3", 1),
            ],
        );
        let from = (Utc::now() - chrono::Duration::days(5)).to_rfc3339();
        apply(&cli, "host", "web", Some(&from));
        let kept = (
            2,
            vec!["marker db 10.0.0.3".into(), "marker web 10.0.0.2".into()],
        );
        assert_eq!(left(&cli), kept);

        // A late row for that erasure goes with the next one, whatever it erases.
        ingest(&cli, vec![event("web", "10.0.0.4", 1)]);
        apply(&cli, "src_ip", "192.0.2.1", None);
        assert_eq!(left(&cli), kept);
    }

    #[test]
    fn a_row_dated_after_the_erasure_is_kept_and_the_certificate_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        ingest(
            &cli,
            vec![event("web", "10.0.0.1", 1), event("web", "10.0.0.2", -1)],
        );
        let certificate = apply(&cli, "host", "web", None);
        assert_eq!(certificate["hot_rows_erased"], 1);
        assert_eq!(certificate["hot_rows_remaining"], 1);
        assert_eq!(certificate["complete"], false);
        assert_eq!(left(&cli), (1, vec!["marker web 10.0.0.2".into()]));

        // The operator can include it by naming an end.
        let out = tmp.path().join("cert.json");
        let to = (Utc::now() + chrono::Duration::days(2)).to_rfc3339();
        step(erase(
            &cli,
            "host",
            "web",
            None,
            Some(&to),
            "test",
            true,
            &out,
        ))
        .unwrap();
        let certificate: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(certificate["complete"], true);
        assert_eq!(left(&cli), (0, vec![]));
    }

    #[test]
    fn nothing_is_erased_if_the_index_cannot_follow() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = cli(tmp.path());
        garmr_store::create_legacy_index_for_tests(&tmp.path().join("search")).unwrap();
        ingest(&cli, vec![event("web", "10.0.0.1", 1)]);
        let out = tmp.path().join("cert.json");
        let erased = step(erase(&cli, "host", "web", None, None, "test", true, &out));
        let error = erased.unwrap_err().to_string();
        assert!(error.contains("garmr reindex"), "{error}");
        assert!(!out.exists(), "no certificate");
        assert_eq!(left(&cli).0, 1);
    }
}

#[cfg(test)]
mod reindex_recovery_tests {
    use super::*;

    fn corrupt_count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("search.corrupt-")
            })
            .count()
    }

    fn test_event(msg: &str) -> garmr_core::Event {
        garmr_core::Event {
            ts: chrono::Utc::now(),
            host: "db01".into(),
            service: "postgres".into(),
            source: "test".into(),
            environment: "test".into(),
            severity: "info".into(),
            log_type: "audit".into(),
            message: msg.to_string(),
            fields: std::collections::BTreeMap::new(),
        }
    }

    // Move an index aside ONLY on genuine corruption/incompatibility — never on a
    // transient/environmental error, so a blip can't destroy a warm healthy index.
    #[test]
    fn corruption_is_distinguished_from_transient_errors() {
        for s in [
            "Footer magic byte mismatch. File corrupted or index was created using old",
            "storage error: Data corruption (in file `meta.json`): cannot be deserialized",
            "IoError { io_error: Custom { kind: InvalidData, error: ... } }",
            "Incompatible index format",
        ] {
            assert!(index_error_is_corruption(s), "should be corruption: {s}");
        }
        for s in [
            "Too many open files (os error 24)",
            "Cannot allocate memory (os error 12)",
            "Permission denied (os error 13)",
            "Resource temporarily unavailable",
            "connection reset by peer",
        ] {
            assert!(
                !index_error_is_corruption(s),
                "transient error must NOT be treated as corruption: {s}"
            );
        }
    }

    // The motivating case: a REAL index with a scribbled segment footer is moved
    // aside and recreatable; the recovered healthy index is then left untouched.
    #[tokio::test]
    async fn corrupt_segment_is_moved_aside_and_recreated() {
        let tmp = tempfile::tempdir().unwrap();
        let search = tmp.path().join("search");
        let state_db = tmp.path().join("state.redb");
        let warehouse = tmp.path().join("warehouse");

        // Build a real single-segment index, then release the writer.
        {
            let idx = garmr_store::SearchIndex::open_writer(&search).unwrap();
            idx.index(vec![test_event("AUDIT: SELECT * FROM curated.persons")])
                .await
                .unwrap();
        }
        // Scribble the segment's term file — destroys its footer.
        let seg = std::fs::read_dir(&search)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().map(|x| x == "term").unwrap_or(false))
            .expect("a segment .term file");
        std::fs::write(&seg, b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx").unwrap();
        assert!(
            garmr_store::SearchIndex::open_reader(&search).is_err(),
            "precondition: the scribbled segment must be unreadable"
        );

        reset_search_index_if_unreadable(&search, &state_db, &warehouse).unwrap();
        assert!(!search.exists(), "the corrupt index should be moved aside");
        assert_eq!(corrupt_count(tmp.path()), 1);
        // A fresh reader now opens (recreated empty), so the writable open would too.
        assert!(garmr_store::SearchIndex::open_reader(&search).is_ok());

        // The now-healthy index is left untouched on a second pass.
        reset_search_index_if_unreadable(&search, &state_db, &warehouse).unwrap();
        assert!(search.exists(), "a healthy index must NOT be moved aside");
        assert_eq!(corrupt_count(tmp.path()), 1);
    }

    // A pre-upgrade index (ts_micros not yet FAST) opens fine, so it is NOT
    // corruption — but reindex must still move it aside: Tantivy fixes an
    // index's schema at creation, so rebuilding INTO it would keep the old
    // schema (and time-range search degraded) forever.
    #[test]
    fn outdated_schema_index_is_moved_aside_for_migration() {
        let tmp = tempfile::tempdir().unwrap();
        let search = tmp.path().join("search");
        let state_db = tmp.path().join("state.redb");
        let warehouse = tmp.path().join("warehouse");
        garmr_store::create_legacy_index_for_tests(&search).unwrap();
        // Precondition: it opens cleanly, merely with an outdated schema.
        assert!(!garmr_store::SearchIndex::open_reader(&search)
            .unwrap()
            .schema_current());

        reset_search_index_if_unreadable(&search, &state_db, &warehouse).unwrap();
        assert!(!search.exists(), "an outdated index should be moved aside");
        let moved_aside = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("search.outdated-")
            });
        assert!(
            moved_aside,
            "the outdated index should be parked, not deleted"
        );

        // The recreated index is current, and a second pass leaves it alone.
        assert!(garmr_store::SearchIndex::open_reader(&search)
            .unwrap()
            .schema_current());
        reset_search_index_if_unreadable(&search, &state_db, &warehouse).unwrap();
        assert!(search.exists(), "a current index must NOT be moved aside");
    }

    // A restored-but-unpromoted follower's index is never touched here — the marker
    // makes the writable open refuse regardless, and a follower must not be mutated.
    #[test]
    fn skips_reset_on_a_restored_follower() {
        let tmp = tempfile::tempdir().unwrap();
        let search = tmp.path().join("search");
        let state_db = tmp.path().join("state.redb");
        let warehouse = tmp.path().join("warehouse");
        std::fs::create_dir_all(&search).unwrap();
        std::fs::write(search.join("meta.json"), b"garbage").unwrap();
        std::fs::write(garmr_store::restored_marker_path(&state_db), b"restored").unwrap();

        reset_search_index_if_unreadable(&search, &state_db, &warehouse).unwrap();
        assert!(
            search.join("meta.json").exists(),
            "a restored follower's index must be left intact"
        );
        assert_eq!(corrupt_count(tmp.path()), 0);
    }
}
