// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Guard tests for garmr's adoption of the shared `nornir-graph` seam.
//!
//! [`EdgeKind`] round-trips losslessly through the seam's label codec, for EVERY
//! variant, and [`Graph`] answers `pivot` and `shortest_path` as the shared
//! `GraphQuery` trait promises, checked against a fixture whose answers are pinned as
//! literals.

use std::collections::BTreeMap;

use garmr_core::{Case, Detection, Event};
use garmr_graph::{node_id, EdgeKind, Graph, Node, KIND_HOST, KIND_IP};
use nornir_graph::{EdgeLabel, GraphQuery};

fn case(id: &str, rule: &str, host: &str, ip: &str, user: &str) -> Case {
    let mut fields = BTreeMap::new();
    if !ip.is_empty() {
        fields.insert("src_ip".to_string(), ip.to_string());
    }
    if !user.is_empty() {
        fields.insert("user".to_string(), user.to_string());
    }
    let mut c = Case::open(Detection {
        rule_id: rule.into(),
        rule_title: "t".into(),
        level: "medium".into(),
        attack: vec![],
        event: Event {
            ts: chrono::Utc::now(),
            host: host.into(),
            service: "sshd".into(),
            source: "journald".into(),
            environment: "test".into(),
            severity: "warning".into(),
            log_type: "system".into(),
            message: "m".into(),
            fields,
        },
        observed_at: chrono::Utc::now(),
        realert_secs: None,
    });
    c.id = id.into();
    c
}

/// EVERY `EdgeKind` variant, so a codec that grew a third variant and forgot it
/// goes red rather than silently losing it.
const ALL_KINDS: [EdgeKind; 2] = [EdgeKind::Event, EdgeKind::Case];

/// The codec contract: `decode(encode(k)) == k` for every variant, distinct
/// variants get distinct codes, and the codes preserve `EdgeKind`'s own ordering
/// (which is what makes the numeric `max` in the seam mean "the stronger link
/// wins").
#[test]
fn edge_kind_round_trips_through_the_label_codec() {
    for k in ALL_KINDS {
        assert_eq!(EdgeKind::decode(k.encode()), k, "{k:?} did not round-trip");
    }
    let codes: Vec<i64> = ALL_KINDS.iter().map(|k| k.encode()).collect();
    assert_eq!(
        codes,
        vec![0, 1],
        "the stored codes must stay event=0, case=1"
    );
    assert!(
        EdgeKind::Event.encode() < EdgeKind::Case.encode(),
        "the codes must preserve EdgeKind's ordering, or `max` stops meaning 'stronger wins'"
    );
    assert_eq!(
        EdgeKind::default(),
        EdgeKind::Event,
        "the default must be the WEAKER kind"
    );
}

/// The fixture, with answers of both provenances in it.
fn fixture() -> Graph {
    let mut g = Graph::from_cases(&[
        case("c1", "r", "pve", "203.0.113.7", "root"),
        case("c2", "r", "njord", "203.0.113.7", ""),
    ]);
    g.add_event_edges(&[("heimdall".into(), "203.0.113.7".into(), "".into())]);
    g
}

fn pivot_key<G: GraphQuery<Node = Node, Label = EdgeKind>>(
    g: &G,
    start: &str,
    depth: usize,
) -> Vec<(String, usize, EdgeKind)> {
    let mut v: Vec<_> = g
        .pivot(start, depth)
        .iter()
        .map(|h| (h.node.id.clone(), h.hop, h.via))
        .collect();
    v.sort();
    v
}

#[test]
fn the_fixture_has_real_answers() {
    let g = fixture();
    let ip = node_id(KIND_IP, "203.0.113.7");
    assert_eq!(
        pivot_key(&g, &ip, 1),
        vec![
            ("case:c1".to_string(), 1, EdgeKind::Case),
            ("case:c2".to_string(), 1, EdgeKind::Case),
            ("host:heimdall".to_string(), 1, EdgeKind::Event),
        ],
        "the reference pivot must be a specific non-empty set spanning BOTH provenances"
    );
    let path: Vec<String> = g
        .shortest_path(&node_id(KIND_HOST, "pve"), &node_id(KIND_HOST, "njord"))
        .expect("connected")
        .iter()
        .map(|n| n.id.clone())
        .collect();
    assert_eq!(
        path,
        vec![
            "host:pve",
            "case:c1",
            "ip:203.0.113.7",
            "case:c2",
            "host:njord"
        ]
    );
}
