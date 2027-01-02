// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Which case is read next: the slots of the suggested order, one at a time.
//!
//! People work through a queue in two ways. They read down the list, or they close
//! the top case and take what is then at the top. The slots must be shared the same
//! way for both, so an order goes on from what people have already dealt with. If
//! every order began afresh, its first slot would always be one for a severe case,
//! and whoever works from the top would see nothing else until those ran out.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use chrono::{DateTime, Duration, Utc};
use garmr_core::SeverityBand;
use sha2::{Digest, Sha256};

use super::{History, Kind, Lane, PER_RULE, RANDOM_ONE_IN, SITTING};

/// One waiting case, as the order sees it.
#[derive(Debug, Clone, Copy)]
pub struct Waiting {
    pub kind: Kind,
    pub band: SeverityBand,
    /// Does it have a claim on the slots kept for severe cases?
    pub severe: bool,
    pub opened_at: DateTime<Utc>,
    /// From [`ticket`].
    pub ticket: u64,
}

/// One case that a person has dealt with.
#[derive(Debug, Clone, Copy)]
pub struct Read {
    pub at: DateTime<Utc>,
    pub kind: Kind,
    pub severe: bool,
}

/// What decides the random picks: fixed when the case opens, and nothing that an
/// attacker can steer, since the id is drawn at random.
pub fn ticket(case_id: &str) -> u64 {
    let digest = Sha256::digest(case_id);
    let (first, _) = digest.split_first_chunk().expect("a digest is 32 bytes");
    u64::from_be_bytes(*first)
}

/// Shuffle the tickets anew each day, so that no case is passed over for ever. The
/// steps are those of SplitMix64.
fn lot(ticket: u64, day: i64) -> u64 {
    let mut x = ticket ^ (day as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

const REST: usize = 0;
const SEVERE: usize = 1;

/// How far people have come in a sitting of [`SITTING`] cases.
#[derive(Debug, Default, Clone)]
pub struct Sitting {
    /// Cases read from each list.
    read: [usize; 2],
    /// The same per list and rule, for the cap.
    of_rule: HashMap<(usize, u32), usize>,
}

impl Sitting {
    /// Where people are, given everything they have dealt with, the oldest first.
    pub fn after(read: &[Read], now: DateTime<Utc>) -> Self {
        let mut sitting = Self::default();
        for r in &read[read.len() - read.len() % SITTING..] {
            let list = usize::from(r.severe);
            sitting.read[list] += 1;
            // Whoever reads three cases a day needs ten days for a sitting, and one rule
            // must not be held back for that long.
            if r.at > now - Duration::days(1) {
                *sitting.of_rule.entry((list, r.kind.rule)).or_default() += 1;
            }
        }
        sitting
    }

    fn len(&self) -> usize {
        self.read.iter().sum()
    }
}

/// The highest goes first: the rarest kind, then the more severe case, then the newer
/// one, then the one with the lower number.
type Place = (Reverse<u64>, SeverityBand, DateTime<Utc>, Reverse<usize>);

/// The waiting cases of one list, by rule, so that a flood of one rule costs nothing
/// to pass over.
#[derive(Default)]
struct List {
    of_rule: Vec<BinaryHeap<Place>>,
    /// The first case of each rule.
    next: BinaryHeap<(Place, u32)>,
    /// The same, for rules that have had their share of the sitting.
    held_back: BinaryHeap<(Place, u32)>,
}

/// The waiting cases in the order to read them, as indices, with what put each one
/// there. It is worked out as far as it is asked for.
pub struct ReadingOrder {
    lists: [List; 2],
    severe: Vec<bool>,
    rules: Vec<u32>,
    lots: BinaryHeap<Reverse<(u64, usize)>>,
    taken: Vec<bool>,
    left: usize,
    sitting: Sitting,
}

impl ReadingOrder {
    pub fn new(
        waiting: &[Waiting],
        history: &History,
        sitting: Sitting,
        now: DateTime<Utc>,
    ) -> Self {
        let mut places: [Vec<Vec<Place>>; 2] = Default::default();
        for (i, w) in waiting.iter().enumerate() {
            // While there is too little to count, all are equally common, and severity decides.
            let common = match history.is_enough() {
                true => history.commonness(w.kind),
                false => 0,
            };
            let (list, rule) = (&mut places[usize::from(w.severe)], w.kind.rule as usize);
            if list.len() <= rule {
                list.resize_with(rule + 1, Vec::new);
            }
            list[rule].push((Reverse(common), w.band, w.opened_at, Reverse(i)));
        }
        let lists = places.map(|of_rule| {
            let of_rule: Vec<BinaryHeap<Place>> =
                of_rule.into_iter().map(BinaryHeap::from).collect();
            let next = (0..)
                .zip(&of_rule)
                .filter_map(|(rule, cases)| Some((*cases.peek()?, rule)))
                .collect();
            List {
                of_rule,
                next,
                held_back: BinaryHeap::new(),
            }
        });
        let day = now.timestamp().div_euclid(86_400);
        let lots: Vec<_> = (0..)
            .zip(waiting)
            .map(|(i, w)| Reverse((lot(w.ticket, day), i)))
            .collect();
        Self {
            lists,
            severe: waiting.iter().map(|w| w.severe).collect(),
            rules: waiting.iter().map(|w| w.kind.rule).collect(),
            lots: lots.into(),
            taken: vec![false; waiting.len()],
            left: waiting.len(),
            sitting,
        }
    }

    /// The first case of a list. A rule that has had [`PER_RULE`] slots waits until no
    /// other rule has anything to show.
    fn first_of(&mut self, list: usize) -> Option<usize> {
        let List {
            of_rule,
            next,
            held_back,
        } = &mut self.lists[list];
        loop {
            let (place, rule) = match next.pop() {
                Some(first) => {
                    let slots = self.sitting.of_rule.get(&(list, first.1));
                    if slots.is_some_and(|&n| n >= PER_RULE) {
                        held_back.push(first);
                        continue;
                    }
                    first
                }
                None => held_back.pop()?,
            };
            let cases = &mut of_rule[rule as usize];
            cases.pop();
            if let Some(&place) = cases.peek() {
                next.push((place, rule));
            }
            let Reverse(i) = place.3;
            // A random pick may have taken it.
            if !self.taken[i] {
                return Some(i);
            }
        }
    }

    fn at_random(&mut self) -> Option<usize> {
        loop {
            let Reverse((_, i)) = self.lots.pop()?;
            if !self.taken[i] {
                return Some(i);
            }
        }
    }
}

impl Iterator for ReadingOrder {
    type Item = (usize, Lane);

    fn next(&mut self) -> Option<Self::Item> {
        if self.sitting.len() == SITTING {
            self.sitting = Sitting::default();
            for list in &mut self.lists {
                list.next.append(&mut list.held_back);
            }
        }
        let read = self.sitting.len();
        // When all of them fit in the sitting, there is nothing a random pick could reveal.
        let random = (read + 1).is_multiple_of(RANDOM_ONE_IN) && read + self.left > SITTING;
        let (i, lane) = if random {
            (self.at_random()?, Lane::Random)
        } else {
            // In turns, severe first. When one list runs out, the other fills its slots.
            let turn = match self.sitting.read[SEVERE] <= self.sitting.read[REST] {
                true => [(SEVERE, Lane::Severe), (REST, Lane::Unusual)],
                false => [(REST, Lane::Unusual), (SEVERE, Lane::Severe)],
            };
            turn.into_iter()
                .find_map(|(list, lane)| Some((self.first_of(list)?, lane)))?
        };
        self.taken[i] = true;
        self.left -= 1;
        // A random pick counts as well: nothing in a closed case tells that it was one.
        let list = usize::from(self.severe[i]);
        self.sitting.read[list] += 1;
        *self
            .sitting
            .of_rule
            .entry((list, self.rules[i]))
            .or_default() += 1;
        Some((i, lane))
    }
}
