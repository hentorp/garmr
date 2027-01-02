// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Indicators from a STIX 2.1 bundle, read one object at a time.
//!
//! A feed is somebody else's file of up to 128 MB. Parsed into a `serde_json::Value` it
//! takes many times that (`[[],[],…]` is three bytes an element on the wire and dozens in
//! memory), and it was parsed whole before the object limit was looked at. Here nothing is
//! kept but the indicators: everything else is skipped as it is read.

use std::net::IpAddr;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;

/// `(value, label)` pairs: IP addresses, then domains.
type Indicators = (Vec<(String, String)>, Vec<(String, String)>);

/// What is taken from one bundle.
#[derive(Clone, Copy)]
struct Limits {
    objects: usize,
    indicators: usize,
}

const LIMITS: Limits = Limits {
    objects: 2_000_000,
    indicators: 1_000_000,
};

/// A label is copied to every value of its pattern, so one long name over one long
/// pattern would multiply.
const MAX_LABEL_CHARS: usize = 128;

/// Parse a STIX 2.1 bundle (what a TAXII 2.1 collection returns) into
/// `(ip_indicators, domain_indicators)` as `(value, label)` pairs. Reads every
/// `type: "indicator"` object's `pattern` and extracts the `ipv4-addr:value`,
/// `ipv6-addr:value`, and `domain-name:value` comparisons — enough for the
/// common single-observable indicator patterns without a full STIX-pattern
/// grammar. IPs are validated; domains are lowercased. A bundle that is not valid JSON
/// gives nothing. One past the limits gives what came before them.
pub fn parse_stix_bundle(json: &str, label: &str) -> Indicators {
    parse_within(json, label, LIMITS)
}

fn parse_within(json: &str, label: &str, limits: Limits) -> Indicators {
    let mut found = Found {
        ips: Vec::new(),
        domains: Vec::new(),
        objects: 0,
        cut: false,
        label,
        limits,
    };
    let mut de = serde_json::Deserializer::from_str(json);
    let parsed = Bundle(&mut found).deserialize(&mut de);
    if let Err(e) = parsed.and_then(|()| de.end()) {
        tracing::warn!(feed = %label, error = %e, "STIX bundle is not valid; taking nothing from it");
        return (Vec::new(), Vec::new());
    }
    if found.cut {
        tracing::warn!(
            feed = %label,
            max_objects = limits.objects,
            max_indicators = limits.indicators,
            "STIX bundle is larger than what is read of one; the rest of it is not used"
        );
    }
    (found.ips, found.domains)
}

struct Found<'a> {
    ips: Vec<(String, String)>,
    domains: Vec<(String, String)>,
    objects: usize,
    cut: bool,
    label: &'a str,
    limits: Limits,
}

impl Found<'_> {
    fn add(&mut self, object: Object) {
        let Object {
            kind: Text(Some(kind)),
            pattern: Text(Some(pattern)),
            name: Text(name),
        } = object
        else {
            return;
        };
        if kind != "indicator" {
            return;
        }
        let name = name.as_deref().unwrap_or(self.label);
        let name: String = name.chars().take(MAX_LABEL_CHARS).collect();
        let full = |f: &Self| f.ips.len() + f.domains.len() >= f.limits.indicators;
        for key in ["ipv4-addr:value", "ipv6-addr:value"] {
            for val in pattern_values(&pattern, key) {
                if val.parse::<IpAddr>().is_err() {
                    continue;
                }
                if full(self) {
                    self.cut = true;
                    return;
                }
                self.ips.push((val.to_string(), name.clone()));
            }
        }
        for val in pattern_values(&pattern, "domain-name:value") {
            let d = val.trim().trim_end_matches('.').to_ascii_lowercase();
            if !d.contains('.') || d.contains(char::is_whitespace) {
                continue;
            }
            if full(self) {
                self.cut = true;
                return;
            }
            self.domains.push((d, name.clone()));
        }
    }
}

/// The quoted value of every `<key> = '…'` comparison in a STIX pattern string
/// (e.g. `[ipv4-addr:value = '1.2.3.4' OR ipv4-addr:value = '5.6.7.8']`).
fn pattern_values<'a>(pattern: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> {
    let mut rest = pattern;
    std::iter::from_fn(move || {
        rest = &rest[rest.find(key)? + key.len()..];
        // The value is the next single-quoted token after the key.
        let after = &rest[rest.find('\'')? + 1..];
        let end = after.find('\'')?;
        rest = &after[end + 1..];
        Some(&after[..end])
    })
    .filter(|v| !v.is_empty())
}

struct Bundle<'f, 'a>(&'f mut Found<'a>);

impl<'de> DeserializeSeed<'de> for Bundle<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Bundle<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a STIX bundle")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "objects" {
                map.next_value_seed(Objects(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct Objects<'f, 'a>(&'f mut Found<'a>);

impl<'de> DeserializeSeed<'de> for Objects<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Objects<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the array of STIX objects")
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<(), S::Error> {
        let found = self.0;
        while !found.cut {
            let Some(object) = seq.next_element::<Object>()? else {
                return Ok(());
            };
            found.objects += 1;
            if found.objects > found.limits.objects {
                found.cut = true;
            } else {
                found.add(object);
            }
        }
        // To the end, so that a broken bundle is told from a long one.
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }
}

/// The three properties of a STIX object that are used.
#[derive(Default)]
struct Object {
    kind: Text,
    pattern: Text,
    name: Text,
}

impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_any(ObjectVisitor)
    }
}

/// A string, or nothing if something else stands in its place. One object that does not
/// follow the standard must not cost the whole feed.
#[derive(Default)]
struct Text(Option<String>);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_any(TextVisitor)
    }
}

/// The parts of a visitor that accept a value of the wrong kind and drop it.
macro_rules! drop_scalars {
    () => {
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(Default::default())
        }
    };
}

struct ObjectVisitor;

impl<'de> Visitor<'de> for ObjectVisitor {
    type Value = Object;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a STIX object")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Object, M::Error> {
        let mut object = Object::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "type" => object.kind = map.next_value()?,
                "pattern" => object.pattern = map.next_value()?,
                "name" => object.name = map.next_value()?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(object)
    }
    fn visit_str<E>(self, _: &str) -> Result<Object, E> {
        Ok(Object::default())
    }
    drop_scalars!();
}

struct TextVisitor;

impl<'de> Visitor<'de> for TextVisitor {
    type Value = Text;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a string")
    }
    fn visit_str<E>(self, s: &str) -> Result<Text, E> {
        Ok(Text(Some(s.to_string())))
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Text, M::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Text(None))
    }
    drop_scalars!();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indicator(pattern: &str) -> String {
        format!(r#"{{"type":"indicator","pattern":"{pattern}"}}"#)
    }

    fn bundle(objects: &[String]) -> String {
        format!(r#"{{"type":"bundle","objects":[{}]}}"#, objects.join(","))
    }

    #[test]
    fn an_object_that_breaks_the_standard_costs_only_itself() {
        let good = |n| indicator(&format!("[ipv4-addr:value = '198.51.100.{n}']"));
        let b = bundle(&[
            good(1),
            "17".into(),
            "null".into(),
            r#"["nested", {"a": 1}]"#.into(),
            r#"{"type":["indicator"],"pattern":{"x":1},"name":null}"#.into(),
            r#"{"type":"indicator","name":{"x":[1]},"pattern":"[ipv4-addr:value = '198.51.100.2']"}"#
                .into(),
        ]);
        let (ips, domains) = parse_stix_bundle(&b, "feed");
        let want = ["198.51.100.1", "198.51.100.2"].map(|ip| (ip.to_string(), "feed".to_string()));
        assert_eq!(ips, want);
        assert!(domains.is_empty());
    }

    #[test]
    fn a_bundle_is_read_to_its_limits_and_no_further() {
        let limits = |objects, indicators| Limits {
            objects,
            indicators,
        };
        let three: Vec<String> = (1..=3)
            .map(|n| indicator(&format!("[ipv4-addr:value = '198.51.100.{n}']")))
            .collect();
        let (ips, _) = parse_within(&bundle(&three), "l", limits(2, 100));
        assert_eq!(ips.len(), 2);

        // One object can hold any number of values, so objects are not enough to count.
        let many = "domain-name:value = 'a.example' OR ".repeat(50);
        let b = bundle(&[indicator(&many), three[0].clone()]);
        let (ips, domains) = parse_within(&b, "l", limits(100, 10));
        assert_eq!((ips.len(), domains.len()), (0, 10));

        // A name is repeated for each of them.
        let long = format!(
            r#"{{"type":"indicator","name":"{}","pattern":"[ipv4-addr:value = '198.51.100.1']"}}"#,
            "é".repeat(5000)
        );
        let (ips, _) = parse_stix_bundle(&bundle(&[long]), "l");
        assert_eq!(ips[0].1.chars().count(), MAX_LABEL_CHARS);
    }

    #[test]
    fn a_broken_bundle_gives_nothing_also_past_the_limit() {
        let objects: Vec<String> = (1..=3)
            .map(|n| indicator(&format!("[ipv4-addr:value = '198.51.100.{n}']")))
            .collect();
        let whole = bundle(&objects);
        let limits = Limits {
            objects: 1,
            indicators: 100,
        };
        assert_eq!(parse_within(&whole, "l", limits).0.len(), 1);
        // Cut off half way: what was read before the cut does not pass for the feed.
        let half = &whole[..whole.len() - 5];
        assert!(parse_within(half, "l", limits).0.is_empty());
    }
}
