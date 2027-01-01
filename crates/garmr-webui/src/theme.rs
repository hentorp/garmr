// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The console's two themes. Which one a page opens in is decided before the first
//! paint by a small script in `index.html` (the login page carries the same one):
//! the viewer's stored choice, else the browser's own light/dark setting. Waiting
//! for the WASM to decide would flash the other theme on every load. From then on
//! `data-theme` on `<html>` is the single source of truth, and the switch in the
//! bar is the only thing that changes it.

/// Where the viewer's choice is remembered, in `localStorage`.
pub const KEY: &str = "garmr-theme";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    Light,
    Dark,
}

impl Theme {
    /// The `data-theme` value, and the word that is stored.
    pub fn name(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }
    pub fn from_attr(v: Option<&str>) -> Theme {
        match v {
            Some("dark") => Theme::Dark,
            _ => Theme::Light,
        }
    }
    pub fn other(self) -> Theme {
        match self {
            Theme::Light => Theme::Dark,
            Theme::Dark => Theme::Light,
        }
    }
    /// The switch says what a press does, not what the console is now.
    pub fn switch_label(self) -> &'static str {
        match self.other() {
            Theme::Light => "☀ Light",
            Theme::Dark => "☾ Dark",
        }
    }
    pub fn switch_name(self) -> &'static str {
        match self.other() {
            Theme::Light => "Switch to light theme",
            Theme::Dark => "Switch to dark theme",
        }
    }
}

/// The theme the document is in now.
pub fn current() -> Theme {
    let root = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.document_element());
    Theme::from_attr(root.and_then(|r| r.get_attribute("data-theme")).as_deref())
}

/// Paint `theme` and remember it. Storage may be refused (a private window); the
/// theme is on screen by then either way.
pub fn apply(theme: Theme) {
    let Some(w) = web_sys::window() else { return };
    if let Some(root) = w.document().and_then(|d| d.document_element()) {
        let _ = root.set_attribute("data-theme", theme.name());
    }
    if let Ok(Some(storage)) = w.local_storage() {
        let _ = storage.set_item(KEY, theme.name());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const CSS: &str = include_str!("../assets/console.css");
    const INDEX: &str = include_str!("../index.html");
    const LOGIN: &str = include_str!("../../garmr-cli/src/api/login.html");

    /// The `--name: #hex` tokens of the block that opens with `selector {`.
    fn tokens(selector: &str) -> BTreeMap<String, [f64; 3]> {
        let open = format!("\n{selector} {{\n");
        let at = CSS.find(&open).expect("token block") + open.len();
        let block = &CSS[at..at + CSS[at..].find("\n}").unwrap()];
        block
            .lines()
            .filter_map(|l| {
                let (name, value) = l.trim().strip_prefix("--")?.split_once(": #")?;
                let hex = value.split(';').next()?;
                let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok();
                (hex.len() == 6).then_some(())?;
                let rgb = [byte(0)?, byte(2)?, byte(4)?].map(|b| f64::from(b) / 255.0);
                Some((name.to_string(), rgb))
            })
            .collect()
    }

    fn luminance(rgb: [f64; 3]) -> f64 {
        let l = rgb.map(|c| {
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        });
        0.2126 * l[0] + 0.7152 * l[1] + 0.0722 * l[2]
    }

    fn contrast(a: [f64; 3], b: [f64; 3]) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    /// WCAG 2 AA: every token used for words clears 4.5:1 on every ground a word
    /// can be set on, in both themes. A value that slips fails here, before an
    /// analyst has to squint at it.
    #[test]
    fn every_word_token_is_readable_on_every_ground() {
        let light = tokens(":root");
        let mut dark = light.clone();
        dark.extend(tokens(":root[data-theme=\"dark\"]"));
        for (theme, t) in [("light", &light), ("dark", &dark)] {
            let check = |word: &str, ground: &str| {
                let c = contrast(t[word], t[ground]);
                assert!(c >= 4.5, "{theme}: --{word} on --{ground} is {c:.2}:1");
            };
            for word in ["ink", "sub", "muted", "good", "hold", "bad", "ai", "brand"] {
                for ground in ["page", "card", "raised", "hover"] {
                    check(word, ground);
                }
            }
            check("primary-ink", "primary");
            check("primary-ink", "primary-hover");
            check("here-ink", "here");
            for word in ["rail-ink", "rail-sub", "rail-good", "rail-hold", "rail-bad"] {
                check(word, "rail");
            }
            // Shapes need 3:1 (WCAG 1.4.11): the graph's nodes on its card.
            for kind in ["host", "ip", "user", "case", "staff", "person", "other"] {
                let c = contrast(t[&format!("kind-{kind}")], t["card"]);
                assert!(c >= 3.0, "{theme}: --kind-{kind} is {c:.2}:1 on its card");
            }
        }
    }

    /// A colour written outside the token blocks is right in one theme at best.
    #[test]
    fn colours_are_written_only_in_the_token_blocks() {
        let rules = &CSS[CSS.find("@font-face").unwrap()..];
        for (i, line) in rules.lines().enumerate() {
            assert!(
                !line.contains(": #") && !line.contains(" #") && !line.contains("rgb("),
                "a colour outside the tokens, {i} lines after them: {line}"
            );
        }
    }

    /// Both pages decide the theme before they paint, by the same rule and the same
    /// names the switch stores.
    #[test]
    fn both_pages_choose_the_theme_before_the_first_paint() {
        for (page, html) in [("index.html", INDEX), ("login.html", LOGIN)] {
            let script = html.find(&format!("localStorage.getItem('{KEY}')"));
            let script = script.unwrap_or_else(|| panic!("{page} reads another key"));
            assert!(html.contains("prefers-color-scheme: dark"), "{page}");
            let painted = html.find("rel=\"css\"").or(html.find("<style>")).unwrap();
            assert!(script < painted, "{page} styles itself before choosing");
            for t in [Theme::Light, Theme::Dark] {
                assert!(html.contains(&format!("'{}'", t.name())), "{page}");
            }
        }
    }

    #[test]
    fn the_switch_goes_there_and_back_and_says_where_it_leads() {
        assert_eq!(Theme::Light.other().other(), Theme::Light);
        assert!(Theme::Light.switch_name().contains(Theme::Dark.name()));
        assert!(Theme::Dark.switch_name().contains(Theme::Light.name()));
        assert_eq!(Theme::from_attr(Some("dark")), Theme::Dark);
        assert_eq!(Theme::from_attr(None), Theme::Light);
    }
}
