// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The console's line drawings: one SVG path each, in a 24 by 24 box, stroked in
//! the colour of the words beside it. They are data in the bundle — no icon font
//! and nothing fetched — so an air-gapped console draws them too, and none of
//! them can turn into a colour emoji the way a text glyph can.
//!
//! A drawing never carries meaning alone: it is hidden from assistive tech, and a
//! word (or an `aria-label` on the control) says what it is.

use leptos::prelude::*;

use crate::route::Area;

/// The drawing of an area's rail entry.
pub fn area(area: Area) -> &'static str {
    match area {
        // A dial with its needle: the state at a glance.
        Area::CommandCenter => "M4 17a8.5 8.5 0 1 1 16 0 M12 15.5l4-5 M12 15.5h.01 M4 20h16",
        // A folder with a marked page.
        Area::Investigations => "M3.5 6.5h6l2 2.5h9v10.5h-17z M8 14h8",
        // Log lines under a glass.
        Area::Audit => "M4 5h15 M4 10h6 M4 15h4 M15 18a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M18 17l3 3.5",
        // One person.
        Area::Users => "M12 11.5a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M4.5 20.5c0-4 3.3-6 7.5-6s7.5 2 7.5 6",
        // A window.
        Area::Applications => "M3.5 5h17v14h-17z M3.5 9.5h17 M6.5 7.3h.01 M9 7.3h.01",
        // A drum of data.
        Area::Resources => {
            "M5 6.5c0-1.7 3.1-3 7-3s7 1.3 7 3-3.1 3-7 3-7-1.3-7-3z M5 6.5v11c0 1.7 3.1 3 7 3s7-1.3 7-3v-11 M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3"
        }
        // A pulse that leaves the baseline.
        Area::Detections => "M2.5 13h5l2.5-8 4 14 2.5-6h5",
        // A rule book with a tick.
        Area::Policies => "M6 3.5h12v17H6z M9 8h6 M9 15l2 2 4-4",
        // Things that are connected.
        Area::Intelligence => {
            "M6 8.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z M18 11a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z M9 20.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z M8.4 6.5l7.2 1.6 M6.6 8.5l1.8 7 M16.3 10.4l-5.6 5.8"
        }
        // Streams that arrive in one place.
        Area::DataSources => "M3 5h4l5 5 M3 19h4l5-5 M3 12h9 M15 4.5h5.5v15H15",
        // Settings on their tracks.
        Area::System => {
            "M4 7h9 M18 7h2 M4 17h2 M11 17h9 M15.5 9.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z M8.5 19.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z"
        }
    }
}

pub const SEARCH: &str = "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13z M15.5 15.5L21 21";
pub const MENU: &str = "M4 6.5h16 M4 12h16 M4 17.5h16";
pub const CLOSE: &str = "M6 6l12 12 M18 6L6 18";
pub const REFRESH: &str = "M19.5 12a7.5 7.5 0 1 1-2.2-5.3 M19.5 3.5v4.5H15";
pub const CHEVRON: &str = "M9 6l6 6-6 6";
pub const LOCK: &str = "M5.5 11h13v9.5h-13z M8.5 11V7.5a3.5 3.5 0 0 1 7 0V11";

/// Draw `path`. Decoration: assistive tech passes it by.
pub fn icon(path: &'static str) -> AnyView {
    view! {
        <svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
            <path d=path></path>
        </svg>
    }
    .into_any()
}

/// The garmr mark: the diamond within a diamond it has always been, drawn rather
/// than typed so it is the same shape whatever fonts the machine has.
pub fn mark() -> AnyView {
    view! {
        <svg class="brand-mark" viewBox="0 0 32 32" aria-hidden="true" focusable="false">
            <path d="M16 3l13 13-13 13L3 16z" fill="none" stroke="currentColor"
                stroke-width="2.4" stroke-linejoin="round"></path>
            <path d="M16 10l6 6-6 6-6-6z" fill="currentColor"></path>
        </svg>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every area has a drawing of its own: two entries that look alike are worse
    /// than none, because the narrow rail is scanned by shape.
    #[test]
    fn every_area_has_its_own_drawing() {
        let mut seen = std::collections::BTreeSet::new();
        for a in Area::ALL {
            assert!(
                area(a).starts_with('M'),
                "{} does not begin with a move",
                a.label()
            );
            assert!(
                seen.insert(area(a)),
                "{} reuses another area's drawing",
                a.label()
            );
        }
    }
}
