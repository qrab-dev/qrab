//! The rail's tabs: WAI-ARIA tabs with automatic activation and a roving
//! tabindex.

use web_sys::{Event, KeyboardEvent};

use crate::dom::{active_element, element, on, storage};

/// The rail's tabs, in the order they are shown and arrowed through.
const TABS: [&str; 5] = ["overview", "metrics", "events", "agent", "config"];
/// Where this browser tab remembers the open one, until it signs out.
const REMEMBERED: &str = "qrab-bmc:tab";

/// Open the tab that was open before a reload.
pub fn restore() {
    let name = storage().and_then(|storage| storage.get_item(REMEMBERED).ok().flatten());
    let known = TABS.into_iter().find(|tab| name.as_deref() == Some(tab));
    select(known.unwrap_or(TABS[0]));
}

/// Show one tab's panel and make its tab the one the keyboard reaches.
fn select(name: &str) {
    for tab in TABS {
        let selected = tab == name;
        let button = element(&format!("tab-{tab}"));
        let _ = button.set_attribute("aria-selected", &selected.to_string());
        button.set_tab_index(if selected { 0 } else { -1 });
        element(&format!("panel-{tab}")).set_hidden(!selected);
    }
    if let Some(storage) = storage() {
        let _ = storage.set_item(REMEMBERED, name);
    }
    crate::metrics::load();
}

/// Wire the tabs' clicks and arrow keys.
pub fn wire() {
    for tab in TABS {
        on(&element(&format!("tab-{tab}")), "click", move |_: Event| {
            select(tab)
        });
    }
    // Arrow keys act only on a focused tab, so keys the console owns never
    // reach here while the operator is typing into the guest.
    on(&element("rail-tabs"), "keydown", |event: KeyboardEvent| {
        let focused = active_element().map(|tab| tab.id()).unwrap_or_default();
        let Some(at) = TABS.iter().position(|tab| focused == format!("tab-{tab}")) else {
            return;
        };
        let last = TABS.len() - 1;
        let next = TABS[match event.key().as_str() {
            "ArrowRight" | "ArrowDown" => (at + 1) % TABS.len(),
            "ArrowLeft" | "ArrowUp" => at.checked_sub(1).unwrap_or(last),
            "Home" => 0,
            "End" => last,
            _ => return,
        }];
        event.prevent_default();
        select(next);
        let _ = element(&format!("tab-{next}")).focus();
    });
}
