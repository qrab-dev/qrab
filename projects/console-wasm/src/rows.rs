//! The definition lists the panels are made of.
//!
//! These lists are rewritten every few seconds by polling. Replacing their
//! nodes would move focus and drop a selection mid-read, so a row keeps its
//! nodes for as long as its name and shape stay, and its text is written only
//! when it changes.

use serde_json::Value;
use web_sys::{Element, Node};

use crate::dom::{active_element, element, node, update_text};

/// A name and its value. A value of several lines is shown as a block.
pub type Row = (String, String);

/// A named value.
pub fn row(name: impl Into<String>, value: impl Into<String>) -> Row {
    (name.into(), value.into())
}

/// A reported value as text, or `missing` if there is none.
pub fn text_or(value: &Value, missing: &str) -> String {
    match value {
        Value::Null => missing.to_owned(),
        Value::String(text) if text.is_empty() => missing.to_owned(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// One of two words for a reported flag.
pub fn either(flag: &Value, yes: &str, no: &str) -> String {
    match flag.as_bool() {
        Some(true) => yes,
        Some(false) => no,
        None => "Unavailable",
    }
    .to_owned()
}

/// The nodes of a new row.
fn build(name: &str, block: bool) -> (Element, Element) {
    let definition = node("dd", None, None);
    if block {
        let output = node("pre", None, Some("agent-output"));
        output.set_tab_index(0);
        let _ = output.set_attribute("role", "region");
        let _ = output.set_attribute("aria-label", name);
        let _ = definition.append_child(&output);
    }
    (node("dt", Some(name), None).into(), definition.into())
}

/// Show these rows in the list with this id.
pub fn render(id: &str, rows: &[Row]) {
    let list = element(id);
    let had_focus = crate::dom::focus_within(id);
    let children = list.children();
    let mut old: Vec<(Element, Element)> = (0..children.length() / 2)
        .filter_map(|index| children.item(2 * index).zip(children.item(2 * index + 1)))
        .collect();
    let mut kept = Vec::new();
    for (name, value) in rows {
        let block = value.contains('\n');
        let same = old.iter().position(|(term, definition)| {
            term.text_content().as_ref() == Some(name)
                && definition.first_element_child().is_some() == block
        });
        let (term, definition) = same.map_or_else(|| build(name, block), |at| old.remove(at));
        let target = definition.first_element_child();
        update_text(target.as_ref().unwrap_or(&definition), value);
        kept.extend([term, definition]);
    }
    for (term, definition) in old {
        term.remove();
        definition.remove();
    }
    let mut next: Option<Node> = list.first_child();
    for child in &kept {
        if next.as_ref() == Some(child) {
            next = child.next_sibling();
        } else {
            let _ = list.insert_before(child, next.as_ref());
        }
    }
    // A row that went away can take focus with it. Put it on the panel that
    // row was in.
    if had_focus
        && !list.contains(active_element().as_deref())
        && let Ok(Some(panel)) = list.closest("[role=tabpanel]")
    {
        let _ = wasm_bindgen::JsCast::unchecked_ref::<web_sys::HtmlElement>(&panel).focus();
    }
}
