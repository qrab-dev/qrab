//! QMP events: the recorded history, then the live stream.
//!
//! The history is read first and the stream opens after its newest event, so
//! that no event falls between the two, a manager restart in between arrives
//! as a gap, and a reconnect before any SSE id has arrived still resumes from
//! that cursor rather than from the newest event. Once an id has arrived the
//! browser's own `Last-Event-ID` takes over. Rows are deduplicated by the
//! manager's sequence, not by SSE id.

use std::cell::Cell;

use serde_json::Value;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;
use web_sys::{Event, EventSource, HtmlElement, HtmlInputElement, MessageEvent};

use crate::dom::{after, data, doc, element, node, note, on, query_all, set_data, update_text};
use crate::format;
use crate::net;
use crate::redfish;
use crate::rows::text_or;
use crate::state;

/// The notice that history was missed, which carries no SSE id.
const MISSED: &str = "Qrab.1.0.EventsMissed";
/// The notice counting events QMP dropped, which carries no SSE id either.
const DROPPED: &str = "Qrab.1.0.QmpEventsDropped";
/// How many rows the list keeps.
const MAX_ROWS: u32 = 200;

thread_local! {
    /// The sequence of the newest event shown.
    static NEWEST: Cell<u64> = const { Cell::new(0) };
    /// Whether a burst of events has already asked for a system re-read.
    static REFRESHING: Cell<bool> = const { Cell::new(false) };
}

/// Wire the filter box.
pub fn wire() {
    on(&element("events-filter"), "input", |_: Event| filter());
}

/// Show the rows that match the filter box, and say why when there are none.
///
/// Gap markers stay visible under any filter: the gap may be hiding events
/// that would have matched.
fn filter() {
    let input = element("events-filter");
    let wanted = input.unchecked_ref::<HtmlInputElement>().value();
    let wanted = wanted.trim();
    let (mut rows, mut shown) = (false, false);
    for row in query_all("#events > li") {
        let name = data(&row, "event").to_lowercase();
        let matches = row.class_name() == "gap" || name.contains(&wanted.to_lowercase());
        row.set_hidden(!matches);
        rows = true;
        shown |= matches;
    }
    let empty = if shown {
        String::new()
    } else if rows {
        format!("No events match \u{201c}{wanted}\u{201d}.")
    } else if element("events-history-status").hidden() {
        "No events recorded yet.".to_owned()
    } else {
        "Waiting for live events.".to_owned()
    };
    note("events-empty", &empty);
}

/// Show one record of the history or the stream.
fn show(record: &Value) {
    let oem = &record["Oem"]["Qrab"];
    let message = record["Message"].as_str().unwrap_or_default();
    let row = match record["MessageId"].as_str() {
        Some(DROPPED) => {
            let any = oem["QmpDropped"] != 0;
            return note("events-dropped", if any { message } else { "" });
        }
        Some(MISSED) => {
            // After a restart the manager numbers its events from #1 again.
            if oem["Reason"] == "SequenceRestarted" {
                NEWEST.set(0);
            }
            gap_row(record, message)
        }
        _ => {
            let sequence = oem["Sequence"].as_u64().unwrap_or_default();
            if sequence <= NEWEST.get() {
                return;
            }
            NEWEST.set(sequence);
            event_row(record, sequence)
        }
    };
    let list = element("events");
    let _ = list.prepend_with_node_1(&row);
    if list.child_element_count() > MAX_ROWS
        && let Some(oldest) = list.last_element_child()
    {
        oldest.remove();
    }
}

/// A hole in the history, in the service's words.
fn gap_row(record: &Value, message: &str) -> HtmlElement {
    let row = node("li", None, Some("gap"));
    let heading = node("div", None, Some("event-heading"));
    let _ = heading.append_with_node_2(&time(record).0, &node("b", Some("Gap"), None));
    let text = node("p", Some(message), Some("gap-message"));
    let _ = row.append_with_node_2(&heading, &text);
    row
}

/// One event, as a collapsible row.
fn event_row(record: &Value, sequence: u64) -> HtmlElement {
    let oem = &record["Oem"]["Qrab"];
    let name = text_or(&oem["Event"], "Unknown event");
    let (stamp, iso) = time(record);
    let summary = node("summary", None, None);
    let _ = summary.append_with_node_2(&stamp, &node("b", Some(&name), None));
    let context = node(
        "p",
        Some(&format!("#{sequence} \u{b7} {iso}")),
        Some("event-context"),
    );
    let payload = if oem["Truncated"] == true {
        node(
            "p",
            Some("Payload exceeded the event size limit and was omitted."),
            Some("empty-note"),
        )
    } else if oem["Data"]
        .as_object()
        .is_none_or(serde_json::Map::is_empty)
    {
        node("p", Some("No event payload."), Some("empty-note"))
    } else {
        let block = node(
            "pre",
            Some(&format!("{:#}", oem["Data"])),
            Some("event-payload"),
        );
        block.set_tab_index(0);
        let _ = block.set_attribute("aria-label", &format!("Payload for {name}"));
        block
    };
    let details = node("details", None, Some("event-details"));
    let _ = details.append_with_node_3(&summary, &context, &payload);
    let row = node("li", None, None);
    let _ = row.append_child(&details);
    set_data(&row, "event", &name);
    row
}

/// When a record was made: an element that shows it, and the same in UTC.
fn time(record: &Value) -> (HtmlElement, String) {
    // A recorded entry and a streamed event name their time differently.
    let at = record["Created"]
        .as_str()
        .or(record["EventTimestamp"].as_str());
    match at.and_then(format::parse) {
        Some(at) => {
            let (shown, iso) = (format::clock(at), format::iso(at));
            let time = node("time", Some(&shown), Some("event-time"));
            let _ = time.set_attribute("datetime", &iso);
            time.set_title(&format::stamp(at));
            (time, iso)
        }
        None => {
            let missing = node("span", Some("Time unavailable"), Some("event-time"));
            (missing, "Timestamp unavailable".to_owned())
        }
    }
}

/// Re-read the system soon after an event, which usually means that the power
/// state or health changed, and once for a burst of them.
fn refresh_soon() {
    if !doc().hidden() && !REFRESHING.replace(true) {
        after(250, || {
            REFRESHING.set(false);
            spawn_local(crate::panels::refresh());
        });
    }
}

/// Read the history, then open the stream after its newest event.
pub async fn start() {
    let mut cursor = String::new();
    match net::get(redfish::EVENTS).await {
        Ok(mut page) => {
            let mut history = page["Members"]
                .as_array_mut()
                .map(std::mem::take)
                .unwrap_or_default();
            history.sort_by_key(|entry| entry["Oem"]["Qrab"]["Sequence"].as_u64());
            history.iter().for_each(show);
            if let Some(newest) = history.last() {
                let oem = &newest["Oem"]["Qrab"];
                cursor = format!("?after={}.{}", text_or(&oem["Epoch"], ""), oem["Sequence"]);
            }
        }
        // Without a history cursor the stream starts at the newest event.
        Err(message) => note(
            "events-history-status",
            &format!(
                "Past events unavailable: {message} Reload to retry history. \
                 Live events are shown when connected."
            ),
        ),
    }
    filter();
    let Ok(path) = net::bridge(&format!("{}{cursor}", redfish::EVENT_STREAM)) else {
        return;
    };
    if state::signed_in()
        && let Ok(stream) = EventSource::new(&path)
    {
        follow(&stream);
        state::with(|state| state.stream = Some(stream));
    }
}

/// Show what the stream brings, for as long as the session lasts: a browser
/// may still deliver what it had queued when the stream was closed.
fn follow(stream: &EventSource) {
    on(stream, "open", |_: Event| {
        if state::signed_in() {
            update_text(&element("events-status"), "Live");
        }
    });
    on(stream, "message", |event: MessageEvent| {
        let text = event.data().as_string().unwrap_or_default();
        let body: Value = serde_json::from_str(&text).unwrap_or_default();
        if state::signed_in() {
            body["Events"]
                .as_array()
                .into_iter()
                .flatten()
                .for_each(show);
            filter();
            refresh_soon();
        }
    });
    let source = stream.clone();
    on(stream, "error", move |_: Event| {
        if state::signed_in() {
            let closed = source.ready_state() == EventSource::CLOSED;
            let status = if closed {
                "Disconnected"
            } else {
                "Reconnecting\u{2026}"
            };
            update_text(&element("events-status"), status);
            refresh_soon();
        }
    });
}
