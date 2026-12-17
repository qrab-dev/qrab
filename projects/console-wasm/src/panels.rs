//! What one `Systems/1` read tells the page.
//!
//! Power, health, the guest agent and the role-redacted configuration all
//! arrive together, so one read fills the status chip, the overview, the
//! guest-agent panel and the configuration panel. A read that fails leaves
//! the last values on the page and says how old they are, because stale
//! numbers an operator can date are more use than an empty panel.

use futures_util::lock::Mutex;
use serde_json::Value;

use crate::actions;
use crate::dom::{element, note, set_data, update_text};
use crate::format::{self, NONE};
use crate::net;
use crate::redfish;
use crate::rows::{Row, either, render, row, text_or};
use crate::state;

/// Held by the read in flight.
static READING: Mutex<()> = Mutex::new(());

/// Read the VM and fill every panel that read feeds, unless a read is already
/// under way.
pub async fn refresh() {
    if let Some(_reading) = READING.try_lock() {
        read().await;
    }
}

/// Read the VM after an action. A read already under way may predate the
/// action, so it is let finish first.
pub async fn refresh_after_action() {
    let _reading = READING.lock().await;
    read().await;
}

async fn read() {
    let answer = net::get(redfish::SYSTEM).await;
    if !state::signed_in() {
        return;
    }
    let stale = match answer {
        Ok(system) => {
            crate::console::follow_power(&system["PowerState"]);
            render("overview", &overview(&system));
            show_agent(redfish::guest_agent(&system));
            show_config(&system["Oem"]["Qrab"]["Configuration"]);
            state::with(|state| {
                state.system = system;
                state.last_read = Some(js_sys::Date::now());
            });
            String::new()
        }
        Err(message) => {
            let last = state::with(|state| {
                state.system = Value::Null;
                state.last_read
            });
            let age = match last {
                Some(at) => format!("Values below were last updated at {}.", format::clock(at)),
                None => "No live data has been loaded yet.".to_owned(),
            };
            format!("Live data unavailable: {message} {age} Retrying automatically.")
        }
    };
    note("read-status", &stale);
    show_status(&state::system());
    actions::update();
}

/// The status chip in the header.
fn show_status(system: &Value) {
    let chip = element("vm-status");
    let power = text_or(&system["PowerState"], "Unavailable");
    let health = text_or(&system["Status"]["Health"], "");
    let separator = if health.is_empty() { "" } else { " \u{b7} " };
    update_text(&chip, &format!("{power}{separator}{health}"));
    set_data(&chip, "state", &power.to_lowercase());
    set_data(&chip, "health", &health.to_lowercase());
    chip.set_hidden(false);
}

/// The overview panel.
fn overview(system: &Value) -> Vec<Row> {
    let view = &system["Oem"]["Qrab"]["Configuration"];
    let agent = redfish::guest_agent(system);
    let memory = system["MemorySummary"]["TotalSystemMemoryGiB"].as_f64();
    // The service leaves out an empty list of NICs; whether the guest has a
    // network says whether that is what this is.
    let nics = if view["nics"].is_null() && view["guest_network"] == false {
        "none".to_owned()
    } else {
        each(&view["nics"], "mac")
    };
    let agent = match agent["connected"]
        .as_bool()
        .filter(|_| agent["enabled"] == true)
    {
        Some(true) => format!(
            "connected \u{b7} {}",
            text_or(&agent["version"], "unknown version")
        ),
        Some(false) => "not connected".to_owned(),
        None => either(&agent["enabled"], "connection unavailable", "disabled"),
    };
    vec![
        row("Power", text_or(&system["PowerState"], "Unavailable")),
        row("Health", text_or(&system["Status"]["Health"], NONE)),
        row("State", text_or(&system["Status"]["State"], NONE)),
        row(
            "vCPUs",
            text_or(&system["ProcessorSummary"]["LogicalProcessorCount"], NONE),
        ),
        row(
            "Memory",
            memory.map_or(NONE.to_owned(), |gib| format::bytes(gib * 1024f64.powi(3))),
        ),
        row("Disks", each(&view["disks"], "kind")),
        row("NICs", nics),
        row(
            "Guest network",
            either(&view["guest_network"], "enabled", "disabled"),
        ),
        row("Guest agent", agent),
    ]
}

/// How many entries a list has, and one field of each.
fn each(list: &Value, field: &str) -> String {
    match list.as_array() {
        None => "Unavailable".to_owned(),
        Some(list) if list.is_empty() => "none".to_owned(),
        Some(list) => {
            let fields: Vec<_> = list
                .iter()
                .map(|entry| text_or(&entry[field], NONE))
                .collect();
            format!("{} ({})", list.len(), fields.join(", "))
        }
    }
}

/// The guest-agent panel.
fn show_agent(agent: &Value) {
    let stamp = |key: &str| agent[key].as_f64().map(format::stamp);
    let connected = agent["connected"] == true;
    let since = stamp("connected_since_unix_ms").filter(|_| connected);
    let mut panel = vec![
        row("Channel", either(&agent["enabled"], "enabled", "disabled")),
        row(
            "Connected",
            either(&agent["connected"], "yes", "no")
                + &since.map_or(String::new(), |at| format!(", since {at}")),
        ),
        row("Version", text_or(&agent["version"], NONE)),
        row(
            "Last seen",
            stamp("last_seen_unix_ms").unwrap_or(NONE.to_owned()),
        ),
    ];
    let mut reported = |name: &str, value: &Value| {
        let text = text_or(value, "");
        if !text.is_empty() {
            panel.push(row(name, text));
        }
    };
    reported("Last error", &agent["last_error"]);
    // Read from Systems/1 on every refresh, so they survive a page reload.
    if connected {
        let update = &agent["LastUpdate"];
        reported(
            "Filesystems",
            &text_or(&agent["FreezeState"], "unknown")
                .to_lowercase()
                .into(),
        );
        reported("Last update", &last_update(update).into());
        reported("Update error", &update["Error"]);
        let tail = if update["OutputTruncated"] == true {
            " (tail)"
        } else {
            ""
        };
        reported(&format!("Update output{tail}"), &update["Output"]);
    }
    reported(
        "Last action",
        &state::with(|state| state.agent_result.clone()).into(),
    );
    render("agent", &panel);
    update_text(
        &element("agent-note"),
        &either(&agent["connected"], "Connected", "Not connected"),
    );
}

/// The last guest update run, in one line.
fn last_update(update: &Value) -> String {
    let mut parts = vec![text_or(&update["State"], "").to_lowercase()];
    for (name, key) in [("run", "RunId"), ("exit", "ExitCode"), ("signal", "Signal")] {
        if !update[key].is_null() && !(key == "RunId" && update[key] == 0) {
            parts.push(format!("{name} {}", text_or(&update[key], "")));
        }
    }
    if let Some(ended) = update["EndTime"].as_str() {
        parts.push(format::parse(ended).map_or("Time unavailable".to_owned(), format::stamp));
    }
    if update["HookInstalled"] == false {
        parts.push("no hook installed".to_owned());
    }
    parts.join(" \u{b7} ")
}

/// The configuration panel: whatever the service reports, named by its own
/// field names.
fn show_config(view: &Value) {
    let mut panel = Vec::new();
    for (key, value) in view.as_object().into_iter().flatten() {
        let name = label(key);
        match value {
            _ if key == "redacted" => {}
            Value::Array(list) => panel.extend(
                list.iter()
                    .enumerate()
                    .map(|(index, entry)| row(format!("{name} {index}"), inline(entry))),
            ),
            Value::Object(fields) => panel.extend(
                fields
                    .iter()
                    .map(|(key, value)| row(format!("{name}: {}", words(key)), inline(value))),
            ),
            _ => panel.push(row(name, inline(value))),
        }
    }
    let summary = match view["redacted"].as_bool() {
        _ if view.is_null() => "Unavailable",
        Some(true) => "Sensitive fields hidden for viewers",
        _ => "Full view",
    };
    if panel.is_empty() {
        panel.push(row("Configuration", summary));
    }
    render("config", &panel);
    update_text(&element("config-note"), summary);
}

/// A field's name as words: `memory_mib` is `memory (MiB)`.
fn words(key: &str) -> String {
    let words = key.split('_').map(|word| match word {
        "cpus" => "vCPUs",
        "id" => "ID",
        "tpm" => "TPM",
        "mib" => "(MiB)",
        "secs" => "(s)",
        "nics" => "NIC",
        "disks" => "disk",
        word => word,
    });
    words.collect::<Vec<_>>().join(" ")
}

/// A field's name as a row's label, with a capital.
fn label(key: &str) -> String {
    let words = words(key);
    let (first, rest) = words.split_at(words.len().min(1));
    match first {
        "v" => words,
        _ => first.to_uppercase() + rest,
    }
}

/// A value in one line, with an object's fields named.
fn inline(value: &Value) -> String {
    match value {
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| format!("{} {}", words(key), inline(value)))
            .collect::<Vec<_>>()
            .join(" \u{b7} "),
        Value::Array(list) => list.iter().map(inline).collect::<Vec<_>>().join(", "),
        Value::Bool(flag) => if *flag { "yes" } else { "no" }.to_owned(),
        other => text_or(other, NONE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_configuration_is_named_by_its_own_fields() {
        for (key, shown) in [
            ("memory_mib", "Memory (MiB)"),
            ("cpus", "vCPUs"),
            ("state_id", "State ID"),
            ("startup_timeout_secs", "Startup timeout (s)"),
            ("", ""),
        ] {
            assert_eq!(label(key), shown);
        }
        let disk = json!({"id": "root", "read_only": false, "target": {"lun": 1}});
        assert_eq!(
            inline(&disk),
            "ID root \u{b7} read only no \u{b7} target lun 1"
        );
    }

    /// The service leaves out an empty list of NICs, and a missing list is
    /// not an empty one.
    #[test]
    fn the_overview_tells_none_from_unavailable() {
        let value = |view: Value, name: &str| {
            let rows = overview(&json!({"Oem": {"Qrab": {"Configuration": view}}}));
            rows.into_iter().find(|row| row.0 == name).unwrap().1
        };
        assert_eq!(value(json!({"guest_network": false}), "NICs"), "none");
        assert_eq!(value(json!({"guest_network": true}), "NICs"), "Unavailable");
        assert_eq!(value(json!({"disks": []}), "Disks"), "none");
        assert_eq!(value(json!(null), "Disks"), "Unavailable");
        assert_eq!(
            value(json!({"disks": [{"kind": "file"}]}), "Disks"),
            "1 (file)"
        );
    }
}
