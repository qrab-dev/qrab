//! The VM's current metrics, and its services' own resource use.
//!
//! Every read of the VM's metric report takes a fresh QMP sample, so this
//! panel polls only while it is the tab being shown and the page is visible.

use futures_util::future::join;
use futures_util::lock::Mutex;
use serde_json::Value;

use crate::dom::{element, update_text};
use crate::format;
use crate::net;
use crate::redfish;
use crate::rows::{Row, render, row, text_or};
use crate::state;

/// Held by the read in flight.
static READING: Mutex<()> = Mutex::new(());

/// The metrics the VM's report names, and their labels.
const REPORTED: [(&str, &str); 9] = [
    ("LogicalProcessors", "vCPUs"),
    ("MemoryBytes", "Memory"),
    ("BlockReadBytes", "Disk read total"),
    ("BlockWriteBytes", "Disk written total"),
    ("BlockReadOperations", "Read operations total"),
    ("BlockWriteOperations", "Write operations total"),
    ("BlockFlushOperations", "Flush operations total"),
    ("BlockReadTimeNanoseconds", "Read time total"),
    ("BlockWriteTimeNanoseconds", "Write time total"),
];

/// What each service reports of itself.
const USED: [(&str, &str, &str); 5] = [
    ("process", "resident_memory_bytes", "process RSS"),
    ("process", "cpu_time_seconds", "process CPU total"),
    ("container", "memory_current_bytes", "container memory"),
    ("container", "memory_limit_bytes", "memory limit"),
    ("container", "cpu_usage_seconds", "container CPU total"),
];

/// The VM's reported metrics.
fn report(report: &Value) -> Vec<Row> {
    let values = report["MetricValues"].as_array().into_iter().flatten();
    let rows: Vec<Row> = values
        .map(|metric| {
            let id = text_or(&metric["MetricId"], "");
            let known = REPORTED.iter().find(|(known, _)| *known == id);
            let label = known.map_or(id.as_str(), |(_, label)| label);
            // Redfish sends every metric as a string.
            let text = text_or(&metric["MetricValue"], "");
            let shown = match text.parse() {
                Err(_) => text,
                Ok(value) if id.ends_with("Bytes") => format::bytes(value),
                Ok(value) if id.ends_with("Nanoseconds") => format::seconds(value / 1e9),
                Ok(value) => format::count(value),
            };
            row(label, shown)
        })
        .collect();
    if rows.is_empty() {
        return vec![row("Samples", "No metrics have been reported yet.")];
    }
    rows
}

/// The manager's and Redfish service's own resource use.
fn resources(usage: &Value) -> Vec<Row> {
    let mut rows = Vec::new();
    for service in ["Redfish", "Manager"] {
        let before = rows.len();
        for (group, field, label) in USED {
            if let Some(value) = usage[service][group][field].as_f64() {
                let bytes = field.ends_with("bytes");
                let shown = if bytes {
                    format::bytes(value)
                } else {
                    format::seconds(value)
                };
                rows.push(row(format!("{service} {label}"), shown));
            }
        }
        if rows.len() == before {
            rows.push(row(service, "unavailable"));
        }
    }
    rows
}

/// Start reading the current values, if the panel is the one shown.
pub fn load() {
    if state::signed_in() && !element("panel-metrics").hidden() {
        wasm_bindgen_futures::spawn_local(read());
    }
}

async fn read() {
    let Some(_reading) = READING.try_lock() else {
        return;
    };
    let (vm, services) = join(net::get(redfish::VM_REPORT), net::get(redfish::RESOURCES)).await;
    if !state::signed_in() {
        return;
    }
    let sampled = vm
        .as_ref()
        .ok()
        .and_then(|vm| vm["Timestamp"].as_str())
        .and_then(format::parse);
    let (note, availability) = match (&vm, &services) {
        (Ok(_), Ok(_)) => (
            sampled.map_or("Live".to_owned(), |at| {
                format!("Sampled {}", format::clock(at))
            }),
            "VM metrics available.",
        ),
        (Err(_), Err(_)) => ("Unavailable".to_owned(), "VM metrics unavailable."),
        _ => (
            "Some data unavailable".to_owned(),
            "Some VM metrics unavailable.",
        ),
    };
    render(
        "telemetry",
        &vm.map_or_else(|error| vec![row("VM report", error)], |vm| report(&vm)),
    );
    render(
        "resources",
        &services.map_or_else(
            |error| vec![row("Resources", error)],
            |usage| resources(&usage),
        ),
    );
    update_text(&element("metrics-note"), &note);
    update_text(&element("metrics-availability"), availability);
}
