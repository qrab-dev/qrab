//! The BMC's page, rendered from Rust rather than served as a static file.
//!
//! The ids are load-bearing. The page's script and the browser tests find
//! every control by id, so they are part of this module's interface rather
//! than incidental markup.

use dioxus::prelude::*;

/// The page as the BMC serves it, a whole HTML document.
pub fn render() -> String {
    document(VirtualDom::new(app))
}

fn document(mut page: VirtualDom) -> String {
    page.rebuild_in_place();
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>qrab · VM console</title>\
<link rel=\"icon\" type=\"image/svg+xml\" href=\"/assets/favicon.svg\">\
<link rel=\"stylesheet\" href=\"/assets/style.css\">\
<script type=\"module\" src=\"/assets/boot.js\"></script></head>{}</html>",
        dioxus_ssr::render(&page)
    )
}

fn app() -> Element {
    rsx! {
        body {
            a { class: "skip-link", href: "#main", "Skip to content" }
            {topbar()}
            main { id: "main", tabindex: "-1",
                p { id: "loading", class: "loading-note", role: "status", "Loading VM access…" }
                noscript { p { class: "warning", "JavaScript is required to use this BMC interface." } }
                p { id: "error", role: "alert", hidden: true }
                p { id: "action-status", class: "action-status", role: "status", hidden: true }
                p { id: "read-status", class: "read-status", role: "status", hidden: true }
                {sign_in()}
                {access_error()}
                {workspace()}
            }
            footer { "qrab · QEMU console · One VM per BMC" }
        }
    }
}

fn topbar() -> Element {
    rsx! {
        header { class: "topbar",
            a { class: "brand", href: "/", "qrab" span { "BMC" } }
            div { class: "vm-title",
                h1 { id: "vm-name", "Console" }
                span { id: "vm-status", class: "chip", "data-state": "unknown", role: "status", tabindex: "-1", hidden: true, "Connecting…" }
            }
            div { class: "who",
                span { id: "identity" }
                span { id: "role", class: "badge", hidden: true }
                button { id: "logout", r#type: "button", hidden: true, "Sign out" }
            }
        }
    }
}

fn sign_in() -> Element {
    rsx! {
        section { id: "login", hidden: true,
            h2 { "Your VM console" }
            form { id: "password-login", class: "login-form",
                p { "Sign in with this VM's account to open it." }
                label { r#for: "login-name", "Name" }
                input { id: "login-name", name: "username", autocomplete: "username", autocapitalize: "none", spellcheck: "false", maxlength: "64", required: true }
                label { r#for: "login-password", "Password" }
                input { id: "login-password", name: "password", r#type: "password", autocomplete: "current-password", maxlength: "1024", required: true }
                p { id: "login-error", class: "login-error", role: "alert", hidden: true }
                button { id: "sign-in", class: "primary", r#type: "submit", "Sign in" }
            }
        }
    }
}

fn access_error() -> Element {
    rsx! {
        section { id: "access-error", hidden: true,
            h2 { "VM access unavailable" }
            p { "Access details could not be loaded. Reload this page to try again." }
            a { id: "reload-access", class: "button primary", href: "/", "Reload BMC" }
        }
    }
}

fn workspace() -> Element {
    rsx! {
        section { id: "dashboard", class: "workspace", hidden: true,
            section { class: "console", aria_label: "Console",
                div { class: "console-bar", id: "console-toolbar", role: "toolbar", aria_label: "Console controls", "data-admin": true,
                    div { class: "group",
                        button { id: "connect", class: "primary", r#type: "button", disabled: true, "Connect console" }
                        button { id: "cad", r#type: "button", disabled: true, "Ctrl Alt Del" }
                        button { id: "scale", r#type: "button", aria_label: "Fit the display to the window", aria_pressed: "true", title: "Fit the display to the window, or show it at 1:1 with scrolling", "Fit" }
                        button { id: "fullscreen", r#type: "button", disabled: true, "Full screen" }
                        a { class: "button panel-jump", href: "#vm-panels", "VM panels ↓" }
                    }
                    {power()}
                    p { id: "power-unavailable", class: "restart-requirement", hidden: true, "No power actions are currently offered." }
                    p { id: "restart-requirement", class: "restart-requirement", hidden: true }
                }
                div { id: "screen" }
                div { class: "console-foot",
                    p { id: "console-status", role: "status" }
                    p { id: "hint", class: "hint", "data-admin": true,
                        "Tab or click the display for guest input. Ctrl+Alt+Shift (left Alt) returns to console controls; clicking outside also releases keys. Power actions apply to this VM only."
                    }
                }
            }
            {rail()}
        }
    }
}

/// The power controls, each named by its Redfish reset type. The script shows
/// the ones the VM offers.
fn power() -> Element {
    rsx! {
        div { class: "group power", id: "power", role: "group", aria_label: "Power", hidden: true,
            {reset("On", "Power on", false)}
            {reset("Pause", "Pause", false)}
            {reset("Resume", "Resume", false)}
            {reset("GracefulRestart", "Restart guest", true)}
            {reset("GracefulShutdown", "Shut down", true)}
            details { class: "power-advanced", id: "advanced-power",
                summary { "More power actions" }
                p { class: "panel-help",
                    "Reset restarts the guest immediately. Power cycle turns it off and on. NMI sends a diagnostic interrupt. Force off stops it immediately. Select an action twice within five seconds to confirm."
                }
                div { class: "group advanced-actions", role: "group", aria_label: "More power actions",
                    {reset("ForceRestart", "Reset", true)}
                    {reset("ForceOff", "Force off", true)}
                    {reset("PowerCycle", "Power cycle", true)}
                    {reset("Nmi", "NMI", true)}
                }
            }
        }
    }
}

/// A power button. A disruptive one needs a second click.
fn reset(kind: &str, label: &str, disruptive: bool) -> Element {
    let restarts_guest = kind == "GracefulRestart";
    rsx! {
        button {
            "data-type": kind,
            "data-label": label,
            class: if disruptive { "danger" },
            r#type: "button",
            aria_describedby: if restarts_guest { "restart-requirement" },
            {label}
        }
    }
}

fn rail() -> Element {
    rsx! {
        aside { class: "rail", id: "vm-panels", tabindex: "-1", aria_label: "VM details",
            div { class: "tabs", role: "tablist", aria_label: "VM details", id: "rail-tabs",
                button { role: "tab", id: "tab-overview", aria_controls: "panel-overview", aria_selected: "true", "Overview" }
                button { role: "tab", id: "tab-metrics", aria_controls: "panel-metrics", aria_selected: "false", tabindex: "-1", "Metrics" }
                button { role: "tab", id: "tab-events", aria_controls: "panel-events", aria_selected: "false", tabindex: "-1", "Events" }
                button { role: "tab", id: "tab-agent", aria_controls: "panel-agent", aria_selected: "false", tabindex: "-1", "Guest agent" }
                button { role: "tab", id: "tab-config", aria_controls: "panel-config", aria_selected: "false", tabindex: "-1", "Configuration" }
            }
            section { class: "panel", role: "tabpanel", id: "panel-overview", aria_labelledby: "tab-overview", tabindex: "0",
                dl { id: "overview", dt { "Status" } dd { "Loading live data…" } }
            }
            {metrics_panel()}
            {events_panel()}
            {agent_panel()}
            section { class: "panel", role: "tabpanel", id: "panel-config", aria_labelledby: "tab-config", tabindex: "0", hidden: true,
                div { class: "panel-head", h2 { "Configuration" } span { id: "config-note" } }
                dl { id: "config" }
            }
        }
    }
}

fn metrics_panel() -> Element {
    rsx! {
        section { class: "panel", role: "tabpanel", id: "panel-metrics", aria_labelledby: "tab-metrics", tabindex: "0", hidden: true,
            div { class: "panel-head",
                h2 { "Current values" }
                span { id: "metrics-note", "Loading…" }
                span { id: "metrics-availability", class: "visually-hidden", role: "status" }
            }
            p { class: "panel-help", "data-local-time": true }
            h3 { "VM report" }
            dl { id: "telemetry" }
            p { class: "panel-help", "Disk counters are cumulative totals." }
            details { id: "service-resources", class: "resource-details",
                summary { "Service resources" }
                p { class: "panel-help", "Process and container counters. CPU totals are cumulative." }
                dl { id: "resources" }
            }
        }
    }
}

fn events_panel() -> Element {
    rsx! {
        section { class: "panel", role: "tabpanel", id: "panel-events", aria_labelledby: "tab-events", tabindex: "0", hidden: true,
            div { class: "panel-head", h2 { "QMP events" } span { id: "events-status", role: "status", "Loading…" } }
            p { class: "panel-help",
                "Expand an event to read its timestamp and payload. "
                span { "data-local-time": true }
                " Expanded timestamps use UTC."
            }
            p { id: "events-history-status", class: "warning", role: "status", hidden: true }
            p { id: "events-dropped", class: "warning", role: "alert", hidden: true }
            input { id: "events-filter", r#type: "search", placeholder: "Filter by event name", aria_label: "Filter events by name", autocomplete: "off" }
            p { id: "events-empty", class: "empty-note", role: "status", "Loading event history…" }
            ol { id: "events" }
        }
    }
}

fn agent_panel() -> Element {
    rsx! {
        section { class: "panel", role: "tabpanel", id: "panel-agent", aria_labelledby: "tab-agent", tabindex: "0", hidden: true,
            div { class: "panel-head", h2 { "Guest agent" } span { id: "agent-note" } }
            p { class: "panel-help", "data-local-time": true }
            dl { id: "agent" }
            p { id: "freeze-help", class: "panel-help", "data-admin": true,
                "Freeze temporarily blocks guest filesystem writes. Thaw resumes writes; the guest agent watchdog also thaws filesystems left frozen."
            }
            p { id: "agent-requirement", class: "panel-help", role: "status", "data-admin": true, hidden: true }
            div { class: "group agent-actions", "data-admin": true,
                button { "data-agent": "Freeze", "data-label": "Freeze filesystems", class: "danger", r#type: "button", aria_describedby: "freeze-help agent-requirement", disabled: true, "Freeze filesystems" }
                button { "data-agent": "Thaw", "data-label": "Thaw", r#type: "button", aria_describedby: "freeze-help agent-requirement", disabled: true, "Thaw" }
                button { "data-agent": "Update", "data-label": "Run update…", r#type: "button", aria_describedby: "agent-requirement", disabled: true, "Run update…" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ids the page's script finds its elements by. A page that renders without
    /// one of these is a page whose script fails at its first query, so they
    /// are checked here rather than only in a browser.
    const IDS: &[&str] = &[
        "main",
        "vm-name",
        "vm-status",
        "identity",
        "role",
        "logout",
        "loading",
        "error",
        "action-status",
        "read-status",
        "login",
        "password-login",
        "login-name",
        "login-password",
        "login-error",
        "sign-in",
        "access-error",
        "reload-access",
        "dashboard",
        "console-toolbar",
        "connect",
        "cad",
        "scale",
        "fullscreen",
        "power",
        "advanced-power",
        "power-unavailable",
        "restart-requirement",
        "screen",
        "console-status",
        "hint",
        "vm-panels",
        "rail-tabs",
        "tab-overview",
        "tab-metrics",
        "tab-events",
        "tab-agent",
        "tab-config",
        "panel-overview",
        "panel-metrics",
        "panel-events",
        "panel-agent",
        "panel-config",
        "overview",
        "metrics-note",
        "metrics-availability",
        "telemetry",
        "service-resources",
        "resources",
        "events-status",
        "events-history-status",
        "events-dropped",
        "events-filter",
        "events-empty",
        "events",
        "agent-note",
        "agent",
        "freeze-help",
        "agent-requirement",
        "config-note",
        "config",
    ];

    #[test]
    fn the_page_carries_every_id_its_script_looks_for() {
        let page = render();
        for id in IDS {
            assert!(
                page.contains(&format!("id=\"{id}\"")),
                "the page is missing id={id}"
            );
        }
    }
}
