//! The Redfish resources this page reads, and what it knows about them.
//!
//! A field that is missing or null reads as null all the way down, which is
//! how the service says that it has no value.

use serde_json::Value;

/// The VM, whose one read carries power, health, the guest agent and the
/// role-redacted configuration.
pub const SYSTEM: &str = "/redfish/v1/Systems/1";
/// The recorded QMP events.
pub const EVENTS: &str = "/redfish/v1/Managers/1/LogServices/Events/Entries";
/// The live QMP event stream.
pub const EVENT_STREAM: &str = "/redfish/v1/EventService/SSE";
/// The manager's and Redfish service's own resource use.
pub const RESOURCES: &str = "/redfish/v1/Managers/1/Oem/Qrab/Resources";
/// The VM's metric report, whose every read takes a fresh QMP sample.
pub const VM_REPORT: &str = "/redfish/v1/TelemetryService/MetricReports/VM";

/// Which reset types make sense in a given power state. An unknown state
/// allows none of them, so its controls stay disabled rather than guessing.
pub fn allowed_in(power_state: &Value) -> &'static [&'static str] {
    match power_state.as_str() {
        Some("On") => &[
            "Pause",
            "ForceRestart",
            "GracefulRestart",
            "GracefulShutdown",
            "ForceOff",
            "PowerCycle",
            "Nmi",
        ],
        Some("Paused") => &[
            "Resume",
            "ForceRestart",
            "GracefulShutdown",
            "ForceOff",
            "PowerCycle",
        ],
        Some("Off") => &["On", "PowerCycle"],
        Some("PoweringOn" | "PoweringOff") => &["ForceOff"],
        _ => &[],
    }
}

/// The guest agent's status, as the system reports it.
pub fn guest_agent(system: &Value) -> &Value {
    &system["Oem"]["Qrab"]["GuestAgent"]
}

/// Why a guest-agent operation cannot run right now, or an empty string when
/// it can.
///
/// Thaw stays available while the agent is connected, including to recover a
/// freeze the agent never recorded; missing optional status is not a denial.
pub fn agent_reason(operation: &str, agent: &Value) -> &'static str {
    let frozen = agent["FreezeState"] == "Frozen";
    let update = &agent["LastUpdate"];
    match operation {
        _ if agent["connected"] != true => "Guest actions need a connected guest agent.",
        "Freeze" if frozen => "Filesystems are already frozen.",
        "Update" if frozen => "Thaw filesystems before running an update.",
        "Freeze" | "Update" if update["State"] == "Running" => {
            "Wait for the current update to finish."
        }
        "Update" if update["HookInstalled"] == false => {
            "Install the guest update hook before running an update."
        }
        _ => "",
    }
}

/// Why the guest cannot be restarted from inside right now, or an empty
/// string when it can.
pub fn restart_reason(agent: &Value) -> &'static str {
    if agent["enabled"] != true || agent["connected"] != true {
        "Guest restart needs a connected guest agent."
    } else if agent["FreezeState"] == "Frozen" {
        "Thaw guest filesystems before restarting the guest."
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// No word from an agent refuses a restart through it, as a disconnected
    /// agent does.
    #[test]
    fn a_guest_restart_needs_an_agent_that_is_there() {
        let connected = json!({"enabled": true, "connected": true});
        assert_eq!(restart_reason(&connected), "");
        for agent in [json!(null), json!({"enabled": true, "connected": false})] {
            assert_eq!(
                restart_reason(&agent),
                "Guest restart needs a connected guest agent."
            );
        }
        let frozen = json!({"enabled": true, "connected": true, "FreezeState": "Frozen"});
        assert!(restart_reason(&frozen).starts_with("Thaw"));
    }

    /// Thaw is how an operator recovers a frozen guest, so nothing but a
    /// missing agent withholds it.
    #[test]
    fn thaw_needs_only_a_connected_agent() {
        let busy =
            json!({"connected": true, "FreezeState": "Frozen", "LastUpdate": {"State": "Running"}});
        assert_eq!(agent_reason("Thaw", &busy), "");
        assert_ne!(agent_reason("Freeze", &busy), "");
        assert_ne!(agent_reason("Update", &busy), "");
        assert_ne!(agent_reason("Thaw", &json!(null)), "");
        let unknown = json!({"connected": true, "FreezeState": null, "LastUpdate": null});
        assert_eq!(agent_reason("Update", &unknown), "");
    }
}
