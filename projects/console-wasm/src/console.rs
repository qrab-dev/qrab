//! The console: connecting, scaling, full screen, and following the VM's
//! power state.
//!
//! While Redfish reports the VM powered off nothing serves the console, so
//! Connect is disabled and the console says why, with the power group left
//! alone. A console that was in use when the VM went off comes back once the
//! polled power state is On or Paused again; there are no retries in between.

use std::rc::Rc;

use qrab_rfb_wasm::{Rfb, Status};
use serde_json::Value;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::spawn_local;
use web_sys::{Event, MouseEvent};

use crate::actions;
use crate::dom::{element, focus_within, leave_fullscreen, node, note, on, set_disabled, win};
use crate::net;
use crate::state;

/// The BMC's console WebSocket.
pub const SOCKET: &str = "/api/console";

/// Draw a console into the page's screen, whose help text has the given id.
pub fn open(
    path: &str,
    help: &str,
    on_status: impl Fn(Status) + 'static,
) -> Result<Rc<Rfb>, JsValue> {
    let screen = element("screen");
    screen.set_text_content(None);
    let origin = win().location().origin()?.replacen("http", "ws", 1);
    let client = Rfb::new(&screen, &format!("{origin}{path}"), on_status)?;
    let canvas = client.canvas();
    canvas.set_attribute("aria-label", "VM console display")?;
    canvas.set_attribute("aria-describedby", help)?;
    Ok(Rc::new(client))
}

/// Give the operator the keyboard back, as Ctrl+Alt+Shift asks for.
pub async fn release_keyboard() {
    leave_fullscreen().await;
    let _ = element("connect").focus();
}

/// Show the screen without a console: why there is none, and what to do.
pub fn show_idle() {
    let (off, resume) = state::with(|state| (state.powered_off, state.resume));
    let status = match (off, resume) {
        (true, _) => "Powered off \u{b7} Power on to use the console",
        (false, true) => "Powering on \u{b7} The console reconnects when the VM is running",
        (false, false) => "Console disconnected",
    };
    let help = match (off, resume) {
        (_, true) => "The VM is powered off. The console will reconnect when it powers on.",
        (true, false) => "The VM is powered off. Power it on to make the console available.",
        (false, false) => "Open the console for video, keyboard and mouse access.",
    };
    element("console-status").set_text_content(Some(status));
    let screen = element("screen");
    let _ = screen.toggle_attribute_with_force("data-off", off);
    screen.replace_children_with_node_1(&node("p", Some(help), None));
}

/// React to the power state the last read reported.
pub fn follow_power(power: &Value) {
    if !state::is_admin() {
        return;
    }
    let off = power == "Off";
    let changed = state::with(|state| {
        let changed = state.powered_off != off;
        state.powered_off = off;
        state.resume |= changed && off && state.console_wanted;
        changed
    });
    if state::rfb().is_some() {
        return;
    }
    if changed {
        show_idle();
    }
    if (power == "On" || power == "Paused")
        && state::with(|state| std::mem::take(&mut state.resume))
    {
        connect();
    }
}

/// Open the console.
fn connect() {
    note("error", "");
    match open(SOCKET, "hint", heard) {
        Ok(client) => {
            client.set_scale_to_fit(!state::with(|state| state.full_size));
            state::with(|state| state.rfb = Some(client));
            element("console-status").set_text_content(Some("Connecting\u{2026}"));
        }
        Err(_) => {
            show_idle();
            note("error", "The console client failed to load.");
        }
    }
}

/// React to what the console's client reports.
fn heard(status: Status) {
    match status {
        Status::Connected => {
            element("connect").set_text_content(Some("Disconnect"));
            element("console-status")
                .set_text_content(Some("Connected \u{b7} Keyboard and mouse enabled"));
            set_disabled(&["cad", "fullscreen"], false);
        }
        Status::Released => spawn_local(release_keyboard()),
        Status::Closed(error) => {
            state::with(|state| state.rfb = None);
            element("connect").set_text_content(Some("Connect console"));
            set_disabled(&["cad", "fullscreen"], true);
            show_idle();
            actions::update();
            // Only a refusal carries the VM's own words; every other reason
            // is this client's own description of what the VM did.
            if let Some(error) = error {
                note(
                    "error",
                    &if error.refused {
                        let words = net::quote(&error.message);
                        format!("The VM's console refused the connection: {words}")
                    } else {
                        error.message
                    },
                );
            }
        }
    }
}

/// Wire the console's controls.
pub fn wire() {
    on(&element("connect"), "click", |_: Event| {
        let rfb = state::rfb();
        // A console the operator closed stays closed through power changes.
        state::with(|state| (state.console_wanted, state.resume) = (rfb.is_none(), false));
        match rfb {
            Some(rfb) => rfb.disconnect(),
            None => connect(),
        }
    });
    on(&element("scale"), "click", |_: Event| {
        let full_size = state::with(|state| {
            state.full_size = !state.full_size;
            state.full_size
        });
        let button = element("scale");
        button.set_text_content(Some(if full_size { "1:1" } else { "Fit" }));
        let _ = button.set_attribute("aria-pressed", &(!full_size).to_string());
        if let Some(rfb) = state::rfb() {
            rfb.set_scale_to_fit(!full_size);
        }
    });
    on(&element("cad"), "click", |_: Event| {
        if let Some(rfb) = state::rfb() {
            rfb.send_ctrl_alt_del();
        }
    });
    on(&element("fullscreen"), "click", |_: Event| {
        if element("screen").request_fullscreen().is_err() {
            note("error", "Full screen is unavailable.");
        }
    });
    // A press on a toolbar or tab button must not take the keyboard away from
    // a focused console; only a click outside those does.
    for id in ["rail-tabs", "console-toolbar"] {
        on(&element(id), "mousedown", |event: MouseEvent| {
            if state::rfb().is_some() && focus_within("screen") {
                event.prevent_default();
            }
        });
    }
}
