//! The controls that do something to the VM, and when they may be used.
//!
//! Three rules hold everywhere here. A control the VM does not offer is
//! hidden rather than shown disabled. A disruptive control is armed by a
//! first click and sent by a second. And while an action is in flight every
//! control is locked, because the state they are enabled against is exactly
//! what the action is changing.

use std::cell::Cell;
use std::future::Future;
use std::rc::Rc;

use serde_json::{Value, json};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;
use web_sys::{Event, HtmlButtonElement, HtmlDetailsElement, HtmlElement, KeyboardEvent};

use crate::dom::{
    active_element, after, cancel, data, element, maybe, note, on, query_all, set_disabled, win,
};
use crate::net;
use crate::redfish;
use crate::rows::text_or;
use crate::state;

/// Keep Enter and Space from acting on a control that is only
/// `aria-disabled`.
///
/// The control of an action in flight stays focusable, so that an operator
/// who is on it is told what it is doing. A key pressed meanwhile must do
/// nothing, however long it is held, and a held Enter never acts twice.
pub fn wire_action_keys(button: &HtmlElement) {
    let blocked = Rc::new(Cell::new(false));
    let (target, held) = (button.clone(), blocked.clone());
    on(button, "keydown", move |event: KeyboardEvent| {
        let enter = event.key() == "Enter";
        if enter || event.key() == " " {
            if !event.repeat() {
                held.set(target.get_attribute("aria-disabled").as_deref() == Some("true"));
            }
            if held.get() || (enter && event.repeat()) {
                event.prevent_default();
            }
        }
    });
    on(button, "keyup", move |event: KeyboardEvent| {
        if event.key() == " " && blocked.take() {
            event.prevent_default();
        }
    });
}

/// Wire every control the server rendered.
pub fn wire() {
    for button in query_all("[data-type]") {
        wire_control(button, reset);
    }
    for button in query_all("[data-agent]") {
        wire_control(button, agent_action);
    }
    let more = element("advanced-power");
    on(&more.clone(), "toggle", move |_: Event| {
        if !more.unchecked_ref::<HtmlDetailsElement>().open() {
            disarm();
        }
    });
}

/// Make a control's click run `action`, after a second one if the control is
/// marked as a dangerous one.
fn wire_control<F>(button: HtmlElement, action: fn(&HtmlElement) -> Option<F>)
where
    F: Future<Output = Result<(), String>> + 'static,
{
    wire_action_keys(&button);
    on(&button.clone(), "click", move |_: Event| {
        let blocked = button.get_attribute("aria-disabled").as_deref() != Some("false");
        if blocked || (button.class_list().contains("danger") && !confirmed(&button)) {
            return;
        }
        disarm();
        if let Some(action) = action(&button) {
            spawn_local(run(button.clone(), action));
        }
    });
}

/// Return an armed control to its label.
pub fn disarm() {
    if let Some((button, timer)) = state::with(|state| state.armed.take()) {
        cancel(timer);
        button.set_text_content(Some(&data(&button, "label")));
        let _ = button.class_list().remove_1("armed");
    }
}

/// Whether this click should send the action.
///
/// The first click arms the control and relabels it; only a second click
/// within five seconds sends it.
fn confirmed(button: &HtmlElement) -> bool {
    if button.class_list().contains("armed") {
        return true;
    }
    disarm();
    let label = data(button, "label").to_lowercase();
    button.set_text_content(Some(&format!("Confirm {label}")));
    let _ = button.class_list().add_1("armed");
    let timer = after(5000, disarm);
    state::with(|state| state.armed = Some((button.clone(), timer)));
    false
}

/// Run one action, locking the controls until a fresh read has settled.
async fn run(button: HtmlElement, action: impl Future<Output = Result<(), String>>) {
    let name = data(&button, "label");
    let label = name.trim_end_matches('\u{2026}');
    button.set_text_content(Some(&format!("{label}\u{2026}")));
    let _ = button.set_attribute("aria-busy", "true");
    state::with(|state| state.pending = Some(button.clone()));
    note("error", "");
    note("action-status", &format!("{label} in progress\u{2026}"));
    update();

    let outcome = action.await;
    if state::signed_in() {
        let accepted = match outcome {
            Ok(()) => format!("{label}: request accepted."),
            Err(message) => {
                note("error", &format!("{label}: {message}"));
                String::new()
            }
        };
        note("action-status", &accepted);
        crate::panels::refresh_after_action().await;
    }
    settle();
}

/// Unlock the controls: the action in flight is over, or its session is.
pub fn settle() {
    if let Some(button) = state::with(|state| state.pending.take()) {
        button.set_text_content(Some(&data(&button, "label")));
        let _ = button.remove_attribute("aria-busy");
    }
    update();
}

/// Change the VM's power, as a power button says.
fn reset(button: &HtmlElement) -> Option<impl Future<Output = Result<(), String>> + use<>> {
    let kind = data(button, "type");
    Some(async move {
        let target = &state::system()["Actions"]["#ComputerSystem.Reset"]["target"];
        net::post(target, json!({ "ResetType": kind })).await?;
        // Power on brings the console up once the VM runs.
        if kind == "On" {
            state::with(|state| (state.console_wanted, state.resume) = (true, true));
        }
        Ok(())
    })
}

/// Run a guest-agent operation, as its button says, unless the operator
/// cancels the update's prompt.
fn agent_action(button: &HtmlElement) -> Option<impl Future<Output = Result<(), String>> + use<>> {
    let operation = data(button, "agent");
    let mut body = json!({});
    if operation == "Update" {
        let question = "Update hook arguments (space separated tokens, may be empty):";
        let arguments = win().prompt_with_message(question).ok()??;
        body = json!({ "Args": arguments.split_whitespace().collect::<Vec<_>>() });
    }
    Some(async move {
        let action = format!("#QrabComputerSystem.{operation}");
        let target = &state::system()["Actions"]["Oem"][action.as_str()]["target"];
        let answer = net::post(target, body).await?;
        // The freeze state and the update run come back with the refresh that
        // follows; this is only the action's own report.
        let report = match operation.as_str() {
            "Freeze" => format!("froze {} filesystems", answer["FrozenFilesystems"]),
            "Thaw" => format!("thawed {} filesystems", answer["ThawedFilesystems"]),
            _ => {
                let run = text_or(&answer["Update"]["run-id"], "");
                format!("started update run {run}")
            }
        };
        state::with(|state| state.agent_result = report);
        Ok(())
    })
}

/// Set one control's availability, keeping `aria-disabled` and `disabled` in
/// step.
///
/// The control in flight stays enabled so that it can keep its own focus and
/// keep saying what it is doing.
fn available(button: &HtmlElement, allowed: bool) {
    let pending = state::with(|state| state.pending.clone());
    let blocked = !state::signed_in() || pending.is_some() || !allowed;
    let _ = button.set_attribute("aria-disabled", &blocked.to_string());
    button
        .unchecked_ref::<HtmlButtonElement>()
        .set_disabled(blocked && pending.as_ref() != Some(button));
}

/// Decide, from the last system read, which controls the VM offers and which
/// of those it will accept right now.
pub fn update() {
    let focused = active_element();
    let system = state::system();
    update_power(&system);
    update_agent(&system);
    if state::rfb().is_none() {
        let off = system["PowerState"] == "Off";
        set_disabled(&["connect"], system.is_null() || off);
    }
    if state::with(|state| state.armed.as_ref().is_some_and(|(armed, _)| lost(armed))) {
        disarm();
    }
    // A control that has just been hidden or disabled must not keep focus,
    // because a focused element that cannot be used is a dead end.
    if let Some(focused) = focused
        && state::signed_in()
        && lost(&focused)
        && let Ok(Some(group)) = focused.closest("#power, .agent-actions")
    {
        let next = if group.id() == "power" {
            "vm-status"
        } else {
            "tab-agent"
        };
        let _ = element(next).focus();
    }
}

/// Whether a control is hidden or disabled.
fn lost(control: &web_sys::Element) -> bool {
    matches!(control.closest("[hidden], :disabled"), Ok(Some(_)))
}

/// The power group: what the VM accepts, and what its state allows.
fn update_power(system: &Value) {
    let reset = &system["Actions"]["#ComputerSystem.Reset"];
    let offers = reset["ResetType@Redfish.AllowableValues"].as_array();
    let allowed = redfish::allowed_in(&system["PowerState"]);
    let restart_reason = redfish::restart_reason(redfish::guest_agent(system));
    let (mut any, mut advanced, mut restart) = (false, false, false);
    for button in query_all("[data-type]") {
        let kind = data(&button, "type");
        let offered = offers.is_some_and(|offers| offers.contains(&json!(kind)));
        let needs_agent = kind == "GracefulRestart";
        button.set_hidden(!offered);
        available(
            &button,
            offered
                && allowed.contains(&kind.as_str())
                && (!needs_agent || restart_reason.is_empty()),
        );
        any |= offered;
        advanced |= offered && matches!(button.closest("#advanced-power"), Ok(Some(_)));
        restart |= offered && needs_agent && system["PowerState"] == "On";
    }
    note(
        "restart-requirement",
        if restart { restart_reason } else { "" },
    );
    if let Some(power) = maybe("power") {
        power.set_hidden(!any);
        element("power-unavailable").set_hidden(any || system.is_null());
        let more = element("advanced-power");
        more.set_hidden(!advanced);
        if !advanced {
            more.unchecked_ref::<HtmlDetailsElement>().set_open(false);
        }
    }
}

/// The guest-agent actions, and why any of them cannot run.
fn update_agent(system: &Value) {
    let agent = redfish::guest_agent(system);
    let mut reasons = Vec::new();
    for button in query_all("[data-agent]") {
        let reason = redfish::agent_reason(&data(&button, "agent"), agent);
        available(&button, reason.is_empty());
        if !reason.is_empty() {
            let label = data(&button, "label");
            reasons.push(format!("{}: {reason}", label.trim_end_matches('\u{2026}')));
        }
    }
    if agent["connected"] != true {
        reasons = vec![redfish::agent_reason("", agent).to_owned()];
    }
    let shown = !system.is_null();
    note(
        "agent-requirement",
        &if shown {
            reasons.join(" ")
        } else {
            String::new()
        },
    );
}
