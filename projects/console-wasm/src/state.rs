//! What the page knows while it is signed in.
//!
//! The browser runs this on one thread, so the page's state lives in a
//! thread-local rather than being threaded through every closure. Borrows are
//! taken for as short a time as possible and NEVER held across an `await`: a
//! fetch that resolves while a borrow is live would panic instead of
//! returning.

use std::cell::RefCell;
use std::rc::Rc;

use qrab_rfb_wasm::Rfb;
use serde_json::Value;
use web_sys::{EventSource, HtmlElement};

/// The page's live state.
#[derive(Default)]
pub struct State {
    /// The session as `/api/session` describes it, or null once the page has
    /// signed out. Every request and every late-arriving callback checks
    /// this: a reply that arrives after a session ends must not write to the
    /// page.
    pub session: Value,
    /// The last `Systems/1` read, or null if it failed.
    pub system: Value,
    /// When a read last succeeded, for saying how old the values below are.
    pub last_read: Option<f64>,
    /// The polling timers, stopped when the session ends.
    pub timers: Vec<Option<i32>>,
    /// The event stream, closed when the session ends.
    pub stream: Option<EventSource>,
    /// The console client, while one is connected.
    pub rfb: Option<Rc<Rfb>>,
    /// Whether the console shows the display at its own size.
    pub full_size: bool,
    /// The power action in flight, which locks every action control.
    pub pending: Option<HtmlElement>,
    /// The disruptive button waiting for its second click, and the timer that
    /// disarms it.
    pub armed: Option<(HtmlElement, Option<i32>)>,
    /// The last guest-agent action's outcome, shown until the next one.
    pub agent_result: String,
    /// Whether the operator wants a console: a console they closed stays
    /// closed through power changes.
    pub console_wanted: bool,
    /// Whether Redfish last reported the VM powered off.
    pub powered_off: bool,
    /// Whether the console should come back by itself once the VM runs.
    pub resume: bool,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

/// Read or change the page's state. Keep the closure short, and never await
/// inside it.
pub fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    STATE.with(|state| f(&mut state.borrow_mut()))
}

/// Whether a session is live.
pub fn signed_in() -> bool {
    with(|state| !state.session.is_null())
}

/// Whether the signed-in operator is an admin.
pub fn is_admin() -> bool {
    with(|state| state.session["role"] == "admin")
}

/// The last `Systems/1` read, cloned for reading without holding the borrow.
pub fn system() -> Value {
    with(|state| state.system.clone())
}

/// The console client, if one is connected.
pub fn rfb() -> Option<Rc<Rfb>> {
    with(|state| state.rfb.clone())
}
