//! The BMC interface: signing in, the page it becomes, and signing out.
//!
//! Everything the page shows belongs to one session. Signing out therefore
//! stops every timer and stream, detaches the console, and puts the sign-in
//! form back, so that nothing left running can write to a page that has
//! already changed hands.

use serde_json::json;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;
use wasm_bindgen_futures::spawn_local;
use web_sys::{Event, HtmlInputElement, ResizeObserver, SubmitEvent};

use crate::actions;
use crate::console;
use crate::dom::{
    cancel, doc, element, every, focus_within, leave_fullscreen, node, note, on, query_all,
    set_disabled, storage, win,
};
use crate::events;
use crate::format;
use crate::metrics;
use crate::net;
use crate::panels;
use crate::rows::text_or;
use crate::state;
use crate::tabs;

/// Start the BMC page.
pub fn start() {
    for note in query_all("[data-local-time]") {
        let zone = format::zone().unwrap_or("your browser\u{2019}s timezone".to_owned());
        note.set_text_content(Some(&format!("Times on this page use {zone}.")));
    }
    follow_header_height();
    tabs::wire();
    events::wire();
    on(
        &element("password-login"),
        "submit",
        |event: SubmitEvent| {
            event.prevent_default();
            spawn_local(sign_in());
        },
    );
    on(&element("logout"), "click", |_: Event| {
        spawn_local(async {
            match net::logout().await {
                Ok(_) => signed_out(),
                Err(message) => note("error", &message),
            }
        });
    });
    on(&doc(), "visibilitychange", |_: Event| {
        // The console is the page's most expensive consumer, so it rests too
        // while the page is hidden.
        let hidden = doc().hidden();
        if let Some(rfb) = state::rfb() {
            rfb.set_paused(hidden);
        }
        if !hidden && state::signed_in() {
            spawn_local(panels::refresh());
            metrics::load();
        }
    });
    spawn_local(async {
        if let Err(message) = open_session().await
            && element("login").hidden()
        {
            element("loading").set_hidden(true);
            element("access-error").set_hidden(false);
            note("error", &message);
        }
    });
}

/// Keep the rail and anchor offsets tied to the header's actual height: it
/// wraps with zoom, long names and narrow screens.
fn follow_header_height() {
    let resized = Closure::<dyn FnMut()>::new(|| {
        let header = doc().query_selector(".topbar").ok().flatten();
        let root = doc().document_element();
        if let Some((header, root)) = header.zip(root) {
            let height = header.get_bounding_client_rect().height().ceil();
            let style = root.unchecked_ref::<web_sys::HtmlElement>().style();
            let _ = style.set_property("--topbar-height", &format!("{height}px"));
        }
    })
    .into_js_value();
    if let (Ok(observer), Ok(Some(header))) = (
        ResizeObserver::new(resized.unchecked_ref()),
        doc().query_selector(".topbar"),
    ) {
        observer.observe(&header);
    }
}

/// Read the session and become the page it allows.
async fn open_session() -> Result<(), String> {
    let session = net::session().await?;
    element("identity").set_text_content(session["user"]["name"].as_str());
    let vm_name = text_or(&session["vm_name"], "");
    element("vm-name").set_text_content(Some(&vm_name));
    doc().set_title(&format!("{vm_name} \u{b7} qrab BMC"));
    state::with(|state| state.session = session);

    let role = element("role");
    role.set_hidden(false);
    if state::is_admin() {
        role.set_text_content(Some("Admin"));
        console::wire();
        console::show_idle();
        actions::wire();
    } else {
        role.set_text_content(Some("Viewer"));
        // Viewers get no admin controls at all, not disabled or hidden ones.
        for item in query_all("[data-admin]") {
            item.remove();
        }
        let _ = element("dashboard").class_list().add_1("view-only");
        let refusal = "Console and power actions require the admin role.";
        let _ = element("screen").append_child(&node("p", Some(refusal), None));
        element("console-status").set_text_content(Some("View-only access"));
    }
    element("dashboard").set_hidden(false);
    element("loading").set_hidden(true);
    element("logout").set_hidden(false);
    tabs::restore();
    panels::refresh().await;
    if state::signed_in() {
        let timers = [
            every(3000, || spawn_local(panels::refresh())),
            every(5000, metrics::load),
        ];
        state::with(|state| state.timers.extend(timers));
        events::start().await;
    }
    Ok(())
}

/// Send the name and password, then reload with the cookie.
///
/// The BMC asks Redfish to check them; a session cookie comes back, and the
/// page starts again with it.
async fn sign_in() {
    let (name, password) = (element("login-name"), element("login-password"));
    let (name, password): (HtmlInputElement, HtmlInputElement) =
        (name.unchecked_into(), password.unchecked_into());
    set_disabled(&["sign-in"], true);
    note("login-error", "");
    let credentials = json!({ "username": name.value(), "password": password.value() });
    let answer = net::fetch("/auth/login", Some(&credentials), "").await;
    password.set_value("");
    let problem = match answer {
        Ok((204, _)) => {
            let _ = win().location().reload();
            return;
        }
        Ok((status, words)) if words.trim().is_empty() => format!("Sign-in failed ({status})."),
        Ok((_, words)) => words.trim().chars().take(300).collect(),
        Err(_) => "Unable to reach the BMC. Check your connection or try again shortly.".to_owned(),
    };
    note("login-error", &problem);
    set_disabled(&["sign-in"], false);
    let _ = password.focus();
}

/// Tear the page down to its sign-in form.
pub fn signed_out() {
    // A dropped socket can remove the focused canvas before the session is
    // found to have ended; full screen still says that the console was in use.
    let had_focus =
        focus_within("dashboard") || focus_within("logout") || doc().fullscreen_element().is_some();
    state::with(|state| {
        state.timers.drain(..).for_each(cancel);
        if let Some(stream) = state.stream.take() {
            stream.close();
        }
        state.session.take();
        state.system.take();
    });
    // What this tab remembers was the last operator's.
    if let Some(storage) = storage() {
        let _ = storage.clear();
    }
    if let Some(rfb) = state::rfb() {
        rfb.disconnect();
    }
    actions::disarm();
    actions::settle();
    for id in ["error", "action-status", "read-status"] {
        note(id, "");
    }
    for id in ["loading", "dashboard", "logout", "role", "vm-status"] {
        element(id).set_hidden(true);
    }
    element("identity").set_text_content(None);
    element("login").set_hidden(false);
    spawn_local(async move {
        leave_fullscreen().await;
        let first = query_all("#login > :not([hidden]) :is(input, a)");
        if had_focus && let Some(first) = first.first() {
            let _ = first.focus();
        }
    });
}
