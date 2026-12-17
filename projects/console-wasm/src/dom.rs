//! The page's DOM, reached the way the console's code needs it.
//!
//! The markup is server-rendered by `qrab-console-ui`, so everything here
//! finds elements that already exist rather than building a page. The helpers
//! that do build nodes are for what the page fills in as it reads.

use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use web_sys::{Document, Element, HtmlButtonElement, HtmlElement, Storage, Window};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(extends = Document)]
    type FullscreenDocument;

    /// `Document.exitFullscreen()`, whose promise web-sys discards.
    #[wasm_bindgen(method, js_name = "exitFullscreen")]
    fn exit_fullscreen(this: &FullscreenDocument) -> js_sys::Promise;
}

/// The window, which a page always has.
pub fn win() -> Window {
    web_sys::window().expect("a browser window")
}

/// The document, which a page always has.
pub fn doc() -> Document {
    win().document().expect("a document")
}

/// An element the server rendered, by id.
///
/// The page's ids are part of `qrab-console-ui`'s interface and a test there
/// checks every one of them, so a missing id is a programming error rather
/// than a state this code handles.
pub fn element(id: &str) -> HtmlElement {
    maybe(id).unwrap_or_else(|| panic!("the page is missing id={id}"))
}

/// An element that is not always there: a viewer's page has no admin controls.
pub fn maybe(id: &str) -> Option<HtmlElement> {
    doc().get_element_by_id(id).map(JsCast::unchecked_into)
}

/// Every element in the document matching a selector.
pub fn query_all(selector: &str) -> Vec<HtmlElement> {
    let found = doc()
        .query_selector_all(selector)
        .expect("a valid selector");
    (0..found.length())
        .filter_map(|index| found.item(index))
        .map(JsCast::unchecked_into)
        .collect()
}

/// A new element, with optional text and class.
pub fn node(tag: &str, text: Option<&str>, class: Option<&str>) -> HtmlElement {
    let item = doc().create_element(tag).expect("a new element");
    item.set_text_content(text);
    if let Some(class) = class {
        item.set_class_name(class);
    }
    item.unchecked_into()
}

/// Write text only when it changes.
///
/// Several of these elements are live regions. A region announces a change,
/// so rewriting the same words makes a screen reader repeat a state the
/// operator has already been told about.
pub fn update_text(target: &Element, text: &str) {
    if target.text_content().as_deref() != Some(text) {
        target.set_text_content(Some(text));
    }
}

/// Say something in an element that is hidden while it has nothing to say.
pub fn note(id: &str, message: &str) {
    if let Some(note) = maybe(id) {
        update_text(&note, message);
        note.set_hidden(message.is_empty());
    }
}

/// Enable or disable the buttons the page has among these.
pub fn set_disabled(ids: &[&str], disabled: bool) {
    for button in ids.iter().filter_map(|id| maybe(id)) {
        button
            .unchecked_ref::<HtmlButtonElement>()
            .set_disabled(disabled);
    }
}

/// An element's `data-` value.
pub fn data(target: &Element, key: &str) -> String {
    target
        .get_attribute(&format!("data-{key}"))
        .unwrap_or_default()
}

/// Set an element's `data-` value.
pub fn set_data(target: &Element, key: &str, value: &str) {
    let _ = target.set_attribute(&format!("data-{key}"), value);
}

/// The element with focus, if the page has one.
pub fn active_element() -> Option<Element> {
    doc().active_element()
}

/// Whether the element with this id has focus, or contains what has it.
pub fn focus_within(id: &str) -> bool {
    maybe(id).is_some_and(|target| target.contains(active_element().as_deref()))
}

/// Leave full screen, if the page is in it, and wait until it is over:
/// a browser moves focus itself when the full-screen element goes away.
pub async fn leave_fullscreen() {
    if doc().fullscreen_element().is_some() {
        let left = doc()
            .unchecked_ref::<FullscreenDocument>()
            .exit_fullscreen();
        let _ = wasm_bindgen_futures::JsFuture::from(left).await;
    }
}

/// What this tab remembers across a reload, which a browser may refuse to.
pub fn storage() -> Option<Storage> {
    win().session_storage().ok().flatten()
}

/// Attach a listener that lives as long as the page does.
pub fn on<E>(target: &web_sys::EventTarget, kind: &str, handler: impl FnMut(E) + 'static)
where
    E: wasm_bindgen::convert::FromWasmAbi + 'static,
{
    let closure = Closure::<dyn FnMut(E)>::new(handler).into_js_value();
    let _ = target.add_event_listener_with_callback(kind, closure.unchecked_ref());
}

/// Run something after a delay, returning the handle that cancels it.
pub fn after(millis: i32, task: impl FnOnce() + 'static) -> Option<i32> {
    let task = Closure::once_into_js(task);
    win()
        .set_timeout_with_callback_and_timeout_and_arguments_0(task.unchecked_ref(), millis)
        .ok()
}

/// Run something repeatedly while the page is visible, returning the handle
/// that cancels it.
pub fn every(millis: i32, mut task: impl FnMut() + 'static) -> Option<i32> {
    let task = Closure::<dyn FnMut()>::new(move || {
        if !doc().hidden() {
            task();
        }
    })
    .into_js_value();
    win()
        .set_interval_with_callback_and_timeout_and_arguments_0(task.unchecked_ref(), millis)
        .ok()
}

/// Cancel what [`after`] or [`every`] started.
pub fn cancel(handle: Option<i32>) {
    if let Some(handle) = handle {
        win().clear_timeout_with_handle(handle);
    }
}
