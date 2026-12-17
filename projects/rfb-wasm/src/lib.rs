//! The browser half of qrab's VM console.
//!
//! [`qrab_rfb::Decoder`] knows the protocol and nothing else; this crate gives
//! it the things a browser has and a decoder must not: the WebSocket, the
//! canvas, the pointer and keyboard, and the clock the deadlines need.

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use qrab_rfb::scancode::{rfb_keycode, scancode};
use qrab_rfb::{Decoder, Error, Event as Decoded};
use wasm_bindgen::convert::FromWasmAbi;
use wasm_bindgen::prelude::*;
use wasm_bindgen::{Clamped, JsCast};
use web_sys::{
    CanvasRenderingContext2d, CloseEvent, Event, EventTarget, FocusEvent, HtmlCanvasElement,
    HtmlElement, ImageData, KeyboardEvent, MessageEvent, PointerEvent, ResizeObserver, WebSocket,
    WheelEvent,
};

/// A handshake that never finishes and a message whose declared length never
/// arrives are both a console that will never paint, so each gets a deadline.
/// A quiet established session is neither: QEMU answers an incremental request
/// only when the display changes, so silence there is an idle desktop, and the
/// bridge's own WebSocket ping is what notices a socket that died underneath.
const HANDSHAKE_DEADLINE: i32 = 20_000;
const MESSAGE_DEADLINE: i32 = 30_000;

/// The wheel's button mask bits, and how much scrolling makes one click.
const WHEEL_UP: u8 = 8;
const WHEEL_DOWN: u8 = 16;
const WHEEL_STEP: f64 = 50.0;
const WHEEL_LINE: f64 = 19.0;
const WHEEL_PAGE: f64 = 800.0;

/// The modifiers' scancodes: both Ctrl, Alt, Shift and Meta keys.
const CTRL: u16 = 0x1d;
const ALT: u16 = 0x38;
const ALT_RIGHT: u16 = 0xe038;
const META: [u16; 2] = [0xe05b, 0xe05c];
const MODIFIERS: [u16; 8] = [CTRL, 0xe01d, ALT, ALT_RIGHT, 0x2a, 0x36, META[0], META[1]];
const DELETE: u16 = 0xe053;

/// What a page is told about its console.
pub enum Status {
    /// The display is live.
    Connected,
    /// The operator pressed Ctrl+Alt+Shift, so every held key was released
    /// and the page may take the keyboard back.
    Released,
    /// The connection is over: without an error if either side simply closed it.
    Closed(Option<Error>),
}

/// The X11 symbol of a key that types one character, or 0. Every other key
/// reaches QEMU by its position alone.
fn keysym(key: &str) -> u32 {
    let mut characters = key.chars();
    match (characters.next().map(u32::from), characters.next()) {
        (Some(point @ (0x20..=0x7e | 0xa0..=0xff)), None) => point,
        (Some(point), None) => 0x0100_0000 | point,
        _ => 0,
    }
}

/// A browser's `buttons` bitmap in the order RFB wants: left, middle, right.
fn button_mask(buttons: u16) -> u8 {
    ((buttons & 1) | ((buttons & 4) >> 1) | ((buttons & 2) << 1)) as u8
}

fn window() -> web_sys::Window {
    web_sys::window().expect("a console page always has a window")
}

/// A key by its position, where it has one, and its symbol.
type Key = (Option<u16>, u32);

/// A registered DOM listener, kept alive so that teardown can take it off
/// again: a dropped closure leaves the page calling into freed wasm.
type Listener = (EventTarget, &'static str, JsValue, Box<dyn std::any::Any>);

struct Inner {
    /// Itself, for the closures that outlive a call.
    me: Weak<RefCell<Inner>>,
    decoder: Decoder,
    socket: WebSocket,
    canvas: HtmlCanvasElement,
    context: CanvasRenderingContext2d,
    target: HtmlElement,
    on_status: Rc<dyn Fn(Status)>,
    /// What to tell the page once the event in hand has been handled.
    status: Option<Status>,
    scale_to_fit: bool,
    buttons: u8,
    wheel: f64,
    pointer_at: Option<(u16, u16)>,
    /// The keys the guest believes are down.
    held: Vec<Key>,
    failed: Option<Error>,
    closed_by_us: bool,
    connected: bool,
    deadline: Option<i32>,
    listeners: Vec<Listener>,
    observer: Option<(ResizeObserver, Closure<dyn FnMut()>)>,
}

impl Inner {
    /// Calls `handler` for every `kind` event at `node` until teardown.
    fn listen<E: FromWasmAbi + JsCast + 'static>(
        &mut self,
        node: &EventTarget,
        kind: &'static str,
        handler: impl Fn(&mut Inner, &E) + 'static,
    ) -> Result<(), JsValue> {
        let me = self.me.clone();
        let closure = Closure::<dyn FnMut(E)>::new(move |event: E| {
            let Some(shared) = me.upgrade() else { return };
            let mut inner = shared.borrow_mut();
            handler(&mut inner, &event);
            // The page hears of it once the borrow is over, because it may
            // call the client back.
            let status = inner.status.take();
            let on_status = inner.on_status.clone();
            drop(inner);
            if let Some(status) = status {
                on_status(status);
            }
        });
        let options = web_sys::AddEventListenerOptions::new();
        options.set_passive(false);
        let function = closure.as_ref().clone();
        node.add_event_listener_with_callback_and_add_event_listener_options(
            kind,
            function.unchecked_ref(),
            &options,
        )?;
        self.listeners
            .push((node.clone(), kind, function, Box::new(closure)));
        Ok(())
    }

    fn wire(&mut self) -> Result<(), JsValue> {
        let socket: EventTarget = self.socket.clone().into();
        let canvas: EventTarget = self.canvas.clone().into();
        self.listen(&socket, "message", Self::receive)?;
        self.listen(&socket, "close", |inner, _: &CloseEvent| inner.closed())?;
        self.listen(&socket, "error", |inner, _: &Event| {
            inner.fail(Error::new("Connection failed"));
        })?;
        self.listen(&canvas, "keydown", |inner, event| inner.key(event, true))?;
        self.listen(&canvas, "keyup", |inner, event| inner.key(event, false))?;
        self.listen(&canvas, "pointerdown", |inner, event: &PointerEvent| {
            if inner.connected {
                inner.focus();
                let _ = inner.canvas.set_pointer_capture(event.pointer_id());
            }
            inner.pointer(event);
        })?;
        self.listen(&canvas, "pointerup", Self::pointer)?;
        self.listen(&canvas, "pointermove", Self::pointer)?;
        // A cancelled gesture, a lost capture and a blur deliver no
        // pointerup, so the guest would hold the button until the pointer
        // moved over the canvas again.
        for kind in ["pointercancel", "lostpointercapture"] {
            self.listen(&canvas, kind, |inner, _: &PointerEvent| {
                inner.release_buttons();
            })?;
        }
        // Nor does a blur deliver a key-up, of the canvas or of the window.
        for node in [canvas.clone(), window().into()] {
            self.listen(&node, "blur", |inner, _: &FocusEvent| {
                inner.release_buttons();
                inner.release_keys(|_| true);
            })?;
        }
        self.listen(&canvas, "wheel", Self::wheel)?;
        self.listen(&canvas, "contextmenu", |_, event: &Event| {
            event.prevent_default();
        })?;

        let me = self.me.clone();
        let resized = Closure::<dyn FnMut()>::new(move || {
            if let Some(inner) = me.upgrade() {
                inner.borrow().rescale();
            }
        });
        let observer = ResizeObserver::new(resized.as_ref().unchecked_ref())?;
        observer.observe(&self.target);
        self.observer = Some((observer, resized));
        Ok(())
    }

    /// Fails the console unless the deadline is met in time.
    fn set_deadline(&mut self, reason: &'static str, after: i32) {
        let me = self.me.clone();
        let missed = Closure::once_into_js(move || {
            if let Some(inner) = me.upgrade() {
                inner.borrow_mut().fail(Error::new(reason));
            }
        });
        self.deadline = window()
            .set_timeout_with_callback_and_timeout_and_arguments_0(missed.unchecked_ref(), after)
            .ok();
    }

    fn deadline_met(&mut self) {
        if let Some(timer) = self.deadline.take() {
            window().clear_timeout_with_handle(timer);
        }
    }

    /// Feeds one WebSocket frame to the decoder and applies the result.
    fn receive(&mut self, event: &MessageEvent) {
        let Ok(buffer) = event.data().dyn_into::<js_sys::ArrayBuffer>() else {
            return self.fail(Error::new("The VM sent a text frame"));
        };
        let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
        let expected = self.decoder.held() + bytes.len();
        let outcome = self.decoder.feed(&bytes);
        self.drain();
        if let Err(error) = outcome {
            self.fail(error);
        }
        // Bytes held back are a message still arriving: fine while it
        // progresses, a server that will never finish it once it stops.
        let held = self.decoder.held();
        if self.connected && held != expected {
            self.deadline_met();
        }
        if self.connected && held > 0 && self.deadline.is_none() {
            self.set_deadline("The VM left a console message unfinished", MESSAGE_DEADLINE);
        }
    }

    /// Writes whatever the decoder asked to be sent and applies what it
    /// decoded. Painting happens here because the decoder has no canvas.
    fn drain(&mut self) {
        for event in self.decoder.take_events() {
            match event {
                Decoded::Send(bytes) => self.send(&bytes),
                Decoded::Resize { width, height } => {
                    self.canvas.set_width(width);
                    self.canvas.set_height(height);
                    self.context.set_fill_style_str("#000");
                    self.context
                        .fill_rect(0.0, 0.0, width.into(), height.into());
                    self.rescale();
                }
                Decoded::Paint {
                    x,
                    y,
                    width,
                    rows,
                    pixels,
                } => {
                    let _ =
                        ImageData::new_with_u8_clamped_array_and_sh(Clamped(&pixels), width, rows)
                            .and_then(|image| {
                                self.context.put_image_data(&image, x.into(), y.into())
                            });
                }
                Decoded::Copy {
                    from_x,
                    from_y,
                    x,
                    y,
                    width,
                    height,
                } => {
                    let [from_x, from_y, x, y, width, height] =
                        [from_x, from_y, x, y, width, height].map(f64::from);
                    let _ = self
                        .context
                        .draw_image_with_html_canvas_element_and_sw_and_sh_and_dx_and_dy_and_dw_and_dh(
                            &self.canvas, from_x, from_y, width, height, x, y, width, height,
                        );
                }
                Decoded::Connected => {
                    self.connected = true;
                    self.deadline_met();
                    self.status = Some(Status::Connected);
                }
            }
        }
    }

    fn send(&self, bytes: &[u8]) {
        if self.socket.ready_state() == WebSocket::OPEN {
            let _ = self.socket.send_with_u8_array(bytes);
        }
    }

    fn rescale(&self) {
        let (width, height) = (
            f64::from(self.canvas.width()),
            f64::from(self.canvas.height()),
        );
        let fit = f64::min(
            f64::from(self.target.client_width()) / width,
            f64::from(self.target.client_height()) / height,
        );
        let scale = if self.scale_to_fit && fit.is_finite() && fit > 0.0 {
            fit
        } else {
            1.0
        };
        let style = self.canvas.style();
        let _ = style.set_property("width", &format!("{}px", (width * scale).floor()));
        let _ = style.set_property("height", &format!("{}px", (height * scale).floor()));
    }

    /// Closes the console for a reason, of which the first counts.
    fn fail(&mut self, reason: Error) {
        self.failed.get_or_insert(reason);
        let _ = self.socket.close();
    }

    /// Takes every handler off the page, where a closed console would still
    /// answer the keyboard.
    fn unwire(&mut self) {
        self.deadline_met();
        for (node, kind, function, _) in self.listeners.drain(..) {
            let _ = node.remove_event_listener_with_callback(kind, function.unchecked_ref());
        }
        if let Some((observer, _)) = self.observer.take() {
            observer.disconnect();
        }
    }

    fn closed(&mut self) {
        self.unwire();
        let failed = match self.failed.take() {
            _ if self.closed_by_us => None,
            None if !self.connected => Some(Error::new(
                "Connection closed. Check your session and reconnect.",
            )),
            failed => failed,
        };
        self.status = Some(Status::Closed(failed));
    }

    fn focus(&self) {
        let options = web_sys::FocusOptions::new();
        options.set_prevent_scroll(true);
        let _ = self.canvas.focus_with_options(&options);
    }

    fn key(&mut self, event: &KeyboardEvent, down: bool) {
        let name = event.key();
        let key = (scancode(&event.code()), keysym(&name));
        // A key this client never sends stays the page's, media keys included.
        if !self.connected || key == (None, 0) {
            return;
        }
        event.prevent_default();
        // Right Alt and AltGr combinations stay available to the guest.
        let alt_gr = key.0 == Some(ALT_RIGHT)
            || event.get_modifier_state("AltGraph")
            || self.held.iter().any(|held| held.0 == Some(ALT_RIGHT));
        if down
            && matches!(name.as_str(), "Control" | "Alt" | "Shift")
            && event.ctrl_key()
            && event.alt_key()
            && event.shift_key()
            && !event.meta_key()
            && !alt_gr
        {
            self.release_keys(|_| true);
            self.status = Some(Status::Released);
            return;
        }
        // A position identifies a key; its symbol may change while it is down.
        self.held.retain(|held| match key.0 {
            Some(_) => held.0 != key.0,
            None => *held != key,
        });
        if down {
            self.held.push(key);
        }
        self.send_key(key, down);
        // While Meta is held a host delivers no key-up for the keys pressed
        // with it, so the guest would hold them until the canvas lost focus.
        if !down && key.0.is_some_and(|code| META.contains(&code)) {
            self.release_keys(|key| !is_modifier(key));
        }
    }

    /// Tells the guest that the held keys `which` picks are up, newest first.
    fn release_keys(&mut self, which: impl Fn(&Key) -> bool) {
        let (released, held) = std::mem::take(&mut self.held).into_iter().partition(which);
        self.held = held;
        let released: Vec<Key> = released;
        for key in released.into_iter().rev() {
            self.send_key(key, false);
        }
    }

    /// Sends a key by its position, so that the guest's own layout applies,
    /// and one that has none, such as an on-screen keyboard's, by its symbol.
    fn send_key(&self, (code, sym): Key, down: bool) {
        let mut message = match code {
            Some(_) if self.decoder.extended_keys() => vec![255, 0, 0, u8::from(down)],
            _ if sym != 0 => vec![4, u8::from(down), 0, 0],
            _ => return,
        };
        message.extend(sym.to_be_bytes());
        if let Some(code) = code.filter(|_| message[0] == 255) {
            message.extend(u32::from(rfb_keycode(code)).to_be_bytes());
        }
        self.send(&message);
    }

    fn pointer(&mut self, event: &PointerEvent) {
        if self.connected {
            event.prevent_default();
            self.buttons = button_mask(event.buttons());
            self.point(event);
            self.send_pointer(self.buttons);
        }
    }

    /// Remembers where on the guest's display the pointer is.
    fn point(&mut self, event: &web_sys::MouseEvent) {
        let box_ = self.canvas.get_bounding_client_rect();
        let at = |client: i32, start: f64, size: f64, pixels: u32| {
            let scaled = ((f64::from(client) - start) * f64::from(pixels) / size).floor();
            scaled.clamp(0.0, f64::from(pixels.max(1) - 1)) as u16
        };
        self.pointer_at = Some((
            at(
                event.client_x(),
                box_.left(),
                box_.width(),
                self.canvas.width(),
            ),
            at(
                event.client_y(),
                box_.top(),
                box_.height(),
                self.canvas.height(),
            ),
        ));
    }

    fn release_buttons(&mut self) {
        if self.connected && std::mem::take(&mut self.buttons) != 0 {
            self.send_pointer(0);
        }
    }

    fn wheel(&mut self, event: &WheelEvent) {
        // The server's button mask carries no sideways wheel, so a horizontal
        // scroll is the page's to handle.
        if !self.connected || event.delta_y() == 0.0 {
            return;
        }
        event.prevent_default();
        self.point(event);
        let unit = match event.delta_mode() {
            1 => WHEEL_LINE,
            2 => WHEEL_PAGE,
            _ => 1.0,
        };
        self.wheel += event.delta_y() * unit;
        while self.wheel.abs() >= WHEEL_STEP {
            let button = if self.wheel < 0.0 {
                WHEEL_UP
            } else {
                WHEEL_DOWN
            };
            self.send_pointer(self.buttons | button);
            self.send_pointer(self.buttons);
            self.wheel -= self.wheel.signum() * WHEEL_STEP;
        }
    }

    fn send_pointer(&self, buttons: u8) {
        if let Some((x, y)) = self.pointer_at {
            let ([x0, x1], [y0, y1]) = (x.to_be_bytes(), y.to_be_bytes());
            self.send(&[5, buttons, x0, x1, y0, y1]);
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.unwire();
    }
}

fn is_modifier(key: &Key) -> bool {
    key.0.is_some_and(|code| MODIFIERS.contains(&code))
}

/// The console's VNC client.
pub struct Rfb {
    inner: Rc<RefCell<Inner>>,
}

impl Rfb {
    /// Draws into a canvas added to `target`, speaking RFB over `url`, and
    /// reports to `on_status` until the connection is over.
    pub fn new(
        target: &HtmlElement,
        url: &str,
        on_status: impl Fn(Status) + 'static,
    ) -> Result<Rfb, JsValue> {
        let document = window().document().expect("a window has a document");
        let wrapper: HtmlElement = document.create_element("div")?.unchecked_into();
        wrapper
            .style()
            .set_css_text("display: flex; width: 100%; height: 100%; overflow: auto");
        let canvas: HtmlCanvasElement = document.create_element("canvas")?.unchecked_into();
        canvas.set_width(0);
        canvas.set_height(0);
        canvas.set_tab_index(0);
        canvas
            .style()
            .set_css_text("margin: auto; flex: none; outline: none; touch-action: none");
        let context = canvas
            .get_context("2d")?
            .ok_or("no 2d context")?
            .unchecked_into();
        let socket = WebSocket::new_with_str(url, "binary")?;
        socket.set_binary_type(web_sys::BinaryType::Arraybuffer);
        wrapper.append_child(&canvas)?;
        target.append_child(&wrapper)?;

        let inner = Rc::new_cyclic(|me| {
            RefCell::new(Inner {
                me: me.clone(),
                decoder: Decoder::default(),
                socket,
                canvas,
                context,
                target: target.clone(),
                on_status: Rc::new(on_status),
                status: None,
                scale_to_fit: true,
                buttons: 0,
                wheel: 0.0,
                pointer_at: None,
                held: Vec::new(),
                failed: None,
                closed_by_us: false,
                connected: false,
                deadline: None,
                listeners: Vec::new(),
                observer: None,
            })
        });
        inner.borrow_mut().set_deadline(
            "The VM did not answer the VNC handshake",
            HANDSHAKE_DEADLINE,
        );
        inner.borrow_mut().wire()?;
        Ok(Rfb { inner })
    }

    /// The element the console is drawn in, which takes its input.
    pub fn canvas(&self) -> HtmlCanvasElement {
        self.inner.borrow().canvas.clone()
    }

    /// Fits the display to its panel, or shows it at its own size.
    pub fn set_scale_to_fit(&self, scale: bool) {
        let mut inner = self.inner.borrow_mut();
        inner.scale_to_fit = scale;
        inner.rescale();
    }

    /// Hidden pages stop asking for updates; a visible one asks again in
    /// full, since whatever the VM painted meanwhile was never sent.
    pub fn set_paused(&self, paused: bool) {
        let mut inner = self.inner.borrow_mut();
        inner.decoder.set_paused(paused);
        inner.drain();
    }

    pub fn disconnect(&self) {
        let mut inner = self.inner.borrow_mut();
        inner.release_keys(|_| true);
        inner.closed_by_us = true;
        let _ = inner.socket.close();
    }

    /// Presses Ctrl+Alt+Del, and then again the modifiers the operator is
    /// still holding, which the chord released.
    pub fn send_ctrl_alt_del(&self) {
        let inner = self.inner.borrow();
        if inner.connected {
            let chord = [CTRL, ALT, DELETE];
            for code in chord {
                inner.send_key((Some(code), 0), true);
            }
            for code in chord.into_iter().rev() {
                inner.send_key((Some(code), 0), false);
            }
            for key in inner.held.iter().filter(|key| is_modifier(key)) {
                inner.send_key(*key, true);
            }
        }
        inner.focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key that types one character carries it, Latin-1 directly and
    /// anything else through the Unicode plane; a named key carries none.
    #[test]
    fn only_characters_have_symbols() {
        assert_eq!(keysym("a"), 0x61);
        assert_eq!(keysym("é"), 0xe9, "Latin-1 is sent directly");
        assert_eq!(keysym("\u{4e2d}"), 0x0100_4e2d, "through the plane");
        assert_eq!(keysym("Enter"), 0);
        assert_eq!(keysym(""), 0);
    }

    /// The browser reports middle and right in the opposite order to RFB.
    #[test]
    fn the_button_mask_is_reordered_for_rfb() {
        assert_eq!(button_mask(0), 0);
        assert_eq!(button_mask(1), 1, "left stays left");
        assert_eq!(button_mask(2), 4, "the browser's right is RFB's bit 2");
        assert_eq!(button_mask(4), 2, "the browser's middle is RFB's bit 1");
        assert_eq!(button_mask(1 | 2 | 4), 7);
    }
}
