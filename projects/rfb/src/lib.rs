//! RFB 3.8 client decoding for qrab's VM console.
//!
//! This crate is the half of the console's VNC client that has nothing to do
//! with a browser: it takes the bytes a VNC server sent and reports what they
//! mean. It owns no socket, no canvas and no clock, so it tests natively and
//! builds for `wasm32-unknown-unknown` unchanged, and the deadlines -- which
//! need a clock -- belong to whatever drives it.
//!
//! It speaks what QEMU offers the console: security type None, 32-bit true
//! colour, Raw and CopyRect rectangles, the DesktopSize pseudo-encoding and
//! QEMU's extended key events.
//!
//! ```
//! # use qrab_rfb::{Decoder, Event};
//! let mut decoder = Decoder::default();
//! decoder.feed(b"RFB 003.008\n").unwrap();
//! // The client answers with its own version, and nothing is decoded yet.
//! assert_eq!(decoder.take_events(), vec![Event::Send(b"RFB 003.008\n".to_vec())]);
//! ```

#![forbid(unsafe_code)]

pub mod scancode;

/// The longest declared length this client will wait for: a VM's declared
/// message length is its word, not a promise.
const MAX_MESSAGE: u32 = 1 << 20;
/// The widest or tallest framebuffer this client will paint.
const MAX_SIDE: u32 = 8192;
/// The most pixels in a framebuffer, a 64 MiB bitmap at 4 bytes a pixel.
const MAX_PIXELS: u32 = 1 << 24;
/// The longest refusal an operator is shown. A refusal is the first thing an
/// unauthenticated server can say, and a megabyte of it says no more than its
/// first line does.
const MAX_REASON: usize = 512;
/// A conforming server sends an empty update only when a request raced a
/// change; a stream of them is a server livelocking this client with its own
/// replies.
const MAX_EMPTY_UPDATES: u32 = 64;

const RAW: i32 = 0;
const COPY_RECT: i32 = 1;
const DESKTOP_SIZE: i32 = -223;
const QEMU_EXTENDED_KEY: i32 = -258;

/// What the decoder read out of the server's stream.
///
/// `Send` is the only thing the caller must act on for the protocol to
/// continue; the rest describe the display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Bytes to write to the server, in order.
    Send(Vec<u8>),
    /// The framebuffer is now this size, and has been cleared.
    Resize { width: u32, height: u32 },
    /// `rows` rows of RGBA pixels, already alpha-filled, for the box at
    /// (`x`, `y`) `width` wide.
    Paint {
        x: u32,
        y: u32,
        width: u32,
        rows: u32,
        pixels: Vec<u8>,
    },
    /// Copy a box the framebuffer already holds to another place in it.
    Copy {
        from_x: u32,
        from_y: u32,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    /// The handshake finished; the display is live.
    Connected,
}

/// Why the decoder stopped, in words for an operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub message: String,
    /// Whether the message is the server's own words, refusing the
    /// connection, rather than this client's.
    pub refused: bool,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            refused: false,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Version,
    Security,
    SecurityResult,
    ServerInit,
    Normal,
}

/// A Raw rectangle's rows that have yet to arrive.
#[derive(Debug, Clone, Copy)]
struct Pending {
    x: u32,
    y: u32,
    width: u32,
    rows: u32,
}

/// Decodes one server's stream. Feed it bytes, drain its events.
#[derive(Debug, Default)]
pub struct Decoder {
    buffer: Vec<u8>,
    start: usize,
    state: State,
    width: u32,
    height: u32,
    /// The rectangles the current update still owes.
    rects: u32,
    rect: Option<Pending>,
    full_update: bool,
    extended_keys: bool,
    resized: bool,
    empty: u32,
    paused: bool,
    events: Vec<Event>,
    failed: Option<Error>,
}

impl Decoder {
    /// Whether the server offered QEMU's extended key events, which carry a
    /// key's position so the guest's own layout applies.
    pub fn extended_keys(&self) -> bool {
        self.extended_keys
    }

    /// Bytes held back because a message is incomplete.
    pub fn held(&self) -> usize {
        self.buffer.len() - self.start
    }

    /// A hidden page stops asking for updates; a visible one asks again in
    /// full, since whatever the VM painted meanwhile was never sent.
    pub fn set_paused(&mut self, paused: bool) {
        let resume = self.paused && !paused;
        self.paused = paused;
        if resume && self.state == State::Normal && self.rects == 0 {
            self.request_update(false);
        }
    }

    /// Takes the events decoded so far, oldest first.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Feeds bytes from the server and decodes as far as they allow.
    ///
    /// After a failure this does nothing: a server that has already broken
    /// the protocol does not get to keep filling memory.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if let Some(failed) = &self.failed {
            return Err(failed.clone());
        }
        if self.start * 2 >= self.buffer.len() {
            self.buffer.drain(..self.start);
            self.start = 0;
        }
        self.buffer.extend_from_slice(bytes);
        loop {
            match self.step() {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(error) => {
                    self.failed = Some(error.clone());
                    self.buffer.clear();
                    self.start = 0;
                    return Err(error);
                }
            }
        }
    }

    fn at(&self, offset: usize) -> u8 {
        self.buffer[self.start + offset]
    }

    fn u16_at(&self, offset: usize) -> u32 {
        u32::from(self.at(offset)) << 8 | u32::from(self.at(offset + 1))
    }

    fn u32_at(&self, offset: usize) -> u32 {
        self.u16_at(offset) << 16 | self.u16_at(offset + 2)
    }

    fn text(&self, from: usize, to: usize) -> String {
        String::from_utf8_lossy(&self.buffer[self.start + from..self.start + to]).into_owned()
    }

    /// Where the text ends whose length is declared at `offset`, once all of
    /// it has arrived.
    fn text_end(&self, offset: usize, what: &str) -> Result<Option<usize>, Error> {
        if self.held() < offset + 4 {
            return Ok(None);
        }
        let length = self.u32_at(offset);
        if length > MAX_MESSAGE {
            return Err(Error::new(format!("The VM sent an oversized {what}")));
        }
        let end = offset + 4 + length as usize;
        Ok((self.held() >= end).then_some(end))
    }

    fn skip(&mut self, length: usize) {
        self.start += length;
    }

    fn send(&mut self, bytes: &[u8]) {
        self.events.push(Event::Send(bytes.to_vec()));
    }

    /// One protocol step: `true` when it consumed bytes, `false` when it needs
    /// more.
    fn step(&mut self) -> Result<bool, Error> {
        match (self.state, self.rect) {
            (State::Version, _) => self.version(),
            (State::Security, _) => self.security(),
            (State::SecurityResult, _) => self.security_result(),
            (State::ServerInit, _) => self.server_init(),
            (State::Normal, Some(rect)) => Ok(self.raw_rows(rect)),
            (State::Normal, None) if self.rects > 0 => self.rect_header(),
            (State::Normal, None) => self.message(),
        }
    }

    fn version(&mut self) -> Result<bool, Error> {
        if self.held() < 12 {
            return Ok(false);
        }
        let version = self.text(0, 12);
        let minor = version
            .strip_prefix("RFB 003.")
            .and_then(|minor| minor.trim_end().parse::<u32>().ok());
        if minor.is_none_or(|minor| minor < 8) {
            return Err(Error::new(format!(
                "Unsupported VNC server {:?}",
                version.trim()
            )));
        }
        self.skip(12);
        self.send(b"RFB 003.008\n");
        self.state = State::Security;
        Ok(true)
    }

    fn security(&mut self) -> Result<bool, Error> {
        if self.held() < 1 {
            return Ok(false);
        }
        let count = usize::from(self.at(0));
        if count == 0 {
            return self.refused(1);
        }
        if self.held() < 1 + count {
            return Ok(false);
        }
        if !(1..=count).any(|i| self.at(i) == 1) {
            return Err(Error::new("The VNC server requires authentication"));
        }
        self.skip(1 + count);
        self.send(&[1]);
        self.state = State::SecurityResult;
        Ok(true)
    }

    fn security_result(&mut self) -> Result<bool, Error> {
        if self.held() < 4 {
            return Ok(false);
        }
        if self.u32_at(0) != 0 {
            return self.refused(4);
        }
        self.skip(4);
        // ClientInit: share the display.
        self.send(&[1]);
        self.state = State::ServerInit;
        Ok(true)
    }

    fn server_init(&mut self) -> Result<bool, Error> {
        let Some(end) = self.text_end(20, "display name")? else {
            return Ok(false);
        };
        let (width, height) = (self.u16_at(0), self.u16_at(2));
        self.skip(end);
        self.resize(width, height)?;
        // SetPixelFormat: 32 bits per pixel, depth 24, little-endian true
        // colour with red in the lowest byte, so that the bytes arrive in the
        // canvas's RGBA order.
        self.send(&[
            0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0,
        ]);
        let encodings = [RAW, COPY_RECT, DESKTOP_SIZE, QEMU_EXTENDED_KEY];
        let mut message = vec![2, 0, 0, encodings.len() as u8];
        message.extend(encodings.iter().flat_map(|encoding| encoding.to_be_bytes()));
        self.send(&message);
        self.request_update(false);
        self.state = State::Normal;
        self.events.push(Event::Connected);
        Ok(true)
    }

    /// A refusal, whose reason is declared at `offset`.
    fn refused(&self, offset: usize) -> Result<bool, Error> {
        let Some(end) = self.text_end(offset, "refusal")? else {
            return Ok(false);
        };
        // By characters, not bytes: a byte truncation can split a UTF-8
        // sequence, and the server chose this text.
        let reason = self.text(offset + 4, end);
        let message: String = reason.chars().take(MAX_REASON).collect();
        if message.is_empty() {
            return Err(Error::new("The VNC server refused the connection"));
        }
        Err(Error {
            message,
            refused: true,
        })
    }

    fn message(&mut self) -> Result<bool, Error> {
        if self.held() < 1 {
            return Ok(false);
        }
        let length = match self.at(0) {
            // FramebufferUpdate, whose rectangles follow
            0 => Some(4),
            // SetColourMapEntries, unused in true colour
            1 if self.held() < 6 => None,
            1 => Some(6 + 6 * self.u16_at(4) as usize),
            // Bell
            2 => Some(1),
            // ServerCutText; the console has no clipboard
            3 => self.text_end(4, "clipboard message")?,
            other => return Err(Error::new(format!("Unexpected VNC message {other}"))),
        };
        let Some(length) = length.filter(|length| self.held() >= *length) else {
            return Ok(false);
        };
        if self.at(0) == 0 {
            self.rects = self.u16_at(2);
            self.resized = false;
            self.empty = if self.rects > 0 { 0 } else { self.empty + 1 };
            if self.empty > MAX_EMPTY_UPDATES {
                return Err(Error::new(
                    "The VM sent nothing but empty framebuffer updates",
                ));
            }
            if self.rects == 0 {
                self.request_update(true);
            }
        }
        self.skip(length);
        Ok(true)
    }

    fn rect_header(&mut self) -> Result<bool, Error> {
        if self.held() < 12 {
            return Ok(false);
        }
        let [x, y, width, height] = [0, 2, 4, 6].map(|offset| self.u16_at(offset));
        match self.u32_at(8) as i32 {
            RAW => {
                self.within(x, y, width, height)?;
                self.skip(12);
                if width > 0 && height > 0 {
                    self.rect = Some(Pending {
                        x,
                        y,
                        width,
                        rows: height,
                    });
                    return Ok(true);
                }
            }
            COPY_RECT => {
                if self.held() < 16 {
                    return Ok(false);
                }
                let (from_x, from_y) = (self.u16_at(12), self.u16_at(14));
                self.within(x, y, width, height)?;
                self.within(from_x, from_y, width, height)?;
                self.events.push(Event::Copy {
                    from_x,
                    from_y,
                    x,
                    y,
                    width,
                    height,
                });
                self.skip(16);
            }
            DESKTOP_SIZE => {
                if self.resized {
                    return Err(Error::new("The VM resized the display twice in one update"));
                }
                self.resize(width, height)?;
                self.resized = true;
                self.full_update = true;
                self.skip(12);
            }
            QEMU_EXTENDED_KEY => {
                self.extended_keys = true;
                self.skip(12);
            }
            other => return Err(Error::new(format!("Unsupported VNC encoding {other}"))),
        }
        self.rect_done();
        Ok(true)
    }

    /// A Raw rectangle, reported as its rows arrive.
    fn raw_rows(&mut self, rect: Pending) -> bool {
        let stride = rect.width as usize * 4;
        let rows = (self.held() / stride).min(rect.rows as usize);
        if rows == 0 {
            return false;
        }
        let length = rows * stride;
        let mut pixels = self.buffer[self.start..self.start + length].to_vec();
        // The pixel format asks for red in the lowest byte, so the bytes
        // arrive in the canvas's own order and only alpha has to be filled.
        for alpha in pixels.iter_mut().skip(3).step_by(4) {
            *alpha = 255;
        }
        self.skip(length);
        let rows = rows as u32;
        self.events.push(Event::Paint {
            x: rect.x,
            y: rect.y,
            width: rect.width,
            rows,
            pixels,
        });
        if rows == rect.rows {
            self.rect_done();
        } else {
            self.rect = Some(Pending {
                y: rect.y + rows,
                rows: rect.rows - rows,
                ..rect
            });
        }
        true
    }

    fn rect_done(&mut self) {
        self.rect = None;
        self.rects -= 1;
        if self.rects == 0 {
            let full = std::mem::take(&mut self.full_update);
            self.request_update(!full);
        }
    }

    /// RFC 6143 7.6.1: a rectangle lies inside the framebuffer. One that does
    /// not would be drawn outside it, which clips silently, and its pixels
    /// would still be owed before the next update could be asked for.
    fn within(&self, x: u32, y: u32, width: u32, height: u32) -> Result<(), Error> {
        if x + width > self.width || y + height > self.height {
            return Err(Error::new(format!(
                "The VM sent a {width}x{height} rectangle at {x},{y}"
            )));
        }
        Ok(())
    }

    fn resize(&mut self, width: u32, height: u32) -> Result<(), Error> {
        let sides = 1..=MAX_SIDE;
        if !sides.contains(&width) || !sides.contains(&height) || width * height > MAX_PIXELS {
            return Err(Error::new(format!(
                "The VM asked for a {width}x{height} display"
            )));
        }
        (self.width, self.height) = (width, height);
        self.events.push(Event::Resize { width, height });
        Ok(())
    }

    fn request_update(&mut self, incremental: bool) {
        if self.paused {
            return;
        }
        let mut message = vec![3, u8::from(incremental), 0, 0, 0, 0];
        message.extend((self.width as u16).to_be_bytes());
        message.extend((self.height as u16).to_be_bytes());
        self.send(&message);
    }
}

/// The decoder's own tests. What this crate deliberately does not own stays
/// with the browser layer: the handshake and message deadlines, which need a
/// clock, and the pointer, wheel and keyboard events, which need a canvas.
#[cfg(test)]
mod tests {
    use super::*;

    /// The server side of the handshake, up to and including ServerInit.
    fn handshake(width: u16, height: u16) -> Vec<u8> {
        let mut bytes = b"RFB 003.008\n".to_vec();
        bytes.push(1);
        bytes.push(1);
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes
    }

    fn connected(width: u16, height: u16) -> Decoder {
        let mut decoder = Decoder::default();
        decoder
            .feed(&handshake(width, height))
            .expect("the handshake decodes");
        assert!(decoder.take_events().contains(&Event::Connected));
        decoder
    }

    fn rect(x: u16, y: u16, width: u16, height: u16, encoding: i32) -> Vec<u8> {
        let mut bytes = Vec::new();
        for value in [x, y, width, height] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes.extend_from_slice(&encoding.to_be_bytes());
        bytes
    }

    fn update(rects: u16) -> Vec<u8> {
        let mut bytes = vec![0, 0];
        bytes.extend_from_slice(&rects.to_be_bytes());
        bytes
    }

    /// The handshake answers with the client's version, security
    /// type None, ClientInit, the pixel format, the encodings and a full
    /// update request, in that order.
    #[test]
    fn the_handshake_answers_in_order_and_connects() {
        let mut decoder = Decoder::default();
        decoder
            .feed(&handshake(640, 480))
            .expect("the handshake decodes");
        let events = decoder.take_events();
        let sent: Vec<&Vec<u8>> = events
            .iter()
            .filter_map(|event| match event {
                Event::Send(bytes) => Some(bytes),
                _ => None,
            })
            .collect();
        assert_eq!(sent[0], &b"RFB 003.008\n".to_vec());
        assert_eq!(sent[1], &vec![1]);
        assert_eq!(sent[2], &vec![1]);
        assert_eq!(sent[3][0], 0, "SetPixelFormat");
        assert_eq!(sent[3][4..8], [32, 24, 0, 1]);
        assert_eq!(sent[4][0], 2, "SetEncodings");
        assert_eq!(sent[5], &vec![3, 0, 0, 0, 0, 0, 2, 128, 1, 224]);
        assert!(events.contains(&Event::Resize {
            width: 640,
            height: 480
        }));
        assert_eq!((decoder.width, decoder.height), (640, 480));
        assert_eq!(decoder.held(), 0, "the handshake is consumed exactly");
    }

    /// A server that is not 3.8 or newer is refused by name.
    #[test]
    fn an_unsupported_version_is_refused() {
        let mut decoder = Decoder::default();
        let error = decoder.feed(b"RFB 003.003\n").expect_err("3.3 is refused");
        assert!(
            error.message.contains("Unsupported VNC server"),
            "{error:?}"
        );
    }

    /// A server offering no security type the client has is named as such.
    #[test]
    fn a_server_demanding_authentication_fails_the_security_step() {
        let mut decoder = Decoder::default();
        let mut bytes = b"RFB 003.008\n".to_vec();
        bytes.extend_from_slice(&[1, 2]);
        let error = decoder.feed(&bytes).expect_err("type 2 alone is refused");
        assert!(
            error.message.contains("requires authentication"),
            "{error:?}"
        );
    }

    /// A server's refusal reaches the operator's page, so its length is the
    /// client's to bound, not the server's.
    #[test]
    fn an_overlong_refusal_is_truncated_rather_than_hidden() {
        let reason = "\u{2026}".repeat(MAX_REASON * 3);
        let mut decoder = Decoder::default();
        let mut bytes = b"RFB 003.008\n".to_vec();
        bytes.push(0);
        bytes.extend_from_slice(&(reason.len() as u32).to_be_bytes());
        bytes.extend_from_slice(reason.as_bytes());
        let error = decoder
            .feed(&bytes)
            .expect_err("a refusal ends the connection");
        // Truncated, and still a refusal the operator can read.
        assert_eq!(error.message.chars().count(), MAX_REASON);
    }

    /// A refusal carries the server's own words and says that they are, and
    /// an empty one still says something.
    #[test]
    fn a_refusal_carries_the_servers_words() {
        for (reason, expected, refused) in [
            ("too many clients", "too many clients", true),
            ("", "The VNC server refused the connection", false),
        ] {
            let mut decoder = Decoder::default();
            let mut bytes = b"RFB 003.008\n".to_vec();
            bytes.push(0);
            bytes.extend_from_slice(&(reason.len() as u32).to_be_bytes());
            bytes.extend_from_slice(reason.as_bytes());
            let error = decoder
                .feed(&bytes)
                .expect_err("a refusal ends the connection");
            assert_eq!((error.message.as_str(), error.refused), (expected, refused));
        }
    }

    /// A refusal in the security result: the same reason text
    /// arrives four bytes later, after a non-zero result word, and must be
    /// read there too.
    #[test]
    fn a_refusal_in_the_security_result_carries_its_reason() {
        let mut decoder = Decoder::default();
        let mut bytes = b"RFB 003.008\n".to_vec();
        bytes.extend_from_slice(&[1, 1]);
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&7u32.to_be_bytes());
        bytes.extend_from_slice(b"go away");
        let error = decoder
            .feed(&bytes)
            .expect_err("a failed security result ends the connection");
        assert_eq!((error.message.as_str(), error.refused), ("go away", true));
    }

    /// ServerInit's framebuffer is capped. 8192x4096 is 33.5M
    /// pixels and refused; 4096x4096 is exactly MAX_PIXELS and admitted.
    #[test]
    fn the_framebuffer_is_capped_at_its_pixels_not_its_sides() {
        let mut decoder = Decoder::default();
        let error = decoder
            .feed(&handshake(8192, 4096))
            .expect_err("33.5M pixels is refused");
        assert!(error.message.contains("8192x4096 display"), "{error:?}");

        let mut decoder = Decoder::default();
        decoder
            .feed(&handshake(4096, 4096))
            .expect("exactly MAX_PIXELS is admitted");
        assert_eq!((decoder.width, decoder.height), (4096, 4096));
    }

    /// The ServerInit display-name cap. Caught by mutation testing: deleting
    /// it left every other test passing, because a name is the one declared
    /// length that arrives before the display exists.
    #[test]
    fn an_oversized_display_name_is_refused() {
        let mut decoder = Decoder::default();
        let mut bytes = b"RFB 003.008\n".to_vec();
        bytes.extend_from_slice(&[1, 1]);
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&640u16.to_be_bytes());
        bytes.extend_from_slice(&480u16.to_be_bytes());
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(&(MAX_MESSAGE + 1).to_be_bytes());
        let error = decoder
            .feed(&bytes)
            .expect_err("an oversized display name is refused");
        assert_eq!(error.message, "The VM sent an oversized display name");
        assert_eq!(
            decoder.held(),
            0,
            "the client does not buffer for a name it refused"
        );
    }

    /// A Raw rectangle paints, with alpha filled, and the update is
    /// consumed to the byte.
    #[test]
    fn a_raw_rectangle_paints_and_is_consumed_exactly() {
        let mut decoder = connected(64, 32);
        let mut bytes = update(1);
        bytes.extend_from_slice(&rect(1, 2, 2, 1, RAW));
        bytes.extend_from_slice(&[0x12, 0x34, 0x56, 0x00, 0x21, 0x43, 0x65, 0x00]);
        decoder.feed(&bytes).expect("the update decodes");
        let events = decoder.take_events();
        let painted = events
            .iter()
            .find_map(|event| match event {
                Event::Paint {
                    x,
                    y,
                    width,
                    rows,
                    pixels,
                } => Some((*x, *y, *width, *rows, pixels.clone())),
                _ => None,
            })
            .expect("a Paint event");
        assert_eq!((painted.0, painted.1, painted.2, painted.3), (1, 2, 2, 1));
        assert_eq!(
            painted.4,
            vec![0x12, 0x34, 0x56, 255, 0x21, 0x43, 0x65, 255]
        );
        assert_eq!(decoder.held(), 0, "the rectangle is consumed exactly");
    }

    /// CopyRect reports the move and consumes sixteen bytes, and
    /// its source is checked as well as its destination.
    #[test]
    fn copy_rect_reports_the_move_and_checks_its_source() {
        let mut decoder = connected(64, 32);
        let mut bytes = update(1);
        bytes.extend_from_slice(&rect(8, 8, 4, 4, COPY_RECT));
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        decoder.feed(&bytes).expect("the copy decodes");
        let events = decoder.take_events();
        assert!(events.contains(&Event::Copy {
            from_x: 1,
            from_y: 0,
            x: 8,
            y: 8,
            width: 4,
            height: 4
        }));
        assert_eq!(decoder.held(), 0);

        let mut decoder = connected(64, 32);
        let mut bytes = update(1);
        bytes.extend_from_slice(&rect(0, 0, 4, 4, COPY_RECT));
        bytes.extend_from_slice(&62u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        let error = decoder
            .feed(&bytes)
            .expect_err("a source past the edge is refused");
        assert!(error.message.contains("4x4 rectangle at 62,0"), "{error:?}");
    }

    /// A rectangle that leaves the framebuffer is refused rather than drawn
    /// nowhere and owed for ever.
    #[test]
    fn a_rectangle_outside_the_framebuffer_is_refused() {
        for (x, y, width, height) in [(0, 0, 65535, 65535), (60, 0, 8, 8), (0, 30, 8, 8)] {
            let mut decoder = connected(64, 32);
            let mut bytes = update(1);
            bytes.extend_from_slice(&rect(x, y, width, height, RAW));
            let error = decoder
                .feed(&bytes)
                .expect_err("an out-of-bounds rectangle is refused");
            assert!(error.message.contains("rectangle at"), "{error:?}");
        }
    }

    /// One update may resize once, so that a single frame cannot ask for
    /// 65535 reallocations.
    #[test]
    fn one_update_may_resize_the_display_once() {
        let mut decoder = connected(64, 32);
        let mut bytes = update(1);
        bytes.extend_from_slice(&rect(0, 0, 100, 50, DESKTOP_SIZE));
        decoder.feed(&bytes).expect("one resize is fine");
        assert_eq!((decoder.width, decoder.height), (100, 50));

        let mut decoder = connected(64, 32);
        let mut bytes = update(2);
        bytes.extend_from_slice(&rect(0, 0, 100, 50, DESKTOP_SIZE));
        bytes.extend_from_slice(&rect(0, 0, 120, 60, DESKTOP_SIZE));
        let error = decoder
            .feed(&bytes)
            .expect_err("a second resize is refused");
        assert!(
            error.message.contains("resized the display twice"),
            "{error:?}"
        );
    }

    /// Bell, ServerCutText and the colour map each consume exactly
    /// their own bytes, proved by a rectangle that only parses if the cursor
    /// landed where it should.
    #[test]
    fn every_message_consumes_exactly_its_own_bytes() {
        let sentinel = {
            let mut bytes = update(1);
            bytes.extend_from_slice(&rect(0, 0, 1, 1, RAW));
            bytes.extend_from_slice(&[1, 2, 3, 0]);
            bytes
        };
        let mut cases: Vec<Vec<u8>> = vec![vec![2]];
        let mut cut = vec![3, 0, 0, 0];
        cut.extend_from_slice(&5u32.to_be_bytes());
        cut.extend_from_slice(b"hello");
        cases.push(cut);
        let mut colours = vec![1, 0, 0, 0];
        colours.extend_from_slice(&2u16.to_be_bytes());
        colours.extend_from_slice(&[0; 12]);
        cases.push(colours);

        for case in cases {
            let mut decoder = connected(64, 32);
            let mut bytes = case.clone();
            bytes.extend_from_slice(&sentinel);
            decoder
                .feed(&bytes)
                .expect("the message and its sentinel decode");
            let events = decoder.take_events();
            assert!(
                events
                    .iter()
                    .any(|event| matches!(event, Event::Paint { .. })),
                "the sentinel after {case:?} did not parse, so the cursor was wrong"
            );
            assert_eq!(decoder.held(), 0, "bytes left over after {case:?}");
        }
    }

    /// Empty updates without end would keep the client busy and show nothing.
    #[test]
    fn a_burst_of_empty_updates_is_refused() {
        let mut decoder = connected(64, 32);
        for _ in 0..MAX_EMPTY_UPDATES {
            decoder
                .feed(&update(0))
                .expect("an occasional empty update is legal");
        }
        let error = decoder.feed(&update(0)).expect_err("a burst is refused");
        assert!(
            error.message.contains("empty framebuffer updates"),
            "{error:?}"
        );
    }

    /// An unknown message or encoding is named rather than skipped.
    #[test]
    fn an_unknown_message_or_encoding_is_named() {
        let mut decoder = connected(64, 32);
        let error = decoder.feed(&[200]).expect_err("message 200 is refused");
        assert!(
            error.message.contains("Unexpected VNC message 200"),
            "{error:?}"
        );

        let mut decoder = connected(64, 32);
        let mut bytes = update(1);
        bytes.extend_from_slice(&rect(0, 0, 4, 4, 42));
        let error = decoder.feed(&bytes).expect_err("encoding 42 is refused");
        assert!(
            error.message.contains("Unsupported VNC encoding 42"),
            "{error:?}"
        );
    }

    /// A declared length past the cap is refused before it is waited for.
    #[test]
    fn an_oversized_declared_length_is_refused() {
        let mut decoder = connected(64, 32);
        let mut bytes = vec![3, 0, 0, 0];
        bytes.extend_from_slice(&(MAX_MESSAGE + 1).to_be_bytes());
        let error = decoder
            .feed(&bytes)
            .expect_err("an oversized clipboard is refused");
        assert!(error.message.contains("oversized clipboard"), "{error:?}");
    }

    /// Painting is row-wise, so the number of `Paint` events depends on how
    /// the bytes were framed. Reduce a run of events to what the display and
    /// the socket actually see: one entry per painted row, everything else
    /// verbatim and in order.
    fn rows_and_sends(events: &[Event]) -> Vec<Event> {
        let mut flat = Vec::new();
        for event in events {
            match event {
                Event::Paint {
                    x,
                    y,
                    width,
                    rows,
                    pixels,
                } => {
                    let stride = *width as usize * 4;
                    for row in 0..*rows {
                        let at = row as usize * stride;
                        flat.push(Event::Paint {
                            x: *x,
                            y: y + row,
                            width: *width,
                            rows: 1,
                            pixels: pixels[at..at + stride].to_vec(),
                        });
                    }
                }
                other => flat.push(other.clone()),
            }
        }
        flat
    }

    /// Decoding a stream one byte at a time must paint the same rows and send
    /// the same bytes as decoding it whole.
    #[test]
    fn decoding_is_the_same_byte_at_a_time_as_whole() {
        let mut stream = handshake(64, 32);
        stream.extend_from_slice(&update(2));
        stream.extend_from_slice(&rect(0, 0, 2, 2, RAW));
        stream.extend_from_slice(&[0; 16]);
        stream.extend_from_slice(&rect(4, 4, 2, 2, COPY_RECT));
        stream.extend_from_slice(&0u16.to_be_bytes());
        stream.extend_from_slice(&0u16.to_be_bytes());
        stream.extend_from_slice(&[2]);

        let mut whole = Decoder::default();
        whole.feed(&stream).expect("the stream decodes whole");
        let expected = whole.take_events();

        for chunk in [1usize, 2, 3, 7, 13] {
            let mut piecemeal = Decoder::default();
            for part in stream.chunks(chunk) {
                piecemeal.feed(part).expect("the stream decodes in parts");
            }
            assert_eq!(
                rows_and_sends(&piecemeal.take_events()),
                rows_and_sends(&expected),
                "chunks of {chunk} decoded differently"
            );
            assert_eq!(piecemeal.held(), 0);
        }
    }

    /// After a failure the decoder buffers nothing more: a server that has
    /// broken the protocol does not get to keep filling memory.
    #[test]
    fn nothing_is_buffered_after_a_failure() {
        let mut decoder = connected(64, 32);
        decoder.feed(&[200]).expect_err("message 200 is refused");
        assert_eq!(decoder.held(), 0);
        decoder
            .feed(&vec![0; 4096])
            .expect_err("later bytes are refused too");
        assert_eq!(decoder.held(), 0, "a failed decoder holds nothing");
    }

    /// A paused decoder asks for nothing, and asks for the whole framebuffer
    /// when it resumes, since whatever the VM painted meanwhile was not sent.
    #[test]
    fn pausing_withholds_requests_and_resuming_asks_in_full() {
        let mut decoder = connected(64, 32);
        decoder.take_events();
        decoder.set_paused(true);
        decoder.feed(&update(0)).expect("an empty update decodes");
        assert!(
            decoder.take_events().is_empty(),
            "a paused decoder asks for nothing"
        );
        decoder.set_paused(false);
        let events = decoder.take_events();
        assert_eq!(
            events,
            vec![Event::Send(vec![3, 0, 0, 0, 0, 0, 0, 64, 0, 32])]
        );
    }

    /// A zero-area rectangle is finished without pixels, rather than leaving
    /// a rectangle in flight for ever.
    #[test]
    fn a_zero_area_rectangle_finishes_without_pixels() {
        let mut decoder = connected(64, 32);
        let mut bytes = update(1);
        bytes.extend_from_slice(&rect(0, 0, 0, 0, RAW));
        bytes.extend_from_slice(&[2]);
        decoder
            .feed(&bytes)
            .expect("a zero-area rectangle and a Bell after it decode");
        assert_eq!(decoder.held(), 0);
    }

    /// QEMU's extended key events are recorded when the server offers them,
    /// which is what lets the client send a key's position.
    #[test]
    fn the_extended_key_pseudo_encoding_is_recorded() {
        let mut decoder = connected(64, 32);
        assert!(!decoder.extended_keys());
        let mut bytes = update(1);
        bytes.extend_from_slice(&rect(0, 0, 0, 0, QEMU_EXTENDED_KEY));
        decoder.feed(&bytes).expect("the pseudo-encoding decodes");
        assert!(decoder.extended_keys());
    }
}
