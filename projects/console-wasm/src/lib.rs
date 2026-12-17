//! The console page's behaviour, in Rust.
//!
//! The page itself is server-rendered by `qrab-console-ui`; this is what runs
//! in it.

mod actions;
mod bmc;
mod console;
mod dom;
mod events;
mod format;
mod metrics;
mod net;
mod panels;
mod redfish;
mod rows;
mod state;
mod tabs;

/// Start the page.
#[wasm_bindgen::prelude::wasm_bindgen(start)]
pub fn start() {
    bmc::start();
}
