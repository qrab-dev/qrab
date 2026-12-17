//! Times and quantities, as this page shows them: in the browser's own
//! timezone and number format.

use js_sys::{Array, Date, Intl, Number, Object, Reflect};

/// The browser's own language, named so that it always takes the argument.
const LOCALE: &str = "default";
/// What the page shows for a value the service did not report.
pub const NONE: &str = "\u{2014}";

/// The timezone the browser resolved, if it would tell us.
pub fn zone() -> Option<String> {
    let options = Intl::DateTimeFormat::new(&Array::new(), &Object::new()).resolved_options();
    Reflect::get(&options, &"timeZone".into()).ok()?.as_string()
}

/// A moment, from milliseconds since the epoch.
fn date(millis: f64) -> Date {
    Date::new(&millis.into())
}

/// A clock time, for an event row or a "last updated" note.
pub fn clock(millis: f64) -> String {
    date(millis).to_locale_time_string(LOCALE).into()
}

/// A full date and time.
pub fn stamp(millis: f64) -> String {
    date(millis)
        .to_locale_string(LOCALE, &wasm_bindgen::JsValue::UNDEFINED)
        .into()
}

/// The same moment in UTC, as a machine writes it.
pub fn iso(millis: f64) -> String {
    date(millis).to_iso_string().into()
}

/// Parse an ISO-8601 timestamp into milliseconds, if it is one.
pub fn parse(text: &str) -> Option<f64> {
    Some(Date::parse(text)).filter(|millis| millis.is_finite())
}

/// A byte count in binary units.
pub fn bytes(mut value: f64) -> String {
    let mut units = ["B", "KiB", "MiB", "GiB", "TiB"].iter();
    let mut unit = units.next();
    while value >= 1024.0 && units.len() > 0 {
        value /= 1024.0;
        unit = units.next();
    }
    let digits = usize::from(value.fract() != 0.0 && value < 10.0);
    format!("{value:.digits$} {}", unit.unwrap_or(&""))
}

/// A duration in seconds.
pub fn seconds(value: f64) -> String {
    format!("{value:.2} s")
}

/// A count with the browser's own thousands separators.
pub fn count(value: f64) -> String {
    Number::from(value).to_locale_string(LOCALE).into()
}

#[cfg(test)]
mod tests {
    use super::bytes;

    #[test]
    fn bytes_are_shown_in_the_largest_whole_unit() {
        for (value, shown) in [
            (0.0, "0 B"),
            (1023.0, "1023 B"),
            (1024.0, "1 KiB"),
            (1536.0, "1.5 KiB"),
            (80.0 * 1024.0 * 1024.0, "80 MiB"),
            (2048.0 * 1024f64.powi(4), "2048 TiB"),
        ] {
            assert_eq!(bytes(value), shown);
        }
    }
}
