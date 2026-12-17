//! The keys the console forwards, and how they reach QEMU.
//!
//! QEMU's extended key event carries a key's POSITION as an XT set 1
//! scancode, which is what lets the guest apply its own keyboard layout
//! instead of ours. The table is generated from keycodemapdb -- the same data
//! QEMU builds its own reverse mapping from -- so a value that disagrees with
//! it is a key the guest never receives.

mod table;

pub use table::TABLE;

/// The XT set 1 scancode for a `KeyboardEvent.code`, or `None` for a key the
/// console leaves to the page.
///
/// ```
/// # use qrab_rfb::scancode::scancode;
/// assert_eq!(scancode("KeyA"), Some(0x1e));
/// assert_eq!(scancode("ArrowUp"), Some(0xe048));
/// // Media keys stay the page's, even though keycodemapdb maps them.
/// assert_eq!(scancode("AudioVolumeUp"), None);
/// ```
pub fn scancode(code: &str) -> Option<u16> {
    TABLE
        .binary_search_by(|(key, _)| (*key).cmp(code))
        .ok()
        .map(|index| TABLE[index].1)
}

/// A scancode as the RFB extended key event carries it: an extended key's
/// `0xe0` prefix becomes the high bit of a single byte.
///
/// ```
/// # use qrab_rfb::scancode::rfb_keycode;
/// assert_eq!(rfb_keycode(0x1e), 0x1e);
/// assert_eq!(rfb_keycode(0xe048), 0xc8);
/// ```
pub fn rfb_keycode(scancode: u16) -> u8 {
    if scancode > 0xff {
        0x80 | (scancode & 0x7f) as u8
    } else {
        scancode as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Aliases older Gecko reported instead of the Meta keys. They are the
    /// only entries allowed to share a scancode with another entry.
    const ALIASES: &[(&str, &str)] = &[("OSLeft", "MetaLeft"), ("OSRight", "MetaRight")];

    /// `scancode` binary-searches, so sorted order is load-bearing rather
    /// than cosmetic, and a duplicate key would shadow one of its entries.
    #[test]
    fn the_table_is_sorted_and_has_no_duplicate_keys() {
        let keys: Vec<&str> = TABLE.iter().map(|(key, _)| *key).collect();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(keys, sorted, "the generated table is out of order");
        sorted.dedup();
        assert_eq!(sorted.len(), keys.len(), "a key appears twice");
    }

    /// Two keys may share a scancode only when one is a documented alias of
    /// the other: anything else is two physical keys mapped to one position.
    #[test]
    fn only_the_documented_aliases_share_a_scancode() {
        for (index, (key, code)) in TABLE.iter().enumerate() {
            for (other, other_code) in TABLE.iter().skip(index + 1) {
                if code != other_code {
                    continue;
                }
                let allowed = ALIASES.iter().any(|(alias, target)| {
                    (alias == key && target == other) || (alias == other && target == key)
                });
                assert!(
                    allowed,
                    "{key} and {other} share {code:#06x} without being aliases"
                );
            }
        }
    }

    /// An extended key is an `0xe0`-prefixed scancode and nothing else: a
    /// value above a byte with any other high byte is a generator bug.
    #[test]
    fn extended_keys_carry_the_e0_prefix() {
        for (key, code) in TABLE {
            if *code > 0xff {
                assert_eq!(code >> 8, 0xe0, "{key} is {code:#06x}, not an 0xe0 prefix");
            }
            assert!(*code != 0, "{key} has no scancode");
        }
    }

    /// Every entry survives the wire encoding: a byte, with the high bit
    /// marking exactly the extended keys.
    #[test]
    fn every_entry_survives_the_rfb_keycode_encoding() {
        for (key, code) in TABLE {
            let encoded = rfb_keycode(*code);
            assert_eq!(
                encoded & 0x80 != 0,
                *code > 0xff,
                "{key} encodes to {encoded:#04x}"
            );
            assert_ne!(encoded, 0, "{key} encodes to zero");
        }
    }

    /// Spot checks a reader can verify against any XT set 1 chart, so a
    /// wholesale regeneration mistake cannot pass quietly.
    #[test]
    fn the_familiar_keys_are_where_they_belong() {
        for (code, expected) in [
            ("Escape", 0x01),
            ("KeyA", 0x1e),
            ("Enter", 0x1c),
            ("Space", 0x39),
            ("ControlLeft", 0x1d),
            ("AltLeft", 0x38),
            ("Delete", 0xe053),
            ("ArrowLeft", 0xe04b),
            // keycodemapdb maps PrintScreen to SysRq, which is the code
            // QEMU's own reverse table accepts.
            ("PrintScreen", 0x54),
        ] {
            assert_eq!(scancode(code), Some(expected), "{code}");
        }
        assert_eq!(scancode("NoSuchKey"), None);
    }

    /// The committed table must equal a regeneration from keycodemapdb. The
    /// data is read from a QEMU source tree at vendor/qemu. Without one the
    /// test compares nothing, and contrib/generate-scancodes.py --check does
    /// the comparison against a keycodemapdb checkout at the table's
    /// revision. With one, a disagreement fails: a stale table is a key the
    /// guest silently never receives.
    #[test]
    fn the_table_still_matches_keycodemapdb() {
        let csv = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vendor/qemu/subprojects/keycodemapdb/data/keymaps.csv"
        );
        let Ok(text) = std::fs::read_to_string(csv) else {
            println!("keycodemapdb is not checked out; the structural tests still ran");
            return;
        };

        let mut lines = text.lines();
        let header: Vec<&str> = lines
            .next()
            .expect("a header row")
            .split(',')
            .map(|f| f.trim_matches('"'))
            .collect();
        let column = |name: &str| {
            header
                .iter()
                .position(|field| *field == name)
                .unwrap_or_else(|| panic!("keymaps.csv has no {name:?} column"))
        };
        let (html, at1) = (column("HTML code"), column("AT set1 keycode"));

        let mut expected: Vec<(&str, u16)> = Vec::new();
        for line in lines {
            let fields: Vec<&str> = line.split(',').collect();
            let (Some(code), Some(value)) = (fields.get(html), fields.get(at1)) else {
                continue;
            };
            let (code, value) = (code.trim(), value.trim());
            if code.is_empty() || value.is_empty() || expected.iter().any(|(seen, _)| *seen == code)
            {
                continue;
            }
            let value =
                u16::from_str_radix(value.trim_start_matches("0x"), 16).expect("a hex scancode");
            expected.push((code, value));
        }

        for (key, code) in TABLE {
            let alias = ALIASES
                .iter()
                .find(|(alias, _)| alias == key)
                .map(|(_, target)| *target);
            let looked_up = alias.unwrap_or(key);
            let found = expected
                .iter()
                .find(|(name, _)| name == &looked_up)
                .map(|(_, value)| *value);
            match found {
                Some(value) => assert_eq!(
                    value, *code,
                    "{key} is {code:#06x} in the committed table but {value:#06x} in keymaps.csv -- \
                     regenerate with contrib/generate-scancodes.py"
                ),
                None => assert!(
                    alias.is_some(),
                    "{key} is in the committed table but carries no AT set 1 code in keymaps.csv"
                ),
            }
        }
    }
}
