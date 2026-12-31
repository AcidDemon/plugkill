//! Text from outside, such as the name a device gives itself, shown so that it
//! stays on its line: a control character is written out as text and never
//! reaches the terminal or the file.

use std::borrow::Cow;
use std::fmt::Write as _;

/// `text` with every control character written out: `\n`, `\r` and `\t`,
/// `\x1b` and the like for the rest of C0 and for DEL, `\u{85}` and the like
/// for C1. The direction marks and the line and paragraph separators are
/// written out as `\u{202e}` and the like too. Every other character stays
/// as it is, a backslash too, so the result shows what was there and is not
/// meant to be decoded. Text with nothing to show comes back borrowed.
pub fn escaped(text: &str) -> Cow<'_, str> {
    // None of these is a control character. After the direction marks,
    // embeddings, overrides and isolates a terminal or an editor may draw the
    // rest of the line in another order, and an editor may draw the line and
    // paragraph separators as a line break.
    let shown = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{61c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            )
    };
    if !text.chars().any(shown) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Writing to a String cannot fail.
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if shown(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// Each of `lines` shown with `escaped` and ended with a newline: the text has
/// as many lines as `lines` has entries, whatever a device put in them.
pub(crate) fn escaped_lines(lines: &[String]) -> String {
    let mut out = String::new();
    for line in lines {
        out.push_str(&escaped(line));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escaped_shows_every_control_character_as_text() {
        for plain in ["Logitech USB Receiver", "Müller 日本", "back\\slash"] {
            assert!(
                matches!(escaped(plain), Cow::Borrowed(s) if s == plain),
                "{plain:?} should come back as it is, borrowed"
            );
        }

        let shown = [
            ("\n", "\\n"),
            ("\r", "\\r"),
            ("\t", "\\t"),
            ("\u{1b}", "\\x1b"),
            ("\0", "\\x00"),
            ("\u{7f}", "\\x7f"),
            ("\u{85}", "\\u{85}"),
            ("\u{9b}", "\\u{9b}"),
            ("Mouse\n    { count = 9 }", "Mouse\\n    { count = 9 }"),
        ];
        for (text, want) in shown {
            assert_eq!(escaped(text), want, "{text:?}");
        }

        // All of C0, DEL and C1, and the characters on either side of them.
        for c in (0..=0xa0).filter_map(char::from_u32) {
            let text = format!("a{c}b");
            let out = escaped(&text);
            assert!(!out.chars().any(char::is_control), "{text:?} gave {out:?}");
        }
    }

    #[test]
    fn test_escaped_shows_direction_marks_and_separators_as_text() {
        for plain in ["Müller 日本", "مرحبا", "שלום", "back\\slash"] {
            assert!(
                matches!(escaped(plain), Cow::Borrowed(s) if s == plain),
                "{plain:?} should come back as it is, borrowed"
            );
        }

        let shown = [
            ('\u{61c}', "\\u{61c}"),
            ('\u{200e}', "\\u{200e}"),
            ('\u{200f}', "\\u{200f}"),
            ('\u{2028}', "\\u{2028}"),
            ('\u{2029}', "\\u{2029}"),
            ('\u{202a}', "\\u{202a}"),
            ('\u{202b}', "\\u{202b}"),
            ('\u{202c}', "\\u{202c}"),
            ('\u{202d}', "\\u{202d}"),
            ('\u{202e}', "\\u{202e}"),
            ('\u{2066}', "\\u{2066}"),
            ('\u{2067}', "\\u{2067}"),
            ('\u{2068}', "\\u{2068}"),
            ('\u{2069}', "\\u{2069}"),
        ];
        let raw: Vec<char> = shown.iter().map(|&(c, _)| c).collect();
        for (c, want) in shown {
            let alone = escaped(&c.to_string()).into_owned();
            let between = escaped(&format!("a{c}b")).into_owned();
            assert_eq!(alone, want, "{c:?}");
            assert_eq!(between, format!("a{want}b"), "{c:?}");
            for out in [alone, between] {
                assert!(!out.contains(&raw[..]), "{c:?} gave {out:?}");
            }
        }
    }

    #[test]
    fn test_escaped_lines_ends_each_line_and_adds_none() {
        let lines = [
            "one\ntwo".to_string(),
            String::new(),
            "\u{1b}[2K".to_string(),
        ];
        assert_eq!(escaped_lines(&lines), "one\\ntwo\n\n\\x1b[2K\n");
    }
}
